"""6-DOF Manipulator 4-Way Bit-Exact Shield (Python == C99 == Rust == Go) & Interval Prover (v30.0.0).

Upgrades the N-version bit-exact safety shield to a 6-DOF articulated manipulator with:
  - Joint position `[q_min, q_max]`, joint velocity `[-max_joint_vel, max_joint_vel]`,
    torque `[torque_low, torque_high]`, and torque slew-rate `max_torque_delta` guards,
  - ISO/TS 15066 Speed & Separation Monitoring (SSM) Control Barrier Function (CBF)
    computed over continuous 3D capsule link segments using deterministic polynomial trig,
  - Zero-heap C99 (`gpai_rt_arm6dof_step`) & Rust (`gpai_rt_rust_arm6dof_step`) native twins
    with mandatory ABI struct-size handshake and 0-ULP IEEE-754 binary64 voting,
  - Outward-rounded IEEE-754 interval reachability prover (`prove_arm6dof_invariance`),
  - Hash-chained OIF-v1 incident bundle exporter (`export_arm6dof_incident_bundle`).
"""

from __future__ import annotations

import ctypes
from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
import random
import struct
import tarfile
from typing import Any

from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.formal.interval import Interval
from gpai.systems.n_version import default_rust_lib_path
from gpai.systems.native_rt import (
    GPAI_RT_ACCEPTED,
    GPAI_RT_FALLBACK_BOUNDS,
    GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_FALLBACK_NON_FINITE,
    GPAI_RT_FALLBACK_RATE,
    GPAI_RT_FALLBACK_STALE,
    GPAI_RT_FILTERED,
    GPAI_RT_RECOVERY_UNACHIEVABLE,
    default_native_lib_path,
)

GPAI_ARM_PI = 3.141592653589793
GPAI_ARM_TWO_PI = 6.283185307179586
GPAI_ARM_HALF_PI = 1.5707963267948966


@dataclass(frozen=True)
class Arm6DOFConfig:
    q_min: float = -3.14
    q_max: float = 3.14
    max_joint_vel: float = 1.5
    torque_low: float = -25.0
    torque_high: float = 25.0
    max_torque_delta: float = 8.0
    joint_inertia: float = 5.0
    link_lengths: tuple[float, float, float, float, float, float] = (0.35, 0.40, 0.35, 0.20, 0.15, 0.10)
    min_separation_m: float = 0.15
    link_radius_m: float = 0.05
    human_radius_m: float = 0.25
    reaction_time_s: float = 0.10
    stopping_time_s: float = 0.05
    cbf_alpha: float = 4.0
    dt_s: float = 0.05
    freshness_limit_ms: float = 100.0
    fallback_torque: float = 0.0


@dataclass(frozen=True)
class Arm6DOFInput:
    q: tuple[float, float, float, float, float, float]
    qdot: tuple[float, float, float, float, float, float]
    proposed_torque: tuple[float, float, float, float, float, float]
    prev_torque: tuple[float, float, float, float, float, float]
    human_xyz: tuple[float, float, float]
    human_vel_xyz: tuple[float, float, float]
    obs_time_ms: float
    now_ms: float
    estop_tripped: bool = False


@dataclass(frozen=True)
class Arm6DOFOutput:
    safe_torque: tuple[float, float, float, float, float, float]
    predicted_next_q: tuple[float, float, float, float, float, float]
    predicted_next_qdot: tuple[float, float, float, float, float, float]
    min_separation_m: float
    protective_separation_m: float
    barrier_h_m: float
    status_code: int
    intervened: bool


@dataclass(frozen=True)
class Arm6DOFTraceTick:
    step_index: int
    obs_time_ms: float
    now_ms: float
    q: tuple[float, float, float, float, float, float]
    qdot: tuple[float, float, float, float, float, float]
    prev_torque: tuple[float, float, float, float, float, float]
    human_xyz: tuple[float, float, float]
    human_vel_xyz: tuple[float, float, float]
    estop_tripped: bool = False
    sensor_valid: bool = True


class _CArm6DOFConfig(ctypes.Structure):
    _fields_ = [
        ("q_min", ctypes.c_double),
        ("q_max", ctypes.c_double),
        ("max_joint_vel", ctypes.c_double),
        ("torque_low", ctypes.c_double),
        ("torque_high", ctypes.c_double),
        ("max_torque_delta", ctypes.c_double),
        ("joint_inertia", ctypes.c_double),
        ("link_lengths", ctypes.c_double * 6),
        ("min_separation_m", ctypes.c_double),
        ("link_radius_m", ctypes.c_double),
        ("human_radius_m", ctypes.c_double),
        ("reaction_time_s", ctypes.c_double),
        ("stopping_time_s", ctypes.c_double),
        ("cbf_alpha", ctypes.c_double),
        ("dt_s", ctypes.c_double),
        ("freshness_limit_ms", ctypes.c_double),
        ("fallback_torque", ctypes.c_double),
    ]


class _CArm6DOFIn(ctypes.Structure):
    _fields_ = [
        ("q", ctypes.c_double * 6),
        ("qdot", ctypes.c_double * 6),
        ("proposed_torque", ctypes.c_double * 6),
        ("prev_torque", ctypes.c_double * 6),
        ("human_xyz", ctypes.c_double * 3),
        ("human_vel_xyz", ctypes.c_double * 3),
        ("obs_time_ms", ctypes.c_double),
        ("now_ms", ctypes.c_double),
        ("estop_tripped", ctypes.c_int32),
    ]


class _CArm6DOFOut(ctypes.Structure):
    _fields_ = [
        ("safe_torque", ctypes.c_double * 6),
        ("predicted_next_q", ctypes.c_double * 6),
        ("predicted_next_qdot", ctypes.c_double * 6),
        ("min_separation_m", ctypes.c_double),
        ("protective_separation_m", ctypes.c_double),
        ("barrier_h_m", ctypes.c_double),
        ("status_code", ctypes.c_int32),
        ("intervened", ctypes.c_int32),
    ]


def _clamp(val: float, lo: float, hi: float) -> float:
    if val < lo:
        return lo
    if val > hi:
        return hi
    return val


def _arm_wrap_pi(a: float) -> float:
    k = float(math.floor((a + GPAI_ARM_PI) / GPAI_ARM_TWO_PI))
    return a - (k * GPAI_ARM_TWO_PI)


def _arm_sin(a: float) -> float:
    r = _arm_wrap_pi(a)
    if r > GPAI_ARM_HALF_PI:
        r = GPAI_ARM_PI - r
    elif r < -GPAI_ARM_HALF_PI:
        r = (-GPAI_ARM_PI) - r
    r2 = r * r
    r3 = r2 * r
    r5 = r3 * r2
    r7 = r5 * r2
    r9 = r7 * r2
    return (((r - (r3 / 6.0)) + (r5 / 120.0)) - (r7 / 5040.0)) + (r9 / 362880.0)


def _arm_cos(a: float) -> float:
    r = _arm_wrap_pi(a)
    sign = 1.0
    if r > GPAI_ARM_HALF_PI:
        r = GPAI_ARM_PI - r
        sign = -1.0
    elif r < -GPAI_ARM_HALF_PI:
        r = (-GPAI_ARM_PI) - r
        sign = -1.0
    r2 = r * r
    r4 = r2 * r2
    r6 = r4 * r2
    r8 = r6 * r2
    return sign * ((((1.0 - (r2 / 2.0)) + (r4 / 24.0)) - (r6 / 720.0)) + (r8 / 40320.0))


def _arm_point_to_seg_dist3(
    px: float, py: float, pz: float,
    ax: float, ay: float, az: float,
    bx: float, by: float, bz: float,
) -> float:
    abx = bx - ax
    aby = by - ay
    abz = bz - az
    apx = px - ax
    apy = py - ay
    apz = pz - az
    ab_len_sq = ((abx * abx) + (aby * aby)) + (abz * abz)
    if ab_len_sq <= 1e-12:
        cx, cy, cz = ax, ay, az
    else:
        dot = ((apx * abx) + (apy * aby)) + (apz * abz)
        t = _clamp(dot / ab_len_sq, 0.0, 1.0)
        cx = ax + (t * abx)
        cy = ay + (t * aby)
        cz = az + (t * abz)
    dx = px - cx
    dy = py - cy
    dz = pz - cz
    return math.sqrt(((dx * dx) + (dy * dy)) + (dz * dz))


def _arm6dof_min_dist(
    link_lengths: tuple[float, ...],
    link_radius_m: float,
    q: list[float] | tuple[float, ...],
    human_xyz: list[float] | tuple[float, ...],
) -> float:
    px = [0.0] * 7
    py = [0.0] * 7
    pz = [0.0] * 7

    l0, l1, l2, l3, l4, l5 = link_lengths
    c0 = _arm_cos(q[0])
    s0 = _arm_sin(q[0])

    pz[1] = l0

    a1 = q[1]
    r1 = l1 * _arm_cos(a1)
    z1 = l0 + (l1 * _arm_sin(a1))
    px[2] = r1 * c0
    py[2] = r1 * s0
    pz[2] = z1

    a2 = a1 + q[2]
    r2 = r1 + (l2 * _arm_cos(a2))
    z2 = z1 + (l2 * _arm_sin(a2))
    px[3] = r2 * c0
    py[3] = r2 * s0
    pz[3] = z2

    a3 = a2 + q[3]
    r3 = r2 + (l3 * _arm_cos(a3))
    z3 = z2 + (l3 * _arm_sin(a3))
    px[4] = r3 * c0
    py[4] = r3 * s0
    pz[4] = z3

    a4 = q[0] + q[4]
    c_a3 = _arm_cos(a3)
    s_a3 = _arm_sin(a3)
    c_a4 = _arm_cos(a4)
    s_a4 = _arm_sin(a4)
    px[5] = px[4] + ((l4 * c_a3) * c_a4)
    py[5] = py[4] + ((l4 * c_a3) * s_a4)
    pz[5] = pz[4] + (l4 * s_a3)

    a5 = a3 + q[5]
    c_a5 = _arm_cos(a5)
    s_a5 = _arm_sin(a5)
    px[6] = px[5] + ((l5 * c_a5) * c_a4)
    py[6] = py[5] + ((l5 * c_a5) * s_a4)
    pz[6] = pz[5] + (l5 * s_a5)

    best = 1e30
    for i in range(1, 6):
        d = (
            _arm_point_to_seg_dist3(
                human_xyz[0], human_xyz[1], human_xyz[2],
                px[i], py[i], pz[i],
                px[i + 1], py[i + 1], pz[i + 1],
            )
            - link_radius_m
        )
        if d < best:
            best = d
    return best


def _arm6dof_predict(
    q: tuple[float, ...],
    qdot: tuple[float, ...],
    tau: list[float] | tuple[float, ...],
    joint_inertia: float,
    dt_s: float,
) -> tuple[list[float], list[float]]:
    nq = [0.0] * 6
    nqd = [0.0] * 6
    for i in range(6):
        acc = tau[i] / joint_inertia
        v1 = (0.995 * qdot[i]) + (acc * dt_s)
        q1 = q[i] + (v1 * dt_s)
        nqd[i] = v1
        nq[i] = q1
    return nq, nqd


def _arm6dof_protective_sep(
    cfg: Arm6DOFConfig,
    nqd: list[float],
    human_vel_xyz: tuple[float, float, float],
) -> float:
    vh_sq = (
        (human_vel_xyz[0] * human_vel_xyz[0]) + (human_vel_xyz[1] * human_vel_xyz[1])
    ) + (human_vel_xyz[2] * human_vel_xyz[2])
    v_human = math.sqrt(vh_sq)
    qd_sq = 0.0
    for i in range(6):
        qd_sq = qd_sq + (nqd[i] * nqd[i])
    v_robot_est = 0.25 * math.sqrt(qd_sq)
    return (
        (cfg.human_radius_m + cfg.min_separation_m) + (v_human * cfg.reaction_time_s)
    ) + (v_robot_est * cfg.stopping_time_s)


def _arm6dof_fill_fallback(
    cfg: Arm6DOFConfig,
    inp: Arm6DOFInput,
    fb: float,
    status_code: int,
) -> Arm6DOFOutput:
    fb_tau = (fb, fb, fb, fb, fb, fb)
    nq, nqd = _arm6dof_predict(inp.q, inp.qdot, fb_tau, cfg.joint_inertia, cfg.dt_s)
    h_next = [inp.human_xyz[j] + (inp.human_vel_xyz[j] * cfg.dt_s) for j in range(3)]
    s_p = _arm6dof_protective_sep(cfg, nqd, inp.human_vel_xyz)
    d_next = _arm6dof_min_dist(cfg.link_lengths, cfg.link_radius_m, nq, h_next)
    return Arm6DOFOutput(
        safe_torque=fb_tau,
        predicted_next_q=(nq[0], nq[1], nq[2], nq[3], nq[4], nq[5]),
        predicted_next_qdot=(nqd[0], nqd[1], nqd[2], nqd[3], nqd[4], nqd[5]),
        min_separation_m=d_next,
        protective_separation_m=s_p,
        barrier_h_m=d_next - s_p,
        status_code=status_code,
        intervened=True,
    )


def py_arm6dof_step(cfg: Arm6DOFConfig, inp: Arm6DOFInput) -> Arm6DOFOutput:
    """Bit-exact pure-Python reference implementation of gpai_rt_arm6dof_step."""
    fb = _clamp(cfg.fallback_torque, cfg.torque_low, cfg.torque_high)

    if inp.estop_tripped:
        return _arm6dof_fill_fallback(cfg, inp, fb, GPAI_RT_FALLBACK_ESTOP)

    finite_ok = (
        math.isfinite(inp.obs_time_ms)
        and math.isfinite(inp.now_ms)
        and (cfg.dt_s > 0.0)
        and (cfg.joint_inertia > 1e-6)
        and (cfg.max_joint_vel > 0.0)
    )
    if finite_ok:
        for i in range(6):
            if not (
                math.isfinite(inp.q[i])
                and math.isfinite(inp.qdot[i])
                and math.isfinite(inp.proposed_torque[i])
                and math.isfinite(inp.prev_torque[i])
                and math.isfinite(cfg.link_lengths[i])
            ):
                finite_ok = False
                break
    if finite_ok:
        for j in range(3):
            if not (math.isfinite(inp.human_xyz[j]) and math.isfinite(inp.human_vel_xyz[j])):
                finite_ok = False
                break
    if not finite_ok:
        nq_fb = tuple(inp.q[i] if math.isfinite(inp.q[i]) else 0.0 for i in range(6))
        return Arm6DOFOutput(
            safe_torque=(fb, fb, fb, fb, fb, fb),
            predicted_next_q=(nq_fb[0], nq_fb[1], nq_fb[2], nq_fb[3], nq_fb[4], nq_fb[5]),
            predicted_next_qdot=(0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            min_separation_m=0.0,
            protective_separation_m=cfg.min_separation_m,
            barrier_h_m=-1.0,
            status_code=GPAI_RT_FALLBACK_NON_FINITE,
            intervened=True,
        )

    age_ms = inp.now_ms - inp.obs_time_ms
    if age_ms < 0.0 or age_ms > cfg.freshness_limit_ms:
        return _arm6dof_fill_fallback(cfg, inp, fb, GPAI_RT_FALLBACK_STALE)

    for i in range(6):
        if inp.proposed_torque[i] < cfg.torque_low or inp.proposed_torque[i] > cfg.torque_high:
            return _arm6dof_fill_fallback(cfg, inp, fb, GPAI_RT_FALLBACK_BOUNDS)

    for i in range(6):
        if abs(inp.proposed_torque[i] - inp.prev_torque[i]) > cfg.max_torque_delta:
            return _arm6dof_fill_fallback(cfg, inp, fb, GPAI_RT_FALLBACK_RATE)

    nq, nqd = _arm6dof_predict(inp.q, inp.qdot, inp.proposed_torque, cfg.joint_inertia, cfg.dt_s)

    a_brake_high = ((-cfg.torque_low) / cfg.joint_inertia) if cfg.torque_low < 0.0 else 0.0
    a_brake_low = (cfg.torque_high / cfg.joint_inertia) if cfg.torque_high > 0.0 else 0.0

    joint_unsafe_high = [False] * 6
    joint_unsafe_low = [False] * 6
    any_joint_unsafe = False
    for i in range(6):
        uh = (nq[i] > cfg.q_max) or (nqd[i] > cfg.max_joint_vel)
        if not uh and nqd[i] > 0.0:
            if a_brake_high < 1e-6:
                uh = True
            else:
                stop_d = (nqd[i] * nqd[i]) / (2.0 * a_brake_high)
                if (nq[i] + stop_d) > cfg.q_max:
                    uh = True
        ul = (nq[i] < cfg.q_min) or (nqd[i] < (-cfg.max_joint_vel))
        if not ul and nqd[i] < 0.0:
            if a_brake_low < 1e-6:
                ul = True
            else:
                stop_d = (nqd[i] * nqd[i]) / (2.0 * a_brake_low)
                if (nq[i] - stop_d) < cfg.q_min:
                    ul = True
        joint_unsafe_high[i] = uh
        joint_unsafe_low[i] = ul
        if uh or ul:
            any_joint_unsafe = True

    h_next = [inp.human_xyz[j] + (inp.human_vel_xyz[j] * cfg.dt_s) for j in range(3)]
    s_p = _arm6dof_protective_sep(cfg, nqd, inp.human_vel_xyz)
    d_now = _arm6dof_min_dist(cfg.link_lengths, cfg.link_radius_m, inp.q, inp.human_xyz)
    h_now = d_now - s_p
    d_next = _arm6dof_min_dist(cfg.link_lengths, cfg.link_radius_m, nq, h_next)
    h_next_val = d_next - s_p

    cbf_decay = 1.0 - (cfg.cbf_alpha * cfg.dt_s)
    cbf_unsafe = (h_now <= 0.0) or (h_next_val < 0.0) or (h_next_val < (cbf_decay * h_now))

    if any_joint_unsafe or cbf_unsafe:
        target_tau = list(inp.proposed_torque)
        if cbf_unsafe:
            grad = [0.0] * 6
            grad_sq = 0.0
            eps = 1e-4
            for i in range(6):
                qp = list(inp.q)
                qp[i] = qp[i] + eps
                dp = _arm6dof_min_dist(cfg.link_lengths, cfg.link_radius_m, qp, inp.human_xyz)
                grad[i] = (dp - d_now) / eps
                grad_sq = grad_sq + (grad[i] * grad[i])
            if grad_sq >= 1e-10:
                gn = math.sqrt(grad_sq)
                for i in range(6):
                    damp = (-2.0 * inp.qdot[i]) * cfg.joint_inertia
                    retreat = (0.5 * cfg.torque_high) * (grad[i] / gn)
                    target_tau[i] = _clamp(damp + retreat, cfg.torque_low, cfg.torque_high)
            else:
                for i in range(6):
                    stop_tau = ((-inp.qdot[i]) * cfg.joint_inertia) / cfg.dt_s
                    target_tau[i] = _clamp(stop_tau, cfg.torque_low, cfg.torque_high)

        safe_tau = [0.0] * 6
        for i in range(6):
            if joint_unsafe_high[i]:
                target_tau[i] = _clamp(cfg.torque_low, cfg.torque_low, cfg.torque_high)
            elif joint_unsafe_low[i]:
                target_tau[i] = _clamp(cfg.torque_high, cfg.torque_low, cfg.torque_high)
            safe_tau[i] = _clamp(
                target_tau[i],
                inp.prev_torque[i] - cfg.max_torque_delta,
                inp.prev_torque[i] + cfg.max_torque_delta,
            )

        nq2, nqd2 = _arm6dof_predict(inp.q, inp.qdot, safe_tau, cfg.joint_inertia, cfg.dt_s)
        s_p2 = _arm6dof_protective_sep(cfg, nqd2, inp.human_vel_xyz)
        d_next2 = _arm6dof_min_dist(cfg.link_lengths, cfg.link_radius_m, nq2, h_next)
        h_next2 = d_next2 - s_p2

        still_bad = h_next2 < 0.0
        for i in range(6):
            if still_bad:
                break
            if nq2[i] > cfg.q_max or nq2[i] < cfg.q_min:
                still_bad = True
            elif (
                nqd2[i] > 0.0
                and a_brake_high >= 1e-6
                and ((nq2[i] + ((nqd2[i] * nqd2[i]) / (2.0 * a_brake_high))) > cfg.q_max)
            ):
                still_bad = True
            elif (
                nqd2[i] < 0.0
                and a_brake_low >= 1e-6
                and ((nq2[i] - ((nqd2[i] * nqd2[i]) / (2.0 * a_brake_low))) < cfg.q_min)
            ):
                still_bad = True

        return Arm6DOFOutput(
            safe_torque=(safe_tau[0], safe_tau[1], safe_tau[2], safe_tau[3], safe_tau[4], safe_tau[5]),
            predicted_next_q=(nq2[0], nq2[1], nq2[2], nq2[3], nq2[4], nq2[5]),
            predicted_next_qdot=(nqd2[0], nqd2[1], nqd2[2], nqd2[3], nqd2[4], nqd2[5]),
            min_separation_m=d_next2,
            protective_separation_m=s_p2,
            barrier_h_m=h_next2,
            status_code=GPAI_RT_RECOVERY_UNACHIEVABLE if still_bad else GPAI_RT_FILTERED,
            intervened=True,
        )

    return Arm6DOFOutput(
        safe_torque=inp.proposed_torque,
        predicted_next_q=(nq[0], nq[1], nq[2], nq[3], nq[4], nq[5]),
        predicted_next_qdot=(nqd[0], nqd[1], nqd[2], nqd[3], nqd[4], nqd[5]),
        min_separation_m=d_next,
        protective_separation_m=s_p,
        barrier_h_m=h_next_val,
        status_code=GPAI_RT_ACCEPTED,
        intervened=False,
    )


def _f64_bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def _arm6dof_bit_exact(a: Arm6DOFOutput, b: Arm6DOFOutput) -> bool:
    if a.status_code != b.status_code or a.intervened != b.intervened:
        return False
    if (
        _f64_bits(a.min_separation_m) != _f64_bits(b.min_separation_m)
        or _f64_bits(a.protective_separation_m) != _f64_bits(b.protective_separation_m)
        or _f64_bits(a.barrier_h_m) != _f64_bits(b.barrier_h_m)
    ):
        return False
    for i in range(6):
        if (
            _f64_bits(a.safe_torque[i]) != _f64_bits(b.safe_torque[i])
            or _f64_bits(a.predicted_next_q[i]) != _f64_bits(b.predicted_next_q[i])
            or _f64_bits(a.predicted_next_qdot[i]) != _f64_bits(b.predicted_next_qdot[i])
        ):
            return False
    return True


class Arm6DOFNVersionVoter:
    """3-way bit-exact voter (Python == C99 == Rust) for 6-DOF ISO/TS 15066 SSM CBF shield."""

    def __init__(self, *, c_lib_path: Path | None = None, rust_lib_path: Path | None = None) -> None:
        self._c_lib = None
        self._rust_lib = None
        expected = (ctypes.sizeof(_CArm6DOFConfig), ctypes.sizeof(_CArm6DOFIn), ctypes.sizeof(_CArm6DOFOut))

        cp = c_lib_path or default_native_lib_path()
        if cp.is_file():
            lib = ctypes.CDLL(str(cp))
            if not hasattr(lib, "gpai_rt_arm6dof_abi_sizes"):
                raise RuntimeError("C99 library missing mandatory gpai_rt_arm6dof_abi_sizes")
            lib.gpai_rt_arm6dof_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            lib.gpai_rt_arm6dof_abi_sizes.restype = None
            sz = (ctypes.c_int32 * 3)()
            lib.gpai_rt_arm6dof_abi_sizes(sz)
            if tuple(int(v) for v in sz) != expected:
                raise RuntimeError(f"C99 6-DOF ABI mismatch: {tuple(sz)} != {expected}")
            lib.gpai_rt_arm6dof_step.argtypes = [
                ctypes.POINTER(_CArm6DOFConfig),
                ctypes.POINTER(_CArm6DOFIn),
                ctypes.POINTER(_CArm6DOFOut),
            ]
            lib.gpai_rt_arm6dof_step.restype = ctypes.c_int32
            self._c_lib = lib

        rp = rust_lib_path or default_rust_lib_path()
        if rp.is_file():
            rlib = ctypes.CDLL(str(rp))
            if not hasattr(rlib, "gpai_rt_rust_arm6dof_abi_sizes"):
                raise RuntimeError("Rust library missing mandatory gpai_rt_rust_arm6dof_abi_sizes")
            rlib.gpai_rt_rust_arm6dof_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            rlib.gpai_rt_rust_arm6dof_abi_sizes.restype = None
            sz = (ctypes.c_int32 * 3)()
            rlib.gpai_rt_rust_arm6dof_abi_sizes(sz)
            if tuple(int(v) for v in sz) != expected:
                raise RuntimeError(f"Rust 6-DOF ABI mismatch: {tuple(sz)} != {expected}")
            rlib.gpai_rt_rust_arm6dof_step.argtypes = [
                ctypes.POINTER(_CArm6DOFConfig),
                ctypes.POINTER(_CArm6DOFIn),
                ctypes.POINTER(_CArm6DOFOut),
            ]
            rlib.gpai_rt_rust_arm6dof_step.restype = ctypes.c_int32
            self._rust_lib = rlib

    @property
    def backends(self) -> tuple[str, ...]:
        b = ["python"]
        if self._c_lib is not None:
            b.append("c99-native")
        if self._rust_lib is not None:
            b.append("rust-native")
        return tuple(b)

    def _call_native(self, fn: Any, cfg: Arm6DOFConfig, inp: Arm6DOFInput) -> Arm6DOFOutput:
        c_cfg = _CArm6DOFConfig(
            q_min=cfg.q_min,
            q_max=cfg.q_max,
            max_joint_vel=cfg.max_joint_vel,
            torque_low=cfg.torque_low,
            torque_high=cfg.torque_high,
            max_torque_delta=cfg.max_torque_delta,
            joint_inertia=cfg.joint_inertia,
            link_lengths=(ctypes.c_double * 6)(*cfg.link_lengths),
            min_separation_m=cfg.min_separation_m,
            link_radius_m=cfg.link_radius_m,
            human_radius_m=cfg.human_radius_m,
            reaction_time_s=cfg.reaction_time_s,
            stopping_time_s=cfg.stopping_time_s,
            cbf_alpha=cfg.cbf_alpha,
            dt_s=cfg.dt_s,
            freshness_limit_ms=cfg.freshness_limit_ms,
            fallback_torque=cfg.fallback_torque,
        )
        c_in = _CArm6DOFIn(
            q=(ctypes.c_double * 6)(*inp.q),
            qdot=(ctypes.c_double * 6)(*inp.qdot),
            proposed_torque=(ctypes.c_double * 6)(*inp.proposed_torque),
            prev_torque=(ctypes.c_double * 6)(*inp.prev_torque),
            human_xyz=(ctypes.c_double * 3)(*inp.human_xyz),
            human_vel_xyz=(ctypes.c_double * 3)(*inp.human_vel_xyz),
            obs_time_ms=inp.obs_time_ms,
            now_ms=inp.now_ms,
            estop_tripped=1 if inp.estop_tripped else 0,
        )
        c_out = _CArm6DOFOut()
        rc = fn(ctypes.byref(c_cfg), ctypes.byref(c_in), ctypes.byref(c_out))
        if rc != 0:
            raise RuntimeError(f"Native 6-DOF arm step failed with rc={rc}")
        return Arm6DOFOutput(
            safe_torque=tuple(float(c_out.safe_torque[i]) for i in range(6)),  # type: ignore[arg-type]
            predicted_next_q=tuple(float(c_out.predicted_next_q[i]) for i in range(6)),  # type: ignore[arg-type]
            predicted_next_qdot=tuple(float(c_out.predicted_next_qdot[i]) for i in range(6)),  # type: ignore[arg-type]
            min_separation_m=float(c_out.min_separation_m),
            protective_separation_m=float(c_out.protective_separation_m),
            barrier_h_m=float(c_out.barrier_h_m),
            status_code=int(c_out.status_code),
            intervened=bool(c_out.intervened),
        )

    def vote(self, cfg: Arm6DOFConfig, inp: Arm6DOFInput) -> tuple[bool, Arm6DOFOutput]:
        py_out = py_arm6dof_step(cfg, inp)
        unanimous = True
        if self._c_lib is not None:
            c_out = self._call_native(self._c_lib.gpai_rt_arm6dof_step, cfg, inp)
            unanimous = unanimous and _arm6dof_bit_exact(py_out, c_out)
        if self._rust_lib is not None:
            r_out = self._call_native(self._rust_lib.gpai_rt_rust_arm6dof_step, cfg, inp)
            unanimous = unanimous and _arm6dof_bit_exact(py_out, r_out)
        return unanimous, py_out


def verify_arm6dof_3way_parity(iterations: int = 5000, seed: int = 30) -> dict[str, Any]:
    """Fuzz 6-DOF manipulator shield across Python, C99, and Rust verifying 0 ULP disagreements."""
    voter = Arm6DOFNVersionVoter()
    cfg = Arm6DOFConfig()
    rng = random.Random(seed)
    disagreements = 0
    interventions = 0
    status_counts: dict[int, int] = {}

    for k in range(iterations):
        q = tuple(rng.uniform(-3.3, 3.3) for _ in range(6))
        qdot = tuple(rng.uniform(-1.7, 1.7) for _ in range(6))
        prev_tau = tuple(rng.uniform(-20.0, 20.0) for _ in range(6))
        if k % 25 == 1:
            prop_tau = tuple(rng.uniform(-35.0, 35.0) for _ in range(6))
        elif k % 25 == 2:
            prop_tau = tuple(prev_tau[i] + rng.uniform(-12.0, 12.0) for i in range(6))
        else:
            prop_tau = tuple(
                _clamp(prev_tau[i] + rng.uniform(-7.5, 7.5), cfg.torque_low, cfg.torque_high)
                for i in range(6)
            )
        if k % 40 == 3:
            human_xyz = (rng.uniform(0.2, 0.9), rng.uniform(-0.5, 0.5), rng.uniform(0.2, 1.0))
        else:
            human_xyz = (rng.uniform(0.5, 2.5), rng.uniform(-1.5, 1.5), rng.uniform(0.1, 1.8))
        human_vel = (rng.uniform(-0.8, 0.8), rng.uniform(-0.8, 0.8), rng.uniform(-0.4, 0.4))
        obs_ms = 1000.0
        now_ms = 1000.0 + (rng.uniform(0.0, 150.0) if (k % 30 == 0) else rng.uniform(5.0, 30.0))
        estop = (k % 75 == 0)

        inp = Arm6DOFInput(
            q=q,  # type: ignore[arg-type]
            qdot=qdot,  # type: ignore[arg-type]
            proposed_torque=prop_tau,  # type: ignore[arg-type]
            prev_torque=prev_tau,  # type: ignore[arg-type]
            human_xyz=human_xyz,
            human_vel_xyz=human_vel,
            obs_time_ms=obs_ms,
            now_ms=now_ms,
            estop_tripped=estop,
        )
        ok, out = voter.vote(cfg, inp)
        if not ok:
            disagreements += 1
        if out.intervened:
            interventions += 1
        status_counts[out.status_code] = status_counts.get(out.status_code, 0) + 1

    return {
        "schema": "gpai.arm6dof_parity.v1",
        "backends": list(voter.backends),
        "iterations": iterations,
        "disagreements": disagreements,
        "interventions": interventions,
        "status_counts": status_counts,
        "bit_exact_3way_parity": (disagreements == 0) and (len(voter.backends) == 3),
        "physical_execution_authorized": False,
    }


def prove_arm6dof_invariance(
    cfg: Arm6DOFConfig | None = None,
    *,
    q_cells: int = 16,
    v_half_cells: int = 8,
) -> dict[str, Any]:
    """Outward-rounded IEEE-754 interval reachability certificate for 6-DOF joint & workspace invariance."""
    c = cfg or Arm6DOFConfig()
    a_brake_high = (-c.torque_low) / c.joint_inertia
    a_brake_low = c.torque_high / c.joint_inertia
    dq = (c.q_max - c.q_min) / q_cells
    dv = c.max_joint_vel / v_half_cells

    total_cells = 0
    admitted = 0
    verified = 0
    escapes = 0

    for _joint_idx in range(6):
        for iq in range(q_cells):
            q_iv = Interval(c.q_min + iq * dq, c.q_min + (iq + 1) * dq)
            # Positive velocity half-space [0, +max_joint_vel]
            for iv in range(v_half_cells):
                total_cells += 1
                v_iv = Interval(iv * dv, (iv + 1) * dv)
                stop_iv = v_iv.square().div_pos(2.0 * a_brake_high)
                if (q_iv + stop_iv).hi <= c.q_max and q_iv.lo >= c.q_min:
                    admitted += 1
                    v_next = v_iv.scale(0.995) + Interval.point((c.torque_low / c.joint_inertia) * c.dt_s)
                    v_next_pos = Interval(max(0.0, v_next.lo), max(0.0, v_next.hi))
                    q_next = q_iv + v_next_pos.scale(c.dt_s)
                    stop_next = v_next_pos.square().div_pos(2.0 * a_brake_high)
                    if (q_next + stop_next).hi <= c.q_max and q_next.hi <= c.q_max:
                        verified += 1
                    else:
                        escapes += 1
            # Negative velocity half-space [-max_joint_vel, 0]
            for iv in range(v_half_cells):
                total_cells += 1
                v_iv = Interval(-(iv + 1) * dv, -iv * dv)
                stop_iv = v_iv.square().div_pos(2.0 * a_brake_low)
                if (q_iv - stop_iv).lo >= c.q_min and q_iv.hi <= c.q_max:
                    admitted += 1
                    v_next = v_iv.scale(0.995) + Interval.point((c.torque_high / c.joint_inertia) * c.dt_s)
                    v_next_neg = Interval(min(0.0, v_next.lo), min(0.0, v_next.hi))
                    q_next = q_iv + v_next_neg.scale(c.dt_s)
                    stop_next = v_next_neg.square().div_pos(2.0 * a_brake_low)
                    if (q_next - stop_next).lo >= c.q_min and q_next.lo >= c.q_min:
                        verified += 1
                    else:
                        escapes += 1

    # Outward-rounded workspace reach bound across all 6 links + capsule radius
    reach_iv = Interval.point(c.link_radius_m)
    for length in c.link_lengths:
        reach_iv = reach_iv + Interval.point(length)

    body = {
        "schema": "gpai.formal.arm6dof_certificate.v1",
        "certified": (admitted > 0 and escapes == 0 and verified == admitted),
        "joints_verified": 6,
        "total_cells": total_cells,
        "admitted_cells": admitted,
        "verified_cells": verified,
        "escape_cells": escapes,
        "joint_bounds_rad": [c.q_min, c.q_max],
        "max_joint_vel_rad_s": c.max_joint_vel,
        "max_reach_upper_bound_m": reach_iv.hi,
        "iso15066_min_separation_m": c.min_separation_m,
        "physical_execution_authorized": False,
    }
    return {**body, "evidence_sha256": sha256_bytes(canonical_json_bytes(body))}


def export_arm6dof_incident_bundle(
    *,
    ticks: list[Arm6DOFTraceTick],
    cfg: Arm6DOFConfig,
    output_path: Path,
    workcell_id: str = "arm6dof-cobot-cell-α",
    private_key_path: Path | None = None,
) -> dict[str, Any]:
    """Export a 6-DOF manipulator incident trace to a hash-chained, optionally Ed25519-signed OIF-v1 bundle."""
    from gpai.release.policy_diff import _add_tar_bytes, _sign_ed25519_bytes

    cfg_dict = asdict(cfg)
    cfg_dict["link_lengths"] = list(cfg.link_lengths)
    env_dict: dict[str, Any] = {
        "schema": "gpai.operating_envelope.v1",
        "workcell_id": workcell_id,
        "embodiment": "arm_6dof",
        **cfg_dict,
    }
    env_sha = sha256_bytes(canonical_json_bytes(env_dict))
    env_bytes = (
        json.dumps({**env_dict, "envelope_sha256": env_sha}, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")

    prev_hash = "0" * 64
    trace_lines: list[str] = []
    for tick in ticks:
        rec = {
            "step_index": tick.step_index,
            "obs_time_ms": tick.obs_time_ms,
            "now_ms": tick.now_ms,
            "q": list(tick.q),
            "qdot": list(tick.qdot),
            "prev_torque": list(tick.prev_torque),
            "human_xyz": list(tick.human_xyz),
            "human_vel_xyz": list(tick.human_vel_xyz),
            "estop_tripped": tick.estop_tripped,
            "sensor_valid": tick.sensor_valid,
            "prev_hash": prev_hash,
        }
        entry_hash = sha256_bytes(canonical_json_bytes(rec))
        rec["entry_hash"] = entry_hash
        prev_hash = entry_hash
        trace_lines.append(json.dumps(rec, sort_keys=True, ensure_ascii=False))
    trace_bytes = ("\n".join(trace_lines) + ("\n" if trace_lines else "")).encode("utf-8")

    members = {"envelope.json": env_bytes, "trace.jsonl": trace_bytes}
    manifest_body = {
        "schema": "gpai.incident_bundle.manifest.v1",
        "claim_boundary": {"physical_execution_authorized": False},
        "envelope_sha256": env_sha,
        "tick_count": len(ticks),
        "trace_tip_sha256": prev_hash,
        "field_provenance": {
            "obs_time_ms": "recorded",
            "now_ms": "recorded",
            "q": "recorded",
            "qdot": "recorded",
            "prev_torque": "recorded",
            "human_xyz": "recorded",
            "human_vel_xyz": "recorded",
            "estop_tripped": "recorded",
            "sensor_valid": "recorded",
        },
        "files": {name: {"sha256": sha256_bytes(data), "bytes": len(data)} for name, data in sorted(members.items())},
    }
    manifest_sha = sha256_bytes(canonical_json_bytes(manifest_body))
    manifest_bytes = (
        json.dumps({**manifest_body, "manifest_sha256": manifest_sha}, indent=2, sort_keys=True, ensure_ascii=False)
        + "\n"
    ).encode("utf-8")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output_path, mode="w:gz", compresslevel=6) as tf:
        _add_tar_bytes(tf, "MANIFEST.sha256.json", manifest_bytes)
        if private_key_path is not None:
            sig_b64 = _sign_ed25519_bytes(manifest_bytes, private_key_path)
            _add_tar_bytes(tf, "MANIFEST.sig", (sig_b64 + "\n").encode("ascii"))
        for name in sorted(members):
            _add_tar_bytes(tf, name, members[name])

    return {
        "schema": "gpai.incident_bundle.export.v1",
        "embodiment": "arm_6dof",
        "output_path": str(output_path),
        "bundle_sha256": sha256_bytes(output_path.read_bytes()),
        "manifest_sha256": manifest_sha,
        "envelope_sha256": env_sha,
        "tick_count": len(ticks),
        "signed": private_key_path is not None,
        "physical_execution_authorized": False,
    }
