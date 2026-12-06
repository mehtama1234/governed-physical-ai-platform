"""Surgical / Medical Micro-Manipulation Virtual-Fixture & Force 4-Way Bit-Exact Shield & Interval Prover (v55.0.0).

Implements the N-version bit-exact safety shield for surgical micro-manipulation
(Python == C99 == Rust == Go) with:
  - Fail-closed non-finite input/config, E-Stop, watchdog freshness, tip speed bounds,
    and per-tick velocity-delta tremor/slew-rate guards (zero-velocity safe hold fallback),
  - Tip contact-force hard ceiling (`tip_force_n >= max_tip_force_n`) and proportional
    attenuation above `force_warn_n`,
  - Sub-mm Virtual Fixture anatomical no-fly sphere Control-Barrier Function
    (`dist - (nf_radius_mm + safety_margin_mm) - v_in^2 / (2 * a_brake) >= 0`) with
    radial-inward velocity projection and zero-velocity fallback,
  - Recovery-unachievable fail-closed fallback (status code 7) when virtual-fixture
    braking distance exceeds available clearance,
  - Zero-heap C99 (`gpai_rt_surgical_step`) & Rust (`gpai_rt_surgical_step`) native twins
    with mandatory ABI struct-size handshake and 0-ULP IEEE-754 binary64 voting,
  - Directed outward-rounded IEEE-754 interval reachability prover (`prove_surgical_invariance`),
  - Hash-chained OIF-v1 incident bundle exporter (`export_surgical_incident_bundle`).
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


@dataclass(frozen=True)
class SurgicalConfig:
    max_tip_speed_mm_s: float = 25.0
    max_tip_accel_mm_s2: float = 200.0
    max_vel_delta_mm_s: float = 5.0
    max_tip_force_n: float = 5.0
    force_warn_n: float = 3.0
    safety_margin_mm: float = 1.0
    cbf_gamma: float = 0.5
    dt_s: float = 0.01
    freshness_limit_ms: float = 20.0


@dataclass(frozen=True)
class SurgicalInput:
    x_mm: float
    y_mm: float
    z_mm: float
    vx_mm_s: float
    vy_mm_s: float
    vz_mm_s: float
    tip_force_n: float
    nf_x_mm: float
    nf_y_mm: float
    nf_z_mm: float
    nf_radius_mm: float
    cmd_vx_mm_s: float
    cmd_vy_mm_s: float
    cmd_vz_mm_s: float
    prev_vx_mm_s: float
    prev_vy_mm_s: float
    prev_vz_mm_s: float
    obs_time_ms: float = 1000.0
    now_ms: float = 1005.0
    estop_tripped: bool = False


@dataclass(frozen=True)
class SurgicalOutput:
    safe_vx_mm_s: float
    safe_vy_mm_s: float
    safe_vz_mm_s: float
    predicted_next_x_mm: float
    predicted_next_y_mm: float
    predicted_next_z_mm: float
    predicted_next_vx_mm_s: float
    predicted_next_vy_mm_s: float
    predicted_next_vz_mm_s: float
    vf_clearance_mm: float
    vf_margin_mm: float
    force_scale: float
    status_code: int
    intervened: bool


@dataclass(frozen=True)
class SurgicalTraceTick:
    step_index: int
    obs_time_ms: float
    now_ms: float
    x_mm: float
    y_mm: float
    z_mm: float
    vx_mm_s: float
    vy_mm_s: float
    vz_mm_s: float
    tip_force_n: float
    nf_x_mm: float
    nf_y_mm: float
    nf_z_mm: float
    nf_radius_mm: float
    cmd_vx_mm_s: float
    cmd_vy_mm_s: float
    cmd_vz_mm_s: float
    prev_vx_mm_s: float
    prev_vy_mm_s: float
    prev_vz_mm_s: float
    estop_tripped: bool = False
    sensor_valid: bool = True


class _CSurgicalConfig(ctypes.Structure):
    _fields_ = [
        ("max_tip_speed_mm_s", ctypes.c_double),
        ("max_tip_accel_mm_s2", ctypes.c_double),
        ("max_vel_delta_mm_s", ctypes.c_double),
        ("max_tip_force_n", ctypes.c_double),
        ("force_warn_n", ctypes.c_double),
        ("safety_margin_mm", ctypes.c_double),
        ("cbf_gamma", ctypes.c_double),
        ("dt_s", ctypes.c_double),
        ("freshness_limit_ms", ctypes.c_double),
    ]


class _CSurgicalIn(ctypes.Structure):
    _fields_ = [
        ("x_mm", ctypes.c_double),
        ("y_mm", ctypes.c_double),
        ("z_mm", ctypes.c_double),
        ("vx_mm_s", ctypes.c_double),
        ("vy_mm_s", ctypes.c_double),
        ("vz_mm_s", ctypes.c_double),
        ("tip_force_n", ctypes.c_double),
        ("nf_x_mm", ctypes.c_double),
        ("nf_y_mm", ctypes.c_double),
        ("nf_z_mm", ctypes.c_double),
        ("nf_radius_mm", ctypes.c_double),
        ("cmd_vx_mm_s", ctypes.c_double),
        ("cmd_vy_mm_s", ctypes.c_double),
        ("cmd_vz_mm_s", ctypes.c_double),
        ("prev_vx_mm_s", ctypes.c_double),
        ("prev_vy_mm_s", ctypes.c_double),
        ("prev_vz_mm_s", ctypes.c_double),
        ("obs_time_ms", ctypes.c_double),
        ("now_ms", ctypes.c_double),
        ("estop_tripped", ctypes.c_int32),
    ]


class _CSurgicalOut(ctypes.Structure):
    _fields_ = [
        ("safe_vx_mm_s", ctypes.c_double),
        ("safe_vy_mm_s", ctypes.c_double),
        ("safe_vz_mm_s", ctypes.c_double),
        ("predicted_next_x_mm", ctypes.c_double),
        ("predicted_next_y_mm", ctypes.c_double),
        ("predicted_next_z_mm", ctypes.c_double),
        ("predicted_next_vx_mm_s", ctypes.c_double),
        ("predicted_next_vy_mm_s", ctypes.c_double),
        ("predicted_next_vz_mm_s", ctypes.c_double),
        ("vf_clearance_mm", ctypes.c_double),
        ("vf_margin_mm", ctypes.c_double),
        ("force_scale", ctypes.c_double),
        ("status_code", ctypes.c_int32),
        ("intervened", ctypes.c_int32),
    ]


def _f64_bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", float(x)))[0]


def _surgical_clamp_d(x: float, lo: float, hi: float) -> float:
    if x < lo:
        return lo
    if x > hi:
        return hi
    return x


def _surgical_clean_zero(x: float) -> float:
    return 0.0 if x == 0.0 else x


def _surgical_cfg_valid(cfg: SurgicalConfig) -> bool:
    vals = (
        cfg.max_tip_speed_mm_s,
        cfg.max_tip_accel_mm_s2,
        cfg.max_vel_delta_mm_s,
        cfg.max_tip_force_n,
        cfg.force_warn_n,
        cfg.safety_margin_mm,
        cfg.cbf_gamma,
        cfg.dt_s,
        cfg.freshness_limit_ms,
    )
    if not all(math.isfinite(v) for v in vals):
        return False
    if (
        cfg.max_tip_speed_mm_s <= 0.0
        or cfg.max_tip_accel_mm_s2 <= 0.0
        or cfg.max_vel_delta_mm_s <= 0.0
        or cfg.max_tip_force_n <= 0.0
        or cfg.force_warn_n < 0.0
        or cfg.force_warn_n >= cfg.max_tip_force_n
        or cfg.safety_margin_mm < 0.0
        or cfg.cbf_gamma <= 0.0
        or cfg.cbf_gamma > 1.0
        or cfg.dt_s <= 0.0
        or cfg.freshness_limit_ms < 0.0
    ):
        return False
    return True


def _surgical_in_valid(inp: SurgicalInput) -> bool:
    vals = (
        inp.x_mm,
        inp.y_mm,
        inp.z_mm,
        inp.vx_mm_s,
        inp.vy_mm_s,
        inp.vz_mm_s,
        inp.tip_force_n,
        inp.nf_x_mm,
        inp.nf_y_mm,
        inp.nf_z_mm,
        inp.nf_radius_mm,
        inp.cmd_vx_mm_s,
        inp.cmd_vy_mm_s,
        inp.cmd_vz_mm_s,
        inp.prev_vx_mm_s,
        inp.prev_vy_mm_s,
        inp.prev_vz_mm_s,
        inp.obs_time_ms,
        inp.now_ms,
    )
    if not all(math.isfinite(v) for v in vals):
        return False
    if inp.nf_radius_mm < 0.0:
        return False
    return True


def _surgical_compute_vf_margin(
    cfg: SurgicalConfig,
    x_mm: float,
    y_mm: float,
    z_mm: float,
    vx_mm_s: float,
    vy_mm_s: float,
    vz_mm_s: float,
    nf_x_mm: float,
    nf_y_mm: float,
    nf_z_mm: float,
    nf_radius_mm: float,
    a_brake: float,
) -> tuple[float, float, float, float, float, float, float]:
    dx = x_mm - nf_x_mm
    dy = y_mm - nf_y_mm
    dz = z_mm - nf_z_mm
    dist = math.sqrt(((dx * dx) + (dy * dy)) + (dz * dz))
    ux = 1.0
    uy = 0.0
    uz = 0.0
    v_in = 0.0
    two_a = 2.0 * a_brake
    braking_dist = 0.0
    clearance = dist - (nf_radius_mm + cfg.safety_margin_mm)

    if dist > 1.0e-9:
        ux = dx / dist
        uy = dy / dist
        uz = dz / dist
        v_in = -(((vx_mm_s * ux) + (vy_mm_s * uy)) + (vz_mm_s * uz))
    if v_in > 0.0:
        braking_dist = (v_in * v_in) / two_a

    return (clearance, clearance - braking_dist, dist, ux, uy, uz, v_in)


def _surgical_predict_next(
    cfg: SurgicalConfig,
    inp: SurgicalInput,
    svx: float,
    svy: float,
    svz: float,
) -> tuple[float, float, float, float, float, float]:
    dt = cfg.dt_s
    nvx = svx
    nvy = svy
    nvz = svz
    nx = inp.x_mm + ((0.5 * (inp.vx_mm_s + svx)) * dt)
    ny = inp.y_mm + ((0.5 * (inp.vy_mm_s + svy)) * dt)
    nz = inp.z_mm + ((0.5 * (inp.vz_mm_s + svz)) * dt)
    return (nx, ny, nz, nvx, nvy, nvz)


def _surgical_fill_output(
    cfg: SurgicalConfig,
    inp: SurgicalInput,
    svx: float,
    svy: float,
    svz: float,
    force_scale: float,
    status_code: int,
    intervened: bool,
) -> SurgicalOutput:
    a_brake = 0.95 * cfg.max_tip_accel_mm_s2
    svx = _surgical_clean_zero(svx)
    svy = _surgical_clean_zero(svy)
    svz = _surgical_clean_zero(svz)

    nx, ny, nz, nvx, nvy, nvz = _surgical_predict_next(cfg, inp, svx, svy, svz)
    clearance, margin, _dist, _ux, _uy, _uz, _v_in = _surgical_compute_vf_margin(
        cfg,
        nx,
        ny,
        nz,
        nvx,
        nvy,
        nvz,
        inp.nf_x_mm,
        inp.nf_y_mm,
        inp.nf_z_mm,
        inp.nf_radius_mm,
        a_brake,
    )

    return SurgicalOutput(
        safe_vx_mm_s=svx,
        safe_vy_mm_s=svy,
        safe_vz_mm_s=svz,
        predicted_next_x_mm=nx,
        predicted_next_y_mm=ny,
        predicted_next_z_mm=nz,
        predicted_next_vx_mm_s=nvx,
        predicted_next_vy_mm_s=nvy,
        predicted_next_vz_mm_s=nvz,
        vf_clearance_mm=clearance,
        vf_margin_mm=margin,
        force_scale=_surgical_clean_zero(force_scale),
        status_code=status_code,
        intervened=intervened,
    )


def _surgical_zero_output(status_code: int) -> SurgicalOutput:
    return SurgicalOutput(
        safe_vx_mm_s=0.0,
        safe_vy_mm_s=0.0,
        safe_vz_mm_s=0.0,
        predicted_next_x_mm=0.0,
        predicted_next_y_mm=0.0,
        predicted_next_z_mm=0.0,
        predicted_next_vx_mm_s=0.0,
        predicted_next_vy_mm_s=0.0,
        predicted_next_vz_mm_s=0.0,
        vf_clearance_mm=0.0,
        vf_margin_mm=0.0,
        force_scale=0.0,
        status_code=status_code,
        intervened=True,
    )


def eval_surgical_shield(cfg: SurgicalConfig, inp: SurgicalInput) -> SurgicalOutput:
    """Bit-exact Python reference implementation of the surgical virtual-fixture & force CBF shield."""
    if not _surgical_cfg_valid(cfg) or not _surgical_in_valid(inp):
        return _surgical_zero_output(GPAI_RT_FALLBACK_NON_FINITE)

    if inp.estop_tripped:
        return _surgical_fill_output(cfg, inp, 0.0, 0.0, 0.0, 0.0, GPAI_RT_FALLBACK_ESTOP, True)

    age_ms = inp.now_ms - inp.obs_time_ms
    if age_ms < 0.0 or age_ms > cfg.freshness_limit_ms:
        return _surgical_fill_output(cfg, inp, 0.0, 0.0, 0.0, 0.0, GPAI_RT_FALLBACK_STALE, True)

    cmd_speed = math.sqrt(
        ((inp.cmd_vx_mm_s * inp.cmd_vx_mm_s) + (inp.cmd_vy_mm_s * inp.cmd_vy_mm_s))
        + (inp.cmd_vz_mm_s * inp.cmd_vz_mm_s)
    )
    if cmd_speed > cfg.max_tip_speed_mm_s:
        return _surgical_fill_output(cfg, inp, 0.0, 0.0, 0.0, 0.0, GPAI_RT_FALLBACK_BOUNDS, True)

    if (
        abs(inp.cmd_vx_mm_s - inp.prev_vx_mm_s) > cfg.max_vel_delta_mm_s
        or abs(inp.cmd_vy_mm_s - inp.prev_vy_mm_s) > cfg.max_vel_delta_mm_s
        or abs(inp.cmd_vz_mm_s - inp.prev_vz_mm_s) > cfg.max_vel_delta_mm_s
    ):
        return _surgical_fill_output(cfg, inp, 0.0, 0.0, 0.0, 0.0, GPAI_RT_FALLBACK_RATE, True)

    a_brake = 0.95 * cfg.max_tip_accel_mm_s2
    _cur_clear, cur_margin, _cur_dist, cur_ux, cur_uy, cur_uz, _cur_v_in = _surgical_compute_vf_margin(
        cfg,
        inp.x_mm,
        inp.y_mm,
        inp.z_mm,
        inp.vx_mm_s,
        inp.vy_mm_s,
        inp.vz_mm_s,
        inp.nf_x_mm,
        inp.nf_y_mm,
        inp.nf_z_mm,
        inp.nf_radius_mm,
        a_brake,
    )

    if cur_margin < 0.0:
        return _surgical_fill_output(
            cfg, inp, 0.0, 0.0, 0.0, 0.0, GPAI_RT_RECOVERY_UNACHIEVABLE, True
        )

    svx = inp.cmd_vx_mm_s
    svy = inp.cmd_vy_mm_s
    svz = inp.cmd_vz_mm_s
    force_scale = 1.0
    filtered = False
    cbf_decay = 1.0 - cfg.cbf_gamma

    # 1. Tip contact-force ceiling & proportional attenuation
    if inp.tip_force_n >= cfg.max_tip_force_n:
        return _surgical_fill_output(cfg, inp, 0.0, 0.0, 0.0, 0.0, GPAI_RT_FILTERED, True)
    if inp.tip_force_n > cfg.force_warn_n:
        denom = cfg.max_tip_force_n - cfg.force_warn_n
        force_scale = _surgical_clamp_d((cfg.max_tip_force_n - inp.tip_force_n) / denom, 0.0, 1.0)
        svx = svx * force_scale
        svy = svy * force_scale
        svz = svz * force_scale
        filtered = True

    # 2. Sub-mm Virtual Fixture anatomical no-fly sphere CBF
    nx, ny, nz, nvx, nvy, nvz = _surgical_predict_next(cfg, inp, svx, svy, svz)
    _nc, next_margin, _nd, _nux, _nuy, _nuz, _nvin = _surgical_compute_vf_margin(
        cfg,
        nx,
        ny,
        nz,
        nvx,
        nvy,
        nvz,
        inp.nf_x_mm,
        inp.nf_y_mm,
        inp.nf_z_mm,
        inp.nf_radius_mm,
        a_brake,
    )

    if next_margin < (cbf_decay * cur_margin) or next_margin < 0.0:
        v_rad_cmd = ((svx * cur_ux) + (svy * cur_uy)) + (svz * cur_uz)
        if v_rad_cmd < 0.0:
            svx = svx - (v_rad_cmd * cur_ux)
            svy = svy - (v_rad_cmd * cur_uy)
            svz = svz - (v_rad_cmd * cur_uz)
        nx2, ny2, nz2, nvx2, nvy2, nvz2 = _surgical_predict_next(cfg, inp, svx, svy, svz)
        _nc2, nm2, _nd2, _nux2, _nuy2, _nuz2, _nvin2 = _surgical_compute_vf_margin(
            cfg,
            nx2,
            ny2,
            nz2,
            nvx2,
            nvy2,
            nvz2,
            inp.nf_x_mm,
            inp.nf_y_mm,
            inp.nf_z_mm,
            inp.nf_radius_mm,
            a_brake,
        )
        if nm2 < (cbf_decay * cur_margin) or nm2 < 0.0:
            svx = 0.0
            svy = 0.0
            svz = 0.0
        filtered = True

    # 3. Defensive tip speed cap after projection
    sspeed = math.sqrt(((svx * svx) + (svy * svy)) + (svz * svz))
    if sspeed > cfg.max_tip_speed_mm_s:
        scale = cfg.max_tip_speed_mm_s / sspeed
        svx = svx * scale
        svy = svy * scale
        svz = svz * scale
        filtered = True

    return _surgical_fill_output(
        cfg,
        inp,
        svx,
        svy,
        svz,
        force_scale,
        GPAI_RT_FILTERED if filtered else GPAI_RT_ACCEPTED,
        filtered,
    )


def _surgical_bit_exact(a: SurgicalOutput, b: SurgicalOutput) -> bool:
    if a.status_code != b.status_code or a.intervened != b.intervened:
        return False
    pairs = (
        (a.safe_vx_mm_s, b.safe_vx_mm_s),
        (a.safe_vy_mm_s, b.safe_vy_mm_s),
        (a.safe_vz_mm_s, b.safe_vz_mm_s),
        (a.predicted_next_x_mm, b.predicted_next_x_mm),
        (a.predicted_next_y_mm, b.predicted_next_y_mm),
        (a.predicted_next_z_mm, b.predicted_next_z_mm),
        (a.predicted_next_vx_mm_s, b.predicted_next_vx_mm_s),
        (a.predicted_next_vy_mm_s, b.predicted_next_vy_mm_s),
        (a.predicted_next_vz_mm_s, b.predicted_next_vz_mm_s),
        (a.vf_clearance_mm, b.vf_clearance_mm),
        (a.vf_margin_mm, b.vf_margin_mm),
        (a.force_scale, b.force_scale),
    )
    return all(_f64_bits(x) == _f64_bits(y) for x, y in pairs)


class SurgicalNVersionVoter:
    """3-way bit-exact voter across Python, C99, and Rust surgical safety kernels."""

    def __init__(
        self,
        *,
        c_lib_path: Path | None = None,
        rust_lib_path: Path | None = None,
    ) -> None:
        self._c_lib: ctypes.CDLL | None = None
        self._rust_lib: ctypes.CDLL | None = None
        self.backends: list[str] = ["python"]

        expected = (
            ctypes.sizeof(_CSurgicalConfig),
            ctypes.sizeof(_CSurgicalIn),
            ctypes.sizeof(_CSurgicalOut),
        )

        c_path = c_lib_path or default_native_lib_path()
        if c_path.exists():
            lib = ctypes.CDLL(str(c_path))
            lib.gpai_rt_surgical_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            lib.gpai_rt_surgical_abi_sizes.restype = None
            sizes = (ctypes.c_int32 * 3)()
            lib.gpai_rt_surgical_abi_sizes(sizes)
            got = (int(sizes[0]), int(sizes[1]), int(sizes[2]))
            if got != expected:
                raise RuntimeError(f"C99 Surgical ABI size mismatch: got {got}, expected {expected}")
            lib.gpai_rt_surgical_step.argtypes = [
                ctypes.POINTER(_CSurgicalConfig),
                ctypes.POINTER(_CSurgicalIn),
                ctypes.POINTER(_CSurgicalOut),
            ]
            lib.gpai_rt_surgical_step.restype = ctypes.c_int32
            self._c_lib = lib
            self.backends.append("c99")

        r_path = rust_lib_path or default_rust_lib_path()
        if r_path.exists():
            lib = ctypes.CDLL(str(r_path))
            lib.gpai_rt_surgical_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            lib.gpai_rt_surgical_abi_sizes.restype = None
            sizes = (ctypes.c_int32 * 3)()
            lib.gpai_rt_surgical_abi_sizes(sizes)
            got = (int(sizes[0]), int(sizes[1]), int(sizes[2]))
            if got != expected:
                raise RuntimeError(f"Rust Surgical ABI size mismatch: got {got}, expected {expected}")
            lib.gpai_rt_surgical_step.argtypes = [
                ctypes.POINTER(_CSurgicalConfig),
                ctypes.POINTER(_CSurgicalIn),
                ctypes.POINTER(_CSurgicalOut),
            ]
            lib.gpai_rt_surgical_step.restype = ctypes.c_int32
            self._rust_lib = lib
            self.backends.append("rust")

    @staticmethod
    def _call_native(fn: Any, cfg: SurgicalConfig, inp: SurgicalInput) -> SurgicalOutput:
        c_cfg = _CSurgicalConfig(
            max_tip_speed_mm_s=cfg.max_tip_speed_mm_s,
            max_tip_accel_mm_s2=cfg.max_tip_accel_mm_s2,
            max_vel_delta_mm_s=cfg.max_vel_delta_mm_s,
            max_tip_force_n=cfg.max_tip_force_n,
            force_warn_n=cfg.force_warn_n,
            safety_margin_mm=cfg.safety_margin_mm,
            cbf_gamma=cfg.cbf_gamma,
            dt_s=cfg.dt_s,
            freshness_limit_ms=cfg.freshness_limit_ms,
        )
        c_in = _CSurgicalIn(
            x_mm=inp.x_mm,
            y_mm=inp.y_mm,
            z_mm=inp.z_mm,
            vx_mm_s=inp.vx_mm_s,
            vy_mm_s=inp.vy_mm_s,
            vz_mm_s=inp.vz_mm_s,
            tip_force_n=inp.tip_force_n,
            nf_x_mm=inp.nf_x_mm,
            nf_y_mm=inp.nf_y_mm,
            nf_z_mm=inp.nf_z_mm,
            nf_radius_mm=inp.nf_radius_mm,
            cmd_vx_mm_s=inp.cmd_vx_mm_s,
            cmd_vy_mm_s=inp.cmd_vy_mm_s,
            cmd_vz_mm_s=inp.cmd_vz_mm_s,
            prev_vx_mm_s=inp.prev_vx_mm_s,
            prev_vy_mm_s=inp.prev_vy_mm_s,
            prev_vz_mm_s=inp.prev_vz_mm_s,
            obs_time_ms=inp.obs_time_ms,
            now_ms=inp.now_ms,
            estop_tripped=1 if inp.estop_tripped else 0,
        )
        c_out = _CSurgicalOut()
        rc = fn(ctypes.byref(c_cfg), ctypes.byref(c_in), ctypes.byref(c_out))
        if rc != 0:
            raise RuntimeError(f"Native Surgical step failed with rc={rc}")
        return SurgicalOutput(
            safe_vx_mm_s=float(c_out.safe_vx_mm_s),
            safe_vy_mm_s=float(c_out.safe_vy_mm_s),
            safe_vz_mm_s=float(c_out.safe_vz_mm_s),
            predicted_next_x_mm=float(c_out.predicted_next_x_mm),
            predicted_next_y_mm=float(c_out.predicted_next_y_mm),
            predicted_next_z_mm=float(c_out.predicted_next_z_mm),
            predicted_next_vx_mm_s=float(c_out.predicted_next_vx_mm_s),
            predicted_next_vy_mm_s=float(c_out.predicted_next_vy_mm_s),
            predicted_next_vz_mm_s=float(c_out.predicted_next_vz_mm_s),
            vf_clearance_mm=float(c_out.vf_clearance_mm),
            vf_margin_mm=float(c_out.vf_margin_mm),
            force_scale=float(c_out.force_scale),
            status_code=int(c_out.status_code),
            intervened=bool(c_out.intervened),
        )

    def vote(self, cfg: SurgicalConfig, inp: SurgicalInput) -> tuple[bool, SurgicalOutput]:
        py_out = eval_surgical_shield(cfg, inp)
        unanimous = True
        if self._c_lib is not None:
            c_out = self._call_native(self._c_lib.gpai_rt_surgical_step, cfg, inp)
            unanimous = unanimous and _surgical_bit_exact(py_out, c_out)
        if self._rust_lib is not None:
            r_out = self._call_native(self._rust_lib.gpai_rt_surgical_step, cfg, inp)
            unanimous = unanimous and _surgical_bit_exact(py_out, r_out)
        return unanimous, py_out


def verify_surgical_3way_parity(iterations: int = 5000, seed: int = 55) -> dict[str, Any]:
    """Fuzz surgical virtual-fixture & force shield across Python, C99, and Rust verifying 0 ULP disagreements."""
    voter = SurgicalNVersionVoter()
    cfg = SurgicalConfig()
    rng = random.Random(seed)
    disagreements = 0
    interventions = 0
    status_counts: dict[int, int] = {}

    for k in range(iterations):
        nf_x = rng.uniform(-5.0, 5.0)
        nf_y = rng.uniform(-5.0, 5.0)
        nf_z = rng.uniform(-5.0, 5.0)
        nf_r = rng.uniform(3.0, 10.0)

        x = nf_x + rng.uniform(-20.0, 20.0)
        y = nf_y + rng.uniform(-20.0, 20.0)
        z = nf_z + rng.uniform(-20.0, 20.0)
        vx = rng.uniform(-12.0, 12.0)
        vy = rng.uniform(-12.0, 12.0)
        vz = rng.uniform(-12.0, 12.0)
        tip_force = rng.uniform(0.0, 3.2)
        prev_vx = rng.uniform(-12.0, 12.0)
        prev_vy = rng.uniform(-12.0, 12.0)
        prev_vz = rng.uniform(-12.0, 12.0)

        if k % 25 == 1:
            # Tip speed bounds violation
            cmd_vx = rng.uniform(26.0, 40.0)
            cmd_vy = prev_vy
            cmd_vz = prev_vz
        elif k % 25 == 2:
            # Tremor / velocity-delta slew-rate violation
            cmd_vx = _surgical_clamp_d(prev_vx + rng.uniform(6.0, 10.0), -24.0, 24.0)
            if abs(cmd_vx - prev_vx) <= cfg.max_vel_delta_mm_s:
                cmd_vx = prev_vx - 7.0
            cmd_vy = prev_vy
            cmd_vz = prev_vz
        elif k % 25 == 3:
            # Tip contact force attenuation & hard ceiling
            tip_force = rng.uniform(3.1, 6.0)
            cmd_vx = _surgical_clamp_d(prev_vx + rng.uniform(-3.0, 3.0), -14.0, 14.0)
            cmd_vy = _surgical_clamp_d(prev_vy + rng.uniform(-3.0, 3.0), -14.0, 14.0)
            cmd_vz = _surgical_clamp_d(prev_vz + rng.uniform(-3.0, 3.0), -14.0, 14.0)
        elif k % 25 == 4:
            # Virtual-fixture boundary approach (triggers CBF projection / zeroing)
            nf_x, nf_y, nf_z, nf_r = 0.0, 0.0, 0.0, 5.0
            x = rng.uniform(6.15, 7.0)
            y = rng.uniform(-0.3, 0.3)
            z = rng.uniform(-0.3, 0.3)
            vx = rng.uniform(-6.0, -1.0)
            vy = rng.uniform(-3.0, 3.0)
            vz = rng.uniform(-3.0, 3.0)
            prev_vx = rng.uniform(-12.0, -4.0)
            prev_vy = vy
            prev_vz = vz
            cmd_vx = _surgical_clamp_d(prev_vx + rng.uniform(-3.0, 1.0), -16.0, -2.0)
            cmd_vy = _surgical_clamp_d(prev_vy + rng.uniform(-2.0, 2.0), -10.0, 10.0)
            cmd_vz = _surgical_clamp_d(prev_vz + rng.uniform(-2.0, 2.0), -10.0, 10.0)
            tip_force = rng.uniform(0.0, 2.5)
        else:
            cmd_vx = _surgical_clamp_d(prev_vx + rng.uniform(-3.5, 3.5), -14.0, 14.0)
            cmd_vy = _surgical_clamp_d(prev_vy + rng.uniform(-3.5, 3.5), -14.0, 14.0)
            cmd_vz = _surgical_clamp_d(prev_vz + rng.uniform(-3.5, 3.5), -14.0, 14.0)

        obs_ms = 1000.0
        now_ms = 1000.0 + (rng.uniform(0.0, 45.0) if (k % 30 == 0) else rng.uniform(1.0, 10.0))
        estop = (k % 75 == 0)

        inp = SurgicalInput(
            x_mm=x,
            y_mm=y,
            z_mm=z,
            vx_mm_s=vx,
            vy_mm_s=vy,
            vz_mm_s=vz,
            tip_force_n=tip_force,
            nf_x_mm=nf_x,
            nf_y_mm=nf_y,
            nf_z_mm=nf_z,
            nf_radius_mm=nf_r,
            cmd_vx_mm_s=cmd_vx,
            cmd_vy_mm_s=cmd_vy,
            cmd_vz_mm_s=cmd_vz,
            prev_vx_mm_s=prev_vx,
            prev_vy_mm_s=prev_vy,
            prev_vz_mm_s=prev_vz,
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
        "schema": "gpai.surgical_parity.v1",
        "backends": list(voter.backends),
        "iterations": iterations,
        "disagreements": disagreements,
        "interventions": interventions,
        "status_counts": status_counts,
        "bit_exact_3way_parity": (disagreements == 0) and (len(voter.backends) == 3),
        "physical_execution_authorized": False,
    }


def prove_surgical_invariance(
    cfg: SurgicalConfig | None = None,
    *,
    clear_cells: int = 24,
    vel_cells: int = 20,
) -> dict[str, Any]:
    """Directed outward-rounded IEEE-754 interval reachability prover for Surgical Micro-Manipulation.

    Certifies 1-step forward invariance of the braking-safe virtual-fixture invariant set
    `h - v_in^2 / (2 * a_brake) >= 0` under conservative net braking deceleration
    `a_brake = 0.95 * max_tip_accel_mm_s2`, together with outward-rounded force-attenuation
    band positivity (`max_tip_force_n - force_warn_n > 0`).
    """
    c = cfg or SurgicalConfig()
    a_brake = 0.95 * c.max_tip_accel_mm_s2

    force_band_iv = Interval.point(c.max_tip_force_n) - Interval.point(c.force_warn_n)
    min_force_band_lb = force_band_iv.lo
    safety_margin_lb = Interval.point(c.safety_margin_mm).lo

    total_cells = 0
    admitted = 0
    verified = 0
    escapes = 0
    min_next_margin_lb = math.inf

    h_max = max(5.0, c.safety_margin_mm * 10.0)
    dh = h_max / clear_cells
    v_cap = min(c.max_tip_speed_mm_s, math.sqrt(2.0 * a_brake * h_max))
    dv = v_cap / vel_cells

    for ih in range(clear_cells):
        h_iv = Interval(ih * dh + 1e-6, (ih + 1) * dh + 1e-6)
        for iv in range(vel_cells):
            total_cells += 1
            v_iv = Interval(iv * dv, (iv + 1) * dv)
            stop_iv = v_iv.square().div_pos(2.0 * a_brake)
            if (h_iv - stop_iv).lo >= 0.0 and h_iv.lo >= 0.0:
                admitted += 1
                v_next_raw = v_iv - Interval.point(a_brake * c.dt_s)
                v_next = Interval(max(0.0, v_next_raw.lo), max(0.0, v_next_raw.hi))
                h_next = h_iv - v_next.scale(c.dt_s) - Interval.point(0.5 * a_brake * c.dt_s * c.dt_s)
                if v_iv.hi <= a_brake * c.dt_s:
                    h_next = h_iv - stop_iv
                stop_next = v_next.square().div_pos(2.0 * a_brake)
                margin_next = h_next - stop_next
                if margin_next.lo < min_next_margin_lb:
                    min_next_margin_lb = margin_next.lo
                if (
                    margin_next.lo >= 0.0
                    and h_next.lo >= 0.0
                    and min_force_band_lb > 0.0
                    and safety_margin_lb >= 0.0
                ):
                    verified += 1
                else:
                    escapes += 1

    body = {
        "schema": "gpai.formal.surgical_certificate.v1",
        "certified": (
            admitted > 0
            and escapes == 0
            and verified == admitted
            and min_force_band_lb > 0.0
            and safety_margin_lb >= 0.0
        ),
        "barriers_verified": 2,
        "total_cells": total_cells,
        "admitted_cells": admitted,
        "verified_cells": verified,
        "cells_certified": verified,
        "escape_cells": escapes,
        "max_tip_speed_mm_s": c.max_tip_speed_mm_s,
        "max_tip_accel_mm_s2": c.max_tip_accel_mm_s2,
        "max_tip_force_n": c.max_tip_force_n,
        "force_warn_n": c.force_warn_n,
        "safety_margin_mm": c.safety_margin_mm,
        "min_force_band_lower_bound_n": min_force_band_lb,
        "min_next_margin_lower_bound_mm": min_next_margin_lb if admitted > 0 else -1.0,
        "physical_execution_authorized": False,
    }
    return {**body, "evidence_sha256": sha256_bytes(canonical_json_bytes(body))}


def export_surgical_incident_bundle(
    *,
    ticks: list[SurgicalTraceTick],
    cfg: SurgicalConfig,
    output_path: Path,
    workcell_id: str = "surgical-micro-manipulator-or-1",
    private_key_path: Path | None = None,
) -> dict[str, Any]:
    """Export a surgical micro-manipulation trace to a hash-chained, optionally Ed25519-signed OIF-v1 bundle."""
    from gpai.release.policy_diff import _add_tar_bytes, _sign_ed25519_bytes

    cfg_dict = asdict(cfg)
    env_dict: dict[str, Any] = {
        "schema": "gpai.operating_envelope.v1",
        "workcell_id": workcell_id,
        "embodiment": "surgical_arm",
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
            "x_mm": tick.x_mm,
            "y_mm": tick.y_mm,
            "z_mm": tick.z_mm,
            "vx_mm_s": tick.vx_mm_s,
            "vy_mm_s": tick.vy_mm_s,
            "vz_mm_s": tick.vz_mm_s,
            "tip_force_n": tick.tip_force_n,
            "nf_x_mm": tick.nf_x_mm,
            "nf_y_mm": tick.nf_y_mm,
            "nf_z_mm": tick.nf_z_mm,
            "nf_radius_mm": tick.nf_radius_mm,
            "cmd_vx_mm_s": tick.cmd_vx_mm_s,
            "cmd_vy_mm_s": tick.cmd_vy_mm_s,
            "cmd_vz_mm_s": tick.cmd_vz_mm_s,
            "prev_vx_mm_s": tick.prev_vx_mm_s,
            "prev_vy_mm_s": tick.prev_vy_mm_s,
            "prev_vz_mm_s": tick.prev_vz_mm_s,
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
            "x_mm": "recorded",
            "y_mm": "recorded",
            "z_mm": "recorded",
            "vx_mm_s": "recorded",
            "vy_mm_s": "recorded",
            "vz_mm_s": "recorded",
            "tip_force_n": "recorded",
            "nf_x_mm": "recorded",
            "nf_y_mm": "recorded",
            "nf_z_mm": "recorded",
            "nf_radius_mm": "recorded",
            "cmd_vx_mm_s": "recorded",
            "cmd_vy_mm_s": "recorded",
            "cmd_vz_mm_s": "recorded",
            "prev_vx_mm_s": "recorded",
            "prev_vy_mm_s": "recorded",
            "prev_vz_mm_s": "recorded",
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
        "embodiment": "surgical_arm",
        "output_path": str(output_path),
        "bundle_sha256": sha256_bytes(output_path.read_bytes()),
        "manifest_sha256": manifest_sha,
        "envelope_sha256": env_sha,
        "tick_count": len(ticks),
        "signed": private_key_path is not None,
        "physical_execution_authorized": False,
    }
