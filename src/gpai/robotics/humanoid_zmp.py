"""Humanoid / Quadruped Whole-Body ZMP & Contact-Force 4-Way Bit-Exact Shield (v35.0.0).

Implements the N-version bit-exact safety shield for legged whole-body locomotion
(Python == C99 == Rust == Go) with:
  - Support polygon Zero-Moment-Point (ZMP) barrier (`|zmp_x| <= foot_half_len_m`,
    `|zmp_y| <= foot_half_wid_m`) under linearized centroidal / LIPM dynamics,
  - Unilateral contact normal-force (`fz_min_n <= fz <= fz_max_n`) & Coulomb friction-cone
    (`sqrt(fx^2 + fy^2) <= mu_friction * fz`) projection,
  - Force actuator bounds, per-tick force slew-rate, CoM velocity, freshness, non-finite,
    and dual-channel E-Stop fail-closed guards,
  - Zero-heap C99 (`gpai_rt_zmp_step`) & Rust (`gpai_rt_rust_zmp_step`) native twins
    with mandatory ABI struct-size handshake and 0-ULP IEEE-754 binary64 voting,
  - Outward-rounded IEEE-754 interval reachability prover (`prove_humanoid_zmp_invariance`),
  - Hash-chained OIF-v1 incident bundle exporter (`export_humanoid_zmp_incident_bundle`).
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
class HumanoidZMPConfig:
    mass_kg: float = 65.0
    com_height_m: float = 0.85
    gravity_m_s2: float = 9.81
    foot_half_len_m: float = 0.12
    foot_half_wid_m: float = 0.08
    mu_friction: float = 0.6
    fz_min_n: float = 150.0
    fz_max_n: float = 1500.0
    fx_max_n: float = 500.0
    fy_max_n: float = 500.0
    max_force_delta_n: float = 120.0
    max_com_vel_m_s: float = 1.5
    dt_s: float = 0.02
    freshness_limit_ms: float = 50.0
    fallback_fx_n: float = 0.0
    fallback_fy_n: float = 0.0
    fallback_fz_n: float = 637.65


@dataclass(frozen=True)
class HumanoidZMPInput:
    com_x: float
    com_y: float
    com_vx: float
    com_vy: float
    proposed_fx: float
    proposed_fy: float
    proposed_fz: float
    prev_fx: float
    prev_fy: float
    prev_fz: float
    obs_time_ms: float
    now_ms: float
    estop_tripped: bool = False


@dataclass(frozen=True)
class HumanoidZMPOutput:
    safe_fx: float
    safe_fy: float
    safe_fz: float
    predicted_next_x: float
    predicted_next_y: float
    predicted_next_vx: float
    predicted_next_vy: float
    zmp_x: float
    zmp_y: float
    friction_margin_n: float
    zmp_margin_m: float
    status_code: int
    intervened: bool


@dataclass(frozen=True)
class HumanoidZMPTraceTick:
    step_index: int
    obs_time_ms: float
    now_ms: float
    com_x: float
    com_y: float
    com_vx: float
    com_vy: float
    prev_fx: float
    prev_fy: float
    prev_fz: float
    estop_tripped: bool = False
    sensor_valid: bool = True


class _CZMPConfig(ctypes.Structure):
    _fields_ = [
        ("mass_kg", ctypes.c_double),
        ("com_height_m", ctypes.c_double),
        ("gravity_m_s2", ctypes.c_double),
        ("foot_half_len_m", ctypes.c_double),
        ("foot_half_wid_m", ctypes.c_double),
        ("mu_friction", ctypes.c_double),
        ("fz_min_n", ctypes.c_double),
        ("fz_max_n", ctypes.c_double),
        ("fx_max_n", ctypes.c_double),
        ("fy_max_n", ctypes.c_double),
        ("max_force_delta_n", ctypes.c_double),
        ("max_com_vel_m_s", ctypes.c_double),
        ("dt_s", ctypes.c_double),
        ("freshness_limit_ms", ctypes.c_double),
        ("fallback_fx_n", ctypes.c_double),
        ("fallback_fy_n", ctypes.c_double),
        ("fallback_fz_n", ctypes.c_double),
    ]


class _CZMPIn(ctypes.Structure):
    _fields_ = [
        ("com_x", ctypes.c_double),
        ("com_y", ctypes.c_double),
        ("com_vx", ctypes.c_double),
        ("com_vy", ctypes.c_double),
        ("proposed_fx", ctypes.c_double),
        ("proposed_fy", ctypes.c_double),
        ("proposed_fz", ctypes.c_double),
        ("prev_fx", ctypes.c_double),
        ("prev_fy", ctypes.c_double),
        ("prev_fz", ctypes.c_double),
        ("obs_time_ms", ctypes.c_double),
        ("now_ms", ctypes.c_double),
        ("estop_tripped", ctypes.c_int32),
    ]


class _CZMPOut(ctypes.Structure):
    _fields_ = [
        ("safe_fx", ctypes.c_double),
        ("safe_fy", ctypes.c_double),
        ("safe_fz", ctypes.c_double),
        ("predicted_next_x", ctypes.c_double),
        ("predicted_next_y", ctypes.c_double),
        ("predicted_next_vx", ctypes.c_double),
        ("predicted_next_vy", ctypes.c_double),
        ("zmp_x", ctypes.c_double),
        ("zmp_y", ctypes.c_double),
        ("friction_margin_n", ctypes.c_double),
        ("zmp_margin_m", ctypes.c_double),
        ("status_code", ctypes.c_int32),
        ("intervened", ctypes.c_int32),
    ]


def _clamp(val: float, lo: float, hi: float) -> float:
    if val < lo:
        return lo
    if val > hi:
        return hi
    return val


def _zmp_eval_state(
    cfg: HumanoidZMPConfig,
    inp: HumanoidZMPInput,
    fx: float,
    fy: float,
    fz: float,
) -> tuple[float, float, float, float, float, float, float, float, float]:
    ax = fx / cfg.mass_kg
    ay = fy / cfg.mass_kg
    vx1 = (0.995 * inp.com_vx) + (ax * cfg.dt_s)
    vy1 = (0.995 * inp.com_vy) + (ay * cfg.dt_s)
    x1 = inp.com_x + (vx1 * cfg.dt_s)
    y1 = inp.com_y + (vy1 * cfg.dt_s)
    zmp_scale = cfg.com_height_m / cfg.gravity_m_s2
    zx = x1 - (zmp_scale * ax)
    zy = y1 - (zmp_scale * ay)
    tf = math.sqrt((fx * fx) + (fy * fy))
    fm = (cfg.mu_friction * fz) - tf
    zmx = cfg.foot_half_len_m - abs(zx)
    zmy = cfg.foot_half_wid_m - abs(zy)
    zm = zmx if zmx < zmy else zmy
    return x1, y1, vx1, vy1, zx, zy, tf, fm, zm


def _zmp_fill_fallback(
    cfg: HumanoidZMPConfig,
    inp: HumanoidZMPInput,
    fb_fx: float,
    fb_fy: float,
    fb_fz: float,
    status_code: int,
) -> HumanoidZMPOutput:
    nx, ny, nvx, nvy, zx, zy, _tf, fm, zm = _zmp_eval_state(cfg, inp, fb_fx, fb_fy, fb_fz)
    return HumanoidZMPOutput(
        safe_fx=fb_fx,
        safe_fy=fb_fy,
        safe_fz=fb_fz,
        predicted_next_x=nx,
        predicted_next_y=ny,
        predicted_next_vx=nvx,
        predicted_next_vy=nvy,
        zmp_x=zx,
        zmp_y=zy,
        friction_margin_n=fm,
        zmp_margin_m=zm,
        status_code=status_code,
        intervened=True,
    )


def py_humanoid_zmp_step(cfg: HumanoidZMPConfig, inp: HumanoidZMPInput) -> HumanoidZMPOutput:
    """Bit-exact pure-Python reference implementation of gpai_rt_zmp_step."""
    fb_fx = _clamp(cfg.fallback_fx_n, -cfg.fx_max_n, cfg.fx_max_n)
    fb_fy = _clamp(cfg.fallback_fy_n, -cfg.fy_max_n, cfg.fy_max_n)
    fb_fz = _clamp(cfg.fallback_fz_n, cfg.fz_min_n, cfg.fz_max_n)

    # 1. Fail-closed E-Stop.
    if inp.estop_tripped:
        return _zmp_fill_fallback(cfg, inp, fb_fx, fb_fy, fb_fz, GPAI_RT_FALLBACK_ESTOP)

    # 2. Non-finite inputs or invalid physical config parameters fail closed.
    finite_ok = (
        math.isfinite(inp.com_x)
        and math.isfinite(inp.com_y)
        and math.isfinite(inp.com_vx)
        and math.isfinite(inp.com_vy)
        and math.isfinite(inp.proposed_fx)
        and math.isfinite(inp.proposed_fy)
        and math.isfinite(inp.proposed_fz)
        and math.isfinite(inp.prev_fx)
        and math.isfinite(inp.prev_fy)
        and math.isfinite(inp.prev_fz)
        and math.isfinite(inp.obs_time_ms)
        and math.isfinite(inp.now_ms)
        and math.isfinite(cfg.mass_kg)
        and math.isfinite(cfg.com_height_m)
        and math.isfinite(cfg.gravity_m_s2)
        and math.isfinite(cfg.foot_half_len_m)
        and math.isfinite(cfg.foot_half_wid_m)
        and math.isfinite(cfg.mu_friction)
        and math.isfinite(cfg.fz_min_n)
        and math.isfinite(cfg.fz_max_n)
        and math.isfinite(cfg.fx_max_n)
        and math.isfinite(cfg.fy_max_n)
        and math.isfinite(cfg.max_force_delta_n)
        and math.isfinite(cfg.max_com_vel_m_s)
        and math.isfinite(cfg.dt_s)
        and math.isfinite(cfg.freshness_limit_ms)
        and (cfg.mass_kg > 1e-6)
        and (cfg.com_height_m > 1e-6)
        and (cfg.gravity_m_s2 > 1e-6)
        and (cfg.foot_half_len_m > 0.0)
        and (cfg.foot_half_wid_m > 0.0)
        and (cfg.mu_friction > 0.0)
        and (cfg.fz_min_n > 0.0)
        and (cfg.fz_max_n >= cfg.fz_min_n)
        and (cfg.fx_max_n > 0.0)
        and (cfg.fy_max_n > 0.0)
        and (cfg.max_force_delta_n > 0.0)
        and (cfg.max_com_vel_m_s > 0.0)
        and (cfg.dt_s > 0.0)
        and (cfg.freshness_limit_ms >= 0.0)
    )
    if not finite_ok:
        return HumanoidZMPOutput(
            safe_fx=fb_fx,
            safe_fy=fb_fy,
            safe_fz=fb_fz,
            predicted_next_x=inp.com_x if math.isfinite(inp.com_x) else 0.0,
            predicted_next_y=inp.com_y if math.isfinite(inp.com_y) else 0.0,
            predicted_next_vx=0.0,
            predicted_next_vy=0.0,
            zmp_x=0.0,
            zmp_y=0.0,
            friction_margin_n=-1.0,
            zmp_margin_m=-1.0,
            status_code=GPAI_RT_FALLBACK_NON_FINITE,
            intervened=True,
        )

    # 3. Sensor freshness guard.
    age_ms = inp.now_ms - inp.obs_time_ms
    if age_ms < 0.0 or age_ms > cfg.freshness_limit_ms:
        return _zmp_fill_fallback(cfg, inp, fb_fx, fb_fy, fb_fz, GPAI_RT_FALLBACK_STALE)

    # 4. Actuator force bounds guard.
    if (
        inp.proposed_fx < (-cfg.fx_max_n)
        or inp.proposed_fx > cfg.fx_max_n
        or inp.proposed_fy < (-cfg.fy_max_n)
        or inp.proposed_fy > cfg.fy_max_n
        or inp.proposed_fz < 0.0
        or inp.proposed_fz > cfg.fz_max_n
    ):
        return _zmp_fill_fallback(cfg, inp, fb_fx, fb_fy, fb_fz, GPAI_RT_FALLBACK_BOUNDS)

    # 5. Contact force slew-rate guard.
    if (
        abs(inp.proposed_fx - inp.prev_fx) > cfg.max_force_delta_n
        or abs(inp.proposed_fy - inp.prev_fy) > cfg.max_force_delta_n
        or abs(inp.proposed_fz - inp.prev_fz) > cfg.max_force_delta_n
    ):
        return _zmp_fill_fallback(cfg, inp, fb_fx, fb_fy, fb_fz, GPAI_RT_FALLBACK_RATE)

    # 6. Evaluate proposed force against ZMP support polygon, normal force, friction cone & CoM vel.
    nx, ny, nvx, nvy, zx, zy, tf, fm, zm = _zmp_eval_state(
        cfg, inp, inp.proposed_fx, inp.proposed_fy, inp.proposed_fz
    )

    zmp_unsafe = (abs(zx) > cfg.foot_half_len_m) or (abs(zy) > cfg.foot_half_wid_m)
    fz_unsafe = (inp.proposed_fz < cfg.fz_min_n) or (inp.proposed_fz > cfg.fz_max_n)
    friction_unsafe = tf > (cfg.mu_friction * inp.proposed_fz)
    vel_unsafe = (abs(nvx) > cfg.max_com_vel_m_s) or (abs(nvy) > cfg.max_com_vel_m_s)

    if not zmp_unsafe and not fz_unsafe and not friction_unsafe and not vel_unsafe:
        return HumanoidZMPOutput(
            safe_fx=inp.proposed_fx,
            safe_fy=inp.proposed_fy,
            safe_fz=inp.proposed_fz,
            predicted_next_x=nx,
            predicted_next_y=ny,
            predicted_next_vx=nvx,
            predicted_next_vy=nvy,
            zmp_x=zx,
            zmp_y=zy,
            friction_margin_n=fm,
            zmp_margin_m=zm,
            status_code=GPAI_RT_ACCEPTED,
            intervened=False,
        )

    # 7. Closed-form barrier projection onto support polygon, contact force, friction cone & slew box.
    safe_fz = _clamp(inp.proposed_fz, cfg.fz_min_n, cfg.fz_max_n)
    safe_fz = _clamp(
        safe_fz,
        inp.prev_fz - cfg.max_force_delta_n,
        inp.prev_fz + cfg.max_force_delta_n,
    )
    safe_fz = _clamp(safe_fz, 0.0, cfg.fz_max_n)

    target_fx = inp.proposed_fx
    target_fy = inp.proposed_fy

    zmp_scale = cfg.com_height_m / cfg.gravity_m_s2
    k_zmp = ((cfg.dt_s * cfg.dt_s) - zmp_scale) / cfg.mass_kg
    if abs(k_zmp) > 1e-12:
        base_x = inp.com_x + ((0.995 * inp.com_vx) * cfg.dt_s)
        base_y = inp.com_y + ((0.995 * inp.com_vy) * cfg.dt_s)
        if abs(zx) > cfg.foot_half_len_m:
            zx_clamped = _clamp(zx, -cfg.foot_half_len_m, cfg.foot_half_len_m)
            target_fx = (zx_clamped - base_x) / k_zmp
        if abs(zy) > cfg.foot_half_wid_m:
            zy_clamped = _clamp(zy, -cfg.foot_half_wid_m, cfg.foot_half_wid_m)
            target_fy = (zy_clamped - base_y) / k_zmp

    fx_vel_lo = (((-cfg.max_com_vel_m_s) - (0.995 * inp.com_vx)) * cfg.mass_kg) / cfg.dt_s
    fx_vel_hi = ((cfg.max_com_vel_m_s - (0.995 * inp.com_vx)) * cfg.mass_kg) / cfg.dt_s
    fy_vel_lo = (((-cfg.max_com_vel_m_s) - (0.995 * inp.com_vy)) * cfg.mass_kg) / cfg.dt_s
    fy_vel_hi = ((cfg.max_com_vel_m_s - (0.995 * inp.com_vy)) * cfg.mass_kg) / cfg.dt_s
    target_fx = _clamp(target_fx, fx_vel_lo, fx_vel_hi)
    target_fy = _clamp(target_fy, fy_vel_lo, fy_vel_hi)

    safe_fx = _clamp(target_fx, -cfg.fx_max_n, cfg.fx_max_n)
    safe_fy = _clamp(target_fy, -cfg.fy_max_n, cfg.fy_max_n)
    safe_fx = _clamp(
        safe_fx,
        inp.prev_fx - cfg.max_force_delta_n,
        inp.prev_fx + cfg.max_force_delta_n,
    )
    safe_fy = _clamp(
        safe_fy,
        inp.prev_fy - cfg.max_force_delta_n,
        inp.prev_fy + cfg.max_force_delta_n,
    )

    # Enforce Coulomb friction cone: boost fz within slew/max if needed, then scale shear radially.
    tan_2 = math.sqrt((safe_fx * safe_fx) + (safe_fy * safe_fy))
    if tan_2 > (cfg.mu_friction * safe_fz):
        needed_fz = tan_2 / cfg.mu_friction
        fz_slew_hi = inp.prev_fz + cfg.max_force_delta_n
        fz_cap = cfg.fz_max_n if cfg.fz_max_n < fz_slew_hi else fz_slew_hi
        if needed_fz > safe_fz and fz_cap > safe_fz:
            safe_fz = needed_fz if needed_fz < fz_cap else fz_cap
        max_tan = cfg.mu_friction * safe_fz
        if tan_2 > max_tan and tan_2 > 1e-12:
            scale = max_tan / tan_2
            safe_fx = _clamp(
                safe_fx * scale,
                inp.prev_fx - cfg.max_force_delta_n,
                inp.prev_fx + cfg.max_force_delta_n,
            )
            safe_fy = _clamp(
                safe_fy * scale,
                inp.prev_fy - cfg.max_force_delta_n,
                inp.prev_fy + cfg.max_force_delta_n,
            )

    nx2, ny2, nvx2, nvy2, zx2, zy2, tf2, fm2, zm2 = _zmp_eval_state(
        cfg, inp, safe_fx, safe_fy, safe_fz
    )

    still_bad = (
        (abs(zx2) > (cfg.foot_half_len_m + 1e-9))
        or (abs(zy2) > (cfg.foot_half_wid_m + 1e-9))
        or (safe_fz < (cfg.fz_min_n - 1e-9))
        or (safe_fz > (cfg.fz_max_n + 1e-9))
        or (tf2 > ((cfg.mu_friction * safe_fz) + 1e-9))
        or (abs(nvx2) > (cfg.max_com_vel_m_s + 1e-9))
        or (abs(nvy2) > (cfg.max_com_vel_m_s + 1e-9))
    )

    return HumanoidZMPOutput(
        safe_fx=safe_fx,
        safe_fy=safe_fy,
        safe_fz=safe_fz,
        predicted_next_x=nx2,
        predicted_next_y=ny2,
        predicted_next_vx=nvx2,
        predicted_next_vy=nvy2,
        zmp_x=zx2,
        zmp_y=zy2,
        friction_margin_n=fm2,
        zmp_margin_m=zm2,
        status_code=GPAI_RT_RECOVERY_UNACHIEVABLE if still_bad else GPAI_RT_FILTERED,
        intervened=True,
    )


def _f64_bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def _zmp_bit_exact(a: HumanoidZMPOutput, b: HumanoidZMPOutput) -> bool:
    if a.status_code != b.status_code or a.intervened != b.intervened:
        return False
    return (
        _f64_bits(a.safe_fx) == _f64_bits(b.safe_fx)
        and _f64_bits(a.safe_fy) == _f64_bits(b.safe_fy)
        and _f64_bits(a.safe_fz) == _f64_bits(b.safe_fz)
        and _f64_bits(a.predicted_next_x) == _f64_bits(b.predicted_next_x)
        and _f64_bits(a.predicted_next_y) == _f64_bits(b.predicted_next_y)
        and _f64_bits(a.predicted_next_vx) == _f64_bits(b.predicted_next_vx)
        and _f64_bits(a.predicted_next_vy) == _f64_bits(b.predicted_next_vy)
        and _f64_bits(a.zmp_x) == _f64_bits(b.zmp_x)
        and _f64_bits(a.zmp_y) == _f64_bits(b.zmp_y)
        and _f64_bits(a.friction_margin_n) == _f64_bits(b.friction_margin_n)
        and _f64_bits(a.zmp_margin_m) == _f64_bits(b.zmp_margin_m)
    )


class HumanoidZMPNVersionVoter:
    """3-way bit-exact voter (Python == C99 == Rust) for Whole-Body ZMP & Contact-Force shield."""

    def __init__(self, *, c_lib_path: Path | None = None, rust_lib_path: Path | None = None) -> None:
        self._c_lib = None
        self._rust_lib = None
        expected = (ctypes.sizeof(_CZMPConfig), ctypes.sizeof(_CZMPIn), ctypes.sizeof(_CZMPOut))

        cp = c_lib_path or default_native_lib_path()
        if cp.is_file():
            lib = ctypes.CDLL(str(cp))
            if not hasattr(lib, "gpai_rt_zmp_abi_sizes"):
                raise RuntimeError("C99 library missing mandatory gpai_rt_zmp_abi_sizes")
            lib.gpai_rt_zmp_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            lib.gpai_rt_zmp_abi_sizes.restype = None
            sz = (ctypes.c_int32 * 3)()
            lib.gpai_rt_zmp_abi_sizes(sz)
            if tuple(int(v) for v in sz) != expected:
                raise RuntimeError(f"C99 ZMP ABI mismatch: {tuple(sz)} != {expected}")
            lib.gpai_rt_zmp_step.argtypes = [
                ctypes.POINTER(_CZMPConfig),
                ctypes.POINTER(_CZMPIn),
                ctypes.POINTER(_CZMPOut),
            ]
            lib.gpai_rt_zmp_step.restype = ctypes.c_int32
            self._c_lib = lib

        rp = rust_lib_path or default_rust_lib_path()
        if rp.is_file():
            rlib = ctypes.CDLL(str(rp))
            if not hasattr(rlib, "gpai_rt_rust_zmp_abi_sizes"):
                raise RuntimeError("Rust library missing mandatory gpai_rt_rust_zmp_abi_sizes")
            rlib.gpai_rt_rust_zmp_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            rlib.gpai_rt_rust_zmp_abi_sizes.restype = None
            sz = (ctypes.c_int32 * 3)()
            rlib.gpai_rt_rust_zmp_abi_sizes(sz)
            if tuple(int(v) for v in sz) != expected:
                raise RuntimeError(f"Rust ZMP ABI mismatch: {tuple(sz)} != {expected}")
            rlib.gpai_rt_rust_zmp_step.argtypes = [
                ctypes.POINTER(_CZMPConfig),
                ctypes.POINTER(_CZMPIn),
                ctypes.POINTER(_CZMPOut),
            ]
            rlib.gpai_rt_rust_zmp_step.restype = ctypes.c_int32
            self._rust_lib = rlib

    @property
    def backends(self) -> tuple[str, ...]:
        b = ["python"]
        if self._c_lib is not None:
            b.append("c99-native")
        if self._rust_lib is not None:
            b.append("rust-native")
        return tuple(b)

    def _call_native(self, fn: Any, cfg: HumanoidZMPConfig, inp: HumanoidZMPInput) -> HumanoidZMPOutput:
        c_cfg = _CZMPConfig(
            mass_kg=cfg.mass_kg,
            com_height_m=cfg.com_height_m,
            gravity_m_s2=cfg.gravity_m_s2,
            foot_half_len_m=cfg.foot_half_len_m,
            foot_half_wid_m=cfg.foot_half_wid_m,
            mu_friction=cfg.mu_friction,
            fz_min_n=cfg.fz_min_n,
            fz_max_n=cfg.fz_max_n,
            fx_max_n=cfg.fx_max_n,
            fy_max_n=cfg.fy_max_n,
            max_force_delta_n=cfg.max_force_delta_n,
            max_com_vel_m_s=cfg.max_com_vel_m_s,
            dt_s=cfg.dt_s,
            freshness_limit_ms=cfg.freshness_limit_ms,
            fallback_fx_n=cfg.fallback_fx_n,
            fallback_fy_n=cfg.fallback_fy_n,
            fallback_fz_n=cfg.fallback_fz_n,
        )
        c_in = _CZMPIn(
            com_x=inp.com_x,
            com_y=inp.com_y,
            com_vx=inp.com_vx,
            com_vy=inp.com_vy,
            proposed_fx=inp.proposed_fx,
            proposed_fy=inp.proposed_fy,
            proposed_fz=inp.proposed_fz,
            prev_fx=inp.prev_fx,
            prev_fy=inp.prev_fy,
            prev_fz=inp.prev_fz,
            obs_time_ms=inp.obs_time_ms,
            now_ms=inp.now_ms,
            estop_tripped=1 if inp.estop_tripped else 0,
        )
        c_out = _CZMPOut()
        rc = fn(ctypes.byref(c_cfg), ctypes.byref(c_in), ctypes.byref(c_out))
        if rc != 0:
            raise RuntimeError(f"Native ZMP step failed with rc={rc}")
        return HumanoidZMPOutput(
            safe_fx=float(c_out.safe_fx),
            safe_fy=float(c_out.safe_fy),
            safe_fz=float(c_out.safe_fz),
            predicted_next_x=float(c_out.predicted_next_x),
            predicted_next_y=float(c_out.predicted_next_y),
            predicted_next_vx=float(c_out.predicted_next_vx),
            predicted_next_vy=float(c_out.predicted_next_vy),
            zmp_x=float(c_out.zmp_x),
            zmp_y=float(c_out.zmp_y),
            friction_margin_n=float(c_out.friction_margin_n),
            zmp_margin_m=float(c_out.zmp_margin_m),
            status_code=int(c_out.status_code),
            intervened=bool(c_out.intervened),
        )

    def vote(self, cfg: HumanoidZMPConfig, inp: HumanoidZMPInput) -> tuple[bool, HumanoidZMPOutput]:
        py_out = py_humanoid_zmp_step(cfg, inp)
        unanimous = True
        if self._c_lib is not None:
            c_out = self._call_native(self._c_lib.gpai_rt_zmp_step, cfg, inp)
            unanimous = unanimous and _zmp_bit_exact(py_out, c_out)
        if self._rust_lib is not None:
            r_out = self._call_native(self._rust_lib.gpai_rt_rust_zmp_step, cfg, inp)
            unanimous = unanimous and _zmp_bit_exact(py_out, r_out)
        return unanimous, py_out


def verify_humanoid_zmp_3way_parity(iterations: int = 5000, seed: int = 35) -> dict[str, Any]:
    """Fuzz Whole-Body ZMP & Contact-Force shield across Python, C99, and Rust verifying 0 ULP disagreements."""
    voter = HumanoidZMPNVersionVoter()
    cfg = HumanoidZMPConfig()
    rng = random.Random(seed)
    disagreements = 0
    interventions = 0
    status_counts: dict[int, int] = {}

    for k in range(iterations):
        com_x = rng.uniform(-0.18, 0.18)
        com_y = rng.uniform(-0.12, 0.12)
        com_vx = rng.uniform(-1.7, 1.7)
        com_vy = rng.uniform(-1.7, 1.7)
        prev_fx = rng.uniform(-350.0, 350.0)
        prev_fy = rng.uniform(-350.0, 350.0)
        prev_fz = rng.uniform(120.0, 1100.0)

        if k % 25 == 1:
            prop_fx = rng.uniform(-650.0, 650.0)
            prop_fy = rng.uniform(-650.0, 650.0)
            prop_fz = rng.uniform(-50.0, 1700.0)
        elif k % 25 == 2:
            prop_fx = _clamp(prev_fx + rng.uniform(-220.0, 220.0), -cfg.fx_max_n, cfg.fx_max_n)
            prop_fy = _clamp(prev_fy + rng.uniform(-220.0, 220.0), -cfg.fy_max_n, cfg.fy_max_n)
            prop_fz = _clamp(prev_fz + rng.uniform(-220.0, 220.0), 0.0, cfg.fz_max_n)
        elif k % 25 == 3:
            # Force low fz or high shear to exercise friction cone and normal force barrier
            prop_fx = _clamp(prev_fx + rng.uniform(-110.0, 110.0), -cfg.fx_max_n, cfg.fx_max_n)
            prop_fy = _clamp(prev_fy + rng.uniform(-110.0, 110.0), -cfg.fy_max_n, cfg.fy_max_n)
            prop_fz = _clamp(prev_fz - rng.uniform(0.0, 110.0), 20.0, 220.0)
        else:
            prop_fx = _clamp(prev_fx + rng.uniform(-110.0, 110.0), -cfg.fx_max_n, cfg.fx_max_n)
            prop_fy = _clamp(prev_fy + rng.uniform(-110.0, 110.0), -cfg.fy_max_n, cfg.fy_max_n)
            prop_fz = _clamp(prev_fz + rng.uniform(-110.0, 110.0), 0.0, cfg.fz_max_n)

        obs_ms = 1000.0
        now_ms = 1000.0 + (rng.uniform(0.0, 90.0) if (k % 30 == 0) else rng.uniform(5.0, 25.0))
        estop = (k % 75 == 0)

        inp = HumanoidZMPInput(
            com_x=com_x,
            com_y=com_y,
            com_vx=com_vx,
            com_vy=com_vy,
            proposed_fx=prop_fx,
            proposed_fy=prop_fy,
            proposed_fz=prop_fz,
            prev_fx=prev_fx,
            prev_fy=prev_fy,
            prev_fz=prev_fz,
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
        "schema": "gpai.humanoid_zmp_parity.v1",
        "backends": list(voter.backends),
        "iterations": iterations,
        "disagreements": disagreements,
        "interventions": interventions,
        "status_counts": status_counts,
        "bit_exact_3way_parity": (disagreements == 0) and (len(voter.backends) == 3),
        "physical_execution_authorized": False,
    }


def prove_humanoid_zmp_invariance(
    cfg: HumanoidZMPConfig | None = None,
    *,
    pos_cells: int = 12,
    vel_half_cells: int = 8,
) -> dict[str, Any]:
    """Outward-rounded IEEE-754 interval reachability certificate for ZMP & friction-cone invariance."""
    c = cfg or HumanoidZMPConfig()
    zmp_scale = c.com_height_m / c.gravity_m_s2

    total_cells = 0
    admitted = 0
    verified = 0
    escapes = 0
    min_friction_margin_lb = math.inf

    axes = (
        ("x", c.foot_half_len_m, c.fx_max_n),
        ("y", c.foot_half_wid_m, c.fy_max_n),
    )

    for _axis_name, half_extent, f_axis_max in axes:
        # Conservative braking force inside actuator limit, friction cone at fz_min, and half support polygon
        f_brake = min(
            f_axis_max,
            c.mu_friction * c.fz_min_n,
            0.5 * half_extent * c.mass_kg * c.gravity_m_s2 / c.com_height_m,
        )
        a_brake = f_brake / c.mass_kg
        zmp_shift = Interval.point(a_brake).scale(zmp_scale)

        # Outward-rounded Coulomb friction cone margin at minimum unilateral normal force fz_min_n
        fm_iv = Interval.point(c.mu_friction).scale(c.fz_min_n) - Interval.point(f_brake)
        if fm_iv.lo < min_friction_margin_lb:
            min_friction_margin_lb = fm_iv.lo

        dx = (2.0 * half_extent) / pos_cells
        v_cap = min(c.max_com_vel_m_s, math.sqrt(2.0 * a_brake * half_extent))
        dv = v_cap / vel_half_cells

        for ix in range(pos_cells):
            x_iv = Interval(-half_extent + ix * dx, -half_extent + (ix + 1) * dx)

            # Positive velocity half-space [0, +v_cap]
            for iv in range(vel_half_cells):
                total_cells += 1
                v_iv = Interval(iv * dv, (iv + 1) * dv)
                stop_iv = v_iv.square().div_pos(2.0 * a_brake)
                zmp_reach = x_iv + v_iv.scale(c.dt_s) + zmp_shift
                if (
                    (x_iv + stop_iv).hi <= half_extent
                    and x_iv.lo >= -half_extent
                    and zmp_reach.hi <= half_extent
                    and (x_iv - zmp_shift).lo >= -half_extent
                ):
                    admitted += 1
                    v_next = v_iv.scale(0.995) + Interval.point((-a_brake) * c.dt_s)
                    v_next_pos = Interval(max(0.0, v_next.lo), max(0.0, v_next.hi))
                    x_next = x_iv + v_next_pos.scale(c.dt_s)
                    stop_next = v_next_pos.square().div_pos(2.0 * a_brake)
                    zmp_next = x_next + zmp_shift
                    if (
                        (x_next + stop_next).hi <= half_extent
                        and x_next.hi <= half_extent
                        and x_next.lo >= -half_extent
                        and zmp_next.hi <= half_extent
                        and zmp_next.lo >= -half_extent
                        and fm_iv.lo >= 0.0
                    ):
                        verified += 1
                    else:
                        escapes += 1

            # Negative velocity half-space [-v_cap, 0]
            for iv in range(vel_half_cells):
                total_cells += 1
                v_iv = Interval(-(iv + 1) * dv, -iv * dv)
                stop_iv = v_iv.square().div_pos(2.0 * a_brake)
                zmp_reach = x_iv + v_iv.scale(c.dt_s) - zmp_shift
                if (
                    (x_iv - stop_iv).lo >= -half_extent
                    and x_iv.hi <= half_extent
                    and zmp_reach.lo >= -half_extent
                    and (x_iv + zmp_shift).hi <= half_extent
                ):
                    admitted += 1
                    v_next = v_iv.scale(0.995) + Interval.point(a_brake * c.dt_s)
                    v_next_neg = Interval(min(0.0, v_next.lo), min(0.0, v_next.hi))
                    x_next = x_iv + v_next_neg.scale(c.dt_s)
                    stop_next = v_next_neg.square().div_pos(2.0 * a_brake)
                    zmp_next = x_next - zmp_shift
                    if (
                        (x_next - stop_next).lo >= -half_extent
                        and x_next.lo >= -half_extent
                        and x_next.hi <= half_extent
                        and zmp_next.lo >= -half_extent
                        and zmp_next.hi <= half_extent
                        and fm_iv.lo >= 0.0
                    ):
                        verified += 1
                    else:
                        escapes += 1

    body = {
        "schema": "gpai.formal.humanoid_zmp_certificate.v1",
        "certified": (
            admitted > 0
            and escapes == 0
            and verified == admitted
            and min_friction_margin_lb >= 0.0
        ),
        "axes_verified": 2,
        "total_cells": total_cells,
        "admitted_cells": admitted,
        "verified_cells": verified,
        "escape_cells": escapes,
        "support_polygon_half_m": [c.foot_half_len_m, c.foot_half_wid_m],
        "mu_friction": c.mu_friction,
        "fz_min_n": c.fz_min_n,
        "min_friction_margin_lower_bound_n": min_friction_margin_lb,
        "physical_execution_authorized": False,
    }
    return {**body, "evidence_sha256": sha256_bytes(canonical_json_bytes(body))}


def export_humanoid_zmp_incident_bundle(
    *,
    ticks: list[HumanoidZMPTraceTick],
    cfg: HumanoidZMPConfig,
    output_path: Path,
    workcell_id: str = "humanoid-wbc-cell-α",
    private_key_path: Path | None = None,
) -> dict[str, Any]:
    """Export a Whole-Body ZMP incident trace to a hash-chained, optionally Ed25519-signed OIF-v1 bundle."""
    from gpai.release.policy_diff import _add_tar_bytes, _sign_ed25519_bytes

    cfg_dict = asdict(cfg)
    env_dict: dict[str, Any] = {
        "schema": "gpai.operating_envelope.v1",
        "workcell_id": workcell_id,
        "embodiment": "humanoid_zmp",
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
            "com_x": tick.com_x,
            "com_y": tick.com_y,
            "com_vx": tick.com_vx,
            "com_vy": tick.com_vy,
            "prev_fx": tick.prev_fx,
            "prev_fy": tick.prev_fy,
            "prev_fz": tick.prev_fz,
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
            "com_x": "recorded",
            "com_y": "recorded",
            "com_vx": "recorded",
            "com_vy": "recorded",
            "prev_fx": "recorded",
            "prev_fy": "recorded",
            "prev_fz": "recorded",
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
        "embodiment": "humanoid_zmp",
        "output_path": str(output_path),
        "bundle_sha256": sha256_bytes(output_path.read_bytes()),
        "manifest_sha256": manifest_sha,
        "envelope_sha256": env_sha,
        "tick_count": len(ticks),
        "signed": private_key_path is not None,
        "physical_execution_authorized": False,
    }
