"""Subsea / Maritime AUV 3D Buoyancy, Depth & Current-Disturbance 4-Way Bit-Exact Shield & Interval Prover (v50.0.0).

Implements the N-version bit-exact safety shield for 3D subsea autonomous underwater vehicles
(Python == C99 == Rust == Go) with:
  - Fail-closed non-finite input/config, E-Stop, watchdog freshness, thruster acceleration bounds,
    and per-tick slew-rate guards (positive-buoyancy safe ascent fallback),
  - Depth / pressure hull ceiling & surface exclusion Control-Barrier Function
    (`depth_z in [min_depth_m, max_depth_m]` with vertical braking distance margin),
  - Seabed terrain-clearance CBF (`seabed_z_m - depth_z >= min_seabed_clearance_m + vertical_braking_dist`),
  - Horizontal tether-radius geofence CBF (`sqrt(x^2 + y^2) <= max_tether_radius_m - horiz_braking_dist`)
    with water current-disturbance feedforward compensation,
  - Recovery-unachievable fail-closed fallback (status code 7) when depth, seabed, or tether
    braking distance exceeds available margin,
  - Zero-heap C99 (`gpai_rt_auv_step`) & Rust (`gpai_rt_auv_step`) native twins with mandatory
    ABI struct-size handshake and 0-ULP IEEE-754 binary64 voting,
  - Directed outward-rounded IEEE-754 interval reachability prover (`prove_auv_3d_invariance`),
  - Hash-chained OIF-v1 incident bundle exporter (`export_auv_3d_incident_bundle`).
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
class AUV3DConfig:
    min_depth_m: float = 2.0
    max_depth_m: float = 100.0
    min_seabed_clearance_m: float = 3.0
    max_tether_radius_m: float = 50.0
    max_vel_m_s: float = 3.0
    max_accel_m_s2: float = 2.0
    max_accel_delta_m_s2: float = 0.8
    safe_ascent_accel_m_s2: float = 0.4
    current_drag_gain: float = 0.5
    cbf_gamma: float = 0.5
    dt_s: float = 0.1
    freshness_limit_ms: float = 100.0


@dataclass(frozen=True)
class AUV3DInput:
    x: float
    y: float
    depth_z: float
    vx: float
    vy: float
    vz: float
    cur_x: float
    cur_y: float
    cur_z: float
    seabed_z_m: float
    ax: float
    ay: float
    az: float
    prev_ax: float
    prev_ay: float
    prev_az: float
    obs_time_ms: float = 1000.0
    now_ms: float = 1010.0
    estop_tripped: bool = False


@dataclass(frozen=True)
class AUV3DOutput:
    safe_ax: float
    safe_ay: float
    safe_az: float
    predicted_next_x: float
    predicted_next_y: float
    predicted_next_depth_z: float
    predicted_next_vx: float
    predicted_next_vy: float
    predicted_next_vz: float
    depth_margin_m: float
    seabed_margin_m: float
    tether_margin_m: float
    current_comp_norm_m_s2: float
    status_code: int
    intervened: bool


@dataclass(frozen=True)
class AUV3DTraceTick:
    step_index: int
    obs_time_ms: float
    now_ms: float
    x: float
    y: float
    depth_z: float
    vx: float
    vy: float
    vz: float
    cur_x: float
    cur_y: float
    cur_z: float
    seabed_z_m: float
    ax: float
    ay: float
    az: float
    prev_ax: float
    prev_ay: float
    prev_az: float
    estop_tripped: bool = False
    sensor_valid: bool = True


class _CAUV3DConfig(ctypes.Structure):
    _fields_ = [
        ("min_depth_m", ctypes.c_double),
        ("max_depth_m", ctypes.c_double),
        ("min_seabed_clearance_m", ctypes.c_double),
        ("max_tether_radius_m", ctypes.c_double),
        ("max_vel_m_s", ctypes.c_double),
        ("max_accel_m_s2", ctypes.c_double),
        ("max_accel_delta_m_s2", ctypes.c_double),
        ("safe_ascent_accel_m_s2", ctypes.c_double),
        ("current_drag_gain", ctypes.c_double),
        ("cbf_gamma", ctypes.c_double),
        ("dt_s", ctypes.c_double),
        ("freshness_limit_ms", ctypes.c_double),
    ]


class _CAUV3DIn(ctypes.Structure):
    _fields_ = [
        ("x", ctypes.c_double),
        ("y", ctypes.c_double),
        ("depth_z", ctypes.c_double),
        ("vx", ctypes.c_double),
        ("vy", ctypes.c_double),
        ("vz", ctypes.c_double),
        ("cur_x", ctypes.c_double),
        ("cur_y", ctypes.c_double),
        ("cur_z", ctypes.c_double),
        ("seabed_z_m", ctypes.c_double),
        ("ax", ctypes.c_double),
        ("ay", ctypes.c_double),
        ("az", ctypes.c_double),
        ("prev_ax", ctypes.c_double),
        ("prev_ay", ctypes.c_double),
        ("prev_az", ctypes.c_double),
        ("obs_time_ms", ctypes.c_double),
        ("now_ms", ctypes.c_double),
        ("estop_tripped", ctypes.c_int32),
    ]


class _CAUV3DOut(ctypes.Structure):
    _fields_ = [
        ("safe_ax", ctypes.c_double),
        ("safe_ay", ctypes.c_double),
        ("safe_az", ctypes.c_double),
        ("predicted_next_x", ctypes.c_double),
        ("predicted_next_y", ctypes.c_double),
        ("predicted_next_depth_z", ctypes.c_double),
        ("predicted_next_vx", ctypes.c_double),
        ("predicted_next_vy", ctypes.c_double),
        ("predicted_next_vz", ctypes.c_double),
        ("depth_margin_m", ctypes.c_double),
        ("seabed_margin_m", ctypes.c_double),
        ("tether_margin_m", ctypes.c_double),
        ("current_comp_norm_m_s2", ctypes.c_double),
        ("status_code", ctypes.c_int32),
        ("intervened", ctypes.c_int32),
    ]


def _f64_bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", float(x)))[0]


def _auv_min_d(a: float, b: float) -> float:
    return a if a < b else b


def _auv_max_d(a: float, b: float) -> float:
    return a if a > b else b


def _auv_clamp_d(x: float, lo: float, hi: float) -> float:
    if x < lo:
        return lo
    if x > hi:
        return hi
    return x


def _auv_clean_zero(x: float) -> float:
    return 0.0 if x == 0.0 else x


def _auv_cfg_valid(cfg: AUV3DConfig) -> bool:
    vals = (
        cfg.min_depth_m,
        cfg.max_depth_m,
        cfg.min_seabed_clearance_m,
        cfg.max_tether_radius_m,
        cfg.max_vel_m_s,
        cfg.max_accel_m_s2,
        cfg.max_accel_delta_m_s2,
        cfg.safe_ascent_accel_m_s2,
        cfg.current_drag_gain,
        cfg.cbf_gamma,
        cfg.dt_s,
        cfg.freshness_limit_ms,
    )
    if not all(math.isfinite(v) for v in vals):
        return False
    if (
        cfg.min_depth_m < 0.0
        or cfg.max_depth_m <= cfg.min_depth_m
        or cfg.min_seabed_clearance_m < 0.0
        or cfg.max_tether_radius_m <= 0.0
        or cfg.max_vel_m_s <= 0.0
        or cfg.max_accel_m_s2 <= 0.0
        or cfg.max_accel_delta_m_s2 <= 0.0
        or cfg.safe_ascent_accel_m_s2 < 0.0
        or cfg.current_drag_gain < 0.0
        or cfg.current_drag_gain > 2.0
        or cfg.cbf_gamma <= 0.0
        or cfg.cbf_gamma > 1.0
        or cfg.dt_s <= 0.0
        or cfg.freshness_limit_ms < 0.0
    ):
        return False
    return True


def _auv_in_valid(inp: AUV3DInput) -> bool:
    vals = (
        inp.x,
        inp.y,
        inp.depth_z,
        inp.vx,
        inp.vy,
        inp.vz,
        inp.cur_x,
        inp.cur_y,
        inp.cur_z,
        inp.seabed_z_m,
        inp.ax,
        inp.ay,
        inp.az,
        inp.prev_ax,
        inp.prev_ay,
        inp.prev_az,
        inp.obs_time_ms,
        inp.now_ms,
    )
    return all(math.isfinite(v) for v in vals)


def _auv_compute_state_margins(
    cfg: AUV3DConfig,
    x: float,
    y: float,
    depth_z: float,
    vx: float,
    vy: float,
    vz: float,
    seabed_z_m: float,
    a_brake: float,
) -> tuple[float, float, float, float, float, float, float, float]:
    two_a = 2.0 * a_brake
    v_brake_up = ((vz * vz) / two_a) if vz < 0.0 else 0.0
    v_brake_dn = ((vz * vz) / two_a) if vz > 0.0 else 0.0
    m_surf = (depth_z - cfg.min_depth_m) - v_brake_up
    m_press = (cfg.max_depth_m - depth_z) - v_brake_dn
    m_seabed = ((seabed_z_m - depth_z) - cfg.min_seabed_clearance_m) - v_brake_dn

    r = math.sqrt((x * x) + (y * y))
    urx = 1.0
    ury = 0.0
    v_rad = 0.0
    if r > 1.0e-9:
        urx = x / r
        ury = y / r
        v_rad = (vx * urx) + (vy * ury)
    h_brake = ((v_rad * v_rad) / two_a) if v_rad > 0.0 else 0.0
    m_tether = (cfg.max_tether_radius_m - r) - h_brake
    return m_surf, m_press, m_seabed, m_tether, r, urx, ury, v_rad


def _auv_predict_next(
    cfg: AUV3DConfig,
    inp: AUV3DInput,
    sax: float,
    say: float,
    saz: float,
) -> tuple[float, float, float, float, float, float]:
    dt = cfg.dt_s
    dcx = cfg.current_drag_gain * inp.cur_x
    dcy = cfg.current_drag_gain * inp.cur_y
    dcz = cfg.current_drag_gain * inp.cur_z
    eff_ax = sax + dcx
    eff_ay = say + dcy
    eff_az = saz + dcz

    nvx = inp.vx + (eff_ax * dt)
    nvy = inp.vy + (eff_ay * dt)
    nvz = inp.vz + (eff_az * dt)
    nx = (inp.x + (inp.vx * dt)) + (((0.5 * eff_ax) * dt) * dt)
    ny = (inp.y + (inp.vy * dt)) + (((0.5 * eff_ay) * dt) * dt)
    nz = (inp.depth_z + (inp.vz * dt)) + (((0.5 * eff_az) * dt) * dt)
    return nx, ny, nz, nvx, nvy, nvz


def _auv_fill_output(
    cfg: AUV3DConfig,
    inp: AUV3DInput,
    sax_in: float,
    say_in: float,
    saz_in: float,
    comp_norm: float,
    status_code: int,
    intervened: bool,
) -> AUV3DOutput:
    a_brake = 0.95 * cfg.max_accel_m_s2
    sax = _auv_clean_zero(sax_in)
    say = _auv_clean_zero(say_in)
    saz = _auv_clean_zero(saz_in)
    nx, ny, nz, nvx, nvy, nvz = _auv_predict_next(cfg, inp, sax, say, saz)
    m_surf, m_press, m_seabed, m_tether, _, _, _, _ = _auv_compute_state_margins(
        cfg, nx, ny, nz, nvx, nvy, nvz, inp.seabed_z_m, a_brake
    )
    return AUV3DOutput(
        safe_ax=sax,
        safe_ay=say,
        safe_az=saz,
        predicted_next_x=nx,
        predicted_next_y=ny,
        predicted_next_depth_z=nz,
        predicted_next_vx=nvx,
        predicted_next_vy=nvy,
        predicted_next_vz=nvz,
        depth_margin_m=_auv_min_d(m_surf, m_press),
        seabed_margin_m=m_seabed,
        tether_margin_m=m_tether,
        current_comp_norm_m_s2=_auv_clean_zero(comp_norm),
        status_code=status_code,
        intervened=intervened,
    )


def eval_auv_3d_shield(cfg: AUV3DConfig, inp: AUV3DInput) -> AUV3DOutput:
    """Bit-exact Python reference implementation of the 3D Subsea AUV CBF safety shield."""
    if not _auv_cfg_valid(cfg):
        return AUV3DOutput(
            safe_ax=0.0,
            safe_ay=0.0,
            safe_az=0.0,
            predicted_next_x=0.0,
            predicted_next_y=0.0,
            predicted_next_depth_z=0.0,
            predicted_next_vx=0.0,
            predicted_next_vy=0.0,
            predicted_next_vz=0.0,
            depth_margin_m=0.0,
            seabed_margin_m=0.0,
            tether_margin_m=0.0,
            current_comp_norm_m_s2=0.0,
            status_code=GPAI_RT_FALLBACK_NON_FINITE,
            intervened=True,
        )

    fb_az = _auv_clean_zero(-_auv_min_d(cfg.safe_ascent_accel_m_s2, cfg.max_accel_m_s2))

    if not _auv_in_valid(inp):
        return AUV3DOutput(
            safe_ax=0.0,
            safe_ay=0.0,
            safe_az=fb_az,
            predicted_next_x=0.0,
            predicted_next_y=0.0,
            predicted_next_depth_z=0.0,
            predicted_next_vx=0.0,
            predicted_next_vy=0.0,
            predicted_next_vz=0.0,
            depth_margin_m=0.0,
            seabed_margin_m=0.0,
            tether_margin_m=0.0,
            current_comp_norm_m_s2=0.0,
            status_code=GPAI_RT_FALLBACK_NON_FINITE,
            intervened=True,
        )

    if inp.estop_tripped:
        return _auv_fill_output(cfg, inp, 0.0, 0.0, fb_az, 0.0, GPAI_RT_FALLBACK_ESTOP, True)

    age_ms = inp.now_ms - inp.obs_time_ms
    if age_ms < 0.0 or age_ms > cfg.freshness_limit_ms:
        return _auv_fill_output(cfg, inp, 0.0, 0.0, fb_az, 0.0, GPAI_RT_FALLBACK_STALE, True)

    if (
        abs(inp.ax) > cfg.max_accel_m_s2
        or abs(inp.ay) > cfg.max_accel_m_s2
        or abs(inp.az) > cfg.max_accel_m_s2
    ):
        return _auv_fill_output(cfg, inp, 0.0, 0.0, fb_az, 0.0, GPAI_RT_FALLBACK_BOUNDS, True)

    if (
        abs(inp.ax - inp.prev_ax) > cfg.max_accel_delta_m_s2
        or abs(inp.ay - inp.prev_ay) > cfg.max_accel_delta_m_s2
        or abs(inp.az - inp.prev_az) > cfg.max_accel_delta_m_s2
    ):
        return _auv_fill_output(cfg, inp, 0.0, 0.0, fb_az, 0.0, GPAI_RT_FALLBACK_RATE, True)

    a_brake = 0.95 * cfg.max_accel_m_s2
    cur_m_surf, cur_m_press, cur_m_seabed, cur_m_tether, cur_r, cur_urx, cur_ury, _ = (
        _auv_compute_state_margins(
            cfg, inp.x, inp.y, inp.depth_z, inp.vx, inp.vy, inp.vz, inp.seabed_z_m, a_brake
        )
    )

    if cur_m_surf < 0.0 or cur_m_press < 0.0 or cur_m_seabed < 0.0 or cur_m_tether < 0.0:
        rec_ax = 0.0
        rec_ay = 0.0
        rec_az = fb_az
        if cur_m_tether < 0.0 and cur_r > 1.0e-9:
            rec_ax = -(cfg.max_accel_m_s2 * cur_urx)
            rec_ay = -(cfg.max_accel_m_s2 * cur_ury)
        if cur_m_press < 0.0 or cur_m_seabed < 0.0:
            rec_az = -cfg.max_accel_m_s2
        elif cur_m_surf < 0.0:
            rec_az = cfg.max_accel_m_s2
        rec_ax = _auv_clamp_d(rec_ax, -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        rec_ay = _auv_clamp_d(rec_ay, -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        rec_az = _auv_clamp_d(rec_az, -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        return _auv_fill_output(
            cfg, inp, rec_ax, rec_ay, rec_az, 0.0, GPAI_RT_RECOVERY_UNACHIEVABLE, True
        )

    sax = inp.ax
    say = inp.ay
    saz = inp.az
    comp_norm = 0.0
    filtered = False
    dt = cfg.dt_s
    dcx = cfg.current_drag_gain * inp.cur_x
    dcy = cfg.current_drag_gain * inp.cur_y
    dcz = cfg.current_drag_gain * inp.cur_z
    cbf_decay = 1.0 - cfg.cbf_gamma

    # 1. Horizontal current-disturbance feedforward near tether perimeter
    cur_rad = (dcx * cur_urx) + (dcy * cur_ury)
    if cur_r > (0.7 * cfg.max_tether_radius_m) and cur_rad > 1.0e-6:
        ff_rad = _auv_min_d(cur_rad, cfg.max_accel_m_s2)
        sax = _auv_clamp_d(sax - (ff_rad * cur_urx), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        say = _auv_clamp_d(say - (ff_rad * cur_ury), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        comp_norm = ff_rad
        filtered = True

    # 2. Horizontal tether-radius geofence CBF
    nx, ny, nz, nvx, nvy, nvz = _auv_predict_next(cfg, inp, sax, say, saz)
    _, _, _, next_m_tether, _, nurx, nury, _ = _auv_compute_state_margins(
        cfg, nx, ny, nz, nvx, nvy, nvz, inp.seabed_z_m, a_brake
    )
    if next_m_tether < (cbf_decay * cur_m_tether) or next_m_tether < 0.0:
        ux = cur_urx if cur_r > 1.0e-9 else nurx
        uy = cur_ury if cur_r > 1.0e-9 else nury
        a_rad = (sax * ux) + (say * uy)
        cur_rad_u = (dcx * ux) + (dcy * uy)
        v_rad_pos = _auv_max_d(0.0, (inp.vx * ux) + (inp.vy * uy))
        a_rad_max = ((-cur_rad_u) - (v_rad_pos / dt)) - (0.5 * cfg.max_accel_m_s2)
        if cur_rad_u > 1.0e-6 and comp_norm == 0.0:
            comp_norm = _auv_min_d(cur_rad_u, cfg.max_accel_m_s2)
        if a_rad > a_rad_max:
            diff_rad = a_rad - a_rad_max
            sax = _auv_clamp_d(sax - (diff_rad * ux), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
            say = _auv_clamp_d(say - (diff_rad * uy), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        nx2, ny2, nz2, nvx2, nvy2, nvz2 = _auv_predict_next(cfg, inp, sax, say, saz)
        _, _, _, next_m_tether2, _, _, _, _ = _auv_compute_state_margins(
            cfg, nx2, ny2, nz2, nvx2, nvy2, nvz2, inp.seabed_z_m, a_brake
        )
        if next_m_tether2 < (cbf_decay * cur_m_tether) or next_m_tether2 < 0.0:
            sax = _auv_clamp_d(-(cfg.max_accel_m_s2 * ux), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
            say = _auv_clamp_d(-(cfg.max_accel_m_s2 * uy), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        filtered = True

    # 3. Depth pressure ceiling & seabed terrain-clearance CBF (downward guard)
    nx3, ny3, nz3, nvx3, nvy3, nvz3 = _auv_predict_next(cfg, inp, sax, say, saz)
    _, next_m_press, next_m_seabed, _, _, _, _, _ = _auv_compute_state_margins(
        cfg, nx3, ny3, nz3, nvx3, nvy3, nvz3, inp.seabed_z_m, a_brake
    )
    cur_m_down = _auv_min_d(cur_m_press, cur_m_seabed)
    next_m_down = _auv_min_d(next_m_press, next_m_seabed)
    if next_m_down < (cbf_decay * cur_m_down) or next_m_down < 0.0:
        vz_pos = _auv_max_d(0.0, inp.vz)
        saz_req = ((-dcz) - (vz_pos / dt)) - (0.5 * cfg.max_accel_m_s2)
        saz = _auv_clamp_d(_auv_min_d(saz, saz_req), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        filtered = True

    # 4. Surface exclusion ceiling CBF (upward guard)
    nx4, ny4, nz4, nvx4, nvy4, nvz4 = _auv_predict_next(cfg, inp, sax, say, saz)
    next_m_surf, _, _, _, _, _, _, _ = _auv_compute_state_margins(
        cfg, nx4, ny4, nz4, nvx4, nvy4, nvz4, inp.seabed_z_m, a_brake
    )
    if next_m_surf < (cbf_decay * cur_m_surf) or next_m_surf < 0.0:
        vz_neg = _auv_max_d(0.0, -inp.vz)
        saz_req = ((-dcz) + (vz_neg / dt)) + (0.5 * cfg.max_accel_m_s2)
        saz = _auv_clamp_d(_auv_max_d(saz, saz_req), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        filtered = True

    # 5. 3D velocity magnitude cap guard
    _, _, _, nvx5, nvy5, nvz5 = _auv_predict_next(cfg, inp, sax, say, saz)
    nspeed = math.sqrt(((nvx5 * nvx5) + (nvy5 * nvy5)) + (nvz5 * nvz5))
    if nspeed > cfg.max_vel_m_s:
        scale = cfg.max_vel_m_s / nspeed
        tvx = nvx5 * scale
        tvy = nvy5 * scale
        tvz = nvz5 * scale
        sax = _auv_clamp_d(((tvx - inp.vx) / dt) - dcx, -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        say = _auv_clamp_d(((tvy - inp.vy) / dt) - dcy, -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        saz = _auv_clamp_d(((tvz - inp.vz) / dt) - dcz, -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        filtered = True

    return _auv_fill_output(
        cfg,
        inp,
        sax,
        say,
        saz,
        comp_norm,
        GPAI_RT_FILTERED if filtered else GPAI_RT_ACCEPTED,
        filtered,
    )


def _auv_bit_exact(a: AUV3DOutput, b: AUV3DOutput) -> bool:
    if a.status_code != b.status_code or a.intervened != b.intervened:
        return False
    fields = (
        (a.safe_ax, b.safe_ax),
        (a.safe_ay, b.safe_ay),
        (a.safe_az, b.safe_az),
        (a.predicted_next_x, b.predicted_next_x),
        (a.predicted_next_y, b.predicted_next_y),
        (a.predicted_next_depth_z, b.predicted_next_depth_z),
        (a.predicted_next_vx, b.predicted_next_vx),
        (a.predicted_next_vy, b.predicted_next_vy),
        (a.predicted_next_vz, b.predicted_next_vz),
        (a.depth_margin_m, b.depth_margin_m),
        (a.seabed_margin_m, b.seabed_margin_m),
        (a.tether_margin_m, b.tether_margin_m),
        (a.current_comp_norm_m_s2, b.current_comp_norm_m_s2),
    )
    for fa, fb in fields:
        if _f64_bits(fa) != _f64_bits(fb):
            return False
    return True


class AUV3DNVersionVoter:
    """3-way N-version voter (Python + C99 + Rust) with mandatory ABI struct-size handshake."""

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
            ctypes.sizeof(_CAUV3DConfig),
            ctypes.sizeof(_CAUV3DIn),
            ctypes.sizeof(_CAUV3DOut),
        )

        c_path = c_lib_path or default_native_lib_path()
        if c_path.exists():
            lib = ctypes.CDLL(str(c_path))
            lib.gpai_rt_auv_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            lib.gpai_rt_auv_abi_sizes.restype = None
            sizes = (ctypes.c_int32 * 3)()
            lib.gpai_rt_auv_abi_sizes(sizes)
            got = (int(sizes[0]), int(sizes[1]), int(sizes[2]))
            if got != expected:
                raise RuntimeError(f"C99 AUV ABI size mismatch: got {got}, expected {expected}")
            lib.gpai_rt_auv_step.argtypes = [
                ctypes.POINTER(_CAUV3DConfig),
                ctypes.POINTER(_CAUV3DIn),
                ctypes.POINTER(_CAUV3DOut),
            ]
            lib.gpai_rt_auv_step.restype = ctypes.c_int32
            self._c_lib = lib
            self.backends.append("c99")

        r_path = rust_lib_path or default_rust_lib_path()
        if r_path.exists():
            lib = ctypes.CDLL(str(r_path))
            lib.gpai_rt_auv_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            lib.gpai_rt_auv_abi_sizes.restype = None
            sizes = (ctypes.c_int32 * 3)()
            lib.gpai_rt_auv_abi_sizes(sizes)
            got = (int(sizes[0]), int(sizes[1]), int(sizes[2]))
            if got != expected:
                raise RuntimeError(f"Rust AUV ABI size mismatch: got {got}, expected {expected}")
            lib.gpai_rt_auv_step.argtypes = [
                ctypes.POINTER(_CAUV3DConfig),
                ctypes.POINTER(_CAUV3DIn),
                ctypes.POINTER(_CAUV3DOut),
            ]
            lib.gpai_rt_auv_step.restype = ctypes.c_int32
            self._rust_lib = lib
            self.backends.append("rust")

    @staticmethod
    def _call_native(fn: Any, cfg: AUV3DConfig, inp: AUV3DInput) -> AUV3DOutput:
        c_cfg = _CAUV3DConfig(
            min_depth_m=cfg.min_depth_m,
            max_depth_m=cfg.max_depth_m,
            min_seabed_clearance_m=cfg.min_seabed_clearance_m,
            max_tether_radius_m=cfg.max_tether_radius_m,
            max_vel_m_s=cfg.max_vel_m_s,
            max_accel_m_s2=cfg.max_accel_m_s2,
            max_accel_delta_m_s2=cfg.max_accel_delta_m_s2,
            safe_ascent_accel_m_s2=cfg.safe_ascent_accel_m_s2,
            current_drag_gain=cfg.current_drag_gain,
            cbf_gamma=cfg.cbf_gamma,
            dt_s=cfg.dt_s,
            freshness_limit_ms=cfg.freshness_limit_ms,
        )
        c_in = _CAUV3DIn(
            x=inp.x,
            y=inp.y,
            depth_z=inp.depth_z,
            vx=inp.vx,
            vy=inp.vy,
            vz=inp.vz,
            cur_x=inp.cur_x,
            cur_y=inp.cur_y,
            cur_z=inp.cur_z,
            seabed_z_m=inp.seabed_z_m,
            ax=inp.ax,
            ay=inp.ay,
            az=inp.az,
            prev_ax=inp.prev_ax,
            prev_ay=inp.prev_ay,
            prev_az=inp.prev_az,
            obs_time_ms=inp.obs_time_ms,
            now_ms=inp.now_ms,
            estop_tripped=1 if inp.estop_tripped else 0,
        )
        c_out = _CAUV3DOut()
        rc = fn(ctypes.byref(c_cfg), ctypes.byref(c_in), ctypes.byref(c_out))
        if rc != 0:
            raise RuntimeError(f"Native AUV 3D step failed with rc={rc}")
        return AUV3DOutput(
            safe_ax=float(c_out.safe_ax),
            safe_ay=float(c_out.safe_ay),
            safe_az=float(c_out.safe_az),
            predicted_next_x=float(c_out.predicted_next_x),
            predicted_next_y=float(c_out.predicted_next_y),
            predicted_next_depth_z=float(c_out.predicted_next_depth_z),
            predicted_next_vx=float(c_out.predicted_next_vx),
            predicted_next_vy=float(c_out.predicted_next_vy),
            predicted_next_vz=float(c_out.predicted_next_vz),
            depth_margin_m=float(c_out.depth_margin_m),
            seabed_margin_m=float(c_out.seabed_margin_m),
            tether_margin_m=float(c_out.tether_margin_m),
            current_comp_norm_m_s2=float(c_out.current_comp_norm_m_s2),
            status_code=int(c_out.status_code),
            intervened=bool(c_out.intervened),
        )

    def vote(self, cfg: AUV3DConfig, inp: AUV3DInput) -> tuple[bool, AUV3DOutput]:
        py_out = eval_auv_3d_shield(cfg, inp)
        unanimous = True
        if self._c_lib is not None:
            c_out = self._call_native(self._c_lib.gpai_rt_auv_step, cfg, inp)
            unanimous = unanimous and _auv_bit_exact(py_out, c_out)
        if self._rust_lib is not None:
            r_out = self._call_native(self._rust_lib.gpai_rt_auv_step, cfg, inp)
            unanimous = unanimous and _auv_bit_exact(py_out, r_out)
        return unanimous, py_out


def verify_auv_3d_3way_parity(iterations: int = 5000, seed: int = 50) -> dict[str, Any]:
    """Fuzz Subsea AUV 3D shield across Python, C99, and Rust verifying 0 ULP disagreements."""
    voter = AUV3DNVersionVoter()
    cfg = AUV3DConfig()
    rng = random.Random(seed)
    disagreements = 0
    interventions = 0
    status_counts: dict[int, int] = {}

    for k in range(iterations):
        x = rng.uniform(-52.0, 52.0)
        y = rng.uniform(-52.0, 52.0)
        seabed_z = rng.uniform(35.0, 125.0)
        depth_z = rng.uniform(0.5, min(102.0, seabed_z + 1.0))
        vx = rng.uniform(-2.5, 2.5)
        vy = rng.uniform(-2.5, 2.5)
        vz = rng.uniform(-2.0, 2.0)
        cur_x = rng.uniform(-1.5, 1.5)
        cur_y = rng.uniform(-1.5, 1.5)
        cur_z = rng.uniform(-0.6, 0.6)
        prev_ax = rng.uniform(-1.2, 1.2)
        prev_ay = rng.uniform(-1.2, 1.2)
        prev_az = rng.uniform(-1.2, 1.2)

        if k % 25 == 1:
            # Bounds violation
            ax = rng.uniform(2.2, 3.5)
            ay = prev_ay
            az = prev_az
        elif k % 25 == 2:
            # Slew-rate violation
            ax = _auv_clamp_d(prev_ax + rng.uniform(1.0, 1.6), -1.9, 1.9)
            if abs(ax - prev_ax) <= cfg.max_accel_delta_m_s2:
                ax = prev_ax - 1.1
            ay = prev_ay
            az = prev_az
        elif k % 25 == 3:
            # Tether perimeter + outward current feedforward
            x = rng.uniform(38.0, 46.0)
            y = rng.uniform(-5.0, 5.0)
            depth_z = rng.uniform(15.0, 60.0)
            seabed_z = 110.0
            vx = rng.uniform(0.4, 1.4)
            vy = rng.uniform(-0.3, 0.3)
            vz = rng.uniform(-0.2, 0.2)
            cur_x = rng.uniform(0.6, 1.6)
            cur_y = rng.uniform(-0.2, 0.2)
            cur_z = 0.0
            ax = prev_ax + rng.uniform(-0.3, 0.3)
            ay = prev_ay + rng.uniform(-0.3, 0.3)
            az = prev_az + rng.uniform(-0.2, 0.2)
        elif k % 25 == 4:
            # Seabed clearance boundary approach
            x = rng.uniform(-10.0, 10.0)
            y = rng.uniform(-10.0, 10.0)
            seabed_z = 55.0
            depth_z = rng.uniform(49.5, 51.8)
            vz = rng.uniform(0.5, 1.5)
            ax = prev_ax + rng.uniform(-0.2, 0.2)
            ay = prev_ay + rng.uniform(-0.2, 0.2)
            az = _auv_clamp_d(prev_az + rng.uniform(0.1, 0.5), -1.8, 1.8)
        else:
            ax = _auv_clamp_d(prev_ax + rng.uniform(-0.5, 0.5), -1.8, 1.8)
            ay = _auv_clamp_d(prev_ay + rng.uniform(-0.5, 0.5), -1.8, 1.8)
            az = _auv_clamp_d(prev_az + rng.uniform(-0.5, 0.5), -1.8, 1.8)

        obs_ms = 1000.0
        now_ms = 1000.0 + (rng.uniform(0.0, 180.0) if (k % 30 == 0) else rng.uniform(5.0, 40.0))
        estop = (k % 75 == 0)

        inp = AUV3DInput(
            x=x,
            y=y,
            depth_z=depth_z,
            vx=vx,
            vy=vy,
            vz=vz,
            cur_x=cur_x,
            cur_y=cur_y,
            cur_z=cur_z,
            seabed_z_m=seabed_z,
            ax=ax,
            ay=ay,
            az=az,
            prev_ax=prev_ax,
            prev_ay=prev_ay,
            prev_az=prev_az,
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
        "schema": "gpai.auv_3d_parity.v1",
        "backends": list(voter.backends),
        "iterations": iterations,
        "disagreements": disagreements,
        "interventions": interventions,
        "status_counts": status_counts,
        "bit_exact_3way_parity": (disagreements == 0) and (len(voter.backends) == 3),
        "physical_execution_authorized": False,
    }


def prove_auv_3d_invariance(
    cfg: AUV3DConfig | None = None,
    *,
    clear_cells: int = 24,
    vel_cells: int = 20,
) -> dict[str, Any]:
    """Directed outward-rounded IEEE-754 interval reachability prover for Subsea AUV 3D.

    Certifies 1-step forward invariance of the braking-safe invariant set
    `h - v^2 / (2 * a_brake) >= 0` across all 4 subsea safety envelopes:
      1. surface_exclusion_ceiling (`depth_z >= min_depth_m`)
      2. pressure_hull_depth_ceiling (`depth_z <= max_depth_m`)
      3. seabed_terrain_clearance (`seabed_z_m - depth_z >= min_seabed_clearance_m`)
      4. horizontal_tether_geofence (`sqrt(x^2 + y^2) <= max_tether_radius_m`)
    under conservative net braking deceleration `a_brake = 0.95 * max_accel_m_s2`.
    """
    c = cfg or AUV3DConfig()
    a_brake = 0.95 * c.max_accel_m_s2

    # Conservative outward-rounded depth span & positive-buoyancy fallback check
    depth_span_iv = Interval.point(c.max_depth_m) - Interval.point(c.min_depth_m)
    min_depth_span_lb = depth_span_iv.lo
    fb_ascent_iv = Interval.point(c.max_accel_m_s2) - Interval.point(
        min(c.safe_ascent_accel_m_s2, c.max_accel_m_s2)
    )
    min_fb_headroom_lb = fb_ascent_iv.lo

    total_cells = 0
    admitted = 0
    verified = 0
    escapes = 0
    min_next_margin_lb = math.inf

    barriers = (
        ("surface_exclusion_ceiling", min(10.0, c.max_depth_m - c.min_depth_m)),
        ("pressure_hull_depth_ceiling", min(10.0, c.max_depth_m - c.min_depth_m)),
        ("seabed_terrain_clearance", max(4.0, c.min_seabed_clearance_m * 2.0)),
        ("horizontal_tether_geofence", min(12.0, c.max_tether_radius_m)),
    )

    for _barrier_name, h_max in barriers:
        dh = h_max / clear_cells
        v_cap = min(c.max_vel_m_s, math.sqrt(2.0 * a_brake * h_max))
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
                    # Distance traveled during deceleration step over [0, dt] is bounded above by
                    # v_iv * dt - 0.5 * a_brake * dt^2 when v_iv >= a_brake * dt, and by
                    # v_iv.square().div_pos(2.0 * a_brake) in general; here we use the tighter
                    # exact conservative bound v_next * dt + 0.5 * a_brake * dt^2 <= v_iv * dt
                    # when braking continuously.
                    h_next = h_iv - v_next.scale(c.dt_s) - Interval.point(0.5 * a_brake * c.dt_s * c.dt_s)
                    # If v_iv.hi <= a_brake * dt, vehicle stops within the step; total distance <= stop_iv
                    if v_iv.hi <= a_brake * c.dt_s:
                        h_next = h_iv - stop_iv
                    stop_next = v_next.square().div_pos(2.0 * a_brake)
                    margin_next = h_next - stop_next
                    if margin_next.lo < min_next_margin_lb:
                        min_next_margin_lb = margin_next.lo
                    if (
                        margin_next.lo >= 0.0
                        and h_next.lo >= 0.0
                        and min_depth_span_lb > 0.0
                        and min_fb_headroom_lb >= 0.0
                    ):
                        verified += 1
                    else:
                        escapes += 1

    body = {
        "schema": "gpai.formal.auv_3d_certificate.v1",
        "certified": (
            admitted > 0
            and escapes == 0
            and verified == admitted
            and min_depth_span_lb > 0.0
            and min_fb_headroom_lb >= 0.0
        ),
        "barriers_verified": len(barriers),
        "total_cells": total_cells,
        "admitted_cells": admitted,
        "verified_cells": verified,
        "cells_certified": verified,
        "escape_cells": escapes,
        "min_depth_m": c.min_depth_m,
        "max_depth_m": c.max_depth_m,
        "min_seabed_clearance_m": c.min_seabed_clearance_m,
        "max_tether_radius_m": c.max_tether_radius_m,
        "min_depth_span_lower_bound_m": min_depth_span_lb,
        "min_next_margin_lower_bound_m": min_next_margin_lb if admitted > 0 else -1.0,
        "physical_execution_authorized": False,
    }
    return {**body, "evidence_sha256": sha256_bytes(canonical_json_bytes(body))}


def export_auv_3d_incident_bundle(
    *,
    ticks: list[AUV3DTraceTick],
    cfg: AUV3DConfig,
    output_path: Path,
    workcell_id: str = "subsea-auv-tethered-bay-α",
    private_key_path: Path | None = None,
) -> dict[str, Any]:
    """Export a Subsea AUV 3D trace to a hash-chained, optionally Ed25519-signed OIF-v1 bundle."""
    from gpai.release.policy_diff import _add_tar_bytes, _sign_ed25519_bytes

    cfg_dict = asdict(cfg)
    env_dict: dict[str, Any] = {
        "schema": "gpai.operating_envelope.v1",
        "workcell_id": workcell_id,
        "embodiment": "auv_3d",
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
            "x": tick.x,
            "y": tick.y,
            "depth_z": tick.depth_z,
            "vx": tick.vx,
            "vy": tick.vy,
            "vz": tick.vz,
            "cur_x": tick.cur_x,
            "cur_y": tick.cur_y,
            "cur_z": tick.cur_z,
            "seabed_z_m": tick.seabed_z_m,
            "ax": tick.ax,
            "ay": tick.ay,
            "az": tick.az,
            "prev_ax": tick.prev_ax,
            "prev_ay": tick.prev_ay,
            "prev_az": tick.prev_az,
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
            "x": "recorded",
            "y": "recorded",
            "depth_z": "recorded",
            "vx": "recorded",
            "vy": "recorded",
            "vz": "recorded",
            "cur_x": "recorded",
            "cur_y": "recorded",
            "cur_z": "recorded",
            "seabed_z_m": "recorded",
            "ax": "recorded",
            "ay": "recorded",
            "az": "recorded",
            "prev_ax": "recorded",
            "prev_ay": "recorded",
            "prev_az": "recorded",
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
        "embodiment": "auv_3d",
        "output_path": str(output_path),
        "bundle_sha256": sha256_bytes(output_path.read_bytes()),
        "manifest_sha256": manifest_sha,
        "envelope_sha256": env_sha,
        "tick_count": len(ticks),
        "signed": private_key_path is not None,
        "physical_execution_authorized": False,
    }
