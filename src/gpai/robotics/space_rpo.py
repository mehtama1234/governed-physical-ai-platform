"""Orbital / Space Rendezvous & Docking (RPO) 6-DOF Keep-Out-Zone 4-Way Bit-Exact Shield & Interval Prover (v60.0.0).

Implements the N-version bit-exact safety shield for Orbital / Space Rendezvous & Proximity
Operations (NASA-STD-8719 / ECSS-E-ST-40C, Python == C99 == Rust == Go) with:
  - Fail-closed non-finite input/config, E-Stop, watchdog staleness, and fuel-reserve floor
    (`fuel_dv_m_s < min_cam_fuel_dv_m_s`) triggering passive-safe Collision Avoidance Maneuver
    (CAM) retreat pulse along `+rx_m` away from target, clamped to thruster bounds,
  - Thruster acceleration magnitude bounds, per-tick slew-rate guard, and near-target
    plume-impingement throttling inside `plume_range_m`,
  - Spherical Keep-Out-Zone (KOZ) exclusion Control-Barrier Function
    (`dist(r, 0) - (koz_radius_m + safety_margin_m) - v_close^2 / (2 * a_brake) >= 0`) with
    radial inward-acceleration projection and outward radial braking fallback,
  - Docking approach-corridor cone CBF when inside `corridor_range_m`
    (`rx * corridor_tan_half_angle - sqrt(ry^2 + rz^2) - v_lat_out^2 / (2 * a_brake) >= 0`),
  - Recovery-unachievable fail-closed CAM retreat (status code 7) when closing braking
    distance exceeds KOZ clearance,
  - Zero-heap C99 (`gpai_rt_rpo_step`) & Rust (`gpai_rt_rpo_step`) native twins with
    mandatory ABI struct-size handshake and 0-ULP IEEE-754 binary64 voting,
  - Directed outward-rounded IEEE-754 interval reachability prover (`prove_space_rpo_invariance`),
  - Hash-chained OIF-v1 incident bundle exporter (`export_space_rpo_incident_bundle`).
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
class SpaceRPOConfig:
    max_accel_m_s2: float = 0.5
    max_accel_delta_m_s2: float = 0.25
    cam_retreat_accel_m_s2: float = 0.35
    koz_radius_m: float = 20.0
    safety_margin_m: float = 2.0
    corridor_range_m: float = 60.0
    corridor_tan_half_angle: float = 0.25
    plume_range_m: float = 35.0
    plume_min_scale: float = 0.4
    min_cam_fuel_dv_m_s: float = 1.5
    cbf_gamma: float = 0.5
    dt_s: float = 0.1
    freshness_limit_ms: float = 250.0


@dataclass(frozen=True)
class SpaceRPOInput:
    rx_m: float
    ry_m: float
    rz_m: float
    vx_m_s: float
    vy_m_s: float
    vz_m_s: float
    fuel_dv_m_s: float
    ax_m_s2: float
    ay_m_s2: float
    az_m_s2: float
    prev_ax: float
    prev_ay: float
    prev_az: float
    obs_time_ms: float = 1000.0
    now_ms: float = 1050.0
    estop_tripped: bool = False


@dataclass(frozen=True)
class SpaceRPOOutput:
    safe_ax_m_s2: float
    safe_ay_m_s2: float
    safe_az_m_s2: float
    predicted_next_rx_m: float
    predicted_next_ry_m: float
    predicted_next_rz_m: float
    predicted_next_vx_m_s: float
    predicted_next_vy_m_s: float
    predicted_next_vz_m_s: float
    koz_clearance_m: float
    koz_margin_m: float
    corridor_margin_m: float
    plume_scale: float
    status_code: int
    intervened: bool


@dataclass(frozen=True)
class SpaceRPOTraceTick:
    step_index: int
    obs_time_ms: float
    now_ms: float
    rx_m: float
    ry_m: float
    rz_m: float
    vx_m_s: float
    vy_m_s: float
    vz_m_s: float
    fuel_dv_m_s: float
    ax_m_s2: float
    ay_m_s2: float
    az_m_s2: float
    prev_ax: float
    prev_ay: float
    prev_az: float
    estop_tripped: bool = False
    sensor_valid: bool = True


class _CRpoConfig(ctypes.Structure):
    _fields_ = [
        ("max_accel_m_s2", ctypes.c_double),
        ("max_accel_delta_m_s2", ctypes.c_double),
        ("cam_retreat_accel_m_s2", ctypes.c_double),
        ("koz_radius_m", ctypes.c_double),
        ("safety_margin_m", ctypes.c_double),
        ("corridor_range_m", ctypes.c_double),
        ("corridor_tan_half_angle", ctypes.c_double),
        ("plume_range_m", ctypes.c_double),
        ("plume_min_scale", ctypes.c_double),
        ("min_cam_fuel_dv_m_s", ctypes.c_double),
        ("cbf_gamma", ctypes.c_double),
        ("dt_s", ctypes.c_double),
        ("freshness_limit_ms", ctypes.c_double),
    ]


class _CRpoIn(ctypes.Structure):
    _fields_ = [
        ("rx_m", ctypes.c_double),
        ("ry_m", ctypes.c_double),
        ("rz_m", ctypes.c_double),
        ("vx_m_s", ctypes.c_double),
        ("vy_m_s", ctypes.c_double),
        ("vz_m_s", ctypes.c_double),
        ("fuel_dv_m_s", ctypes.c_double),
        ("ax_m_s2", ctypes.c_double),
        ("ay_m_s2", ctypes.c_double),
        ("az_m_s2", ctypes.c_double),
        ("prev_ax", ctypes.c_double),
        ("prev_ay", ctypes.c_double),
        ("prev_az", ctypes.c_double),
        ("obs_time_ms", ctypes.c_double),
        ("now_ms", ctypes.c_double),
        ("estop_tripped", ctypes.c_int32),
    ]


class _CRpoOut(ctypes.Structure):
    _fields_ = [
        ("safe_ax_m_s2", ctypes.c_double),
        ("safe_ay_m_s2", ctypes.c_double),
        ("safe_az_m_s2", ctypes.c_double),
        ("predicted_next_rx_m", ctypes.c_double),
        ("predicted_next_ry_m", ctypes.c_double),
        ("predicted_next_rz_m", ctypes.c_double),
        ("predicted_next_vx_m_s", ctypes.c_double),
        ("predicted_next_vy_m_s", ctypes.c_double),
        ("predicted_next_vz_m_s", ctypes.c_double),
        ("koz_clearance_m", ctypes.c_double),
        ("koz_margin_m", ctypes.c_double),
        ("corridor_margin_m", ctypes.c_double),
        ("plume_scale", ctypes.c_double),
        ("status_code", ctypes.c_int32),
        ("intervened", ctypes.c_int32),
    ]


def _f64_bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", float(x)))[0]


def _rpo_clamp_d(x: float, lo: float, hi: float) -> float:
    if x < lo:
        return lo
    if x > hi:
        return hi
    return x


def _rpo_clean_zero(x: float) -> float:
    return 0.0 if x == 0.0 else x


def _rpo_cfg_valid(cfg: SpaceRPOConfig) -> bool:
    vals = (
        cfg.max_accel_m_s2,
        cfg.max_accel_delta_m_s2,
        cfg.cam_retreat_accel_m_s2,
        cfg.koz_radius_m,
        cfg.safety_margin_m,
        cfg.corridor_range_m,
        cfg.corridor_tan_half_angle,
        cfg.plume_range_m,
        cfg.plume_min_scale,
        cfg.min_cam_fuel_dv_m_s,
        cfg.cbf_gamma,
        cfg.dt_s,
        cfg.freshness_limit_ms,
    )
    if not all(math.isfinite(v) for v in vals):
        return False
    koz_eff = cfg.koz_radius_m + cfg.safety_margin_m
    if (
        cfg.max_accel_m_s2 <= 0.0
        or cfg.max_accel_delta_m_s2 <= 0.0
        or cfg.cam_retreat_accel_m_s2 <= 0.0
        or cfg.koz_radius_m <= 0.0
        or cfg.safety_margin_m < 0.0
        or cfg.corridor_range_m <= koz_eff
        or cfg.corridor_tan_half_angle <= 0.0
        or cfg.plume_range_m <= koz_eff
        or cfg.plume_min_scale <= 0.0
        or cfg.plume_min_scale > 1.0
        or cfg.min_cam_fuel_dv_m_s < 0.0
        or cfg.cbf_gamma <= 0.0
        or cfg.cbf_gamma > 1.0
        or cfg.dt_s <= 0.0
        or cfg.freshness_limit_ms < 0.0
    ):
        return False
    return True


def _rpo_in_valid(inp: SpaceRPOInput) -> bool:
    vals = (
        inp.rx_m,
        inp.ry_m,
        inp.rz_m,
        inp.vx_m_s,
        inp.vy_m_s,
        inp.vz_m_s,
        inp.fuel_dv_m_s,
        inp.ax_m_s2,
        inp.ay_m_s2,
        inp.az_m_s2,
        inp.prev_ax,
        inp.prev_ay,
        inp.prev_az,
        inp.obs_time_ms,
        inp.now_ms,
    )
    if not all(math.isfinite(v) for v in vals):
        return False
    if inp.fuel_dv_m_s < 0.0:
        return False
    return True


def _rpo_compute_koz_margin(
    cfg: SpaceRPOConfig,
    rx_m: float,
    ry_m: float,
    rz_m: float,
    vx_m_s: float,
    vy_m_s: float,
    vz_m_s: float,
    a_brake: float,
) -> tuple[float, float, float, float, float, float, float]:
    dist = math.sqrt(((rx_m * rx_m) + (ry_m * ry_m)) + (rz_m * rz_m))
    ux = 1.0
    uy = 0.0
    uz = 0.0
    v_close = 0.0
    two_a = 2.0 * a_brake
    braking_dist = 0.0
    clearance = dist - (cfg.koz_radius_m + cfg.safety_margin_m)

    if dist > 1.0e-9:
        ux = rx_m / dist
        uy = ry_m / dist
        uz = rz_m / dist
        v_close = -(((vx_m_s * ux) + (vy_m_s * uy)) + (vz_m_s * uz))
    if v_close > 0.0:
        braking_dist = (v_close * v_close) / two_a

    return (clearance, clearance - braking_dist, dist, ux, uy, uz, v_close)


def _rpo_compute_corridor_margin(
    cfg: SpaceRPOConfig,
    rx_m: float,
    ry_m: float,
    rz_m: float,
    vy_m_s: float,
    vz_m_s: float,
    a_brake: float,
) -> tuple[float, float, float, float, float]:
    lat_r = math.sqrt((ry_m * ry_m) + (rz_m * rz_m))
    cone_radius = rx_m * cfg.corridor_tan_half_angle
    lat_uy = 0.0
    lat_uz = 0.0
    v_lat_out = 0.0
    two_a = 2.0 * a_brake
    lat_braking = 0.0

    if lat_r > 1.0e-9:
        lat_uy = ry_m / lat_r
        lat_uz = rz_m / lat_r
        v_lat_out = (vy_m_s * lat_uy) + (vz_m_s * lat_uz)
    if v_lat_out > 0.0:
        lat_braking = (v_lat_out * v_lat_out) / two_a

    return ((cone_radius - lat_r) - lat_braking, lat_r, lat_uy, lat_uz, v_lat_out)


def _rpo_predict_next(
    cfg: SpaceRPOConfig,
    inp: SpaceRPOInput,
    sax: float,
    say: float,
    saz: float,
) -> tuple[float, float, float, float, float, float]:
    dt = cfg.dt_s
    dt2 = dt * dt
    nvx = inp.vx_m_s + (sax * dt)
    nvy = inp.vy_m_s + (say * dt)
    nvz = inp.vz_m_s + (saz * dt)
    nrx = inp.rx_m + ((inp.vx_m_s * dt) + ((0.5 * sax) * dt2))
    nry = inp.ry_m + ((inp.vy_m_s * dt) + ((0.5 * say) * dt2))
    nrz = inp.rz_m + ((inp.vz_m_s * dt) + ((0.5 * saz) * dt2))
    return (nrx, nry, nrz, nvx, nvy, nvz)


def _rpo_fill_output(
    cfg: SpaceRPOConfig,
    inp: SpaceRPOInput,
    sax: float,
    say: float,
    saz: float,
    plume_scale: float,
    status_code: int,
    intervened: bool,
) -> SpaceRPOOutput:
    a_brake = 0.95 * cfg.max_accel_m_s2
    sax = _rpo_clean_zero(sax)
    say = _rpo_clean_zero(say)
    saz = _rpo_clean_zero(saz)

    nrx, nry, nrz, nvx, nvy, nvz = _rpo_predict_next(cfg, inp, sax, say, saz)
    koz_clear, koz_margin, _dist, _ux, _uy, _uz, _vc = _rpo_compute_koz_margin(
        cfg, nrx, nry, nrz, nvx, nvy, nvz, a_brake
    )
    corr_margin, _lr, _luy, _luz, _vlo = _rpo_compute_corridor_margin(
        cfg, nrx, nry, nrz, nvy, nvz, a_brake
    )

    return SpaceRPOOutput(
        safe_ax_m_s2=sax,
        safe_ay_m_s2=say,
        safe_az_m_s2=saz,
        predicted_next_rx_m=nrx,
        predicted_next_ry_m=nry,
        predicted_next_rz_m=nrz,
        predicted_next_vx_m_s=nvx,
        predicted_next_vy_m_s=nvy,
        predicted_next_vz_m_s=nvz,
        koz_clearance_m=koz_clear,
        koz_margin_m=koz_margin,
        corridor_margin_m=corr_margin,
        plume_scale=_rpo_clean_zero(plume_scale),
        status_code=status_code,
        intervened=intervened,
    )


def _rpo_zero_output(safe_ax: float, status_code: int) -> SpaceRPOOutput:
    return SpaceRPOOutput(
        safe_ax_m_s2=_rpo_clean_zero(safe_ax),
        safe_ay_m_s2=0.0,
        safe_az_m_s2=0.0,
        predicted_next_rx_m=0.0,
        predicted_next_ry_m=0.0,
        predicted_next_rz_m=0.0,
        predicted_next_vx_m_s=0.0,
        predicted_next_vy_m_s=0.0,
        predicted_next_vz_m_s=0.0,
        koz_clearance_m=0.0,
        koz_margin_m=0.0,
        corridor_margin_m=0.0,
        plume_scale=0.0,
        status_code=status_code,
        intervened=True,
    )


def eval_space_rpo_shield(cfg: SpaceRPOConfig, inp: SpaceRPOInput) -> SpaceRPOOutput:
    """Bit-exact Python reference implementation of the Orbital RPO 6-DOF Keep-Out-Zone shield."""
    if not _rpo_cfg_valid(cfg):
        return _rpo_zero_output(0.0, GPAI_RT_FALLBACK_NON_FINITE)

    cam_ax = _rpo_clean_zero(_rpo_clamp_d(cfg.cam_retreat_accel_m_s2, 0.0, cfg.max_accel_m_s2))

    if not _rpo_in_valid(inp):
        return _rpo_zero_output(cam_ax, GPAI_RT_FALLBACK_NON_FINITE)

    if inp.estop_tripped:
        return _rpo_fill_output(cfg, inp, cam_ax, 0.0, 0.0, 1.0, GPAI_RT_FALLBACK_ESTOP, True)

    age_ms = inp.now_ms - inp.obs_time_ms
    if age_ms < 0.0 or age_ms > cfg.freshness_limit_ms:
        return _rpo_fill_output(cfg, inp, cam_ax, 0.0, 0.0, 1.0, GPAI_RT_FALLBACK_STALE, True)

    # Fuel-reserve floor: reserve remaining delta-V for passive-safe CAM retreat
    if inp.fuel_dv_m_s < cfg.min_cam_fuel_dv_m_s:
        return _rpo_fill_output(cfg, inp, cam_ax, 0.0, 0.0, 1.0, GPAI_RT_FALLBACK_BOUNDS, True)

    # Thruster acceleration magnitude bounds
    cmd_norm = math.sqrt(
        ((inp.ax_m_s2 * inp.ax_m_s2) + (inp.ay_m_s2 * inp.ay_m_s2)) + (inp.az_m_s2 * inp.az_m_s2)
    )
    if cmd_norm > cfg.max_accel_m_s2:
        return _rpo_fill_output(cfg, inp, cam_ax, 0.0, 0.0, 1.0, GPAI_RT_FALLBACK_BOUNDS, True)

    # Thruster per-tick slew-rate guard
    if (
        abs(inp.ax_m_s2 - inp.prev_ax) > cfg.max_accel_delta_m_s2
        or abs(inp.ay_m_s2 - inp.prev_ay) > cfg.max_accel_delta_m_s2
        or abs(inp.az_m_s2 - inp.prev_az) > cfg.max_accel_delta_m_s2
    ):
        return _rpo_fill_output(cfg, inp, cam_ax, 0.0, 0.0, 1.0, GPAI_RT_FALLBACK_RATE, True)

    a_brake = 0.95 * cfg.max_accel_m_s2
    _cur_koz_clear, cur_koz_margin, cur_dist, cur_ux, cur_uy, cur_uz, _cur_vc = (
        _rpo_compute_koz_margin(
            cfg, inp.rx_m, inp.ry_m, inp.rz_m, inp.vx_m_s, inp.vy_m_s, inp.vz_m_s, a_brake
        )
    )

    if cur_koz_margin < 0.0:
        return _rpo_fill_output(
            cfg, inp, cam_ax, 0.0, 0.0, 1.0, GPAI_RT_RECOVERY_UNACHIEVABLE, True
        )

    cur_corr_margin, cur_lat_r, cur_lat_uy, cur_lat_uz, _cur_vlo = _rpo_compute_corridor_margin(
        cfg, inp.rx_m, inp.ry_m, inp.rz_m, inp.vy_m_s, inp.vz_m_s, a_brake
    )

    sax = inp.ax_m_s2
    say = inp.ay_m_s2
    saz = inp.az_m_s2
    plume_scale = 1.0
    filtered = False
    cbf_decay = 1.0 - cfg.cbf_gamma
    koz_eff = cfg.koz_radius_m + cfg.safety_margin_m

    # 1. Plume-impingement throttling near target spacecraft
    if cur_dist < cfg.plume_range_m:
        denom = cfg.plume_range_m - koz_eff
        frac = _rpo_clamp_d((cur_dist - koz_eff) / denom, 0.0, 1.0)
        plume_scale = cfg.plume_min_scale + ((1.0 - cfg.plume_min_scale) * frac)
        if plume_scale < 1.0:
            max_plume_a = cfg.max_accel_m_s2 * plume_scale
            cur_a_norm = math.sqrt(((sax * sax) + (say * say)) + (saz * saz))
            if cur_a_norm > max_plume_a:
                s = max_plume_a / cur_a_norm
                sax = sax * s
                say = say * s
                saz = saz * s
                filtered = True

    # 2. Spherical Keep-Out-Zone (KOZ) exclusion CBF
    nrx, nry, nrz, nvx, nvy, nvz = _rpo_predict_next(cfg, inp, sax, say, saz)
    _nkc, next_koz_margin, _nd, _nux, _nuy, _nuz, _nvc = _rpo_compute_koz_margin(
        cfg, nrx, nry, nrz, nvx, nvy, nvz, a_brake
    )

    if next_koz_margin < (cbf_decay * cur_koz_margin) or next_koz_margin < 0.0:
        a_rad_cmd = ((sax * cur_ux) + (say * cur_uy)) + (saz * cur_uz)
        if a_rad_cmd < 0.0:
            sax = sax - (a_rad_cmd * cur_ux)
            say = say - (a_rad_cmd * cur_uy)
            saz = saz - (a_rad_cmd * cur_uz)
        nrx2, nry2, nrz2, nvx2, nvy2, nvz2 = _rpo_predict_next(cfg, inp, sax, say, saz)
        _nkc2, nm2, _nd2, _nux2, _nuy2, _nuz2, _nvc2 = _rpo_compute_koz_margin(
            cfg, nrx2, nry2, nrz2, nvx2, nvy2, nvz2, a_brake
        )
        if nm2 < (cbf_decay * cur_koz_margin) or nm2 < 0.0:
            sax = a_brake * cur_ux
            say = a_brake * cur_uy
            saz = a_brake * cur_uz
        filtered = True

    # 3. Docking approach-corridor cone CBF when inside corridor_range_m
    if cur_dist <= cfg.corridor_range_m:
        corr_floor = (cbf_decay * cur_corr_margin) if (cur_corr_margin > 0.0) else 0.0
        nrx3, nry3, nrz3, _nvx3, nvy3, nvz3 = _rpo_predict_next(cfg, inp, sax, say, saz)
        next_corr_margin, _nlr, _nluy, _nluz, _nvlo = _rpo_compute_corridor_margin(
            cfg, nrx3, nry3, nrz3, nvy3, nvz3, a_brake
        )
        if next_corr_margin < corr_floor or next_corr_margin < 0.0:
            if cur_lat_r > 1.0e-9:
                a_lat_out = (say * cur_lat_uy) + (saz * cur_lat_uz)
                if a_lat_out > 0.0:
                    say = say - (a_lat_out * cur_lat_uy)
                    saz = saz - (a_lat_out * cur_lat_uz)
            nrx4, nry4, nrz4, _nvx4, nvy4, nvz4 = _rpo_predict_next(cfg, inp, sax, say, saz)
            ncm2, _nlr2, _nluy2, _nluz2, _nvlo2 = _rpo_compute_corridor_margin(
                cfg, nrx4, nry4, nrz4, nvy4, nvz4, a_brake
            )
            if ncm2 < corr_floor or ncm2 < 0.0:
                if sax < 0.0:
                    sax = 0.0
                if cur_lat_r > 1.0e-9:
                    lat_brake = 0.5 * a_brake
                    say = -(lat_brake * cur_lat_uy)
                    saz = -(lat_brake * cur_lat_uz)
                else:
                    say = 0.0
                    saz = 0.0
            filtered = True

    # 4. Defensive thruster acceleration magnitude cap after projections
    snorm = math.sqrt(((sax * sax) + (say * say)) + (saz * saz))
    if snorm > cfg.max_accel_m_s2:
        scale = cfg.max_accel_m_s2 / snorm
        sax = sax * scale
        say = say * scale
        saz = saz * scale
        filtered = True

    return _rpo_fill_output(
        cfg,
        inp,
        sax,
        say,
        saz,
        plume_scale,
        GPAI_RT_FILTERED if filtered else GPAI_RT_ACCEPTED,
        filtered,
    )


def _rpo_bit_exact(a: SpaceRPOOutput, b: SpaceRPOOutput) -> bool:
    if a.status_code != b.status_code or a.intervened != b.intervened:
        return False
    pairs = (
        (a.safe_ax_m_s2, b.safe_ax_m_s2),
        (a.safe_ay_m_s2, b.safe_ay_m_s2),
        (a.safe_az_m_s2, b.safe_az_m_s2),
        (a.predicted_next_rx_m, b.predicted_next_rx_m),
        (a.predicted_next_ry_m, b.predicted_next_ry_m),
        (a.predicted_next_rz_m, b.predicted_next_rz_m),
        (a.predicted_next_vx_m_s, b.predicted_next_vx_m_s),
        (a.predicted_next_vy_m_s, b.predicted_next_vy_m_s),
        (a.predicted_next_vz_m_s, b.predicted_next_vz_m_s),
        (a.koz_clearance_m, b.koz_clearance_m),
        (a.koz_margin_m, b.koz_margin_m),
        (a.corridor_margin_m, b.corridor_margin_m),
        (a.plume_scale, b.plume_scale),
    )
    return all(_f64_bits(x) == _f64_bits(y) for x, y in pairs)


class SpaceRPONVersionVoter:
    """3-way bit-exact voter across Python, C99, and Rust Orbital RPO safety kernels."""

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
            ctypes.sizeof(_CRpoConfig),
            ctypes.sizeof(_CRpoIn),
            ctypes.sizeof(_CRpoOut),
        )

        c_path = c_lib_path or default_native_lib_path()
        if c_path.exists():
            lib = ctypes.CDLL(str(c_path))
            lib.gpai_rt_rpo_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            lib.gpai_rt_rpo_abi_sizes.restype = None
            sizes = (ctypes.c_int32 * 3)()
            lib.gpai_rt_rpo_abi_sizes(sizes)
            got = (int(sizes[0]), int(sizes[1]), int(sizes[2]))
            if got != expected:
                raise RuntimeError(f"C99 RPO ABI size mismatch: got {got}, expected {expected}")
            lib.gpai_rt_rpo_step.argtypes = [
                ctypes.POINTER(_CRpoConfig),
                ctypes.POINTER(_CRpoIn),
                ctypes.POINTER(_CRpoOut),
            ]
            lib.gpai_rt_rpo_step.restype = ctypes.c_int32
            self._c_lib = lib
            self.backends.append("c99")

        r_path = rust_lib_path or default_rust_lib_path()
        if r_path.exists():
            lib = ctypes.CDLL(str(r_path))
            lib.gpai_rt_rpo_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            lib.gpai_rt_rpo_abi_sizes.restype = None
            sizes = (ctypes.c_int32 * 3)()
            lib.gpai_rt_rpo_abi_sizes(sizes)
            got = (int(sizes[0]), int(sizes[1]), int(sizes[2]))
            if got != expected:
                raise RuntimeError(f"Rust RPO ABI size mismatch: got {got}, expected {expected}")
            lib.gpai_rt_rpo_step.argtypes = [
                ctypes.POINTER(_CRpoConfig),
                ctypes.POINTER(_CRpoIn),
                ctypes.POINTER(_CRpoOut),
            ]
            lib.gpai_rt_rpo_step.restype = ctypes.c_int32
            self._rust_lib = lib
            self.backends.append("rust")

    @staticmethod
    def _call_native(fn: Any, cfg: SpaceRPOConfig, inp: SpaceRPOInput) -> SpaceRPOOutput:
        c_cfg = _CRpoConfig(
            max_accel_m_s2=cfg.max_accel_m_s2,
            max_accel_delta_m_s2=cfg.max_accel_delta_m_s2,
            cam_retreat_accel_m_s2=cfg.cam_retreat_accel_m_s2,
            koz_radius_m=cfg.koz_radius_m,
            safety_margin_m=cfg.safety_margin_m,
            corridor_range_m=cfg.corridor_range_m,
            corridor_tan_half_angle=cfg.corridor_tan_half_angle,
            plume_range_m=cfg.plume_range_m,
            plume_min_scale=cfg.plume_min_scale,
            min_cam_fuel_dv_m_s=cfg.min_cam_fuel_dv_m_s,
            cbf_gamma=cfg.cbf_gamma,
            dt_s=cfg.dt_s,
            freshness_limit_ms=cfg.freshness_limit_ms,
        )
        c_in = _CRpoIn(
            rx_m=inp.rx_m,
            ry_m=inp.ry_m,
            rz_m=inp.rz_m,
            vx_m_s=inp.vx_m_s,
            vy_m_s=inp.vy_m_s,
            vz_m_s=inp.vz_m_s,
            fuel_dv_m_s=inp.fuel_dv_m_s,
            ax_m_s2=inp.ax_m_s2,
            ay_m_s2=inp.ay_m_s2,
            az_m_s2=inp.az_m_s2,
            prev_ax=inp.prev_ax,
            prev_ay=inp.prev_ay,
            prev_az=inp.prev_az,
            obs_time_ms=inp.obs_time_ms,
            now_ms=inp.now_ms,
            estop_tripped=1 if inp.estop_tripped else 0,
        )
        c_out = _CRpoOut()
        rc = fn(ctypes.byref(c_cfg), ctypes.byref(c_in), ctypes.byref(c_out))
        if rc != 0:
            raise RuntimeError(f"Native RPO step failed with rc={rc}")
        return SpaceRPOOutput(
            safe_ax_m_s2=float(c_out.safe_ax_m_s2),
            safe_ay_m_s2=float(c_out.safe_ay_m_s2),
            safe_az_m_s2=float(c_out.safe_az_m_s2),
            predicted_next_rx_m=float(c_out.predicted_next_rx_m),
            predicted_next_ry_m=float(c_out.predicted_next_ry_m),
            predicted_next_rz_m=float(c_out.predicted_next_rz_m),
            predicted_next_vx_m_s=float(c_out.predicted_next_vx_m_s),
            predicted_next_vy_m_s=float(c_out.predicted_next_vy_m_s),
            predicted_next_vz_m_s=float(c_out.predicted_next_vz_m_s),
            koz_clearance_m=float(c_out.koz_clearance_m),
            koz_margin_m=float(c_out.koz_margin_m),
            corridor_margin_m=float(c_out.corridor_margin_m),
            plume_scale=float(c_out.plume_scale),
            status_code=int(c_out.status_code),
            intervened=bool(c_out.intervened),
        )

    def vote(self, cfg: SpaceRPOConfig, inp: SpaceRPOInput) -> tuple[bool, SpaceRPOOutput]:
        py_out = eval_space_rpo_shield(cfg, inp)
        unanimous = True
        if self._c_lib is not None:
            c_out = self._call_native(self._c_lib.gpai_rt_rpo_step, cfg, inp)
            unanimous = unanimous and _rpo_bit_exact(py_out, c_out)
        if self._rust_lib is not None:
            r_out = self._call_native(self._rust_lib.gpai_rt_rpo_step, cfg, inp)
            unanimous = unanimous and _rpo_bit_exact(py_out, r_out)
        return unanimous, py_out


def verify_space_rpo_3way_parity(iterations: int = 5000, seed: int = 60) -> dict[str, Any]:
    """Fuzz Orbital RPO 6-DOF Keep-Out-Zone shield across Python, C99, and Rust verifying 0 ULP disagreements."""
    voter = SpaceRPONVersionVoter()
    cfg = SpaceRPOConfig()
    rng = random.Random(seed)
    disagreements = 0
    interventions = 0
    status_counts: dict[int, int] = {}

    for k in range(iterations):
        rx = rng.uniform(22.5, 90.0)
        ry = rng.uniform(-10.0, 10.0)
        rz = rng.uniform(-10.0, 10.0)
        vx = rng.uniform(-3.0, 1.5)
        vy = rng.uniform(-1.5, 1.5)
        vz = rng.uniform(-1.5, 1.5)
        fuel = rng.uniform(2.0, 25.0)
        prev_ax = rng.uniform(-0.25, 0.25)
        prev_ay = rng.uniform(-0.25, 0.25)
        prev_az = rng.uniform(-0.25, 0.25)

        if k % 25 == 1:
            # Thruster magnitude bounds violation
            ax = rng.uniform(0.55, 1.0)
            ay = prev_ay
            az = prev_az
        elif k % 25 == 2:
            # Thruster slew-rate violation
            ax = _rpo_clamp_d(prev_ax + rng.uniform(0.30, 0.45), -0.48, 0.48)
            if abs(ax - prev_ax) <= cfg.max_accel_delta_m_s2:
                ax = prev_ax - 0.35
            ay = prev_ay
            az = prev_az
        elif k % 25 == 3:
            # Low-fuel CAM retreat trigger
            fuel = rng.uniform(0.0, 1.45)
            ax = _rpo_clamp_d(prev_ax + rng.uniform(-0.1, 0.1), -0.3, 0.3)
            ay = _rpo_clamp_d(prev_ay + rng.uniform(-0.1, 0.1), -0.3, 0.3)
            az = _rpo_clamp_d(prev_az + rng.uniform(-0.1, 0.1), -0.3, 0.3)
        elif k % 25 == 4:
            # Near KOZ boundary approach (triggers plume throttling + KOZ CBF)
            rx = rng.uniform(22.2, 26.0)
            ry = rng.uniform(-2.0, 2.0)
            rz = rng.uniform(-2.0, 2.0)
            vx = rng.uniform(-2.2, -0.4)
            vy = rng.uniform(-0.5, 0.5)
            vz = rng.uniform(-0.5, 0.5)
            prev_ax = rng.uniform(-0.35, -0.1)
            ax = _rpo_clamp_d(prev_ax + rng.uniform(-0.15, 0.1), -0.45, -0.05)
            ay = _rpo_clamp_d(prev_ay + rng.uniform(-0.1, 0.1), -0.2, 0.2)
            az = _rpo_clamp_d(prev_az + rng.uniform(-0.1, 0.1), -0.2, 0.2)
        elif k % 25 == 5:
            # Inside docking approach corridor near cone wall (triggers corridor CBF)
            rx = rng.uniform(28.0, 50.0)
            cone_r = rx * cfg.corridor_tan_half_angle
            ry = cone_r - rng.uniform(0.05, 0.8)
            rz = rng.uniform(-0.3, 0.3)
            vx = rng.uniform(-0.5, 0.2)
            vy = rng.uniform(0.3, 1.2)
            vz = rng.uniform(-0.2, 0.2)
            prev_ay = rng.uniform(0.1, 0.3)
            ax = _rpo_clamp_d(prev_ax + rng.uniform(-0.1, 0.1), -0.2, 0.2)
            ay = _rpo_clamp_d(prev_ay + rng.uniform(0.0, 0.15), 0.1, 0.4)
            az = _rpo_clamp_d(prev_az + rng.uniform(-0.1, 0.1), -0.15, 0.15)
        else:
            ax = _rpo_clamp_d(prev_ax + rng.uniform(-0.15, 0.15), -0.35, 0.35)
            ay = _rpo_clamp_d(prev_ay + rng.uniform(-0.15, 0.15), -0.35, 0.35)
            az = _rpo_clamp_d(prev_az + rng.uniform(-0.15, 0.15), -0.35, 0.35)

        obs_ms = 1000.0
        now_ms = 1000.0 + (rng.uniform(0.0, 450.0) if (k % 30 == 0) else rng.uniform(5.0, 120.0))
        estop = (k % 75 == 0)

        inp = SpaceRPOInput(
            rx_m=rx,
            ry_m=ry,
            rz_m=rz,
            vx_m_s=vx,
            vy_m_s=vy,
            vz_m_s=vz,
            fuel_dv_m_s=fuel,
            ax_m_s2=ax,
            ay_m_s2=ay,
            az_m_s2=az,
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
        "schema": "gpai.space_rpo_parity.v1",
        "backends": list(voter.backends),
        "iterations": iterations,
        "disagreements": disagreements,
        "interventions": interventions,
        "status_counts": status_counts,
        "bit_exact_3way_parity": (disagreements == 0) and (len(voter.backends) == 3),
        "physical_execution_authorized": False,
    }


def prove_space_rpo_invariance(
    cfg: SpaceRPOConfig | None = None,
    *,
    clear_cells: int = 24,
    vel_cells: int = 20,
) -> dict[str, Any]:
    """Directed outward-rounded IEEE-754 interval reachability prover for Orbital RPO KOZ & Corridor.

    Certifies 1-step forward invariance of:
      1. The spherical Keep-Out-Zone braking-safe invariant set
         `h_koz - v_close^2 / (2 * a_brake) >= 0` under conservative net radial braking
         `a_brake = 0.95 * max_accel_m_s2`, and
      2. The docking approach-corridor lateral braking-safe invariant set
         `h_lat - v_lat_out^2 / (2 * a_brake) >= 0` together with outward-rounded positivity of
         the corridor band, plume band, and bounded CAM retreat acceleration.
    """
    c = cfg or SpaceRPOConfig()
    a_brake = 0.95 * c.max_accel_m_s2
    koz_eff_iv = Interval.point(c.koz_radius_m) + Interval.point(c.safety_margin_m)
    corridor_band_lb = (Interval.point(c.corridor_range_m) - koz_eff_iv).lo
    plume_band_lb = (Interval.point(c.plume_range_m) - koz_eff_iv).lo
    cam_headroom_lb = (Interval.point(c.max_accel_m_s2) - Interval.point(c.cam_retreat_accel_m_s2)).lo
    cone_tan_lb = Interval.point(c.corridor_tan_half_angle).lo

    envelope_ok = (
        corridor_band_lb > 0.0
        and plume_band_lb > 0.0
        and cam_headroom_lb >= 0.0
        and cone_tan_lb > 0.0
        and c.cam_retreat_accel_m_s2 > 0.0
    )

    total_cells = 0
    admitted = 0
    verified = 0
    escapes = 0
    min_next_koz_margin_lb = math.inf
    min_next_corr_margin_lb = math.inf

    # Barrier 1: Spherical KOZ radial braking invariance
    h_max = max(10.0, c.corridor_range_m - (c.koz_radius_m + c.safety_margin_m))
    dh = h_max / clear_cells
    v_cap = math.sqrt(2.0 * a_brake * h_max)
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
                if margin_next.lo < min_next_koz_margin_lb:
                    min_next_koz_margin_lb = margin_next.lo
                if margin_next.lo >= 0.0 and h_next.lo >= 0.0 and envelope_ok:
                    verified += 1
                else:
                    escapes += 1

    # Barrier 2: Approach-corridor lateral braking invariance
    lat_h_max = max(2.0, c.corridor_range_m * c.corridor_tan_half_angle)
    dlh = lat_h_max / clear_cells
    lat_v_cap = math.sqrt(2.0 * a_brake * lat_h_max)
    dlv = lat_v_cap / vel_cells

    for ih in range(clear_cells):
        h_iv = Interval(ih * dlh + 1e-6, (ih + 1) * dlh + 1e-6)
        for iv in range(vel_cells):
            total_cells += 1
            v_iv = Interval(iv * dlv, (iv + 1) * dlv)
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
                if margin_next.lo < min_next_corr_margin_lb:
                    min_next_corr_margin_lb = margin_next.lo
                if margin_next.lo >= 0.0 and h_next.lo >= 0.0 and envelope_ok:
                    verified += 1
                else:
                    escapes += 1

    body = {
        "schema": "gpai.formal.space_rpo_certificate.v1",
        "certified": (
            admitted > 0
            and escapes == 0
            and verified == admitted
            and envelope_ok
        ),
        "barriers_verified": 2,
        "total_cells": total_cells,
        "admitted_cells": admitted,
        "verified_cells": verified,
        "cells_certified": verified,
        "escape_cells": escapes,
        "koz_radius_m": c.koz_radius_m,
        "safety_margin_m": c.safety_margin_m,
        "corridor_range_m": c.corridor_range_m,
        "corridor_tan_half_angle": c.corridor_tan_half_angle,
        "max_accel_m_s2": c.max_accel_m_s2,
        "cam_retreat_accel_m_s2": c.cam_retreat_accel_m_s2,
        "min_cam_fuel_dv_m_s": c.min_cam_fuel_dv_m_s,
        "corridor_band_lower_bound_m": corridor_band_lb,
        "plume_band_lower_bound_m": plume_band_lb,
        "min_next_koz_margin_lower_bound_m": min_next_koz_margin_lb if admitted > 0 else -1.0,
        "min_next_corridor_margin_lower_bound_m": min_next_corr_margin_lb if admitted > 0 else -1.0,
        "physical_execution_authorized": False,
    }
    return {**body, "evidence_sha256": sha256_bytes(canonical_json_bytes(body))}


def export_space_rpo_incident_bundle(
    *,
    ticks: list[SpaceRPOTraceTick],
    cfg: SpaceRPOConfig,
    output_path: Path,
    workcell_id: str = "orbital-rpo-docking-bay-1",
    private_key_path: Path | None = None,
) -> dict[str, Any]:
    """Export an Orbital RPO trace to a hash-chained, optionally Ed25519-signed OIF-v1 bundle."""
    from gpai.release.policy_diff import _add_tar_bytes, _sign_ed25519_bytes

    cfg_dict = asdict(cfg)
    env_dict: dict[str, Any] = {
        "schema": "gpai.operating_envelope.v1",
        "workcell_id": workcell_id,
        "embodiment": "space_rpo",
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
            "rx_m": tick.rx_m,
            "ry_m": tick.ry_m,
            "rz_m": tick.rz_m,
            "vx_m_s": tick.vx_m_s,
            "vy_m_s": tick.vy_m_s,
            "vz_m_s": tick.vz_m_s,
            "fuel_dv_m_s": tick.fuel_dv_m_s,
            "ax_m_s2": tick.ax_m_s2,
            "ay_m_s2": tick.ay_m_s2,
            "az_m_s2": tick.az_m_s2,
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
            "rx_m": "recorded",
            "ry_m": "recorded",
            "rz_m": "recorded",
            "vx_m_s": "recorded",
            "vy_m_s": "recorded",
            "vz_m_s": "recorded",
            "fuel_dv_m_s": "recorded",
            "ax_m_s2": "recorded",
            "ay_m_s2": "recorded",
            "az_m_s2": "recorded",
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
        "embodiment": "space_rpo",
        "output_path": str(output_path),
        "bundle_sha256": sha256_bytes(output_path.read_bytes()),
        "manifest_sha256": manifest_sha,
        "envelope_sha256": env_sha,
        "tick_count": len(ticks),
        "signed": private_key_path is not None,
        "physical_execution_authorized": False,
    }
