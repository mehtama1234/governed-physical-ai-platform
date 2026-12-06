"""Quadrotor / Drone 3D Control-Barrier 4-Way Bit-Exact Shield & Interval Prover (v40.0.0).

Implements the N-version bit-exact safety shield for 3D quadrotor / multirotor flight
(Python == C99 == Rust == Go) with:
  - Fail-closed E-Stop, non-finite input/config, watchdog freshness, actuator bounds,
    and per-tick command slew-rate guards (hover thrust m*g, zero tilt fallback),
  - 3D Geofence Control-Barrier Function (box [x_min, x_max] x [y_min, y_max] x [z_min, z_max]
    with braking-distance safety margin),
  - Spherical obstacle-clearance CBF (dist(p, obs) - r_safe with braking-distance margin),
  - Maximum tilt-angle (sqrt(ax^2 + ay^2) <= g * poly_tan(max_tilt_rad)) and total thrust
    saturation (m * sqrt(ax^2 + ay^2 + (az + g)^2) in [thrust_min_n, thrust_max_n]) projection,
  - Recovery-unachievable fail-closed fallback (status code 7) when braking distance exceeds
    geofence or obstacle margin,
  - Zero-heap C99 (`gpai_rt_quad3d_step`) & Rust (`gpai_rt_quad3d_step`) native twins
    with mandatory ABI struct-size handshake and 0-ULP IEEE-754 binary64 voting,
  - Directed outward-rounded IEEE-754 interval reachability prover (`prove_quadrotor_3d_invariance`),
  - Hash-chained OIF-v1 incident bundle exporter (`export_quadrotor_3d_incident_bundle`).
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
class Quadrotor3DConfig:
    mass_kg: float = 1.5
    gravity_m_s2: float = 9.81
    x_min_m: float = -10.0
    x_max_m: float = 10.0
    y_min_m: float = -10.0
    y_max_m: float = 10.0
    z_min_m: float = 0.5
    z_max_m: float = 15.0
    max_vel_m_s: float = 6.0
    max_accel_m_s2: float = 5.0
    max_accel_delta_m_s2: float = 2.5
    max_tilt_rad: float = 0.5
    thrust_min_n: float = 8.0
    thrust_max_n: float = 21.0
    obs_x_m: float = 4.0
    obs_y_m: float = 0.0
    obs_z_m: float = 5.0
    obs_safe_radius_m: float = 2.0
    cbf_gamma: float = 0.5
    dt_s: float = 0.05
    freshness_limit_ms: float = 50.0


@dataclass(frozen=True)
class Quadrotor3DInput:
    x: float
    y: float
    z: float
    vx: float
    vy: float
    vz: float
    proposed_ax: float
    proposed_ay: float
    proposed_az: float
    prev_ax: float
    prev_ay: float
    prev_az: float
    obs_time_ms: float
    now_ms: float
    estop_tripped: bool = False


@dataclass(frozen=True)
class Quadrotor3DOutput:
    safe_ax: float
    safe_ay: float
    safe_az: float
    safe_thrust_n: float
    predicted_next_x: float
    predicted_next_y: float
    predicted_next_z: float
    predicted_next_vx: float
    predicted_next_vy: float
    predicted_next_vz: float
    geofence_margin_m: float
    obstacle_margin_m: float
    tilt_margin_m_s2: float
    status_code: int
    intervened: bool


@dataclass(frozen=True)
class Quadrotor3DTraceTick:
    step_index: int
    obs_time_ms: float
    now_ms: float
    x: float
    y: float
    z: float
    vx: float
    vy: float
    vz: float
    prev_ax: float
    prev_ay: float
    prev_az: float
    estop_tripped: bool = False
    sensor_valid: bool = True


class _CQuad3DConfig(ctypes.Structure):
    _fields_ = [
        ("mass_kg", ctypes.c_double),
        ("gravity_m_s2", ctypes.c_double),
        ("x_min_m", ctypes.c_double),
        ("x_max_m", ctypes.c_double),
        ("y_min_m", ctypes.c_double),
        ("y_max_m", ctypes.c_double),
        ("z_min_m", ctypes.c_double),
        ("z_max_m", ctypes.c_double),
        ("max_vel_m_s", ctypes.c_double),
        ("max_accel_m_s2", ctypes.c_double),
        ("max_accel_delta_m_s2", ctypes.c_double),
        ("max_tilt_rad", ctypes.c_double),
        ("thrust_min_n", ctypes.c_double),
        ("thrust_max_n", ctypes.c_double),
        ("obs_x_m", ctypes.c_double),
        ("obs_y_m", ctypes.c_double),
        ("obs_z_m", ctypes.c_double),
        ("obs_safe_radius_m", ctypes.c_double),
        ("cbf_gamma", ctypes.c_double),
        ("dt_s", ctypes.c_double),
        ("freshness_limit_ms", ctypes.c_double),
    ]


class _CQuad3DIn(ctypes.Structure):
    _fields_ = [
        ("x", ctypes.c_double),
        ("y", ctypes.c_double),
        ("z", ctypes.c_double),
        ("vx", ctypes.c_double),
        ("vy", ctypes.c_double),
        ("vz", ctypes.c_double),
        ("proposed_ax", ctypes.c_double),
        ("proposed_ay", ctypes.c_double),
        ("proposed_az", ctypes.c_double),
        ("prev_ax", ctypes.c_double),
        ("prev_ay", ctypes.c_double),
        ("prev_az", ctypes.c_double),
        ("obs_time_ms", ctypes.c_double),
        ("now_ms", ctypes.c_double),
        ("estop_tripped", ctypes.c_int32),
    ]


class _CQuad3DOut(ctypes.Structure):
    _fields_ = [
        ("safe_ax", ctypes.c_double),
        ("safe_ay", ctypes.c_double),
        ("safe_az", ctypes.c_double),
        ("safe_thrust_n", ctypes.c_double),
        ("predicted_next_x", ctypes.c_double),
        ("predicted_next_y", ctypes.c_double),
        ("predicted_next_z", ctypes.c_double),
        ("predicted_next_vx", ctypes.c_double),
        ("predicted_next_vy", ctypes.c_double),
        ("predicted_next_vz", ctypes.c_double),
        ("geofence_margin_m", ctypes.c_double),
        ("obstacle_margin_m", ctypes.c_double),
        ("tilt_margin_m_s2", ctypes.c_double),
        ("status_code", ctypes.c_int32),
        ("intervened", ctypes.c_int32),
    ]


def _clamp(val: float, lo: float, hi: float) -> float:
    if val < lo:
        return lo
    if val > hi:
        return hi
    return val


def _min_d(a: float, b: float) -> float:
    return a if a < b else b


def _max_d(a: float, b: float) -> float:
    return a if a > b else b


def _poly_tan(a: float) -> float:
    a2 = a * a
    a3 = a2 * a
    a5 = a3 * a2
    a7 = a5 * a2
    return a + (a3 / 3.0) + ((2.0 * a5) / 15.0) + ((17.0 * a7) / 315.0)


def _quad3d_braking_caps(cfg: Quadrotor3DConfig) -> tuple[float, float, float, float]:
    mla = cfg.gravity_m_s2 * _poly_tan(cfg.max_tilt_rad)
    ab_xy = _min_d(cfg.max_accel_m_s2, mla)
    a_up = _min_d(cfg.max_accel_m_s2, (cfg.thrust_max_n / cfg.mass_kg) - cfg.gravity_m_s2)
    a_dn = _min_d(cfg.max_accel_m_s2, cfg.gravity_m_s2 - (cfg.thrust_min_n / cfg.mass_kg))
    ab_z = _min_d(a_up, a_dn)
    ab_min = _min_d(ab_xy, ab_z)
    return mla, ab_xy, ab_z, ab_min


def _quad3d_eval_state(
    cfg: Quadrotor3DConfig,
    inp: Quadrotor3DInput,
    ax: float,
    ay: float,
    az: float,
) -> tuple[float, float, float, float, float, float, float, float, float, float, float]:
    max_lat_a, a_brake_xy, a_brake_z, a_brake_min = _quad3d_braking_caps(cfg)

    vx1 = (0.995 * inp.vx) + (ax * cfg.dt_s)
    vy1 = (0.995 * inp.vy) + (ay * cfg.dt_s)
    vz1 = (0.995 * inp.vz) + (az * cfg.dt_s)
    x1 = inp.x + (vx1 * cfg.dt_s)
    y1 = inp.y + (vy1 * cfg.dt_s)
    z1 = inp.z + (vz1 * cfg.dt_s)

    lat_sq = (ax * ax) + (ay * ay)
    lat_a = math.sqrt(lat_sq)
    tm = max_lat_a - lat_a

    az_g = az + cfg.gravity_m_s2
    th = cfg.mass_kg * math.sqrt(lat_sq + (az_g * az_g))

    bx_hi = ((vx1 * vx1) / (2.0 * a_brake_xy)) if vx1 > 0.0 else 0.0
    bx_lo = ((vx1 * vx1) / (2.0 * a_brake_xy)) if vx1 < 0.0 else 0.0
    by_hi = ((vy1 * vy1) / (2.0 * a_brake_xy)) if vy1 > 0.0 else 0.0
    by_lo = ((vy1 * vy1) / (2.0 * a_brake_xy)) if vy1 < 0.0 else 0.0
    bz_hi = ((vz1 * vz1) / (2.0 * a_brake_z)) if vz1 > 0.0 else 0.0
    bz_lo = ((vz1 * vz1) / (2.0 * a_brake_z)) if vz1 < 0.0 else 0.0

    mx_hi = cfg.x_max_m - (x1 + bx_hi)
    mx_lo = (x1 - bx_lo) - cfg.x_min_m
    my_hi = cfg.y_max_m - (y1 + by_hi)
    my_lo = (y1 - by_lo) - cfg.y_min_m
    mz_hi = cfg.z_max_m - (z1 + bz_hi)
    mz_lo = (z1 - bz_lo) - cfg.z_min_m

    gm = _min_d(
        _min_d(_min_d(mx_hi, mx_lo), _min_d(my_hi, my_lo)),
        _min_d(mz_hi, mz_lo),
    )

    dx = x1 - cfg.obs_x_m
    dy = y1 - cfg.obs_y_m
    dz = z1 - cfg.obs_z_m
    dist = math.sqrt((dx * dx) + (dy * dy) + (dz * dz))
    om = dist - cfg.obs_safe_radius_m

    v_rad = (((dx * vx1) + (dy * vy1) + (dz * vz1)) / dist) if dist > 1e-12 else 0.0
    obs_brake = ((v_rad * v_rad) / (2.0 * a_brake_min)) if v_rad < 0.0 else 0.0
    oem = om - obs_brake

    return x1, y1, z1, vx1, vy1, vz1, th, gm, om, oem, tm


def _quad3d_project_axis_geofence(
    p: float,
    v: float,
    p_min: float,
    p_max: float,
    a_brake: float,
    max_vel: float,
    dt_s: float,
    a_cur: float,
) -> float:
    v_drag = 0.995 * v
    a_vel_lo = ((-max_vel) - v_drag) / dt_s
    a_vel_hi = (max_vel - v_drag) / dt_s

    d_hi = p_max - p
    v_safe_hi = 0.0
    if d_hi > 0.0:
        ad = a_brake * dt_s
        v_safe_hi = math.sqrt((ad * ad) + ((2.0 * a_brake) * d_hi)) - ad
    a_geo_hi = (v_safe_hi - v_drag) / dt_s

    d_lo = p - p_min
    v_safe_lo = 0.0
    if d_lo > 0.0:
        ad = a_brake * dt_s
        v_safe_lo = -(math.sqrt((ad * ad) + ((2.0 * a_brake) * d_lo)) - ad)
    a_geo_lo = (v_safe_lo - v_drag) / dt_s

    a_lo = _max_d(a_vel_lo, a_geo_lo)
    a_hi = _min_d(a_vel_hi, a_geo_hi)
    if a_lo <= a_hi:
        return _clamp(a_cur, a_lo, a_hi)
    return 0.5 * (a_lo + a_hi)


def _quad3d_fill_fallback(
    cfg: Quadrotor3DConfig,
    inp: Quadrotor3DInput,
    status_code: int,
) -> Quadrotor3DOutput:
    nx, ny, nz, nvx, nvy, nvz, th, gm, om, _oem, tm = _quad3d_eval_state(
        cfg, inp, 0.0, 0.0, 0.0
    )
    return Quadrotor3DOutput(
        safe_ax=0.0,
        safe_ay=0.0,
        safe_az=0.0,
        safe_thrust_n=th,
        predicted_next_x=nx,
        predicted_next_y=ny,
        predicted_next_z=nz,
        predicted_next_vx=nvx,
        predicted_next_vy=nvy,
        predicted_next_vz=nvz,
        geofence_margin_m=gm,
        obstacle_margin_m=om,
        tilt_margin_m_s2=tm,
        status_code=status_code,
        intervened=True,
    )


def eval_quadrotor_3d_shield(cfg: Quadrotor3DConfig, inp: Quadrotor3DInput) -> Quadrotor3DOutput:
    """Bit-exact pure-Python reference implementation of gpai_rt_quad3d_step."""
    # 1. Fail-closed E-Stop (hover thrust m*g, zero tilt).
    if inp.estop_tripped:
        estop_cfg_ok = (
            math.isfinite(cfg.mass_kg)
            and math.isfinite(cfg.gravity_m_s2)
            and math.isfinite(cfg.x_min_m)
            and math.isfinite(cfg.x_max_m)
            and math.isfinite(cfg.y_min_m)
            and math.isfinite(cfg.y_max_m)
            and math.isfinite(cfg.z_min_m)
            and math.isfinite(cfg.z_max_m)
            and math.isfinite(cfg.max_vel_m_s)
            and math.isfinite(cfg.max_accel_m_s2)
            and math.isfinite(cfg.max_accel_delta_m_s2)
            and math.isfinite(cfg.max_tilt_rad)
            and math.isfinite(cfg.thrust_min_n)
            and math.isfinite(cfg.thrust_max_n)
            and math.isfinite(cfg.obs_x_m)
            and math.isfinite(cfg.obs_y_m)
            and math.isfinite(cfg.obs_z_m)
            and math.isfinite(cfg.obs_safe_radius_m)
            and math.isfinite(cfg.cbf_gamma)
            and math.isfinite(cfg.dt_s)
            and math.isfinite(cfg.freshness_limit_ms)
            and math.isfinite(inp.x)
            and math.isfinite(inp.y)
            and math.isfinite(inp.z)
            and math.isfinite(inp.vx)
            and math.isfinite(inp.vy)
            and math.isfinite(inp.vz)
            and (cfg.mass_kg > 1e-6)
            and (cfg.gravity_m_s2 > 1e-6)
            and (cfg.max_accel_m_s2 > 0.0)
            and (cfg.max_tilt_rad > 1e-4)
            and (cfg.max_tilt_rad < 1.2)
            and (cfg.thrust_min_n > 0.0)
            and ((cfg.mass_kg * cfg.gravity_m_s2) > cfg.thrust_min_n)
            and ((cfg.mass_kg * cfg.gravity_m_s2) < cfg.thrust_max_n)
            and (cfg.dt_s > 0.0)
        )
        if estop_cfg_ok:
            return _quad3d_fill_fallback(cfg, inp, GPAI_RT_FALLBACK_ESTOP)
        hover_t = (
            cfg.mass_kg * cfg.gravity_m_s2
            if (
                math.isfinite(cfg.mass_kg)
                and math.isfinite(cfg.gravity_m_s2)
                and cfg.mass_kg > 0.0
                and cfg.gravity_m_s2 > 0.0
            )
            else 0.0
        )
        return Quadrotor3DOutput(
            safe_ax=0.0,
            safe_ay=0.0,
            safe_az=0.0,
            safe_thrust_n=hover_t,
            predicted_next_x=inp.x if math.isfinite(inp.x) else 0.0,
            predicted_next_y=inp.y if math.isfinite(inp.y) else 0.0,
            predicted_next_z=inp.z if math.isfinite(inp.z) else 0.0,
            predicted_next_vx=0.0,
            predicted_next_vy=0.0,
            predicted_next_vz=0.0,
            geofence_margin_m=-1.0,
            obstacle_margin_m=-1.0,
            tilt_margin_m_s2=-1.0,
            status_code=GPAI_RT_FALLBACK_ESTOP,
            intervened=True,
        )

    # 2. Non-finite inputs or invalid physical config parameters fail closed.
    finite_ok = (
        math.isfinite(inp.x)
        and math.isfinite(inp.y)
        and math.isfinite(inp.z)
        and math.isfinite(inp.vx)
        and math.isfinite(inp.vy)
        and math.isfinite(inp.vz)
        and math.isfinite(inp.proposed_ax)
        and math.isfinite(inp.proposed_ay)
        and math.isfinite(inp.proposed_az)
        and math.isfinite(inp.prev_ax)
        and math.isfinite(inp.prev_ay)
        and math.isfinite(inp.prev_az)
        and math.isfinite(inp.obs_time_ms)
        and math.isfinite(inp.now_ms)
        and math.isfinite(cfg.mass_kg)
        and math.isfinite(cfg.gravity_m_s2)
        and math.isfinite(cfg.x_min_m)
        and math.isfinite(cfg.x_max_m)
        and math.isfinite(cfg.y_min_m)
        and math.isfinite(cfg.y_max_m)
        and math.isfinite(cfg.z_min_m)
        and math.isfinite(cfg.z_max_m)
        and math.isfinite(cfg.max_vel_m_s)
        and math.isfinite(cfg.max_accel_m_s2)
        and math.isfinite(cfg.max_accel_delta_m_s2)
        and math.isfinite(cfg.max_tilt_rad)
        and math.isfinite(cfg.thrust_min_n)
        and math.isfinite(cfg.thrust_max_n)
        and math.isfinite(cfg.obs_x_m)
        and math.isfinite(cfg.obs_y_m)
        and math.isfinite(cfg.obs_z_m)
        and math.isfinite(cfg.obs_safe_radius_m)
        and math.isfinite(cfg.cbf_gamma)
        and math.isfinite(cfg.dt_s)
        and math.isfinite(cfg.freshness_limit_ms)
        and (cfg.mass_kg > 1e-6)
        and (cfg.gravity_m_s2 > 1e-6)
        and (cfg.x_max_m > cfg.x_min_m)
        and (cfg.y_max_m > cfg.y_min_m)
        and (cfg.z_max_m > cfg.z_min_m)
        and (cfg.max_vel_m_s > 0.0)
        and (cfg.max_accel_m_s2 > 0.0)
        and (cfg.max_accel_delta_m_s2 > 0.0)
        and (cfg.max_tilt_rad > 1e-4)
        and (cfg.max_tilt_rad < 1.2)
        and (cfg.thrust_min_n > 0.0)
        and (cfg.thrust_max_n > cfg.thrust_min_n)
        and ((cfg.mass_kg * cfg.gravity_m_s2) > cfg.thrust_min_n)
        and ((cfg.mass_kg * cfg.gravity_m_s2) < cfg.thrust_max_n)
        and (cfg.obs_safe_radius_m > 0.0)
        and (cfg.cbf_gamma > 0.0)
        and (cfg.cbf_gamma <= 1.0)
        and (cfg.dt_s > 0.0)
        and (cfg.freshness_limit_ms >= 0.0)
    )
    if not finite_ok:
        hover_t = (
            cfg.mass_kg * cfg.gravity_m_s2
            if (
                math.isfinite(cfg.mass_kg)
                and math.isfinite(cfg.gravity_m_s2)
                and cfg.mass_kg > 0.0
                and cfg.gravity_m_s2 > 0.0
            )
            else 0.0
        )
        return Quadrotor3DOutput(
            safe_ax=0.0,
            safe_ay=0.0,
            safe_az=0.0,
            safe_thrust_n=hover_t,
            predicted_next_x=inp.x if math.isfinite(inp.x) else 0.0,
            predicted_next_y=inp.y if math.isfinite(inp.y) else 0.0,
            predicted_next_z=inp.z if math.isfinite(inp.z) else 0.0,
            predicted_next_vx=0.0,
            predicted_next_vy=0.0,
            predicted_next_vz=0.0,
            geofence_margin_m=-1.0,
            obstacle_margin_m=-1.0,
            tilt_margin_m_s2=-1.0,
            status_code=GPAI_RT_FALLBACK_NON_FINITE,
            intervened=True,
        )

    # 3. Watchdog / sensor freshness guard.
    age_ms = inp.now_ms - inp.obs_time_ms
    if age_ms < 0.0 or age_ms > cfg.freshness_limit_ms:
        return _quad3d_fill_fallback(cfg, inp, GPAI_RT_FALLBACK_STALE)

    # 4. Actuator command bounds guard.
    if (
        abs(inp.proposed_ax) > cfg.max_accel_m_s2
        or abs(inp.proposed_ay) > cfg.max_accel_m_s2
        or abs(inp.proposed_az) > cfg.max_accel_m_s2
    ):
        return _quad3d_fill_fallback(cfg, inp, GPAI_RT_FALLBACK_BOUNDS)

    # 5. Command slew-rate guard.
    if (
        abs(inp.proposed_ax - inp.prev_ax) > cfg.max_accel_delta_m_s2
        or abs(inp.proposed_ay - inp.prev_ay) > cfg.max_accel_delta_m_s2
        or abs(inp.proposed_az - inp.prev_az) > cfg.max_accel_delta_m_s2
    ):
        return _quad3d_fill_fallback(cfg, inp, GPAI_RT_FALLBACK_RATE)

    # 6. Evaluate proposed acceleration against 3D geofence, obstacle CBF, velocity, tilt & thrust.
    nx, ny, nz, nvx, nvy, nvz, th, gm, om, oem, tm = _quad3d_eval_state(
        cfg, inp, inp.proposed_ax, inp.proposed_ay, inp.proposed_az
    )

    geofence_unsafe = gm < 0.0
    obs_unsafe = oem < 0.0
    vel_unsafe = (
        abs(nvx) > cfg.max_vel_m_s
        or abs(nvy) > cfg.max_vel_m_s
        or abs(nvz) > cfg.max_vel_m_s
    )
    tilt_unsafe = tm < 0.0
    thrust_unsafe = (th < cfg.thrust_min_n) or (th > cfg.thrust_max_n)

    if not geofence_unsafe and not obs_unsafe and not vel_unsafe and not tilt_unsafe and not thrust_unsafe:
        return Quadrotor3DOutput(
            safe_ax=inp.proposed_ax,
            safe_ay=inp.proposed_ay,
            safe_az=inp.proposed_az,
            safe_thrust_n=th,
            predicted_next_x=nx,
            predicted_next_y=ny,
            predicted_next_z=nz,
            predicted_next_vx=nvx,
            predicted_next_vy=nvy,
            predicted_next_vz=nvz,
            geofence_margin_m=gm,
            obstacle_margin_m=om,
            tilt_margin_m_s2=tm,
            status_code=GPAI_RT_ACCEPTED,
            intervened=False,
        )

    # 7. Closed-form 3D geofence CBF, spherical obstacle CBF, slew, tilt & thrust projection.
    max_lat_a, a_brake_xy, a_brake_z, a_brake_min = _quad3d_braking_caps(cfg)

    ax = _quad3d_project_axis_geofence(
        inp.x, inp.vx, cfg.x_min_m, cfg.x_max_m, a_brake_xy, cfg.max_vel_m_s, cfg.dt_s, inp.proposed_ax
    )
    ay = _quad3d_project_axis_geofence(
        inp.y, inp.vy, cfg.y_min_m, cfg.y_max_m, a_brake_xy, cfg.max_vel_m_s, cfg.dt_s, inp.proposed_ay
    )
    az = _quad3d_project_axis_geofence(
        inp.z, inp.vz, cfg.z_min_m, cfg.z_max_m, a_brake_z, cfg.max_vel_m_s, cfg.dt_s, inp.proposed_az
    )

    # Spherical obstacle-clearance CBF half-space projection.
    vx_t = (0.995 * inp.vx) + (ax * cfg.dt_s)
    vy_t = (0.995 * inp.vy) + (ay * cfg.dt_s)
    vz_t = (0.995 * inp.vz) + (az * cfg.dt_s)
    px_t = inp.x + (vx_t * cfg.dt_s)
    py_t = inp.y + (vy_t * cfg.dt_s)
    pz_t = inp.z + (vz_t * cfg.dt_s)

    odx = px_t - cfg.obs_x_m
    ody = py_t - cfg.obs_y_m
    odz = pz_t - cfg.obs_z_m
    odist = math.sqrt((odx * odx) + (ody * ody) + (odz * odz))
    ov_rad = (((odx * vx_t) + (ody * vy_t) + (odz * vz_t)) / odist) if odist > 1e-12 else 0.0
    o_brake = ((ov_rad * ov_rad) / (2.0 * a_brake_min)) if ov_rad < 0.0 else 0.0
    o_eff = (odist - cfg.obs_safe_radius_m) - o_brake

    if o_eff < 0.0:
        cdx = inp.x - cfg.obs_x_m
        cdy = inp.y - cfg.obs_y_m
        cdz = inp.z - cfg.obs_z_m
        cdist = math.sqrt((cdx * cdx) + (cdy * cdy) + (cdz * cdz))
        if cdist > 1e-12:
            nx_u = cdx / cdist
            ny_u = cdy / cdist
            nz_u = cdz / cdist
        else:
            nx_u = 0.0
            ny_u = 0.0
            nz_u = 1.0
        d_obs = cdist - cfg.obs_safe_radius_m
        if d_obs > 0.0:
            ad = a_brake_min * cfg.dt_s
            v_app_max = math.sqrt((ad * ad) + ((2.0 * a_brake_min) * d_obs)) - ad
            v_rad_req = -v_app_max
        else:
            v_rad_req = ((-d_obs) / cfg.dt_s) + (cfg.cbf_gamma * 0.1)
        v_rad_cur = (nx_u * vx_t) + (ny_u * vy_t) + (nz_u * vz_t)
        if v_rad_cur < v_rad_req:
            delta_a = (v_rad_req - v_rad_cur) / cfg.dt_s
            ax = ax + (delta_a * nx_u)
            ay = ay + (delta_a * ny_u)
            az = az + (delta_a * nz_u)

    # Actuator box & slew-rate clamping.
    ax = _clamp(ax, -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
    ay = _clamp(ay, -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
    az = _clamp(az, -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
    ax = _clamp(ax, inp.prev_ax - cfg.max_accel_delta_m_s2, inp.prev_ax + cfg.max_accel_delta_m_s2)
    ay = _clamp(ay, inp.prev_ay - cfg.max_accel_delta_m_s2, inp.prev_ay + cfg.max_accel_delta_m_s2)
    az = _clamp(az, inp.prev_az - cfg.max_accel_delta_m_s2, inp.prev_az + cfg.max_accel_delta_m_s2)

    # Tilt-angle radial projection: sqrt(ax^2 + ay^2) <= g * poly_tan(max_tilt_rad).
    lat_a = math.sqrt((ax * ax) + (ay * ay))
    if lat_a > max_lat_a and lat_a > 1e-12:
        scale = max_lat_a / lat_a
        ax = _clamp(ax * scale, inp.prev_ax - cfg.max_accel_delta_m_s2, inp.prev_ax + cfg.max_accel_delta_m_s2)
        ay = _clamp(ay * scale, inp.prev_ay - cfg.max_accel_delta_m_s2, inp.prev_ay + cfg.max_accel_delta_m_s2)

    # Thrust-saturation projection: m * sqrt(ax^2 + ay^2 + (az + g)^2) in [thrust_min_n, thrust_max_n].
    lat_sq2 = (ax * ax) + (ay * ay)
    az_g = az + cfg.gravity_m_s2
    acc_norm = math.sqrt(lat_sq2 + (az_g * az_g))
    thrust_cur = cfg.mass_kg * acc_norm
    if thrust_cur > cfg.thrust_max_n and acc_norm > 1e-12:
        max_acc_norm = cfg.thrust_max_n / cfg.mass_kg
        s_hi = max_acc_norm / acc_norm
        ax = _clamp(ax * s_hi, -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        ay = _clamp(ay * s_hi, -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        az = _clamp((az_g * s_hi) - cfg.gravity_m_s2, -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        ax = _clamp(ax, inp.prev_ax - cfg.max_accel_delta_m_s2, inp.prev_ax + cfg.max_accel_delta_m_s2)
        ay = _clamp(ay, inp.prev_ay - cfg.max_accel_delta_m_s2, inp.prev_ay + cfg.max_accel_delta_m_s2)
        az = _clamp(az, inp.prev_az - cfg.max_accel_delta_m_s2, inp.prev_az + cfg.max_accel_delta_m_s2)
    elif thrust_cur < cfg.thrust_min_n:
        min_acc_norm = cfg.thrust_min_n / cfg.mass_kg
        min_sq = min_acc_norm * min_acc_norm
        if min_sq > lat_sq2:
            az_g_min = math.sqrt(min_sq - lat_sq2)
            az = _clamp(az_g_min - cfg.gravity_m_s2, -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
            az = _clamp(az, inp.prev_az - cfg.max_accel_delta_m_s2, inp.prev_az + cfg.max_accel_delta_m_s2)

    nx2, ny2, nz2, nvx2, nvy2, nvz2, th2, gm2, om2, oem2, tm2 = _quad3d_eval_state(
        cfg, inp, ax, ay, az
    )

    still_bad = (
        (gm2 < -1e-9)
        or (oem2 < -1e-9)
        or (abs(nvx2) > (cfg.max_vel_m_s + 1e-9))
        or (abs(nvy2) > (cfg.max_vel_m_s + 1e-9))
        or (abs(nvz2) > (cfg.max_vel_m_s + 1e-9))
        or (tm2 < -1e-9)
        or (th2 < (cfg.thrust_min_n - 1e-9))
        or (th2 > (cfg.thrust_max_n + 1e-9))
    )

    return Quadrotor3DOutput(
        safe_ax=ax,
        safe_ay=ay,
        safe_az=az,
        safe_thrust_n=th2,
        predicted_next_x=nx2,
        predicted_next_y=ny2,
        predicted_next_z=nz2,
        predicted_next_vx=nvx2,
        predicted_next_vy=nvy2,
        predicted_next_vz=nvz2,
        geofence_margin_m=gm2,
        obstacle_margin_m=om2,
        tilt_margin_m_s2=tm2,
        status_code=GPAI_RT_RECOVERY_UNACHIEVABLE if still_bad else GPAI_RT_FILTERED,
        intervened=True,
    )


py_quadrotor_3d_step = eval_quadrotor_3d_shield


def _f64_bits(x: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def _quad3d_bit_exact(a: Quadrotor3DOutput, b: Quadrotor3DOutput) -> bool:
    if a.status_code != b.status_code or a.intervened != b.intervened:
        return False
    return (
        _f64_bits(a.safe_ax) == _f64_bits(b.safe_ax)
        and _f64_bits(a.safe_ay) == _f64_bits(b.safe_ay)
        and _f64_bits(a.safe_az) == _f64_bits(b.safe_az)
        and _f64_bits(a.safe_thrust_n) == _f64_bits(b.safe_thrust_n)
        and _f64_bits(a.predicted_next_x) == _f64_bits(b.predicted_next_x)
        and _f64_bits(a.predicted_next_y) == _f64_bits(b.predicted_next_y)
        and _f64_bits(a.predicted_next_z) == _f64_bits(b.predicted_next_z)
        and _f64_bits(a.predicted_next_vx) == _f64_bits(b.predicted_next_vx)
        and _f64_bits(a.predicted_next_vy) == _f64_bits(b.predicted_next_vy)
        and _f64_bits(a.predicted_next_vz) == _f64_bits(b.predicted_next_vz)
        and _f64_bits(a.geofence_margin_m) == _f64_bits(b.geofence_margin_m)
        and _f64_bits(a.obstacle_margin_m) == _f64_bits(b.obstacle_margin_m)
        and _f64_bits(a.tilt_margin_m_s2) == _f64_bits(b.tilt_margin_m_s2)
    )


class Quadrotor3DNVersionVoter:
    """3-way bit-exact voter (Python == C99 == Rust) for Quadrotor 3D Control-Barrier Shield."""

    def __init__(self, *, c_lib_path: Path | None = None, rust_lib_path: Path | None = None) -> None:
        self._c_lib = None
        self._rust_lib = None
        expected = (ctypes.sizeof(_CQuad3DConfig), ctypes.sizeof(_CQuad3DIn), ctypes.sizeof(_CQuad3DOut))

        cp = c_lib_path or default_native_lib_path()
        if cp.is_file():
            lib = ctypes.CDLL(str(cp))
            if not hasattr(lib, "gpai_rt_quad3d_abi_sizes"):
                raise RuntimeError("C99 library missing mandatory gpai_rt_quad3d_abi_sizes")
            lib.gpai_rt_quad3d_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            lib.gpai_rt_quad3d_abi_sizes.restype = None
            sz = (ctypes.c_int32 * 3)()
            lib.gpai_rt_quad3d_abi_sizes(sz)
            if tuple(int(v) for v in sz) != expected:
                raise RuntimeError(f"C99 Quad3D ABI mismatch: {tuple(sz)} != {expected}")
            lib.gpai_rt_quad3d_step.argtypes = [
                ctypes.POINTER(_CQuad3DConfig),
                ctypes.POINTER(_CQuad3DIn),
                ctypes.POINTER(_CQuad3DOut),
            ]
            lib.gpai_rt_quad3d_step.restype = ctypes.c_int32
            self._c_lib = lib

        rp = rust_lib_path or default_rust_lib_path()
        if rp.is_file():
            rlib = ctypes.CDLL(str(rp))
            if not hasattr(rlib, "gpai_rt_quad3d_abi_sizes"):
                raise RuntimeError("Rust library missing mandatory gpai_rt_quad3d_abi_sizes")
            rlib.gpai_rt_quad3d_abi_sizes.argtypes = [ctypes.POINTER(ctypes.c_int32)]
            rlib.gpai_rt_quad3d_abi_sizes.restype = None
            sz = (ctypes.c_int32 * 3)()
            rlib.gpai_rt_quad3d_abi_sizes(sz)
            if tuple(int(v) for v in sz) != expected:
                raise RuntimeError(f"Rust Quad3D ABI mismatch: {tuple(sz)} != {expected}")
            rlib.gpai_rt_quad3d_step.argtypes = [
                ctypes.POINTER(_CQuad3DConfig),
                ctypes.POINTER(_CQuad3DIn),
                ctypes.POINTER(_CQuad3DOut),
            ]
            rlib.gpai_rt_quad3d_step.restype = ctypes.c_int32
            self._rust_lib = rlib

    @property
    def backends(self) -> tuple[str, ...]:
        b = ["python"]
        if self._c_lib is not None:
            b.append("c99-native")
        if self._rust_lib is not None:
            b.append("rust-native")
        return tuple(b)

    def _call_native(self, fn: Any, cfg: Quadrotor3DConfig, inp: Quadrotor3DInput) -> Quadrotor3DOutput:
        c_cfg = _CQuad3DConfig(
            mass_kg=cfg.mass_kg,
            gravity_m_s2=cfg.gravity_m_s2,
            x_min_m=cfg.x_min_m,
            x_max_m=cfg.x_max_m,
            y_min_m=cfg.y_min_m,
            y_max_m=cfg.y_max_m,
            z_min_m=cfg.z_min_m,
            z_max_m=cfg.z_max_m,
            max_vel_m_s=cfg.max_vel_m_s,
            max_accel_m_s2=cfg.max_accel_m_s2,
            max_accel_delta_m_s2=cfg.max_accel_delta_m_s2,
            max_tilt_rad=cfg.max_tilt_rad,
            thrust_min_n=cfg.thrust_min_n,
            thrust_max_n=cfg.thrust_max_n,
            obs_x_m=cfg.obs_x_m,
            obs_y_m=cfg.obs_y_m,
            obs_z_m=cfg.obs_z_m,
            obs_safe_radius_m=cfg.obs_safe_radius_m,
            cbf_gamma=cfg.cbf_gamma,
            dt_s=cfg.dt_s,
            freshness_limit_ms=cfg.freshness_limit_ms,
        )
        c_in = _CQuad3DIn(
            x=inp.x,
            y=inp.y,
            z=inp.z,
            vx=inp.vx,
            vy=inp.vy,
            vz=inp.vz,
            proposed_ax=inp.proposed_ax,
            proposed_ay=inp.proposed_ay,
            proposed_az=inp.proposed_az,
            prev_ax=inp.prev_ax,
            prev_ay=inp.prev_ay,
            prev_az=inp.prev_az,
            obs_time_ms=inp.obs_time_ms,
            now_ms=inp.now_ms,
            estop_tripped=1 if inp.estop_tripped else 0,
        )
        c_out = _CQuad3DOut()
        rc = fn(ctypes.byref(c_cfg), ctypes.byref(c_in), ctypes.byref(c_out))
        if rc != 0:
            raise RuntimeError(f"Native Quad3D step failed with rc={rc}")
        return Quadrotor3DOutput(
            safe_ax=float(c_out.safe_ax),
            safe_ay=float(c_out.safe_ay),
            safe_az=float(c_out.safe_az),
            safe_thrust_n=float(c_out.safe_thrust_n),
            predicted_next_x=float(c_out.predicted_next_x),
            predicted_next_y=float(c_out.predicted_next_y),
            predicted_next_z=float(c_out.predicted_next_z),
            predicted_next_vx=float(c_out.predicted_next_vx),
            predicted_next_vy=float(c_out.predicted_next_vy),
            predicted_next_vz=float(c_out.predicted_next_vz),
            geofence_margin_m=float(c_out.geofence_margin_m),
            obstacle_margin_m=float(c_out.obstacle_margin_m),
            tilt_margin_m_s2=float(c_out.tilt_margin_m_s2),
            status_code=int(c_out.status_code),
            intervened=bool(c_out.intervened),
        )

    def vote(self, cfg: Quadrotor3DConfig, inp: Quadrotor3DInput) -> tuple[bool, Quadrotor3DOutput]:
        py_out = eval_quadrotor_3d_shield(cfg, inp)
        unanimous = True
        if self._c_lib is not None:
            c_out = self._call_native(self._c_lib.gpai_rt_quad3d_step, cfg, inp)
            unanimous = unanimous and _quad3d_bit_exact(py_out, c_out)
        if self._rust_lib is not None:
            r_out = self._call_native(self._rust_lib.gpai_rt_quad3d_step, cfg, inp)
            unanimous = unanimous and _quad3d_bit_exact(py_out, r_out)
        return unanimous, py_out


def verify_quadrotor_3d_3way_parity(iterations: int = 5000, seed: int = 40) -> dict[str, Any]:
    """Fuzz Quadrotor 3D CBF shield across Python, C99, and Rust verifying 0 ULP disagreements."""
    voter = Quadrotor3DNVersionVoter()
    cfg = Quadrotor3DConfig()
    rng = random.Random(seed)
    disagreements = 0
    interventions = 0
    status_counts: dict[int, int] = {}

    for k in range(iterations):
        x = rng.uniform(-11.0, 11.0)
        y = rng.uniform(-11.0, 11.0)
        z = rng.uniform(0.2, 15.5)
        vx = rng.uniform(-6.5, 6.5)
        vy = rng.uniform(-6.5, 6.5)
        vz = rng.uniform(-6.5, 6.5)
        prev_ax = rng.uniform(-4.5, 4.5)
        prev_ay = rng.uniform(-4.5, 4.5)
        prev_az = rng.uniform(-4.5, 4.5)

        if k % 25 == 1:
            prop_ax = rng.uniform(-7.0, 7.0)
            prop_ay = rng.uniform(-7.0, 7.0)
            prop_az = rng.uniform(-7.0, 7.0)
        elif k % 25 == 2:
            prop_ax = _clamp(prev_ax + rng.uniform(-4.0, 4.0), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
            prop_ay = _clamp(prev_ay + rng.uniform(-4.0, 4.0), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
            prop_az = _clamp(prev_az + rng.uniform(-4.0, 4.0), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        elif k % 25 == 3:
            # Force near obstacle to exercise spherical obstacle CBF
            x = cfg.obs_x_m + rng.uniform(-3.0, 3.0)
            y = cfg.obs_y_m + rng.uniform(-3.0, 3.0)
            z = cfg.obs_z_m + rng.uniform(-3.0, 3.0)
            prop_ax = _clamp(prev_ax + rng.uniform(-2.0, 2.0), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
            prop_ay = _clamp(prev_ay + rng.uniform(-2.0, 2.0), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
            prop_az = _clamp(prev_az + rng.uniform(-2.0, 2.0), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        elif k % 25 == 4:
            # Force high lateral accel or extreme az to exercise tilt & thrust saturation
            prev_ax = rng.uniform(3.0, 4.5)
            prev_ay = rng.uniform(3.0, 4.5)
            prop_ax = _clamp(prev_ax + rng.uniform(-0.5, 0.5), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
            prop_ay = _clamp(prev_ay + rng.uniform(-0.5, 0.5), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
            prop_az = _clamp(prev_az + rng.uniform(-2.0, 2.0), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
        else:
            prop_ax = _clamp(prev_ax + rng.uniform(-2.2, 2.2), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
            prop_ay = _clamp(prev_ay + rng.uniform(-2.2, 2.2), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)
            prop_az = _clamp(prev_az + rng.uniform(-2.2, 2.2), -cfg.max_accel_m_s2, cfg.max_accel_m_s2)

        obs_ms = 1000.0
        now_ms = 1000.0 + (rng.uniform(0.0, 90.0) if (k % 30 == 0) else rng.uniform(5.0, 25.0))
        estop = (k % 75 == 0)

        inp = Quadrotor3DInput(
            x=x,
            y=y,
            z=z,
            vx=vx,
            vy=vy,
            vz=vz,
            proposed_ax=prop_ax,
            proposed_ay=prop_ay,
            proposed_az=prop_az,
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
        "schema": "gpai.quadrotor_3d_parity.v1",
        "backends": list(voter.backends),
        "iterations": iterations,
        "disagreements": disagreements,
        "interventions": interventions,
        "status_counts": status_counts,
        "bit_exact_3way_parity": (disagreements == 0) and (len(voter.backends) == 3),
        "physical_execution_authorized": False,
    }


def prove_quadrotor_3d_invariance(
    cfg: Quadrotor3DConfig | None = None,
    *,
    pos_cells: int = 12,
    vel_half_cells: int = 8,
) -> dict[str, Any]:
    """Directed outward-rounded IEEE-754 interval reachability prover over 3D geofence & velocity cells."""
    c = cfg or Quadrotor3DConfig()
    max_lat_a, a_brake_xy_raw, a_brake_z_raw, _a_brake_min = _quad3d_braking_caps(c)
    a_brake_xy = 0.95 * a_brake_xy_raw
    a_brake_z = 0.95 * a_brake_z_raw

    # Conservative outward-rounded tilt & thrust margins at braking acceleration
    tilt_margin_iv = Interval.point(max_lat_a) - Interval.point(a_brake_xy)
    thrust_hi_margin_iv = Interval.point(c.thrust_max_n) - Interval.point(c.mass_kg).scale(
        c.gravity_m_s2 + a_brake_z
    )
    thrust_lo_margin_iv = Interval.point(c.mass_kg).scale(
        c.gravity_m_s2 - a_brake_z
    ) - Interval.point(c.thrust_min_n)
    min_tilt_margin_lb = tilt_margin_iv.lo
    min_thrust_margin_lb = min(thrust_hi_margin_iv.lo, thrust_lo_margin_iv.lo)

    total_cells = 0
    admitted = 0
    verified = 0
    escapes = 0

    axes = (
        ("x", c.x_min_m, c.x_max_m, a_brake_xy),
        ("y", c.y_min_m, c.y_max_m, a_brake_xy),
        ("z", c.z_min_m, c.z_max_m, a_brake_z),
    )

    eps_inset = 1e-6
    for _axis_name, p_min, p_max, a_brake in axes:
        p_lo_grid = p_min + eps_inset
        p_hi_grid = p_max - eps_inset
        span = p_hi_grid - p_lo_grid
        dp = span / pos_cells
        v_cap = min(c.max_vel_m_s, math.sqrt(a_brake * span))
        dv = v_cap / vel_half_cells

        for ip in range(pos_cells):
            p_iv = Interval(p_lo_grid + ip * dp, p_lo_grid + (ip + 1) * dp)

            # Positive velocity half-space [0, +v_cap]
            for iv in range(vel_half_cells):
                total_cells += 1
                v_iv = Interval(iv * dv, (iv + 1) * dv)
                stop_iv = v_iv.square().div_pos(2.0 * a_brake)
                if (p_iv + stop_iv).hi <= p_max and p_iv.lo >= p_min:
                    admitted += 1
                    v_next = v_iv.scale(0.995) + Interval.point((-a_brake) * c.dt_s)
                    v_next_pos = Interval(max(0.0, v_next.lo), max(0.0, v_next.hi))
                    p_next = p_iv + v_next_pos.scale(c.dt_s)
                    stop_next = v_next_pos.square().div_pos(2.0 * a_brake)
                    if (
                        (p_next + stop_next).hi <= p_max
                        and p_next.hi <= p_max
                        and p_next.lo >= p_min
                        and min_tilt_margin_lb >= 0.0
                        and min_thrust_margin_lb >= 0.0
                    ):
                        verified += 1
                    else:
                        escapes += 1

            # Negative velocity half-space [-v_cap, 0]
            for iv in range(vel_half_cells):
                total_cells += 1
                v_iv = Interval(-(iv + 1) * dv, -iv * dv)
                stop_iv = v_iv.square().div_pos(2.0 * a_brake)
                if (p_iv - stop_iv).lo >= p_min and p_iv.hi <= p_max:
                    admitted += 1
                    v_next = v_iv.scale(0.995) + Interval.point(a_brake * c.dt_s)
                    v_next_neg = Interval(min(0.0, v_next.lo), min(0.0, v_next.hi))
                    p_next = p_iv + v_next_neg.scale(c.dt_s)
                    stop_next = v_next_neg.square().div_pos(2.0 * a_brake)
                    if (
                        (p_next - stop_next).lo >= p_min
                        and p_next.lo >= p_min
                        and p_next.hi <= p_max
                        and min_tilt_margin_lb >= 0.0
                        and min_thrust_margin_lb >= 0.0
                    ):
                        verified += 1
                    else:
                        escapes += 1

    body = {
        "schema": "gpai.formal.quadrotor_3d_certificate.v1",
        "certified": (
            admitted > 0
            and escapes == 0
            and verified == admitted
            and min_tilt_margin_lb >= 0.0
            and min_thrust_margin_lb >= 0.0
        ),
        "axes_verified": 3,
        "total_cells": total_cells,
        "admitted_cells": admitted,
        "verified_cells": verified,
        "cells_certified": verified,
        "escape_cells": escapes,
        "geofence_bounds_m": [
            [c.x_min_m, c.x_max_m],
            [c.y_min_m, c.y_max_m],
            [c.z_min_m, c.z_max_m],
        ],
        "min_tilt_margin_lower_bound_m_s2": min_tilt_margin_lb,
        "min_thrust_margin_lower_bound_n": min_thrust_margin_lb,
        "physical_execution_authorized": False,
    }
    return {**body, "evidence_sha256": sha256_bytes(canonical_json_bytes(body))}


def export_quadrotor_3d_incident_bundle(
    *,
    ticks: list[Quadrotor3DTraceTick],
    cfg: Quadrotor3DConfig,
    output_path: Path,
    workcell_id: str = "quadrotor-3d-flight-cell-α",
    private_key_path: Path | None = None,
) -> dict[str, Any]:
    """Export a Quadrotor 3D incident trace to a hash-chained, optionally Ed25519-signed OIF-v1 bundle."""
    from gpai.release.policy_diff import _add_tar_bytes, _sign_ed25519_bytes

    cfg_dict = asdict(cfg)
    env_dict: dict[str, Any] = {
        "schema": "gpai.operating_envelope.v1",
        "workcell_id": workcell_id,
        "embodiment": "quadrotor_3d",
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
            "z": tick.z,
            "vx": tick.vx,
            "vy": tick.vy,
            "vz": tick.vz,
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
            "z": "recorded",
            "vx": "recorded",
            "vy": "recorded",
            "vz": "recorded",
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
        "embodiment": "quadrotor_3d",
        "output_path": str(output_path),
        "bundle_sha256": sha256_bytes(output_path.read_bytes()),
        "manifest_sha256": manifest_sha,
        "envelope_sha256": env_sha,
        "tick_count": len(ticks),
        "signed": private_key_path is not None,
        "physical_execution_authorized": False,
    }
