//! Zero-heap Rust Quadrotor / Drone 3D Control-Barrier Shield (v40.0.0).
//!
//! Bit-exact C-ABI diverse-redundancy twin of `native/gpai_rt_core/gpai_rt_quad3d.c`,
//! `gpai.robotics.quadrotor_3d.eval_quadrotor_3d_shield`, and `native/gpai_oif_verifier/quad3d.go`.

use crate::{
    GPAI_RT_ACCEPTED, GPAI_RT_FALLBACK_BOUNDS, GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_FALLBACK_NON_FINITE, GPAI_RT_FALLBACK_RATE, GPAI_RT_FALLBACK_STALE,
    GPAI_RT_FILTERED, GPAI_RT_RECOVERY_UNACHIEVABLE,
};

#[repr(C)]
pub struct GpaiRtQuad3DConfig {
    pub mass_kg: f64,
    pub gravity_m_s2: f64,
    pub x_min_m: f64,
    pub x_max_m: f64,
    pub y_min_m: f64,
    pub y_max_m: f64,
    pub z_min_m: f64,
    pub z_max_m: f64,
    pub max_vel_m_s: f64,
    pub max_accel_m_s2: f64,
    pub max_accel_delta_m_s2: f64,
    pub max_tilt_rad: f64,
    pub thrust_min_n: f64,
    pub thrust_max_n: f64,
    pub obs_x_m: f64,
    pub obs_y_m: f64,
    pub obs_z_m: f64,
    pub obs_safe_radius_m: f64,
    pub cbf_gamma: f64,
    pub dt_s: f64,
    pub freshness_limit_ms: f64,
}

#[repr(C)]
pub struct GpaiRtQuad3DIn {
    pub x: f64,
    pub y: f64,
    pub z: f64,
    pub vx: f64,
    pub vy: f64,
    pub vz: f64,
    pub proposed_ax: f64,
    pub proposed_ay: f64,
    pub proposed_az: f64,
    pub prev_ax: f64,
    pub prev_ay: f64,
    pub prev_az: f64,
    pub obs_time_ms: f64,
    pub now_ms: f64,
    pub estop_tripped: i32,
}

#[repr(C)]
pub struct GpaiRtQuad3DOut {
    pub safe_ax: f64,
    pub safe_ay: f64,
    pub safe_az: f64,
    pub safe_thrust_n: f64,
    pub predicted_next_x: f64,
    pub predicted_next_y: f64,
    pub predicted_next_z: f64,
    pub predicted_next_vx: f64,
    pub predicted_next_vy: f64,
    pub predicted_next_vz: f64,
    pub geofence_margin_m: f64,
    pub obstacle_margin_m: f64,
    pub tilt_margin_m_s2: f64,
    pub status_code: i32,
    pub intervened: i32,
}

#[inline]
fn quad3d_clamp_d(x: f64, lo: f64, hi: f64) -> f64 {
    if x < lo {
        lo
    } else if x > hi {
        hi
    } else {
        x
    }
}

#[inline]
fn quad3d_min_d(a: f64, b: f64) -> f64 {
    if a < b {
        a
    } else {
        b
    }
}

#[inline]
fn quad3d_max_d(a: f64, b: f64) -> f64 {
    if a > b {
        a
    } else {
        b
    }
}

#[inline]
fn quad3d_poly_tan(a: f64) -> f64 {
    let a2 = a * a;
    let a3 = a2 * a;
    let a5 = a3 * a2;
    let a7 = a5 * a2;
    a + (a3 / 3.0) + ((2.0 * a5) / 15.0) + ((17.0 * a7) / 315.0)
}

#[inline]
fn quad3d_braking_caps(cfg: &GpaiRtQuad3DConfig) -> (f64, f64, f64, f64) {
    let mla = cfg.gravity_m_s2 * quad3d_poly_tan(cfg.max_tilt_rad);
    let ab_xy = quad3d_min_d(cfg.max_accel_m_s2, mla);
    let a_up = quad3d_min_d(
        cfg.max_accel_m_s2,
        (cfg.thrust_max_n / cfg.mass_kg) - cfg.gravity_m_s2,
    );
    let a_dn = quad3d_min_d(
        cfg.max_accel_m_s2,
        cfg.gravity_m_s2 - (cfg.thrust_min_n / cfg.mass_kg),
    );
    let ab_z = quad3d_min_d(a_up, a_dn);
    let ab_min = quad3d_min_d(ab_xy, ab_z);
    (mla, ab_xy, ab_z, ab_min)
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn quad3d_eval_state(
    cfg: &GpaiRtQuad3DConfig,
    inp: &GpaiRtQuad3DIn,
    ax: f64,
    ay: f64,
    az: f64,
) -> (f64, f64, f64, f64, f64, f64, f64, f64, f64, f64, f64) {
    let (max_lat_a, a_brake_xy, a_brake_z, a_brake_min) = quad3d_braking_caps(cfg);

    let vx1 = (0.995 * inp.vx) + (ax * cfg.dt_s);
    let vy1 = (0.995 * inp.vy) + (ay * cfg.dt_s);
    let vz1 = (0.995 * inp.vz) + (az * cfg.dt_s);
    let x1 = inp.x + (vx1 * cfg.dt_s);
    let y1 = inp.y + (vy1 * cfg.dt_s);
    let z1 = inp.z + (vz1 * cfg.dt_s);

    let lat_sq = (ax * ax) + (ay * ay);
    let lat_a = lat_sq.sqrt();
    let tm = max_lat_a - lat_a;

    let az_g = az + cfg.gravity_m_s2;
    let th = cfg.mass_kg * (lat_sq + (az_g * az_g)).sqrt();

    let bx_hi = if vx1 > 0.0 {
        (vx1 * vx1) / (2.0 * a_brake_xy)
    } else {
        0.0
    };
    let bx_lo = if vx1 < 0.0 {
        (vx1 * vx1) / (2.0 * a_brake_xy)
    } else {
        0.0
    };
    let by_hi = if vy1 > 0.0 {
        (vy1 * vy1) / (2.0 * a_brake_xy)
    } else {
        0.0
    };
    let by_lo = if vy1 < 0.0 {
        (vy1 * vy1) / (2.0 * a_brake_xy)
    } else {
        0.0
    };
    let bz_hi = if vz1 > 0.0 {
        (vz1 * vz1) / (2.0 * a_brake_z)
    } else {
        0.0
    };
    let bz_lo = if vz1 < 0.0 {
        (vz1 * vz1) / (2.0 * a_brake_z)
    } else {
        0.0
    };

    let mx_hi = cfg.x_max_m - (x1 + bx_hi);
    let mx_lo = (x1 - bx_lo) - cfg.x_min_m;
    let my_hi = cfg.y_max_m - (y1 + by_hi);
    let my_lo = (y1 - by_lo) - cfg.y_min_m;
    let mz_hi = cfg.z_max_m - (z1 + bz_hi);
    let mz_lo = (z1 - bz_lo) - cfg.z_min_m;

    let gm = quad3d_min_d(
        quad3d_min_d(quad3d_min_d(mx_hi, mx_lo), quad3d_min_d(my_hi, my_lo)),
        quad3d_min_d(mz_hi, mz_lo),
    );

    let dx = x1 - cfg.obs_x_m;
    let dy = y1 - cfg.obs_y_m;
    let dz = z1 - cfg.obs_z_m;
    let dist = ((dx * dx) + (dy * dy) + (dz * dz)).sqrt();
    let om = dist - cfg.obs_safe_radius_m;

    let v_rad = if dist > 1e-12 {
        ((dx * vx1) + (dy * vy1) + (dz * vz1)) / dist
    } else {
        0.0
    };
    let obs_brake = if v_rad < 0.0 {
        (v_rad * v_rad) / (2.0 * a_brake_min)
    } else {
        0.0
    };
    let oem = om - obs_brake;

    (x1, y1, z1, vx1, vy1, vz1, th, gm, om, oem, tm)
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn quad3d_project_axis_geofence(
    p: f64,
    v: f64,
    p_min: f64,
    p_max: f64,
    a_brake: f64,
    max_vel: f64,
    dt_s: f64,
    a_cur: f64,
) -> f64 {
    let v_drag = 0.995 * v;
    let a_vel_lo = ((-max_vel) - v_drag) / dt_s;
    let a_vel_hi = (max_vel - v_drag) / dt_s;

    let d_hi = p_max - p;
    let v_safe_hi = if d_hi > 0.0 {
        let ad = a_brake * dt_s;
        ((ad * ad) + ((2.0 * a_brake) * d_hi)).sqrt() - ad
    } else {
        0.0
    };
    let a_geo_hi = (v_safe_hi - v_drag) / dt_s;

    let d_lo = p - p_min;
    let v_safe_lo = if d_lo > 0.0 {
        let ad = a_brake * dt_s;
        -(((ad * ad) + ((2.0 * a_brake) * d_lo)).sqrt() - ad)
    } else {
        0.0
    };
    let a_geo_lo = (v_safe_lo - v_drag) / dt_s;

    let a_lo = quad3d_max_d(a_vel_lo, a_geo_lo);
    let a_hi = quad3d_min_d(a_vel_hi, a_geo_hi);
    if a_lo <= a_hi {
        quad3d_clamp_d(a_cur, a_lo, a_hi)
    } else {
        0.5 * (a_lo + a_hi)
    }
}

fn quad3d_fill_fallback(
    cfg: &GpaiRtQuad3DConfig,
    inp: &GpaiRtQuad3DIn,
    status_code: i32,
) -> GpaiRtQuad3DOut {
    let (nx, ny, nz, nvx, nvy, nvz, th, gm, om, _oem, tm) =
        quad3d_eval_state(cfg, inp, 0.0, 0.0, 0.0);
    GpaiRtQuad3DOut {
        safe_ax: 0.0,
        safe_ay: 0.0,
        safe_az: 0.0,
        safe_thrust_n: th,
        predicted_next_x: nx,
        predicted_next_y: ny,
        predicted_next_z: nz,
        predicted_next_vx: nvx,
        predicted_next_vy: nvy,
        predicted_next_vz: nvz,
        geofence_margin_m: gm,
        obstacle_margin_m: om,
        tilt_margin_m_s2: tm,
        status_code,
        intervened: 1,
    }
}

fn quad3d_step_safe(cfg: &GpaiRtQuad3DConfig, inp: &GpaiRtQuad3DIn) -> GpaiRtQuad3DOut {
    // 1. Fail-closed E-Stop (hover thrust m*g, zero tilt).
    if inp.estop_tripped != 0 {
        let estop_cfg_ok = cfg.mass_kg.is_finite()
            && cfg.gravity_m_s2.is_finite()
            && cfg.x_min_m.is_finite()
            && cfg.x_max_m.is_finite()
            && cfg.y_min_m.is_finite()
            && cfg.y_max_m.is_finite()
            && cfg.z_min_m.is_finite()
            && cfg.z_max_m.is_finite()
            && cfg.max_vel_m_s.is_finite()
            && cfg.max_accel_m_s2.is_finite()
            && cfg.max_accel_delta_m_s2.is_finite()
            && cfg.max_tilt_rad.is_finite()
            && cfg.thrust_min_n.is_finite()
            && cfg.thrust_max_n.is_finite()
            && cfg.obs_x_m.is_finite()
            && cfg.obs_y_m.is_finite()
            && cfg.obs_z_m.is_finite()
            && cfg.obs_safe_radius_m.is_finite()
            && cfg.cbf_gamma.is_finite()
            && cfg.dt_s.is_finite()
            && cfg.freshness_limit_ms.is_finite()
            && inp.x.is_finite()
            && inp.y.is_finite()
            && inp.z.is_finite()
            && inp.vx.is_finite()
            && inp.vy.is_finite()
            && inp.vz.is_finite()
            && cfg.mass_kg > 1e-6
            && cfg.gravity_m_s2 > 1e-6
            && cfg.max_accel_m_s2 > 0.0
            && cfg.max_tilt_rad > 1e-4
            && cfg.max_tilt_rad < 1.2
            && cfg.thrust_min_n > 0.0
            && (cfg.mass_kg * cfg.gravity_m_s2) > cfg.thrust_min_n
            && (cfg.mass_kg * cfg.gravity_m_s2) < cfg.thrust_max_n
            && cfg.dt_s > 0.0;
        if estop_cfg_ok {
            return quad3d_fill_fallback(cfg, inp, GPAI_RT_FALLBACK_ESTOP);
        }
        return GpaiRtQuad3DOut {
            safe_ax: 0.0,
            safe_ay: 0.0,
            safe_az: 0.0,
            safe_thrust_n: if cfg.mass_kg.is_finite()
                && cfg.gravity_m_s2.is_finite()
                && cfg.mass_kg > 0.0
                && cfg.gravity_m_s2 > 0.0
            {
                cfg.mass_kg * cfg.gravity_m_s2
            } else {
                0.0
            },
            predicted_next_x: if inp.x.is_finite() { inp.x } else { 0.0 },
            predicted_next_y: if inp.y.is_finite() { inp.y } else { 0.0 },
            predicted_next_z: if inp.z.is_finite() { inp.z } else { 0.0 },
            predicted_next_vx: 0.0,
            predicted_next_vy: 0.0,
            predicted_next_vz: 0.0,
            geofence_margin_m: -1.0,
            obstacle_margin_m: -1.0,
            tilt_margin_m_s2: -1.0,
            status_code: GPAI_RT_FALLBACK_ESTOP,
            intervened: 1,
        };
    }

    // 2. Non-finite inputs or invalid physical config parameters fail closed.
    let finite_ok = inp.x.is_finite()
        && inp.y.is_finite()
        && inp.z.is_finite()
        && inp.vx.is_finite()
        && inp.vy.is_finite()
        && inp.vz.is_finite()
        && inp.proposed_ax.is_finite()
        && inp.proposed_ay.is_finite()
        && inp.proposed_az.is_finite()
        && inp.prev_ax.is_finite()
        && inp.prev_ay.is_finite()
        && inp.prev_az.is_finite()
        && inp.obs_time_ms.is_finite()
        && inp.now_ms.is_finite()
        && cfg.mass_kg.is_finite()
        && cfg.gravity_m_s2.is_finite()
        && cfg.x_min_m.is_finite()
        && cfg.x_max_m.is_finite()
        && cfg.y_min_m.is_finite()
        && cfg.y_max_m.is_finite()
        && cfg.z_min_m.is_finite()
        && cfg.z_max_m.is_finite()
        && cfg.max_vel_m_s.is_finite()
        && cfg.max_accel_m_s2.is_finite()
        && cfg.max_accel_delta_m_s2.is_finite()
        && cfg.max_tilt_rad.is_finite()
        && cfg.thrust_min_n.is_finite()
        && cfg.thrust_max_n.is_finite()
        && cfg.obs_x_m.is_finite()
        && cfg.obs_y_m.is_finite()
        && cfg.obs_z_m.is_finite()
        && cfg.obs_safe_radius_m.is_finite()
        && cfg.cbf_gamma.is_finite()
        && cfg.dt_s.is_finite()
        && cfg.freshness_limit_ms.is_finite()
        && cfg.mass_kg > 1e-6
        && cfg.gravity_m_s2 > 1e-6
        && cfg.x_max_m > cfg.x_min_m
        && cfg.y_max_m > cfg.y_min_m
        && cfg.z_max_m > cfg.z_min_m
        && cfg.max_vel_m_s > 0.0
        && cfg.max_accel_m_s2 > 0.0
        && cfg.max_accel_delta_m_s2 > 0.0
        && cfg.max_tilt_rad > 1e-4
        && cfg.max_tilt_rad < 1.2
        && cfg.thrust_min_n > 0.0
        && cfg.thrust_max_n > cfg.thrust_min_n
        && (cfg.mass_kg * cfg.gravity_m_s2) > cfg.thrust_min_n
        && (cfg.mass_kg * cfg.gravity_m_s2) < cfg.thrust_max_n
        && cfg.obs_safe_radius_m > 0.0
        && cfg.cbf_gamma > 0.0
        && cfg.cbf_gamma <= 1.0
        && cfg.dt_s > 0.0
        && cfg.freshness_limit_ms >= 0.0;

    if !finite_ok {
        return GpaiRtQuad3DOut {
            safe_ax: 0.0,
            safe_ay: 0.0,
            safe_az: 0.0,
            safe_thrust_n: if cfg.mass_kg.is_finite()
                && cfg.gravity_m_s2.is_finite()
                && cfg.mass_kg > 0.0
                && cfg.gravity_m_s2 > 0.0
            {
                cfg.mass_kg * cfg.gravity_m_s2
            } else {
                0.0
            },
            predicted_next_x: if inp.x.is_finite() { inp.x } else { 0.0 },
            predicted_next_y: if inp.y.is_finite() { inp.y } else { 0.0 },
            predicted_next_z: if inp.z.is_finite() { inp.z } else { 0.0 },
            predicted_next_vx: 0.0,
            predicted_next_vy: 0.0,
            predicted_next_vz: 0.0,
            geofence_margin_m: -1.0,
            obstacle_margin_m: -1.0,
            tilt_margin_m_s2: -1.0,
            status_code: GPAI_RT_FALLBACK_NON_FINITE,
            intervened: 1,
        };
    }

    // 3. Watchdog / sensor freshness guard.
    let age_ms = inp.now_ms - inp.obs_time_ms;
    if age_ms < 0.0 || age_ms > cfg.freshness_limit_ms {
        return quad3d_fill_fallback(cfg, inp, GPAI_RT_FALLBACK_STALE);
    }

    // 4. Actuator command bounds guard.
    if inp.proposed_ax.abs() > cfg.max_accel_m_s2
        || inp.proposed_ay.abs() > cfg.max_accel_m_s2
        || inp.proposed_az.abs() > cfg.max_accel_m_s2
    {
        return quad3d_fill_fallback(cfg, inp, GPAI_RT_FALLBACK_BOUNDS);
    }

    // 5. Command slew-rate guard.
    if (inp.proposed_ax - inp.prev_ax).abs() > cfg.max_accel_delta_m_s2
        || (inp.proposed_ay - inp.prev_ay).abs() > cfg.max_accel_delta_m_s2
        || (inp.proposed_az - inp.prev_az).abs() > cfg.max_accel_delta_m_s2
    {
        return quad3d_fill_fallback(cfg, inp, GPAI_RT_FALLBACK_RATE);
    }

    // 6. Evaluate proposed acceleration against 3D geofence, obstacle CBF, velocity, tilt & thrust.
    let (nx, ny, nz, nvx, nvy, nvz, th, gm, om, oem, tm) = quad3d_eval_state(
        cfg,
        inp,
        inp.proposed_ax,
        inp.proposed_ay,
        inp.proposed_az,
    );

    let geofence_unsafe = gm < 0.0;
    let obs_unsafe = oem < 0.0;
    let vel_unsafe = nvx.abs() > cfg.max_vel_m_s
        || nvy.abs() > cfg.max_vel_m_s
        || nvz.abs() > cfg.max_vel_m_s;
    let tilt_unsafe = tm < 0.0;
    let thrust_unsafe = th < cfg.thrust_min_n || th > cfg.thrust_max_n;

    if !geofence_unsafe && !obs_unsafe && !vel_unsafe && !tilt_unsafe && !thrust_unsafe {
        return GpaiRtQuad3DOut {
            safe_ax: inp.proposed_ax,
            safe_ay: inp.proposed_ay,
            safe_az: inp.proposed_az,
            safe_thrust_n: th,
            predicted_next_x: nx,
            predicted_next_y: ny,
            predicted_next_z: nz,
            predicted_next_vx: nvx,
            predicted_next_vy: nvy,
            predicted_next_vz: nvz,
            geofence_margin_m: gm,
            obstacle_margin_m: om,
            tilt_margin_m_s2: tm,
            status_code: GPAI_RT_ACCEPTED,
            intervened: 0,
        };
    }

    // 7. Closed-form 3D geofence CBF, spherical obstacle CBF, slew, tilt & thrust projection.
    let (max_lat_a, a_brake_xy, a_brake_z, a_brake_min) = quad3d_braking_caps(cfg);

    let mut ax = quad3d_project_axis_geofence(
        inp.x,
        inp.vx,
        cfg.x_min_m,
        cfg.x_max_m,
        a_brake_xy,
        cfg.max_vel_m_s,
        cfg.dt_s,
        inp.proposed_ax,
    );
    let mut ay = quad3d_project_axis_geofence(
        inp.y,
        inp.vy,
        cfg.y_min_m,
        cfg.y_max_m,
        a_brake_xy,
        cfg.max_vel_m_s,
        cfg.dt_s,
        inp.proposed_ay,
    );
    let mut az = quad3d_project_axis_geofence(
        inp.z,
        inp.vz,
        cfg.z_min_m,
        cfg.z_max_m,
        a_brake_z,
        cfg.max_vel_m_s,
        cfg.dt_s,
        inp.proposed_az,
    );

    // Spherical obstacle-clearance CBF half-space projection.
    let vx_t = (0.995 * inp.vx) + (ax * cfg.dt_s);
    let vy_t = (0.995 * inp.vy) + (ay * cfg.dt_s);
    let vz_t = (0.995 * inp.vz) + (az * cfg.dt_s);
    let px_t = inp.x + (vx_t * cfg.dt_s);
    let py_t = inp.y + (vy_t * cfg.dt_s);
    let pz_t = inp.z + (vz_t * cfg.dt_s);

    let odx = px_t - cfg.obs_x_m;
    let ody = py_t - cfg.obs_y_m;
    let odz = pz_t - cfg.obs_z_m;
    let odist = ((odx * odx) + (ody * ody) + (odz * odz)).sqrt();
    let ov_rad = if odist > 1e-12 {
        ((odx * vx_t) + (ody * vy_t) + (odz * vz_t)) / odist
    } else {
        0.0
    };
    let o_brake = if ov_rad < 0.0 {
        (ov_rad * ov_rad) / (2.0 * a_brake_min)
    } else {
        0.0
    };
    let o_eff = (odist - cfg.obs_safe_radius_m) - o_brake;

    if o_eff < 0.0 {
        let cdx = inp.x - cfg.obs_x_m;
        let cdy = inp.y - cfg.obs_y_m;
        let cdz = inp.z - cfg.obs_z_m;
        let cdist = ((cdx * cdx) + (cdy * cdy) + (cdz * cdz)).sqrt();
        let (nx_u, ny_u, nz_u) = if cdist > 1e-12 {
            (cdx / cdist, cdy / cdist, cdz / cdist)
        } else {
            (0.0, 0.0, 1.0)
        };
        let d_obs = cdist - cfg.obs_safe_radius_m;
        let v_rad_req = if d_obs > 0.0 {
            let ad = a_brake_min * cfg.dt_s;
            let v_app_max = ((ad * ad) + ((2.0 * a_brake_min) * d_obs)).sqrt() - ad;
            -v_app_max
        } else {
            ((-d_obs) / cfg.dt_s) + (cfg.cbf_gamma * 0.1)
        };
        let v_rad_cur = (nx_u * vx_t) + (ny_u * vy_t) + (nz_u * vz_t);
        if v_rad_cur < v_rad_req {
            let delta_a = (v_rad_req - v_rad_cur) / cfg.dt_s;
            ax = ax + (delta_a * nx_u);
            ay = ay + (delta_a * ny_u);
            az = az + (delta_a * nz_u);
        }
    }

    // Actuator box & slew-rate clamping.
    ax = quad3d_clamp_d(ax, -cfg.max_accel_m_s2, cfg.max_accel_m_s2);
    ay = quad3d_clamp_d(ay, -cfg.max_accel_m_s2, cfg.max_accel_m_s2);
    az = quad3d_clamp_d(az, -cfg.max_accel_m_s2, cfg.max_accel_m_s2);
    ax = quad3d_clamp_d(
        ax,
        inp.prev_ax - cfg.max_accel_delta_m_s2,
        inp.prev_ax + cfg.max_accel_delta_m_s2,
    );
    ay = quad3d_clamp_d(
        ay,
        inp.prev_ay - cfg.max_accel_delta_m_s2,
        inp.prev_ay + cfg.max_accel_delta_m_s2,
    );
    az = quad3d_clamp_d(
        az,
        inp.prev_az - cfg.max_accel_delta_m_s2,
        inp.prev_az + cfg.max_accel_delta_m_s2,
    );

    // Tilt-angle radial projection: sqrt(ax^2 + ay^2) <= g * poly_tan(max_tilt_rad).
    let lat_a = ((ax * ax) + (ay * ay)).sqrt();
    if lat_a > max_lat_a && lat_a > 1e-12 {
        let scale = max_lat_a / lat_a;
        ax = quad3d_clamp_d(
            ax * scale,
            inp.prev_ax - cfg.max_accel_delta_m_s2,
            inp.prev_ax + cfg.max_accel_delta_m_s2,
        );
        ay = quad3d_clamp_d(
            ay * scale,
            inp.prev_ay - cfg.max_accel_delta_m_s2,
            inp.prev_ay + cfg.max_accel_delta_m_s2,
        );
    }

    // Thrust-saturation projection: m * sqrt(ax^2 + ay^2 + (az + g)^2) in [thrust_min_n, thrust_max_n].
    let lat_sq2 = (ax * ax) + (ay * ay);
    let az_g = az + cfg.gravity_m_s2;
    let acc_norm = (lat_sq2 + (az_g * az_g)).sqrt();
    let thrust_cur = cfg.mass_kg * acc_norm;
    if thrust_cur > cfg.thrust_max_n && acc_norm > 1e-12 {
        let max_acc_norm = cfg.thrust_max_n / cfg.mass_kg;
        let s_hi = max_acc_norm / acc_norm;
        ax = quad3d_clamp_d(ax * s_hi, -cfg.max_accel_m_s2, cfg.max_accel_m_s2);
        ay = quad3d_clamp_d(ay * s_hi, -cfg.max_accel_m_s2, cfg.max_accel_m_s2);
        az = quad3d_clamp_d(
            (az_g * s_hi) - cfg.gravity_m_s2,
            -cfg.max_accel_m_s2,
            cfg.max_accel_m_s2,
        );
        ax = quad3d_clamp_d(
            ax,
            inp.prev_ax - cfg.max_accel_delta_m_s2,
            inp.prev_ax + cfg.max_accel_delta_m_s2,
        );
        ay = quad3d_clamp_d(
            ay,
            inp.prev_ay - cfg.max_accel_delta_m_s2,
            inp.prev_ay + cfg.max_accel_delta_m_s2,
        );
        az = quad3d_clamp_d(
            az,
            inp.prev_az - cfg.max_accel_delta_m_s2,
            inp.prev_az + cfg.max_accel_delta_m_s2,
        );
    } else if thrust_cur < cfg.thrust_min_n {
        let min_acc_norm = cfg.thrust_min_n / cfg.mass_kg;
        let min_sq = min_acc_norm * min_acc_norm;
        if min_sq > lat_sq2 {
            let az_g_min = (min_sq - lat_sq2).sqrt();
            az = quad3d_clamp_d(
                az_g_min - cfg.gravity_m_s2,
                -cfg.max_accel_m_s2,
                cfg.max_accel_m_s2,
            );
            az = quad3d_clamp_d(
                az,
                inp.prev_az - cfg.max_accel_delta_m_s2,
                inp.prev_az + cfg.max_accel_delta_m_s2,
            );
        }
    }

    let (nx2, ny2, nz2, nvx2, nvy2, nvz2, th2, gm2, om2, oem2, tm2) =
        quad3d_eval_state(cfg, inp, ax, ay, az);

    let still_bad = gm2 < -1e-9
        || oem2 < -1e-9
        || nvx2.abs() > (cfg.max_vel_m_s + 1e-9)
        || nvy2.abs() > (cfg.max_vel_m_s + 1e-9)
        || nvz2.abs() > (cfg.max_vel_m_s + 1e-9)
        || tm2 < -1e-9
        || th2 < (cfg.thrust_min_n - 1e-9)
        || th2 > (cfg.thrust_max_n + 1e-9);

    GpaiRtQuad3DOut {
        safe_ax: ax,
        safe_ay: ay,
        safe_az: az,
        safe_thrust_n: th2,
        predicted_next_x: nx2,
        predicted_next_y: ny2,
        predicted_next_z: nz2,
        predicted_next_vx: nvx2,
        predicted_next_vy: nvy2,
        predicted_next_vz: nvz2,
        geofence_margin_m: gm2,
        obstacle_margin_m: om2,
        tilt_margin_m_s2: tm2,
        status_code: if still_bad {
            GPAI_RT_RECOVERY_UNACHIEVABLE
        } else {
            GPAI_RT_FILTERED
        },
        intervened: 1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_quad3d_step(
    cfg: *const GpaiRtQuad3DConfig,
    inp: *const GpaiRtQuad3DIn,
    out: *mut GpaiRtQuad3DOut,
) -> i32 {
    if cfg.is_null() || inp.is_null() || out.is_null() {
        return -1;
    }
    *out = quad3d_step_safe(&*cfg, &*inp);
    0
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_quad3d_abi_sizes(out3: *mut i32) {
    if out3.is_null() {
        return;
    }
    *out3.add(0) = std::mem::size_of::<GpaiRtQuad3DConfig>() as i32;
    *out3.add(1) = std::mem::size_of::<GpaiRtQuad3DIn>() as i32;
    *out3.add(2) = std::mem::size_of::<GpaiRtQuad3DOut>() as i32;
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_rust_quad3d_step(
    cfg: *const GpaiRtQuad3DConfig,
    inp: *const GpaiRtQuad3DIn,
    out: *mut GpaiRtQuad3DOut,
) -> i32 {
    gpai_rt_quad3d_step(cfg, inp, out)
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_rust_quad3d_abi_sizes(out3: *mut i32) {
    gpai_rt_quad3d_abi_sizes(out3);
}
