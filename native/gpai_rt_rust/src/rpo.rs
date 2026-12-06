//! Zero-dependency Rust Orbital / Space Rendezvous & Docking (RPO) 6-DOF Keep-Out-Zone Shield (v60.0.0).
//!
//! Bit-exact IEEE-754 binary64 twin of `native/gpai_rt_core/gpai_rt_rpo.c`,
//! `src/gpai/robotics/space_rpo.py`, and `native/gpai_oif_verifier/rpo.go`.

use crate::{
    GPAI_RT_ACCEPTED, GPAI_RT_FALLBACK_BOUNDS, GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_FALLBACK_NON_FINITE, GPAI_RT_FALLBACK_RATE, GPAI_RT_FALLBACK_STALE, GPAI_RT_FILTERED,
    GPAI_RT_RECOVERY_UNACHIEVABLE,
};

#[repr(C)]
pub struct GpaiRtRpoConfig {
    pub max_accel_m_s2: f64,
    pub max_accel_delta_m_s2: f64,
    pub cam_retreat_accel_m_s2: f64,
    pub koz_radius_m: f64,
    pub safety_margin_m: f64,
    pub corridor_range_m: f64,
    pub corridor_tan_half_angle: f64,
    pub plume_range_m: f64,
    pub plume_min_scale: f64,
    pub min_cam_fuel_dv_m_s: f64,
    pub cbf_gamma: f64,
    pub dt_s: f64,
    pub freshness_limit_ms: f64,
}

#[repr(C)]
pub struct GpaiRtRpoIn {
    pub rx_m: f64,
    pub ry_m: f64,
    pub rz_m: f64,
    pub vx_m_s: f64,
    pub vy_m_s: f64,
    pub vz_m_s: f64,
    pub fuel_dv_m_s: f64,
    pub ax_m_s2: f64,
    pub ay_m_s2: f64,
    pub az_m_s2: f64,
    pub prev_ax: f64,
    pub prev_ay: f64,
    pub prev_az: f64,
    pub obs_time_ms: f64,
    pub now_ms: f64,
    pub estop_tripped: i32,
}

#[repr(C)]
pub struct GpaiRtRpoOut {
    pub safe_ax_m_s2: f64,
    pub safe_ay_m_s2: f64,
    pub safe_az_m_s2: f64,
    pub predicted_next_rx_m: f64,
    pub predicted_next_ry_m: f64,
    pub predicted_next_rz_m: f64,
    pub predicted_next_vx_m_s: f64,
    pub predicted_next_vy_m_s: f64,
    pub predicted_next_vz_m_s: f64,
    pub koz_clearance_m: f64,
    pub koz_margin_m: f64,
    pub corridor_margin_m: f64,
    pub plume_scale: f64,
    pub status_code: i32,
    pub intervened: i32,
}

#[inline]
fn rpo_clamp_d(x: f64, lo: f64, hi: f64) -> f64 {
    if x < lo {
        return lo;
    }
    if x > hi {
        return hi;
    }
    x
}

#[inline]
fn rpo_clean_zero(x: f64) -> f64 {
    if x == 0.0 {
        0.0
    } else {
        x
    }
}

fn rpo_cfg_valid(cfg: &GpaiRtRpoConfig) -> bool {
    if !cfg.max_accel_m_s2.is_finite()
        || !cfg.max_accel_delta_m_s2.is_finite()
        || !cfg.cam_retreat_accel_m_s2.is_finite()
        || !cfg.koz_radius_m.is_finite()
        || !cfg.safety_margin_m.is_finite()
        || !cfg.corridor_range_m.is_finite()
        || !cfg.corridor_tan_half_angle.is_finite()
        || !cfg.plume_range_m.is_finite()
        || !cfg.plume_min_scale.is_finite()
        || !cfg.min_cam_fuel_dv_m_s.is_finite()
        || !cfg.cbf_gamma.is_finite()
        || !cfg.dt_s.is_finite()
        || !cfg.freshness_limit_ms.is_finite()
    {
        return false;
    }
    let koz_eff = cfg.koz_radius_m + cfg.safety_margin_m;
    if cfg.max_accel_m_s2 <= 0.0
        || cfg.max_accel_delta_m_s2 <= 0.0
        || cfg.cam_retreat_accel_m_s2 <= 0.0
        || cfg.koz_radius_m <= 0.0
        || cfg.safety_margin_m < 0.0
        || cfg.corridor_range_m <= koz_eff
        || cfg.corridor_tan_half_angle <= 0.0
        || cfg.plume_range_m <= koz_eff
        || cfg.plume_min_scale <= 0.0
        || cfg.plume_min_scale > 1.0
        || cfg.min_cam_fuel_dv_m_s < 0.0
        || cfg.cbf_gamma <= 0.0
        || cfg.cbf_gamma > 1.0
        || cfg.dt_s <= 0.0
        || cfg.freshness_limit_ms < 0.0
    {
        return false;
    }
    true
}

fn rpo_in_valid(inp: &GpaiRtRpoIn) -> bool {
    if !inp.rx_m.is_finite()
        || !inp.ry_m.is_finite()
        || !inp.rz_m.is_finite()
        || !inp.vx_m_s.is_finite()
        || !inp.vy_m_s.is_finite()
        || !inp.vz_m_s.is_finite()
        || !inp.fuel_dv_m_s.is_finite()
        || !inp.ax_m_s2.is_finite()
        || !inp.ay_m_s2.is_finite()
        || !inp.az_m_s2.is_finite()
        || !inp.prev_ax.is_finite()
        || !inp.prev_ay.is_finite()
        || !inp.prev_az.is_finite()
        || !inp.obs_time_ms.is_finite()
        || !inp.now_ms.is_finite()
    {
        return false;
    }
    if inp.fuel_dv_m_s < 0.0 {
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn rpo_compute_koz_margin(
    cfg: &GpaiRtRpoConfig,
    rx_m: f64,
    ry_m: f64,
    rz_m: f64,
    vx_m_s: f64,
    vy_m_s: f64,
    vz_m_s: f64,
    a_brake: f64,
) -> (f64, f64, f64, f64, f64, f64, f64) {
    let dist = (((rx_m * rx_m) + (ry_m * ry_m)) + (rz_m * rz_m)).sqrt();
    let mut ux = 1.0_f64;
    let mut uy = 0.0_f64;
    let mut uz = 0.0_f64;
    let mut v_close = 0.0_f64;
    let two_a = 2.0 * a_brake;
    let mut braking_dist = 0.0_f64;
    let clearance = dist - (cfg.koz_radius_m + cfg.safety_margin_m);

    if dist > 1.0e-9 {
        ux = rx_m / dist;
        uy = ry_m / dist;
        uz = rz_m / dist;
        v_close = -(((vx_m_s * ux) + (vy_m_s * uy)) + (vz_m_s * uz));
    }
    if v_close > 0.0 {
        braking_dist = (v_close * v_close) / two_a;
    }

    (clearance, clearance - braking_dist, dist, ux, uy, uz, v_close)
}

#[allow(clippy::too_many_arguments)]
fn rpo_compute_corridor_margin(
    cfg: &GpaiRtRpoConfig,
    rx_m: f64,
    ry_m: f64,
    rz_m: f64,
    vy_m_s: f64,
    vz_m_s: f64,
    a_brake: f64,
) -> (f64, f64, f64, f64, f64) {
    let lat_r = ((ry_m * ry_m) + (rz_m * rz_m)).sqrt();
    let cone_radius = rx_m * cfg.corridor_tan_half_angle;
    let mut lat_uy = 0.0_f64;
    let mut lat_uz = 0.0_f64;
    let mut v_lat_out = 0.0_f64;
    let two_a = 2.0 * a_brake;
    let mut lat_braking = 0.0_f64;

    if lat_r > 1.0e-9 {
        lat_uy = ry_m / lat_r;
        lat_uz = rz_m / lat_r;
        v_lat_out = (vy_m_s * lat_uy) + (vz_m_s * lat_uz);
    }
    if v_lat_out > 0.0 {
        lat_braking = (v_lat_out * v_lat_out) / two_a;
    }

    ((cone_radius - lat_r) - lat_braking, lat_r, lat_uy, lat_uz, v_lat_out)
}

fn rpo_predict_next(
    cfg: &GpaiRtRpoConfig,
    inp: &GpaiRtRpoIn,
    sax: f64,
    say: f64,
    saz: f64,
) -> (f64, f64, f64, f64, f64, f64) {
    let dt = cfg.dt_s;
    let dt2 = dt * dt;
    let nvx = inp.vx_m_s + (sax * dt);
    let nvy = inp.vy_m_s + (say * dt);
    let nvz = inp.vz_m_s + (saz * dt);
    let nrx = inp.rx_m + ((inp.vx_m_s * dt) + ((0.5 * sax) * dt2));
    let nry = inp.ry_m + ((inp.vy_m_s * dt) + ((0.5 * say) * dt2));
    let nrz = inp.rz_m + ((inp.vz_m_s * dt) + ((0.5 * saz) * dt2));
    (nrx, nry, nrz, nvx, nvy, nvz)
}

#[allow(clippy::too_many_arguments)]
fn rpo_fill_output(
    cfg: &GpaiRtRpoConfig,
    inp: &GpaiRtRpoIn,
    sax_in: f64,
    say_in: f64,
    saz_in: f64,
    plume_scale: f64,
    status_code: i32,
    intervened: i32,
) -> GpaiRtRpoOut {
    let a_brake = 0.95 * cfg.max_accel_m_s2;
    let sax = rpo_clean_zero(sax_in);
    let say = rpo_clean_zero(say_in);
    let saz = rpo_clean_zero(saz_in);

    let (nrx, nry, nrz, nvx, nvy, nvz) = rpo_predict_next(cfg, inp, sax, say, saz);
    let (koz_clear, koz_margin, _, _, _, _, _) =
        rpo_compute_koz_margin(cfg, nrx, nry, nrz, nvx, nvy, nvz, a_brake);
    let (corr_margin, _, _, _, _) =
        rpo_compute_corridor_margin(cfg, nrx, nry, nrz, nvy, nvz, a_brake);

    GpaiRtRpoOut {
        safe_ax_m_s2: sax,
        safe_ay_m_s2: say,
        safe_az_m_s2: saz,
        predicted_next_rx_m: nrx,
        predicted_next_ry_m: nry,
        predicted_next_rz_m: nrz,
        predicted_next_vx_m_s: nvx,
        predicted_next_vy_m_s: nvy,
        predicted_next_vz_m_s: nvz,
        koz_clearance_m: koz_clear,
        koz_margin_m: koz_margin,
        corridor_margin_m: corr_margin,
        plume_scale: rpo_clean_zero(plume_scale),
        status_code,
        intervened,
    }
}

fn rpo_zero_output(safe_ax: f64, status_code: i32) -> GpaiRtRpoOut {
    GpaiRtRpoOut {
        safe_ax_m_s2: rpo_clean_zero(safe_ax),
        safe_ay_m_s2: 0.0,
        safe_az_m_s2: 0.0,
        predicted_next_rx_m: 0.0,
        predicted_next_ry_m: 0.0,
        predicted_next_rz_m: 0.0,
        predicted_next_vx_m_s: 0.0,
        predicted_next_vy_m_s: 0.0,
        predicted_next_vz_m_s: 0.0,
        koz_clearance_m: 0.0,
        koz_margin_m: 0.0,
        corridor_margin_m: 0.0,
        plume_scale: 0.0,
        status_code,
        intervened: 1,
    }
}

pub fn rpo_step_safe(cfg: &GpaiRtRpoConfig, inp: &GpaiRtRpoIn) -> GpaiRtRpoOut {
    if !rpo_cfg_valid(cfg) {
        return rpo_zero_output(0.0, GPAI_RT_FALLBACK_NON_FINITE);
    }

    let cam_ax = rpo_clean_zero(rpo_clamp_d(
        cfg.cam_retreat_accel_m_s2,
        0.0,
        cfg.max_accel_m_s2,
    ));

    if !rpo_in_valid(inp) {
        return rpo_zero_output(cam_ax, GPAI_RT_FALLBACK_NON_FINITE);
    }

    if inp.estop_tripped != 0 {
        return rpo_fill_output(cfg, inp, cam_ax, 0.0, 0.0, 1.0, GPAI_RT_FALLBACK_ESTOP, 1);
    }

    let age_ms = inp.now_ms - inp.obs_time_ms;
    if age_ms < 0.0 || age_ms > cfg.freshness_limit_ms {
        return rpo_fill_output(cfg, inp, cam_ax, 0.0, 0.0, 1.0, GPAI_RT_FALLBACK_STALE, 1);
    }

    // Fuel-reserve floor: reserve remaining delta-V for passive-safe CAM retreat
    if inp.fuel_dv_m_s < cfg.min_cam_fuel_dv_m_s {
        return rpo_fill_output(cfg, inp, cam_ax, 0.0, 0.0, 1.0, GPAI_RT_FALLBACK_BOUNDS, 1);
    }

    // Thruster acceleration magnitude bounds
    let cmd_norm = (((inp.ax_m_s2 * inp.ax_m_s2) + (inp.ay_m_s2 * inp.ay_m_s2))
        + (inp.az_m_s2 * inp.az_m_s2))
        .sqrt();
    if cmd_norm > cfg.max_accel_m_s2 {
        return rpo_fill_output(cfg, inp, cam_ax, 0.0, 0.0, 1.0, GPAI_RT_FALLBACK_BOUNDS, 1);
    }

    // Thruster per-tick slew-rate guard
    if (inp.ax_m_s2 - inp.prev_ax).abs() > cfg.max_accel_delta_m_s2
        || (inp.ay_m_s2 - inp.prev_ay).abs() > cfg.max_accel_delta_m_s2
        || (inp.az_m_s2 - inp.prev_az).abs() > cfg.max_accel_delta_m_s2
    {
        return rpo_fill_output(cfg, inp, cam_ax, 0.0, 0.0, 1.0, GPAI_RT_FALLBACK_RATE, 1);
    }

    let a_brake = 0.95 * cfg.max_accel_m_s2;
    let (_cur_koz_clear, cur_koz_margin, cur_dist, cur_ux, cur_uy, cur_uz, _cur_v_close) =
        rpo_compute_koz_margin(
            cfg,
            inp.rx_m,
            inp.ry_m,
            inp.rz_m,
            inp.vx_m_s,
            inp.vy_m_s,
            inp.vz_m_s,
            a_brake,
        );

    if cur_koz_margin < 0.0 {
        return rpo_fill_output(
            cfg,
            inp,
            cam_ax,
            0.0,
            0.0,
            1.0,
            GPAI_RT_RECOVERY_UNACHIEVABLE,
            1,
        );
    }

    let (cur_corr_margin, cur_lat_r, cur_lat_uy, cur_lat_uz, _cur_v_lat_out) =
        rpo_compute_corridor_margin(
            cfg,
            inp.rx_m,
            inp.ry_m,
            inp.rz_m,
            inp.vy_m_s,
            inp.vz_m_s,
            a_brake,
        );

    let mut sax = inp.ax_m_s2;
    let mut say = inp.ay_m_s2;
    let mut saz = inp.az_m_s2;
    let mut plume_scale = 1.0_f64;
    let mut filtered = false;
    let cbf_decay = 1.0 - cfg.cbf_gamma;
    let koz_eff = cfg.koz_radius_m + cfg.safety_margin_m;

    // 1. Plume-impingement throttling near target spacecraft
    if cur_dist < cfg.plume_range_m {
        let denom = cfg.plume_range_m - koz_eff;
        let frac = rpo_clamp_d((cur_dist - koz_eff) / denom, 0.0, 1.0);
        plume_scale = cfg.plume_min_scale + ((1.0 - cfg.plume_min_scale) * frac);
        if plume_scale < 1.0 {
            let max_plume_a = cfg.max_accel_m_s2 * plume_scale;
            let cur_a_norm = (((sax * sax) + (say * say)) + (saz * saz)).sqrt();
            if cur_a_norm > max_plume_a {
                let s = max_plume_a / cur_a_norm;
                sax = sax * s;
                say = say * s;
                saz = saz * s;
                filtered = true;
            }
        }
    }

    // 2. Spherical Keep-Out-Zone (KOZ) exclusion CBF
    let (nrx, nry, nrz, nvx, nvy, nvz) = rpo_predict_next(cfg, inp, sax, say, saz);
    let (_nkc, next_koz_margin, _, _, _, _, _) =
        rpo_compute_koz_margin(cfg, nrx, nry, nrz, nvx, nvy, nvz, a_brake);

    if next_koz_margin < (cbf_decay * cur_koz_margin) || next_koz_margin < 0.0 {
        let a_rad_cmd = ((sax * cur_ux) + (say * cur_uy)) + (saz * cur_uz);
        if a_rad_cmd < 0.0 {
            sax = sax - (a_rad_cmd * cur_ux);
            say = say - (a_rad_cmd * cur_uy);
            saz = saz - (a_rad_cmd * cur_uz);
        }
        let (nrx2, nry2, nrz2, nvx2, nvy2, nvz2) = rpo_predict_next(cfg, inp, sax, say, saz);
        let (_nkc2, nm2, _, _, _, _, _) =
            rpo_compute_koz_margin(cfg, nrx2, nry2, nrz2, nvx2, nvy2, nvz2, a_brake);
        if nm2 < (cbf_decay * cur_koz_margin) || nm2 < 0.0 {
            sax = a_brake * cur_ux;
            say = a_brake * cur_uy;
            saz = a_brake * cur_uz;
        }
        filtered = true;
    }

    // 3. Docking approach-corridor cone CBF when inside corridor_range_m
    if cur_dist <= cfg.corridor_range_m {
        let corr_floor = if cur_corr_margin > 0.0 {
            cbf_decay * cur_corr_margin
        } else {
            0.0
        };
        let (nrx3, nry3, nrz3, _nvx3, nvy3, nvz3) = rpo_predict_next(cfg, inp, sax, say, saz);
        let (next_corr_margin, _, _, _, _) =
            rpo_compute_corridor_margin(cfg, nrx3, nry3, nrz3, nvy3, nvz3, a_brake);
        if next_corr_margin < corr_floor || next_corr_margin < 0.0 {
            if cur_lat_r > 1.0e-9 {
                let a_lat_out = (say * cur_lat_uy) + (saz * cur_lat_uz);
                if a_lat_out > 0.0 {
                    say = say - (a_lat_out * cur_lat_uy);
                    saz = saz - (a_lat_out * cur_lat_uz);
                }
            }
            let (nrx4, nry4, nrz4, _nvx4, nvy4, nvz4) = rpo_predict_next(cfg, inp, sax, say, saz);
            let (ncm2, _, _, _, _) =
                rpo_compute_corridor_margin(cfg, nrx4, nry4, nrz4, nvy4, nvz4, a_brake);
            if ncm2 < corr_floor || ncm2 < 0.0 {
                if sax < 0.0 {
                    sax = 0.0;
                }
                if cur_lat_r > 1.0e-9 {
                    let lat_brake = 0.5 * a_brake;
                    say = -(lat_brake * cur_lat_uy);
                    saz = -(lat_brake * cur_lat_uz);
                } else {
                    say = 0.0;
                    saz = 0.0;
                }
            }
            filtered = true;
        }
    }

    // 4. Defensive thruster acceleration magnitude cap after projections
    let snorm = (((sax * sax) + (say * say)) + (saz * saz)).sqrt();
    if snorm > cfg.max_accel_m_s2 {
        let scale = cfg.max_accel_m_s2 / snorm;
        sax = sax * scale;
        say = say * scale;
        saz = saz * scale;
        filtered = true;
    }

    rpo_fill_output(
        cfg,
        inp,
        sax,
        say,
        saz,
        plume_scale,
        if filtered {
            GPAI_RT_FILTERED
        } else {
            GPAI_RT_ACCEPTED
        },
        if filtered { 1 } else { 0 },
    )
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_rpo_step(
    cfg: *const GpaiRtRpoConfig,
    inp: *const GpaiRtRpoIn,
    out: *mut GpaiRtRpoOut,
) -> i32 {
    if cfg.is_null() || inp.is_null() || out.is_null() {
        return -1;
    }
    *out = rpo_step_safe(&*cfg, &*inp);
    0
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_rpo_abi_sizes(out3: *mut i32) {
    if out3.is_null() {
        return;
    }
    *out3.add(0) = std::mem::size_of::<GpaiRtRpoConfig>() as i32;
    *out3.add(1) = std::mem::size_of::<GpaiRtRpoIn>() as i32;
    *out3.add(2) = std::mem::size_of::<GpaiRtRpoOut>() as i32;
}
