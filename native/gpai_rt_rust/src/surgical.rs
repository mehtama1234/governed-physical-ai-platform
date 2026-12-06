//! Zero-dependency Rust Surgical / Medical Micro-Manipulation Virtual-Fixture & Force CBF Shield (v55.0.0).
//!
//! Bit-exact IEEE-754 binary64 twin of `native/gpai_rt_core/gpai_rt_surgical.c`,
//! `src/gpai/robotics/surgical_arm.py`, and `native/gpai_oif_verifier/surgical.go`.

use crate::{
    GPAI_RT_ACCEPTED, GPAI_RT_FALLBACK_BOUNDS, GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_FALLBACK_NON_FINITE, GPAI_RT_FALLBACK_RATE, GPAI_RT_FALLBACK_STALE, GPAI_RT_FILTERED,
    GPAI_RT_RECOVERY_UNACHIEVABLE,
};

#[repr(C)]
pub struct GpaiRtSurgicalConfig {
    pub max_tip_speed_mm_s: f64,
    pub max_tip_accel_mm_s2: f64,
    pub max_vel_delta_mm_s: f64,
    pub max_tip_force_n: f64,
    pub force_warn_n: f64,
    pub safety_margin_mm: f64,
    pub cbf_gamma: f64,
    pub dt_s: f64,
    pub freshness_limit_ms: f64,
}

#[repr(C)]
pub struct GpaiRtSurgicalIn {
    pub x_mm: f64,
    pub y_mm: f64,
    pub z_mm: f64,
    pub vx_mm_s: f64,
    pub vy_mm_s: f64,
    pub vz_mm_s: f64,
    pub tip_force_n: f64,
    pub nf_x_mm: f64,
    pub nf_y_mm: f64,
    pub nf_z_mm: f64,
    pub nf_radius_mm: f64,
    pub cmd_vx_mm_s: f64,
    pub cmd_vy_mm_s: f64,
    pub cmd_vz_mm_s: f64,
    pub prev_vx_mm_s: f64,
    pub prev_vy_mm_s: f64,
    pub prev_vz_mm_s: f64,
    pub obs_time_ms: f64,
    pub now_ms: f64,
    pub estop_tripped: i32,
}

#[repr(C)]
pub struct GpaiRtSurgicalOut {
    pub safe_vx_mm_s: f64,
    pub safe_vy_mm_s: f64,
    pub safe_vz_mm_s: f64,
    pub predicted_next_x_mm: f64,
    pub predicted_next_y_mm: f64,
    pub predicted_next_z_mm: f64,
    pub predicted_next_vx_mm_s: f64,
    pub predicted_next_vy_mm_s: f64,
    pub predicted_next_vz_mm_s: f64,
    pub vf_clearance_mm: f64,
    pub vf_margin_mm: f64,
    pub force_scale: f64,
    pub status_code: i32,
    pub intervened: i32,
}

#[inline]
fn surgical_clamp_d(x: f64, lo: f64, hi: f64) -> f64 {
    if x < lo {
        return lo;
    }
    if x > hi {
        return hi;
    }
    x
}

#[inline]
fn surgical_clean_zero(x: f64) -> f64 {
    if x == 0.0 {
        0.0
    } else {
        x
    }
}

fn surgical_cfg_valid(cfg: &GpaiRtSurgicalConfig) -> bool {
    if !cfg.max_tip_speed_mm_s.is_finite()
        || !cfg.max_tip_accel_mm_s2.is_finite()
        || !cfg.max_vel_delta_mm_s.is_finite()
        || !cfg.max_tip_force_n.is_finite()
        || !cfg.force_warn_n.is_finite()
        || !cfg.safety_margin_mm.is_finite()
        || !cfg.cbf_gamma.is_finite()
        || !cfg.dt_s.is_finite()
        || !cfg.freshness_limit_ms.is_finite()
    {
        return false;
    }
    if cfg.max_tip_speed_mm_s <= 0.0
        || cfg.max_tip_accel_mm_s2 <= 0.0
        || cfg.max_vel_delta_mm_s <= 0.0
        || cfg.max_tip_force_n <= 0.0
        || cfg.force_warn_n < 0.0
        || cfg.force_warn_n >= cfg.max_tip_force_n
        || cfg.safety_margin_mm < 0.0
        || cfg.cbf_gamma <= 0.0
        || cfg.cbf_gamma > 1.0
        || cfg.dt_s <= 0.0
        || cfg.freshness_limit_ms < 0.0
    {
        return false;
    }
    true
}

fn surgical_in_valid(inp: &GpaiRtSurgicalIn) -> bool {
    if !inp.x_mm.is_finite()
        || !inp.y_mm.is_finite()
        || !inp.z_mm.is_finite()
        || !inp.vx_mm_s.is_finite()
        || !inp.vy_mm_s.is_finite()
        || !inp.vz_mm_s.is_finite()
        || !inp.tip_force_n.is_finite()
        || !inp.nf_x_mm.is_finite()
        || !inp.nf_y_mm.is_finite()
        || !inp.nf_z_mm.is_finite()
        || !inp.nf_radius_mm.is_finite()
        || !inp.cmd_vx_mm_s.is_finite()
        || !inp.cmd_vy_mm_s.is_finite()
        || !inp.cmd_vz_mm_s.is_finite()
        || !inp.prev_vx_mm_s.is_finite()
        || !inp.prev_vy_mm_s.is_finite()
        || !inp.prev_vz_mm_s.is_finite()
        || !inp.obs_time_ms.is_finite()
        || !inp.now_ms.is_finite()
    {
        return false;
    }
    if inp.nf_radius_mm < 0.0 {
        return false;
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn surgical_compute_vf_margin(
    cfg: &GpaiRtSurgicalConfig,
    x_mm: f64,
    y_mm: f64,
    z_mm: f64,
    vx_mm_s: f64,
    vy_mm_s: f64,
    vz_mm_s: f64,
    nf_x_mm: f64,
    nf_y_mm: f64,
    nf_z_mm: f64,
    nf_radius_mm: f64,
    a_brake: f64,
) -> (f64, f64, f64, f64, f64, f64, f64) {
    let dx = x_mm - nf_x_mm;
    let dy = y_mm - nf_y_mm;
    let dz = z_mm - nf_z_mm;
    let dist = (((dx * dx) + (dy * dy)) + (dz * dz)).sqrt();
    let mut ux = 1.0_f64;
    let mut uy = 0.0_f64;
    let mut uz = 0.0_f64;
    let mut v_in = 0.0_f64;
    let two_a = 2.0 * a_brake;
    let mut braking_dist = 0.0_f64;
    let clearance = dist - (nf_radius_mm + cfg.safety_margin_mm);

    if dist > 1.0e-9 {
        ux = dx / dist;
        uy = dy / dist;
        uz = dz / dist;
        v_in = -(((vx_mm_s * ux) + (vy_mm_s * uy)) + (vz_mm_s * uz));
    }
    if v_in > 0.0 {
        braking_dist = (v_in * v_in) / two_a;
    }

    (clearance, clearance - braking_dist, dist, ux, uy, uz, v_in)
}

fn surgical_predict_next(
    cfg: &GpaiRtSurgicalConfig,
    inp: &GpaiRtSurgicalIn,
    svx: f64,
    svy: f64,
    svz: f64,
) -> (f64, f64, f64, f64, f64, f64) {
    let dt = cfg.dt_s;
    let nvx = svx;
    let nvy = svy;
    let nvz = svz;
    let nx = inp.x_mm + ((0.5 * (inp.vx_mm_s + svx)) * dt);
    let ny = inp.y_mm + ((0.5 * (inp.vy_mm_s + svy)) * dt);
    let nz = inp.z_mm + ((0.5 * (inp.vz_mm_s + svz)) * dt);
    (nx, ny, nz, nvx, nvy, nvz)
}

#[allow(clippy::too_many_arguments)]
fn surgical_fill_output(
    cfg: &GpaiRtSurgicalConfig,
    inp: &GpaiRtSurgicalIn,
    svx_in: f64,
    svy_in: f64,
    svz_in: f64,
    force_scale: f64,
    status_code: i32,
    intervened: i32,
) -> GpaiRtSurgicalOut {
    let a_brake = 0.95 * cfg.max_tip_accel_mm_s2;
    let svx = surgical_clean_zero(svx_in);
    let svy = surgical_clean_zero(svy_in);
    let svz = surgical_clean_zero(svz_in);

    let (nx, ny, nz, nvx, nvy, nvz) = surgical_predict_next(cfg, inp, svx, svy, svz);
    let (clearance, margin, _dist, _ux, _uy, _uz, _v_in) = surgical_compute_vf_margin(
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
    );

    GpaiRtSurgicalOut {
        safe_vx_mm_s: svx,
        safe_vy_mm_s: svy,
        safe_vz_mm_s: svz,
        predicted_next_x_mm: nx,
        predicted_next_y_mm: ny,
        predicted_next_z_mm: nz,
        predicted_next_vx_mm_s: nvx,
        predicted_next_vy_mm_s: nvy,
        predicted_next_vz_mm_s: nvz,
        vf_clearance_mm: clearance,
        vf_margin_mm: margin,
        force_scale: surgical_clean_zero(force_scale),
        status_code,
        intervened,
    }
}

fn surgical_zero_output(status_code: i32) -> GpaiRtSurgicalOut {
    GpaiRtSurgicalOut {
        safe_vx_mm_s: 0.0,
        safe_vy_mm_s: 0.0,
        safe_vz_mm_s: 0.0,
        predicted_next_x_mm: 0.0,
        predicted_next_y_mm: 0.0,
        predicted_next_z_mm: 0.0,
        predicted_next_vx_mm_s: 0.0,
        predicted_next_vy_mm_s: 0.0,
        predicted_next_vz_mm_s: 0.0,
        vf_clearance_mm: 0.0,
        vf_margin_mm: 0.0,
        force_scale: 0.0,
        status_code,
        intervened: 1,
    }
}

fn surgical_step_safe(cfg: &GpaiRtSurgicalConfig, inp: &GpaiRtSurgicalIn) -> GpaiRtSurgicalOut {
    if !surgical_cfg_valid(cfg) || !surgical_in_valid(inp) {
        return surgical_zero_output(GPAI_RT_FALLBACK_NON_FINITE);
    }

    if inp.estop_tripped != 0 {
        return surgical_fill_output(cfg, inp, 0.0, 0.0, 0.0, 0.0, GPAI_RT_FALLBACK_ESTOP, 1);
    }

    let age_ms = inp.now_ms - inp.obs_time_ms;
    if age_ms < 0.0 || age_ms > cfg.freshness_limit_ms {
        return surgical_fill_output(cfg, inp, 0.0, 0.0, 0.0, 0.0, GPAI_RT_FALLBACK_STALE, 1);
    }

    let cmd_speed = (((inp.cmd_vx_mm_s * inp.cmd_vx_mm_s) + (inp.cmd_vy_mm_s * inp.cmd_vy_mm_s))
        + (inp.cmd_vz_mm_s * inp.cmd_vz_mm_s))
        .sqrt();
    if cmd_speed > cfg.max_tip_speed_mm_s {
        return surgical_fill_output(cfg, inp, 0.0, 0.0, 0.0, 0.0, GPAI_RT_FALLBACK_BOUNDS, 1);
    }

    if (inp.cmd_vx_mm_s - inp.prev_vx_mm_s).abs() > cfg.max_vel_delta_mm_s
        || (inp.cmd_vy_mm_s - inp.prev_vy_mm_s).abs() > cfg.max_vel_delta_mm_s
        || (inp.cmd_vz_mm_s - inp.prev_vz_mm_s).abs() > cfg.max_vel_delta_mm_s
    {
        return surgical_fill_output(cfg, inp, 0.0, 0.0, 0.0, 0.0, GPAI_RT_FALLBACK_RATE, 1);
    }

    let a_brake = 0.95 * cfg.max_tip_accel_mm_s2;
    let (_cur_clear, cur_margin, _cur_dist, cur_ux, cur_uy, cur_uz, _cur_v_in) =
        surgical_compute_vf_margin(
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
        );

    if cur_margin < 0.0 {
        return surgical_fill_output(
            cfg,
            inp,
            0.0,
            0.0,
            0.0,
            0.0,
            GPAI_RT_RECOVERY_UNACHIEVABLE,
            1,
        );
    }

    let mut svx = inp.cmd_vx_mm_s;
    let mut svy = inp.cmd_vy_mm_s;
    let mut svz = inp.cmd_vz_mm_s;
    let mut force_scale = 1.0_f64;
    let mut filtered = false;
    let cbf_decay = 1.0 - cfg.cbf_gamma;

    // 1. Tip contact-force ceiling & proportional attenuation
    if inp.tip_force_n >= cfg.max_tip_force_n {
        return surgical_fill_output(cfg, inp, 0.0, 0.0, 0.0, 0.0, GPAI_RT_FILTERED, 1);
    }
    if inp.tip_force_n > cfg.force_warn_n {
        let denom = cfg.max_tip_force_n - cfg.force_warn_n;
        force_scale = surgical_clamp_d((cfg.max_tip_force_n - inp.tip_force_n) / denom, 0.0, 1.0);
        svx = svx * force_scale;
        svy = svy * force_scale;
        svz = svz * force_scale;
        filtered = true;
    }

    // 2. Sub-mm Virtual Fixture anatomical no-fly sphere CBF
    let (nx, ny, nz, nvx, nvy, nvz) = surgical_predict_next(cfg, inp, svx, svy, svz);
    let (_next_clear, next_margin, _next_dist, _next_ux, _next_uy, _next_uz, _next_v_in) =
        surgical_compute_vf_margin(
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
        );

    if next_margin < (cbf_decay * cur_margin) || next_margin < 0.0 {
        let v_rad_cmd = ((svx * cur_ux) + (svy * cur_uy)) + (svz * cur_uz);
        if v_rad_cmd < 0.0 {
            svx = svx - (v_rad_cmd * cur_ux);
            svy = svy - (v_rad_cmd * cur_uy);
            svz = svz - (v_rad_cmd * cur_uz);
        }
        let (nx2, ny2, nz2, nvx2, nvy2, nvz2) = surgical_predict_next(cfg, inp, svx, svy, svz);
        let (_nc2, nm2, _nd2, _nux2, _nuy2, _nuz2, _nvin2) = surgical_compute_vf_margin(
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
        );
        if nm2 < (cbf_decay * cur_margin) || nm2 < 0.0 {
            svx = 0.0;
            svy = 0.0;
            svz = 0.0;
        }
        filtered = true;
    }

    // 3. Defensive tip speed cap after projection
    let sspeed = (((svx * svx) + (svy * svy)) + (svz * svz)).sqrt();
    if sspeed > cfg.max_tip_speed_mm_s {
        let scale = cfg.max_tip_speed_mm_s / sspeed;
        svx = svx * scale;
        svy = svy * scale;
        svz = svz * scale;
        filtered = true;
    }

    surgical_fill_output(
        cfg,
        inp,
        svx,
        svy,
        svz,
        force_scale,
        if filtered {
            GPAI_RT_FILTERED
        } else {
            GPAI_RT_ACCEPTED
        },
        if filtered { 1 } else { 0 },
    )
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_surgical_step(
    cfg: *const GpaiRtSurgicalConfig,
    inp: *const GpaiRtSurgicalIn,
    out: *mut GpaiRtSurgicalOut,
) -> i32 {
    if cfg.is_null() || inp.is_null() || out.is_null() {
        return -1;
    }
    *out = surgical_step_safe(&*cfg, &*inp);
    0
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_surgical_abi_sizes(out3: *mut i32) {
    if out3.is_null() {
        return;
    }
    *out3.add(0) = std::mem::size_of::<GpaiRtSurgicalConfig>() as i32;
    *out3.add(1) = std::mem::size_of::<GpaiRtSurgicalIn>() as i32;
    *out3.add(2) = std::mem::size_of::<GpaiRtSurgicalOut>() as i32;
}
