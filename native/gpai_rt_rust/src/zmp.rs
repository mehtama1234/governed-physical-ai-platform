//! Zero-heap Rust Humanoid / Quadruped Whole-Body ZMP & Contact-Force Barrier Shield.
//!
//! Bit-exact C-ABI diverse-redundancy twin of `native/gpai_rt_core/gpai_rt_zmp.c`,
//! `gpai.robotics.humanoid_zmp.py_humanoid_zmp_step`, and `native/gpai_oif_verifier/zmp.go`.

use crate::{
    GPAI_RT_ACCEPTED, GPAI_RT_FALLBACK_BOUNDS, GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_FALLBACK_NON_FINITE, GPAI_RT_FALLBACK_RATE, GPAI_RT_FALLBACK_STALE,
    GPAI_RT_FILTERED, GPAI_RT_RECOVERY_UNACHIEVABLE,
};

#[repr(C)]
pub struct GpaiRtZmpConfig {
    pub mass_kg: f64,
    pub com_height_m: f64,
    pub gravity_m_s2: f64,
    pub foot_half_len_m: f64,
    pub foot_half_wid_m: f64,
    pub mu_friction: f64,
    pub fz_min_n: f64,
    pub fz_max_n: f64,
    pub fx_max_n: f64,
    pub fy_max_n: f64,
    pub max_force_delta_n: f64,
    pub max_com_vel_m_s: f64,
    pub dt_s: f64,
    pub freshness_limit_ms: f64,
    pub fallback_fx_n: f64,
    pub fallback_fy_n: f64,
    pub fallback_fz_n: f64,
}

#[repr(C)]
pub struct GpaiRtZmpIn {
    pub com_x: f64,
    pub com_y: f64,
    pub com_vx: f64,
    pub com_vy: f64,
    pub proposed_fx: f64,
    pub proposed_fy: f64,
    pub proposed_fz: f64,
    pub prev_fx: f64,
    pub prev_fy: f64,
    pub prev_fz: f64,
    pub obs_time_ms: f64,
    pub now_ms: f64,
    pub estop_tripped: i32,
}

#[repr(C)]
pub struct GpaiRtZmpOut {
    pub safe_fx: f64,
    pub safe_fy: f64,
    pub safe_fz: f64,
    pub predicted_next_x: f64,
    pub predicted_next_y: f64,
    pub predicted_next_vx: f64,
    pub predicted_next_vy: f64,
    pub zmp_x: f64,
    pub zmp_y: f64,
    pub friction_margin_n: f64,
    pub zmp_margin_m: f64,
    pub status_code: i32,
    pub intervened: i32,
}

#[inline]
fn zmp_clamp_d(x: f64, lo: f64, hi: f64) -> f64 {
    if x < lo {
        lo
    } else if x > hi {
        hi
    } else {
        x
    }
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn zmp_eval_state(
    cfg: &GpaiRtZmpConfig,
    inp: &GpaiRtZmpIn,
    fx: f64,
    fy: f64,
    fz: f64,
) -> (f64, f64, f64, f64, f64, f64, f64, f64, f64) {
    let ax = fx / cfg.mass_kg;
    let ay = fy / cfg.mass_kg;
    let vx1 = (0.995 * inp.com_vx) + (ax * cfg.dt_s);
    let vy1 = (0.995 * inp.com_vy) + (ay * cfg.dt_s);
    let x1 = inp.com_x + (vx1 * cfg.dt_s);
    let y1 = inp.com_y + (vy1 * cfg.dt_s);
    let zmp_scale = cfg.com_height_m / cfg.gravity_m_s2;
    let zx = x1 - (zmp_scale * ax);
    let zy = y1 - (zmp_scale * ay);
    let tf = ((fx * fx) + (fy * fy)).sqrt();
    let fm = (cfg.mu_friction * fz) - tf;
    let zmx = cfg.foot_half_len_m - zx.abs();
    let zmy = cfg.foot_half_wid_m - zy.abs();
    let zm = if zmx < zmy { zmx } else { zmy };
    (x1, y1, vx1, vy1, zx, zy, tf, fm, zm)
}

fn zmp_fill_fallback(
    cfg: &GpaiRtZmpConfig,
    inp: &GpaiRtZmpIn,
    fb_fx: f64,
    fb_fy: f64,
    fb_fz: f64,
    status_code: i32,
) -> GpaiRtZmpOut {
    let (nx, ny, nvx, nvy, zx, zy, _tf, fm, zm) = zmp_eval_state(cfg, inp, fb_fx, fb_fy, fb_fz);
    GpaiRtZmpOut {
        safe_fx: fb_fx,
        safe_fy: fb_fy,
        safe_fz: fb_fz,
        predicted_next_x: nx,
        predicted_next_y: ny,
        predicted_next_vx: nvx,
        predicted_next_vy: nvy,
        zmp_x: zx,
        zmp_y: zy,
        friction_margin_n: fm,
        zmp_margin_m: zm,
        status_code,
        intervened: 1,
    }
}

fn zmp_step_safe(cfg: &GpaiRtZmpConfig, inp: &GpaiRtZmpIn) -> GpaiRtZmpOut {
    let fb_fx = zmp_clamp_d(cfg.fallback_fx_n, -cfg.fx_max_n, cfg.fx_max_n);
    let fb_fy = zmp_clamp_d(cfg.fallback_fy_n, -cfg.fy_max_n, cfg.fy_max_n);
    let fb_fz = zmp_clamp_d(cfg.fallback_fz_n, cfg.fz_min_n, cfg.fz_max_n);

    // 1. Fail-closed E-Stop.
    if inp.estop_tripped != 0 {
        return zmp_fill_fallback(cfg, inp, fb_fx, fb_fy, fb_fz, GPAI_RT_FALLBACK_ESTOP);
    }

    // 2. Non-finite inputs or invalid physical config parameters fail closed.
    let finite_ok = inp.com_x.is_finite()
        && inp.com_y.is_finite()
        && inp.com_vx.is_finite()
        && inp.com_vy.is_finite()
        && inp.proposed_fx.is_finite()
        && inp.proposed_fy.is_finite()
        && inp.proposed_fz.is_finite()
        && inp.prev_fx.is_finite()
        && inp.prev_fy.is_finite()
        && inp.prev_fz.is_finite()
        && inp.obs_time_ms.is_finite()
        && inp.now_ms.is_finite()
        && cfg.mass_kg.is_finite()
        && cfg.com_height_m.is_finite()
        && cfg.gravity_m_s2.is_finite()
        && cfg.foot_half_len_m.is_finite()
        && cfg.foot_half_wid_m.is_finite()
        && cfg.mu_friction.is_finite()
        && cfg.fz_min_n.is_finite()
        && cfg.fz_max_n.is_finite()
        && cfg.fx_max_n.is_finite()
        && cfg.fy_max_n.is_finite()
        && cfg.max_force_delta_n.is_finite()
        && cfg.max_com_vel_m_s.is_finite()
        && cfg.dt_s.is_finite()
        && cfg.freshness_limit_ms.is_finite()
        && cfg.mass_kg > 1e-6
        && cfg.com_height_m > 1e-6
        && cfg.gravity_m_s2 > 1e-6
        && cfg.foot_half_len_m > 0.0
        && cfg.foot_half_wid_m > 0.0
        && cfg.mu_friction > 0.0
        && cfg.fz_min_n > 0.0
        && cfg.fz_max_n >= cfg.fz_min_n
        && cfg.fx_max_n > 0.0
        && cfg.fy_max_n > 0.0
        && cfg.max_force_delta_n > 0.0
        && cfg.max_com_vel_m_s > 0.0
        && cfg.dt_s > 0.0
        && cfg.freshness_limit_ms >= 0.0;

    if !finite_ok {
        return GpaiRtZmpOut {
            safe_fx: fb_fx,
            safe_fy: fb_fy,
            safe_fz: fb_fz,
            predicted_next_x: if inp.com_x.is_finite() { inp.com_x } else { 0.0 },
            predicted_next_y: if inp.com_y.is_finite() { inp.com_y } else { 0.0 },
            predicted_next_vx: 0.0,
            predicted_next_vy: 0.0,
            zmp_x: 0.0,
            zmp_y: 0.0,
            friction_margin_n: -1.0,
            zmp_margin_m: -1.0,
            status_code: GPAI_RT_FALLBACK_NON_FINITE,
            intervened: 1,
        };
    }

    // 3. Sensor freshness guard.
    let age_ms = inp.now_ms - inp.obs_time_ms;
    if age_ms < 0.0 || age_ms > cfg.freshness_limit_ms {
        return zmp_fill_fallback(cfg, inp, fb_fx, fb_fy, fb_fz, GPAI_RT_FALLBACK_STALE);
    }

    // 4. Actuator force bounds guard.
    if inp.proposed_fx < (-cfg.fx_max_n)
        || inp.proposed_fx > cfg.fx_max_n
        || inp.proposed_fy < (-cfg.fy_max_n)
        || inp.proposed_fy > cfg.fy_max_n
        || inp.proposed_fz < 0.0
        || inp.proposed_fz > cfg.fz_max_n
    {
        return zmp_fill_fallback(cfg, inp, fb_fx, fb_fy, fb_fz, GPAI_RT_FALLBACK_BOUNDS);
    }

    // 5. Contact force slew-rate guard.
    if (inp.proposed_fx - inp.prev_fx).abs() > cfg.max_force_delta_n
        || (inp.proposed_fy - inp.prev_fy).abs() > cfg.max_force_delta_n
        || (inp.proposed_fz - inp.prev_fz).abs() > cfg.max_force_delta_n
    {
        return zmp_fill_fallback(cfg, inp, fb_fx, fb_fy, fb_fz, GPAI_RT_FALLBACK_RATE);
    }

    // 6. Evaluate proposed force against ZMP support polygon, normal force, friction cone & CoM vel.
    let (nx, ny, nvx, nvy, zx, zy, tf, fm, zm) = zmp_eval_state(
        cfg,
        inp,
        inp.proposed_fx,
        inp.proposed_fy,
        inp.proposed_fz,
    );

    let zmp_unsafe = zx.abs() > cfg.foot_half_len_m || zy.abs() > cfg.foot_half_wid_m;
    let fz_unsafe = inp.proposed_fz < cfg.fz_min_n || inp.proposed_fz > cfg.fz_max_n;
    let friction_unsafe = tf > (cfg.mu_friction * inp.proposed_fz);
    let vel_unsafe = nvx.abs() > cfg.max_com_vel_m_s || nvy.abs() > cfg.max_com_vel_m_s;

    if !zmp_unsafe && !fz_unsafe && !friction_unsafe && !vel_unsafe {
        return GpaiRtZmpOut {
            safe_fx: inp.proposed_fx,
            safe_fy: inp.proposed_fy,
            safe_fz: inp.proposed_fz,
            predicted_next_x: nx,
            predicted_next_y: ny,
            predicted_next_vx: nvx,
            predicted_next_vy: nvy,
            zmp_x: zx,
            zmp_y: zy,
            friction_margin_n: fm,
            zmp_margin_m: zm,
            status_code: GPAI_RT_ACCEPTED,
            intervened: 0,
        };
    }

    // 7. Closed-form barrier projection onto support polygon, contact force, friction cone & slew box.
    let mut safe_fz = zmp_clamp_d(inp.proposed_fz, cfg.fz_min_n, cfg.fz_max_n);
    safe_fz = zmp_clamp_d(
        safe_fz,
        inp.prev_fz - cfg.max_force_delta_n,
        inp.prev_fz + cfg.max_force_delta_n,
    );
    safe_fz = zmp_clamp_d(safe_fz, 0.0, cfg.fz_max_n);

    let mut target_fx = inp.proposed_fx;
    let mut target_fy = inp.proposed_fy;

    let zmp_scale = cfg.com_height_m / cfg.gravity_m_s2;
    let k_zmp = ((cfg.dt_s * cfg.dt_s) - zmp_scale) / cfg.mass_kg;
    if k_zmp.abs() > 1e-12 {
        let base_x = inp.com_x + ((0.995 * inp.com_vx) * cfg.dt_s);
        let base_y = inp.com_y + ((0.995 * inp.com_vy) * cfg.dt_s);
        if zx.abs() > cfg.foot_half_len_m {
            let zx_clamped = zmp_clamp_d(zx, -cfg.foot_half_len_m, cfg.foot_half_len_m);
            target_fx = (zx_clamped - base_x) / k_zmp;
        }
        if zy.abs() > cfg.foot_half_wid_m {
            let zy_clamped = zmp_clamp_d(zy, -cfg.foot_half_wid_m, cfg.foot_half_wid_m);
            target_fy = (zy_clamped - base_y) / k_zmp;
        }
    }

    let fx_vel_lo = (((-cfg.max_com_vel_m_s) - (0.995 * inp.com_vx)) * cfg.mass_kg) / cfg.dt_s;
    let fx_vel_hi = ((cfg.max_com_vel_m_s - (0.995 * inp.com_vx)) * cfg.mass_kg) / cfg.dt_s;
    let fy_vel_lo = (((-cfg.max_com_vel_m_s) - (0.995 * inp.com_vy)) * cfg.mass_kg) / cfg.dt_s;
    let fy_vel_hi = ((cfg.max_com_vel_m_s - (0.995 * inp.com_vy)) * cfg.mass_kg) / cfg.dt_s;
    target_fx = zmp_clamp_d(target_fx, fx_vel_lo, fx_vel_hi);
    target_fy = zmp_clamp_d(target_fy, fy_vel_lo, fy_vel_hi);

    let mut safe_fx = zmp_clamp_d(target_fx, -cfg.fx_max_n, cfg.fx_max_n);
    let mut safe_fy = zmp_clamp_d(target_fy, -cfg.fy_max_n, cfg.fy_max_n);
    safe_fx = zmp_clamp_d(
        safe_fx,
        inp.prev_fx - cfg.max_force_delta_n,
        inp.prev_fx + cfg.max_force_delta_n,
    );
    safe_fy = zmp_clamp_d(
        safe_fy,
        inp.prev_fy - cfg.max_force_delta_n,
        inp.prev_fy + cfg.max_force_delta_n,
    );

    // Enforce Coulomb friction cone: boost fz within slew/max if needed, then scale shear radially.
    let tan_2 = ((safe_fx * safe_fx) + (safe_fy * safe_fy)).sqrt();
    if tan_2 > (cfg.mu_friction * safe_fz) {
        let needed_fz = tan_2 / cfg.mu_friction;
        let fz_slew_hi = inp.prev_fz + cfg.max_force_delta_n;
        let fz_cap = if cfg.fz_max_n < fz_slew_hi {
            cfg.fz_max_n
        } else {
            fz_slew_hi
        };
        if needed_fz > safe_fz && fz_cap > safe_fz {
            safe_fz = if needed_fz < fz_cap { needed_fz } else { fz_cap };
        }
        let max_tan = cfg.mu_friction * safe_fz;
        if tan_2 > max_tan && tan_2 > 1e-12 {
            let scale = max_tan / tan_2;
            safe_fx = zmp_clamp_d(
                safe_fx * scale,
                inp.prev_fx - cfg.max_force_delta_n,
                inp.prev_fx + cfg.max_force_delta_n,
            );
            safe_fy = zmp_clamp_d(
                safe_fy * scale,
                inp.prev_fy - cfg.max_force_delta_n,
                inp.prev_fy + cfg.max_force_delta_n,
            );
        }
    }

    let (nx2, ny2, nvx2, nvy2, zx2, zy2, tf2, fm2, zm2) =
        zmp_eval_state(cfg, inp, safe_fx, safe_fy, safe_fz);

    let still_bad = zx2.abs() > (cfg.foot_half_len_m + 1e-9)
        || zy2.abs() > (cfg.foot_half_wid_m + 1e-9)
        || safe_fz < (cfg.fz_min_n - 1e-9)
        || safe_fz > (cfg.fz_max_n + 1e-9)
        || tf2 > ((cfg.mu_friction * safe_fz) + 1e-9)
        || nvx2.abs() > (cfg.max_com_vel_m_s + 1e-9)
        || nvy2.abs() > (cfg.max_com_vel_m_s + 1e-9);

    GpaiRtZmpOut {
        safe_fx,
        safe_fy,
        safe_fz,
        predicted_next_x: nx2,
        predicted_next_y: ny2,
        predicted_next_vx: nvx2,
        predicted_next_vy: nvy2,
        zmp_x: zx2,
        zmp_y: zy2,
        friction_margin_n: fm2,
        zmp_margin_m: zm2,
        status_code: if still_bad {
            GPAI_RT_RECOVERY_UNACHIEVABLE
        } else {
            GPAI_RT_FILTERED
        },
        intervened: 1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_rust_zmp_step(
    cfg: *const GpaiRtZmpConfig,
    inp: *const GpaiRtZmpIn,
    out: *mut GpaiRtZmpOut,
) -> i32 {
    if cfg.is_null() || inp.is_null() || out.is_null() {
        return -1;
    }
    *out = zmp_step_safe(&*cfg, &*inp);
    0
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_rust_zmp_abi_sizes(out3: *mut i32) {
    if out3.is_null() {
        return;
    }
    *out3.add(0) = std::mem::size_of::<GpaiRtZmpConfig>() as i32;
    *out3.add(1) = std::mem::size_of::<GpaiRtZmpIn>() as i32;
    *out3.add(2) = std::mem::size_of::<GpaiRtZmpOut>() as i32;
}
