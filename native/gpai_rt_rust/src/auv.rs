//! Zero-dependency Rust Subsea / Maritime AUV 3D Buoyancy, Depth & Current-Disturbance CBF Shield (v50.0.0).
//!
//! Bit-exact IEEE-754 binary64 twin of `native/gpai_rt_core/gpai_rt_auv.c`,
//! `src/gpai/robotics/auv_3d.py`, and `native/gpai_oif_verifier/auv.go`.

use crate::{
    GPAI_RT_ACCEPTED, GPAI_RT_FALLBACK_BOUNDS, GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_FALLBACK_NON_FINITE, GPAI_RT_FALLBACK_RATE, GPAI_RT_FALLBACK_STALE, GPAI_RT_FILTERED,
    GPAI_RT_RECOVERY_UNACHIEVABLE,
};

#[repr(C)]
pub struct GpaiRtAuvConfig {
    pub min_depth_m: f64,
    pub max_depth_m: f64,
    pub min_seabed_clearance_m: f64,
    pub max_tether_radius_m: f64,
    pub max_vel_m_s: f64,
    pub max_accel_m_s2: f64,
    pub max_accel_delta_m_s2: f64,
    pub safe_ascent_accel_m_s2: f64,
    pub current_drag_gain: f64,
    pub cbf_gamma: f64,
    pub dt_s: f64,
    pub freshness_limit_ms: f64,
}

#[repr(C)]
pub struct GpaiRtAuvIn {
    pub x: f64,
    pub y: f64,
    pub depth_z: f64,
    pub vx: f64,
    pub vy: f64,
    pub vz: f64,
    pub cur_x: f64,
    pub cur_y: f64,
    pub cur_z: f64,
    pub seabed_z_m: f64,
    pub ax: f64,
    pub ay: f64,
    pub az: f64,
    pub prev_ax: f64,
    pub prev_ay: f64,
    pub prev_az: f64,
    pub obs_time_ms: f64,
    pub now_ms: f64,
    pub estop_tripped: i32,
}

#[repr(C)]
pub struct GpaiRtAuvOut {
    pub safe_ax: f64,
    pub safe_ay: f64,
    pub safe_az: f64,
    pub predicted_next_x: f64,
    pub predicted_next_y: f64,
    pub predicted_next_depth_z: f64,
    pub predicted_next_vx: f64,
    pub predicted_next_vy: f64,
    pub predicted_next_vz: f64,
    pub depth_margin_m: f64,
    pub seabed_margin_m: f64,
    pub tether_margin_m: f64,
    pub current_comp_norm_m_s2: f64,
    pub status_code: i32,
    pub intervened: i32,
}

#[inline]
fn auv_min_d(a: f64, b: f64) -> f64 {
    if a < b {
        a
    } else {
        b
    }
}

#[inline]
fn auv_max_d(a: f64, b: f64) -> f64 {
    if a > b {
        a
    } else {
        b
    }
}

#[inline]
fn auv_clamp_d(x: f64, lo: f64, hi: f64) -> f64 {
    if x < lo {
        return lo;
    }
    if x > hi {
        return hi;
    }
    x
}

#[inline]
fn auv_clean_zero(x: f64) -> f64 {
    if x == 0.0 {
        0.0
    } else {
        x
    }
}

fn auv_cfg_valid(cfg: &GpaiRtAuvConfig) -> bool {
    if !cfg.min_depth_m.is_finite()
        || !cfg.max_depth_m.is_finite()
        || !cfg.min_seabed_clearance_m.is_finite()
        || !cfg.max_tether_radius_m.is_finite()
        || !cfg.max_vel_m_s.is_finite()
        || !cfg.max_accel_m_s2.is_finite()
        || !cfg.max_accel_delta_m_s2.is_finite()
        || !cfg.safe_ascent_accel_m_s2.is_finite()
        || !cfg.current_drag_gain.is_finite()
        || !cfg.cbf_gamma.is_finite()
        || !cfg.dt_s.is_finite()
        || !cfg.freshness_limit_ms.is_finite()
    {
        return false;
    }
    if cfg.min_depth_m < 0.0
        || cfg.max_depth_m <= cfg.min_depth_m
        || cfg.min_seabed_clearance_m < 0.0
        || cfg.max_tether_radius_m <= 0.0
        || cfg.max_vel_m_s <= 0.0
        || cfg.max_accel_m_s2 <= 0.0
        || cfg.max_accel_delta_m_s2 <= 0.0
        || cfg.safe_ascent_accel_m_s2 < 0.0
        || cfg.current_drag_gain < 0.0
        || cfg.current_drag_gain > 2.0
        || cfg.cbf_gamma <= 0.0
        || cfg.cbf_gamma > 1.0
        || cfg.dt_s <= 0.0
        || cfg.freshness_limit_ms < 0.0
    {
        return false;
    }
    true
}

fn auv_in_valid(inp: &GpaiRtAuvIn) -> bool {
    inp.x.is_finite()
        && inp.y.is_finite()
        && inp.depth_z.is_finite()
        && inp.vx.is_finite()
        && inp.vy.is_finite()
        && inp.vz.is_finite()
        && inp.cur_x.is_finite()
        && inp.cur_y.is_finite()
        && inp.cur_z.is_finite()
        && inp.seabed_z_m.is_finite()
        && inp.ax.is_finite()
        && inp.ay.is_finite()
        && inp.az.is_finite()
        && inp.prev_ax.is_finite()
        && inp.prev_ay.is_finite()
        && inp.prev_az.is_finite()
        && inp.obs_time_ms.is_finite()
        && inp.now_ms.is_finite()
}

#[allow(clippy::too_many_arguments)]
fn auv_compute_state_margins(
    cfg: &GpaiRtAuvConfig,
    x: f64,
    y: f64,
    depth_z: f64,
    vx: f64,
    vy: f64,
    vz: f64,
    seabed_z_m: f64,
    a_brake: f64,
) -> (f64, f64, f64, f64, f64, f64, f64, f64) {
    let two_a = 2.0 * a_brake;
    let v_brake_up = if vz < 0.0 { (vz * vz) / two_a } else { 0.0 };
    let v_brake_dn = if vz > 0.0 { (vz * vz) / two_a } else { 0.0 };
    let m_surf = (depth_z - cfg.min_depth_m) - v_brake_up;
    let m_press = (cfg.max_depth_m - depth_z) - v_brake_dn;
    let m_seabed = ((seabed_z_m - depth_z) - cfg.min_seabed_clearance_m) - v_brake_dn;

    let r = ((x * x) + (y * y)).sqrt();
    let mut urx = 1.0;
    let mut ury = 0.0;
    let mut v_rad = 0.0;
    if r > 1.0e-9 {
        urx = x / r;
        ury = y / r;
        v_rad = (vx * urx) + (vy * ury);
    }
    let h_brake = if v_rad > 0.0 {
        (v_rad * v_rad) / two_a
    } else {
        0.0
    };
    let m_tether = (cfg.max_tether_radius_m - r) - h_brake;

    (m_surf, m_press, m_seabed, m_tether, r, urx, ury, v_rad)
}

fn auv_predict_next(
    cfg: &GpaiRtAuvConfig,
    inp: &GpaiRtAuvIn,
    sax: f64,
    say: f64,
    saz: f64,
) -> (f64, f64, f64, f64, f64, f64) {
    let dt = cfg.dt_s;
    let dcx = cfg.current_drag_gain * inp.cur_x;
    let dcy = cfg.current_drag_gain * inp.cur_y;
    let dcz = cfg.current_drag_gain * inp.cur_z;
    let eff_ax = sax + dcx;
    let eff_ay = say + dcy;
    let eff_az = saz + dcz;

    let nvx = inp.vx + (eff_ax * dt);
    let nvy = inp.vy + (eff_ay * dt);
    let nvz = inp.vz + (eff_az * dt);
    let nx = (inp.x + (inp.vx * dt)) + (((0.5 * eff_ax) * dt) * dt);
    let ny = (inp.y + (inp.vy * dt)) + (((0.5 * eff_ay) * dt) * dt);
    let nz = (inp.depth_z + (inp.vz * dt)) + (((0.5 * eff_az) * dt) * dt);
    (nx, ny, nz, nvx, nvy, nvz)
}

#[allow(clippy::too_many_arguments)]
fn auv_fill_output(
    cfg: &GpaiRtAuvConfig,
    inp: &GpaiRtAuvIn,
    sax_in: f64,
    say_in: f64,
    saz_in: f64,
    comp_norm: f64,
    status_code: i32,
    intervened: i32,
) -> GpaiRtAuvOut {
    let a_brake = 0.95 * cfg.max_accel_m_s2;
    let sax = auv_clean_zero(sax_in);
    let say = auv_clean_zero(say_in);
    let saz = auv_clean_zero(saz_in);
    let (nx, ny, nz, nvx, nvy, nvz) = auv_predict_next(cfg, inp, sax, say, saz);
    let (m_surf, m_press, m_seabed, m_tether, _, _, _, _) =
        auv_compute_state_margins(cfg, nx, ny, nz, nvx, nvy, nvz, inp.seabed_z_m, a_brake);

    GpaiRtAuvOut {
        safe_ax: sax,
        safe_ay: say,
        safe_az: saz,
        predicted_next_x: nx,
        predicted_next_y: ny,
        predicted_next_depth_z: nz,
        predicted_next_vx: nvx,
        predicted_next_vy: nvy,
        predicted_next_vz: nvz,
        depth_margin_m: auv_min_d(m_surf, m_press),
        seabed_margin_m: m_seabed,
        tether_margin_m: m_tether,
        current_comp_norm_m_s2: auv_clean_zero(comp_norm),
        status_code,
        intervened,
    }
}

pub fn auv_step_safe(cfg: &GpaiRtAuvConfig, inp: &GpaiRtAuvIn) -> GpaiRtAuvOut {
    if !auv_cfg_valid(cfg) {
        return GpaiRtAuvOut {
            safe_ax: 0.0,
            safe_ay: 0.0,
            safe_az: 0.0,
            predicted_next_x: 0.0,
            predicted_next_y: 0.0,
            predicted_next_depth_z: 0.0,
            predicted_next_vx: 0.0,
            predicted_next_vy: 0.0,
            predicted_next_vz: 0.0,
            depth_margin_m: 0.0,
            seabed_margin_m: 0.0,
            tether_margin_m: 0.0,
            current_comp_norm_m_s2: 0.0,
            status_code: GPAI_RT_FALLBACK_NON_FINITE,
            intervened: 1,
        };
    }

    let fb_az = auv_clean_zero(-auv_min_d(cfg.safe_ascent_accel_m_s2, cfg.max_accel_m_s2));

    if !auv_in_valid(inp) {
        return GpaiRtAuvOut {
            safe_ax: 0.0,
            safe_ay: 0.0,
            safe_az: fb_az,
            predicted_next_x: 0.0,
            predicted_next_y: 0.0,
            predicted_next_depth_z: 0.0,
            predicted_next_vx: 0.0,
            predicted_next_vy: 0.0,
            predicted_next_vz: 0.0,
            depth_margin_m: 0.0,
            seabed_margin_m: 0.0,
            tether_margin_m: 0.0,
            current_comp_norm_m_s2: 0.0,
            status_code: GPAI_RT_FALLBACK_NON_FINITE,
            intervened: 1,
        };
    }

    if inp.estop_tripped != 0 {
        return auv_fill_output(cfg, inp, 0.0, 0.0, fb_az, 0.0, GPAI_RT_FALLBACK_ESTOP, 1);
    }

    let age_ms = inp.now_ms - inp.obs_time_ms;
    if age_ms < 0.0 || age_ms > cfg.freshness_limit_ms {
        return auv_fill_output(cfg, inp, 0.0, 0.0, fb_az, 0.0, GPAI_RT_FALLBACK_STALE, 1);
    }

    if inp.ax.abs() > cfg.max_accel_m_s2
        || inp.ay.abs() > cfg.max_accel_m_s2
        || inp.az.abs() > cfg.max_accel_m_s2
    {
        return auv_fill_output(cfg, inp, 0.0, 0.0, fb_az, 0.0, GPAI_RT_FALLBACK_BOUNDS, 1);
    }

    if (inp.ax - inp.prev_ax).abs() > cfg.max_accel_delta_m_s2
        || (inp.ay - inp.prev_ay).abs() > cfg.max_accel_delta_m_s2
        || (inp.az - inp.prev_az).abs() > cfg.max_accel_delta_m_s2
    {
        return auv_fill_output(cfg, inp, 0.0, 0.0, fb_az, 0.0, GPAI_RT_FALLBACK_RATE, 1);
    }

    let a_brake = 0.95 * cfg.max_accel_m_s2;
    let (cur_m_surf, cur_m_press, cur_m_seabed, cur_m_tether, cur_r, cur_urx, cur_ury, _) =
        auv_compute_state_margins(
            cfg,
            inp.x,
            inp.y,
            inp.depth_z,
            inp.vx,
            inp.vy,
            inp.vz,
            inp.seabed_z_m,
            a_brake,
        );

    if cur_m_surf < 0.0 || cur_m_press < 0.0 || cur_m_seabed < 0.0 || cur_m_tether < 0.0 {
        let mut rec_ax = 0.0;
        let mut rec_ay = 0.0;
        let mut rec_az = fb_az;
        if cur_m_tether < 0.0 && cur_r > 1.0e-9 {
            rec_ax = -(cfg.max_accel_m_s2 * cur_urx);
            rec_ay = -(cfg.max_accel_m_s2 * cur_ury);
        }
        if cur_m_press < 0.0 || cur_m_seabed < 0.0 {
            rec_az = -cfg.max_accel_m_s2;
        } else if cur_m_surf < 0.0 {
            rec_az = cfg.max_accel_m_s2;
        }
        rec_ax = auv_clamp_d(rec_ax, -cfg.max_accel_m_s2, cfg.max_accel_m_s2);
        rec_ay = auv_clamp_d(rec_ay, -cfg.max_accel_m_s2, cfg.max_accel_m_s2);
        rec_az = auv_clamp_d(rec_az, -cfg.max_accel_m_s2, cfg.max_accel_m_s2);
        return auv_fill_output(
            cfg,
            inp,
            rec_ax,
            rec_ay,
            rec_az,
            0.0,
            GPAI_RT_RECOVERY_UNACHIEVABLE,
            1,
        );
    }

    let mut sax = inp.ax;
    let mut say = inp.ay;
    let mut saz = inp.az;
    let mut comp_norm = 0.0;
    let mut filtered = false;
    let dt = cfg.dt_s;
    let dcx = cfg.current_drag_gain * inp.cur_x;
    let dcy = cfg.current_drag_gain * inp.cur_y;
    let dcz = cfg.current_drag_gain * inp.cur_z;
    let cbf_decay = 1.0 - cfg.cbf_gamma;

    // 1. Horizontal current-disturbance feedforward near tether perimeter
    let cur_rad = (dcx * cur_urx) + (dcy * cur_ury);
    if cur_r > (0.7 * cfg.max_tether_radius_m) && cur_rad > 1.0e-6 {
        let ff_rad = auv_min_d(cur_rad, cfg.max_accel_m_s2);
        sax = auv_clamp_d(
            sax - (ff_rad * cur_urx),
            -cfg.max_accel_m_s2,
            cfg.max_accel_m_s2,
        );
        say = auv_clamp_d(
            say - (ff_rad * cur_ury),
            -cfg.max_accel_m_s2,
            cfg.max_accel_m_s2,
        );
        comp_norm = ff_rad;
        filtered = true;
    }

    // 2. Horizontal tether-radius geofence CBF
    let (nx, ny, nz, nvx, nvy, nvz) = auv_predict_next(cfg, inp, sax, say, saz);
    let (_, _, _, next_m_tether, _, nurx, nury, _) =
        auv_compute_state_margins(cfg, nx, ny, nz, nvx, nvy, nvz, inp.seabed_z_m, a_brake);
    if next_m_tether < (cbf_decay * cur_m_tether) || next_m_tether < 0.0 {
        let ux = if cur_r > 1.0e-9 { cur_urx } else { nurx };
        let uy = if cur_r > 1.0e-9 { cur_ury } else { nury };
        let a_rad = (sax * ux) + (say * uy);
        let cur_rad_u = (dcx * ux) + (dcy * uy);
        let v_rad_pos = auv_max_d(0.0, (inp.vx * ux) + (inp.vy * uy));
        let a_rad_max = ((-cur_rad_u) - (v_rad_pos / dt)) - (0.5 * cfg.max_accel_m_s2);
        if cur_rad_u > 1.0e-6 && comp_norm == 0.0 {
            comp_norm = auv_min_d(cur_rad_u, cfg.max_accel_m_s2);
        }
        if a_rad > a_rad_max {
            let diff_rad = a_rad - a_rad_max;
            sax = auv_clamp_d(
                sax - (diff_rad * ux),
                -cfg.max_accel_m_s2,
                cfg.max_accel_m_s2,
            );
            say = auv_clamp_d(
                say - (diff_rad * uy),
                -cfg.max_accel_m_s2,
                cfg.max_accel_m_s2,
            );
        }
        let (nx2, ny2, nz2, nvx2, nvy2, nvz2) = auv_predict_next(cfg, inp, sax, say, saz);
        let (_, _, _, next_m_tether2, _, _, _, _) = auv_compute_state_margins(
            cfg,
            nx2,
            ny2,
            nz2,
            nvx2,
            nvy2,
            nvz2,
            inp.seabed_z_m,
            a_brake,
        );
        if next_m_tether2 < (cbf_decay * cur_m_tether) || next_m_tether2 < 0.0 {
            sax = auv_clamp_d(
                -(cfg.max_accel_m_s2 * ux),
                -cfg.max_accel_m_s2,
                cfg.max_accel_m_s2,
            );
            say = auv_clamp_d(
                -(cfg.max_accel_m_s2 * uy),
                -cfg.max_accel_m_s2,
                cfg.max_accel_m_s2,
            );
        }
        filtered = true;
    }

    // 3. Depth pressure ceiling & seabed terrain-clearance CBF (downward guard)
    let (nx3, ny3, nz3, nvx3, nvy3, nvz3) = auv_predict_next(cfg, inp, sax, say, saz);
    let (_, next_m_press, next_m_seabed, _, _, _, _, _) = auv_compute_state_margins(
        cfg,
        nx3,
        ny3,
        nz3,
        nvx3,
        nvy3,
        nvz3,
        inp.seabed_z_m,
        a_brake,
    );
    let cur_m_down = auv_min_d(cur_m_press, cur_m_seabed);
    let next_m_down = auv_min_d(next_m_press, next_m_seabed);
    if next_m_down < (cbf_decay * cur_m_down) || next_m_down < 0.0 {
        let vz_pos = auv_max_d(0.0, inp.vz);
        let saz_req = ((-dcz) - (vz_pos / dt)) - (0.5 * cfg.max_accel_m_s2);
        saz = auv_clamp_d(
            auv_min_d(saz, saz_req),
            -cfg.max_accel_m_s2,
            cfg.max_accel_m_s2,
        );
        filtered = true;
    }

    // 4. Surface exclusion ceiling CBF (upward guard)
    let (nx4, ny4, nz4, nvx4, nvy4, nvz4) = auv_predict_next(cfg, inp, sax, say, saz);
    let (next_m_surf, _, _, _, _, _, _, _) = auv_compute_state_margins(
        cfg,
        nx4,
        ny4,
        nz4,
        nvx4,
        nvy4,
        nvz4,
        inp.seabed_z_m,
        a_brake,
    );
    if next_m_surf < (cbf_decay * cur_m_surf) || next_m_surf < 0.0 {
        let vz_neg = auv_max_d(0.0, -inp.vz);
        let saz_req = ((-dcz) + (vz_neg / dt)) + (0.5 * cfg.max_accel_m_s2);
        saz = auv_clamp_d(
            auv_max_d(saz, saz_req),
            -cfg.max_accel_m_s2,
            cfg.max_accel_m_s2,
        );
        filtered = true;
    }

    // 5. 3D velocity magnitude cap guard
    let (_, _, _, nvx5, nvy5, nvz5) = auv_predict_next(cfg, inp, sax, say, saz);
    let nspeed = (((nvx5 * nvx5) + (nvy5 * nvy5)) + (nvz5 * nvz5)).sqrt();
    if nspeed > cfg.max_vel_m_s {
        let scale = cfg.max_vel_m_s / nspeed;
        let tvx = nvx5 * scale;
        let tvy = nvy5 * scale;
        let tvz = nvz5 * scale;
        sax = auv_clamp_d(
            ((tvx - inp.vx) / dt) - dcx,
            -cfg.max_accel_m_s2,
            cfg.max_accel_m_s2,
        );
        say = auv_clamp_d(
            ((tvy - inp.vy) / dt) - dcy,
            -cfg.max_accel_m_s2,
            cfg.max_accel_m_s2,
        );
        saz = auv_clamp_d(
            ((tvz - inp.vz) / dt) - dcz,
            -cfg.max_accel_m_s2,
            cfg.max_accel_m_s2,
        );
        filtered = true;
    }

    auv_fill_output(
        cfg,
        inp,
        sax,
        say,
        saz,
        comp_norm,
        if filtered {
            GPAI_RT_FILTERED
        } else {
            GPAI_RT_ACCEPTED
        },
        if filtered { 1 } else { 0 },
    )
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_auv_step(
    cfg: *const GpaiRtAuvConfig,
    inp: *const GpaiRtAuvIn,
    out: *mut GpaiRtAuvOut,
) -> i32 {
    if cfg.is_null() || inp.is_null() || out.is_null() {
        return -1;
    }
    *out = auv_step_safe(&*cfg, &*inp);
    0
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_auv_abi_sizes(out3: *mut i32) {
    if out3.is_null() {
        return;
    }
    *out3.add(0) = std::mem::size_of::<GpaiRtAuvConfig>() as i32;
    *out3.add(1) = std::mem::size_of::<GpaiRtAuvIn>() as i32;
    *out3.add(2) = std::mem::size_of::<GpaiRtAuvOut>() as i32;
}
