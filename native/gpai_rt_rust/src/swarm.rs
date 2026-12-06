//! Zero-dependency Rust Multi-Robot Swarm & Multi-Agent Deconfliction CBF Shield (v45.0.0).
//!
//! Bit-exact IEEE-754 binary64 twin of `native/gpai_rt_core/gpai_rt_swarm.c`,
//! `src/gpai/robotics/swarm_cbf.py`, and `native/gpai_oif_verifier/swarm.go`.

use crate::{
    GPAI_RT_ACCEPTED, GPAI_RT_FALLBACK_BOUNDS, GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_FALLBACK_NON_FINITE, GPAI_RT_FALLBACK_RATE, GPAI_RT_FALLBACK_STALE, GPAI_RT_FILTERED,
    GPAI_RT_RECOVERY_UNACHIEVABLE,
};

pub const GPAI_SWARM_MAX_NEIGHBORS: usize = 4;

#[repr(C)]
pub struct GpaiRtSwarmConfig {
    pub min_separation_m: f64,
    pub dead_neighbor_margin_m: f64,
    pub max_speed_m_s: f64,
    pub max_accel_m_s2: f64,
    pub max_vel_delta_m_s: f64,
    pub cbf_gamma: f64,
    pub tie_break_gain: f64,
    pub tie_break_eps: f64,
    pub dt_s: f64,
    pub freshness_limit_ms: f64,
}

#[repr(C)]
pub struct GpaiRtSwarmIn {
    pub px: f64,
    pub py: f64,
    pub vx: f64,
    pub vy: f64,
    pub cmd_vx: f64,
    pub cmd_vy: f64,
    pub prev_vx: f64,
    pub prev_vy: f64,
    pub neighbor_px: [f64; GPAI_SWARM_MAX_NEIGHBORS],
    pub neighbor_py: [f64; GPAI_SWARM_MAX_NEIGHBORS],
    pub neighbor_vx: [f64; GPAI_SWARM_MAX_NEIGHBORS],
    pub neighbor_vy: [f64; GPAI_SWARM_MAX_NEIGHBORS],
    pub obs_time_ms: f64,
    pub now_ms: f64,
    pub neighbor_alive: [i32; GPAI_SWARM_MAX_NEIGHBORS],
    pub num_neighbors: i32,
    pub estop_tripped: i32,
}

#[repr(C)]
pub struct GpaiRtSwarmOut {
    pub safe_vx: f64,
    pub safe_vy: f64,
    pub predicted_next_px: f64,
    pub predicted_next_py: f64,
    pub min_clearance_m: f64,
    pub min_braking_margin_m: f64,
    pub tie_break_deflection_m_s: f64,
    pub status_code: i32,
    pub intervened: i32,
    pub critical_neighbor_idx: i32,
    pub dead_neighbor_count: i32,
}

#[inline]
fn swarm_min_d(a: f64, b: f64) -> f64 {
    if a < b {
        a
    } else {
        b
    }
}

fn swarm_cfg_valid(cfg: &GpaiRtSwarmConfig) -> bool {
    if !cfg.min_separation_m.is_finite()
        || !cfg.dead_neighbor_margin_m.is_finite()
        || !cfg.max_speed_m_s.is_finite()
        || !cfg.max_accel_m_s2.is_finite()
        || !cfg.max_vel_delta_m_s.is_finite()
        || !cfg.cbf_gamma.is_finite()
        || !cfg.tie_break_gain.is_finite()
        || !cfg.tie_break_eps.is_finite()
        || !cfg.dt_s.is_finite()
        || !cfg.freshness_limit_ms.is_finite()
    {
        return false;
    }
    if cfg.min_separation_m <= 0.0
        || cfg.dead_neighbor_margin_m < 0.0
        || cfg.max_speed_m_s <= 0.0
        || cfg.max_accel_m_s2 <= 0.0
        || cfg.max_vel_delta_m_s <= 0.0
        || cfg.cbf_gamma <= 0.0
        || cfg.cbf_gamma > 1.0
        || cfg.tie_break_gain < 0.0
        || cfg.tie_break_eps < 0.0
        || cfg.dt_s <= 0.0
        || cfg.freshness_limit_ms < 0.0
    {
        return false;
    }
    true
}

fn swarm_in_valid(inp: &GpaiRtSwarmIn) -> bool {
    if inp.num_neighbors < 0 || inp.num_neighbors > (GPAI_SWARM_MAX_NEIGHBORS as i32) {
        return false;
    }
    if !inp.px.is_finite()
        || !inp.py.is_finite()
        || !inp.vx.is_finite()
        || !inp.vy.is_finite()
        || !inp.cmd_vx.is_finite()
        || !inp.cmd_vy.is_finite()
        || !inp.prev_vx.is_finite()
        || !inp.prev_vy.is_finite()
        || !inp.obs_time_ms.is_finite()
        || !inp.now_ms.is_finite()
    {
        return false;
    }
    let n = inp.num_neighbors as usize;
    for i in 0..n {
        if !inp.neighbor_px[i].is_finite()
            || !inp.neighbor_py[i].is_finite()
            || !inp.neighbor_vx[i].is_finite()
            || !inp.neighbor_vy[i].is_finite()
        {
            return false;
        }
    }
    true
}

fn swarm_eval_metrics(
    cfg: &GpaiRtSwarmConfig,
    inp: &GpaiRtSwarmIn,
    svx: f64,
    svy: f64,
) -> (f64, f64, f64, f64, i32, i32) {
    let nx = inp.px + (svx * cfg.dt_s);
    let ny = inp.py + (svy * cfg.dt_s);
    let mut min_clear = 1.0e6_f64;
    let mut min_bm = 1.0e6_f64;
    let mut crit_idx: i32 = -1;
    let mut dead_count: i32 = 0;
    let n = inp.num_neighbors as usize;

    for i in 0..n {
        let (nvx, nvy, eff_sep) = if inp.neighbor_alive[i] != 0 {
            (inp.neighbor_vx[i], inp.neighbor_vy[i], cfg.min_separation_m)
        } else {
            dead_count += 1;
            (0.0, 0.0, cfg.min_separation_m + cfg.dead_neighbor_margin_m)
        };

        let npx1 = inp.neighbor_px[i] + (nvx * cfg.dt_s);
        let npy1 = inp.neighbor_py[i] + (nvy * cfg.dt_s);
        let rx = nx - npx1;
        let ry = ny - npy1;
        let dist = ((rx * rx) + (ry * ry)).sqrt();
        let clear_i = dist - eff_sep;

        let rvx = svx - nvx;
        let rvy = svy - nvy;
        let v_close = if dist > 1.0e-12 {
            -(((rx * rvx) + (ry * rvy)) / dist)
        } else {
            ((rvx * rvx) + (rvy * rvy)).sqrt()
        };
        let d_brake = if v_close > 0.0 {
            (v_close * v_close) / (2.0 * cfg.max_accel_m_s2)
        } else {
            0.0
        };
        let bm_i = clear_i - d_brake;

        if clear_i < min_clear {
            min_clear = clear_i;
        }
        if bm_i < min_bm {
            min_bm = bm_i;
            crit_idx = i as i32;
        }
    }

    (nx, ny, min_clear, min_bm, crit_idx, dead_count)
}

fn swarm_fill_zero_stop(
    cfg: &GpaiRtSwarmConfig,
    inp: &GpaiRtSwarmIn,
    status_code: i32,
) -> GpaiRtSwarmOut {
    let (nx, ny, min_clear, min_bm, crit_idx, dead_count) = swarm_eval_metrics(cfg, inp, 0.0, 0.0);
    GpaiRtSwarmOut {
        safe_vx: 0.0,
        safe_vy: 0.0,
        predicted_next_px: nx,
        predicted_next_py: ny,
        min_clearance_m: min_clear,
        min_braking_margin_m: min_bm,
        tie_break_deflection_m_s: 0.0,
        status_code,
        intervened: 1,
        critical_neighbor_idx: crit_idx,
        dead_neighbor_count: dead_count,
    }
}

fn swarm_fill_invalid(inp: &GpaiRtSwarmIn, status_code: i32) -> GpaiRtSwarmOut {
    GpaiRtSwarmOut {
        safe_vx: 0.0,
        safe_vy: 0.0,
        predicted_next_px: if inp.px.is_finite() { inp.px } else { 0.0 },
        predicted_next_py: if inp.py.is_finite() { inp.py } else { 0.0 },
        min_clearance_m: -1.0,
        min_braking_margin_m: -1.0,
        tie_break_deflection_m_s: 0.0,
        status_code,
        intervened: 1,
        critical_neighbor_idx: -1,
        dead_neighbor_count: 0,
    }
}

fn swarm_fill_braking_unachievable(
    cfg: &GpaiRtSwarmConfig,
    inp: &GpaiRtSwarmIn,
) -> GpaiRtSwarmOut {
    let v_norm = ((inp.vx * inp.vx) + (inp.vy * inp.vy)).sqrt();
    let dv_max = cfg.max_accel_m_s2 * cfg.dt_s;
    let (bvx, bvy) = if v_norm > dv_max {
        let scale = (v_norm - dv_max) / v_norm;
        (inp.vx * scale, inp.vy * scale)
    } else {
        (0.0, 0.0)
    };
    let (nx, ny, min_clear, min_bm, crit_idx, dead_count) = swarm_eval_metrics(cfg, inp, bvx, bvy);
    GpaiRtSwarmOut {
        safe_vx: bvx,
        safe_vy: bvy,
        predicted_next_px: nx,
        predicted_next_py: ny,
        min_clearance_m: min_clear,
        min_braking_margin_m: min_bm,
        tie_break_deflection_m_s: 0.0,
        status_code: GPAI_RT_RECOVERY_UNACHIEVABLE,
        intervened: 1,
        critical_neighbor_idx: crit_idx,
        dead_neighbor_count: dead_count,
    }
}

fn swarm_step_safe(cfg: &GpaiRtSwarmConfig, inp: &GpaiRtSwarmIn) -> GpaiRtSwarmOut {
    let cfg_ok = swarm_cfg_valid(cfg);
    let in_ok = swarm_in_valid(inp);

    // 1. Fail-closed E-Stop
    if inp.estop_tripped != 0 {
        if cfg_ok && in_ok {
            return swarm_fill_zero_stop(cfg, inp, GPAI_RT_FALLBACK_ESTOP);
        }
        return swarm_fill_invalid(inp, GPAI_RT_FALLBACK_ESTOP);
    }

    // 2. Fail-closed non-finite / invalid config or input
    if !cfg_ok || !in_ok {
        return swarm_fill_invalid(inp, GPAI_RT_FALLBACK_NON_FINITE);
    }

    // 3. Watchdog staleness / future timestamp
    let age_ms = inp.now_ms - inp.obs_time_ms;
    if age_ms < 0.0 || age_ms > cfg.freshness_limit_ms {
        return swarm_fill_zero_stop(cfg, inp, GPAI_RT_FALLBACK_STALE);
    }

    // 4. Speed bounds check
    let cmd_speed = ((inp.cmd_vx * inp.cmd_vx) + (inp.cmd_vy * inp.cmd_vy)).sqrt();
    if cmd_speed > cfg.max_speed_m_s {
        return swarm_fill_zero_stop(cfg, inp, GPAI_RT_FALLBACK_BOUNDS);
    }

    // 5. Acceleration & command slew-rate bounds check
    let slew_dx = inp.cmd_vx - inp.prev_vx;
    let slew_dy = inp.cmd_vy - inp.prev_vy;
    let dv_slew = ((slew_dx * slew_dx) + (slew_dy * slew_dy)).sqrt();
    let acc_dx = inp.cmd_vx - inp.vx;
    let acc_dy = inp.cmd_vy - inp.vy;
    let dv_acc = ((acc_dx * acc_dx) + (acc_dy * acc_dy)).sqrt();
    let max_acc_step = cfg.max_accel_m_s2 * cfg.dt_s;
    if dv_slew > cfg.max_vel_delta_m_s || dv_acc > max_acc_step {
        return swarm_fill_zero_stop(cfg, inp, GPAI_RT_FALLBACK_RATE);
    }

    // 6. Current-state pairwise recovery-unachievable check
    let n = inp.num_neighbors as usize;
    for i in 0..n {
        let (nvx, nvy, eff_sep) = if inp.neighbor_alive[i] != 0 {
            (inp.neighbor_vx[i], inp.neighbor_vy[i], cfg.min_separation_m)
        } else {
            (0.0, 0.0, cfg.min_separation_m + cfg.dead_neighbor_margin_m)
        };

        let rx0 = inp.px - inp.neighbor_px[i];
        let ry0 = inp.py - inp.neighbor_py[i];
        let dist0 = ((rx0 * rx0) + (ry0 * ry0)).sqrt();
        let clear0 = dist0 - eff_sep;

        let rvx0 = inp.vx - nvx;
        let rvy0 = inp.vy - nvy;
        let v_close0 = if dist0 > 1.0e-12 {
            -(((rx0 * rvx0) + (ry0 * rvy0)) / dist0)
        } else {
            ((rvx0 * rvx0) + (rvy0 * rvy0)).sqrt()
        };
        let d_brake0 = if v_close0 > 0.0 {
            (v_close0 * v_close0) / (2.0 * cfg.max_accel_m_s2)
        } else {
            0.0
        };

        if clear0 <= 0.0 || d_brake0 > clear0 {
            return swarm_fill_braking_unachievable(cfg, inp);
        }
    }

    // 7. Pairwise minimum-separation & relative-braking CBF + deterministic right-hand tie-break
    let mut svx = inp.cmd_vx;
    let mut svy = inp.cmd_vy;
    let mut intervened: i32 = 0;
    let mut tie_break_deflection: f64 = 0.0;

    for _pass in 0..2 {
        for i in 0..n {
            let (nvx, nvy, eff_sep) = if inp.neighbor_alive[i] != 0 {
                (inp.neighbor_vx[i], inp.neighbor_vy[i], cfg.min_separation_m)
            } else {
                (0.0, 0.0, cfg.min_separation_m + cfg.dead_neighbor_margin_m)
            };

            let rx0 = inp.px - inp.neighbor_px[i];
            let ry0 = inp.py - inp.neighbor_py[i];
            let dist0 = ((rx0 * rx0) + (ry0 * ry0)).sqrt();
            let (ux, uy) = if dist0 > 1.0e-12 {
                (rx0 / dist0, ry0 / dist0)
            } else {
                (1.0, 0.0)
            };
            let h0 = dist0 - eff_sep;

            let ad = cfg.max_accel_m_s2 * cfg.dt_s;
            let v_brake_max = ((ad * ad) + ((2.0 * cfg.max_accel_m_s2) * h0)).sqrt() - ad;
            let v_cbf_max = (cfg.cbf_gamma * h0) / cfg.dt_s;
            let v_close_max = swarm_min_d(v_cbf_max, v_brake_max);

            let rvx = svx - nvx;
            let rvy = svy - nvy;
            let v_close = -((ux * rvx) + (uy * rvy));

            if v_close > v_close_max {
                let delta_n = v_close - v_close_max;
                let cross = (ux * rvy) - (uy * rvx);

                svx = svx + (delta_n * ux);
                svy = svy + (delta_n * uy);
                intervened = 1;

                if cross.abs() <= cfg.tie_break_eps && cfg.tie_break_gain > 0.0 {
                    let deflect = cfg.tie_break_gain * delta_n;
                    let tx = -uy;
                    let ty = ux;
                    svx = svx + (deflect * tx);
                    svy = svy + (deflect * ty);
                    tie_break_deflection = tie_break_deflection + deflect;
                }
            }
        }
    }

    // Final speed cap enforcement
    let sv_norm = ((svx * svx) + (svy * svy)).sqrt();
    if sv_norm > cfg.max_speed_m_s {
        let scale = cfg.max_speed_m_s / sv_norm;
        svx = svx * scale;
        svy = svy * scale;
        intervened = 1;
    }

    let (nx, ny, min_clear, min_bm, crit_idx, dead_count) = swarm_eval_metrics(cfg, inp, svx, svy);

    if inp.num_neighbors > 0 && (min_clear < -1.0e-9 || min_bm < -1.0e-9) {
        return swarm_fill_braking_unachievable(cfg, inp);
    }

    GpaiRtSwarmOut {
        safe_vx: svx,
        safe_vy: svy,
        predicted_next_px: nx,
        predicted_next_py: ny,
        min_clearance_m: min_clear,
        min_braking_margin_m: min_bm,
        tie_break_deflection_m_s: tie_break_deflection,
        status_code: if intervened != 0 {
            GPAI_RT_FILTERED
        } else {
            GPAI_RT_ACCEPTED
        },
        intervened,
        critical_neighbor_idx: crit_idx,
        dead_neighbor_count: dead_count,
    }
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_swarm_step(
    cfg: *const GpaiRtSwarmConfig,
    inp: *const GpaiRtSwarmIn,
    out: *mut GpaiRtSwarmOut,
) -> i32 {
    if cfg.is_null() || inp.is_null() || out.is_null() {
        return -1;
    }
    *out = swarm_step_safe(&*cfg, &*inp);
    0
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_swarm_abi_sizes(out3: *mut i32) {
    if out3.is_null() {
        return;
    }
    *out3.add(0) = std::mem::size_of::<GpaiRtSwarmConfig>() as i32;
    *out3.add(1) = std::mem::size_of::<GpaiRtSwarmIn>() as i32;
    *out3.add(2) = std::mem::size_of::<GpaiRtSwarmOut>() as i32;
}
