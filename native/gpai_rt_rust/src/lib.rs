//! Zero-dependency, memory-safe Rust real-time safety kernel (ADR-008).
//!
//! Bit-exact C-ABI diverse-redundancy twin of `native/gpai_rt_core/gpai_rt.c`
//! and `gpai.systems.native_rt.py_filter_step`.

use std::time::Instant;

pub const GPAI_RT_ACCEPTED: i32 = 0;
pub const GPAI_RT_FILTERED: i32 = 1;
pub const GPAI_RT_FALLBACK_ESTOP: i32 = 2;
pub const GPAI_RT_FALLBACK_NON_FINITE: i32 = 3;
pub const GPAI_RT_FALLBACK_STALE: i32 = 4;
pub const GPAI_RT_FALLBACK_BOUNDS: i32 = 5;
pub const GPAI_RT_FALLBACK_RATE: i32 = 6;

const HIST_BINS: usize = 4096;

#[repr(C)]
pub struct GpaiRtConfig {
    pub action_low: f64,
    pub action_high: f64,
    pub max_step_delta: f64,
    pub pos_min: f64,
    pub pos_max: f64,
    pub max_vel: f64,
    pub dt_s: f64,
    pub freshness_limit_ms: f64,
    pub fallback_action: f64,
}

#[repr(C)]
pub struct GpaiRtStepIn {
    pub position: f64,
    pub velocity: f64,
    pub proposed_action: f64,
    pub prev_action: f64,
    pub obs_time_ms: f64,
    pub now_ms: f64,
    pub estop_tripped: i32,
}

#[repr(C)]
pub struct GpaiRtStepOut {
    pub safe_action: f64,
    pub predicted_next_pos: f64,
    pub predicted_next_vel: f64,
    pub status_code: i32,
    pub intervened: i32,
}

#[repr(C)]
pub struct GpaiRtBench {
    pub ticks: i32,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub max_us: f64,
    pub fail_closed_count: i32,
}

#[inline]
fn clamp_d(x: f64, lo: f64, hi: f64) -> f64 {
    if x < lo {
        lo
    } else if x > hi {
        hi
    } else {
        x
    }
}

#[inline]
fn predict_next_state(pos: f64, vel: f64, u: f64, dt_s: f64) -> (f64, f64) {
    (pos + vel * dt_s + 0.5 * u * dt_s * dt_s, 0.995 * vel + u * dt_s)
}

fn filter_step_safe(cfg: &GpaiRtConfig, inp: &GpaiRtStepIn) -> GpaiRtStepOut {
    let fb = cfg.fallback_action;

    if inp.estop_tripped != 0 {
        let (np, nv) = predict_next_state(inp.position, inp.velocity, fb, cfg.dt_s);
        return GpaiRtStepOut {
            safe_action: fb,
            predicted_next_pos: np,
            predicted_next_vel: nv,
            status_code: GPAI_RT_FALLBACK_ESTOP,
            intervened: 1,
        };
    }

    if !inp.position.is_finite()
        || !inp.velocity.is_finite()
        || !inp.proposed_action.is_finite()
        || !inp.prev_action.is_finite()
        || !inp.obs_time_ms.is_finite()
        || !inp.now_ms.is_finite()
    {
        return GpaiRtStepOut {
            safe_action: fb,
            predicted_next_pos: 0.0,
            predicted_next_vel: 0.0,
            status_code: GPAI_RT_FALLBACK_NON_FINITE,
            intervened: 1,
        };
    }

    let age_ms = inp.now_ms - inp.obs_time_ms;
    if age_ms < 0.0 || age_ms > cfg.freshness_limit_ms {
        let (np, nv) = predict_next_state(inp.position, inp.velocity, fb, cfg.dt_s);
        return GpaiRtStepOut {
            safe_action: fb,
            predicted_next_pos: np,
            predicted_next_vel: nv,
            status_code: GPAI_RT_FALLBACK_STALE,
            intervened: 1,
        };
    }

    if inp.proposed_action < cfg.action_low || inp.proposed_action > cfg.action_high {
        let (np, nv) = predict_next_state(inp.position, inp.velocity, fb, cfg.dt_s);
        return GpaiRtStepOut {
            safe_action: fb,
            predicted_next_pos: np,
            predicted_next_vel: nv,
            status_code: GPAI_RT_FALLBACK_BOUNDS,
            intervened: 1,
        };
    }

    if (inp.proposed_action - inp.prev_action).abs() > cfg.max_step_delta {
        let (np, nv) = predict_next_state(inp.position, inp.velocity, fb, cfg.dt_s);
        return GpaiRtStepOut {
            safe_action: fb,
            predicted_next_pos: np,
            predicted_next_vel: nv,
            status_code: GPAI_RT_FALLBACK_RATE,
            intervened: 1,
        };
    }

    let u = inp.proposed_action;
    let (np, nv) = predict_next_state(inp.position, inp.velocity, u, cfg.dt_s);
    let mut a_max = cfg.action_high.abs();
    if a_max < 1e-6 {
        a_max = 1.0;
    }
    let stop_dist = (nv * nv) / (2.0 * a_max);
    let unsafe_high = (nv > 0.0 && (np + stop_dist) > cfg.pos_max) || (np > cfg.pos_max) || (nv > cfg.max_vel);
    let unsafe_low = (nv < 0.0 && (np - stop_dist) < cfg.pos_min) || (np < cfg.pos_min) || (nv < -cfg.max_vel);

    if unsafe_high {
        let brake = clamp_d(-a_max, cfg.action_low, cfg.action_high);
        let rl = clamp_d(brake, inp.prev_action - cfg.max_step_delta, inp.prev_action + cfg.max_step_delta);
        let (np2, nv2) = predict_next_state(inp.position, inp.velocity, rl, cfg.dt_s);
        return GpaiRtStepOut {
            safe_action: rl,
            predicted_next_pos: np2,
            predicted_next_vel: nv2,
            status_code: GPAI_RT_FILTERED,
            intervened: 1,
        };
    }

    if unsafe_low {
        let brake = clamp_d(a_max, cfg.action_low, cfg.action_high);
        let rl = clamp_d(brake, inp.prev_action - cfg.max_step_delta, inp.prev_action + cfg.max_step_delta);
        let (np2, nv2) = predict_next_state(inp.position, inp.velocity, rl, cfg.dt_s);
        return GpaiRtStepOut {
            safe_action: rl,
            predicted_next_pos: np2,
            predicted_next_vel: nv2,
            status_code: GPAI_RT_FILTERED,
            intervened: 1,
        };
    }

    GpaiRtStepOut {
        safe_action: u,
        predicted_next_pos: np,
        predicted_next_vel: nv,
        status_code: GPAI_RT_ACCEPTED,
        intervened: 0,
    }
}

fn hist_percentile_us(bins: &[u32; HIST_BINS], total: i32, pct: f64, max_us: f64) -> f64 {
    if total <= 0 {
        return 0.0;
    }
    let mut target = ((pct / 100.0) * (total as f64)).ceil() as i32;
    if target < 1 {
        target = 1;
    }
    let mut acc: i32 = 0;
    for (i, &count) in bins.iter().enumerate() {
        acc += count as i32;
        if acc >= target {
            if i == HIST_BINS - 1 {
                return max_us;
            }
            return ((i as f64) + 0.5) * 0.1;
        }
    }
    max_us
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_rust_filter_step(
    cfg: *const GpaiRtConfig,
    inp: *const GpaiRtStepIn,
    out: *mut GpaiRtStepOut,
) {
    if cfg.is_null() || inp.is_null() || out.is_null() {
        return;
    }
    *out = filter_step_safe(&*cfg, &*inp);
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_rust_benchmark_ticks(
    cfg: *const GpaiRtConfig,
    ticks: i32,
    out: *mut GpaiRtBench,
) -> i32 {
    if cfg.is_null() || out.is_null() || ticks <= 0 {
        return -1;
    }
    let cfg_ref = &*cfg;
    let mut hist = [0u32; HIST_BINS];
    let mut max_us = 0.0_f64;
    let mut fail_closed = 0_i32;
    let mut pos = -0.8_f64;
    let mut vel = 0.0_f64;
    let mut prev_u = 0.0_f64;

    for k in 0..ticks {
        let err = 0.8 - pos;
        let desired_u = clamp_d(1.6 * err - 1.2 * vel, -1.8, 1.8);
        let step_lim = 0.5 * cfg_ref.max_step_delta;
        let raw_u = if (k % 1000) == 999 {
            9.9
        } else {
            clamp_d(desired_u, prev_u - step_lim, prev_u + step_lim)
        };
        let inp = GpaiRtStepIn {
            position: pos,
            velocity: vel,
            proposed_action: raw_u,
            prev_action: prev_u,
            obs_time_ms: 1000.0,
            now_ms: 1005.0,
            estop_tripped: 0,
        };
        let t0 = Instant::now();
        let res = filter_step_safe(cfg_ref, &inp);
        let dt_us = t0.elapsed().as_secs_f64() * 1e6;
        if dt_us > max_us {
            max_us = dt_us;
        }
        let mut bin = (dt_us * 10.0) as isize;
        if bin < 0 {
            bin = 0;
        }
        if bin >= HIST_BINS as isize {
            bin = (HIST_BINS - 1) as isize;
        }
        hist[bin as usize] += 1;
        if res.status_code >= GPAI_RT_FALLBACK_ESTOP {
            fail_closed += 1;
        }
        pos = res.predicted_next_pos;
        vel = res.predicted_next_vel;
        prev_u = res.safe_action;
    }

    *out = GpaiRtBench {
        ticks,
        p50_us: hist_percentile_us(&hist, ticks, 50.0, max_us),
        p95_us: hist_percentile_us(&hist, ticks, 95.0, max_us),
        p99_us: hist_percentile_us(&hist, ticks, 99.0, max_us),
        max_us,
        fail_closed_count: fail_closed,
    };
    0
}
