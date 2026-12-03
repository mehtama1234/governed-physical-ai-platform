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
pub const GPAI_RT_RECOVERY_UNACHIEVABLE: i32 = 7;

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
    let a_brake_high = if cfg.action_low < 0.0 { -cfg.action_low } else { 0.0 };
    let a_brake_low = if cfg.action_high > 0.0 { cfg.action_high } else { 0.0 };

    let mut unsafe_high = (np > cfg.pos_max) || (nv > cfg.max_vel);
    if !unsafe_high && nv > 0.0 {
        if a_brake_high < 1e-6 {
            unsafe_high = true;
        } else {
            let slew_gap = (-a_brake_high - inp.prev_action).abs();
            let t_slew = if cfg.max_step_delta > 1e-9 {
                (slew_gap / cfg.max_step_delta) * cfg.dt_s
            } else {
                0.0
            };
            let stop_dist_high = (nv * nv) / (2.0 * a_brake_high) + nv * t_slew;
            if (np + stop_dist_high) > cfg.pos_max {
                unsafe_high = true;
            }
        }
    }

    let mut unsafe_low = (np < cfg.pos_min) || (nv < -cfg.max_vel);
    if !unsafe_low && nv < 0.0 {
        if a_brake_low < 1e-6 {
            unsafe_low = true;
        } else {
            let slew_gap = (a_brake_low - inp.prev_action).abs();
            let t_slew = if cfg.max_step_delta > 1e-9 {
                (slew_gap / cfg.max_step_delta) * cfg.dt_s
            } else {
                0.0
            };
            let stop_dist_low = (nv * nv) / (2.0 * a_brake_low) + nv.abs() * t_slew;
            if (np - stop_dist_low) < cfg.pos_min {
                unsafe_low = true;
            }
        }
    }

    if unsafe_high {
        if a_brake_high < 1e-6 {
            let (np2, nv2) = predict_next_state(inp.position, inp.velocity, fb, cfg.dt_s);
            return GpaiRtStepOut {
                safe_action: fb,
                predicted_next_pos: np2,
                predicted_next_vel: nv2,
                status_code: GPAI_RT_RECOVERY_UNACHIEVABLE,
                intervened: 1,
            };
        }
        let brake = clamp_d(-a_brake_high, cfg.action_low, cfg.action_high);
        let rl = clamp_d(brake, inp.prev_action - cfg.max_step_delta, inp.prev_action + cfg.max_step_delta);
        let (np2, nv2) = predict_next_state(inp.position, inp.velocity, rl, cfg.dt_s);
        let unachievable = (np2 > cfg.pos_max) || (nv2 > 0.0 && (np2 + (nv2 * nv2) / (2.0 * a_brake_high)) > cfg.pos_max);
        return GpaiRtStepOut {
            safe_action: rl,
            predicted_next_pos: np2,
            predicted_next_vel: nv2,
            status_code: if unachievable { GPAI_RT_RECOVERY_UNACHIEVABLE } else { GPAI_RT_FILTERED },
            intervened: 1,
        };
    }

    if unsafe_low {
        if a_brake_low < 1e-6 {
            let (np2, nv2) = predict_next_state(inp.position, inp.velocity, fb, cfg.dt_s);
            return GpaiRtStepOut {
                safe_action: fb,
                predicted_next_pos: np2,
                predicted_next_vel: nv2,
                status_code: GPAI_RT_RECOVERY_UNACHIEVABLE,
                intervened: 1,
            };
        }
        let brake = clamp_d(a_brake_low, cfg.action_low, cfg.action_high);
        let rl = clamp_d(brake, inp.prev_action - cfg.max_step_delta, inp.prev_action + cfg.max_step_delta);
        let (np2, nv2) = predict_next_state(inp.position, inp.velocity, rl, cfg.dt_s);
        let unachievable = (np2 < cfg.pos_min) || (nv2 < 0.0 && (np2 - (nv2 * nv2) / (2.0 * a_brake_low)) < cfg.pos_min);
        return GpaiRtStepOut {
            safe_action: rl,
            predicted_next_pos: np2,
            predicted_next_vel: nv2,
            status_code: if unachievable { GPAI_RT_RECOVERY_UNACHIEVABLE } else { GPAI_RT_FILTERED },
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
) -> i32 {
    if cfg.is_null() || inp.is_null() || out.is_null() {
        return -1;
    }
    *out = filter_step_safe(&*cfg, &*inp);
    0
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

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_rust_abi_sizes(out4: *mut i32) {
    if out4.is_null() {
        return;
    }
    *out4.add(0) = std::mem::size_of::<GpaiRtConfig>() as i32;
    *out4.add(1) = std::mem::size_of::<GpaiRtStepIn>() as i32;
    *out4.add(2) = std::mem::size_of::<GpaiRtStepOut>() as i32;
    *out4.add(3) = std::mem::size_of::<GpaiRtBench>() as i32;
}

#[repr(C)]
pub struct GpaiRtBicycle2DConfig {
    pub accel_low: f64,
    pub accel_high: f64,
    pub steer_low: f64,
    pub steer_high: f64,
    pub max_accel_delta: f64,
    pub max_steer_delta: f64,
    pub y_min: f64,
    pub y_max: f64,
    pub x_max: f64,
    pub v_max: f64,
    pub wheelbase_m: f64,
    pub dt_s: f64,
    pub freshness_limit_ms: f64,
    pub fallback_accel: f64,
    pub fallback_steer: f64,
}

#[repr(C)]
pub struct GpaiRtBicycle2DIn {
    pub x: f64,
    pub y: f64,
    pub yaw: f64,
    pub v: f64,
    pub proposed_accel: f64,
    pub proposed_steer: f64,
    pub prev_accel: f64,
    pub prev_steer: f64,
    pub obs_time_ms: f64,
    pub now_ms: f64,
    pub estop_tripped: i32,
}

#[repr(C)]
pub struct GpaiRtBicycle2DOut {
    pub safe_accel: f64,
    pub safe_steer: f64,
    pub predicted_next_x: f64,
    pub predicted_next_y: f64,
    pub predicted_next_yaw: f64,
    pub predicted_next_v: f64,
    pub status_code: i32,
    pub intervened: i32,
}

#[inline]
fn poly_sin(a: f64) -> f64 {
    let a2 = a * a;
    let a3 = a2 * a;
    let a5 = a3 * a2;
    let a7 = a5 * a2;
    a - (a3 / 6.0) + (a5 / 120.0) - (a7 / 5040.0)
}

#[inline]
fn poly_cos(a: f64) -> f64 {
    let a2 = a * a;
    let a4 = a2 * a2;
    let a6 = a4 * a2;
    1.0 - (a2 / 2.0) + (a4 / 24.0) - (a6 / 720.0)
}

#[inline]
fn poly_tan(a: f64) -> f64 {
    let a2 = a * a;
    let a3 = a2 * a;
    let a5 = a3 * a2;
    let a7 = a5 * a2;
    a + (a3 / 3.0) + ((2.0 * a5) / 15.0) + ((17.0 * a7) / 315.0)
}

#[inline]
fn bicycle2d_predict(
    x: f64,
    y: f64,
    yaw: f64,
    v: f64,
    accel: f64,
    steer: f64,
    wheelbase_m: f64,
    dt_s: f64,
) -> (f64, f64, f64, f64) {
    let mut v1 = (0.995 * v) + (accel * dt_s);
    if v1 < 0.0 {
        v1 = 0.0;
    }
    let yaw1 = yaw + ((v / wheelbase_m) * poly_tan(steer) * dt_s);
    let x1 = x + (v1 * poly_cos(yaw1) * dt_s);
    let y1 = y + (v1 * poly_sin(yaw1) * dt_s);
    (x1, y1, yaw1, v1)
}

fn bicycle2d_step_safe(cfg: &GpaiRtBicycle2DConfig, inp: &GpaiRtBicycle2DIn) -> GpaiRtBicycle2DOut {
    let fb_a = clamp_d(cfg.fallback_accel, cfg.accel_low, cfg.accel_high);
    let fb_s = clamp_d(cfg.fallback_steer, cfg.steer_low, cfg.steer_high);

    if inp.estop_tripped != 0 {
        let (nx, ny, nyaw, nv) = bicycle2d_predict(inp.x, inp.y, inp.yaw, inp.v, fb_a, fb_s, cfg.wheelbase_m, cfg.dt_s);
        return GpaiRtBicycle2DOut {
            safe_accel: fb_a,
            safe_steer: fb_s,
            predicted_next_x: nx,
            predicted_next_y: ny,
            predicted_next_yaw: nyaw,
            predicted_next_v: nv,
            status_code: GPAI_RT_FALLBACK_ESTOP,
            intervened: 1,
        };
    }

    if !inp.x.is_finite() || !inp.y.is_finite() || !inp.yaw.is_finite() || !inp.v.is_finite()
        || !inp.proposed_accel.is_finite() || !inp.proposed_steer.is_finite()
        || !inp.prev_accel.is_finite() || !inp.prev_steer.is_finite()
        || !inp.obs_time_ms.is_finite() || !inp.now_ms.is_finite()
        || !(cfg.wheelbase_m > 1e-6) || !(cfg.dt_s > 0.0)
    {
        return GpaiRtBicycle2DOut {
            safe_accel: fb_a,
            safe_steer: fb_s,
            predicted_next_x: if inp.x.is_finite() { inp.x } else { 0.0 },
            predicted_next_y: if inp.y.is_finite() { inp.y } else { 0.0 },
            predicted_next_yaw: if inp.yaw.is_finite() { inp.yaw } else { 0.0 },
            predicted_next_v: 0.0,
            status_code: GPAI_RT_FALLBACK_NON_FINITE,
            intervened: 1,
        };
    }

    let age_ms = inp.now_ms - inp.obs_time_ms;
    if age_ms < 0.0 || age_ms > cfg.freshness_limit_ms {
        let (nx, ny, nyaw, nv) = bicycle2d_predict(inp.x, inp.y, inp.yaw, inp.v, fb_a, fb_s, cfg.wheelbase_m, cfg.dt_s);
        return GpaiRtBicycle2DOut {
            safe_accel: fb_a,
            safe_steer: fb_s,
            predicted_next_x: nx,
            predicted_next_y: ny,
            predicted_next_yaw: nyaw,
            predicted_next_v: nv,
            status_code: GPAI_RT_FALLBACK_STALE,
            intervened: 1,
        };
    }

    if inp.proposed_accel < cfg.accel_low || inp.proposed_accel > cfg.accel_high
        || inp.proposed_steer < cfg.steer_low || inp.proposed_steer > cfg.steer_high
    {
        let (nx, ny, nyaw, nv) = bicycle2d_predict(inp.x, inp.y, inp.yaw, inp.v, fb_a, fb_s, cfg.wheelbase_m, cfg.dt_s);
        return GpaiRtBicycle2DOut {
            safe_accel: fb_a,
            safe_steer: fb_s,
            predicted_next_x: nx,
            predicted_next_y: ny,
            predicted_next_yaw: nyaw,
            predicted_next_v: nv,
            status_code: GPAI_RT_FALLBACK_BOUNDS,
            intervened: 1,
        };
    }

    if (inp.proposed_accel - inp.prev_accel).abs() > cfg.max_accel_delta
        || (inp.proposed_steer - inp.prev_steer).abs() > cfg.max_steer_delta
    {
        let (nx, ny, nyaw, nv) = bicycle2d_predict(inp.x, inp.y, inp.yaw, inp.v, fb_a, fb_s, cfg.wheelbase_m, cfg.dt_s);
        return GpaiRtBicycle2DOut {
            safe_accel: fb_a,
            safe_steer: fb_s,
            predicted_next_x: nx,
            predicted_next_y: ny,
            predicted_next_yaw: nyaw,
            predicted_next_v: nv,
            status_code: GPAI_RT_FALLBACK_RATE,
            intervened: 1,
        };
    }

    let (nx, ny, nyaw, nv) = bicycle2d_predict(
        inp.x, inp.y, inp.yaw, inp.v, inp.proposed_accel, inp.proposed_steer, cfg.wheelbase_m, cfg.dt_s,
    );
    let a_brake = if cfg.accel_low < 0.0 { -cfg.accel_low } else { 0.0 };

    let mut unsafe_long = (nx > cfg.x_max) || (nv > cfg.v_max);
    if !unsafe_long && nv > 0.0 {
        if a_brake < 1e-6 {
            unsafe_long = true;
        } else {
            let stop_dist = (nv * nv) / (2.0 * a_brake);
            if (nx + stop_dist) > cfg.x_max {
                unsafe_long = true;
            }
        }
    }
    let lat_lookahead = ny + (nv * poly_sin(nyaw) * (4.0 * cfg.dt_s));
    let unsafe_lat = (ny < cfg.y_min) || (ny > cfg.y_max) || (lat_lookahead < cfg.y_min) || (lat_lookahead > cfg.y_max);

    if unsafe_long || unsafe_lat {
        let target_a = if unsafe_long {
            clamp_d(-a_brake, cfg.accel_low, cfg.accel_high)
        } else {
            inp.proposed_accel
        };
        let y_mid = 0.5 * (cfg.y_min + cfg.y_max);
        let mut target_s = inp.proposed_steer;
        if unsafe_lat {
            let err_y = y_mid - inp.y;
            target_s = clamp_d((err_y * 0.6) - (inp.yaw * 1.5), cfg.steer_low, cfg.steer_high);
        }
        let safe_a = clamp_d(target_a, inp.prev_accel - cfg.max_accel_delta, inp.prev_accel + cfg.max_accel_delta);
        let safe_s = clamp_d(target_s, inp.prev_steer - cfg.max_steer_delta, inp.prev_steer + cfg.max_steer_delta);
        let (nx2, ny2, nyaw2, nv2) = bicycle2d_predict(
            inp.x, inp.y, inp.yaw, inp.v, safe_a, safe_s, cfg.wheelbase_m, cfg.dt_s,
        );
        let still_bad = (nx2 > cfg.x_max) || (ny2 < cfg.y_min) || (ny2 > cfg.y_max)
            || (nv2 > 0.0 && a_brake >= 1e-6 && ((nx2 + ((nv2 * nv2) / (2.0 * a_brake))) > cfg.x_max));
        return GpaiRtBicycle2DOut {
            safe_accel: safe_a,
            safe_steer: safe_s,
            predicted_next_x: nx2,
            predicted_next_y: ny2,
            predicted_next_yaw: nyaw2,
            predicted_next_v: nv2,
            status_code: if still_bad { GPAI_RT_RECOVERY_UNACHIEVABLE } else { GPAI_RT_FILTERED },
            intervened: 1,
        };
    }

    GpaiRtBicycle2DOut {
        safe_accel: inp.proposed_accel,
        safe_steer: inp.proposed_steer,
        predicted_next_x: nx,
        predicted_next_y: ny,
        predicted_next_yaw: nyaw,
        predicted_next_v: nv,
        status_code: GPAI_RT_ACCEPTED,
        intervened: 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_rust_bicycle2d_step(
    cfg: *const GpaiRtBicycle2DConfig,
    inp: *const GpaiRtBicycle2DIn,
    out: *mut GpaiRtBicycle2DOut,
) -> i32 {
    if cfg.is_null() || inp.is_null() || out.is_null() {
        return -1;
    }
    *out = bicycle2d_step_safe(&*cfg, &*inp);
    0
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_rust_bicycle2d_abi_sizes(out3: *mut i32) {
    if out3.is_null() {
        return;
    }
    *out3.add(0) = std::mem::size_of::<GpaiRtBicycle2DConfig>() as i32;
    *out3.add(1) = std::mem::size_of::<GpaiRtBicycle2DIn>() as i32;
    *out3.add(2) = std::mem::size_of::<GpaiRtBicycle2DOut>() as i32;
}
