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

const GPAI_ARM_PI: f64 = 3.141592653589793;
const GPAI_ARM_TWO_PI: f64 = 6.283185307179586;
const GPAI_ARM_HALF_PI: f64 = 1.5707963267948966;

#[repr(C)]
pub struct GpaiRtArm6DOFConfig {
    pub q_min: f64,
    pub q_max: f64,
    pub max_joint_vel: f64,
    pub torque_low: f64,
    pub torque_high: f64,
    pub max_torque_delta: f64,
    pub joint_inertia: f64,
    pub link_lengths: [f64; 6],
    pub min_separation_m: f64,
    pub link_radius_m: f64,
    pub human_radius_m: f64,
    pub reaction_time_s: f64,
    pub stopping_time_s: f64,
    pub cbf_alpha: f64,
    pub dt_s: f64,
    pub freshness_limit_ms: f64,
    pub fallback_torque: f64,
}

#[repr(C)]
pub struct GpaiRtArm6DOFIn {
    pub q: [f64; 6],
    pub qdot: [f64; 6],
    pub proposed_torque: [f64; 6],
    pub prev_torque: [f64; 6],
    pub human_xyz: [f64; 3],
    pub human_vel_xyz: [f64; 3],
    pub obs_time_ms: f64,
    pub now_ms: f64,
    pub estop_tripped: i32,
}

#[repr(C)]
pub struct GpaiRtArm6DOFOut {
    pub safe_torque: [f64; 6],
    pub predicted_next_q: [f64; 6],
    pub predicted_next_qdot: [f64; 6],
    pub min_separation_m: f64,
    pub protective_separation_m: f64,
    pub barrier_h_m: f64,
    pub status_code: i32,
    pub intervened: i32,
}

#[inline]
fn arm_wrap_pi(a: f64) -> f64 {
    let k = ((a + GPAI_ARM_PI) / GPAI_ARM_TWO_PI).floor();
    a - (k * GPAI_ARM_TWO_PI)
}

#[inline]
fn arm_sin(a: f64) -> f64 {
    let mut r = arm_wrap_pi(a);
    if r > GPAI_ARM_HALF_PI {
        r = GPAI_ARM_PI - r;
    } else if r < -GPAI_ARM_HALF_PI {
        r = (-GPAI_ARM_PI) - r;
    }
    let r2 = r * r;
    let r3 = r2 * r;
    let r5 = r3 * r2;
    let r7 = r5 * r2;
    let r9 = r7 * r2;
    (((r - (r3 / 6.0)) + (r5 / 120.0)) - (r7 / 5040.0)) + (r9 / 362880.0)
}

#[inline]
fn arm_cos(a: f64) -> f64 {
    let mut r = arm_wrap_pi(a);
    let mut sign = 1.0_f64;
    if r > GPAI_ARM_HALF_PI {
        r = GPAI_ARM_PI - r;
        sign = -1.0;
    } else if r < -GPAI_ARM_HALF_PI {
        r = (-GPAI_ARM_PI) - r;
        sign = -1.0;
    }
    let r2 = r * r;
    let r4 = r2 * r2;
    let r6 = r4 * r2;
    let r8 = r6 * r2;
    sign * ((((1.0 - (r2 / 2.0)) + (r4 / 24.0)) - (r6 / 720.0)) + (r8 / 40320.0))
}

#[inline]
fn arm_point_to_seg_dist3(
    px: f64, py: f64, pz: f64,
    ax: f64, ay: f64, az: f64,
    bx: f64, by: f64, bz: f64,
) -> f64 {
    let abx = bx - ax;
    let aby = by - ay;
    let abz = bz - az;
    let apx = px - ax;
    let apy = py - ay;
    let apz = pz - az;
    let ab_len_sq = ((abx * abx) + (aby * aby)) + (abz * abz);
    let (cx, cy, cz) = if ab_len_sq <= 1e-12 {
        (ax, ay, az)
    } else {
        let dot = ((apx * abx) + (apy * aby)) + (apz * abz);
        let t = clamp_d(dot / ab_len_sq, 0.0, 1.0);
        (ax + (t * abx), ay + (t * aby), az + (t * abz))
    };
    let dx = px - cx;
    let dy = py - cy;
    let dz = pz - cz;
    (((dx * dx) + (dy * dy)) + (dz * dz)).sqrt()
}

fn arm6dof_min_dist(
    link_lengths: &[f64; 6],
    link_radius_m: f64,
    q: &[f64; 6],
    human_xyz: &[f64; 3],
) -> f64 {
    let mut px = [0.0_f64; 7];
    let mut py = [0.0_f64; 7];
    let mut pz = [0.0_f64; 7];

    let l0 = link_lengths[0];
    let l1 = link_lengths[1];
    let l2 = link_lengths[2];
    let l3 = link_lengths[3];
    let l4 = link_lengths[4];
    let l5 = link_lengths[5];

    let c0 = arm_cos(q[0]);
    let s0 = arm_sin(q[0]);

    pz[1] = l0;

    let a1 = q[1];
    let r1 = l1 * arm_cos(a1);
    let z1 = l0 + (l1 * arm_sin(a1));
    px[2] = r1 * c0;
    py[2] = r1 * s0;
    pz[2] = z1;

    let a2 = a1 + q[2];
    let r2 = r1 + (l2 * arm_cos(a2));
    let z2 = z1 + (l2 * arm_sin(a2));
    px[3] = r2 * c0;
    py[3] = r2 * s0;
    pz[3] = z2;

    let a3 = a2 + q[3];
    let r3 = r2 + (l3 * arm_cos(a3));
    let z3 = z2 + (l3 * arm_sin(a3));
    px[4] = r3 * c0;
    py[4] = r3 * s0;
    pz[4] = z3;

    let a4 = q[0] + q[4];
    let c_a3 = arm_cos(a3);
    let s_a3 = arm_sin(a3);
    let c_a4 = arm_cos(a4);
    let s_a4 = arm_sin(a4);
    px[5] = px[4] + ((l4 * c_a3) * c_a4);
    py[5] = py[4] + ((l4 * c_a3) * s_a4);
    pz[5] = pz[4] + (l4 * s_a3);

    let a5 = a3 + q[5];
    let c_a5 = arm_cos(a5);
    let s_a5 = arm_sin(a5);
    px[6] = px[5] + ((l5 * c_a5) * c_a4);
    py[6] = py[5] + ((l5 * c_a5) * s_a4);
    pz[6] = pz[5] + (l5 * s_a5);

    let mut best = 1e30_f64;
    for i in 1..6 {
        let d = arm_point_to_seg_dist3(
            human_xyz[0], human_xyz[1], human_xyz[2],
            px[i], py[i], pz[i],
            px[i + 1], py[i + 1], pz[i + 1],
        ) - link_radius_m;
        if d < best {
            best = d;
        }
    }
    best
}

fn arm6dof_predict(
    q: &[f64; 6],
    qdot: &[f64; 6],
    tau: &[f64; 6],
    joint_inertia: f64,
    dt_s: f64,
) -> ([f64; 6], [f64; 6]) {
    let mut nq = [0.0_f64; 6];
    let mut nqd = [0.0_f64; 6];
    for i in 0..6 {
        let acc = tau[i] / joint_inertia;
        let v1 = (0.995 * qdot[i]) + (acc * dt_s);
        let q1 = q[i] + (v1 * dt_s);
        nqd[i] = v1;
        nq[i] = q1;
    }
    (nq, nqd)
}

fn arm6dof_protective_sep(
    cfg: &GpaiRtArm6DOFConfig,
    nqd: &[f64; 6],
    human_vel_xyz: &[f64; 3],
) -> f64 {
    let vh_sq = ((human_vel_xyz[0] * human_vel_xyz[0]) + (human_vel_xyz[1] * human_vel_xyz[1]))
        + (human_vel_xyz[2] * human_vel_xyz[2]);
    let v_human = vh_sq.sqrt();
    let mut qd_sq = 0.0_f64;
    for i in 0..6 {
        qd_sq = qd_sq + (nqd[i] * nqd[i]);
    }
    let v_robot_est = 0.25 * qd_sq.sqrt();
    ((cfg.human_radius_m + cfg.min_separation_m) + (v_human * cfg.reaction_time_s))
        + (v_robot_est * cfg.stopping_time_s)
}

fn arm6dof_fill_fallback(
    cfg: &GpaiRtArm6DOFConfig,
    inp: &GpaiRtArm6DOFIn,
    fb: f64,
    status_code: i32,
) -> GpaiRtArm6DOFOut {
    let fb_tau = [fb; 6];
    let (nq, nqd) = arm6dof_predict(&inp.q, &inp.qdot, &fb_tau, cfg.joint_inertia, cfg.dt_s);
    let mut h_next = [0.0_f64; 3];
    for j in 0..3 {
        h_next[j] = inp.human_xyz[j] + (inp.human_vel_xyz[j] * cfg.dt_s);
    }
    let s_p = arm6dof_protective_sep(cfg, &nqd, &inp.human_vel_xyz);
    let d_next = arm6dof_min_dist(&cfg.link_lengths, cfg.link_radius_m, &nq, &h_next);
    GpaiRtArm6DOFOut {
        safe_torque: fb_tau,
        predicted_next_q: nq,
        predicted_next_qdot: nqd,
        min_separation_m: d_next,
        protective_separation_m: s_p,
        barrier_h_m: d_next - s_p,
        status_code,
        intervened: 1,
    }
}

fn arm6dof_step_safe(cfg: &GpaiRtArm6DOFConfig, inp: &GpaiRtArm6DOFIn) -> GpaiRtArm6DOFOut {
    let fb = clamp_d(cfg.fallback_torque, cfg.torque_low, cfg.torque_high);

    if inp.estop_tripped != 0 {
        return arm6dof_fill_fallback(cfg, inp, fb, GPAI_RT_FALLBACK_ESTOP);
    }

    let mut finite_ok = inp.obs_time_ms.is_finite()
        && inp.now_ms.is_finite()
        && (cfg.dt_s > 0.0)
        && (cfg.joint_inertia > 1e-6)
        && (cfg.max_joint_vel > 0.0);
    for i in 0..6 {
        if !finite_ok {
            break;
        }
        if !inp.q[i].is_finite()
            || !inp.qdot[i].is_finite()
            || !inp.proposed_torque[i].is_finite()
            || !inp.prev_torque[i].is_finite()
            || !cfg.link_lengths[i].is_finite()
        {
            finite_ok = false;
        }
    }
    for j in 0..3 {
        if !finite_ok {
            break;
        }
        if !inp.human_xyz[j].is_finite() || !inp.human_vel_xyz[j].is_finite() {
            finite_ok = false;
        }
    }
    if !finite_ok {
        let mut nq = [0.0_f64; 6];
        for i in 0..6 {
            nq[i] = if inp.q[i].is_finite() { inp.q[i] } else { 0.0 };
        }
        return GpaiRtArm6DOFOut {
            safe_torque: [fb; 6],
            predicted_next_q: nq,
            predicted_next_qdot: [0.0; 6],
            min_separation_m: 0.0,
            protective_separation_m: cfg.min_separation_m,
            barrier_h_m: -1.0,
            status_code: GPAI_RT_FALLBACK_NON_FINITE,
            intervened: 1,
        };
    }

    let age_ms = inp.now_ms - inp.obs_time_ms;
    if age_ms < 0.0 || age_ms > cfg.freshness_limit_ms {
        return arm6dof_fill_fallback(cfg, inp, fb, GPAI_RT_FALLBACK_STALE);
    }

    for i in 0..6 {
        if inp.proposed_torque[i] < cfg.torque_low || inp.proposed_torque[i] > cfg.torque_high {
            return arm6dof_fill_fallback(cfg, inp, fb, GPAI_RT_FALLBACK_BOUNDS);
        }
    }

    for i in 0..6 {
        if (inp.proposed_torque[i] - inp.prev_torque[i]).abs() > cfg.max_torque_delta {
            return arm6dof_fill_fallback(cfg, inp, fb, GPAI_RT_FALLBACK_RATE);
        }
    }

    let (nq, nqd) = arm6dof_predict(&inp.q, &inp.qdot, &inp.proposed_torque, cfg.joint_inertia, cfg.dt_s);

    let a_brake_high = if cfg.torque_low < 0.0 {
        (-cfg.torque_low) / cfg.joint_inertia
    } else {
        0.0
    };
    let a_brake_low = if cfg.torque_high > 0.0 {
        cfg.torque_high / cfg.joint_inertia
    } else {
        0.0
    };

    let mut joint_unsafe_high = [false; 6];
    let mut joint_unsafe_low = [false; 6];
    let mut any_joint_unsafe = false;
    for i in 0..6 {
        let mut uh = (nq[i] > cfg.q_max) || (nqd[i] > cfg.max_joint_vel);
        if !uh && nqd[i] > 0.0 {
            if a_brake_high < 1e-6 {
                uh = true;
            } else {
                let stop_d = (nqd[i] * nqd[i]) / (2.0 * a_brake_high);
                if (nq[i] + stop_d) > cfg.q_max {
                    uh = true;
                }
            }
        }
        let mut ul = (nq[i] < cfg.q_min) || (nqd[i] < (-cfg.max_joint_vel));
        if !ul && nqd[i] < 0.0 {
            if a_brake_low < 1e-6 {
                ul = true;
            } else {
                let stop_d = (nqd[i] * nqd[i]) / (2.0 * a_brake_low);
                if (nq[i] - stop_d) < cfg.q_min {
                    ul = true;
                }
            }
        }
        joint_unsafe_high[i] = uh;
        joint_unsafe_low[i] = ul;
        if uh || ul {
            any_joint_unsafe = true;
        }
    }

    let mut h_next = [0.0_f64; 3];
    for j in 0..3 {
        h_next[j] = inp.human_xyz[j] + (inp.human_vel_xyz[j] * cfg.dt_s);
    }
    let s_p = arm6dof_protective_sep(cfg, &nqd, &inp.human_vel_xyz);
    let d_now = arm6dof_min_dist(&cfg.link_lengths, cfg.link_radius_m, &inp.q, &inp.human_xyz);
    let h_now = d_now - s_p;
    let d_next = arm6dof_min_dist(&cfg.link_lengths, cfg.link_radius_m, &nq, &h_next);
    let h_next_val = d_next - s_p;

    let cbf_decay = 1.0 - (cfg.cbf_alpha * cfg.dt_s);
    let cbf_unsafe = (h_now <= 0.0) || (h_next_val < 0.0) || (h_next_val < (cbf_decay * h_now));

    if any_joint_unsafe || cbf_unsafe {
        let mut target_tau = inp.proposed_torque;

        if cbf_unsafe {
            let mut grad = [0.0_f64; 6];
            let mut grad_sq = 0.0_f64;
            let eps = 1e-4_f64;
            for i in 0..6 {
                let mut qp = inp.q;
                qp[i] = qp[i] + eps;
                let dp = arm6dof_min_dist(&cfg.link_lengths, cfg.link_radius_m, &qp, &inp.human_xyz);
                grad[i] = (dp - d_now) / eps;
                grad_sq = grad_sq + (grad[i] * grad[i]);
            }
            if grad_sq >= 1e-10 {
                let gn = grad_sq.sqrt();
                for i in 0..6 {
                    let damp = (-2.0 * inp.qdot[i]) * cfg.joint_inertia;
                    let retreat = (0.5 * cfg.torque_high) * (grad[i] / gn);
                    target_tau[i] = clamp_d(damp + retreat, cfg.torque_low, cfg.torque_high);
                }
            } else {
                for i in 0..6 {
                    let stop_tau = ((-inp.qdot[i]) * cfg.joint_inertia) / cfg.dt_s;
                    target_tau[i] = clamp_d(stop_tau, cfg.torque_low, cfg.torque_high);
                }
            }
        }

        let mut safe_tau = [0.0_f64; 6];
        for i in 0..6 {
            if joint_unsafe_high[i] {
                target_tau[i] = clamp_d(cfg.torque_low, cfg.torque_low, cfg.torque_high);
            } else if joint_unsafe_low[i] {
                target_tau[i] = clamp_d(cfg.torque_high, cfg.torque_low, cfg.torque_high);
            }
            safe_tau[i] = clamp_d(
                target_tau[i],
                inp.prev_torque[i] - cfg.max_torque_delta,
                inp.prev_torque[i] + cfg.max_torque_delta,
            );
        }

        let (nq2, nqd2) = arm6dof_predict(&inp.q, &inp.qdot, &safe_tau, cfg.joint_inertia, cfg.dt_s);
        let s_p2 = arm6dof_protective_sep(cfg, &nqd2, &inp.human_vel_xyz);
        let d_next2 = arm6dof_min_dist(&cfg.link_lengths, cfg.link_radius_m, &nq2, &h_next);
        let h_next2 = d_next2 - s_p2;

        let mut still_bad = h_next2 < 0.0;
        for i in 0..6 {
            if still_bad {
                break;
            }
            if nq2[i] > cfg.q_max || nq2[i] < cfg.q_min {
                still_bad = true;
            } else if nqd2[i] > 0.0
                && a_brake_high >= 1e-6
                && ((nq2[i] + ((nqd2[i] * nqd2[i]) / (2.0 * a_brake_high))) > cfg.q_max)
            {
                still_bad = true;
            } else if nqd2[i] < 0.0
                && a_brake_low >= 1e-6
                && ((nq2[i] - ((nqd2[i] * nqd2[i]) / (2.0 * a_brake_low))) < cfg.q_min)
            {
                still_bad = true;
            }
        }

        return GpaiRtArm6DOFOut {
            safe_torque: safe_tau,
            predicted_next_q: nq2,
            predicted_next_qdot: nqd2,
            min_separation_m: d_next2,
            protective_separation_m: s_p2,
            barrier_h_m: h_next2,
            status_code: if still_bad { GPAI_RT_RECOVERY_UNACHIEVABLE } else { GPAI_RT_FILTERED },
            intervened: 1,
        };
    }

    GpaiRtArm6DOFOut {
        safe_torque: inp.proposed_torque,
        predicted_next_q: nq,
        predicted_next_qdot: nqd,
        min_separation_m: d_next,
        protective_separation_m: s_p,
        barrier_h_m: h_next_val,
        status_code: GPAI_RT_ACCEPTED,
        intervened: 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_rust_arm6dof_step(
    cfg: *const GpaiRtArm6DOFConfig,
    inp: *const GpaiRtArm6DOFIn,
    out: *mut GpaiRtArm6DOFOut,
) -> i32 {
    if cfg.is_null() || inp.is_null() || out.is_null() {
        return -1;
    }
    *out = arm6dof_step_safe(&*cfg, &*inp);
    0
}

#[no_mangle]
pub unsafe extern "C" fn gpai_rt_rust_arm6dof_abi_sizes(out3: *mut i32) {
    if out3.is_null() {
        return;
    }
    *out3.add(0) = std::mem::size_of::<GpaiRtArm6DOFConfig>() as i32;
    *out3.add(1) = std::mem::size_of::<GpaiRtArm6DOFIn>() as i32;
    *out3.add(2) = std::mem::size_of::<GpaiRtArm6DOFOut>() as i32;
}

pub mod zmp;
pub use zmp::*;

pub mod quad3d;
pub use quad3d::*;

pub mod swarm;
pub use swarm::*;

pub mod auv;
pub use auv::*;

pub mod surgical;
pub use surgical::*;

pub mod rpo;
pub use rpo::*;
