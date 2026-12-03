#define _POSIX_C_SOURCE 200809L

#include "gpai_rt.h"

#include <math.h>
#include <stddef.h>
#include <time.h>

static double clamp_d(double x, double lo, double hi) {
    if (x < lo) {
        return lo;
    }
    if (x > hi) {
        return hi;
    }
    return x;
}

static void predict_next_state(
    double pos,
    double vel,
    double u,
    double dt_s,
    double *next_pos,
    double *next_vel
) {
    *next_pos = pos + vel * dt_s + 0.5 * u * dt_s * dt_s;
    *next_vel = 0.995 * vel + u * dt_s;
}

int32_t gpai_rt_filter_step(
    const gpai_rt_config_t *cfg,
    const gpai_rt_step_in_t *in,
    gpai_rt_step_out_t *out
) {
    if (cfg == NULL || in == NULL || out == NULL) {
        return -1;
    }

    double fb = cfg->fallback_action;

    /* 1. Hardware/software dual-channel E-Stop fails closed immediately. */
    if (in->estop_tripped != 0) {
        out->safe_action = fb;
        predict_next_state(in->position, in->velocity, fb, cfg->dt_s, &out->predicted_next_pos, &out->predicted_next_vel);
        out->status_code = GPAI_RT_FALLBACK_ESTOP;
        out->intervened = 1;
        return 0;
    }

    /* 2. Non-finite inputs fail closed immediately. */
    if (!isfinite(in->position) || !isfinite(in->velocity) ||
        !isfinite(in->proposed_action) || !isfinite(in->prev_action) ||
        !isfinite(in->obs_time_ms) || !isfinite(in->now_ms)) {
        out->safe_action = fb;
        out->predicted_next_pos = 0.0;
        out->predicted_next_vel = 0.0;
        out->status_code = GPAI_RT_FALLBACK_NON_FINITE;
        out->intervened = 1;
        return 0;
    }

    /* 3. Freshness and monotonic clock guard (no stale or future timestamps). */
    double age_ms = in->now_ms - in->obs_time_ms;
    if (age_ms < 0.0 || age_ms > cfg->freshness_limit_ms) {
        out->safe_action = fb;
        predict_next_state(in->position, in->velocity, fb, cfg->dt_s, &out->predicted_next_pos, &out->predicted_next_vel);
        out->status_code = GPAI_RT_FALLBACK_STALE;
        out->intervened = 1;
        return 0;
    }

    /* 4. Hard actuator bounds guard. */
    if (in->proposed_action < cfg->action_low || in->proposed_action > cfg->action_high) {
        out->safe_action = fb;
        predict_next_state(in->position, in->velocity, fb, cfg->dt_s, &out->predicted_next_pos, &out->predicted_next_vel);
        out->status_code = GPAI_RT_FALLBACK_BOUNDS;
        out->intervened = 1;
        return 0;
    }

    /* 5. Slew-rate / step-delta guard. */
    if (fabs(in->proposed_action - in->prev_action) > cfg->max_step_delta) {
        out->safe_action = fb;
        predict_next_state(in->position, in->velocity, fb, cfg->dt_s, &out->predicted_next_pos, &out->predicted_next_vel);
        out->status_code = GPAI_RT_FALLBACK_RATE;
        out->intervened = 1;
        return 0;
    }

    /* 6. Direction-specific stopping-distance & slew-latency invariant-set physics filter. */
    double u = in->proposed_action;
    double np = 0.0;
    double nv = 0.0;
    predict_next_state(in->position, in->velocity, u, cfg->dt_s, &np, &nv);

    double a_brake_high = (cfg->action_low < 0.0) ? -cfg->action_low : 0.0;
    double a_brake_low = (cfg->action_high > 0.0) ? cfg->action_high : 0.0;

    int unsafe_high = (np > cfg->pos_max) || (nv > cfg->max_vel);
    if (!unsafe_high && nv > 0.0) {
        if (a_brake_high < 1e-6) {
            unsafe_high = 1;
        } else {
            double slew_gap = fabs(-a_brake_high - in->prev_action);
            double t_slew = (cfg->max_step_delta > 1e-9) ? (slew_gap / cfg->max_step_delta) * cfg->dt_s : 0.0;
            double stop_dist_high = (nv * nv) / (2.0 * a_brake_high) + nv * t_slew;
            if ((np + stop_dist_high) > cfg->pos_max) {
                unsafe_high = 1;
            }
        }
    }

    int unsafe_low = (np < cfg->pos_min) || (nv < -cfg->max_vel);
    if (!unsafe_low && nv < 0.0) {
        if (a_brake_low < 1e-6) {
            unsafe_low = 1;
        } else {
            double slew_gap = fabs(a_brake_low - in->prev_action);
            double t_slew = (cfg->max_step_delta > 1e-9) ? (slew_gap / cfg->max_step_delta) * cfg->dt_s : 0.0;
            double stop_dist_low = (nv * nv) / (2.0 * a_brake_low) + fabs(nv) * t_slew;
            if ((np - stop_dist_low) < cfg->pos_min) {
                unsafe_low = 1;
            }
        }
    }

    if (unsafe_high) {
        if (a_brake_high < 1e-6) {
            out->safe_action = fb;
            predict_next_state(in->position, in->velocity, fb, cfg->dt_s, &out->predicted_next_pos, &out->predicted_next_vel);
            out->status_code = GPAI_RT_RECOVERY_UNACHIEVABLE;
            out->intervened = 1;
            return 0;
        }
        double brake = clamp_d(-a_brake_high, cfg->action_low, cfg->action_high);
        double rate_limited = clamp_d(brake, in->prev_action - cfg->max_step_delta, in->prev_action + cfg->max_step_delta);
        double np2 = 0.0;
        double nv2 = 0.0;
        predict_next_state(in->position, in->velocity, rate_limited, cfg->dt_s, &np2, &nv2);
        int unachievable = (np2 > cfg->pos_max) || (nv2 > 0.0 && (np2 + (nv2 * nv2) / (2.0 * a_brake_high)) > cfg->pos_max);
        out->safe_action = rate_limited;
        out->predicted_next_pos = np2;
        out->predicted_next_vel = nv2;
        out->status_code = unachievable ? GPAI_RT_RECOVERY_UNACHIEVABLE : GPAI_RT_FILTERED;
        out->intervened = 1;
        return 0;
    }

    if (unsafe_low) {
        if (a_brake_low < 1e-6) {
            out->safe_action = fb;
            predict_next_state(in->position, in->velocity, fb, cfg->dt_s, &out->predicted_next_pos, &out->predicted_next_vel);
            out->status_code = GPAI_RT_RECOVERY_UNACHIEVABLE;
            out->intervened = 1;
            return 0;
        }
        double brake = clamp_d(a_brake_low, cfg->action_low, cfg->action_high);
        double rate_limited = clamp_d(brake, in->prev_action - cfg->max_step_delta, in->prev_action + cfg->max_step_delta);
        double np2 = 0.0;
        double nv2 = 0.0;
        predict_next_state(in->position, in->velocity, rate_limited, cfg->dt_s, &np2, &nv2);
        int unachievable = (np2 < cfg->pos_min) || (nv2 < 0.0 && (np2 - (nv2 * nv2) / (2.0 * a_brake_low)) < cfg->pos_min);
        out->safe_action = rate_limited;
        out->predicted_next_pos = np2;
        out->predicted_next_vel = nv2;
        out->status_code = unachievable ? GPAI_RT_RECOVERY_UNACHIEVABLE : GPAI_RT_FILTERED;
        out->intervened = 1;
        return 0;
    }

    out->safe_action = u;
    out->predicted_next_pos = np;
    out->predicted_next_vel = nv;
    out->status_code = GPAI_RT_ACCEPTED;
    out->intervened = 0;
    return 0;
}

/* Zero-allocation fixed-bin histogram: 4096 bins at 0.1 us resolution (0..409.5 us + overflow). */
#define GPAI_HIST_BINS 4096

static double hist_percentile_us(const uint32_t *bins, int32_t total, double pct, double max_us) {
    if (total <= 0) {
        return 0.0;
    }
    int32_t target = (int32_t)ceil((pct / 100.0) * (double)total);
    if (target < 1) {
        target = 1;
    }
    int32_t acc = 0;
    for (int i = 0; i < GPAI_HIST_BINS; ++i) {
        acc += (int32_t)bins[i];
        if (acc >= target) {
            if (i == GPAI_HIST_BINS - 1) {
                return max_us;
            }
            return ((double)i + 0.5) * 0.1;
        }
    }
    return max_us;
}

int32_t gpai_rt_benchmark_ticks(
    const gpai_rt_config_t *cfg,
    int32_t ticks,
    gpai_rt_bench_t *out
) {
    if (cfg == NULL || out == NULL || ticks <= 0) {
        return -1;
    }

    uint32_t hist[GPAI_HIST_BINS];
    for (int i = 0; i < GPAI_HIST_BINS; ++i) {
        hist[i] = 0;
    }

    double max_us = 0.0;
    int32_t fail_closed = 0;
    double pos = -0.8;
    double vel = 0.0;
    double prev_u = 0.0;

    for (int32_t k = 0; k < ticks; ++k) {
        gpai_rt_step_in_t in;
        gpai_rt_step_out_t res;
        double err = 0.8 - pos;
        double desired_u = clamp_d(1.6 * err - 1.2 * vel, -1.8, 1.8);
        double step_lim = 0.5 * cfg->max_step_delta;
        double raw_u = clamp_d(desired_u, prev_u - step_lim, prev_u + step_lim);
        /* Periodically inject out-of-bounds faults to exercise fail-closed path too. */
        if ((k % 1000) == 999) {
            raw_u = 9.9;
        }
        in.position = pos;
        in.velocity = vel;
        in.proposed_action = raw_u;
        in.prev_action = prev_u;
        in.obs_time_ms = 1000.0;
        in.now_ms = 1005.0;
        in.estop_tripped = 0;

        struct timespec t0;
        struct timespec t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        gpai_rt_filter_step(cfg, &in, &res);
        clock_gettime(CLOCK_MONOTONIC, &t1);

        double dt_us = ((double)(t1.tv_sec - t0.tv_sec) * 1e6) +
                       ((double)(t1.tv_nsec - t0.tv_nsec) * 1e-3);
        if (dt_us < 0.0) {
            dt_us = 0.0;
        }
        if (dt_us > max_us) {
            max_us = dt_us;
        }
        int bin = (int)(dt_us * 10.0);
        if (bin < 0) {
            bin = 0;
        }
        if (bin >= GPAI_HIST_BINS) {
            bin = GPAI_HIST_BINS - 1;
        }
        hist[bin] += 1;

        if (res.status_code >= GPAI_RT_FALLBACK_ESTOP) {
            fail_closed += 1;
        }
        pos = res.predicted_next_pos;
        vel = res.predicted_next_vel;
        prev_u = res.safe_action;
    }

    out->ticks = ticks;
    out->p50_us = hist_percentile_us(hist, ticks, 50.0, max_us);
    out->p95_us = hist_percentile_us(hist, ticks, 95.0, max_us);
    out->p99_us = hist_percentile_us(hist, ticks, 99.0, max_us);
    out->max_us = max_us;
    out->fail_closed_count = fail_closed;
    return 0;
}

void gpai_rt_abi_sizes(int32_t *out4) {
    if (out4 == NULL) {
        return;
    }
    out4[0] = (int32_t)sizeof(gpai_rt_config_t);
    out4[1] = (int32_t)sizeof(gpai_rt_step_in_t);
    out4[2] = (int32_t)sizeof(gpai_rt_step_out_t);
    out4[3] = (int32_t)sizeof(gpai_rt_bench_t);
}

static double poly_sin(double a) {
    double a2 = a * a;
    double a3 = a2 * a;
    double a5 = a3 * a2;
    double a7 = a5 * a2;
    return a - (a3 / 6.0) + (a5 / 120.0) - (a7 / 5040.0);
}

static double poly_cos(double a) {
    double a2 = a * a;
    double a4 = a2 * a2;
    double a6 = a4 * a2;
    return 1.0 - (a2 / 2.0) + (a4 / 24.0) - (a6 / 720.0);
}

static double poly_tan(double a) {
    double a2 = a * a;
    double a3 = a2 * a;
    double a5 = a3 * a2;
    double a7 = a5 * a2;
    return a + (a3 / 3.0) + ((2.0 * a5) / 15.0) + ((17.0 * a7) / 315.0);
}

static void bicycle2d_predict(
    double x,
    double y,
    double yaw,
    double v,
    double accel,
    double steer,
    double wheelbase_m,
    double dt_s,
    double *nx,
    double *ny,
    double *nyaw,
    double *nv
) {
    double v1 = (0.995 * v) + (accel * dt_s);
    if (v1 < 0.0) {
        v1 = 0.0;
    }
    double yaw1 = yaw + ((v / wheelbase_m) * poly_tan(steer) * dt_s);
    double x1 = x + (v1 * poly_cos(yaw1) * dt_s);
    double y1 = y + (v1 * poly_sin(yaw1) * dt_s);
    *nx = x1;
    *ny = y1;
    *nyaw = yaw1;
    *nv = v1;
}

int32_t gpai_rt_bicycle2d_step(
    const gpai_rt_bicycle2d_config_t *cfg,
    const gpai_rt_bicycle2d_in_t *in,
    gpai_rt_bicycle2d_out_t *out
) {
    if (cfg == NULL || in == NULL || out == NULL) {
        return -1;
    }
    double fb_a = clamp_d(cfg->fallback_accel, cfg->accel_low, cfg->accel_high);
    double fb_s = clamp_d(cfg->fallback_steer, cfg->steer_low, cfg->steer_high);

    if (in->estop_tripped != 0) {
        double nx, ny, nyaw, nv;
        bicycle2d_predict(in->x, in->y, in->yaw, in->v, fb_a, fb_s, cfg->wheelbase_m, cfg->dt_s, &nx, &ny, &nyaw, &nv);
        out->safe_accel = fb_a;
        out->safe_steer = fb_s;
        out->predicted_next_x = nx;
        out->predicted_next_y = ny;
        out->predicted_next_yaw = nyaw;
        out->predicted_next_v = nv;
        out->status_code = GPAI_RT_FALLBACK_ESTOP;
        out->intervened = 1;
        return 0;
    }

    if (!isfinite(in->x) || !isfinite(in->y) || !isfinite(in->yaw) || !isfinite(in->v) ||
        !isfinite(in->proposed_accel) || !isfinite(in->proposed_steer) ||
        !isfinite(in->prev_accel) || !isfinite(in->prev_steer) ||
        !isfinite(in->obs_time_ms) || !isfinite(in->now_ms) ||
        !(cfg->wheelbase_m > 1e-6) || !(cfg->dt_s > 0.0)) {
        out->safe_accel = fb_a;
        out->safe_steer = fb_s;
        out->predicted_next_x = isfinite(in->x) ? in->x : 0.0;
        out->predicted_next_y = isfinite(in->y) ? in->y : 0.0;
        out->predicted_next_yaw = isfinite(in->yaw) ? in->yaw : 0.0;
        out->predicted_next_v = 0.0;
        out->status_code = GPAI_RT_FALLBACK_NON_FINITE;
        out->intervened = 1;
        return 0;
    }

    double age_ms = in->now_ms - in->obs_time_ms;
    if (age_ms < 0.0 || age_ms > cfg->freshness_limit_ms) {
        double nx, ny, nyaw, nv;
        bicycle2d_predict(in->x, in->y, in->yaw, in->v, fb_a, fb_s, cfg->wheelbase_m, cfg->dt_s, &nx, &ny, &nyaw, &nv);
        out->safe_accel = fb_a;
        out->safe_steer = fb_s;
        out->predicted_next_x = nx;
        out->predicted_next_y = ny;
        out->predicted_next_yaw = nyaw;
        out->predicted_next_v = nv;
        out->status_code = GPAI_RT_FALLBACK_STALE;
        out->intervened = 1;
        return 0;
    }

    if (in->proposed_accel < cfg->accel_low || in->proposed_accel > cfg->accel_high ||
        in->proposed_steer < cfg->steer_low || in->proposed_steer > cfg->steer_high) {
        double nx, ny, nyaw, nv;
        bicycle2d_predict(in->x, in->y, in->yaw, in->v, fb_a, fb_s, cfg->wheelbase_m, cfg->dt_s, &nx, &ny, &nyaw, &nv);
        out->safe_accel = fb_a;
        out->safe_steer = fb_s;
        out->predicted_next_x = nx;
        out->predicted_next_y = ny;
        out->predicted_next_yaw = nyaw;
        out->predicted_next_v = nv;
        out->status_code = GPAI_RT_FALLBACK_BOUNDS;
        out->intervened = 1;
        return 0;
    }

    if (fabs(in->proposed_accel - in->prev_accel) > cfg->max_accel_delta ||
        fabs(in->proposed_steer - in->prev_steer) > cfg->max_steer_delta) {
        double nx, ny, nyaw, nv;
        bicycle2d_predict(in->x, in->y, in->yaw, in->v, fb_a, fb_s, cfg->wheelbase_m, cfg->dt_s, &nx, &ny, &nyaw, &nv);
        out->safe_accel = fb_a;
        out->safe_steer = fb_s;
        out->predicted_next_x = nx;
        out->predicted_next_y = ny;
        out->predicted_next_yaw = nyaw;
        out->predicted_next_v = nv;
        out->status_code = GPAI_RT_FALLBACK_RATE;
        out->intervened = 1;
        return 0;
    }

    double nx, ny, nyaw, nv;
    bicycle2d_predict(in->x, in->y, in->yaw, in->v, in->proposed_accel, in->proposed_steer, cfg->wheelbase_m, cfg->dt_s, &nx, &ny, &nyaw, &nv);
    double a_brake = (cfg->accel_low < 0.0) ? (-cfg->accel_low) : 0.0;

    int unsafe_long = (nx > cfg->x_max) || (nv > cfg->v_max);
    if (!unsafe_long && nv > 0.0) {
        if (a_brake < 1e-6) {
            unsafe_long = 1;
        } else {
            double stop_dist = (nv * nv) / (2.0 * a_brake);
            if ((nx + stop_dist) > cfg->x_max) {
                unsafe_long = 1;
            }
        }
    }
    double lat_lookahead = ny + (nv * poly_sin(nyaw) * (4.0 * cfg->dt_s));
    int unsafe_lat = (ny < cfg->y_min) || (ny > cfg->y_max) || (lat_lookahead < cfg->y_min) || (lat_lookahead > cfg->y_max);

    if (unsafe_long || unsafe_lat) {
        double target_a = unsafe_long ? clamp_d(-a_brake, cfg->accel_low, cfg->accel_high) : in->proposed_accel;
        double y_mid = 0.5 * (cfg->y_min + cfg->y_max);
        double target_s = in->proposed_steer;
        if (unsafe_lat) {
            double err_y = y_mid - in->y;
            target_s = clamp_d((err_y * 0.6) - (in->yaw * 1.5), cfg->steer_low, cfg->steer_high);
        }
        double safe_a = clamp_d(target_a, in->prev_accel - cfg->max_accel_delta, in->prev_accel + cfg->max_accel_delta);
        double safe_s = clamp_d(target_s, in->prev_steer - cfg->max_steer_delta, in->prev_steer + cfg->max_steer_delta);
        double nx2, ny2, nyaw2, nv2;
        bicycle2d_predict(in->x, in->y, in->yaw, in->v, safe_a, safe_s, cfg->wheelbase_m, cfg->dt_s, &nx2, &ny2, &nyaw2, &nv2);
        int still_bad = (nx2 > cfg->x_max) || (ny2 < cfg->y_min) || (ny2 > cfg->y_max) ||
            (nv2 > 0.0 && a_brake >= 1e-6 && ((nx2 + ((nv2 * nv2) / (2.0 * a_brake))) > cfg->x_max));
        out->safe_accel = safe_a;
        out->safe_steer = safe_s;
        out->predicted_next_x = nx2;
        out->predicted_next_y = ny2;
        out->predicted_next_yaw = nyaw2;
        out->predicted_next_v = nv2;
        out->status_code = still_bad ? GPAI_RT_RECOVERY_UNACHIEVABLE : GPAI_RT_FILTERED;
        out->intervened = 1;
        return 0;
    }

    out->safe_accel = in->proposed_accel;
    out->safe_steer = in->proposed_steer;
    out->predicted_next_x = nx;
    out->predicted_next_y = ny;
    out->predicted_next_yaw = nyaw;
    out->predicted_next_v = nv;
    out->status_code = GPAI_RT_ACCEPTED;
    out->intervened = 0;
    return 0;
}

void gpai_rt_bicycle2d_abi_sizes(int32_t *out3) {
    if (out3 == NULL) {
        return;
    }
    out3[0] = (int32_t)sizeof(gpai_rt_bicycle2d_config_t);
    out3[1] = (int32_t)sizeof(gpai_rt_bicycle2d_in_t);
    out3[2] = (int32_t)sizeof(gpai_rt_bicycle2d_out_t);
}
