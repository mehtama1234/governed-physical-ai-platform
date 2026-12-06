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

#define GPAI_ARM_PI      3.141592653589793
#define GPAI_ARM_TWO_PI  6.283185307179586
#define GPAI_ARM_HALF_PI 1.5707963267948966

static double arm_wrap_pi(double a) {
    double k = floor((a + GPAI_ARM_PI) / GPAI_ARM_TWO_PI);
    return a - (k * GPAI_ARM_TWO_PI);
}

static double arm_sin(double a) {
    double r = arm_wrap_pi(a);
    if (r > GPAI_ARM_HALF_PI) {
        r = GPAI_ARM_PI - r;
    } else if (r < -GPAI_ARM_HALF_PI) {
        r = (-GPAI_ARM_PI) - r;
    }
    double r2 = r * r;
    double r3 = r2 * r;
    double r5 = r3 * r2;
    double r7 = r5 * r2;
    double r9 = r7 * r2;
    return (((r - (r3 / 6.0)) + (r5 / 120.0)) - (r7 / 5040.0)) + (r9 / 362880.0);
}

static double arm_cos(double a) {
    double r = arm_wrap_pi(a);
    double sign = 1.0;
    if (r > GPAI_ARM_HALF_PI) {
        r = GPAI_ARM_PI - r;
        sign = -1.0;
    } else if (r < -GPAI_ARM_HALF_PI) {
        r = (-GPAI_ARM_PI) - r;
        sign = -1.0;
    }
    double r2 = r * r;
    double r4 = r2 * r2;
    double r6 = r4 * r2;
    double r8 = r6 * r2;
    return sign * ((((1.0 - (r2 / 2.0)) + (r4 / 24.0)) - (r6 / 720.0)) + (r8 / 40320.0));
}

static double arm_point_to_seg_dist3(
    double px, double py, double pz,
    double ax, double ay, double az,
    double bx, double by, double bz
) {
    double abx = bx - ax;
    double aby = by - ay;
    double abz = bz - az;
    double apx = px - ax;
    double apy = py - ay;
    double apz = pz - az;
    double ab_len_sq = ((abx * abx) + (aby * aby)) + (abz * abz);
    double cx, cy, cz;
    if (ab_len_sq <= 1e-12) {
        cx = ax;
        cy = ay;
        cz = az;
    } else {
        double dot = ((apx * abx) + (apy * aby)) + (apz * abz);
        double t = clamp_d(dot / ab_len_sq, 0.0, 1.0);
        cx = ax + (t * abx);
        cy = ay + (t * aby);
        cz = az + (t * abz);
    }
    double dx = px - cx;
    double dy = py - cy;
    double dz = pz - cz;
    return sqrt(((dx * dx) + (dy * dy)) + (dz * dz));
}

static double arm6dof_min_dist(
    const double link_lengths[6],
    double link_radius_m,
    const double q[6],
    const double human_xyz[3]
) {
    double px[7];
    double py[7];
    double pz[7];

    double l0 = link_lengths[0];
    double l1 = link_lengths[1];
    double l2 = link_lengths[2];
    double l3 = link_lengths[3];
    double l4 = link_lengths[4];
    double l5 = link_lengths[5];

    double c0 = arm_cos(q[0]);
    double s0 = arm_sin(q[0]);

    px[0] = 0.0; py[0] = 0.0; pz[0] = 0.0;
    px[1] = 0.0; py[1] = 0.0; pz[1] = l0;

    double a1 = q[1];
    double r1 = l1 * arm_cos(a1);
    double z1 = l0 + (l1 * arm_sin(a1));
    px[2] = r1 * c0;
    py[2] = r1 * s0;
    pz[2] = z1;

    double a2 = a1 + q[2];
    double r2 = r1 + (l2 * arm_cos(a2));
    double z2 = z1 + (l2 * arm_sin(a2));
    px[3] = r2 * c0;
    py[3] = r2 * s0;
    pz[3] = z2;

    double a3 = a2 + q[3];
    double r3 = r2 + (l3 * arm_cos(a3));
    double z3 = z2 + (l3 * arm_sin(a3));
    px[4] = r3 * c0;
    py[4] = r3 * s0;
    pz[4] = z3;

    double a4 = q[0] + q[4];
    double c_a3 = arm_cos(a3);
    double s_a3 = arm_sin(a3);
    double c_a4 = arm_cos(a4);
    double s_a4 = arm_sin(a4);
    px[5] = px[4] + ((l4 * c_a3) * c_a4);
    py[5] = py[4] + ((l4 * c_a3) * s_a4);
    pz[5] = pz[4] + (l4 * s_a3);

    double a5 = a3 + q[5];
    double c_a5 = arm_cos(a5);
    double s_a5 = arm_sin(a5);
    px[6] = px[5] + ((l5 * c_a5) * c_a4);
    py[6] = py[5] + ((l5 * c_a5) * s_a4);
    pz[6] = pz[5] + (l5 * s_a5);

    double best = 1e30;
    for (int i = 1; i < 6; ++i) {
        double d = arm_point_to_seg_dist3(
            human_xyz[0], human_xyz[1], human_xyz[2],
            px[i], py[i], pz[i],
            px[i + 1], py[i + 1], pz[i + 1]
        ) - link_radius_m;
        if (d < best) {
            best = d;
        }
    }
    return best;
}

static void arm6dof_predict(
    const double q[6],
    const double qdot[6],
    const double tau[6],
    double joint_inertia,
    double dt_s,
    double nq[6],
    double nqd[6]
) {
    for (int i = 0; i < 6; ++i) {
        double acc = tau[i] / joint_inertia;
        double v1 = (0.995 * qdot[i]) + (acc * dt_s);
        double q1 = q[i] + (v1 * dt_s);
        nqd[i] = v1;
        nq[i] = q1;
    }
}

static double arm6dof_protective_sep(
    const gpai_rt_arm6dof_config_t *cfg,
    const double nqd[6],
    const double human_vel_xyz[3]
) {
    double vh_sq = ((human_vel_xyz[0] * human_vel_xyz[0]) + (human_vel_xyz[1] * human_vel_xyz[1])) + (human_vel_xyz[2] * human_vel_xyz[2]);
    double v_human = sqrt(vh_sq);
    double qd_sq = 0.0;
    for (int i = 0; i < 6; ++i) {
        qd_sq = qd_sq + (nqd[i] * nqd[i]);
    }
    double v_robot_est = 0.25 * sqrt(qd_sq);
    return ((cfg->human_radius_m + cfg->min_separation_m) + (v_human * cfg->reaction_time_s)) + (v_robot_est * cfg->stopping_time_s);
}

static void arm6dof_fill_fallback(
    const gpai_rt_arm6dof_config_t *cfg,
    const gpai_rt_arm6dof_in_t *in,
    double fb,
    int32_t status_code,
    gpai_rt_arm6dof_out_t *out
) {
    double fb_tau[6];
    double nq[6];
    double nqd[6];
    double h_next[3];
    for (int i = 0; i < 6; ++i) {
        fb_tau[i] = fb;
    }
    arm6dof_predict(in->q, in->qdot, fb_tau, cfg->joint_inertia, cfg->dt_s, nq, nqd);
    for (int j = 0; j < 3; ++j) {
        h_next[j] = in->human_xyz[j] + (in->human_vel_xyz[j] * cfg->dt_s);
    }
    double s_p = arm6dof_protective_sep(cfg, nqd, in->human_vel_xyz);
    double d_next = arm6dof_min_dist(cfg->link_lengths, cfg->link_radius_m, nq, h_next);
    for (int i = 0; i < 6; ++i) {
        out->safe_torque[i] = fb_tau[i];
        out->predicted_next_q[i] = nq[i];
        out->predicted_next_qdot[i] = nqd[i];
    }
    out->min_separation_m = d_next;
    out->protective_separation_m = s_p;
    out->barrier_h_m = d_next - s_p;
    out->status_code = status_code;
    out->intervened = 1;
}

int32_t gpai_rt_arm6dof_step(
    const gpai_rt_arm6dof_config_t *cfg,
    const gpai_rt_arm6dof_in_t *in,
    gpai_rt_arm6dof_out_t *out
) {
    if (cfg == NULL || in == NULL || out == NULL) {
        return -1;
    }

    double fb = clamp_d(cfg->fallback_torque, cfg->torque_low, cfg->torque_high);

    /* 1. Dual-channel E-Stop fails closed immediately. */
    if (in->estop_tripped != 0) {
        arm6dof_fill_fallback(cfg, in, fb, GPAI_RT_FALLBACK_ESTOP, out);
        return 0;
    }

    /* 2. Non-finite inputs or invalid physical config fail closed immediately. */
    int finite_ok = isfinite(in->obs_time_ms) && isfinite(in->now_ms) &&
                    (cfg->dt_s > 0.0) && (cfg->joint_inertia > 1e-6) && (cfg->max_joint_vel > 0.0);
    for (int i = 0; i < 6 && finite_ok; ++i) {
        if (!isfinite(in->q[i]) || !isfinite(in->qdot[i]) ||
            !isfinite(in->proposed_torque[i]) || !isfinite(in->prev_torque[i]) ||
            !isfinite(cfg->link_lengths[i])) {
            finite_ok = 0;
        }
    }
    for (int j = 0; j < 3 && finite_ok; ++j) {
        if (!isfinite(in->human_xyz[j]) || !isfinite(in->human_vel_xyz[j])) {
            finite_ok = 0;
        }
    }
    if (!finite_ok) {
        for (int i = 0; i < 6; ++i) {
            out->safe_torque[i] = fb;
            out->predicted_next_q[i] = isfinite(in->q[i]) ? in->q[i] : 0.0;
            out->predicted_next_qdot[i] = 0.0;
        }
        out->min_separation_m = 0.0;
        out->protective_separation_m = cfg->min_separation_m;
        out->barrier_h_m = -1.0;
        out->status_code = GPAI_RT_FALLBACK_NON_FINITE;
        out->intervened = 1;
        return 0;
    }

    /* 3. Freshness and monotonic clock guard. */
    double age_ms = in->now_ms - in->obs_time_ms;
    if (age_ms < 0.0 || age_ms > cfg->freshness_limit_ms) {
        arm6dof_fill_fallback(cfg, in, fb, GPAI_RT_FALLBACK_STALE, out);
        return 0;
    }

    /* 4. Hard torque bounds guard. */
    for (int i = 0; i < 6; ++i) {
        if (in->proposed_torque[i] < cfg->torque_low || in->proposed_torque[i] > cfg->torque_high) {
            arm6dof_fill_fallback(cfg, in, fb, GPAI_RT_FALLBACK_BOUNDS, out);
            return 0;
        }
    }

    /* 5. Torque slew-rate guard. */
    for (int i = 0; i < 6; ++i) {
        if (fabs(in->proposed_torque[i] - in->prev_torque[i]) > cfg->max_torque_delta) {
            arm6dof_fill_fallback(cfg, in, fb, GPAI_RT_FALLBACK_RATE, out);
            return 0;
        }
    }

    /* 6. 6-DOF Joint/Velocity Invariance + ISO/TS 15066 SSM CBF Shield. */
    double nq[6];
    double nqd[6];
    arm6dof_predict(in->q, in->qdot, in->proposed_torque, cfg->joint_inertia, cfg->dt_s, nq, nqd);

    double a_brake_high = (cfg->torque_low < 0.0) ? ((-cfg->torque_low) / cfg->joint_inertia) : 0.0;
    double a_brake_low = (cfg->torque_high > 0.0) ? (cfg->torque_high / cfg->joint_inertia) : 0.0;

    int joint_unsafe_high[6];
    int joint_unsafe_low[6];
    int any_joint_unsafe = 0;
    for (int i = 0; i < 6; ++i) {
        int uh = (nq[i] > cfg->q_max) || (nqd[i] > cfg->max_joint_vel);
        if (!uh && nqd[i] > 0.0) {
            if (a_brake_high < 1e-6) {
                uh = 1;
            } else {
                double stop_d = (nqd[i] * nqd[i]) / (2.0 * a_brake_high);
                if ((nq[i] + stop_d) > cfg->q_max) {
                    uh = 1;
                }
            }
        }
        int ul = (nq[i] < cfg->q_min) || (nqd[i] < (-cfg->max_joint_vel));
        if (!ul && nqd[i] < 0.0) {
            if (a_brake_low < 1e-6) {
                ul = 1;
            } else {
                double stop_d = (nqd[i] * nqd[i]) / (2.0 * a_brake_low);
                if ((nq[i] - stop_d) < cfg->q_min) {
                    ul = 1;
                }
            }
        }
        joint_unsafe_high[i] = uh;
        joint_unsafe_low[i] = ul;
        if (uh || ul) {
            any_joint_unsafe = 1;
        }
    }

    double h_next[3];
    for (int j = 0; j < 3; ++j) {
        h_next[j] = in->human_xyz[j] + (in->human_vel_xyz[j] * cfg->dt_s);
    }
    double s_p = arm6dof_protective_sep(cfg, nqd, in->human_vel_xyz);
    double d_now = arm6dof_min_dist(cfg->link_lengths, cfg->link_radius_m, in->q, in->human_xyz);
    double h_now = d_now - s_p;
    double d_next = arm6dof_min_dist(cfg->link_lengths, cfg->link_radius_m, nq, h_next);
    double h_next_val = d_next - s_p;

    double cbf_decay = 1.0 - (cfg->cbf_alpha * cfg->dt_s);
    int cbf_unsafe = (h_now <= 0.0) || (h_next_val < 0.0) || (h_next_val < (cbf_decay * h_now));

    if (any_joint_unsafe || cbf_unsafe) {
        double target_tau[6];
        for (int i = 0; i < 6; ++i) {
            target_tau[i] = in->proposed_torque[i];
        }

        if (cbf_unsafe) {
            double grad[6];
            double grad_sq = 0.0;
            double eps = 1e-4;
            for (int i = 0; i < 6; ++i) {
                double qp[6];
                for (int k = 0; k < 6; ++k) {
                    qp[k] = in->q[k];
                }
                qp[i] = qp[i] + eps;
                double dp = arm6dof_min_dist(cfg->link_lengths, cfg->link_radius_m, qp, in->human_xyz);
                grad[i] = (dp - d_now) / eps;
                grad_sq = grad_sq + (grad[i] * grad[i]);
            }
            if (grad_sq >= 1e-10) {
                double gn = sqrt(grad_sq);
                for (int i = 0; i < 6; ++i) {
                    double damp = ((-2.0 * in->qdot[i]) * cfg->joint_inertia);
                    double retreat = (0.5 * cfg->torque_high) * (grad[i] / gn);
                    target_tau[i] = clamp_d(damp + retreat, cfg->torque_low, cfg->torque_high);
                }
            } else {
                for (int i = 0; i < 6; ++i) {
                    double stop_tau = ((-in->qdot[i]) * cfg->joint_inertia) / cfg->dt_s;
                    target_tau[i] = clamp_d(stop_tau, cfg->torque_low, cfg->torque_high);
                }
            }
        }

        double safe_tau[6];
        for (int i = 0; i < 6; ++i) {
            if (joint_unsafe_high[i]) {
                target_tau[i] = clamp_d(cfg->torque_low, cfg->torque_low, cfg->torque_high);
            } else if (joint_unsafe_low[i]) {
                target_tau[i] = clamp_d(cfg->torque_high, cfg->torque_low, cfg->torque_high);
            }
            safe_tau[i] = clamp_d(
                target_tau[i],
                in->prev_torque[i] - cfg->max_torque_delta,
                in->prev_torque[i] + cfg->max_torque_delta
            );
        }

        double nq2[6];
        double nqd2[6];
        arm6dof_predict(in->q, in->qdot, safe_tau, cfg->joint_inertia, cfg->dt_s, nq2, nqd2);
        double s_p2 = arm6dof_protective_sep(cfg, nqd2, in->human_vel_xyz);
        double d_next2 = arm6dof_min_dist(cfg->link_lengths, cfg->link_radius_m, nq2, h_next);
        double h_next2 = d_next2 - s_p2;

        int still_bad = (h_next2 < 0.0);
        for (int i = 0; i < 6 && !still_bad; ++i) {
            if (nq2[i] > cfg->q_max || nq2[i] < cfg->q_min) {
                still_bad = 1;
            } else if (nqd2[i] > 0.0 && a_brake_high >= 1e-6 && ((nq2[i] + ((nqd2[i] * nqd2[i]) / (2.0 * a_brake_high))) > cfg->q_max)) {
                still_bad = 1;
            } else if (nqd2[i] < 0.0 && a_brake_low >= 1e-6 && ((nq2[i] - ((nqd2[i] * nqd2[i]) / (2.0 * a_brake_low))) < cfg->q_min)) {
                still_bad = 1;
            }
        }

        for (int i = 0; i < 6; ++i) {
            out->safe_torque[i] = safe_tau[i];
            out->predicted_next_q[i] = nq2[i];
            out->predicted_next_qdot[i] = nqd2[i];
        }
        out->min_separation_m = d_next2;
        out->protective_separation_m = s_p2;
        out->barrier_h_m = h_next2;
        out->status_code = still_bad ? GPAI_RT_RECOVERY_UNACHIEVABLE : GPAI_RT_FILTERED;
        out->intervened = 1;
        return 0;
    }

    for (int i = 0; i < 6; ++i) {
        out->safe_torque[i] = in->proposed_torque[i];
        out->predicted_next_q[i] = nq[i];
        out->predicted_next_qdot[i] = nqd[i];
    }
    out->min_separation_m = d_next;
    out->protective_separation_m = s_p;
    out->barrier_h_m = h_next_val;
    out->status_code = GPAI_RT_ACCEPTED;
    out->intervened = 0;
    return 0;
}

void gpai_rt_arm6dof_abi_sizes(int32_t *out3) {
    if (out3 == NULL) {
        return;
    }
    out3[0] = (int32_t)sizeof(gpai_rt_arm6dof_config_t);
    out3[1] = (int32_t)sizeof(gpai_rt_arm6dof_in_t);
    out3[2] = (int32_t)sizeof(gpai_rt_arm6dof_out_t);
}
