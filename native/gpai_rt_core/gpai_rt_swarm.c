/* Zero-heap C99 Multi-Robot Swarm & Multi-Agent Deconfliction CBF Safety Shield (v45.0.0).
 *
 * Bit-exact IEEE-754 binary64 twin of:
 *   - Python: src/gpai/robotics/swarm_cbf.py (eval_swarm_shield)
 *   - Rust:   native/gpai_rt_rust/src/swarm.rs (gpai_rt_swarm_step)
 *   - Go:     native/gpai_oif_verifier/swarm.go (evalSwarmShield)
 */

#include "gpai_rt_swarm.h"

#include <math.h>
#include <stddef.h>

static int swarm_finite_d(double x) {
    return isfinite(x) ? 1 : 0;
}

static double swarm_min_d(double a, double b) {
    return (a < b) ? a : b;
}

static int swarm_cfg_valid(const gpai_rt_swarm_cfg_t *cfg) {
    if (!swarm_finite_d(cfg->min_separation_m) ||
        !swarm_finite_d(cfg->dead_neighbor_margin_m) ||
        !swarm_finite_d(cfg->max_speed_m_s) ||
        !swarm_finite_d(cfg->max_accel_m_s2) ||
        !swarm_finite_d(cfg->max_vel_delta_m_s) ||
        !swarm_finite_d(cfg->cbf_gamma) ||
        !swarm_finite_d(cfg->tie_break_gain) ||
        !swarm_finite_d(cfg->tie_break_eps) ||
        !swarm_finite_d(cfg->dt_s) ||
        !swarm_finite_d(cfg->freshness_limit_ms)) {
        return 0;
    }
    if (cfg->min_separation_m <= 0.0 ||
        cfg->dead_neighbor_margin_m < 0.0 ||
        cfg->max_speed_m_s <= 0.0 ||
        cfg->max_accel_m_s2 <= 0.0 ||
        cfg->max_vel_delta_m_s <= 0.0 ||
        cfg->cbf_gamma <= 0.0 ||
        cfg->cbf_gamma > 1.0 ||
        cfg->tie_break_gain < 0.0 ||
        cfg->tie_break_eps < 0.0 ||
        cfg->dt_s <= 0.0 ||
        cfg->freshness_limit_ms < 0.0) {
        return 0;
    }
    return 1;
}

static int swarm_in_valid(const gpai_rt_swarm_in_t *in) {
    int32_t i;
    if (in->num_neighbors < 0 || in->num_neighbors > GPAI_SWARM_MAX_NEIGHBORS) {
        return 0;
    }
    if (!swarm_finite_d(in->px) ||
        !swarm_finite_d(in->py) ||
        !swarm_finite_d(in->vx) ||
        !swarm_finite_d(in->vy) ||
        !swarm_finite_d(in->cmd_vx) ||
        !swarm_finite_d(in->cmd_vy) ||
        !swarm_finite_d(in->prev_vx) ||
        !swarm_finite_d(in->prev_vy) ||
        !swarm_finite_d(in->obs_time_ms) ||
        !swarm_finite_d(in->now_ms)) {
        return 0;
    }
    for (i = 0; i < in->num_neighbors; ++i) {
        if (!swarm_finite_d(in->neighbor_px[i]) ||
            !swarm_finite_d(in->neighbor_py[i]) ||
            !swarm_finite_d(in->neighbor_vx[i]) ||
            !swarm_finite_d(in->neighbor_vy[i])) {
            return 0;
        }
    }
    return 1;
}

static void swarm_eval_metrics(
    const gpai_rt_swarm_cfg_t *cfg,
    const gpai_rt_swarm_in_t *in,
    double svx,
    double svy,
    double *out_nx,
    double *out_ny,
    double *out_min_clear,
    double *out_min_bm,
    int32_t *out_crit_idx,
    int32_t *out_dead_count
) {
    double nx = in->px + (svx * cfg->dt_s);
    double ny = in->py + (svy * cfg->dt_s);
    double min_clear = 1.0e6;
    double min_bm = 1.0e6;
    int32_t crit_idx = -1;
    int32_t dead_count = 0;
    int32_t i;

    for (i = 0; i < in->num_neighbors; ++i) {
        double nvx;
        double nvy;
        double eff_sep;
        double npx1;
        double npy1;
        double rx;
        double ry;
        double dist;
        double clear_i;
        double rvx;
        double rvy;
        double v_close;
        double d_brake;
        double bm_i;

        if (in->neighbor_alive[i] != 0) {
            nvx = in->neighbor_vx[i];
            nvy = in->neighbor_vy[i];
            eff_sep = cfg->min_separation_m;
        } else {
            nvx = 0.0;
            nvy = 0.0;
            eff_sep = cfg->min_separation_m + cfg->dead_neighbor_margin_m;
            dead_count += 1;
        }

        npx1 = in->neighbor_px[i] + (nvx * cfg->dt_s);
        npy1 = in->neighbor_py[i] + (nvy * cfg->dt_s);
        rx = nx - npx1;
        ry = ny - npy1;
        dist = sqrt((rx * rx) + (ry * ry));
        clear_i = dist - eff_sep;

        rvx = svx - nvx;
        rvy = svy - nvy;
        if (dist > 1.0e-12) {
            v_close = -(((rx * rvx) + (ry * rvy)) / dist);
        } else {
            v_close = sqrt((rvx * rvx) + (rvy * rvy));
        }
        d_brake = (v_close > 0.0) ? ((v_close * v_close) / (2.0 * cfg->max_accel_m_s2)) : 0.0;
        bm_i = clear_i - d_brake;

        if (clear_i < min_clear) {
            min_clear = clear_i;
        }
        if (bm_i < min_bm) {
            min_bm = bm_i;
            crit_idx = i;
        }
    }

    *out_nx = nx;
    *out_ny = ny;
    *out_min_clear = min_clear;
    *out_min_bm = min_bm;
    *out_crit_idx = crit_idx;
    *out_dead_count = dead_count;
}

static void swarm_fill_zero_stop(
    const gpai_rt_swarm_cfg_t *cfg,
    const gpai_rt_swarm_in_t *in,
    int32_t status_code,
    gpai_rt_swarm_out_t *out
) {
    double nx = 0.0;
    double ny = 0.0;
    double min_clear = 0.0;
    double min_bm = 0.0;
    int32_t crit_idx = -1;
    int32_t dead_count = 0;

    swarm_eval_metrics(cfg, in, 0.0, 0.0, &nx, &ny, &min_clear, &min_bm, &crit_idx, &dead_count);
    out->safe_vx = 0.0;
    out->safe_vy = 0.0;
    out->predicted_next_px = nx;
    out->predicted_next_py = ny;
    out->min_clearance_m = min_clear;
    out->min_braking_margin_m = min_bm;
    out->tie_break_deflection_m_s = 0.0;
    out->status_code = status_code;
    out->intervened = 1;
    out->critical_neighbor_idx = crit_idx;
    out->dead_neighbor_count = dead_count;
}

static void swarm_fill_invalid(
    const gpai_rt_swarm_in_t *in,
    int32_t status_code,
    gpai_rt_swarm_out_t *out
) {
    out->safe_vx = 0.0;
    out->safe_vy = 0.0;
    out->predicted_next_px = swarm_finite_d(in->px) ? in->px : 0.0;
    out->predicted_next_py = swarm_finite_d(in->py) ? in->py : 0.0;
    out->min_clearance_m = -1.0;
    out->min_braking_margin_m = -1.0;
    out->tie_break_deflection_m_s = 0.0;
    out->status_code = status_code;
    out->intervened = 1;
    out->critical_neighbor_idx = -1;
    out->dead_neighbor_count = 0;
}

static void swarm_fill_braking_unachievable(
    const gpai_rt_swarm_cfg_t *cfg,
    const gpai_rt_swarm_in_t *in,
    gpai_rt_swarm_out_t *out
) {
    double v_norm = sqrt((in->vx * in->vx) + (in->vy * in->vy));
    double dv_max = cfg->max_accel_m_s2 * cfg->dt_s;
    double bvx = 0.0;
    double bvy = 0.0;
    double nx = 0.0;
    double ny = 0.0;
    double min_clear = 0.0;
    double min_bm = 0.0;
    int32_t crit_idx = -1;
    int32_t dead_count = 0;

    if (v_norm > dv_max) {
        double scale = (v_norm - dv_max) / v_norm;
        bvx = in->vx * scale;
        bvy = in->vy * scale;
    }

    swarm_eval_metrics(cfg, in, bvx, bvy, &nx, &ny, &min_clear, &min_bm, &crit_idx, &dead_count);
    out->safe_vx = bvx;
    out->safe_vy = bvy;
    out->predicted_next_px = nx;
    out->predicted_next_py = ny;
    out->min_clearance_m = min_clear;
    out->min_braking_margin_m = min_bm;
    out->tie_break_deflection_m_s = 0.0;
    out->status_code = GPAI_RT_RECOVERY_UNACHIEVABLE;
    out->intervened = 1;
    out->critical_neighbor_idx = crit_idx;
    out->dead_neighbor_count = dead_count;
}

int32_t gpai_rt_swarm_step(
    const gpai_rt_swarm_cfg_t *cfg,
    const gpai_rt_swarm_in_t *in,
    gpai_rt_swarm_out_t *out
) {
    int cfg_ok;
    int in_ok;
    double age_ms;
    double cmd_speed;
    double slew_dx;
    double slew_dy;
    double dv_slew;
    double acc_dx;
    double acc_dy;
    double dv_acc;
    double max_acc_step;
    int32_t i;
    int32_t pass;
    double svx;
    double svy;
    int32_t intervened;
    double tie_break_deflection;
    double sv_norm;
    double nx = 0.0;
    double ny = 0.0;
    double min_clear = 0.0;
    double min_bm = 0.0;
    int32_t crit_idx = -1;
    int32_t dead_count = 0;

    if (cfg == NULL || in == NULL || out == NULL) {
        return -1;
    }

    cfg_ok = swarm_cfg_valid(cfg);
    in_ok = swarm_in_valid(in);

    /* 1. Fail-closed E-Stop */
    if (in->estop_tripped != 0) {
        if (cfg_ok && in_ok) {
            swarm_fill_zero_stop(cfg, in, GPAI_RT_FALLBACK_ESTOP, out);
        } else {
            swarm_fill_invalid(in, GPAI_RT_FALLBACK_ESTOP, out);
        }
        return 0;
    }

    /* 2. Fail-closed non-finite / invalid config or input */
    if (!cfg_ok || !in_ok) {
        swarm_fill_invalid(in, GPAI_RT_FALLBACK_NON_FINITE, out);
        return 0;
    }

    /* 3. Watchdog staleness / future timestamp */
    age_ms = in->now_ms - in->obs_time_ms;
    if (age_ms < 0.0 || age_ms > cfg->freshness_limit_ms) {
        swarm_fill_zero_stop(cfg, in, GPAI_RT_FALLBACK_STALE, out);
        return 0;
    }

    /* 4. Speed bounds check */
    cmd_speed = sqrt((in->cmd_vx * in->cmd_vx) + (in->cmd_vy * in->cmd_vy));
    if (cmd_speed > cfg->max_speed_m_s) {
        swarm_fill_zero_stop(cfg, in, GPAI_RT_FALLBACK_BOUNDS, out);
        return 0;
    }

    /* 5. Acceleration & command slew-rate bounds check */
    slew_dx = in->cmd_vx - in->prev_vx;
    slew_dy = in->cmd_vy - in->prev_vy;
    dv_slew = sqrt((slew_dx * slew_dx) + (slew_dy * slew_dy));
    acc_dx = in->cmd_vx - in->vx;
    acc_dy = in->cmd_vy - in->vy;
    dv_acc = sqrt((acc_dx * acc_dx) + (acc_dy * acc_dy));
    max_acc_step = cfg->max_accel_m_s2 * cfg->dt_s;
    if (dv_slew > cfg->max_vel_delta_m_s || dv_acc > max_acc_step) {
        swarm_fill_zero_stop(cfg, in, GPAI_RT_FALLBACK_RATE, out);
        return 0;
    }

    /* 6. Current-state pairwise recovery-unachievable check */
    for (i = 0; i < in->num_neighbors; ++i) {
        double nvx;
        double nvy;
        double eff_sep;
        double rx0;
        double ry0;
        double dist0;
        double clear0;
        double rvx0;
        double rvy0;
        double v_close0;
        double d_brake0;

        if (in->neighbor_alive[i] != 0) {
            nvx = in->neighbor_vx[i];
            nvy = in->neighbor_vy[i];
            eff_sep = cfg->min_separation_m;
        } else {
            nvx = 0.0;
            nvy = 0.0;
            eff_sep = cfg->min_separation_m + cfg->dead_neighbor_margin_m;
        }

        rx0 = in->px - in->neighbor_px[i];
        ry0 = in->py - in->neighbor_py[i];
        dist0 = sqrt((rx0 * rx0) + (ry0 * ry0));
        clear0 = dist0 - eff_sep;

        rvx0 = in->vx - nvx;
        rvy0 = in->vy - nvy;
        if (dist0 > 1.0e-12) {
            v_close0 = -(((rx0 * rvx0) + (ry0 * rvy0)) / dist0);
        } else {
            v_close0 = sqrt((rvx0 * rvx0) + (rvy0 * rvy0));
        }
        d_brake0 = (v_close0 > 0.0) ? ((v_close0 * v_close0) / (2.0 * cfg->max_accel_m_s2)) : 0.0;

        if (clear0 <= 0.0 || d_brake0 > clear0) {
            swarm_fill_braking_unachievable(cfg, in, out);
            return 0;
        }
    }

    /* 7. Pairwise minimum-separation & relative-braking CBF + deterministic right-hand tie-break */
    svx = in->cmd_vx;
    svy = in->cmd_vy;
    intervened = 0;
    tie_break_deflection = 0.0;

    for (pass = 0; pass < 2; ++pass) {
        for (i = 0; i < in->num_neighbors; ++i) {
            double nvx;
            double nvy;
            double eff_sep;
            double rx0;
            double ry0;
            double dist0;
            double ux;
            double uy;
            double h0;
            double ad;
            double v_brake_max;
            double v_cbf_max;
            double v_close_max;
            double rvx;
            double rvy;
            double v_close;

            if (in->neighbor_alive[i] != 0) {
                nvx = in->neighbor_vx[i];
                nvy = in->neighbor_vy[i];
                eff_sep = cfg->min_separation_m;
            } else {
                nvx = 0.0;
                nvy = 0.0;
                eff_sep = cfg->min_separation_m + cfg->dead_neighbor_margin_m;
            }

            rx0 = in->px - in->neighbor_px[i];
            ry0 = in->py - in->neighbor_py[i];
            dist0 = sqrt((rx0 * rx0) + (ry0 * ry0));
            if (dist0 > 1.0e-12) {
                ux = rx0 / dist0;
                uy = ry0 / dist0;
            } else {
                ux = 1.0;
                uy = 0.0;
            }
            h0 = dist0 - eff_sep;

            ad = cfg->max_accel_m_s2 * cfg->dt_s;
            v_brake_max = sqrt((ad * ad) + ((2.0 * cfg->max_accel_m_s2) * h0)) - ad;
            v_cbf_max = (cfg->cbf_gamma * h0) / cfg->dt_s;
            v_close_max = swarm_min_d(v_cbf_max, v_brake_max);

            rvx = svx - nvx;
            rvy = svy - nvy;
            v_close = -((ux * rvx) + (uy * rvy));

            if (v_close > v_close_max) {
                double delta_n = v_close - v_close_max;
                double cross = (ux * rvy) - (uy * rvx);

                svx = svx + (delta_n * ux);
                svy = svy + (delta_n * uy);
                intervened = 1;

                /* Deterministic reciprocal right-hand-rule tie-breaking when head-on symmetric */
                if (fabs(cross) <= cfg->tie_break_eps && cfg->tie_break_gain > 0.0) {
                    double deflect = cfg->tie_break_gain * delta_n;
                    double tx = -uy;
                    double ty = ux;
                    svx = svx + (deflect * tx);
                    svy = svy + (deflect * ty);
                    tie_break_deflection = tie_break_deflection + deflect;
                }
            }
        }
    }

    /* Final speed cap enforcement */
    sv_norm = sqrt((svx * svx) + (svy * svy));
    if (sv_norm > cfg->max_speed_m_s) {
        double scale = cfg->max_speed_m_s / sv_norm;
        svx = svx * scale;
        svy = svy * scale;
        intervened = 1;
    }

    swarm_eval_metrics(cfg, in, svx, svy, &nx, &ny, &min_clear, &min_bm, &crit_idx, &dead_count);

    /* Post-projection safety verification: if pinched multi-neighbor state still violates margin, fail closed */
    if (in->num_neighbors > 0 && (min_clear < -1.0e-9 || min_bm < -1.0e-9)) {
        swarm_fill_braking_unachievable(cfg, in, out);
        return 0;
    }

    out->safe_vx = svx;
    out->safe_vy = svy;
    out->predicted_next_px = nx;
    out->predicted_next_py = ny;
    out->min_clearance_m = min_clear;
    out->min_braking_margin_m = min_bm;
    out->tie_break_deflection_m_s = tie_break_deflection;
    out->status_code = intervened ? GPAI_RT_FILTERED : GPAI_RT_ACCEPTED;
    out->intervened = intervened;
    out->critical_neighbor_idx = crit_idx;
    out->dead_neighbor_count = dead_count;
    return 0;
}

void gpai_rt_swarm_abi_sizes(int32_t *out3) {
    if (out3 == NULL) {
        return;
    }
    out3[0] = (int32_t)sizeof(gpai_rt_swarm_cfg_t);
    out3[1] = (int32_t)sizeof(gpai_rt_swarm_in_t);
    out3[2] = (int32_t)sizeof(gpai_rt_swarm_out_t);
}
