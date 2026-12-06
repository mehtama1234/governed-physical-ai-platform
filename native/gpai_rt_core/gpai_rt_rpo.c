/* Zero-heap C99 Orbital / Space Rendezvous & Docking (RPO) 6-DOF Keep-Out-Zone Shield (v60.0.0).
 *
 * Bit-exact IEEE-754 binary64 twin of:
 *   - Python: src/gpai/robotics/space_rpo.py (eval_space_rpo_shield)
 *   - Rust:   native/gpai_rt_rust/src/rpo.rs (gpai_rt_rpo_step)
 *   - Go:     native/gpai_oif_verifier/rpo.go (evalSpaceRPOShield)
 */

#include "gpai_rt_rpo.h"

#include <math.h>
#include <stddef.h>

static int rpo_finite_d(double x) {
    return isfinite(x) ? 1 : 0;
}

static double rpo_clamp_d(double x, double lo, double hi) {
    if (x < lo) {
        return lo;
    }
    if (x > hi) {
        return hi;
    }
    return x;
}

static double rpo_clean_zero(double x) {
    return (x == 0.0) ? 0.0 : x;
}

static int rpo_cfg_valid(const gpai_rt_rpo_cfg_t *cfg) {
    double koz_eff;
    if (!rpo_finite_d(cfg->max_accel_m_s2) ||
        !rpo_finite_d(cfg->max_accel_delta_m_s2) ||
        !rpo_finite_d(cfg->cam_retreat_accel_m_s2) ||
        !rpo_finite_d(cfg->koz_radius_m) ||
        !rpo_finite_d(cfg->safety_margin_m) ||
        !rpo_finite_d(cfg->corridor_range_m) ||
        !rpo_finite_d(cfg->corridor_tan_half_angle) ||
        !rpo_finite_d(cfg->plume_range_m) ||
        !rpo_finite_d(cfg->plume_min_scale) ||
        !rpo_finite_d(cfg->min_cam_fuel_dv_m_s) ||
        !rpo_finite_d(cfg->cbf_gamma) ||
        !rpo_finite_d(cfg->dt_s) ||
        !rpo_finite_d(cfg->freshness_limit_ms)) {
        return 0;
    }
    koz_eff = cfg->koz_radius_m + cfg->safety_margin_m;
    if (cfg->max_accel_m_s2 <= 0.0 ||
        cfg->max_accel_delta_m_s2 <= 0.0 ||
        cfg->cam_retreat_accel_m_s2 <= 0.0 ||
        cfg->koz_radius_m <= 0.0 ||
        cfg->safety_margin_m < 0.0 ||
        cfg->corridor_range_m <= koz_eff ||
        cfg->corridor_tan_half_angle <= 0.0 ||
        cfg->plume_range_m <= koz_eff ||
        cfg->plume_min_scale <= 0.0 ||
        cfg->plume_min_scale > 1.0 ||
        cfg->min_cam_fuel_dv_m_s < 0.0 ||
        cfg->cbf_gamma <= 0.0 ||
        cfg->cbf_gamma > 1.0 ||
        cfg->dt_s <= 0.0 ||
        cfg->freshness_limit_ms < 0.0) {
        return 0;
    }
    return 1;
}

static int rpo_in_valid(const gpai_rt_rpo_in_t *in) {
    if (!rpo_finite_d(in->rx_m) ||
        !rpo_finite_d(in->ry_m) ||
        !rpo_finite_d(in->rz_m) ||
        !rpo_finite_d(in->vx_m_s) ||
        !rpo_finite_d(in->vy_m_s) ||
        !rpo_finite_d(in->vz_m_s) ||
        !rpo_finite_d(in->fuel_dv_m_s) ||
        !rpo_finite_d(in->ax_m_s2) ||
        !rpo_finite_d(in->ay_m_s2) ||
        !rpo_finite_d(in->az_m_s2) ||
        !rpo_finite_d(in->prev_ax) ||
        !rpo_finite_d(in->prev_ay) ||
        !rpo_finite_d(in->prev_az) ||
        !rpo_finite_d(in->obs_time_ms) ||
        !rpo_finite_d(in->now_ms)) {
        return 0;
    }
    if (in->fuel_dv_m_s < 0.0) {
        return 0;
    }
    return 1;
}

static void rpo_compute_koz_margin(
    const gpai_rt_rpo_cfg_t *cfg,
    double rx_m,
    double ry_m,
    double rz_m,
    double vx_m_s,
    double vy_m_s,
    double vz_m_s,
    double a_brake,
    double *out_clearance,
    double *out_margin,
    double *out_dist,
    double *out_ux,
    double *out_uy,
    double *out_uz,
    double *out_v_close
) {
    double dist = sqrt(((rx_m * rx_m) + (ry_m * ry_m)) + (rz_m * rz_m));
    double ux = 1.0;
    double uy = 0.0;
    double uz = 0.0;
    double v_close = 0.0;
    double two_a = 2.0 * a_brake;
    double braking_dist = 0.0;
    double clearance = dist - (cfg->koz_radius_m + cfg->safety_margin_m);

    if (dist > 1.0e-9) {
        ux = rx_m / dist;
        uy = ry_m / dist;
        uz = rz_m / dist;
        v_close = -(((vx_m_s * ux) + (vy_m_s * uy)) + (vz_m_s * uz));
    }
    if (v_close > 0.0) {
        braking_dist = (v_close * v_close) / two_a;
    }

    *out_clearance = clearance;
    *out_margin = clearance - braking_dist;
    *out_dist = dist;
    *out_ux = ux;
    *out_uy = uy;
    *out_uz = uz;
    *out_v_close = v_close;
}

static void rpo_compute_corridor_margin(
    const gpai_rt_rpo_cfg_t *cfg,
    double rx_m,
    double ry_m,
    double rz_m,
    double vy_m_s,
    double vz_m_s,
    double a_brake,
    double *out_margin,
    double *out_lat_r,
    double *out_lat_uy,
    double *out_lat_uz,
    double *out_v_lat_out
) {
    double lat_r = sqrt((ry_m * ry_m) + (rz_m * rz_m));
    double cone_radius = rx_m * cfg->corridor_tan_half_angle;
    double lat_uy = 0.0;
    double lat_uz = 0.0;
    double v_lat_out = 0.0;
    double two_a = 2.0 * a_brake;
    double lat_braking = 0.0;

    if (lat_r > 1.0e-9) {
        lat_uy = ry_m / lat_r;
        lat_uz = rz_m / lat_r;
        v_lat_out = (vy_m_s * lat_uy) + (vz_m_s * lat_uz);
    }
    if (v_lat_out > 0.0) {
        lat_braking = (v_lat_out * v_lat_out) / two_a;
    }

    *out_margin = (cone_radius - lat_r) - lat_braking;
    *out_lat_r = lat_r;
    *out_lat_uy = lat_uy;
    *out_lat_uz = lat_uz;
    *out_v_lat_out = v_lat_out;
}

static void rpo_predict_next(
    const gpai_rt_rpo_cfg_t *cfg,
    const gpai_rt_rpo_in_t *in,
    double sax,
    double say,
    double saz,
    double *out_nrx,
    double *out_nry,
    double *out_nrz,
    double *out_nvx,
    double *out_nvy,
    double *out_nvz
) {
    double dt = cfg->dt_s;
    double dt2 = dt * dt;
    *out_nvx = in->vx_m_s + (sax * dt);
    *out_nvy = in->vy_m_s + (say * dt);
    *out_nvz = in->vz_m_s + (saz * dt);
    *out_nrx = in->rx_m + ((in->vx_m_s * dt) + ((0.5 * sax) * dt2));
    *out_nry = in->ry_m + ((in->vy_m_s * dt) + ((0.5 * say) * dt2));
    *out_nrz = in->rz_m + ((in->vz_m_s * dt) + ((0.5 * saz) * dt2));
}

static void rpo_fill_output(
    const gpai_rt_rpo_cfg_t *cfg,
    const gpai_rt_rpo_in_t *in,
    double sax,
    double say,
    double saz,
    double plume_scale,
    int32_t status_code,
    int32_t intervened,
    gpai_rt_rpo_out_t *out
) {
    double a_brake = 0.95 * cfg->max_accel_m_s2;
    double nrx = 0.0;
    double nry = 0.0;
    double nrz = 0.0;
    double nvx = 0.0;
    double nvy = 0.0;
    double nvz = 0.0;
    double koz_clear = 0.0;
    double koz_margin = 0.0;
    double dist = 0.0;
    double ux = 1.0;
    double uy = 0.0;
    double uz = 0.0;
    double v_close = 0.0;
    double corr_margin = 0.0;
    double lat_r = 0.0;
    double lat_uy = 0.0;
    double lat_uz = 0.0;
    double v_lat_out = 0.0;

    sax = rpo_clean_zero(sax);
    say = rpo_clean_zero(say);
    saz = rpo_clean_zero(saz);

    rpo_predict_next(cfg, in, sax, say, saz, &nrx, &nry, &nrz, &nvx, &nvy, &nvz);
    rpo_compute_koz_margin(
        cfg, nrx, nry, nrz, nvx, nvy, nvz, a_brake,
        &koz_clear, &koz_margin, &dist, &ux, &uy, &uz, &v_close
    );
    rpo_compute_corridor_margin(
        cfg, nrx, nry, nrz, nvy, nvz, a_brake,
        &corr_margin, &lat_r, &lat_uy, &lat_uz, &v_lat_out
    );

    out->safe_ax_m_s2 = sax;
    out->safe_ay_m_s2 = say;
    out->safe_az_m_s2 = saz;
    out->predicted_next_rx_m = nrx;
    out->predicted_next_ry_m = nry;
    out->predicted_next_rz_m = nrz;
    out->predicted_next_vx_m_s = nvx;
    out->predicted_next_vy_m_s = nvy;
    out->predicted_next_vz_m_s = nvz;
    out->koz_clearance_m = koz_clear;
    out->koz_margin_m = koz_margin;
    out->corridor_margin_m = corr_margin;
    out->plume_scale = rpo_clean_zero(plume_scale);
    out->status_code = status_code;
    out->intervened = intervened;
}

static void rpo_zero_output(double safe_ax, int32_t status_code, gpai_rt_rpo_out_t *out) {
    out->safe_ax_m_s2 = rpo_clean_zero(safe_ax);
    out->safe_ay_m_s2 = 0.0;
    out->safe_az_m_s2 = 0.0;
    out->predicted_next_rx_m = 0.0;
    out->predicted_next_ry_m = 0.0;
    out->predicted_next_rz_m = 0.0;
    out->predicted_next_vx_m_s = 0.0;
    out->predicted_next_vy_m_s = 0.0;
    out->predicted_next_vz_m_s = 0.0;
    out->koz_clearance_m = 0.0;
    out->koz_margin_m = 0.0;
    out->corridor_margin_m = 0.0;
    out->plume_scale = 0.0;
    out->status_code = status_code;
    out->intervened = 1;
}

int32_t gpai_rt_rpo_step(
    const gpai_rt_rpo_cfg_t *cfg,
    const gpai_rt_rpo_in_t *in,
    gpai_rt_rpo_out_t *out
) {
    double cam_ax;
    double age_ms;
    double cmd_norm;
    double a_brake;
    double cur_koz_clear, cur_koz_margin, cur_dist, cur_ux, cur_uy, cur_uz, cur_v_close;
    double cur_corr_margin, cur_lat_r, cur_lat_uy, cur_lat_uz, cur_v_lat_out;
    double sax, say, saz;
    double plume_scale = 1.0;
    int32_t filtered = 0;
    double cbf_decay;
    double koz_eff;
    double nrx, nry, nrz, nvx, nvy, nvz;
    double next_koz_clear, next_koz_margin, next_dist, next_ux, next_uy, next_uz, next_v_close;
    double next_corr_margin, next_lat_r, next_lat_uy, next_lat_uz, next_v_lat_out;
    double snorm;

    if (cfg == NULL || in == NULL || out == NULL) {
        return -1;
    }

    if (!rpo_cfg_valid(cfg)) {
        rpo_zero_output(0.0, GPAI_RT_FALLBACK_NON_FINITE, out);
        return 0;
    }

    cam_ax = rpo_clean_zero(rpo_clamp_d(cfg->cam_retreat_accel_m_s2, 0.0, cfg->max_accel_m_s2));

    if (!rpo_in_valid(in)) {
        rpo_zero_output(cam_ax, GPAI_RT_FALLBACK_NON_FINITE, out);
        return 0;
    }

    if (in->estop_tripped != 0) {
        rpo_fill_output(cfg, in, cam_ax, 0.0, 0.0, 1.0, GPAI_RT_FALLBACK_ESTOP, 1, out);
        return 0;
    }

    age_ms = in->now_ms - in->obs_time_ms;
    if (age_ms < 0.0 || age_ms > cfg->freshness_limit_ms) {
        rpo_fill_output(cfg, in, cam_ax, 0.0, 0.0, 1.0, GPAI_RT_FALLBACK_STALE, 1, out);
        return 0;
    }

    /* Fuel-reserve floor: reserve remaining delta-V for passive-safe CAM retreat */
    if (in->fuel_dv_m_s < cfg->min_cam_fuel_dv_m_s) {
        rpo_fill_output(cfg, in, cam_ax, 0.0, 0.0, 1.0, GPAI_RT_FALLBACK_BOUNDS, 1, out);
        return 0;
    }

    /* Thruster acceleration magnitude bounds */
    cmd_norm = sqrt(
        ((in->ax_m_s2 * in->ax_m_s2) + (in->ay_m_s2 * in->ay_m_s2)) +
        (in->az_m_s2 * in->az_m_s2)
    );
    if (cmd_norm > cfg->max_accel_m_s2) {
        rpo_fill_output(cfg, in, cam_ax, 0.0, 0.0, 1.0, GPAI_RT_FALLBACK_BOUNDS, 1, out);
        return 0;
    }

    /* Thruster per-tick slew-rate guard */
    if (fabs(in->ax_m_s2 - in->prev_ax) > cfg->max_accel_delta_m_s2 ||
        fabs(in->ay_m_s2 - in->prev_ay) > cfg->max_accel_delta_m_s2 ||
        fabs(in->az_m_s2 - in->prev_az) > cfg->max_accel_delta_m_s2) {
        rpo_fill_output(cfg, in, cam_ax, 0.0, 0.0, 1.0, GPAI_RT_FALLBACK_RATE, 1, out);
        return 0;
    }

    a_brake = 0.95 * cfg->max_accel_m_s2;
    rpo_compute_koz_margin(
        cfg, in->rx_m, in->ry_m, in->rz_m,
        in->vx_m_s, in->vy_m_s, in->vz_m_s, a_brake,
        &cur_koz_clear, &cur_koz_margin, &cur_dist,
        &cur_ux, &cur_uy, &cur_uz, &cur_v_close
    );

    if (cur_koz_margin < 0.0) {
        rpo_fill_output(
            cfg, in, cam_ax, 0.0, 0.0, 1.0, GPAI_RT_RECOVERY_UNACHIEVABLE, 1, out
        );
        return 0;
    }

    rpo_compute_corridor_margin(
        cfg, in->rx_m, in->ry_m, in->rz_m,
        in->vy_m_s, in->vz_m_s, a_brake,
        &cur_corr_margin, &cur_lat_r, &cur_lat_uy, &cur_lat_uz, &cur_v_lat_out
    );

    sax = in->ax_m_s2;
    say = in->ay_m_s2;
    saz = in->az_m_s2;
    cbf_decay = 1.0 - cfg->cbf_gamma;
    koz_eff = cfg->koz_radius_m + cfg->safety_margin_m;

    /* 1. Plume-impingement throttling near target spacecraft */
    if (cur_dist < cfg->plume_range_m) {
        double denom = cfg->plume_range_m - koz_eff;
        double frac = rpo_clamp_d((cur_dist - koz_eff) / denom, 0.0, 1.0);
        plume_scale = cfg->plume_min_scale + ((1.0 - cfg->plume_min_scale) * frac);
        if (plume_scale < 1.0) {
            double max_plume_a = cfg->max_accel_m_s2 * plume_scale;
            double cur_a_norm = sqrt(((sax * sax) + (say * say)) + (saz * saz));
            if (cur_a_norm > max_plume_a) {
                double s = max_plume_a / cur_a_norm;
                sax = sax * s;
                say = say * s;
                saz = saz * s;
                filtered = 1;
            }
        }
    }

    /* 2. Spherical Keep-Out-Zone (KOZ) exclusion CBF */
    rpo_predict_next(cfg, in, sax, say, saz, &nrx, &nry, &nrz, &nvx, &nvy, &nvz);
    rpo_compute_koz_margin(
        cfg, nrx, nry, nrz, nvx, nvy, nvz, a_brake,
        &next_koz_clear, &next_koz_margin, &next_dist,
        &next_ux, &next_uy, &next_uz, &next_v_close
    );

    if (next_koz_margin < (cbf_decay * cur_koz_margin) || next_koz_margin < 0.0) {
        double a_rad_cmd = ((sax * cur_ux) + (say * cur_uy)) + (saz * cur_uz);
        if (a_rad_cmd < 0.0) {
            sax = sax - (a_rad_cmd * cur_ux);
            say = say - (a_rad_cmd * cur_uy);
            saz = saz - (a_rad_cmd * cur_uz);
        }
        rpo_predict_next(cfg, in, sax, say, saz, &nrx, &nry, &nrz, &nvx, &nvy, &nvz);
        rpo_compute_koz_margin(
            cfg, nrx, nry, nrz, nvx, nvy, nvz, a_brake,
            &next_koz_clear, &next_koz_margin, &next_dist,
            &next_ux, &next_uy, &next_uz, &next_v_close
        );
        if (next_koz_margin < (cbf_decay * cur_koz_margin) || next_koz_margin < 0.0) {
            sax = a_brake * cur_ux;
            say = a_brake * cur_uy;
            saz = a_brake * cur_uz;
        }
        filtered = 1;
    }

    /* 3. Docking approach-corridor cone CBF when inside corridor_range_m */
    if (cur_dist <= cfg->corridor_range_m) {
        double corr_floor = (cur_corr_margin > 0.0) ? (cbf_decay * cur_corr_margin) : 0.0;
        rpo_predict_next(cfg, in, sax, say, saz, &nrx, &nry, &nrz, &nvx, &nvy, &nvz);
        rpo_compute_corridor_margin(
            cfg, nrx, nry, nrz, nvy, nvz, a_brake,
            &next_corr_margin, &next_lat_r, &next_lat_uy, &next_lat_uz, &next_v_lat_out
        );
        if (next_corr_margin < corr_floor || next_corr_margin < 0.0) {
            if (cur_lat_r > 1.0e-9) {
                double a_lat_out = (say * cur_lat_uy) + (saz * cur_lat_uz);
                if (a_lat_out > 0.0) {
                    say = say - (a_lat_out * cur_lat_uy);
                    saz = saz - (a_lat_out * cur_lat_uz);
                }
            }
            rpo_predict_next(cfg, in, sax, say, saz, &nrx, &nry, &nrz, &nvx, &nvy, &nvz);
            rpo_compute_corridor_margin(
                cfg, nrx, nry, nrz, nvy, nvz, a_brake,
                &next_corr_margin, &next_lat_r, &next_lat_uy, &next_lat_uz, &next_v_lat_out
            );
            if (next_corr_margin < corr_floor || next_corr_margin < 0.0) {
                if (sax < 0.0) {
                    sax = 0.0;
                }
                if (cur_lat_r > 1.0e-9) {
                    double lat_brake = 0.5 * a_brake;
                    say = -(lat_brake * cur_lat_uy);
                    saz = -(lat_brake * cur_lat_uz);
                } else {
                    say = 0.0;
                    saz = 0.0;
                }
            }
            filtered = 1;
        }
    }

    /* 4. Defensive thruster acceleration magnitude cap after projections */
    snorm = sqrt(((sax * sax) + (say * say)) + (saz * saz));
    if (snorm > cfg->max_accel_m_s2) {
        double scale = cfg->max_accel_m_s2 / snorm;
        sax = sax * scale;
        say = say * scale;
        saz = saz * scale;
        filtered = 1;
    }

    rpo_fill_output(
        cfg, in, sax, say, saz, plume_scale,
        filtered ? GPAI_RT_FILTERED : GPAI_RT_ACCEPTED,
        filtered ? 1 : 0,
        out
    );
    return 0;
}

void gpai_rt_rpo_abi_sizes(int32_t *out3) {
    if (out3 == NULL) {
        return;
    }
    out3[0] = (int32_t)sizeof(gpai_rt_rpo_cfg_t);
    out3[1] = (int32_t)sizeof(gpai_rt_rpo_in_t);
    out3[2] = (int32_t)sizeof(gpai_rt_rpo_out_t);
}
