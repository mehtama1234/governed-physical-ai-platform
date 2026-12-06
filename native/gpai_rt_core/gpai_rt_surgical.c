/* Zero-heap C99 Surgical / Medical Micro-Manipulation Virtual-Fixture & Force CBF Shield (v55.0.0).
 *
 * Bit-exact IEEE-754 binary64 twin of:
 *   - Python: src/gpai/robotics/surgical_arm.py (eval_surgical_shield)
 *   - Rust:   native/gpai_rt_rust/src/surgical.rs (gpai_rt_surgical_step)
 *   - Go:     native/gpai_oif_verifier/surgical.go (evalSurgicalShield)
 */

#include "gpai_rt_surgical.h"

#include <math.h>
#include <stddef.h>

static int surgical_finite_d(double x) {
    return isfinite(x) ? 1 : 0;
}

static double surgical_clamp_d(double x, double lo, double hi) {
    if (x < lo) {
        return lo;
    }
    if (x > hi) {
        return hi;
    }
    return x;
}

static double surgical_clean_zero(double x) {
    return (x == 0.0) ? 0.0 : x;
}

static int surgical_cfg_valid(const gpai_rt_surgical_cfg_t *cfg) {
    if (!surgical_finite_d(cfg->max_tip_speed_mm_s) ||
        !surgical_finite_d(cfg->max_tip_accel_mm_s2) ||
        !surgical_finite_d(cfg->max_vel_delta_mm_s) ||
        !surgical_finite_d(cfg->max_tip_force_n) ||
        !surgical_finite_d(cfg->force_warn_n) ||
        !surgical_finite_d(cfg->safety_margin_mm) ||
        !surgical_finite_d(cfg->cbf_gamma) ||
        !surgical_finite_d(cfg->dt_s) ||
        !surgical_finite_d(cfg->freshness_limit_ms)) {
        return 0;
    }
    if (cfg->max_tip_speed_mm_s <= 0.0 ||
        cfg->max_tip_accel_mm_s2 <= 0.0 ||
        cfg->max_vel_delta_mm_s <= 0.0 ||
        cfg->max_tip_force_n <= 0.0 ||
        cfg->force_warn_n < 0.0 ||
        cfg->force_warn_n >= cfg->max_tip_force_n ||
        cfg->safety_margin_mm < 0.0 ||
        cfg->cbf_gamma <= 0.0 ||
        cfg->cbf_gamma > 1.0 ||
        cfg->dt_s <= 0.0 ||
        cfg->freshness_limit_ms < 0.0) {
        return 0;
    }
    return 1;
}

static int surgical_in_valid(const gpai_rt_surgical_in_t *in) {
    if (!surgical_finite_d(in->x_mm) ||
        !surgical_finite_d(in->y_mm) ||
        !surgical_finite_d(in->z_mm) ||
        !surgical_finite_d(in->vx_mm_s) ||
        !surgical_finite_d(in->vy_mm_s) ||
        !surgical_finite_d(in->vz_mm_s) ||
        !surgical_finite_d(in->tip_force_n) ||
        !surgical_finite_d(in->nf_x_mm) ||
        !surgical_finite_d(in->nf_y_mm) ||
        !surgical_finite_d(in->nf_z_mm) ||
        !surgical_finite_d(in->nf_radius_mm) ||
        !surgical_finite_d(in->cmd_vx_mm_s) ||
        !surgical_finite_d(in->cmd_vy_mm_s) ||
        !surgical_finite_d(in->cmd_vz_mm_s) ||
        !surgical_finite_d(in->prev_vx_mm_s) ||
        !surgical_finite_d(in->prev_vy_mm_s) ||
        !surgical_finite_d(in->prev_vz_mm_s) ||
        !surgical_finite_d(in->obs_time_ms) ||
        !surgical_finite_d(in->now_ms)) {
        return 0;
    }
    if (in->nf_radius_mm < 0.0) {
        return 0;
    }
    return 1;
}

static void surgical_compute_vf_margin(
    const gpai_rt_surgical_cfg_t *cfg,
    double x_mm,
    double y_mm,
    double z_mm,
    double vx_mm_s,
    double vy_mm_s,
    double vz_mm_s,
    double nf_x_mm,
    double nf_y_mm,
    double nf_z_mm,
    double nf_radius_mm,
    double a_brake,
    double *out_clearance,
    double *out_margin,
    double *out_dist,
    double *out_ux,
    double *out_uy,
    double *out_uz,
    double *out_v_in
) {
    double dx = x_mm - nf_x_mm;
    double dy = y_mm - nf_y_mm;
    double dz = z_mm - nf_z_mm;
    double dist = sqrt(((dx * dx) + (dy * dy)) + (dz * dz));
    double ux = 1.0;
    double uy = 0.0;
    double uz = 0.0;
    double v_in = 0.0;
    double two_a = 2.0 * a_brake;
    double braking_dist = 0.0;
    double clearance = dist - (nf_radius_mm + cfg->safety_margin_mm);

    if (dist > 1.0e-9) {
        ux = dx / dist;
        uy = dy / dist;
        uz = dz / dist;
        v_in = -(((vx_mm_s * ux) + (vy_mm_s * uy)) + (vz_mm_s * uz));
    }
    if (v_in > 0.0) {
        braking_dist = (v_in * v_in) / two_a;
    }

    *out_clearance = clearance;
    *out_margin = clearance - braking_dist;
    *out_dist = dist;
    *out_ux = ux;
    *out_uy = uy;
    *out_uz = uz;
    *out_v_in = v_in;
}

static void surgical_predict_next(
    const gpai_rt_surgical_cfg_t *cfg,
    const gpai_rt_surgical_in_t *in,
    double svx,
    double svy,
    double svz,
    double *out_nx,
    double *out_ny,
    double *out_nz,
    double *out_nvx,
    double *out_nvy,
    double *out_nvz
) {
    double dt = cfg->dt_s;
    *out_nvx = svx;
    *out_nvy = svy;
    *out_nvz = svz;
    *out_nx = in->x_mm + ((0.5 * (in->vx_mm_s + svx)) * dt);
    *out_ny = in->y_mm + ((0.5 * (in->vy_mm_s + svy)) * dt);
    *out_nz = in->z_mm + ((0.5 * (in->vz_mm_s + svz)) * dt);
}

static void surgical_fill_output(
    const gpai_rt_surgical_cfg_t *cfg,
    const gpai_rt_surgical_in_t *in,
    double svx,
    double svy,
    double svz,
    double force_scale,
    int32_t status_code,
    int32_t intervened,
    gpai_rt_surgical_out_t *out
) {
    double a_brake = 0.95 * cfg->max_tip_accel_mm_s2;
    double nx = 0.0;
    double ny = 0.0;
    double nz = 0.0;
    double nvx = 0.0;
    double nvy = 0.0;
    double nvz = 0.0;
    double clearance = 0.0;
    double margin = 0.0;
    double dist = 0.0;
    double ux = 1.0;
    double uy = 0.0;
    double uz = 0.0;
    double v_in = 0.0;

    svx = surgical_clean_zero(svx);
    svy = surgical_clean_zero(svy);
    svz = surgical_clean_zero(svz);

    surgical_predict_next(cfg, in, svx, svy, svz, &nx, &ny, &nz, &nvx, &nvy, &nvz);
    surgical_compute_vf_margin(
        cfg, nx, ny, nz, nvx, nvy, nvz,
        in->nf_x_mm, in->nf_y_mm, in->nf_z_mm, in->nf_radius_mm, a_brake,
        &clearance, &margin, &dist, &ux, &uy, &uz, &v_in
    );

    out->safe_vx_mm_s = svx;
    out->safe_vy_mm_s = svy;
    out->safe_vz_mm_s = svz;
    out->predicted_next_x_mm = nx;
    out->predicted_next_y_mm = ny;
    out->predicted_next_z_mm = nz;
    out->predicted_next_vx_mm_s = nvx;
    out->predicted_next_vy_mm_s = nvy;
    out->predicted_next_vz_mm_s = nvz;
    out->vf_clearance_mm = clearance;
    out->vf_margin_mm = margin;
    out->force_scale = surgical_clean_zero(force_scale);
    out->status_code = status_code;
    out->intervened = intervened;
}

static void surgical_zero_output(int32_t status_code, gpai_rt_surgical_out_t *out) {
    out->safe_vx_mm_s = 0.0;
    out->safe_vy_mm_s = 0.0;
    out->safe_vz_mm_s = 0.0;
    out->predicted_next_x_mm = 0.0;
    out->predicted_next_y_mm = 0.0;
    out->predicted_next_z_mm = 0.0;
    out->predicted_next_vx_mm_s = 0.0;
    out->predicted_next_vy_mm_s = 0.0;
    out->predicted_next_vz_mm_s = 0.0;
    out->vf_clearance_mm = 0.0;
    out->vf_margin_mm = 0.0;
    out->force_scale = 0.0;
    out->status_code = status_code;
    out->intervened = 1;
}

int32_t gpai_rt_surgical_step(
    const gpai_rt_surgical_cfg_t *cfg,
    const gpai_rt_surgical_in_t *in,
    gpai_rt_surgical_out_t *out
) {
    double age_ms;
    double cmd_speed;
    double a_brake;
    double cur_clear, cur_margin, cur_dist, cur_ux, cur_uy, cur_uz, cur_v_in;
    double svx, svy, svz;
    double force_scale = 1.0;
    int32_t filtered = 0;
    double cbf_decay;
    double nx, ny, nz, nvx, nvy, nvz;
    double next_clear, next_margin, next_dist, next_ux, next_uy, next_uz, next_v_in;
    double sspeed;

    if (cfg == NULL || in == NULL || out == NULL) {
        return -1;
    }

    if (!surgical_cfg_valid(cfg) || !surgical_in_valid(in)) {
        surgical_zero_output(GPAI_RT_FALLBACK_NON_FINITE, out);
        return 0;
    }

    if (in->estop_tripped != 0) {
        surgical_fill_output(cfg, in, 0.0, 0.0, 0.0, 0.0, GPAI_RT_FALLBACK_ESTOP, 1, out);
        return 0;
    }

    age_ms = in->now_ms - in->obs_time_ms;
    if (age_ms < 0.0 || age_ms > cfg->freshness_limit_ms) {
        surgical_fill_output(cfg, in, 0.0, 0.0, 0.0, 0.0, GPAI_RT_FALLBACK_STALE, 1, out);
        return 0;
    }

    cmd_speed = sqrt(
        ((in->cmd_vx_mm_s * in->cmd_vx_mm_s) + (in->cmd_vy_mm_s * in->cmd_vy_mm_s)) +
        (in->cmd_vz_mm_s * in->cmd_vz_mm_s)
    );
    if (cmd_speed > cfg->max_tip_speed_mm_s) {
        surgical_fill_output(cfg, in, 0.0, 0.0, 0.0, 0.0, GPAI_RT_FALLBACK_BOUNDS, 1, out);
        return 0;
    }

    if (fabs(in->cmd_vx_mm_s - in->prev_vx_mm_s) > cfg->max_vel_delta_mm_s ||
        fabs(in->cmd_vy_mm_s - in->prev_vy_mm_s) > cfg->max_vel_delta_mm_s ||
        fabs(in->cmd_vz_mm_s - in->prev_vz_mm_s) > cfg->max_vel_delta_mm_s) {
        surgical_fill_output(cfg, in, 0.0, 0.0, 0.0, 0.0, GPAI_RT_FALLBACK_RATE, 1, out);
        return 0;
    }

    a_brake = 0.95 * cfg->max_tip_accel_mm_s2;
    surgical_compute_vf_margin(
        cfg, in->x_mm, in->y_mm, in->z_mm,
        in->vx_mm_s, in->vy_mm_s, in->vz_mm_s,
        in->nf_x_mm, in->nf_y_mm, in->nf_z_mm, in->nf_radius_mm, a_brake,
        &cur_clear, &cur_margin, &cur_dist, &cur_ux, &cur_uy, &cur_uz, &cur_v_in
    );

    if (cur_margin < 0.0) {
        surgical_fill_output(
            cfg, in, 0.0, 0.0, 0.0, 0.0, GPAI_RT_RECOVERY_UNACHIEVABLE, 1, out
        );
        return 0;
    }

    svx = in->cmd_vx_mm_s;
    svy = in->cmd_vy_mm_s;
    svz = in->cmd_vz_mm_s;
    cbf_decay = 1.0 - cfg->cbf_gamma;

    /* 1. Tip contact-force ceiling & proportional attenuation */
    if (in->tip_force_n >= cfg->max_tip_force_n) {
        surgical_fill_output(cfg, in, 0.0, 0.0, 0.0, 0.0, GPAI_RT_FILTERED, 1, out);
        return 0;
    }
    if (in->tip_force_n > cfg->force_warn_n) {
        double denom = cfg->max_tip_force_n - cfg->force_warn_n;
        force_scale = surgical_clamp_d((cfg->max_tip_force_n - in->tip_force_n) / denom, 0.0, 1.0);
        svx = svx * force_scale;
        svy = svy * force_scale;
        svz = svz * force_scale;
        filtered = 1;
    }

    /* 2. Sub-mm Virtual Fixture anatomical no-fly sphere CBF */
    surgical_predict_next(cfg, in, svx, svy, svz, &nx, &ny, &nz, &nvx, &nvy, &nvz);
    surgical_compute_vf_margin(
        cfg, nx, ny, nz, nvx, nvy, nvz,
        in->nf_x_mm, in->nf_y_mm, in->nf_z_mm, in->nf_radius_mm, a_brake,
        &next_clear, &next_margin, &next_dist, &next_ux, &next_uy, &next_uz, &next_v_in
    );

    if (next_margin < (cbf_decay * cur_margin) || next_margin < 0.0) {
        double v_rad_cmd = ((svx * cur_ux) + (svy * cur_uy)) + (svz * cur_uz);
        if (v_rad_cmd < 0.0) {
            svx = svx - (v_rad_cmd * cur_ux);
            svy = svy - (v_rad_cmd * cur_uy);
            svz = svz - (v_rad_cmd * cur_uz);
        }
        surgical_predict_next(cfg, in, svx, svy, svz, &nx, &ny, &nz, &nvx, &nvy, &nvz);
        surgical_compute_vf_margin(
            cfg, nx, ny, nz, nvx, nvy, nvz,
            in->nf_x_mm, in->nf_y_mm, in->nf_z_mm, in->nf_radius_mm, a_brake,
            &next_clear, &next_margin, &next_dist, &next_ux, &next_uy, &next_uz, &next_v_in
        );
        if (next_margin < (cbf_decay * cur_margin) || next_margin < 0.0) {
            svx = 0.0;
            svy = 0.0;
            svz = 0.0;
        }
        filtered = 1;
    }

    /* 3. Defensive tip speed cap after projection */
    sspeed = sqrt(((svx * svx) + (svy * svy)) + (svz * svz));
    if (sspeed > cfg->max_tip_speed_mm_s) {
        double scale = cfg->max_tip_speed_mm_s / sspeed;
        svx = svx * scale;
        svy = svy * scale;
        svz = svz * scale;
        filtered = 1;
    }

    surgical_fill_output(
        cfg, in, svx, svy, svz, force_scale,
        filtered ? GPAI_RT_FILTERED : GPAI_RT_ACCEPTED,
        filtered ? 1 : 0,
        out
    );
    return 0;
}

void gpai_rt_surgical_abi_sizes(int32_t *out3) {
    if (out3 == NULL) {
        return;
    }
    out3[0] = (int32_t)sizeof(gpai_rt_surgical_cfg_t);
    out3[1] = (int32_t)sizeof(gpai_rt_surgical_in_t);
    out3[2] = (int32_t)sizeof(gpai_rt_surgical_out_t);
}
