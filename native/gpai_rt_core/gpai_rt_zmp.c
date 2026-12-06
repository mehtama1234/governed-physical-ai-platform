#define _POSIX_C_SOURCE 200809L

#include "gpai_rt_zmp.h"

#include <math.h>
#include <stddef.h>

static double zmp_clamp_d(double x, double lo, double hi) {
    if (x < lo) {
        return lo;
    }
    if (x > hi) {
        return hi;
    }
    return x;
}

static void zmp_eval_state(
    const gpai_rt_zmp_config_t *cfg,
    const gpai_rt_zmp_in_t *in,
    double fx,
    double fy,
    double fz,
    double *nx,
    double *ny,
    double *nvx,
    double *nvy,
    double *zmp_x,
    double *zmp_y,
    double *tan_f,
    double *friction_margin,
    double *zmp_margin
) {
    double ax = fx / cfg->mass_kg;
    double ay = fy / cfg->mass_kg;
    double vx1 = (0.995 * in->com_vx) + (ax * cfg->dt_s);
    double vy1 = (0.995 * in->com_vy) + (ay * cfg->dt_s);
    double x1 = in->com_x + (vx1 * cfg->dt_s);
    double y1 = in->com_y + (vy1 * cfg->dt_s);
    double zmp_scale = cfg->com_height_m / cfg->gravity_m_s2;
    double zx = x1 - (zmp_scale * ax);
    double zy = y1 - (zmp_scale * ay);
    double tf = sqrt((fx * fx) + (fy * fy));
    double fm = (cfg->mu_friction * fz) - tf;
    double zmx = cfg->foot_half_len_m - fabs(zx);
    double zmy = cfg->foot_half_wid_m - fabs(zy);
    double zm = (zmx < zmy) ? zmx : zmy;

    *nx = x1;
    *ny = y1;
    *nvx = vx1;
    *nvy = vy1;
    *zmp_x = zx;
    *zmp_y = zy;
    *tan_f = tf;
    *friction_margin = fm;
    *zmp_margin = zm;
}

static void zmp_fill_fallback(
    const gpai_rt_zmp_config_t *cfg,
    const gpai_rt_zmp_in_t *in,
    double fb_fx,
    double fb_fy,
    double fb_fz,
    int32_t status_code,
    gpai_rt_zmp_out_t *out
) {
    double nx = 0.0, ny = 0.0, nvx = 0.0, nvy = 0.0;
    double zx = 0.0, zy = 0.0, tf = 0.0, fm = 0.0, zm = 0.0;

    zmp_eval_state(cfg, in, fb_fx, fb_fy, fb_fz, &nx, &ny, &nvx, &nvy, &zx, &zy, &tf, &fm, &zm);
    out->safe_fx = fb_fx;
    out->safe_fy = fb_fy;
    out->safe_fz = fb_fz;
    out->predicted_next_x = nx;
    out->predicted_next_y = ny;
    out->predicted_next_vx = nvx;
    out->predicted_next_vy = nvy;
    out->zmp_x = zx;
    out->zmp_y = zy;
    out->friction_margin_n = fm;
    out->zmp_margin_m = zm;
    out->status_code = status_code;
    out->intervened = 1;
}

int32_t gpai_rt_zmp_step(
    const gpai_rt_zmp_config_t *cfg,
    const gpai_rt_zmp_in_t *in,
    gpai_rt_zmp_out_t *out
) {
    if (cfg == NULL || in == NULL || out == NULL) {
        return -1;
    }

    double fb_fx = zmp_clamp_d(cfg->fallback_fx_n, -cfg->fx_max_n, cfg->fx_max_n);
    double fb_fy = zmp_clamp_d(cfg->fallback_fy_n, -cfg->fy_max_n, cfg->fy_max_n);
    double fb_fz = zmp_clamp_d(cfg->fallback_fz_n, cfg->fz_min_n, cfg->fz_max_n);

    /* 1. Fail-closed E-Stop. */
    if (in->estop_tripped != 0) {
        zmp_fill_fallback(cfg, in, fb_fx, fb_fy, fb_fz, GPAI_RT_FALLBACK_ESTOP, out);
        return 0;
    }

    /* 2. Non-finite inputs or invalid physical config parameters fail closed. */
    int finite_ok =
        isfinite(in->com_x) && isfinite(in->com_y) &&
        isfinite(in->com_vx) && isfinite(in->com_vy) &&
        isfinite(in->proposed_fx) && isfinite(in->proposed_fy) && isfinite(in->proposed_fz) &&
        isfinite(in->prev_fx) && isfinite(in->prev_fy) && isfinite(in->prev_fz) &&
        isfinite(in->obs_time_ms) && isfinite(in->now_ms) &&
        isfinite(cfg->mass_kg) && isfinite(cfg->com_height_m) && isfinite(cfg->gravity_m_s2) &&
        isfinite(cfg->foot_half_len_m) && isfinite(cfg->foot_half_wid_m) &&
        isfinite(cfg->mu_friction) && isfinite(cfg->fz_min_n) && isfinite(cfg->fz_max_n) &&
        isfinite(cfg->fx_max_n) && isfinite(cfg->fy_max_n) &&
        isfinite(cfg->max_force_delta_n) && isfinite(cfg->max_com_vel_m_s) &&
        isfinite(cfg->dt_s) && isfinite(cfg->freshness_limit_ms) &&
        (cfg->mass_kg > 1e-6) &&
        (cfg->com_height_m > 1e-6) &&
        (cfg->gravity_m_s2 > 1e-6) &&
        (cfg->foot_half_len_m > 0.0) &&
        (cfg->foot_half_wid_m > 0.0) &&
        (cfg->mu_friction > 0.0) &&
        (cfg->fz_min_n > 0.0) &&
        (cfg->fz_max_n >= cfg->fz_min_n) &&
        (cfg->fx_max_n > 0.0) &&
        (cfg->fy_max_n > 0.0) &&
        (cfg->max_force_delta_n > 0.0) &&
        (cfg->max_com_vel_m_s > 0.0) &&
        (cfg->dt_s > 0.0) &&
        (cfg->freshness_limit_ms >= 0.0);

    if (!finite_ok) {
        out->safe_fx = fb_fx;
        out->safe_fy = fb_fy;
        out->safe_fz = fb_fz;
        out->predicted_next_x = isfinite(in->com_x) ? in->com_x : 0.0;
        out->predicted_next_y = isfinite(in->com_y) ? in->com_y : 0.0;
        out->predicted_next_vx = 0.0;
        out->predicted_next_vy = 0.0;
        out->zmp_x = 0.0;
        out->zmp_y = 0.0;
        out->friction_margin_n = -1.0;
        out->zmp_margin_m = -1.0;
        out->status_code = GPAI_RT_FALLBACK_NON_FINITE;
        out->intervened = 1;
        return 0;
    }

    /* 3. Sensor freshness guard. */
    double age_ms = in->now_ms - in->obs_time_ms;
    if (age_ms < 0.0 || age_ms > cfg->freshness_limit_ms) {
        zmp_fill_fallback(cfg, in, fb_fx, fb_fy, fb_fz, GPAI_RT_FALLBACK_STALE, out);
        return 0;
    }

    /* 4. Actuator force bounds guard. */
    if (in->proposed_fx < (-cfg->fx_max_n) || in->proposed_fx > cfg->fx_max_n ||
        in->proposed_fy < (-cfg->fy_max_n) || in->proposed_fy > cfg->fy_max_n ||
        in->proposed_fz < 0.0 || in->proposed_fz > cfg->fz_max_n) {
        zmp_fill_fallback(cfg, in, fb_fx, fb_fy, fb_fz, GPAI_RT_FALLBACK_BOUNDS, out);
        return 0;
    }

    /* 5. Contact force slew-rate guard. */
    if (fabs(in->proposed_fx - in->prev_fx) > cfg->max_force_delta_n ||
        fabs(in->proposed_fy - in->prev_fy) > cfg->max_force_delta_n ||
        fabs(in->proposed_fz - in->prev_fz) > cfg->max_force_delta_n) {
        zmp_fill_fallback(cfg, in, fb_fx, fb_fy, fb_fz, GPAI_RT_FALLBACK_RATE, out);
        return 0;
    }

    /* 6. Evaluate proposed force against ZMP support polygon, normal force, friction cone & CoM vel. */
    double nx = 0.0, ny = 0.0, nvx = 0.0, nvy = 0.0;
    double zx = 0.0, zy = 0.0, tf = 0.0, fm = 0.0, zm = 0.0;
    zmp_eval_state(
        cfg, in, in->proposed_fx, in->proposed_fy, in->proposed_fz,
        &nx, &ny, &nvx, &nvy, &zx, &zy, &tf, &fm, &zm
    );

    int zmp_unsafe = (fabs(zx) > cfg->foot_half_len_m) || (fabs(zy) > cfg->foot_half_wid_m);
    int fz_unsafe = (in->proposed_fz < cfg->fz_min_n) || (in->proposed_fz > cfg->fz_max_n);
    int friction_unsafe = (tf > (cfg->mu_friction * in->proposed_fz));
    int vel_unsafe = (fabs(nvx) > cfg->max_com_vel_m_s) || (fabs(nvy) > cfg->max_com_vel_m_s);

    if (!zmp_unsafe && !fz_unsafe && !friction_unsafe && !vel_unsafe) {
        out->safe_fx = in->proposed_fx;
        out->safe_fy = in->proposed_fy;
        out->safe_fz = in->proposed_fz;
        out->predicted_next_x = nx;
        out->predicted_next_y = ny;
        out->predicted_next_vx = nvx;
        out->predicted_next_vy = nvy;
        out->zmp_x = zx;
        out->zmp_y = zy;
        out->friction_margin_n = fm;
        out->zmp_margin_m = zm;
        out->status_code = GPAI_RT_ACCEPTED;
        out->intervened = 0;
        return 0;
    }

    /* 7. Closed-form barrier projection onto support polygon, contact force, friction cone & slew box. */
    double safe_fz = zmp_clamp_d(in->proposed_fz, cfg->fz_min_n, cfg->fz_max_n);
    safe_fz = zmp_clamp_d(
        safe_fz,
        in->prev_fz - cfg->max_force_delta_n,
        in->prev_fz + cfg->max_force_delta_n
    );
    safe_fz = zmp_clamp_d(safe_fz, 0.0, cfg->fz_max_n);

    double target_fx = in->proposed_fx;
    double target_fy = in->proposed_fy;

    double zmp_scale = cfg->com_height_m / cfg->gravity_m_s2;
    double k_zmp = ((cfg->dt_s * cfg->dt_s) - zmp_scale) / cfg->mass_kg;
    if (fabs(k_zmp) > 1e-12) {
        double base_x = in->com_x + ((0.995 * in->com_vx) * cfg->dt_s);
        double base_y = in->com_y + ((0.995 * in->com_vy) * cfg->dt_s);
        if (fabs(zx) > cfg->foot_half_len_m) {
            double zx_clamped = zmp_clamp_d(zx, -cfg->foot_half_len_m, cfg->foot_half_len_m);
            target_fx = (zx_clamped - base_x) / k_zmp;
        }
        if (fabs(zy) > cfg->foot_half_wid_m) {
            double zy_clamped = zmp_clamp_d(zy, -cfg->foot_half_wid_m, cfg->foot_half_wid_m);
            target_fy = (zy_clamped - base_y) / k_zmp;
        }
    }

    double fx_vel_lo = (((-cfg->max_com_vel_m_s) - (0.995 * in->com_vx)) * cfg->mass_kg) / cfg->dt_s;
    double fx_vel_hi = ((cfg->max_com_vel_m_s - (0.995 * in->com_vx)) * cfg->mass_kg) / cfg->dt_s;
    double fy_vel_lo = (((-cfg->max_com_vel_m_s) - (0.995 * in->com_vy)) * cfg->mass_kg) / cfg->dt_s;
    double fy_vel_hi = ((cfg->max_com_vel_m_s - (0.995 * in->com_vy)) * cfg->mass_kg) / cfg->dt_s;
    target_fx = zmp_clamp_d(target_fx, fx_vel_lo, fx_vel_hi);
    target_fy = zmp_clamp_d(target_fy, fy_vel_lo, fy_vel_hi);

    double safe_fx = zmp_clamp_d(target_fx, -cfg->fx_max_n, cfg->fx_max_n);
    double safe_fy = zmp_clamp_d(target_fy, -cfg->fy_max_n, cfg->fy_max_n);
    safe_fx = zmp_clamp_d(
        safe_fx,
        in->prev_fx - cfg->max_force_delta_n,
        in->prev_fx + cfg->max_force_delta_n
    );
    safe_fy = zmp_clamp_d(
        safe_fy,
        in->prev_fy - cfg->max_force_delta_n,
        in->prev_fy + cfg->max_force_delta_n
    );

    /* Enforce Coulomb friction cone: boost fz within slew/max if needed, then scale shear radially. */
    double tan_2 = sqrt((safe_fx * safe_fx) + (safe_fy * safe_fy));
    if (tan_2 > (cfg->mu_friction * safe_fz)) {
        double needed_fz = tan_2 / cfg->mu_friction;
        double fz_slew_hi = in->prev_fz + cfg->max_force_delta_n;
        double fz_cap = (cfg->fz_max_n < fz_slew_hi) ? cfg->fz_max_n : fz_slew_hi;
        if (needed_fz > safe_fz && fz_cap > safe_fz) {
            safe_fz = (needed_fz < fz_cap) ? needed_fz : fz_cap;
        }
        double max_tan = cfg->mu_friction * safe_fz;
        if (tan_2 > max_tan && tan_2 > 1e-12) {
            double scale = max_tan / tan_2;
            safe_fx = zmp_clamp_d(
                safe_fx * scale,
                in->prev_fx - cfg->max_force_delta_n,
                in->prev_fx + cfg->max_force_delta_n
            );
            safe_fy = zmp_clamp_d(
                safe_fy * scale,
                in->prev_fy - cfg->max_force_delta_n,
                in->prev_fy + cfg->max_force_delta_n
            );
        }
    }

    double nx2 = 0.0, ny2 = 0.0, nvx2 = 0.0, nvy2 = 0.0;
    double zx2 = 0.0, zy2 = 0.0, tf2 = 0.0, fm2 = 0.0, zm2 = 0.0;
    zmp_eval_state(
        cfg, in, safe_fx, safe_fy, safe_fz,
        &nx2, &ny2, &nvx2, &nvy2, &zx2, &zy2, &tf2, &fm2, &zm2
    );

    int still_bad =
        (fabs(zx2) > (cfg->foot_half_len_m + 1e-9)) ||
        (fabs(zy2) > (cfg->foot_half_wid_m + 1e-9)) ||
        (safe_fz < (cfg->fz_min_n - 1e-9)) ||
        (safe_fz > (cfg->fz_max_n + 1e-9)) ||
        (tf2 > ((cfg->mu_friction * safe_fz) + 1e-9)) ||
        (fabs(nvx2) > (cfg->max_com_vel_m_s + 1e-9)) ||
        (fabs(nvy2) > (cfg->max_com_vel_m_s + 1e-9));

    out->safe_fx = safe_fx;
    out->safe_fy = safe_fy;
    out->safe_fz = safe_fz;
    out->predicted_next_x = nx2;
    out->predicted_next_y = ny2;
    out->predicted_next_vx = nvx2;
    out->predicted_next_vy = nvy2;
    out->zmp_x = zx2;
    out->zmp_y = zy2;
    out->friction_margin_n = fm2;
    out->zmp_margin_m = zm2;
    out->status_code = still_bad ? GPAI_RT_RECOVERY_UNACHIEVABLE : GPAI_RT_FILTERED;
    out->intervened = 1;
    return 0;
}

void gpai_rt_zmp_abi_sizes(int32_t *out3) {
    if (out3 == NULL) {
        return;
    }
    out3[0] = (int32_t)sizeof(gpai_rt_zmp_config_t);
    out3[1] = (int32_t)sizeof(gpai_rt_zmp_in_t);
    out3[2] = (int32_t)sizeof(gpai_rt_zmp_out_t);
}
