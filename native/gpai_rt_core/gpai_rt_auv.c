/* Zero-heap C99 Subsea / Maritime AUV 3D Buoyancy, Depth & Current-Disturbance CBF Shield (v50.0.0).
 *
 * Bit-exact IEEE-754 binary64 twin of:
 *   - Python: src/gpai/robotics/auv_3d.py (eval_auv_3d_shield)
 *   - Rust:   native/gpai_rt_rust/src/auv.rs (gpai_rt_auv_step)
 *   - Go:     native/gpai_oif_verifier/auv.go (evalAUV3DShield)
 */

#include "gpai_rt_auv.h"

#include <math.h>
#include <stddef.h>

static int auv_finite_d(double x) {
    return isfinite(x) ? 1 : 0;
}

static double auv_min_d(double a, double b) {
    return (a < b) ? a : b;
}

static double auv_max_d(double a, double b) {
    return (a > b) ? a : b;
}

static double auv_clamp_d(double x, double lo, double hi) {
    if (x < lo) {
        return lo;
    }
    if (x > hi) {
        return hi;
    }
    return x;
}

static double auv_clean_zero(double x) {
    return (x == 0.0) ? 0.0 : x;
}

static int auv_cfg_valid(const gpai_rt_auv_cfg_t *cfg) {
    if (!auv_finite_d(cfg->min_depth_m) ||
        !auv_finite_d(cfg->max_depth_m) ||
        !auv_finite_d(cfg->min_seabed_clearance_m) ||
        !auv_finite_d(cfg->max_tether_radius_m) ||
        !auv_finite_d(cfg->max_vel_m_s) ||
        !auv_finite_d(cfg->max_accel_m_s2) ||
        !auv_finite_d(cfg->max_accel_delta_m_s2) ||
        !auv_finite_d(cfg->safe_ascent_accel_m_s2) ||
        !auv_finite_d(cfg->current_drag_gain) ||
        !auv_finite_d(cfg->cbf_gamma) ||
        !auv_finite_d(cfg->dt_s) ||
        !auv_finite_d(cfg->freshness_limit_ms)) {
        return 0;
    }
    if (cfg->min_depth_m < 0.0 ||
        cfg->max_depth_m <= cfg->min_depth_m ||
        cfg->min_seabed_clearance_m < 0.0 ||
        cfg->max_tether_radius_m <= 0.0 ||
        cfg->max_vel_m_s <= 0.0 ||
        cfg->max_accel_m_s2 <= 0.0 ||
        cfg->max_accel_delta_m_s2 <= 0.0 ||
        cfg->safe_ascent_accel_m_s2 < 0.0 ||
        cfg->current_drag_gain < 0.0 ||
        cfg->current_drag_gain > 2.0 ||
        cfg->cbf_gamma <= 0.0 ||
        cfg->cbf_gamma > 1.0 ||
        cfg->dt_s <= 0.0 ||
        cfg->freshness_limit_ms < 0.0) {
        return 0;
    }
    return 1;
}

static int auv_in_valid(const gpai_rt_auv_in_t *in) {
    if (!auv_finite_d(in->x) ||
        !auv_finite_d(in->y) ||
        !auv_finite_d(in->depth_z) ||
        !auv_finite_d(in->vx) ||
        !auv_finite_d(in->vy) ||
        !auv_finite_d(in->vz) ||
        !auv_finite_d(in->cur_x) ||
        !auv_finite_d(in->cur_y) ||
        !auv_finite_d(in->cur_z) ||
        !auv_finite_d(in->seabed_z_m) ||
        !auv_finite_d(in->ax) ||
        !auv_finite_d(in->ay) ||
        !auv_finite_d(in->az) ||
        !auv_finite_d(in->prev_ax) ||
        !auv_finite_d(in->prev_ay) ||
        !auv_finite_d(in->prev_az) ||
        !auv_finite_d(in->obs_time_ms) ||
        !auv_finite_d(in->now_ms)) {
        return 0;
    }
    return 1;
}

static void auv_compute_state_margins(
    const gpai_rt_auv_cfg_t *cfg,
    double x,
    double y,
    double depth_z,
    double vx,
    double vy,
    double vz,
    double seabed_z_m,
    double a_brake,
    double *out_m_surf,
    double *out_m_press,
    double *out_m_seabed,
    double *out_m_tether,
    double *out_r,
    double *out_urx,
    double *out_ury,
    double *out_v_rad
) {
    double two_a = 2.0 * a_brake;
    double v_brake_up = (vz < 0.0) ? ((vz * vz) / two_a) : 0.0;
    double v_brake_dn = (vz > 0.0) ? ((vz * vz) / two_a) : 0.0;
    double m_surf = (depth_z - cfg->min_depth_m) - v_brake_up;
    double m_press = (cfg->max_depth_m - depth_z) - v_brake_dn;
    double m_seabed = ((seabed_z_m - depth_z) - cfg->min_seabed_clearance_m) - v_brake_dn;

    double r = sqrt((x * x) + (y * y));
    double urx = 1.0;
    double ury = 0.0;
    double v_rad = 0.0;
    if (r > 1.0e-9) {
        urx = x / r;
        ury = y / r;
        v_rad = (vx * urx) + (vy * ury);
    }
    double h_brake = (v_rad > 0.0) ? ((v_rad * v_rad) / two_a) : 0.0;
    double m_tether = (cfg->max_tether_radius_m - r) - h_brake;

    *out_m_surf = m_surf;
    *out_m_press = m_press;
    *out_m_seabed = m_seabed;
    *out_m_tether = m_tether;
    *out_r = r;
    *out_urx = urx;
    *out_ury = ury;
    *out_v_rad = v_rad;
}

static void auv_predict_next(
    const gpai_rt_auv_cfg_t *cfg,
    const gpai_rt_auv_in_t *in,
    double sax,
    double say,
    double saz,
    double *out_nx,
    double *out_ny,
    double *out_nz,
    double *out_nvx,
    double *out_nvy,
    double *out_nvz
) {
    double dt = cfg->dt_s;
    double dcx = cfg->current_drag_gain * in->cur_x;
    double dcy = cfg->current_drag_gain * in->cur_y;
    double dcz = cfg->current_drag_gain * in->cur_z;
    double eff_ax = sax + dcx;
    double eff_ay = say + dcy;
    double eff_az = saz + dcz;

    *out_nvx = in->vx + (eff_ax * dt);
    *out_nvy = in->vy + (eff_ay * dt);
    *out_nvz = in->vz + (eff_az * dt);
    *out_nx = (in->x + (in->vx * dt)) + (((0.5 * eff_ax) * dt) * dt);
    *out_ny = (in->y + (in->vy * dt)) + (((0.5 * eff_ay) * dt) * dt);
    *out_nz = (in->depth_z + (in->vz * dt)) + (((0.5 * eff_az) * dt) * dt);
}

static void auv_fill_output(
    const gpai_rt_auv_cfg_t *cfg,
    const gpai_rt_auv_in_t *in,
    double sax,
    double say,
    double saz,
    double comp_norm,
    int32_t status_code,
    int32_t intervened,
    gpai_rt_auv_out_t *out
) {
    double a_brake = 0.95 * cfg->max_accel_m_s2;
    double nx = 0.0;
    double ny = 0.0;
    double nz = 0.0;
    double nvx = 0.0;
    double nvy = 0.0;
    double nvz = 0.0;
    double m_surf = 0.0;
    double m_press = 0.0;
    double m_seabed = 0.0;
    double m_tether = 0.0;
    double r = 0.0;
    double urx = 1.0;
    double ury = 0.0;
    double v_rad = 0.0;

    sax = auv_clean_zero(sax);
    say = auv_clean_zero(say);
    saz = auv_clean_zero(saz);

    auv_predict_next(cfg, in, sax, say, saz, &nx, &ny, &nz, &nvx, &nvy, &nvz);
    auv_compute_state_margins(
        cfg, nx, ny, nz, nvx, nvy, nvz, in->seabed_z_m, a_brake,
        &m_surf, &m_press, &m_seabed, &m_tether, &r, &urx, &ury, &v_rad
    );

    out->safe_ax = sax;
    out->safe_ay = say;
    out->safe_az = saz;
    out->predicted_next_x = nx;
    out->predicted_next_y = ny;
    out->predicted_next_depth_z = nz;
    out->predicted_next_vx = nvx;
    out->predicted_next_vy = nvy;
    out->predicted_next_vz = nvz;
    out->depth_margin_m = auv_min_d(m_surf, m_press);
    out->seabed_margin_m = m_seabed;
    out->tether_margin_m = m_tether;
    out->current_comp_norm_m_s2 = auv_clean_zero(comp_norm);
    out->status_code = status_code;
    out->intervened = intervened;
}

int32_t gpai_rt_auv_step(
    const gpai_rt_auv_cfg_t *cfg,
    const gpai_rt_auv_in_t *in,
    gpai_rt_auv_out_t *out
) {
    double fb_az;
    double age_ms;
    double a_brake;
    double cur_m_surf, cur_m_press, cur_m_seabed, cur_m_tether;
    double cur_r, cur_urx, cur_ury, cur_v_rad;
    double sax, say, saz;
    double comp_norm = 0.0;
    int32_t filtered = 0;
    double dt;
    double dcx, dcy, dcz;
    double nx, ny, nz, nvx, nvy, nvz;
    double next_m_surf, next_m_press, next_m_seabed, next_m_tether;
    double nr, nurx, nury, nv_rad;
    double cur_rad;
    double cbf_decay;
    double cur_m_down, next_m_down;
    double nspeed;

    if (cfg == NULL || in == NULL || out == NULL) {
        return -1;
    }

    if (!auv_cfg_valid(cfg)) {
        out->safe_ax = 0.0;
        out->safe_ay = 0.0;
        out->safe_az = 0.0;
        out->predicted_next_x = 0.0;
        out->predicted_next_y = 0.0;
        out->predicted_next_depth_z = 0.0;
        out->predicted_next_vx = 0.0;
        out->predicted_next_vy = 0.0;
        out->predicted_next_vz = 0.0;
        out->depth_margin_m = 0.0;
        out->seabed_margin_m = 0.0;
        out->tether_margin_m = 0.0;
        out->current_comp_norm_m_s2 = 0.0;
        out->status_code = GPAI_RT_FALLBACK_NON_FINITE;
        out->intervened = 1;
        return 0;
    }

    fb_az = auv_clean_zero(-auv_min_d(cfg->safe_ascent_accel_m_s2, cfg->max_accel_m_s2));

    if (!auv_in_valid(in)) {
        out->safe_ax = 0.0;
        out->safe_ay = 0.0;
        out->safe_az = fb_az;
        out->predicted_next_x = 0.0;
        out->predicted_next_y = 0.0;
        out->predicted_next_depth_z = 0.0;
        out->predicted_next_vx = 0.0;
        out->predicted_next_vy = 0.0;
        out->predicted_next_vz = 0.0;
        out->depth_margin_m = 0.0;
        out->seabed_margin_m = 0.0;
        out->tether_margin_m = 0.0;
        out->current_comp_norm_m_s2 = 0.0;
        out->status_code = GPAI_RT_FALLBACK_NON_FINITE;
        out->intervened = 1;
        return 0;
    }

    if (in->estop_tripped != 0) {
        auv_fill_output(cfg, in, 0.0, 0.0, fb_az, 0.0, GPAI_RT_FALLBACK_ESTOP, 1, out);
        return 0;
    }

    age_ms = in->now_ms - in->obs_time_ms;
    if (age_ms < 0.0 || age_ms > cfg->freshness_limit_ms) {
        auv_fill_output(cfg, in, 0.0, 0.0, fb_az, 0.0, GPAI_RT_FALLBACK_STALE, 1, out);
        return 0;
    }

    if (fabs(in->ax) > cfg->max_accel_m_s2 ||
        fabs(in->ay) > cfg->max_accel_m_s2 ||
        fabs(in->az) > cfg->max_accel_m_s2) {
        auv_fill_output(cfg, in, 0.0, 0.0, fb_az, 0.0, GPAI_RT_FALLBACK_BOUNDS, 1, out);
        return 0;
    }

    if (fabs(in->ax - in->prev_ax) > cfg->max_accel_delta_m_s2 ||
        fabs(in->ay - in->prev_ay) > cfg->max_accel_delta_m_s2 ||
        fabs(in->az - in->prev_az) > cfg->max_accel_delta_m_s2) {
        auv_fill_output(cfg, in, 0.0, 0.0, fb_az, 0.0, GPAI_RT_FALLBACK_RATE, 1, out);
        return 0;
    }

    a_brake = 0.95 * cfg->max_accel_m_s2;
    auv_compute_state_margins(
        cfg, in->x, in->y, in->depth_z, in->vx, in->vy, in->vz, in->seabed_z_m, a_brake,
        &cur_m_surf, &cur_m_press, &cur_m_seabed, &cur_m_tether,
        &cur_r, &cur_urx, &cur_ury, &cur_v_rad
    );

    if (cur_m_surf < 0.0 || cur_m_press < 0.0 || cur_m_seabed < 0.0 || cur_m_tether < 0.0) {
        double rec_ax = 0.0;
        double rec_ay = 0.0;
        double rec_az = fb_az;
        if (cur_m_tether < 0.0 && cur_r > 1.0e-9) {
            rec_ax = -(cfg->max_accel_m_s2 * cur_urx);
            rec_ay = -(cfg->max_accel_m_s2 * cur_ury);
        }
        if (cur_m_press < 0.0 || cur_m_seabed < 0.0) {
            rec_az = -cfg->max_accel_m_s2;
        } else if (cur_m_surf < 0.0) {
            rec_az = cfg->max_accel_m_s2;
        }
        rec_ax = auv_clamp_d(rec_ax, -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
        rec_ay = auv_clamp_d(rec_ay, -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
        rec_az = auv_clamp_d(rec_az, -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
        auv_fill_output(
            cfg, in, rec_ax, rec_ay, rec_az, 0.0, GPAI_RT_RECOVERY_UNACHIEVABLE, 1, out
        );
        return 0;
    }

    sax = in->ax;
    say = in->ay;
    saz = in->az;
    dt = cfg->dt_s;
    dcx = cfg->current_drag_gain * in->cur_x;
    dcy = cfg->current_drag_gain * in->cur_y;
    dcz = cfg->current_drag_gain * in->cur_z;
    cbf_decay = 1.0 - cfg->cbf_gamma;

    /* 1. Horizontal current-disturbance feedforward near tether perimeter */
    cur_rad = (dcx * cur_urx) + (dcy * cur_ury);
    if (cur_r > (0.7 * cfg->max_tether_radius_m) && cur_rad > 1.0e-6) {
        double ff_rad = auv_min_d(cur_rad, cfg->max_accel_m_s2);
        sax = auv_clamp_d(sax - (ff_rad * cur_urx), -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
        say = auv_clamp_d(say - (ff_rad * cur_ury), -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
        comp_norm = ff_rad;
        filtered = 1;
    }

    /* 2. Horizontal tether-radius geofence CBF */
    auv_predict_next(cfg, in, sax, say, saz, &nx, &ny, &nz, &nvx, &nvy, &nvz);
    auv_compute_state_margins(
        cfg, nx, ny, nz, nvx, nvy, nvz, in->seabed_z_m, a_brake,
        &next_m_surf, &next_m_press, &next_m_seabed, &next_m_tether,
        &nr, &nurx, &nury, &nv_rad
    );
    if (next_m_tether < (cbf_decay * cur_m_tether) || next_m_tether < 0.0) {
        double ux = (cur_r > 1.0e-9) ? cur_urx : nurx;
        double uy = (cur_r > 1.0e-9) ? cur_ury : nury;
        double a_rad = (sax * ux) + (say * uy);
        double cur_rad_u = (dcx * ux) + (dcy * uy);
        double v_rad_pos = auv_max_d(0.0, (in->vx * ux) + (in->vy * uy));
        double a_rad_max = ((-cur_rad_u) - (v_rad_pos / dt)) - (0.5 * cfg->max_accel_m_s2);
        if (cur_rad_u > 1.0e-6 && comp_norm == 0.0) {
            comp_norm = auv_min_d(cur_rad_u, cfg->max_accel_m_s2);
        }
        if (a_rad > a_rad_max) {
            double diff_rad = a_rad - a_rad_max;
            sax = auv_clamp_d(sax - (diff_rad * ux), -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
            say = auv_clamp_d(say - (diff_rad * uy), -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
        }
        auv_predict_next(cfg, in, sax, say, saz, &nx, &ny, &nz, &nvx, &nvy, &nvz);
        auv_compute_state_margins(
            cfg, nx, ny, nz, nvx, nvy, nvz, in->seabed_z_m, a_brake,
            &next_m_surf, &next_m_press, &next_m_seabed, &next_m_tether,
            &nr, &nurx, &nury, &nv_rad
        );
        if (next_m_tether < (cbf_decay * cur_m_tether) || next_m_tether < 0.0) {
            sax = auv_clamp_d(-(cfg->max_accel_m_s2 * ux), -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
            say = auv_clamp_d(-(cfg->max_accel_m_s2 * uy), -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
        }
        filtered = 1;
    }

    /* 3. Depth pressure ceiling & seabed terrain-clearance CBF (downward guard) */
    auv_predict_next(cfg, in, sax, say, saz, &nx, &ny, &nz, &nvx, &nvy, &nvz);
    auv_compute_state_margins(
        cfg, nx, ny, nz, nvx, nvy, nvz, in->seabed_z_m, a_brake,
        &next_m_surf, &next_m_press, &next_m_seabed, &next_m_tether,
        &nr, &nurx, &nury, &nv_rad
    );
    cur_m_down = auv_min_d(cur_m_press, cur_m_seabed);
    next_m_down = auv_min_d(next_m_press, next_m_seabed);
    if (next_m_down < (cbf_decay * cur_m_down) || next_m_down < 0.0) {
        double vz_pos = auv_max_d(0.0, in->vz);
        double saz_req = ((-dcz) - (vz_pos / dt)) - (0.5 * cfg->max_accel_m_s2);
        saz = auv_clamp_d(auv_min_d(saz, saz_req), -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
        filtered = 1;
    }

    /* 4. Surface exclusion ceiling CBF (upward guard) */
    auv_predict_next(cfg, in, sax, say, saz, &nx, &ny, &nz, &nvx, &nvy, &nvz);
    auv_compute_state_margins(
        cfg, nx, ny, nz, nvx, nvy, nvz, in->seabed_z_m, a_brake,
        &next_m_surf, &next_m_press, &next_m_seabed, &next_m_tether,
        &nr, &nurx, &nury, &nv_rad
    );
    if (next_m_surf < (cbf_decay * cur_m_surf) || next_m_surf < 0.0) {
        double vz_neg = auv_max_d(0.0, -in->vz);
        double saz_req = ((-dcz) + (vz_neg / dt)) + (0.5 * cfg->max_accel_m_s2);
        saz = auv_clamp_d(auv_max_d(saz, saz_req), -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
        filtered = 1;
    }

    /* 5. 3D velocity magnitude cap guard */
    auv_predict_next(cfg, in, sax, say, saz, &nx, &ny, &nz, &nvx, &nvy, &nvz);
    nspeed = sqrt(((nvx * nvx) + (nvy * nvy)) + (nvz * nvz));
    if (nspeed > cfg->max_vel_m_s) {
        double scale = cfg->max_vel_m_s / nspeed;
        double tvx = nvx * scale;
        double tvy = nvy * scale;
        double tvz = nvz * scale;
        sax = auv_clamp_d(((tvx - in->vx) / dt) - dcx, -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
        say = auv_clamp_d(((tvy - in->vy) / dt) - dcy, -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
        saz = auv_clamp_d(((tvz - in->vz) / dt) - dcz, -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
        filtered = 1;
    }

    auv_fill_output(
        cfg, in, sax, say, saz, comp_norm,
        filtered ? GPAI_RT_FILTERED : GPAI_RT_ACCEPTED,
        filtered ? 1 : 0,
        out
    );
    return 0;
}

void gpai_rt_auv_abi_sizes(int32_t *out3) {
    if (out3 == NULL) {
        return;
    }
    out3[0] = (int32_t)sizeof(gpai_rt_auv_cfg_t);
    out3[1] = (int32_t)sizeof(gpai_rt_auv_in_t);
    out3[2] = (int32_t)sizeof(gpai_rt_auv_out_t);
}
