#define _POSIX_C_SOURCE 200809L

#include "gpai_rt_quad3d.h"

#include <math.h>
#include <stddef.h>

static double quad3d_clamp_d(double x, double lo, double hi) {
    if (x < lo) {
        return lo;
    }
    if (x > hi) {
        return hi;
    }
    return x;
}

static double quad3d_min_d(double a, double b) {
    return (a < b) ? a : b;
}

static double quad3d_max_d(double a, double b) {
    return (a > b) ? a : b;
}

/* Deterministic bit-exact Maclaurin polynomial for tan(a), 0 <= a < 1.2 rad. */
static double quad3d_poly_tan(double a) {
    double a2 = a * a;
    double a3 = a2 * a;
    double a5 = a3 * a2;
    double a7 = a5 * a2;
    return a + (a3 / 3.0) + ((2.0 * a5) / 15.0) + ((17.0 * a7) / 315.0);
}

static void quad3d_braking_caps(
    const gpai_rt_quad3d_cfg_t *cfg,
    double *max_lat_a,
    double *a_brake_xy,
    double *a_brake_z,
    double *a_brake_min
) {
    double mla = cfg->gravity_m_s2 * quad3d_poly_tan(cfg->max_tilt_rad);
    double ab_xy = quad3d_min_d(cfg->max_accel_m_s2, mla);
    double a_up = quad3d_min_d(cfg->max_accel_m_s2, (cfg->thrust_max_n / cfg->mass_kg) - cfg->gravity_m_s2);
    double a_dn = quad3d_min_d(cfg->max_accel_m_s2, cfg->gravity_m_s2 - (cfg->thrust_min_n / cfg->mass_kg));
    double ab_z = quad3d_min_d(a_up, a_dn);
    double ab_min = quad3d_min_d(ab_xy, ab_z);
    *max_lat_a = mla;
    *a_brake_xy = ab_xy;
    *a_brake_z = ab_z;
    *a_brake_min = ab_min;
}

static void quad3d_eval_state(
    const gpai_rt_quad3d_cfg_t *cfg,
    const gpai_rt_quad3d_in_t *in,
    double ax,
    double ay,
    double az,
    double *nx,
    double *ny,
    double *nz,
    double *nvx,
    double *nvy,
    double *nvz,
    double *thrust_n,
    double *geofence_margin,
    double *obstacle_margin,
    double *obs_eff_margin,
    double *tilt_margin
) {
    double max_lat_a = 0.0, a_brake_xy = 0.0, a_brake_z = 0.0, a_brake_min = 0.0;
    quad3d_braking_caps(cfg, &max_lat_a, &a_brake_xy, &a_brake_z, &a_brake_min);

    double vx1 = (0.995 * in->vx) + (ax * cfg->dt_s);
    double vy1 = (0.995 * in->vy) + (ay * cfg->dt_s);
    double vz1 = (0.995 * in->vz) + (az * cfg->dt_s);
    double x1 = in->x + (vx1 * cfg->dt_s);
    double y1 = in->y + (vy1 * cfg->dt_s);
    double z1 = in->z + (vz1 * cfg->dt_s);

    double lat_sq = (ax * ax) + (ay * ay);
    double lat_a = sqrt(lat_sq);
    double tm = max_lat_a - lat_a;

    double az_g = az + cfg->gravity_m_s2;
    double th = cfg->mass_kg * sqrt(lat_sq + (az_g * az_g));

    double bx_hi = (vx1 > 0.0) ? ((vx1 * vx1) / (2.0 * a_brake_xy)) : 0.0;
    double bx_lo = (vx1 < 0.0) ? ((vx1 * vx1) / (2.0 * a_brake_xy)) : 0.0;
    double by_hi = (vy1 > 0.0) ? ((vy1 * vy1) / (2.0 * a_brake_xy)) : 0.0;
    double by_lo = (vy1 < 0.0) ? ((vy1 * vy1) / (2.0 * a_brake_xy)) : 0.0;
    double bz_hi = (vz1 > 0.0) ? ((vz1 * vz1) / (2.0 * a_brake_z)) : 0.0;
    double bz_lo = (vz1 < 0.0) ? ((vz1 * vz1) / (2.0 * a_brake_z)) : 0.0;

    double mx_hi = cfg->x_max_m - (x1 + bx_hi);
    double mx_lo = (x1 - bx_lo) - cfg->x_min_m;
    double my_hi = cfg->y_max_m - (y1 + by_hi);
    double my_lo = (y1 - by_lo) - cfg->y_min_m;
    double mz_hi = cfg->z_max_m - (z1 + bz_hi);
    double mz_lo = (z1 - bz_lo) - cfg->z_min_m;

    double gm = quad3d_min_d(
        quad3d_min_d(quad3d_min_d(mx_hi, mx_lo), quad3d_min_d(my_hi, my_lo)),
        quad3d_min_d(mz_hi, mz_lo)
    );

    double dx = x1 - cfg->obs_x_m;
    double dy = y1 - cfg->obs_y_m;
    double dz = z1 - cfg->obs_z_m;
    double dist = sqrt((dx * dx) + (dy * dy) + (dz * dz));
    double om = dist - cfg->obs_safe_radius_m;

    double v_rad = 0.0;
    if (dist > 1e-12) {
        v_rad = ((dx * vx1) + (dy * vy1) + (dz * vz1)) / dist;
    }
    double obs_brake = (v_rad < 0.0) ? ((v_rad * v_rad) / (2.0 * a_brake_min)) : 0.0;
    double oem = om - obs_brake;

    *nx = x1;
    *ny = y1;
    *nz = z1;
    *nvx = vx1;
    *nvy = vy1;
    *nvz = vz1;
    *thrust_n = th;
    *geofence_margin = gm;
    *obstacle_margin = om;
    *obs_eff_margin = oem;
    *tilt_margin = tm;
}

static double quad3d_project_axis_geofence(
    double p,
    double v,
    double p_min,
    double p_max,
    double a_brake,
    double max_vel,
    double dt_s,
    double a_cur
) {
    double v_drag = 0.995 * v;
    double a_vel_lo = ((-max_vel) - v_drag) / dt_s;
    double a_vel_hi = (max_vel - v_drag) / dt_s;

    double d_hi = p_max - p;
    double v_safe_hi = 0.0;
    if (d_hi > 0.0) {
        double ad = a_brake * dt_s;
        v_safe_hi = sqrt((ad * ad) + ((2.0 * a_brake) * d_hi)) - ad;
    }
    double a_geo_hi = (v_safe_hi - v_drag) / dt_s;

    double d_lo = p - p_min;
    double v_safe_lo = 0.0;
    if (d_lo > 0.0) {
        double ad = a_brake * dt_s;
        v_safe_lo = -(sqrt((ad * ad) + ((2.0 * a_brake) * d_lo)) - ad);
    }
    double a_geo_lo = (v_safe_lo - v_drag) / dt_s;

    double a_lo = quad3d_max_d(a_vel_lo, a_geo_lo);
    double a_hi = quad3d_min_d(a_vel_hi, a_geo_hi);
    if (a_lo <= a_hi) {
        return quad3d_clamp_d(a_cur, a_lo, a_hi);
    }
    return 0.5 * (a_lo + a_hi);
}

static void quad3d_fill_fallback(
    const gpai_rt_quad3d_cfg_t *cfg,
    const gpai_rt_quad3d_in_t *in,
    int32_t status_code,
    gpai_rt_quad3d_out_t *out
) {
    double nx = 0.0, ny = 0.0, nz = 0.0;
    double nvx = 0.0, nvy = 0.0, nvz = 0.0;
    double th = 0.0, gm = 0.0, om = 0.0, oem = 0.0, tm = 0.0;
    quad3d_eval_state(
        cfg, in, 0.0, 0.0, 0.0,
        &nx, &ny, &nz, &nvx, &nvy, &nvz, &th, &gm, &om, &oem, &tm
    );
    out->safe_ax = 0.0;
    out->safe_ay = 0.0;
    out->safe_az = 0.0;
    out->safe_thrust_n = th;
    out->predicted_next_x = nx;
    out->predicted_next_y = ny;
    out->predicted_next_z = nz;
    out->predicted_next_vx = nvx;
    out->predicted_next_vy = nvy;
    out->predicted_next_vz = nvz;
    out->geofence_margin_m = gm;
    out->obstacle_margin_m = om;
    out->tilt_margin_m_s2 = tm;
    out->status_code = status_code;
    out->intervened = 1;
}

int32_t gpai_rt_quad3d_step(
    const gpai_rt_quad3d_cfg_t *cfg,
    const gpai_rt_quad3d_in_t *in,
    gpai_rt_quad3d_out_t *out
) {
    if (cfg == NULL || in == NULL || out == NULL) {
        return -1;
    }

    /* 1. Fail-closed E-Stop (hover thrust m*g, zero tilt). */
    if (in->estop_tripped != 0) {
        int estop_cfg_ok =
            isfinite(cfg->mass_kg) && isfinite(cfg->gravity_m_s2) &&
            isfinite(cfg->x_min_m) && isfinite(cfg->x_max_m) &&
            isfinite(cfg->y_min_m) && isfinite(cfg->y_max_m) &&
            isfinite(cfg->z_min_m) && isfinite(cfg->z_max_m) &&
            isfinite(cfg->max_vel_m_s) && isfinite(cfg->max_accel_m_s2) &&
            isfinite(cfg->max_accel_delta_m_s2) && isfinite(cfg->max_tilt_rad) &&
            isfinite(cfg->thrust_min_n) && isfinite(cfg->thrust_max_n) &&
            isfinite(cfg->obs_x_m) && isfinite(cfg->obs_y_m) && isfinite(cfg->obs_z_m) &&
            isfinite(cfg->obs_safe_radius_m) && isfinite(cfg->cbf_gamma) &&
            isfinite(cfg->dt_s) && isfinite(cfg->freshness_limit_ms) &&
            isfinite(in->x) && isfinite(in->y) && isfinite(in->z) &&
            isfinite(in->vx) && isfinite(in->vy) && isfinite(in->vz) &&
            (cfg->mass_kg > 1e-6) && (cfg->gravity_m_s2 > 1e-6) &&
            (cfg->max_accel_m_s2 > 0.0) &&
            (cfg->max_tilt_rad > 1e-4) && (cfg->max_tilt_rad < 1.2) &&
            (cfg->thrust_min_n > 0.0) &&
            ((cfg->mass_kg * cfg->gravity_m_s2) > cfg->thrust_min_n) &&
            ((cfg->mass_kg * cfg->gravity_m_s2) < cfg->thrust_max_n) &&
            (cfg->dt_s > 0.0);
        if (estop_cfg_ok) {
            quad3d_fill_fallback(cfg, in, GPAI_RT_FALLBACK_ESTOP, out);
        } else {
            out->safe_ax = 0.0;
            out->safe_ay = 0.0;
            out->safe_az = 0.0;
            out->safe_thrust_n = (isfinite(cfg->mass_kg) && isfinite(cfg->gravity_m_s2) &&
                                  cfg->mass_kg > 0.0 && cfg->gravity_m_s2 > 0.0)
                                     ? (cfg->mass_kg * cfg->gravity_m_s2)
                                     : 0.0;
            out->predicted_next_x = isfinite(in->x) ? in->x : 0.0;
            out->predicted_next_y = isfinite(in->y) ? in->y : 0.0;
            out->predicted_next_z = isfinite(in->z) ? in->z : 0.0;
            out->predicted_next_vx = 0.0;
            out->predicted_next_vy = 0.0;
            out->predicted_next_vz = 0.0;
            out->geofence_margin_m = -1.0;
            out->obstacle_margin_m = -1.0;
            out->tilt_margin_m_s2 = -1.0;
            out->status_code = GPAI_RT_FALLBACK_ESTOP;
            out->intervened = 1;
        }
        return 0;
    }

    /* 2. Non-finite inputs or invalid physical config parameters fail closed. */
    int finite_ok =
        isfinite(in->x) && isfinite(in->y) && isfinite(in->z) &&
        isfinite(in->vx) && isfinite(in->vy) && isfinite(in->vz) &&
        isfinite(in->proposed_ax) && isfinite(in->proposed_ay) && isfinite(in->proposed_az) &&
        isfinite(in->prev_ax) && isfinite(in->prev_ay) && isfinite(in->prev_az) &&
        isfinite(in->obs_time_ms) && isfinite(in->now_ms) &&
        isfinite(cfg->mass_kg) && isfinite(cfg->gravity_m_s2) &&
        isfinite(cfg->x_min_m) && isfinite(cfg->x_max_m) &&
        isfinite(cfg->y_min_m) && isfinite(cfg->y_max_m) &&
        isfinite(cfg->z_min_m) && isfinite(cfg->z_max_m) &&
        isfinite(cfg->max_vel_m_s) && isfinite(cfg->max_accel_m_s2) &&
        isfinite(cfg->max_accel_delta_m_s2) && isfinite(cfg->max_tilt_rad) &&
        isfinite(cfg->thrust_min_n) && isfinite(cfg->thrust_max_n) &&
        isfinite(cfg->obs_x_m) && isfinite(cfg->obs_y_m) && isfinite(cfg->obs_z_m) &&
        isfinite(cfg->obs_safe_radius_m) && isfinite(cfg->cbf_gamma) &&
        isfinite(cfg->dt_s) && isfinite(cfg->freshness_limit_ms) &&
        (cfg->mass_kg > 1e-6) &&
        (cfg->gravity_m_s2 > 1e-6) &&
        (cfg->x_max_m > cfg->x_min_m) &&
        (cfg->y_max_m > cfg->y_min_m) &&
        (cfg->z_max_m > cfg->z_min_m) &&
        (cfg->max_vel_m_s > 0.0) &&
        (cfg->max_accel_m_s2 > 0.0) &&
        (cfg->max_accel_delta_m_s2 > 0.0) &&
        (cfg->max_tilt_rad > 1e-4) &&
        (cfg->max_tilt_rad < 1.2) &&
        (cfg->thrust_min_n > 0.0) &&
        (cfg->thrust_max_n > cfg->thrust_min_n) &&
        ((cfg->mass_kg * cfg->gravity_m_s2) > cfg->thrust_min_n) &&
        ((cfg->mass_kg * cfg->gravity_m_s2) < cfg->thrust_max_n) &&
        (cfg->obs_safe_radius_m > 0.0) &&
        (cfg->cbf_gamma > 0.0) &&
        (cfg->cbf_gamma <= 1.0) &&
        (cfg->dt_s > 0.0) &&
        (cfg->freshness_limit_ms >= 0.0);

    if (!finite_ok) {
        out->safe_ax = 0.0;
        out->safe_ay = 0.0;
        out->safe_az = 0.0;
        out->safe_thrust_n = (isfinite(cfg->mass_kg) && isfinite(cfg->gravity_m_s2) &&
                              cfg->mass_kg > 0.0 && cfg->gravity_m_s2 > 0.0)
                                 ? (cfg->mass_kg * cfg->gravity_m_s2)
                                 : 0.0;
        out->predicted_next_x = isfinite(in->x) ? in->x : 0.0;
        out->predicted_next_y = isfinite(in->y) ? in->y : 0.0;
        out->predicted_next_z = isfinite(in->z) ? in->z : 0.0;
        out->predicted_next_vx = 0.0;
        out->predicted_next_vy = 0.0;
        out->predicted_next_vz = 0.0;
        out->geofence_margin_m = -1.0;
        out->obstacle_margin_m = -1.0;
        out->tilt_margin_m_s2 = -1.0;
        out->status_code = GPAI_RT_FALLBACK_NON_FINITE;
        out->intervened = 1;
        return 0;
    }

    /* 3. Watchdog / sensor freshness guard. */
    double age_ms = in->now_ms - in->obs_time_ms;
    if (age_ms < 0.0 || age_ms > cfg->freshness_limit_ms) {
        quad3d_fill_fallback(cfg, in, GPAI_RT_FALLBACK_STALE, out);
        return 0;
    }

    /* 4. Actuator command bounds guard. */
    if (fabs(in->proposed_ax) > cfg->max_accel_m_s2 ||
        fabs(in->proposed_ay) > cfg->max_accel_m_s2 ||
        fabs(in->proposed_az) > cfg->max_accel_m_s2) {
        quad3d_fill_fallback(cfg, in, GPAI_RT_FALLBACK_BOUNDS, out);
        return 0;
    }

    /* 5. Command slew-rate guard. */
    if (fabs(in->proposed_ax - in->prev_ax) > cfg->max_accel_delta_m_s2 ||
        fabs(in->proposed_ay - in->prev_ay) > cfg->max_accel_delta_m_s2 ||
        fabs(in->proposed_az - in->prev_az) > cfg->max_accel_delta_m_s2) {
        quad3d_fill_fallback(cfg, in, GPAI_RT_FALLBACK_RATE, out);
        return 0;
    }

    /* 6. Evaluate proposed acceleration against 3D geofence, obstacle CBF, velocity, tilt & thrust. */
    double nx = 0.0, ny = 0.0, nz = 0.0;
    double nvx = 0.0, nvy = 0.0, nvz = 0.0;
    double th = 0.0, gm = 0.0, om = 0.0, oem = 0.0, tm = 0.0;
    quad3d_eval_state(
        cfg, in, in->proposed_ax, in->proposed_ay, in->proposed_az,
        &nx, &ny, &nz, &nvx, &nvy, &nvz, &th, &gm, &om, &oem, &tm
    );

    int geofence_unsafe = (gm < 0.0);
    int obs_unsafe = (oem < 0.0);
    int vel_unsafe =
        (fabs(nvx) > cfg->max_vel_m_s) ||
        (fabs(nvy) > cfg->max_vel_m_s) ||
        (fabs(nvz) > cfg->max_vel_m_s);
    int tilt_unsafe = (tm < 0.0);
    int thrust_unsafe = (th < cfg->thrust_min_n) || (th > cfg->thrust_max_n);

    if (!geofence_unsafe && !obs_unsafe && !vel_unsafe && !tilt_unsafe && !thrust_unsafe) {
        out->safe_ax = in->proposed_ax;
        out->safe_ay = in->proposed_ay;
        out->safe_az = in->proposed_az;
        out->safe_thrust_n = th;
        out->predicted_next_x = nx;
        out->predicted_next_y = ny;
        out->predicted_next_z = nz;
        out->predicted_next_vx = nvx;
        out->predicted_next_vy = nvy;
        out->predicted_next_vz = nvz;
        out->geofence_margin_m = gm;
        out->obstacle_margin_m = om;
        out->tilt_margin_m_s2 = tm;
        out->status_code = GPAI_RT_ACCEPTED;
        out->intervened = 0;
        return 0;
    }

    /* 7. Closed-form 3D geofence CBF, spherical obstacle CBF, slew, tilt & thrust projection. */
    double max_lat_a = 0.0, a_brake_xy = 0.0, a_brake_z = 0.0, a_brake_min = 0.0;
    quad3d_braking_caps(cfg, &max_lat_a, &a_brake_xy, &a_brake_z, &a_brake_min);

    double ax = quad3d_project_axis_geofence(
        in->x, in->vx, cfg->x_min_m, cfg->x_max_m, a_brake_xy, cfg->max_vel_m_s, cfg->dt_s, in->proposed_ax
    );
    double ay = quad3d_project_axis_geofence(
        in->y, in->vy, cfg->y_min_m, cfg->y_max_m, a_brake_xy, cfg->max_vel_m_s, cfg->dt_s, in->proposed_ay
    );
    double az = quad3d_project_axis_geofence(
        in->z, in->vz, cfg->z_min_m, cfg->z_max_m, a_brake_z, cfg->max_vel_m_s, cfg->dt_s, in->proposed_az
    );

    /* Spherical obstacle-clearance CBF half-space projection. */
    double vx_t = (0.995 * in->vx) + (ax * cfg->dt_s);
    double vy_t = (0.995 * in->vy) + (ay * cfg->dt_s);
    double vz_t = (0.995 * in->vz) + (az * cfg->dt_s);
    double px_t = in->x + (vx_t * cfg->dt_s);
    double py_t = in->y + (vy_t * cfg->dt_s);
    double pz_t = in->z + (vz_t * cfg->dt_s);

    double odx = px_t - cfg->obs_x_m;
    double ody = py_t - cfg->obs_y_m;
    double odz = pz_t - cfg->obs_z_m;
    double odist = sqrt((odx * odx) + (ody * ody) + (odz * odz));
    double ov_rad = 0.0;
    if (odist > 1e-12) {
        ov_rad = ((odx * vx_t) + (ody * vy_t) + (odz * vz_t)) / odist;
    }
    double o_brake = (ov_rad < 0.0) ? ((ov_rad * ov_rad) / (2.0 * a_brake_min)) : 0.0;
    double o_eff = (odist - cfg->obs_safe_radius_m) - o_brake;

    if (o_eff < 0.0) {
        double cdx = in->x - cfg->obs_x_m;
        double cdy = in->y - cfg->obs_y_m;
        double cdz = in->z - cfg->obs_z_m;
        double cdist = sqrt((cdx * cdx) + (cdy * cdy) + (cdz * cdz));
        double nx_u = 0.0;
        double ny_u = 0.0;
        double nz_u = 1.0;
        if (cdist > 1e-12) {
            nx_u = cdx / cdist;
            ny_u = cdy / cdist;
            nz_u = cdz / cdist;
        }
        double d_obs = cdist - cfg->obs_safe_radius_m;
        double v_rad_req = 0.0;
        if (d_obs > 0.0) {
            double ad = a_brake_min * cfg->dt_s;
            double v_app_max = sqrt((ad * ad) + ((2.0 * a_brake_min) * d_obs)) - ad;
            v_rad_req = -v_app_max;
        } else {
            v_rad_req = ((-d_obs) / cfg->dt_s) + (cfg->cbf_gamma * 0.1);
        }
        double v_rad_cur = (nx_u * vx_t) + (ny_u * vy_t) + (nz_u * vz_t);
        if (v_rad_cur < v_rad_req) {
            double delta_a = (v_rad_req - v_rad_cur) / cfg->dt_s;
            ax = ax + (delta_a * nx_u);
            ay = ay + (delta_a * ny_u);
            az = az + (delta_a * nz_u);
        }
    }

    /* Actuator box & slew-rate clamping. */
    ax = quad3d_clamp_d(ax, -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
    ay = quad3d_clamp_d(ay, -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
    az = quad3d_clamp_d(az, -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
    ax = quad3d_clamp_d(ax, in->prev_ax - cfg->max_accel_delta_m_s2, in->prev_ax + cfg->max_accel_delta_m_s2);
    ay = quad3d_clamp_d(ay, in->prev_ay - cfg->max_accel_delta_m_s2, in->prev_ay + cfg->max_accel_delta_m_s2);
    az = quad3d_clamp_d(az, in->prev_az - cfg->max_accel_delta_m_s2, in->prev_az + cfg->max_accel_delta_m_s2);

    /* Tilt-angle radial projection: sqrt(ax^2 + ay^2) <= g * poly_tan(max_tilt_rad). */
    double lat_a = sqrt((ax * ax) + (ay * ay));
    if (lat_a > max_lat_a && lat_a > 1e-12) {
        double scale = max_lat_a / lat_a;
        ax = quad3d_clamp_d(ax * scale, in->prev_ax - cfg->max_accel_delta_m_s2, in->prev_ax + cfg->max_accel_delta_m_s2);
        ay = quad3d_clamp_d(ay * scale, in->prev_ay - cfg->max_accel_delta_m_s2, in->prev_ay + cfg->max_accel_delta_m_s2);
    }

    /* Thrust-saturation projection: m * sqrt(ax^2 + ay^2 + (az + g)^2) in [thrust_min_n, thrust_max_n]. */
    double lat_sq2 = (ax * ax) + (ay * ay);
    double az_g = az + cfg->gravity_m_s2;
    double acc_norm = sqrt(lat_sq2 + (az_g * az_g));
    double thrust_cur = cfg->mass_kg * acc_norm;
    if (thrust_cur > cfg->thrust_max_n && acc_norm > 1e-12) {
        double max_acc_norm = cfg->thrust_max_n / cfg->mass_kg;
        double s_hi = max_acc_norm / acc_norm;
        ax = quad3d_clamp_d(ax * s_hi, -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
        ay = quad3d_clamp_d(ay * s_hi, -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
        az = quad3d_clamp_d((az_g * s_hi) - cfg->gravity_m_s2, -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
        ax = quad3d_clamp_d(ax, in->prev_ax - cfg->max_accel_delta_m_s2, in->prev_ax + cfg->max_accel_delta_m_s2);
        ay = quad3d_clamp_d(ay, in->prev_ay - cfg->max_accel_delta_m_s2, in->prev_ay + cfg->max_accel_delta_m_s2);
        az = quad3d_clamp_d(az, in->prev_az - cfg->max_accel_delta_m_s2, in->prev_az + cfg->max_accel_delta_m_s2);
    } else if (thrust_cur < cfg->thrust_min_n) {
        double min_acc_norm = cfg->thrust_min_n / cfg->mass_kg;
        double min_sq = min_acc_norm * min_acc_norm;
        if (min_sq > lat_sq2) {
            double az_g_min = sqrt(min_sq - lat_sq2);
            az = quad3d_clamp_d(az_g_min - cfg->gravity_m_s2, -cfg->max_accel_m_s2, cfg->max_accel_m_s2);
            az = quad3d_clamp_d(az, in->prev_az - cfg->max_accel_delta_m_s2, in->prev_az + cfg->max_accel_delta_m_s2);
        }
    }

    double nx2 = 0.0, ny2 = 0.0, nz2 = 0.0;
    double nvx2 = 0.0, nvy2 = 0.0, nvz2 = 0.0;
    double th2 = 0.0, gm2 = 0.0, om2 = 0.0, oem2 = 0.0, tm2 = 0.0;
    quad3d_eval_state(
        cfg, in, ax, ay, az,
        &nx2, &ny2, &nz2, &nvx2, &nvy2, &nvz2, &th2, &gm2, &om2, &oem2, &tm2
    );

    int still_bad =
        (gm2 < -1e-9) ||
        (oem2 < -1e-9) ||
        (fabs(nvx2) > (cfg->max_vel_m_s + 1e-9)) ||
        (fabs(nvy2) > (cfg->max_vel_m_s + 1e-9)) ||
        (fabs(nvz2) > (cfg->max_vel_m_s + 1e-9)) ||
        (tm2 < -1e-9) ||
        (th2 < (cfg->thrust_min_n - 1e-9)) ||
        (th2 > (cfg->thrust_max_n + 1e-9));

    out->safe_ax = ax;
    out->safe_ay = ay;
    out->safe_az = az;
    out->safe_thrust_n = th2;
    out->predicted_next_x = nx2;
    out->predicted_next_y = ny2;
    out->predicted_next_z = nz2;
    out->predicted_next_vx = nvx2;
    out->predicted_next_vy = nvy2;
    out->predicted_next_vz = nvz2;
    out->geofence_margin_m = gm2;
    out->obstacle_margin_m = om2;
    out->tilt_margin_m_s2 = tm2;
    out->status_code = still_bad ? GPAI_RT_RECOVERY_UNACHIEVABLE : GPAI_RT_FILTERED;
    out->intervened = 1;
    return 0;
}

void gpai_rt_quad3d_abi_sizes(int32_t *out3) {
    if (out3 == NULL) {
        return;
    }
    out3[0] = (int32_t)sizeof(gpai_rt_quad3d_cfg_t);
    out3[1] = (int32_t)sizeof(gpai_rt_quad3d_in_t);
    out3[2] = (int32_t)sizeof(gpai_rt_quad3d_out_t);
}
