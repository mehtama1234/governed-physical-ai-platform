#ifndef GPAI_RT_QUAD3D_H
#define GPAI_RT_QUAD3D_H

#include <stdint.h>

#include "gpai_rt.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    double mass_kg;
    double gravity_m_s2;
    double x_min_m;
    double x_max_m;
    double y_min_m;
    double y_max_m;
    double z_min_m;
    double z_max_m;
    double max_vel_m_s;
    double max_accel_m_s2;
    double max_accel_delta_m_s2;
    double max_tilt_rad;
    double thrust_min_n;
    double thrust_max_n;
    double obs_x_m;
    double obs_y_m;
    double obs_z_m;
    double obs_safe_radius_m;
    double cbf_gamma;
    double dt_s;
    double freshness_limit_ms;
} gpai_rt_quad3d_cfg_t;

typedef struct {
    double x;
    double y;
    double z;
    double vx;
    double vy;
    double vz;
    double proposed_ax;
    double proposed_ay;
    double proposed_az;
    double prev_ax;
    double prev_ay;
    double prev_az;
    double obs_time_ms;
    double now_ms;
    int32_t estop_tripped;
} gpai_rt_quad3d_in_t;

typedef struct {
    double safe_ax;
    double safe_ay;
    double safe_az;
    double safe_thrust_n;
    double predicted_next_x;
    double predicted_next_y;
    double predicted_next_z;
    double predicted_next_vx;
    double predicted_next_vy;
    double predicted_next_vz;
    double geofence_margin_m;
    double obstacle_margin_m;
    double tilt_margin_m_s2;
    int32_t status_code;
    int32_t intervened;
} gpai_rt_quad3d_out_t;

int32_t gpai_rt_quad3d_step(
    const gpai_rt_quad3d_cfg_t *cfg,
    const gpai_rt_quad3d_in_t *in,
    gpai_rt_quad3d_out_t *out
);

void gpai_rt_quad3d_abi_sizes(int32_t *out3);

#ifdef __cplusplus
}
#endif

#endif /* GPAI_RT_QUAD3D_H */
