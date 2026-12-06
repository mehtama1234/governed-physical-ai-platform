#ifndef GPAI_RT_AUV_H
#define GPAI_RT_AUV_H

#include <stdint.h>

#include "gpai_rt.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    double min_depth_m;
    double max_depth_m;
    double min_seabed_clearance_m;
    double max_tether_radius_m;
    double max_vel_m_s;
    double max_accel_m_s2;
    double max_accel_delta_m_s2;
    double safe_ascent_accel_m_s2;
    double current_drag_gain;
    double cbf_gamma;
    double dt_s;
    double freshness_limit_ms;
} gpai_rt_auv_cfg_t;

typedef struct {
    double x;
    double y;
    double depth_z;
    double vx;
    double vy;
    double vz;
    double cur_x;
    double cur_y;
    double cur_z;
    double seabed_z_m;
    double ax;
    double ay;
    double az;
    double prev_ax;
    double prev_ay;
    double prev_az;
    double obs_time_ms;
    double now_ms;
    int32_t estop_tripped;
} gpai_rt_auv_in_t;

typedef struct {
    double safe_ax;
    double safe_ay;
    double safe_az;
    double predicted_next_x;
    double predicted_next_y;
    double predicted_next_depth_z;
    double predicted_next_vx;
    double predicted_next_vy;
    double predicted_next_vz;
    double depth_margin_m;
    double seabed_margin_m;
    double tether_margin_m;
    double current_comp_norm_m_s2;
    int32_t status_code;
    int32_t intervened;
} gpai_rt_auv_out_t;

int32_t gpai_rt_auv_step(
    const gpai_rt_auv_cfg_t *cfg,
    const gpai_rt_auv_in_t *in,
    gpai_rt_auv_out_t *out
);

void gpai_rt_auv_abi_sizes(int32_t *out3);

#ifdef __cplusplus
}
#endif

#endif /* GPAI_RT_AUV_H */
