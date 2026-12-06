#ifndef GPAI_RT_RPO_H
#define GPAI_RT_RPO_H

#include <stdint.h>

#include "gpai_rt.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    double max_accel_m_s2;
    double max_accel_delta_m_s2;
    double cam_retreat_accel_m_s2;
    double koz_radius_m;
    double safety_margin_m;
    double corridor_range_m;
    double corridor_tan_half_angle;
    double plume_range_m;
    double plume_min_scale;
    double min_cam_fuel_dv_m_s;
    double cbf_gamma;
    double dt_s;
    double freshness_limit_ms;
} gpai_rt_rpo_cfg_t;

typedef struct {
    double rx_m;
    double ry_m;
    double rz_m;
    double vx_m_s;
    double vy_m_s;
    double vz_m_s;
    double fuel_dv_m_s;
    double ax_m_s2;
    double ay_m_s2;
    double az_m_s2;
    double prev_ax;
    double prev_ay;
    double prev_az;
    double obs_time_ms;
    double now_ms;
    int32_t estop_tripped;
} gpai_rt_rpo_in_t;

typedef struct {
    double safe_ax_m_s2;
    double safe_ay_m_s2;
    double safe_az_m_s2;
    double predicted_next_rx_m;
    double predicted_next_ry_m;
    double predicted_next_rz_m;
    double predicted_next_vx_m_s;
    double predicted_next_vy_m_s;
    double predicted_next_vz_m_s;
    double koz_clearance_m;
    double koz_margin_m;
    double corridor_margin_m;
    double plume_scale;
    int32_t status_code;
    int32_t intervened;
} gpai_rt_rpo_out_t;

int32_t gpai_rt_rpo_step(
    const gpai_rt_rpo_cfg_t *cfg,
    const gpai_rt_rpo_in_t *in,
    gpai_rt_rpo_out_t *out
);

void gpai_rt_rpo_abi_sizes(int32_t *out3);

#ifdef __cplusplus
}
#endif

#endif /* GPAI_RT_RPO_H */
