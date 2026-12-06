#ifndef GPAI_RT_SURGICAL_H
#define GPAI_RT_SURGICAL_H

#include <stdint.h>

#include "gpai_rt.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    double max_tip_speed_mm_s;
    double max_tip_accel_mm_s2;
    double max_vel_delta_mm_s;
    double max_tip_force_n;
    double force_warn_n;
    double safety_margin_mm;
    double cbf_gamma;
    double dt_s;
    double freshness_limit_ms;
} gpai_rt_surgical_cfg_t;

typedef struct {
    double x_mm;
    double y_mm;
    double z_mm;
    double vx_mm_s;
    double vy_mm_s;
    double vz_mm_s;
    double tip_force_n;
    double nf_x_mm;
    double nf_y_mm;
    double nf_z_mm;
    double nf_radius_mm;
    double cmd_vx_mm_s;
    double cmd_vy_mm_s;
    double cmd_vz_mm_s;
    double prev_vx_mm_s;
    double prev_vy_mm_s;
    double prev_vz_mm_s;
    double obs_time_ms;
    double now_ms;
    int32_t estop_tripped;
} gpai_rt_surgical_in_t;

typedef struct {
    double safe_vx_mm_s;
    double safe_vy_mm_s;
    double safe_vz_mm_s;
    double predicted_next_x_mm;
    double predicted_next_y_mm;
    double predicted_next_z_mm;
    double predicted_next_vx_mm_s;
    double predicted_next_vy_mm_s;
    double predicted_next_vz_mm_s;
    double vf_clearance_mm;
    double vf_margin_mm;
    double force_scale;
    int32_t status_code;
    int32_t intervened;
} gpai_rt_surgical_out_t;

int32_t gpai_rt_surgical_step(
    const gpai_rt_surgical_cfg_t *cfg,
    const gpai_rt_surgical_in_t *in,
    gpai_rt_surgical_out_t *out
);

void gpai_rt_surgical_abi_sizes(int32_t *out3);

#ifdef __cplusplus
}
#endif

#endif /* GPAI_RT_SURGICAL_H */
