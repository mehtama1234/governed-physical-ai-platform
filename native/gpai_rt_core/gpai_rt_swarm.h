#ifndef GPAI_RT_SWARM_H
#define GPAI_RT_SWARM_H

#include <stdint.h>

#include "gpai_rt.h"

#ifdef __cplusplus
extern "C" {
#endif

#define GPAI_SWARM_MAX_NEIGHBORS 4

typedef struct {
    double min_separation_m;
    double dead_neighbor_margin_m;
    double max_speed_m_s;
    double max_accel_m_s2;
    double max_vel_delta_m_s;
    double cbf_gamma;
    double tie_break_gain;
    double tie_break_eps;
    double dt_s;
    double freshness_limit_ms;
} gpai_rt_swarm_cfg_t;

typedef struct {
    double px;
    double py;
    double vx;
    double vy;
    double cmd_vx;
    double cmd_vy;
    double prev_vx;
    double prev_vy;
    double neighbor_px[GPAI_SWARM_MAX_NEIGHBORS];
    double neighbor_py[GPAI_SWARM_MAX_NEIGHBORS];
    double neighbor_vx[GPAI_SWARM_MAX_NEIGHBORS];
    double neighbor_vy[GPAI_SWARM_MAX_NEIGHBORS];
    double obs_time_ms;
    double now_ms;
    int32_t neighbor_alive[GPAI_SWARM_MAX_NEIGHBORS];
    int32_t num_neighbors;
    int32_t estop_tripped;
} gpai_rt_swarm_in_t;

typedef struct {
    double safe_vx;
    double safe_vy;
    double predicted_next_px;
    double predicted_next_py;
    double min_clearance_m;
    double min_braking_margin_m;
    double tie_break_deflection_m_s;
    int32_t status_code;
    int32_t intervened;
    int32_t critical_neighbor_idx;
    int32_t dead_neighbor_count;
} gpai_rt_swarm_out_t;

int32_t gpai_rt_swarm_step(
    const gpai_rt_swarm_cfg_t *cfg,
    const gpai_rt_swarm_in_t *in,
    gpai_rt_swarm_out_t *out
);

void gpai_rt_swarm_abi_sizes(int32_t *out3);

#ifdef __cplusplus
}
#endif

#endif /* GPAI_RT_SWARM_H */
