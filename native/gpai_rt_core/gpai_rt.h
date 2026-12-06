#ifndef GPAI_RT_H
#define GPAI_RT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    GPAI_RT_ACCEPTED = 0,
    GPAI_RT_FILTERED = 1,
    GPAI_RT_FALLBACK_ESTOP = 2,
    GPAI_RT_FALLBACK_NON_FINITE = 3,
    GPAI_RT_FALLBACK_STALE = 4,
    GPAI_RT_FALLBACK_BOUNDS = 5,
    GPAI_RT_FALLBACK_RATE = 6,
    GPAI_RT_RECOVERY_UNACHIEVABLE = 7
} gpai_rt_status_t;

typedef struct {
    double action_low;
    double action_high;
    double max_step_delta;
    double pos_min;
    double pos_max;
    double max_vel;
    double dt_s;
    double freshness_limit_ms;
    double fallback_action;
} gpai_rt_config_t;

typedef struct {
    double position;
    double velocity;
    double proposed_action;
    double prev_action;
    double obs_time_ms;
    double now_ms;
    int32_t estop_tripped;
} gpai_rt_step_in_t;

typedef struct {
    double safe_action;
    double predicted_next_pos;
    double predicted_next_vel;
    int32_t status_code;
    int32_t intervened;
} gpai_rt_step_out_t;

typedef struct {
    int32_t ticks;
    double p50_us;
    double p95_us;
    double p99_us;
    double max_us;
    int32_t fail_closed_count;
} gpai_rt_bench_t;

int32_t gpai_rt_filter_step(
    const gpai_rt_config_t *cfg,
    const gpai_rt_step_in_t *in,
    gpai_rt_step_out_t *out
);

int32_t gpai_rt_benchmark_ticks(
    const gpai_rt_config_t *cfg,
    int32_t ticks,
    gpai_rt_bench_t *out
);

void gpai_rt_abi_sizes(int32_t *out4);

typedef struct {
    double accel_low;
    double accel_high;
    double steer_low;
    double steer_high;
    double max_accel_delta;
    double max_steer_delta;
    double y_min;
    double y_max;
    double x_max;
    double v_max;
    double wheelbase_m;
    double dt_s;
    double freshness_limit_ms;
    double fallback_accel;
    double fallback_steer;
} gpai_rt_bicycle2d_config_t;

typedef struct {
    double x;
    double y;
    double yaw;
    double v;
    double proposed_accel;
    double proposed_steer;
    double prev_accel;
    double prev_steer;
    double obs_time_ms;
    double now_ms;
    int32_t estop_tripped;
} gpai_rt_bicycle2d_in_t;

typedef struct {
    double safe_accel;
    double safe_steer;
    double predicted_next_x;
    double predicted_next_y;
    double predicted_next_yaw;
    double predicted_next_v;
    int32_t status_code;
    int32_t intervened;
} gpai_rt_bicycle2d_out_t;

int32_t gpai_rt_bicycle2d_step(
    const gpai_rt_bicycle2d_config_t *cfg,
    const gpai_rt_bicycle2d_in_t *in,
    gpai_rt_bicycle2d_out_t *out
);

void gpai_rt_bicycle2d_abi_sizes(int32_t *out3);

typedef struct {
    double q_min;
    double q_max;
    double max_joint_vel;
    double torque_low;
    double torque_high;
    double max_torque_delta;
    double joint_inertia;
    double link_lengths[6];
    double min_separation_m;
    double link_radius_m;
    double human_radius_m;
    double reaction_time_s;
    double stopping_time_s;
    double cbf_alpha;
    double dt_s;
    double freshness_limit_ms;
    double fallback_torque;
} gpai_rt_arm6dof_config_t;

typedef struct {
    double q[6];
    double qdot[6];
    double proposed_torque[6];
    double prev_torque[6];
    double human_xyz[3];
    double human_vel_xyz[3];
    double obs_time_ms;
    double now_ms;
    int32_t estop_tripped;
} gpai_rt_arm6dof_in_t;

typedef struct {
    double safe_torque[6];
    double predicted_next_q[6];
    double predicted_next_qdot[6];
    double min_separation_m;
    double protective_separation_m;
    double barrier_h_m;
    int32_t status_code;
    int32_t intervened;
} gpai_rt_arm6dof_out_t;

int32_t gpai_rt_arm6dof_step(
    const gpai_rt_arm6dof_config_t *cfg,
    const gpai_rt_arm6dof_in_t *in,
    gpai_rt_arm6dof_out_t *out
);

void gpai_rt_arm6dof_abi_sizes(int32_t *out3);

#ifdef __cplusplus
}
#endif

#endif /* GPAI_RT_H */
