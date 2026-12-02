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

#ifdef __cplusplus
}
#endif

#endif /* GPAI_RT_H */
