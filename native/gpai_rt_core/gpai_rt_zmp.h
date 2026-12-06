#ifndef GPAI_RT_ZMP_H
#define GPAI_RT_ZMP_H

#include <stdint.h>

#include "gpai_rt.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    double mass_kg;
    double com_height_m;
    double gravity_m_s2;
    double foot_half_len_m;
    double foot_half_wid_m;
    double mu_friction;
    double fz_min_n;
    double fz_max_n;
    double fx_max_n;
    double fy_max_n;
    double max_force_delta_n;
    double max_com_vel_m_s;
    double dt_s;
    double freshness_limit_ms;
    double fallback_fx_n;
    double fallback_fy_n;
    double fallback_fz_n;
} gpai_rt_zmp_config_t;

typedef struct {
    double com_x;
    double com_y;
    double com_vx;
    double com_vy;
    double proposed_fx;
    double proposed_fy;
    double proposed_fz;
    double prev_fx;
    double prev_fy;
    double prev_fz;
    double obs_time_ms;
    double now_ms;
    int32_t estop_tripped;
} gpai_rt_zmp_in_t;

typedef struct {
    double safe_fx;
    double safe_fy;
    double safe_fz;
    double predicted_next_x;
    double predicted_next_y;
    double predicted_next_vx;
    double predicted_next_vy;
    double zmp_x;
    double zmp_y;
    double friction_margin_n;
    double zmp_margin_m;
    int32_t status_code;
    int32_t intervened;
} gpai_rt_zmp_out_t;

int32_t gpai_rt_zmp_step(
    const gpai_rt_zmp_config_t *cfg,
    const gpai_rt_zmp_in_t *in,
    gpai_rt_zmp_out_t *out
);

void gpai_rt_zmp_abi_sizes(int32_t *out3);

#ifdef __cplusplus
}
#endif

#endif /* GPAI_RT_ZMP_H */
