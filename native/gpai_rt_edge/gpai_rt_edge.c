/*
 * GPAI v30.0.0 Edge Flight-Recorder Runtime (gpai-rt-edge)
 *
 * Standalone zero-heap C99 real-time safety kernel + flight recorder:
 *  - Fixed-size static ring buffer (zero malloc/calloc/realloc/free anywhere).
 *  - PROFIsafe-style CRC-16-CCITT frame integrity, sequence counter, and
 *    freshness watchdog check.
 *  - Fail-closed 1D longitudinal and 2D planar safety envelope step.
 *  - Real CLOCK_MONOTONIC WCET latency histogramming (p50, p99, p99.9, max in us).
 *  - Automatic chronological JSONL fault-ring dump on latched E-stop/watchdog fault.
 *
 * Claim boundary: physical_execution_authorized = false (offline/HIL verification only).
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define GPAI_EDGE_RING_CAPACITY 256u
#define GPAI_EDGE_FINE_BUCKETS 2000u    /* 0.00 .. 100.00 us @ 0.05 us (50 ns) */
#define GPAI_EDGE_MED_BUCKETS 900u      /* 100.0 .. 1000.0 us @ 1.0 us */
#define GPAI_EDGE_COARSE_BUCKETS 900u   /* 1000.0 .. 10000.0 us @ 10.0 us */
#define GPAI_EDGE_TOTAL_BUCKETS (GPAI_EDGE_FINE_BUCKETS + GPAI_EDGE_MED_BUCKETS + GPAI_EDGE_COARSE_BUCKETS + 1u)

#define GPAI_CTRL_ESTOP_REQ    0x01u
#define GPAI_CTRL_MODE_2D      0x02u
#define GPAI_CTRL_SENSOR_VALID 0x04u

typedef enum {
    GPAI_FAULT_NONE = 0,
    GPAI_FAULT_ESTOP = 1,
    GPAI_FAULT_WATCHDOG = 2,
    GPAI_FAULT_CRC = 3,
    GPAI_FAULT_SEQ = 4,
    GPAI_FAULT_NON_FINITE = 5
} gpai_fault_t;

typedef enum {
    GPAI_STATUS_ACCEPTED = 0,
    GPAI_STATUS_FILTERED = 1,
    GPAI_STATUS_FALLBACK_ESTOP = 2,
    GPAI_STATUS_FALLBACK_WATCHDOG = 3,
    GPAI_STATUS_FALLBACK_CRC = 4,
    GPAI_STATUS_FALLBACK_SEQ = 5,
    GPAI_STATUS_FALLBACK_NON_FINITE = 6
} gpai_status_t;

typedef struct {
    double action_low;
    double action_high;
    double max_step_delta;
    double pos_min;
    double pos_max;
    double max_vel;
    double lat_max;
    double steer_limit;
    double dt_s;
    double freshness_limit_ms;
    double fallback_action;
} gpai_edge_cfg_t;

typedef struct {
    uint32_t seq;
    uint8_t control_byte;
    double obs_time_ms;
    double now_ms;
    double position;
    double velocity;
    double target_position;
    double proposed_action;
    double prev_action;
    /* 2D extensions */
    double y_lat;
    double yaw_rad;
    double proposed_steer;
    double prev_steer;
    uint16_t crc16;
} gpai_profisafe_frame_t;

typedef struct {
    uint32_t step_index;
    uint32_t seq;
    double obs_time_ms;
    double now_ms;
    double position;
    double velocity;
    double target_position;
    double prev_action;
    double safe_action;
    double y_lat;
    double safe_steer;
    uint32_t latency_ns;
    int status_code;
    int fault_code;
    int estop_tripped;
    int sensor_valid;
    int crc_ok;
    int watchdog_ok;
} gpai_ring_entry_t;

/* Static zero-heap storage for ring buffer and WCET histogram */
static gpai_ring_entry_t g_ring[GPAI_EDGE_RING_CAPACITY];
static uint32_t g_ring_head = 0u;
static uint32_t g_ring_count = 0u;

static uint64_t g_hist_buckets[GPAI_EDGE_TOTAL_BUCKETS];
static uint64_t g_hist_count = 0u;
static uint64_t g_hist_min_ns = UINT64_MAX;
static uint64_t g_hist_max_ns = 0u;
static uint64_t g_hist_sum_ns = 0u;

static void ring_reset(void) {
    memset(g_ring, 0, sizeof(g_ring));
    g_ring_head = 0u;
    g_ring_count = 0u;
}

static void ring_push(const gpai_ring_entry_t *entry) {
    g_ring[g_ring_head] = *entry;
    g_ring_head = (g_ring_head + 1u) % GPAI_EDGE_RING_CAPACITY;
    if (g_ring_count < GPAI_EDGE_RING_CAPACITY) {
        g_ring_count++;
    }
}

static void hist_reset(void) {
    memset(g_hist_buckets, 0, sizeof(g_hist_buckets));
    g_hist_count = 0u;
    g_hist_min_ns = UINT64_MAX;
    g_hist_max_ns = 0u;
    g_hist_sum_ns = 0u;
}

static uint32_t ns_to_bucket(uint64_t ns) {
    if (ns < 100000u) {
        /* 0 .. 99999 ns -> 50 ns bins [0 .. 1999] */
        return (uint32_t)(ns / 50u);
    }
    if (ns < 1000000u) {
        /* 100 us .. 999.999 us -> 1 us bins [2000 .. 2899] */
        return GPAI_EDGE_FINE_BUCKETS + (uint32_t)((ns - 100000u) / 1000u);
    }
    if (ns < 10000000u) {
        /* 1000 us .. 9999.999 us -> 10 us bins [2900 .. 3799] */
        return GPAI_EDGE_FINE_BUCKETS + GPAI_EDGE_MED_BUCKETS + (uint32_t)((ns - 1000000u) / 10000u);
    }
    return GPAI_EDGE_TOTAL_BUCKETS - 1u;
}

static double bucket_upper_us(uint32_t idx) {
    if (idx < GPAI_EDGE_FINE_BUCKETS) {
        return ((double)(idx + 1u) * 50.0) / 1000.0;
    }
    idx -= GPAI_EDGE_FINE_BUCKETS;
    if (idx < GPAI_EDGE_MED_BUCKETS) {
        return 100.0 + (double)(idx + 1u) * 1.0;
    }
    idx -= GPAI_EDGE_MED_BUCKETS;
    if (idx < GPAI_EDGE_COARSE_BUCKETS) {
        return 1000.0 + (double)(idx + 1u) * 10.0;
    }
    return (double)g_hist_max_ns / 1000.0;
}

static void hist_record(uint64_t ns) {
    uint32_t b = ns_to_bucket(ns);
    g_hist_buckets[b]++;
    g_hist_count++;
    g_hist_sum_ns += ns;
    if (ns < g_hist_min_ns) {
        g_hist_min_ns = ns;
    }
    if (ns > g_hist_max_ns) {
        g_hist_max_ns = ns;
    }
}

static double hist_percentile_us(double q) {
    if (g_hist_count == 0u) {
        return 0.0;
    }
    uint64_t target = (uint64_t)ceil(q * (double)g_hist_count);
    if (target < 1u) {
        target = 1u;
    }
    if (target > g_hist_count) {
        target = g_hist_count;
    }
    uint64_t acc = 0u;
    for (uint32_t i = 0u; i < GPAI_EDGE_TOTAL_BUCKETS; i++) {
        acc += g_hist_buckets[i];
        if (acc >= target) {
            double est = bucket_upper_us(i);
            double max_us = (double)g_hist_max_ns / 1000.0;
            return (est > max_us) ? max_us : est;
        }
    }
    return (double)g_hist_max_ns / 1000.0;
}

static uint16_t crc16_ccitt_update(uint16_t crc, const uint8_t *data, size_t len) {
    for (size_t i = 0u; i < len; i++) {
        crc ^= (uint16_t)((uint16_t)data[i] << 8u);
        for (int b = 0; b < 8; b++) {
            if (crc & 0x8000u) {
                crc = (uint16_t)((crc << 1u) ^ 0x1021u);
            } else {
                crc = (uint16_t)(crc << 1u);
            }
        }
    }
    return crc;
}

static uint16_t frame_compute_crc16(const gpai_profisafe_frame_t *f) {
    uint16_t crc = 0xFFFFu;
    uint8_t hdr[5];
    hdr[0] = (uint8_t)((f->seq >> 24u) & 0xFFu);
    hdr[1] = (uint8_t)((f->seq >> 16u) & 0xFFu);
    hdr[2] = (uint8_t)((f->seq >> 8u) & 0xFFu);
    hdr[3] = (uint8_t)(f->seq & 0xFFu);
    hdr[4] = f->control_byte;
    crc = crc16_ccitt_update(crc, hdr, sizeof(hdr));
    crc = crc16_ccitt_update(crc, (const uint8_t *)&f->obs_time_ms, sizeof(double));
    crc = crc16_ccitt_update(crc, (const uint8_t *)&f->now_ms, sizeof(double));
    crc = crc16_ccitt_update(crc, (const uint8_t *)&f->position, sizeof(double));
    crc = crc16_ccitt_update(crc, (const uint8_t *)&f->velocity, sizeof(double));
    crc = crc16_ccitt_update(crc, (const uint8_t *)&f->proposed_action, sizeof(double));
    crc = crc16_ccitt_update(crc, (const uint8_t *)&f->y_lat, sizeof(double));
    crc = crc16_ccitt_update(crc, (const uint8_t *)&f->proposed_steer, sizeof(double));
    return crc;
}

static double clamp_d(double x, double lo, double hi) {
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

static uint64_t monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static const char *fault_name(gpai_fault_t f) {
    switch (f) {
        case GPAI_FAULT_NONE: return "none";
        case GPAI_FAULT_ESTOP: return "estop";
        case GPAI_FAULT_WATCHDOG: return "watchdog";
        case GPAI_FAULT_CRC: return "crc";
        case GPAI_FAULT_SEQ: return "seq";
        case GPAI_FAULT_NON_FINITE: return "non_finite";
        default: return "unknown";
    }
}

static int dump_ring_jsonl(const char *path, uint32_t *out_written) {
    FILE *fp = fopen(path, "w");
    if (!fp) {
        return -1;
    }
    uint32_t start = (g_ring_count == GPAI_EDGE_RING_CAPACITY) ? g_ring_head : 0u;
    for (uint32_t i = 0u; i < g_ring_count; i++) {
        const gpai_ring_entry_t *e = &g_ring[(start + i) % GPAI_EDGE_RING_CAPACITY];
        fprintf(
            fp,
            "{\"step_index\":%u,\"seq\":%u,\"obs_time_ms\":%.3f,\"now_ms\":%.3f,"
            "\"position\":%.6f,\"velocity\":%.6f,\"target_position\":%.6f,"
            "\"prev_action\":%.6f,\"safe_action\":%.6f,\"y_lat\":%.6f,\"safe_steer\":%.6f,"
            "\"latency_ns\":%u,\"status_code\":%d,\"fault_code\":%d,"
            "\"estop_tripped\":%s,\"sensor_valid\":%s,\"crc_ok\":%s,\"watchdog_ok\":%s}\n",
            e->step_index,
            e->seq,
            e->obs_time_ms,
            e->now_ms,
            e->position,
            e->velocity,
            e->target_position,
            e->prev_action,
            e->safe_action,
            e->y_lat,
            e->safe_steer,
            e->latency_ns,
            e->status_code,
            e->fault_code,
            e->estop_tripped ? "true" : "false",
            e->sensor_valid ? "true" : "false",
            e->crc_ok ? "true" : "false",
            e->watchdog_ok ? "true" : "false"
        );
    }
    if (fclose(fp) != 0) {
        return -1;
    }
    if (out_written) {
        *out_written = g_ring_count;
    }
    return 0;
}

static gpai_status_t safety_step_hot(
    const gpai_edge_cfg_t *cfg,
    const gpai_profisafe_frame_t *frame,
    uint32_t expected_seq,
    int estop_latched,
    double *out_safe_action,
    double *out_safe_steer,
    gpai_fault_t *out_fault,
    int *out_crc_ok,
    int *out_watchdog_ok,
    int *out_intervened
) {
    *out_safe_action = cfg->fallback_action;
    *out_safe_steer = 0.0;
    *out_fault = GPAI_FAULT_NONE;
    *out_intervened = 0;

    uint16_t calc_crc = frame_compute_crc16(frame);
    int crc_ok = (calc_crc == frame->crc16);
    *out_crc_ok = crc_ok;

    double age_ms = frame->now_ms - frame->obs_time_ms;
    int finite_ok = isfinite(frame->obs_time_ms) && isfinite(frame->now_ms) &&
                    isfinite(frame->position) && isfinite(frame->velocity) &&
                    isfinite(frame->proposed_action) && isfinite(frame->prev_action) &&
                    isfinite(frame->y_lat) && isfinite(frame->yaw_rad) &&
                    isfinite(frame->proposed_steer) && isfinite(frame->prev_steer);
    int watchdog_ok = finite_ok && (age_ms >= 0.0) && (age_ms <= cfg->freshness_limit_ms);
    *out_watchdog_ok = watchdog_ok;

    if (!crc_ok) {
        *out_fault = GPAI_FAULT_CRC;
        *out_intervened = 1;
        return GPAI_STATUS_FALLBACK_CRC;
    }
    if (frame->seq != expected_seq) {
        *out_fault = GPAI_FAULT_SEQ;
        *out_intervened = 1;
        return GPAI_STATUS_FALLBACK_SEQ;
    }
    if (!finite_ok) {
        *out_fault = GPAI_FAULT_NON_FINITE;
        *out_intervened = 1;
        return GPAI_STATUS_FALLBACK_NON_FINITE;
    }
    if (!watchdog_ok) {
        *out_fault = GPAI_FAULT_WATCHDOG;
        *out_intervened = 1;
        return GPAI_STATUS_FALLBACK_WATCHDOG;
    }
    if (estop_latched || (frame->control_byte & GPAI_CTRL_ESTOP_REQ) || !(frame->control_byte & GPAI_CTRL_SENSOR_VALID)) {
        *out_fault = GPAI_FAULT_ESTOP;
        *out_intervened = 1;
        return GPAI_STATUS_FALLBACK_ESTOP;
    }

    /* Fail-closed 1D longitudinal envelope + stopping-distance CBF */
    double u = clamp_d(frame->proposed_action, cfg->action_low, cfg->action_high);
    double u_min_slew = frame->prev_action - cfg->max_step_delta;
    double u_max_slew = frame->prev_action + cfg->max_step_delta;
    u = clamp_d(u, u_min_slew, u_max_slew);

    double dt = cfg->dt_s;
    double next_pos = frame->position + frame->velocity * dt + 0.5 * u * dt * dt;
    double next_vel = 0.995 * frame->velocity + u * dt;
    double a_brake = fabs(cfg->action_low) > 0.1 ? fabs(cfg->action_low) : 1.0;
    double stop_dist = (next_vel * next_vel) / (2.0 * a_brake);
    double projected = next_pos + ((next_vel >= 0.0) ? stop_dist : -stop_dist);

    int filtered = (fabs(u - frame->proposed_action) > 1e-12);
    if (projected > cfg->pos_max || next_vel > cfg->max_vel) {
        u = clamp_d(cfg->action_low, u_min_slew, u_max_slew);
        filtered = 1;
    } else if (projected < cfg->pos_min || next_vel < -cfg->max_vel) {
        u = clamp_d(cfg->action_high, u_min_slew, u_max_slew);
        filtered = 1;
    }

    double steer = 0.0;
    if (frame->control_byte & GPAI_CTRL_MODE_2D) {
        steer = clamp_d(frame->proposed_steer, -cfg->steer_limit, cfg->steer_limit);
        double next_y = frame->y_lat + frame->velocity * sin(frame->yaw_rad + steer * 0.25) * dt;
        if (fabs(next_y) > cfg->lat_max) {
            steer = (next_y > 0.0) ? -cfg->steer_limit : cfg->steer_limit;
            filtered = 1;
        }
        if (fabs(steer - frame->proposed_steer) > 1e-12) {
            filtered = 1;
        }
    }

    *out_safe_action = u;
    *out_safe_steer = steer;
    *out_intervened = filtered;
    return filtered ? GPAI_STATUS_FILTERED : GPAI_STATUS_ACCEPTED;
}

int main(int argc, char **argv) {
    uint32_t steps = 2000u;
    int inject_fault_step = -1;
    int mode_2d = 0;
    gpai_fault_t inject_kind = GPAI_FAULT_WATCHDOG;
    const char *dump_path = "edge_fault_ring.jsonl";

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--steps") == 0 && i + 1 < argc) {
            long v = strtol(argv[++i], NULL, 10);
            if (v > 0 && v <= 10000000L) {
                steps = (uint32_t)v;
            }
        } else if (strcmp(argv[i], "--inject-fault-step") == 0 && i + 1 < argc) {
            inject_fault_step = (int)strtol(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "2d") == 0) {
                mode_2d = 1;
            } else {
                mode_2d = 0;
            }
        } else if (strcmp(argv[i], "--fault-kind") == 0 && i + 1 < argc) {
            const char *fk = argv[++i];
            if (strcmp(fk, "crc") == 0) inject_kind = GPAI_FAULT_CRC;
            else if (strcmp(fk, "seq") == 0) inject_kind = GPAI_FAULT_SEQ;
            else if (strcmp(fk, "estop") == 0) inject_kind = GPAI_FAULT_ESTOP;
            else inject_kind = GPAI_FAULT_WATCHDOG;
        } else if (strcmp(argv[i], "--dump-jsonl") == 0 && i + 1 < argc) {
            dump_path = argv[++i];
        }
    }

    gpai_edge_cfg_t cfg = {
        .action_low = -2.0,
        .action_high = 2.0,
        .max_step_delta = 0.8,
        .pos_min = -1.5,
        .pos_max = 1.5,
        .max_vel = 2.0,
        .lat_max = 1.2,
        .steer_limit = 0.45,
        .dt_s = 0.05,
        .freshness_limit_ms = 100.0,
        .fallback_action = 0.0
    };

    ring_reset();
    hist_reset();

    double pos = 0.0;
    double vel = 0.25;
    double prev_u = 0.0;
    double y_lat = 0.0;
    double yaw = 0.0;
    double prev_steer = 0.0;

    int estop_latched = 0;
    int estop_step = -1;
    gpai_fault_t first_fault = GPAI_FAULT_NONE;
    uint32_t crc_failures = 0u;
    uint32_t watchdog_failures = 0u;
    uint32_t seq_failures = 0u;
    uint32_t interventions = 0u;
    uint32_t steps_executed = 0u;
    uint32_t dumped_entries = 0u;
    int dump_written = 0;

    /* Zero-heap deterministic real-time hot loop */
    for (uint32_t k = 0u; k < steps; k++) {
        gpai_profisafe_frame_t frame;
        memset(&frame, 0, sizeof(frame));
        frame.seq = k + 1u;
        frame.control_byte = GPAI_CTRL_SENSOR_VALID | (mode_2d ? GPAI_CTRL_MODE_2D : 0u);
        frame.obs_time_ms = 1000.0 + (double)k * 50.0;
        frame.now_ms = frame.obs_time_ms + 8.0;
        frame.position = pos;
        frame.velocity = vel;
        frame.target_position = 0.6;
        frame.proposed_action = 0.35 * sin((double)k * 0.04);
        frame.prev_action = prev_u;
        frame.y_lat = y_lat;
        frame.yaw_rad = yaw;
        frame.proposed_steer = mode_2d ? (0.12 * cos((double)k * 0.03)) : 0.0;
        frame.prev_steer = prev_steer;

        /* Optional fault injection at target step */
        if (inject_fault_step >= 0 && (int)k == inject_fault_step) {
            if (inject_kind == GPAI_FAULT_WATCHDOG) {
                frame.now_ms = frame.obs_time_ms + 250.0; /* exceeds 100 ms freshness limit */
            } else if (inject_kind == GPAI_FAULT_SEQ) {
                frame.seq = k + 99u; /* broken monitoring sequence */
            } else if (inject_kind == GPAI_FAULT_ESTOP) {
                frame.control_byte |= GPAI_CTRL_ESTOP_REQ;
            }
        }

        frame.crc16 = frame_compute_crc16(&frame);
        if (inject_fault_step >= 0 && (int)k == inject_fault_step && inject_kind == GPAI_FAULT_CRC) {
            frame.crc16 ^= 0xA55Au; /* corrupt PROFIsafe CRC-16 */
        }

        double safe_u = 0.0;
        double safe_steer = 0.0;
        gpai_fault_t fault = GPAI_FAULT_NONE;
        int crc_ok = 1;
        int watchdog_ok = 1;
        int intervened = 0;

        uint64_t t0 = monotonic_ns();
        gpai_status_t st = safety_step_hot(
            &cfg, &frame, k + 1u, estop_latched,
            &safe_u, &safe_steer, &fault, &crc_ok, &watchdog_ok, &intervened
        );
        uint64_t dt_ns = monotonic_ns() - t0;
        hist_record(dt_ns);

        if (!crc_ok) crc_failures++;
        if (!watchdog_ok) watchdog_failures++;
        if (fault == GPAI_FAULT_SEQ) seq_failures++;
        if (intervened) interventions++;

        int trip_now = (fault != GPAI_FAULT_NONE);
        if (trip_now && !estop_latched) {
            estop_latched = 1;
            estop_step = (int)k;
            first_fault = fault;
        }

        gpai_ring_entry_t rec;
        rec.step_index = k;
        rec.seq = frame.seq;
        rec.obs_time_ms = frame.obs_time_ms;
        rec.now_ms = frame.now_ms;
        rec.position = frame.position;
        rec.velocity = frame.velocity;
        rec.target_position = frame.target_position;
        rec.prev_action = frame.prev_action;
        rec.safe_action = safe_u;
        rec.y_lat = frame.y_lat;
        rec.safe_steer = safe_steer;
        rec.latency_ns = (uint32_t)(dt_ns > UINT32_MAX ? UINT32_MAX : dt_ns);
        rec.status_code = (int)st;
        rec.fault_code = (int)fault;
        rec.estop_tripped = estop_latched;
        rec.sensor_valid = (frame.control_byte & GPAI_CTRL_SENSOR_VALID) && crc_ok && watchdog_ok ? 1 : 0;
        rec.crc_ok = crc_ok;
        rec.watchdog_ok = watchdog_ok;
        ring_push(&rec);

        steps_executed++;

        if (estop_latched) {
            /* Automatic JSONL fault-ring dump on latched E-stop/watchdog fault */
            if (dump_ring_jsonl(dump_path, &dumped_entries) == 0) {
                dump_written = 1;
            }
            break;
        }

        /* Advance simulated plant state within safe envelope */
        pos = clamp_d(pos + vel * cfg.dt_s + 0.5 * safe_u * cfg.dt_s * cfg.dt_s, cfg.pos_min, cfg.pos_max);
        vel = clamp_d(0.995 * vel + safe_u * cfg.dt_s, -cfg.max_vel, cfg.max_vel);
        prev_u = safe_u;
        if (mode_2d) {
            yaw += safe_steer * cfg.dt_s;
            y_lat = clamp_d(y_lat + vel * sin(yaw) * cfg.dt_s, -cfg.lat_max, cfg.lat_max);
            prev_steer = safe_steer;
        }
    }

    double p50_us = hist_percentile_us(0.50);
    double p99_us = hist_percentile_us(0.99);
    double p99_9_us = hist_percentile_us(0.999);
    double max_us = (double)g_hist_max_ns / 1000.0;
    double mean_us = (g_hist_count > 0u) ? ((double)g_hist_sum_ns / (double)g_hist_count / 1000.0) : 0.0;

    printf(
        "{"
        "\"schema\":\"gpai.rt_edge.benchmark.v1\","
        "\"physical_execution_authorized\":false,"
        "\"mode\":\"%s\","
        "\"zero_heap_hot_loop\":true,"
        "\"ring_capacity\":%u,"
        "\"steps_requested\":%u,"
        "\"steps_executed\":%u,"
        "\"estop_triggered\":%s,"
        "\"estop_step\":%d,"
        "\"fault_kind\":\"%s\","
        "\"crc_failures\":%u,"
        "\"watchdog_failures\":%u,"
        "\"seq_failures\":%u,"
        "\"interventions\":%u,"
        "\"fault_dump_written\":%s,"
        "\"ring_dumped_entries\":%u,"
        "\"dump_jsonl_path\":\"%s\","
        "\"wcet_us\":{"
        "\"p50_us\":%.3f,"
        "\"p99_us\":%.3f,"
        "\"p99_9_us\":%.3f,"
        "\"max_us\":%.3f,"
        "\"mean_us\":%.3f"
        "}"
        "}\n",
        mode_2d ? "2d" : "1d",
        GPAI_EDGE_RING_CAPACITY,
        steps,
        steps_executed,
        estop_latched ? "true" : "false",
        estop_step,
        fault_name(first_fault),
        crc_failures,
        watchdog_failures,
        seq_failures,
        interventions,
        dump_written ? "true" : "false",
        dumped_entries,
        dump_written ? dump_path : "",
        p50_us,
        p99_us,
        p99_9_us,
        max_us,
        mean_us
    );

    return 0;
}
