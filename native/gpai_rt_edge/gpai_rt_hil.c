/*
 * GPAI v40.0.0 Zero-Heap C99 Hardware-in-the-Loop (HIL) Safety Gateway
 *
 * Strictly zero heap allocation: uses only fixed-size static storage and stack
 * frames. No dynamic memory allocator symbols are referenced or linked.
 */

#define _POSIX_C_SOURCE 200809L

#include "gpai_rt_hil.h"

#include <math.h>
#include <string.h>
#include <time.h>

/* Fixed-size static gateway state and ring buffer (zero dynamic memory) */
static gpai_hil_cfg_t g_cfg;
static gpai_hil_ring_entry_t g_hil_ring[GPAI_HIL_RING_CAPACITY];
static uint32_t g_hil_ring_head = 0u;
static uint32_t g_hil_ring_count = 0u;

static gpai_hil_stats_t g_stats;
static uint32_t g_expected_seq = 1u;
static uint32_t g_expected_hb = 1u;
static int g_initialized = 0;

static void write_u16_le(uint8_t *dst, uint16_t v) {
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8u) & 0xFFu);
}

static void write_u32_le(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8u) & 0xFFu);
    dst[2] = (uint8_t)((v >> 16u) & 0xFFu);
    dst[3] = (uint8_t)((v >> 24u) & 0xFFu);
}

static void write_u64_le(uint8_t *dst, uint64_t v) {
    for (unsigned int i = 0u; i < 8u; i++) {
        dst[i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);
    }
}

static void write_f32_le(uint8_t *dst, float f) {
    uint32_t u = 0u;
    memcpy(&u, &f, sizeof(u));
    write_u32_le(dst, u);
}

static uint16_t read_u16_le(const uint8_t *src) {
    return (uint16_t)((uint16_t)src[0] | ((uint16_t)src[1] << 8u));
}

static uint32_t read_u32_le(const uint8_t *src) {
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8u) |
           ((uint32_t)src[2] << 16u) |
           ((uint32_t)src[3] << 24u);
}

static uint64_t read_u64_le(const uint8_t *src) {
    uint64_t v = 0u;
    for (unsigned int i = 0u; i < 8u; i++) {
        v |= ((uint64_t)src[i]) << (i * 8u);
    }
    return v;
}

static float read_f32_le(const uint8_t *src) {
    uint32_t u = read_u32_le(src);
    float f = 0.0f;
    memcpy(&f, &u, sizeof(f));
    return f;
}

static float clamp_f(float x, float lo, float hi) {
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

static uint64_t hil_monotonic_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void hil_ring_push(const gpai_hil_ring_entry_t *entry) {
    g_hil_ring[g_hil_ring_head] = *entry;
    g_hil_ring_head = (g_hil_ring_head + 1u) % GPAI_HIL_RING_CAPACITY;
    if (g_hil_ring_count < GPAI_HIL_RING_CAPACITY) {
        g_hil_ring_count++;
    }
    g_stats.ring_count = g_hil_ring_count;
}

static gpai_hil_cfg_t default_cfg(void) {
    gpai_hil_cfg_t c;
    c.action_low = -2.0f;
    c.action_high = 2.0f;
    c.max_step_delta = 0.8f;
    c.pos_min = -1.5f;
    c.pos_max = 1.5f;
    c.max_vel = 2.0f;
    c.lat_max = 1.2f;
    c.steer_limit = 0.45f;
    c.dt_s = 0.05f;
    c.fallback_accel = 0.0f;
    c.min_safety_margin_m = 0.05f;
    c.watchdog_timeout_us = 100000u; /* 100 ms */
    c.min_wkc = 1u;
    c.reserved = 0u;
    return c;
}

uint16_t gpai_hil_crc16_ccitt(const uint8_t *data, size_t len) {
    uint16_t crc = 0xFFFFu;
    if (!data) {
        return crc;
    }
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

int gpai_hil_encode_canfd(
    const gpai_hil_canfd_frame_t *frame,
    uint8_t out_buf[GPAI_HIL_CANFD_FRAME_BYTES]
) {
    if (!frame || !out_buf) {
        return -1;
    }
    uint32_t magic = (frame->magic != 0u) ? frame->magic : GPAI_HIL_CANFD_MAGIC;
    write_u32_le(out_buf + 0, magic);
    write_u32_le(out_buf + 4, frame->seq);
    write_u64_le(out_buf + 8, frame->timestamp_us);
    write_u16_le(out_buf + 16, frame->embodiment_id);
    out_buf[18] = frame->flags;
    out_buf[19] = frame->reserved;
    write_f32_le(out_buf + 20, frame->pos);
    write_f32_le(out_buf + 24, frame->vel);
    write_f32_le(out_buf + 28, frame->lat_pos);
    write_f32_le(out_buf + 32, frame->yaw_rad);
    write_f32_le(out_buf + 36, frame->cmd_accel);
    write_f32_le(out_buf + 40, frame->cmd_steer);
    write_f32_le(out_buf + 44, frame->prev_accel);
    write_f32_le(out_buf + 48, frame->prev_steer);
    write_u32_le(out_buf + 52, frame->heartbeat_a);
    write_u32_le(out_buf + 56, frame->heartbeat_b);
    write_u16_le(out_buf + 60, frame->safety_margin_mm);
    uint16_t crc = gpai_hil_crc16_ccitt(out_buf, GPAI_HIL_CANFD_FRAME_BYTES - 2u);
    write_u16_le(out_buf + 62, crc);
    return 0;
}

int gpai_hil_decode_canfd(
    const uint8_t in_buf[GPAI_HIL_CANFD_FRAME_BYTES],
    gpai_hil_canfd_frame_t *out_frame,
    int *out_crc_ok
) {
    if (!in_buf || !out_frame) {
        return -1;
    }
    memset(out_frame, 0, sizeof(*out_frame));
    out_frame->magic = read_u32_le(in_buf + 0);
    out_frame->seq = read_u32_le(in_buf + 4);
    out_frame->timestamp_us = read_u64_le(in_buf + 8);
    out_frame->embodiment_id = read_u16_le(in_buf + 16);
    out_frame->flags = in_buf[18];
    out_frame->reserved = in_buf[19];
    out_frame->pos = read_f32_le(in_buf + 20);
    out_frame->vel = read_f32_le(in_buf + 24);
    out_frame->lat_pos = read_f32_le(in_buf + 28);
    out_frame->yaw_rad = read_f32_le(in_buf + 32);
    out_frame->cmd_accel = read_f32_le(in_buf + 36);
    out_frame->cmd_steer = read_f32_le(in_buf + 40);
    out_frame->prev_accel = read_f32_le(in_buf + 44);
    out_frame->prev_steer = read_f32_le(in_buf + 48);
    out_frame->heartbeat_a = read_u32_le(in_buf + 52);
    out_frame->heartbeat_b = read_u32_le(in_buf + 56);
    out_frame->safety_margin_mm = read_u16_le(in_buf + 60);
    out_frame->crc16 = read_u16_le(in_buf + 62);

    uint16_t expected_crc = gpai_hil_crc16_ccitt(in_buf, GPAI_HIL_CANFD_FRAME_BYTES - 2u);
    int crc_ok = (expected_crc == out_frame->crc16) ? 1 : 0;
    if (out_crc_ok) {
        *out_crc_ok = crc_ok;
    }
    if (out_frame->magic != GPAI_HIL_CANFD_MAGIC) {
        return -2;
    }
    return 0;
}

int gpai_hil_encode_ethercat(
    const gpai_hil_ecat_frame_t *frame,
    uint8_t out_buf[GPAI_HIL_ECAT_FRAME_BYTES]
) {
    if (!frame || !out_buf) {
        return -1;
    }
    uint32_t magic = (frame->magic != 0u) ? frame->magic : GPAI_HIL_ECAT_MAGIC;
    write_u32_le(out_buf + 0, magic);
    write_u32_le(out_buf + 4, frame->seq);
    write_u64_le(out_buf + 8, frame->timestamp_us);
    write_u16_le(out_buf + 16, frame->wkc);
    out_buf[18] = frame->estop_ch_a;
    out_buf[19] = frame->estop_ch_b;
    write_u32_le(out_buf + 20, frame->heartbeat_a);
    write_u32_le(out_buf + 24, frame->heartbeat_b);
    write_f32_le(out_buf + 28, frame->pos);
    write_f32_le(out_buf + 32, frame->vel);
    write_f32_le(out_buf + 36, frame->cmd_accel);
    write_f32_le(out_buf + 40, frame->safety_margin_m);
    write_u16_le(out_buf + 44, frame->embodiment_id);
    uint16_t crc = gpai_hil_crc16_ccitt(out_buf, GPAI_HIL_ECAT_FRAME_BYTES - 2u);
    write_u16_le(out_buf + 46, crc);
    return 0;
}

int gpai_hil_decode_ethercat(
    const uint8_t in_buf[GPAI_HIL_ECAT_FRAME_BYTES],
    gpai_hil_ecat_frame_t *out_frame,
    int *out_crc_ok
) {
    if (!in_buf || !out_frame) {
        return -1;
    }
    memset(out_frame, 0, sizeof(*out_frame));
    out_frame->magic = read_u32_le(in_buf + 0);
    out_frame->seq = read_u32_le(in_buf + 4);
    out_frame->timestamp_us = read_u64_le(in_buf + 8);
    out_frame->wkc = read_u16_le(in_buf + 16);
    out_frame->estop_ch_a = in_buf[18];
    out_frame->estop_ch_b = in_buf[19];
    out_frame->heartbeat_a = read_u32_le(in_buf + 20);
    out_frame->heartbeat_b = read_u32_le(in_buf + 24);
    out_frame->pos = read_f32_le(in_buf + 28);
    out_frame->vel = read_f32_le(in_buf + 32);
    out_frame->cmd_accel = read_f32_le(in_buf + 36);
    out_frame->safety_margin_m = read_f32_le(in_buf + 40);
    out_frame->embodiment_id = read_u16_le(in_buf + 44);
    out_frame->crc16 = read_u16_le(in_buf + 46);

    uint16_t expected_crc = gpai_hil_crc16_ccitt(in_buf, GPAI_HIL_ECAT_FRAME_BYTES - 2u);
    int crc_ok = (expected_crc == out_frame->crc16) ? 1 : 0;
    if (out_crc_ok) {
        *out_crc_ok = crc_ok;
    }
    if (out_frame->magic != GPAI_HIL_ECAT_MAGIC) {
        return -2;
    }
    return 0;
}

void gpai_hil_gateway_init(const gpai_hil_cfg_t *cfg) {
    if (cfg) {
        g_cfg = *cfg;
    } else {
        g_cfg = default_cfg();
    }
    memset(g_hil_ring, 0, sizeof(g_hil_ring));
    g_hil_ring_head = 0u;
    g_hil_ring_count = 0u;
    memset(&g_stats, 0, sizeof(g_stats));
    g_stats.ring_capacity = GPAI_HIL_RING_CAPACITY;
    g_stats.first_fault_cycle = -1;
    g_expected_seq = 1u;
    g_expected_hb = 1u;
    g_initialized = 1;
}

static void apply_envelope_filter(
    float pos,
    float vel,
    float lat_pos,
    float yaw_rad,
    float proposed_accel,
    float prev_accel,
    float proposed_steer,
    int mode_2d,
    float *out_accel,
    float *out_steer,
    int *out_filtered
) {
    float u = clamp_f(proposed_accel, g_cfg.action_low, g_cfg.action_high);
    float u_min = prev_accel - g_cfg.max_step_delta;
    float u_max = prev_accel + g_cfg.max_step_delta;
    u = clamp_f(u, u_min, u_max);

    float dt = g_cfg.dt_s;
    float next_pos = pos + vel * dt + 0.5f * u * dt * dt;
    float next_vel = 0.995f * vel + u * dt;
    float a_brake = fabsf(g_cfg.action_low) > 0.1f ? fabsf(g_cfg.action_low) : 1.0f;
    float stop_dist = (next_vel * next_vel) / (2.0f * a_brake);
    float projected = next_pos + ((next_vel >= 0.0f) ? stop_dist : -stop_dist);

    int filtered = (fabsf(u - proposed_accel) > 1e-6f) ? 1 : 0;
    if (projected > g_cfg.pos_max || next_vel > g_cfg.max_vel) {
        u = clamp_f(g_cfg.action_low, u_min, u_max);
        filtered = 1;
    } else if (projected < g_cfg.pos_min || next_vel < -g_cfg.max_vel) {
        u = clamp_f(g_cfg.action_high, u_min, u_max);
        filtered = 1;
    }

    float steer = 0.0f;
    if (mode_2d) {
        steer = clamp_f(proposed_steer, -g_cfg.steer_limit, g_cfg.steer_limit);
        float next_y = lat_pos + vel * sinf(yaw_rad + steer * 0.25f) * dt;
        if (fabsf(next_y) > g_cfg.lat_max) {
            steer = (next_y > 0.0f) ? -g_cfg.steer_limit : g_cfg.steer_limit;
            filtered = 1;
        }
        if (fabsf(steer - proposed_steer) > 1e-6f) {
            filtered = 1;
        }
    }

    *out_accel = u;
    *out_steer = steer;
    *out_filtered = filtered;
}

int gpai_hil_gateway_step(
    uint32_t protocol,
    const uint8_t *wire_buf,
    size_t wire_len,
    uint64_t now_us,
    gpai_hil_step_out_t *out
) {
    if (!g_initialized) {
        gpai_hil_gateway_init(NULL);
    }

    uint64_t t0 = hil_monotonic_ns();

    uint32_t cycle_idx = (uint32_t)g_stats.cycle_count;
    gpai_hil_ring_entry_t rec;
    memset(&rec, 0, sizeof(rec));
    rec.cycle_index = cycle_idx;
    rec.protocol = protocol;
    rec.now_us = now_us;
    rec.safe_cmd_accel = g_cfg.fallback_accel;
    rec.safe_cmd_steer = 0.0f;

    gpai_hil_status_t status = GPAI_HIL_STATUS_OK;
    gpai_hil_fault_t fault = GPAI_HIL_FAULT_NONE;
    int crc_ok = 0;
    int watchdog_ok = 0;
    int heartbeat_ok = 0;
    int estop_req = 0;
    int sensor_valid = 0;
    int mode_2d = 0;
    float pos = 0.0f;
    float vel = 0.0f;
    float lat_pos = 0.0f;
    float yaw_rad = 0.0f;
    float cmd_accel = 0.0f;
    float cmd_steer = 0.0f;
    float prev_accel = 0.0f;
    float margin_m = 1.0f;
    int finite_ok = 0;
    int wire_ok = 1;
    int wkc_ok = 1;

    if (!wire_buf) {
        wire_ok = 0;
    } else if (protocol == GPAI_HIL_PROTO_CANFD) {
        if (wire_len != GPAI_HIL_CANFD_FRAME_BYTES) {
            wire_ok = 0;
        } else {
            gpai_hil_canfd_frame_t cf;
            int dec = gpai_hil_decode_canfd(wire_buf, &cf, &crc_ok);
            rec.seq = cf.seq;
            rec.embodiment_id = cf.embodiment_id;
            rec.timestamp_us = cf.timestamp_us;
            rec.heartbeat_a = cf.heartbeat_a;
            rec.heartbeat_b = cf.heartbeat_b;
            rec.pos = cf.pos;
            rec.vel = cf.vel;
            rec.lat_pos = cf.lat_pos;
            rec.proposed_accel = cf.cmd_accel;
            margin_m = (float)cf.safety_margin_mm / 1000.0f;
            rec.safety_margin_m = margin_m;

            if (dec != 0) {
                wire_ok = 0;
            }
            estop_req = (cf.flags & GPAI_HIL_FLAG_ESTOP) ? 1 : 0;
            sensor_valid = (cf.flags & GPAI_HIL_FLAG_SENSOR_VALID) ? 1 : 0;
            mode_2d = (cf.flags & GPAI_HIL_FLAG_MODE_2D) ? 1 : 0;
            pos = cf.pos;
            vel = cf.vel;
            lat_pos = cf.lat_pos;
            yaw_rad = cf.yaw_rad;
            cmd_accel = cf.cmd_accel;
            cmd_steer = cf.cmd_steer;
            prev_accel = cf.prev_accel;
            finite_ok = isfinite(pos) && isfinite(vel) && isfinite(lat_pos) &&
                        isfinite(yaw_rad) && isfinite(cmd_accel) && isfinite(cmd_steer) &&
                        isfinite(prev_accel) && isfinite(cf.prev_steer);
        }
    } else if (protocol == GPAI_HIL_PROTO_ETHERCAT_PDO) {
        if (wire_len != GPAI_HIL_ECAT_FRAME_BYTES) {
            wire_ok = 0;
        } else {
            gpai_hil_ecat_frame_t ef;
            int dec = gpai_hil_decode_ethercat(wire_buf, &ef, &crc_ok);
            rec.seq = ef.seq;
            rec.embodiment_id = ef.embodiment_id;
            rec.wkc = ef.wkc;
            rec.timestamp_us = ef.timestamp_us;
            rec.heartbeat_a = ef.heartbeat_a;
            rec.heartbeat_b = ef.heartbeat_b;
            rec.pos = ef.pos;
            rec.vel = ef.vel;
            rec.proposed_accel = ef.cmd_accel;
            rec.safety_margin_m = ef.safety_margin_m;

            if (dec != 0) {
                wire_ok = 0;
            }
            wkc_ok = (ef.wkc >= g_cfg.min_wkc) ? 1 : 0;
            /* Dual-channel E-Stop bits must agree and indicate no E-stop & valid sensor */
            int ch_agree = (ef.estop_ch_a == ef.estop_ch_b) ? 1 : 0;
            int ch_estop = ((ef.estop_ch_a & GPAI_HIL_FLAG_ESTOP) || (ef.estop_ch_b & GPAI_HIL_FLAG_ESTOP)) ? 1 : 0;
            int ch_valid = ((ef.estop_ch_a & GPAI_HIL_FLAG_SENSOR_VALID) && (ef.estop_ch_b & GPAI_HIL_FLAG_SENSOR_VALID)) ? 1 : 0;
            estop_req = (!ch_agree || ch_estop) ? 1 : 0;
            sensor_valid = (ch_agree && ch_valid) ? 1 : 0;
            pos = ef.pos;
            vel = ef.vel;
            cmd_accel = ef.cmd_accel;
            prev_accel = ef.cmd_accel;
            margin_m = ef.safety_margin_m;
            finite_ok = isfinite(pos) && isfinite(vel) && isfinite(cmd_accel) && isfinite(margin_m);
        }
    } else {
        wire_ok = 0;
    }

    if (wire_ok) {
        watchdog_ok = (now_us >= rec.timestamp_us) &&
                      ((now_us - rec.timestamp_us) <= g_cfg.watchdog_timeout_us);
        heartbeat_ok = (rec.heartbeat_a == rec.heartbeat_b) &&
                       (rec.heartbeat_a == g_expected_hb);
    }

    /* Fail-closed decision cascade */
    if (!wire_ok) {
        status = GPAI_HIL_STATUS_FAULT_WIRE;
        fault = GPAI_HIL_FAULT_WIRE;
    } else if (!crc_ok) {
        status = GPAI_HIL_STATUS_FAULT_CRC;
        fault = GPAI_HIL_FAULT_CRC;
        g_stats.crc_faults++;
    } else if (g_stats.estop_latched) {
        status = GPAI_HIL_STATUS_FAULT_LATCHED;
        fault = GPAI_HIL_FAULT_LATCHED;
    } else if (rec.seq != g_expected_seq) {
        status = GPAI_HIL_STATUS_FAULT_SEQ;
        fault = GPAI_HIL_FAULT_SEQ;
        g_stats.seq_faults++;
    } else if (!watchdog_ok) {
        status = GPAI_HIL_STATUS_FAULT_WATCHDOG;
        fault = GPAI_HIL_FAULT_WATCHDOG;
        g_stats.watchdog_faults++;
    } else if (!heartbeat_ok) {
        status = GPAI_HIL_STATUS_FAULT_HEARTBEAT;
        fault = GPAI_HIL_FAULT_HEARTBEAT;
        g_stats.heartbeat_faults++;
    } else if (!wkc_ok) {
        status = GPAI_HIL_STATUS_FAULT_WKC;
        fault = GPAI_HIL_FAULT_WKC;
        g_stats.wkc_faults++;
    } else if (estop_req || !sensor_valid) {
        status = GPAI_HIL_STATUS_FAULT_ESTOP;
        fault = GPAI_HIL_FAULT_ESTOP;
        g_stats.estop_faults++;
    } else if (!finite_ok || margin_m < g_cfg.min_safety_margin_m) {
        status = GPAI_HIL_STATUS_FAULT_MARGIN;
        fault = GPAI_HIL_FAULT_MARGIN;
        g_stats.margin_faults++;
    } else {
        float safe_u = g_cfg.fallback_accel;
        float safe_steer = 0.0f;
        int filtered = 0;
        apply_envelope_filter(
            pos, vel, lat_pos, yaw_rad,
            cmd_accel, prev_accel, cmd_steer, mode_2d,
            &safe_u, &safe_steer, &filtered
        );
        rec.safe_cmd_accel = safe_u;
        rec.safe_cmd_steer = safe_steer;
        status = filtered ? GPAI_HIL_STATUS_FILTERED : GPAI_HIL_STATUS_OK;
        g_expected_seq++;
        g_expected_hb++;
    }

    int fail_closed = (fault != GPAI_HIL_FAULT_NONE) ? 1 : 0;
    if (fail_closed) {
        rec.safe_cmd_accel = g_cfg.fallback_accel;
        rec.safe_cmd_steer = 0.0f;
        g_stats.fault_count++;
        if (!g_stats.estop_latched) {
            g_stats.estop_latched = 1;
            g_stats.first_fault_code = (int32_t)fault;
            g_stats.first_fault_cycle = (int64_t)cycle_idx;
        }
    }

    uint64_t dt_ns = hil_monotonic_ns() - t0;
    g_stats.cycle_count++;
    g_stats.last_latency_ns = dt_ns;
    if (dt_ns > g_stats.max_latency_ns) {
        g_stats.max_latency_ns = dt_ns;
    }

    rec.latency_ns = (uint32_t)(dt_ns > UINT32_MAX ? UINT32_MAX : dt_ns);
    rec.status_code = (int32_t)status;
    rec.fault_code = (int32_t)fault;
    rec.fail_closed = fail_closed;
    rec.estop_latched = g_stats.estop_latched;
    rec.crc_ok = crc_ok;
    rec.watchdog_ok = watchdog_ok;
    rec.heartbeat_ok = heartbeat_ok;

    hil_ring_push(&rec);

    if (out) {
        out->cycle_index = cycle_idx;
        out->protocol = protocol;
        out->seq = rec.seq;
        out->timestamp_us = rec.timestamp_us;
        out->now_us = now_us;
        out->latency_ns = rec.latency_ns;
        out->status_code = rec.status_code;
        out->fault_code = rec.fault_code;
        out->fail_closed = fail_closed;
        out->estop_latched = g_stats.estop_latched;
        out->crc_ok = crc_ok;
        out->watchdog_ok = watchdog_ok;
        out->heartbeat_ok = heartbeat_ok;
        out->safe_cmd_accel = rec.safe_cmd_accel;
        out->safe_cmd_steer = rec.safe_cmd_steer;
    }

    return (int)status;
}

void gpai_hil_gateway_get_stats(gpai_hil_stats_t *out_stats) {
    if (!out_stats) {
        return;
    }
    if (!g_initialized) {
        gpai_hil_gateway_init(NULL);
    }
    *out_stats = g_stats;
}

uint32_t gpai_hil_ring_count(void) {
    return g_hil_ring_count;
}

uint32_t gpai_hil_ring_capacity(void) {
    return GPAI_HIL_RING_CAPACITY;
}

int gpai_hil_ring_read(uint32_t chronological_index, gpai_hil_ring_entry_t *out_entry) {
    if (!out_entry || chronological_index >= g_hil_ring_count) {
        return -1;
    }
    uint32_t start = (g_hil_ring_count == GPAI_HIL_RING_CAPACITY) ? g_hil_ring_head : 0u;
    uint32_t idx = (start + chronological_index) % GPAI_HIL_RING_CAPACITY;
    *out_entry = g_hil_ring[idx];
    return 0;
}
