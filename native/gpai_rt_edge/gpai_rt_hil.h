/*
 * GPAI v40.0.0 Zero-Heap C99 Hardware-in-the-Loop (HIL) Safety Gateway
 *
 * Deterministic CAN-FD (64-byte) and EtherCAT PDO (48-byte) packed wire-frame
 * encoding/decoding, CRC-16-CCITT verification, monotonic sequence tracking,
 * watchdog staleness detection, dual-channel heartbeat agreement, fail-closed
 * latching, and static ring-buffer flight recording.
 *
 * Zero dynamic allocation (no malloc/calloc/realloc/free anywhere).
 * Claim boundary: physical_execution_authorized = false (HIL/offline only).
 */

#ifndef GPAI_RT_HIL_H
#define GPAI_RT_HIL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GPAI_HIL_CANFD_FRAME_BYTES 64u
#define GPAI_HIL_ECAT_FRAME_BYTES  48u
#define GPAI_HIL_RING_CAPACITY     256u

#define GPAI_HIL_CANFD_MAGIC 0x47504346u /* "GPCF" */
#define GPAI_HIL_ECAT_MAGIC  0x47504543u /* "GPEC" */

#define GPAI_HIL_PROTO_CANFD        1u
#define GPAI_HIL_PROTO_ETHERCAT_PDO 2u

#define GPAI_HIL_FLAG_ESTOP        0x01u
#define GPAI_HIL_FLAG_SENSOR_VALID 0x02u
#define GPAI_HIL_FLAG_MODE_2D      0x04u

typedef enum {
    GPAI_HIL_STATUS_OK = 0,
    GPAI_HIL_STATUS_FILTERED = 1,
    GPAI_HIL_STATUS_FAULT_WIRE = 2,
    GPAI_HIL_STATUS_FAULT_CRC = 3,
    GPAI_HIL_STATUS_FAULT_SEQ = 4,
    GPAI_HIL_STATUS_FAULT_WATCHDOG = 5,
    GPAI_HIL_STATUS_FAULT_HEARTBEAT = 6,
    GPAI_HIL_STATUS_FAULT_ESTOP = 7,
    GPAI_HIL_STATUS_FAULT_WKC = 8,
    GPAI_HIL_STATUS_FAULT_MARGIN = 9,
    GPAI_HIL_STATUS_FAULT_LATCHED = 10
} gpai_hil_status_t;

typedef enum {
    GPAI_HIL_FAULT_NONE = 0,
    GPAI_HIL_FAULT_WIRE = 1,
    GPAI_HIL_FAULT_CRC = 2,
    GPAI_HIL_FAULT_SEQ = 3,
    GPAI_HIL_FAULT_WATCHDOG = 4,
    GPAI_HIL_FAULT_HEARTBEAT = 5,
    GPAI_HIL_FAULT_ESTOP = 6,
    GPAI_HIL_FAULT_WKC = 7,
    GPAI_HIL_FAULT_MARGIN = 8,
    GPAI_HIL_FAULT_LATCHED = 9
} gpai_hil_fault_t;

typedef struct {
    float action_low;
    float action_high;
    float max_step_delta;
    float pos_min;
    float pos_max;
    float max_vel;
    float lat_max;
    float steer_limit;
    float dt_s;
    float fallback_accel;
    float min_safety_margin_m;
    uint64_t watchdog_timeout_us;
    uint16_t min_wkc;
    uint16_t reserved;
} gpai_hil_cfg_t;

typedef struct {
    uint32_t magic;
    uint32_t seq;
    uint64_t timestamp_us;
    uint16_t embodiment_id;
    uint8_t flags;
    uint8_t reserved;
    float pos;
    float vel;
    float lat_pos;
    float yaw_rad;
    float cmd_accel;
    float cmd_steer;
    float prev_accel;
    float prev_steer;
    uint32_t heartbeat_a;
    uint32_t heartbeat_b;
    uint16_t safety_margin_mm;
    uint16_t crc16;
} gpai_hil_canfd_frame_t;

typedef struct {
    uint32_t magic;
    uint32_t seq;
    uint64_t timestamp_us;
    uint16_t wkc;
    uint8_t estop_ch_a;
    uint8_t estop_ch_b;
    uint32_t heartbeat_a;
    uint32_t heartbeat_b;
    float pos;
    float vel;
    float cmd_accel;
    float safety_margin_m;
    uint16_t embodiment_id;
    uint16_t crc16;
} gpai_hil_ecat_frame_t;

typedef struct {
    uint32_t cycle_index;
    uint32_t protocol;
    uint32_t seq;
    uint64_t timestamp_us;
    uint64_t now_us;
    uint32_t latency_ns;
    int32_t status_code;
    int32_t fault_code;
    int32_t fail_closed;
    int32_t estop_latched;
    int32_t crc_ok;
    int32_t watchdog_ok;
    int32_t heartbeat_ok;
    float safe_cmd_accel;
    float safe_cmd_steer;
} gpai_hil_step_out_t;

typedef struct {
    uint32_t cycle_index;
    uint32_t protocol;
    uint32_t seq;
    uint16_t embodiment_id;
    uint16_t wkc;
    uint64_t timestamp_us;
    uint64_t now_us;
    uint32_t heartbeat_a;
    uint32_t heartbeat_b;
    float pos;
    float vel;
    float lat_pos;
    float proposed_accel;
    float safe_cmd_accel;
    float safe_cmd_steer;
    float safety_margin_m;
    uint32_t latency_ns;
    int32_t status_code;
    int32_t fault_code;
    int32_t fail_closed;
    int32_t estop_latched;
    int32_t crc_ok;
    int32_t watchdog_ok;
    int32_t heartbeat_ok;
} gpai_hil_ring_entry_t;

typedef struct {
    uint64_t cycle_count;
    uint64_t fault_count;
    uint64_t crc_faults;
    uint64_t seq_faults;
    uint64_t watchdog_faults;
    uint64_t heartbeat_faults;
    uint64_t estop_faults;
    uint64_t wkc_faults;
    uint64_t margin_faults;
    uint64_t last_latency_ns;
    uint64_t max_latency_ns;
    uint32_t ring_count;
    uint32_t ring_capacity;
    int32_t estop_latched;
    int32_t first_fault_code;
    int64_t first_fault_cycle;
} gpai_hil_stats_t;

uint16_t gpai_hil_crc16_ccitt(const uint8_t *data, size_t len);

int gpai_hil_encode_canfd(
    const gpai_hil_canfd_frame_t *frame,
    uint8_t out_buf[GPAI_HIL_CANFD_FRAME_BYTES]
);

int gpai_hil_decode_canfd(
    const uint8_t in_buf[GPAI_HIL_CANFD_FRAME_BYTES],
    gpai_hil_canfd_frame_t *out_frame,
    int *out_crc_ok
);

int gpai_hil_encode_ethercat(
    const gpai_hil_ecat_frame_t *frame,
    uint8_t out_buf[GPAI_HIL_ECAT_FRAME_BYTES]
);

int gpai_hil_decode_ethercat(
    const uint8_t in_buf[GPAI_HIL_ECAT_FRAME_BYTES],
    gpai_hil_ecat_frame_t *out_frame,
    int *out_crc_ok
);

void gpai_hil_gateway_init(const gpai_hil_cfg_t *cfg);

int gpai_hil_gateway_step(
    uint32_t protocol,
    const uint8_t *wire_buf,
    size_t wire_len,
    uint64_t now_us,
    gpai_hil_step_out_t *out
);

void gpai_hil_gateway_get_stats(gpai_hil_stats_t *out_stats);
uint32_t gpai_hil_ring_count(void);
uint32_t gpai_hil_ring_capacity(void);
int gpai_hil_ring_read(uint32_t chronological_index, gpai_hil_ring_entry_t *out_entry);

#ifdef __cplusplus
}
#endif

#endif /* GPAI_RT_HIL_H */
