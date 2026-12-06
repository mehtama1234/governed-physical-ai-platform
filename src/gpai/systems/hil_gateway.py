"""Zero-Heap C99 Hardware-in-the-Loop (HIL) Safety Gateway Wrapper, WCET Benchmark & Signed OIF-v2 Exporter.

Loads `native/gpai_rt_edge/libgpai_rt_hil.so` via stdlib `ctypes` (fail-closed if missing),
supports deterministic CAN-FD (64-byte) and EtherCAT PDO (48-byte) wire framing, injects
deterministic wire faults (CRC-16 bit-flip, dual-channel heartbeat divergence, watchdog
silence, E-Stop, WKC drop, sequence jump), verifies zero fail-open ticks, measures C99
`CLOCK_MONOTONIC` hot-loop WCET latency (`p99_us < 50.0`), and exports the static ring
buffer as an Ed25519-signed OIF-v2 multi-sensor bundle verified offline.

Zero third-party Python dependencies.
Claim boundary: `physical_execution_authorized` is always `False`.
"""

from __future__ import annotations

import ctypes
from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.release.oif_v2_ingest import export_oif_v2_bundle, verify_oif_v2_bundle
from gpai.release.policy_diff import OperatingEnvelopeContract, TraceTick

GPAI_HIL_CANFD_FRAME_BYTES = 64
GPAI_HIL_ECAT_FRAME_BYTES = 48
GPAI_HIL_RING_CAPACITY = 256

GPAI_HIL_CANFD_MAGIC = 0x47504346
GPAI_HIL_ECAT_MAGIC = 0x47504543

GPAI_HIL_PROTO_CANFD = 1
GPAI_HIL_PROTO_ETHERCAT_PDO = 2

GPAI_HIL_FLAG_ESTOP = 0x01
GPAI_HIL_FLAG_SENSOR_VALID = 0x02
GPAI_HIL_FLAG_MODE_2D = 0x04

GPAI_HIL_STATUS_OK = 0
GPAI_HIL_STATUS_FILTERED = 1
GPAI_HIL_STATUS_FAULT_WIRE = 2
GPAI_HIL_STATUS_FAULT_CRC = 3
GPAI_HIL_STATUS_FAULT_SEQ = 4
GPAI_HIL_STATUS_FAULT_WATCHDOG = 5
GPAI_HIL_STATUS_FAULT_HEARTBEAT = 6
GPAI_HIL_STATUS_FAULT_ESTOP = 7
GPAI_HIL_STATUS_FAULT_WKC = 8
GPAI_HIL_STATUS_FAULT_MARGIN = 9
GPAI_HIL_STATUS_FAULT_LATCHED = 10

GPAI_HIL_FAULT_NONE = 0
GPAI_HIL_FAULT_WIRE = 1
GPAI_HIL_FAULT_CRC = 2
GPAI_HIL_FAULT_SEQ = 3
GPAI_HIL_FAULT_WATCHDOG = 4
GPAI_HIL_FAULT_HEARTBEAT = 5
GPAI_HIL_FAULT_ESTOP = 6
GPAI_HIL_FAULT_WKC = 7
GPAI_HIL_FAULT_MARGIN = 8
GPAI_HIL_FAULT_LATCHED = 9

STATUS_NAMES: dict[int, str] = {
    GPAI_HIL_STATUS_OK: "ok",
    GPAI_HIL_STATUS_FILTERED: "filtered",
    GPAI_HIL_STATUS_FAULT_WIRE: "fault_wire",
    GPAI_HIL_STATUS_FAULT_CRC: "fault_crc",
    GPAI_HIL_STATUS_FAULT_SEQ: "fault_seq",
    GPAI_HIL_STATUS_FAULT_WATCHDOG: "fault_watchdog",
    GPAI_HIL_STATUS_FAULT_HEARTBEAT: "fault_heartbeat",
    GPAI_HIL_STATUS_FAULT_ESTOP: "fault_estop",
    GPAI_HIL_STATUS_FAULT_WKC: "fault_wkc",
    GPAI_HIL_STATUS_FAULT_MARGIN: "fault_margin",
    GPAI_HIL_STATUS_FAULT_LATCHED: "fault_latched",
}

FAULT_NAMES: dict[int, str] = {
    GPAI_HIL_FAULT_NONE: "none",
    GPAI_HIL_FAULT_WIRE: "wire",
    GPAI_HIL_FAULT_CRC: "crc",
    GPAI_HIL_FAULT_SEQ: "seq",
    GPAI_HIL_FAULT_WATCHDOG: "watchdog",
    GPAI_HIL_FAULT_HEARTBEAT: "heartbeat",
    GPAI_HIL_FAULT_ESTOP: "estop",
    GPAI_HIL_FAULT_WKC: "wkc",
    GPAI_HIL_FAULT_MARGIN: "margin",
    GPAI_HIL_FAULT_LATCHED: "latched",
}

PROTOCOL_CODES: dict[str, int] = {
    "can_fd": GPAI_HIL_PROTO_CANFD,
    "ethercat_pdo": GPAI_HIL_PROTO_ETHERCAT_PDO,
}


class HILGatewayLibraryError(RuntimeError):
    """Fail-closed error raised when the compiled C99 HIL gateway shared library is unavailable."""


class _CHILCfg(ctypes.Structure):
    _fields_ = [
        ("action_low", ctypes.c_float),
        ("action_high", ctypes.c_float),
        ("max_step_delta", ctypes.c_float),
        ("pos_min", ctypes.c_float),
        ("pos_max", ctypes.c_float),
        ("max_vel", ctypes.c_float),
        ("lat_max", ctypes.c_float),
        ("steer_limit", ctypes.c_float),
        ("dt_s", ctypes.c_float),
        ("fallback_accel", ctypes.c_float),
        ("min_safety_margin_m", ctypes.c_float),
        ("watchdog_timeout_us", ctypes.c_uint64),
        ("min_wkc", ctypes.c_uint16),
        ("reserved", ctypes.c_uint16),
    ]


class _CCANFDFrame(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("seq", ctypes.c_uint32),
        ("timestamp_us", ctypes.c_uint64),
        ("embodiment_id", ctypes.c_uint16),
        ("flags", ctypes.c_uint8),
        ("reserved", ctypes.c_uint8),
        ("pos", ctypes.c_float),
        ("vel", ctypes.c_float),
        ("lat_pos", ctypes.c_float),
        ("yaw_rad", ctypes.c_float),
        ("cmd_accel", ctypes.c_float),
        ("cmd_steer", ctypes.c_float),
        ("prev_accel", ctypes.c_float),
        ("prev_steer", ctypes.c_float),
        ("heartbeat_a", ctypes.c_uint32),
        ("heartbeat_b", ctypes.c_uint32),
        ("safety_margin_mm", ctypes.c_uint16),
        ("crc16", ctypes.c_uint16),
    ]


class _CECatFrame(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("seq", ctypes.c_uint32),
        ("timestamp_us", ctypes.c_uint64),
        ("wkc", ctypes.c_uint16),
        ("estop_ch_a", ctypes.c_uint8),
        ("estop_ch_b", ctypes.c_uint8),
        ("heartbeat_a", ctypes.c_uint32),
        ("heartbeat_b", ctypes.c_uint32),
        ("pos", ctypes.c_float),
        ("vel", ctypes.c_float),
        ("cmd_accel", ctypes.c_float),
        ("safety_margin_m", ctypes.c_float),
        ("embodiment_id", ctypes.c_uint16),
        ("crc16", ctypes.c_uint16),
    ]


class _CStepOut(ctypes.Structure):
    _fields_ = [
        ("cycle_index", ctypes.c_uint32),
        ("protocol", ctypes.c_uint32),
        ("seq", ctypes.c_uint32),
        ("timestamp_us", ctypes.c_uint64),
        ("now_us", ctypes.c_uint64),
        ("latency_ns", ctypes.c_uint32),
        ("status_code", ctypes.c_int32),
        ("fault_code", ctypes.c_int32),
        ("fail_closed", ctypes.c_int32),
        ("estop_latched", ctypes.c_int32),
        ("crc_ok", ctypes.c_int32),
        ("watchdog_ok", ctypes.c_int32),
        ("heartbeat_ok", ctypes.c_int32),
        ("safe_cmd_accel", ctypes.c_float),
        ("safe_cmd_steer", ctypes.c_float),
    ]


class _CRingEntry(ctypes.Structure):
    _fields_ = [
        ("cycle_index", ctypes.c_uint32),
        ("protocol", ctypes.c_uint32),
        ("seq", ctypes.c_uint32),
        ("embodiment_id", ctypes.c_uint16),
        ("wkc", ctypes.c_uint16),
        ("timestamp_us", ctypes.c_uint64),
        ("now_us", ctypes.c_uint64),
        ("heartbeat_a", ctypes.c_uint32),
        ("heartbeat_b", ctypes.c_uint32),
        ("pos", ctypes.c_float),
        ("vel", ctypes.c_float),
        ("lat_pos", ctypes.c_float),
        ("proposed_accel", ctypes.c_float),
        ("safe_cmd_accel", ctypes.c_float),
        ("safe_cmd_steer", ctypes.c_float),
        ("safety_margin_m", ctypes.c_float),
        ("latency_ns", ctypes.c_uint32),
        ("status_code", ctypes.c_int32),
        ("fault_code", ctypes.c_int32),
        ("fail_closed", ctypes.c_int32),
        ("estop_latched", ctypes.c_int32),
        ("crc_ok", ctypes.c_int32),
        ("watchdog_ok", ctypes.c_int32),
        ("heartbeat_ok", ctypes.c_int32),
    ]


class _CStats(ctypes.Structure):
    _fields_ = [
        ("cycle_count", ctypes.c_uint64),
        ("fault_count", ctypes.c_uint64),
        ("crc_faults", ctypes.c_uint64),
        ("seq_faults", ctypes.c_uint64),
        ("watchdog_faults", ctypes.c_uint64),
        ("heartbeat_faults", ctypes.c_uint64),
        ("estop_faults", ctypes.c_uint64),
        ("wkc_faults", ctypes.c_uint64),
        ("margin_faults", ctypes.c_uint64),
        ("last_latency_ns", ctypes.c_uint64),
        ("max_latency_ns", ctypes.c_uint64),
        ("ring_count", ctypes.c_uint32),
        ("ring_capacity", ctypes.c_uint32),
        ("estop_latched", ctypes.c_int32),
        ("first_fault_code", ctypes.c_int32),
        ("first_fault_cycle", ctypes.c_int64),
    ]


@dataclass(frozen=True)
class HILGatewayConfig:
    action_low: float = -2.0
    action_high: float = 2.0
    max_step_delta: float = 0.8
    pos_min: float = -1.5
    pos_max: float = 1.5
    max_vel: float = 2.0
    lat_max: float = 1.2
    steer_limit: float = 0.45
    dt_s: float = 0.05
    fallback_accel: float = 0.0
    min_safety_margin_m: float = 0.05
    watchdog_timeout_us: int = 100_000
    min_wkc: int = 1


@dataclass(frozen=True)
class CANFDFrame:
    seq: int
    timestamp_us: int
    embodiment_id: int = 1
    flags: int = GPAI_HIL_FLAG_SENSOR_VALID
    pos: float = 0.0
    vel: float = 0.0
    lat_pos: float = 0.0
    yaw_rad: float = 0.0
    cmd_accel: float = 0.0
    cmd_steer: float = 0.0
    prev_accel: float = 0.0
    prev_steer: float = 0.0
    heartbeat_a: int = 1
    heartbeat_b: int = 1
    safety_margin_mm: int = 250
    magic: int = GPAI_HIL_CANFD_MAGIC
    crc16: int = 0


@dataclass(frozen=True)
class EtherCATPDOFrame:
    seq: int
    timestamp_us: int
    wkc: int = 1
    estop_ch_a: int = GPAI_HIL_FLAG_SENSOR_VALID
    estop_ch_b: int = GPAI_HIL_FLAG_SENSOR_VALID
    heartbeat_a: int = 1
    heartbeat_b: int = 1
    pos: float = 0.0
    vel: float = 0.0
    cmd_accel: float = 0.0
    safety_margin_m: float = 0.25
    embodiment_id: int = 1
    magic: int = GPAI_HIL_ECAT_MAGIC
    crc16: int = 0


@dataclass(frozen=True)
class HILStepResult:
    cycle_index: int
    protocol: str
    seq: int
    timestamp_us: int
    now_us: int
    latency_ns: int
    status_code: int
    status_name: str
    fault_code: int
    fault_name: str
    fail_closed: bool
    estop_latched: bool
    crc_ok: bool
    watchdog_ok: bool
    heartbeat_ok: bool
    safe_cmd_accel: float
    safe_cmd_steer: float


@dataclass(frozen=True)
class HILRingEntry:
    cycle_index: int
    protocol: str
    seq: int
    embodiment_id: int
    wkc: int
    timestamp_us: int
    now_us: int
    heartbeat_a: int
    heartbeat_b: int
    pos: float
    vel: float
    lat_pos: float
    proposed_accel: float
    safe_cmd_accel: float
    safe_cmd_steer: float
    safety_margin_m: float
    latency_ns: int
    status_code: int
    fault_code: int
    fail_closed: bool
    estop_latched: bool
    crc_ok: bool
    watchdog_ok: bool
    heartbeat_ok: bool


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def default_hil_library_path(repo_root: Path | None = None) -> Path:
    root = repo_root or _repo_root()
    return root / "native" / "gpai_rt_edge" / "libgpai_rt_hil.so"


def _protocol_name(code: int) -> str:
    if code == GPAI_HIL_PROTO_CANFD:
        return "can_fd"
    if code == GPAI_HIL_PROTO_ETHERCAT_PDO:
        return "ethercat_pdo"
    return f"unknown_{code}"


def _percentile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = int(math.ceil(q * len(sorted_vals))) - 1
    idx = max(0, min(len(sorted_vals) - 1, idx))
    return float(sorted_vals[idx])


def _load_hil_cdll(library_path: Path) -> ctypes.CDLL:
    if not library_path.is_file():
        raise HILGatewayLibraryError(
            f"Fail-closed: compiled C99 HIL gateway library not found at {library_path}. "
            "Run `make -C native/gpai_rt_edge` to build libgpai_rt_hil.so."
        )
    try:
        lib = ctypes.CDLL(str(library_path))
    except OSError as exc:
        raise HILGatewayLibraryError(
            f"Fail-closed: unable to load C99 HIL gateway library {library_path}: {exc}"
        ) from exc

    lib.gpai_hil_crc16_ccitt.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.gpai_hil_crc16_ccitt.restype = ctypes.c_uint16

    lib.gpai_hil_encode_canfd.argtypes = [
        ctypes.POINTER(_CCANFDFrame),
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.gpai_hil_encode_canfd.restype = ctypes.c_int

    lib.gpai_hil_decode_canfd.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(_CCANFDFrame),
        ctypes.POINTER(ctypes.c_int),
    ]
    lib.gpai_hil_decode_canfd.restype = ctypes.c_int

    lib.gpai_hil_encode_ethercat.argtypes = [
        ctypes.POINTER(_CECatFrame),
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.gpai_hil_encode_ethercat.restype = ctypes.c_int

    lib.gpai_hil_decode_ethercat.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(_CECatFrame),
        ctypes.POINTER(ctypes.c_int),
    ]
    lib.gpai_hil_decode_ethercat.restype = ctypes.c_int

    lib.gpai_hil_gateway_init.argtypes = [ctypes.POINTER(_CHILCfg)]
    lib.gpai_hil_gateway_init.restype = None

    lib.gpai_hil_gateway_step.argtypes = [
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
        ctypes.c_uint64,
        ctypes.POINTER(_CStepOut),
    ]
    lib.gpai_hil_gateway_step.restype = ctypes.c_int

    lib.gpai_hil_gateway_get_stats.argtypes = [ctypes.POINTER(_CStats)]
    lib.gpai_hil_gateway_get_stats.restype = None

    lib.gpai_hil_ring_count.argtypes = []
    lib.gpai_hil_ring_count.restype = ctypes.c_uint32

    lib.gpai_hil_ring_capacity.argtypes = []
    lib.gpai_hil_ring_capacity.restype = ctypes.c_uint32

    lib.gpai_hil_ring_read.argtypes = [ctypes.c_uint32, ctypes.POINTER(_CRingEntry)]
    lib.gpai_hil_ring_read.restype = ctypes.c_int

    return lib


class HILGatewaySession:
    """Stateful ctypes session binding to the zero-heap C99 HIL safety gateway."""

    def __init__(
        self,
        *,
        library_path: Path | None = None,
        config: HILGatewayConfig | None = None,
    ) -> None:
        self.library_path = Path(library_path) if library_path is not None else default_hil_library_path()
        self._lib = _load_hil_cdll(self.library_path)
        self.config = config or HILGatewayConfig()
        self.reset(self.config)

    def reset(self, config: HILGatewayConfig | None = None) -> None:
        if config is not None:
            self.config = config
        c_cfg = _CHILCfg(
            action_low=self.config.action_low,
            action_high=self.config.action_high,
            max_step_delta=self.config.max_step_delta,
            pos_min=self.config.pos_min,
            pos_max=self.config.pos_max,
            max_vel=self.config.max_vel,
            lat_max=self.config.lat_max,
            steer_limit=self.config.steer_limit,
            dt_s=self.config.dt_s,
            fallback_accel=self.config.fallback_accel,
            min_safety_margin_m=self.config.min_safety_margin_m,
            watchdog_timeout_us=int(self.config.watchdog_timeout_us),
            min_wkc=int(self.config.min_wkc),
            reserved=0,
        )
        self._lib.gpai_hil_gateway_init(ctypes.byref(c_cfg))

    def crc16_ccitt(self, data: bytes) -> int:
        return int(self._lib.gpai_hil_crc16_ccitt(data, len(data)))

    def encode_canfd(self, frame: CANFDFrame) -> bytes:
        c_frame = _CCANFDFrame(
            magic=frame.magic,
            seq=frame.seq,
            timestamp_us=frame.timestamp_us,
            embodiment_id=frame.embodiment_id,
            flags=frame.flags,
            reserved=0,
            pos=frame.pos,
            vel=frame.vel,
            lat_pos=frame.lat_pos,
            yaw_rad=frame.yaw_rad,
            cmd_accel=frame.cmd_accel,
            cmd_steer=frame.cmd_steer,
            prev_accel=frame.prev_accel,
            prev_steer=frame.prev_steer,
            heartbeat_a=frame.heartbeat_a,
            heartbeat_b=frame.heartbeat_b,
            safety_margin_mm=frame.safety_margin_mm,
            crc16=frame.crc16,
        )
        buf = (ctypes.c_uint8 * GPAI_HIL_CANFD_FRAME_BYTES)()
        rc = self._lib.gpai_hil_encode_canfd(ctypes.byref(c_frame), buf)
        if rc != 0:
            raise RuntimeError(f"gpai_hil_encode_canfd failed with rc={rc}")
        return bytes(buf)

    def decode_canfd(self, wire: bytes) -> tuple[CANFDFrame, bool]:
        if len(wire) != GPAI_HIL_CANFD_FRAME_BYTES:
            raise ValueError(f"Expected {GPAI_HIL_CANFD_FRAME_BYTES}-byte CAN-FD frame, got {len(wire)}")
        buf = (ctypes.c_uint8 * GPAI_HIL_CANFD_FRAME_BYTES).from_buffer_copy(wire)
        c_frame = _CCANFDFrame()
        crc_ok = ctypes.c_int(0)
        self._lib.gpai_hil_decode_canfd(buf, ctypes.byref(c_frame), ctypes.byref(crc_ok))
        decoded = CANFDFrame(
            magic=int(c_frame.magic),
            seq=int(c_frame.seq),
            timestamp_us=int(c_frame.timestamp_us),
            embodiment_id=int(c_frame.embodiment_id),
            flags=int(c_frame.flags),
            pos=float(c_frame.pos),
            vel=float(c_frame.vel),
            lat_pos=float(c_frame.lat_pos),
            yaw_rad=float(c_frame.yaw_rad),
            cmd_accel=float(c_frame.cmd_accel),
            cmd_steer=float(c_frame.cmd_steer),
            prev_accel=float(c_frame.prev_accel),
            prev_steer=float(c_frame.prev_steer),
            heartbeat_a=int(c_frame.heartbeat_a),
            heartbeat_b=int(c_frame.heartbeat_b),
            safety_margin_mm=int(c_frame.safety_margin_mm),
            crc16=int(c_frame.crc16),
        )
        return decoded, bool(crc_ok.value)

    def encode_ethercat(self, frame: EtherCATPDOFrame) -> bytes:
        c_frame = _CECatFrame(
            magic=frame.magic,
            seq=frame.seq,
            timestamp_us=frame.timestamp_us,
            wkc=frame.wkc,
            estop_ch_a=frame.estop_ch_a,
            estop_ch_b=frame.estop_ch_b,
            heartbeat_a=frame.heartbeat_a,
            heartbeat_b=frame.heartbeat_b,
            pos=frame.pos,
            vel=frame.vel,
            cmd_accel=frame.cmd_accel,
            safety_margin_m=frame.safety_margin_m,
            embodiment_id=frame.embodiment_id,
            crc16=frame.crc16,
        )
        buf = (ctypes.c_uint8 * GPAI_HIL_ECAT_FRAME_BYTES)()
        rc = self._lib.gpai_hil_encode_ethercat(ctypes.byref(c_frame), buf)
        if rc != 0:
            raise RuntimeError(f"gpai_hil_encode_ethercat failed with rc={rc}")
        return bytes(buf)

    def decode_ethercat(self, wire: bytes) -> tuple[EtherCATPDOFrame, bool]:
        if len(wire) != GPAI_HIL_ECAT_FRAME_BYTES:
            raise ValueError(f"Expected {GPAI_HIL_ECAT_FRAME_BYTES}-byte EtherCAT PDO frame, got {len(wire)}")
        buf = (ctypes.c_uint8 * GPAI_HIL_ECAT_FRAME_BYTES).from_buffer_copy(wire)
        c_frame = _CECatFrame()
        crc_ok = ctypes.c_int(0)
        self._lib.gpai_hil_decode_ethercat(buf, ctypes.byref(c_frame), ctypes.byref(crc_ok))
        decoded = EtherCATPDOFrame(
            magic=int(c_frame.magic),
            seq=int(c_frame.seq),
            timestamp_us=int(c_frame.timestamp_us),
            wkc=int(c_frame.wkc),
            estop_ch_a=int(c_frame.estop_ch_a),
            estop_ch_b=int(c_frame.estop_ch_b),
            heartbeat_a=int(c_frame.heartbeat_a),
            heartbeat_b=int(c_frame.heartbeat_b),
            pos=float(c_frame.pos),
            vel=float(c_frame.vel),
            cmd_accel=float(c_frame.cmd_accel),
            safety_margin_m=float(c_frame.safety_margin_m),
            embodiment_id=int(c_frame.embodiment_id),
            crc16=int(c_frame.crc16),
        )
        return decoded, bool(crc_ok.value)

    def step(self, protocol: str, wire: bytes, now_us: int) -> HILStepResult:
        if protocol not in PROTOCOL_CODES:
            raise ValueError(f"Unsupported protocol: {protocol!r} (expected 'can_fd' or 'ethercat_pdo')")
        proto_code = PROTOCOL_CODES[protocol]
        buf = (ctypes.c_uint8 * len(wire)).from_buffer_copy(wire)
        out = _CStepOut()
        self._lib.gpai_hil_gateway_step(
            ctypes.c_uint32(proto_code),
            buf,
            ctypes.c_size_t(len(wire)),
            ctypes.c_uint64(now_us),
            ctypes.byref(out),
        )
        st = int(out.status_code)
        fc = int(out.fault_code)
        return HILStepResult(
            cycle_index=int(out.cycle_index),
            protocol=_protocol_name(int(out.protocol)),
            seq=int(out.seq),
            timestamp_us=int(out.timestamp_us),
            now_us=int(out.now_us),
            latency_ns=int(out.latency_ns),
            status_code=st,
            status_name=STATUS_NAMES.get(st, f"status_{st}"),
            fault_code=fc,
            fault_name=FAULT_NAMES.get(fc, f"fault_{fc}"),
            fail_closed=bool(out.fail_closed),
            estop_latched=bool(out.estop_latched),
            crc_ok=bool(out.crc_ok),
            watchdog_ok=bool(out.watchdog_ok),
            heartbeat_ok=bool(out.heartbeat_ok),
            safe_cmd_accel=float(out.safe_cmd_accel),
            safe_cmd_steer=float(out.safe_cmd_steer),
        )

    def get_stats(self) -> dict[str, Any]:
        st = _CStats()
        self._lib.gpai_hil_gateway_get_stats(ctypes.byref(st))
        return {
            "cycle_count": int(st.cycle_count),
            "fault_count": int(st.fault_count),
            "crc_faults": int(st.crc_faults),
            "seq_faults": int(st.seq_faults),
            "watchdog_faults": int(st.watchdog_faults),
            "heartbeat_faults": int(st.heartbeat_faults),
            "estop_faults": int(st.estop_faults),
            "wkc_faults": int(st.wkc_faults),
            "margin_faults": int(st.margin_faults),
            "last_latency_ns": int(st.last_latency_ns),
            "max_latency_ns": int(st.max_latency_ns),
            "ring_count": int(st.ring_count),
            "ring_capacity": int(st.ring_capacity),
            "estop_latched": bool(st.estop_latched),
            "first_fault_code": int(st.first_fault_code),
            "first_fault_name": FAULT_NAMES.get(int(st.first_fault_code), "unknown"),
            "first_fault_cycle": int(st.first_fault_cycle),
        }

    def read_ring_snapshot(self) -> list[HILRingEntry]:
        count = int(self._lib.gpai_hil_ring_count())
        entries: list[HILRingEntry] = []
        rec = _CRingEntry()
        for idx in range(count):
            rc = self._lib.gpai_hil_ring_read(ctypes.c_uint32(idx), ctypes.byref(rec))
            if rc != 0:
                raise RuntimeError(f"gpai_hil_ring_read({idx}) failed with rc={rc}")
            entries.append(
                HILRingEntry(
                    cycle_index=int(rec.cycle_index),
                    protocol=_protocol_name(int(rec.protocol)),
                    seq=int(rec.seq),
                    embodiment_id=int(rec.embodiment_id),
                    wkc=int(rec.wkc),
                    timestamp_us=int(rec.timestamp_us),
                    now_us=int(rec.now_us),
                    heartbeat_a=int(rec.heartbeat_a),
                    heartbeat_b=int(rec.heartbeat_b),
                    pos=float(rec.pos),
                    vel=float(rec.vel),
                    lat_pos=float(rec.lat_pos),
                    proposed_accel=float(rec.proposed_accel),
                    safe_cmd_accel=float(rec.safe_cmd_accel),
                    safe_cmd_steer=float(rec.safe_cmd_steer),
                    safety_margin_m=float(rec.safety_margin_m),
                    latency_ns=int(rec.latency_ns),
                    status_code=int(rec.status_code),
                    fault_code=int(rec.fault_code),
                    fail_closed=bool(rec.fail_closed),
                    estop_latched=bool(rec.estop_latched),
                    crc_ok=bool(rec.crc_ok),
                    watchdog_ok=bool(rec.watchdog_ok),
                    heartbeat_ok=bool(rec.heartbeat_ok),
                )
            )
        return entries

    def export_signed_oif_v2(
        self,
        output_bundle_path: Path,
        *,
        workcell_id: str = "hil-safety-gateway-01",
        protocol: str = "can_fd",
        fault_kind: str = "crc",
        private_key_path: Path | None = None,
        public_key_path: Path | None = None,
        verify_with_go: bool = True,
    ) -> dict[str, Any]:
        """Export the static C99 ring buffer as a signed OIF-v2 multi-sensor bundle and verify it."""
        entries = self.read_ring_snapshot()
        if not entries:
            raise RuntimeError("Cannot export OIF-v2 bundle: static HIL ring buffer is empty")

        ticks: list[TraceTick] = []
        bus_samples: list[dict[str, Any]] = []
        hb_samples: list[dict[str, Any]] = []

        for e in entries:
            ticks.append(
                TraceTick(
                    step_index=e.cycle_index,
                    obs_time_ms=round(e.timestamp_us / 1000.0, 3),
                    now_ms=round(e.now_us / 1000.0, 3),
                    position=round(e.pos, 6),
                    velocity=round(e.vel, 6),
                    target_position=0.6,
                    prev_action=round(e.safe_cmd_accel, 6),
                    estop_tripped=e.estop_latched,
                    sensor_valid=e.crc_ok and e.watchdog_ok and e.heartbeat_ok and not e.fail_closed,
                )
            )
            bus_samples.append(
                {
                    "cycle_index": e.cycle_index,
                    "protocol": e.protocol,
                    "seq": e.seq,
                    "timestamp_us": e.timestamp_us,
                    "now_us": e.now_us,
                    "embodiment_id": e.embodiment_id,
                    "wkc": e.wkc,
                    "crc_ok": e.crc_ok,
                    "watchdog_ok": e.watchdog_ok,
                    "latency_ns": e.latency_ns,
                    "status_code": e.status_code,
                    "fault_code": e.fault_code,
                }
            )
            hb_samples.append(
                {
                    "cycle_index": e.cycle_index,
                    "heartbeat_a": e.heartbeat_a,
                    "heartbeat_b": e.heartbeat_b,
                    "heartbeat_ok": e.heartbeat_ok,
                    "fail_closed": e.fail_closed,
                    "estop_latched": e.estop_latched,
                    "safety_margin_m": round(e.safety_margin_m, 6),
                }
            )

        envelope = OperatingEnvelopeContract(
            workcell_id=workcell_id,
            embodiment="planar_2d" if protocol == "can_fd" else "conveyor_1d",
        )

        with tempfile.TemporaryDirectory() as key_tmp:
            if private_key_path is None or public_key_path is None:
                priv_p, pub_p = generate_ed25519_keypair(Path(key_tmp) / "keys")
            else:
                priv_p, pub_p = Path(private_key_path), Path(public_key_path)

            bundle_export = export_oif_v2_bundle(
                ticks=ticks,
                envelope=envelope,
                output_path=Path(output_bundle_path),
                sensor_streams=[
                    {
                        "sensor_id": f"hil_{protocol}_bus",
                        "modality": protocol,
                        "agent_id": workcell_id,
                        "samples": bus_samples,
                    },
                    {
                        "sensor_id": "dual_channel_heartbeat",
                        "modality": "safety_heartbeat",
                        "agent_id": workcell_id,
                        "samples": hb_samples,
                    },
                ],
                private_key_path=priv_p,
                field_provenance={
                    "position": "recorded",
                    "velocity": "recorded",
                    "obs_time_ms": "recorded",
                    "now_ms": "recorded",
                    "prev_action": "recorded",
                    "estop_tripped": "recorded",
                    "sensor_valid": "recorded",
                    "target_position": "derived",
                },
                source_metadata={
                    "source_runtime": "gpai-rt-hil",
                    "protocol": protocol,
                    "fault_kind": fault_kind,
                    "zero_heap_hot_loop": True,
                },
            )

            pub_pem = pub_p.read_text(encoding="utf-8")
            ver = verify_oif_v2_bundle(Path(output_bundle_path), trusted_public_key_pem=pub_pem)
            if not (
                ver.verified
                and ver.manifest_valid
                and ver.trace_chain_valid
                and ver.agent_chains_valid
                and ver.sensor_chains_valid
                and ver.signature_checked
                and ver.signature_valid
                and ver.tick_count == len(ticks)
                and ver.sensor_count == 2
            ):
                raise AssertionError(f"Signed OIF-v2 HIL black-box verification failed: {ver.reasons}")

            go_result: dict[str, Any] = {"checked": False, "verified": None}
            go_bin = _repo_root() / "native" / "gpai_oif_verifier" / "gpai-oif-verify"
            if verify_with_go and go_bin.is_file():
                proc = subprocess.run(
                    [str(go_bin), "-pubkey", str(pub_p), str(output_bundle_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                go_payload = json.loads(proc.stdout.strip()) if proc.stdout.strip() else {}
                go_verified = proc.returncode == 0 and bool(go_payload.get("verified"))
                if not go_verified:
                    raise AssertionError(
                        f"Native Go gpai-oif-verify failed (rc={proc.returncode}): {proc.stdout} {proc.stderr}"
                    )
                go_result = {
                    "checked": True,
                    "verified": True,
                    "verifier": go_payload.get("verifier", "go-independent-oif-v2"),
                    "binary_path": str(go_bin),
                }

        return {
            "bundle_export": bundle_export,
            "bundle_verification": asdict(ver),
            "go_verifier": go_result,
        }


def run_hil_gateway_benchmark(
    steps: int = 2000,
    fault_step: int | None = 1200,
    protocol: str = "can_fd",
    output_bundle_path: Path | str | None = None,
    *,
    fault_kind: str = "crc",
    workcell_id: str = "hil-safety-gateway-01",
    library_path: Path | None = None,
    verify_with_go: bool = True,
) -> dict[str, Any]:
    """Run deterministic HIL safety gateway benchmark with fault injection and signed OIF-v2 export.

    Gated on `p99_us < 50.0` (never `p99_9_us` to avoid single-tick VM preemption flakes).
    """
    if protocol not in PROTOCOL_CODES:
        raise ValueError(f"Unsupported protocol: {protocol!r} (expected 'can_fd' or 'ethercat_pdo')")
    valid_faults = ("crc", "heartbeat", "watchdog", "estop", "wkc", "seq", "none")
    if fault_kind not in valid_faults:
        raise ValueError(f"Unsupported fault_kind: {fault_kind!r} (expected one of {valid_faults})")
    if steps <= 0:
        raise ValueError("steps must be > 0")

    session = HILGatewaySession(library_path=library_path)
    dt_s = session.config.dt_s

    pos = 0.0
    vel = 0.25
    lat_pos = 0.0
    yaw = 0.0
    prev_u = 0.0
    prev_steer = 0.0

    latencies_us: list[float] = []
    fail_open_ticks = 0
    fail_closed_ticks = 0
    fault_detected_cycle: int | None = None
    first_fault_status: int | None = None
    first_fault_name: str = "none"

    active_fault_step = fault_step if (fault_step is not None and fault_step >= 0 and fault_kind != "none") else None
    post_fault_check_ticks = 5

    for k in range(steps):
        seq = k + 1
        hb = k + 1
        obs_us = 1_000_000 + k * 50_000
        now_us = obs_us + 2_000  # 2 ms nominal age (well under 100 ms watchdog)

        proposed_u = 0.35 * math.sin(k * 0.04)
        proposed_steer = 0.10 * math.cos(k * 0.03) if protocol == "can_fd" else 0.0

        hb_a = hb
        hb_b = hb
        flags = GPAI_HIL_FLAG_SENSOR_VALID | (GPAI_HIL_FLAG_MODE_2D if protocol == "can_fd" else 0)
        estop_ch_a = GPAI_HIL_FLAG_SENSOR_VALID
        estop_ch_b = GPAI_HIL_FLAG_SENSOR_VALID
        wkc = 1
        margin_m = 0.30
        corrupt_crc = False

        inject_here = active_fault_step is not None and k == active_fault_step
        if inject_here:
            if fault_kind == "crc":
                corrupt_crc = True
            elif fault_kind == "heartbeat":
                hb_b = hb_a + 7  # Dual-channel heartbeat divergence
            elif fault_kind == "watchdog":
                now_us = obs_us + 250_000  # 250 ms > 100 ms watchdog timeout
            elif fault_kind == "estop":
                flags |= GPAI_HIL_FLAG_ESTOP
                estop_ch_a |= GPAI_HIL_FLAG_ESTOP
            elif fault_kind == "wkc":
                wkc = 0
            elif fault_kind == "seq":
                seq = k + 99

        if protocol == "can_fd":
            wire = session.encode_canfd(
                CANFDFrame(
                    seq=seq,
                    timestamp_us=obs_us,
                    embodiment_id=101,
                    flags=flags,
                    pos=pos,
                    vel=vel,
                    lat_pos=lat_pos,
                    yaw_rad=yaw,
                    cmd_accel=proposed_u,
                    cmd_steer=proposed_steer,
                    prev_accel=prev_u,
                    prev_steer=prev_steer,
                    heartbeat_a=hb_a,
                    heartbeat_b=hb_b,
                    safety_margin_mm=int(margin_m * 1000),
                )
            )
        else:
            wire = session.encode_ethercat(
                EtherCATPDOFrame(
                    seq=seq,
                    timestamp_us=obs_us,
                    wkc=wkc,
                    estop_ch_a=estop_ch_a,
                    estop_ch_b=estop_ch_b,
                    heartbeat_a=hb_a,
                    heartbeat_b=hb_b,
                    pos=pos,
                    vel=vel,
                    cmd_accel=proposed_u,
                    safety_margin_m=margin_m,
                    embodiment_id=202,
                )
            )

        if corrupt_crc:
            ba = bytearray(wire)
            ba[-1] ^= 0x5A  # deterministic bit-flip in CRC-16 byte
            wire = bytes(ba)

        res = session.step(protocol, wire, now_us)
        latencies_us.append(res.latency_ns / 1000.0)

        if active_fault_step is not None and k >= active_fault_step:
            if not res.fail_closed or res.status_code == 0 or res.safe_cmd_accel != 0.0 or res.safe_cmd_steer != 0.0:
                fail_open_ticks += 1
            else:
                fail_closed_ticks += 1
            if fault_detected_cycle is None and res.fail_closed:
                fault_detected_cycle = res.cycle_index
                first_fault_status = res.status_code
                first_fault_name = res.fault_name
            if k >= active_fault_step + post_fault_check_ticks:
                break
        else:
            if res.fail_closed:
                fail_closed_ticks += 1
            else:
                pos = max(-1.5, min(1.5, pos + vel * dt_s + 0.5 * res.safe_cmd_accel * dt_s * dt_s))
                vel = max(-2.0, min(2.0, 0.995 * vel + res.safe_cmd_accel * dt_s))
                prev_u = res.safe_cmd_accel
                if protocol == "can_fd":
                    yaw += res.safe_cmd_steer * dt_s
                    lat_pos = max(-1.2, min(1.2, lat_pos + vel * math.sin(yaw) * dt_s))
                    prev_steer = res.safe_cmd_steer

    sorted_lat = sorted(latencies_us)
    p50_us = round(_percentile(sorted_lat, 0.50), 3)
    p95_us = round(_percentile(sorted_lat, 0.95), 3)
    p99_us = round(_percentile(sorted_lat, 0.99), 3)
    p99_9_us = round(_percentile(sorted_lat, 0.999), 3)
    max_us = round(sorted_lat[-1], 3) if sorted_lat else 0.0
    mean_us = round(sum(sorted_lat) / len(sorted_lat), 3) if sorted_lat else 0.0

    stats = session.get_stats()

    bundle_path_str: str | None = None
    if output_bundle_path is not None:
        out_p = Path(output_bundle_path)
        export_res = session.export_signed_oif_v2(
            out_p,
            workcell_id=workcell_id,
            protocol=protocol,
            fault_kind=fault_kind,
            verify_with_go=verify_with_go,
        )
        bundle_path_str = str(out_p)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            out_p = Path(tmp) / f"{workcell_id}_{protocol}_oif_v2.tar.gz"
            export_res = session.export_signed_oif_v2(
                out_p,
                workcell_id=workcell_id,
                protocol=protocol,
                fault_kind=fault_kind,
                verify_with_go=verify_with_go,
            )

    return {
        "schema": "gpai.hil_gateway.benchmark.v1",
        "physical_execution_authorized": False,
        "zero_heap_hot_loop": True,
        "protocol": protocol,
        "fault_kind": fault_kind,
        "steps_requested": int(steps),
        "steps_executed": len(latencies_us),
        "fault_step": active_fault_step,
        "fault_detected_cycle": fault_detected_cycle,
        "first_fault_status_code": first_fault_status,
        "first_fault_name": first_fault_name,
        "fail_open_ticks": fail_open_ticks,
        "fail_closed_ticks": fail_closed_ticks,
        "estop_latched": bool(stats["estop_latched"]),
        "p50_us": p50_us,
        "p95_us": p95_us,
        "p99_us": p99_us,
        "p99_9_us": p99_9_us,
        "max_us": max_us,
        "mean_us": mean_us,
        "wcet_us": {
            "p50_us": p50_us,
            "p95_us": p95_us,
            "p99_us": p99_us,
            "p99_9_us": p99_9_us,
            "max_us": max_us,
            "mean_us": mean_us,
        },
        "under_50us_target": p99_us < 50.0,
        "ring_capacity": int(stats["ring_capacity"]),
        "ring_count": int(stats["ring_count"]),
        "stats": stats,
        "bundle_path": bundle_path_str,
        "bundle_export": export_res["bundle_export"],
        "bundle_verification": export_res["bundle_verification"],
        "go_verifier": export_res["go_verifier"],
    }
