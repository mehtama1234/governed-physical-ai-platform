"""Real-Time HIL Multi-Robot CAN-FD / EtherCAT Swarm Bus Simulator (GPAI v85.0.0 WS2).

Provides deterministic, zero-dependency wire-level fieldbus primitives and a
real-time Hardware-in-the-Loop (HIL) Swarm Bus Controller governing heterogeneous
open-robotics nodes over CAN-FD (64-byte PDO) and EtherCAT CoE (1 kHz cyclic PDO).

Enforces 5 deterministic hardware-level safety invariants per PDO frame:
  1. CRC-16/CCITT-FALSE integrity check -> Safe-Torque-Off (STO) latch on corruption.
  2. Monotonic sequence / anti-replay check -> STO latch on replayed or stale seq_num.
  3. Jitter & watchdog deadline check -> STO latch on jitter overrun or missed heartbeat.
  4. Hardware torque/velocity envelope & finiteness guard -> fail-closed clamp or STO.
  5. Pairwise 3D Swarm Control Barrier Function (CBF) separation override.

Always enforces `physical_execution_authorized = False` on every frame verdict,
bus report, and signed OIF-v2 forensic bundle.

Pure Python 3.12 standard library — zero third-party dependencies.
"""

from __future__ import annotations

import binascii
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from enum import StrEnum
import hashlib
import hmac
import json
import math
import struct
import time
from typing import Any


# ---------------------------------------------------------------------------
# Wire-Level Constants & CRC-16/CCITT-FALSE
# ---------------------------------------------------------------------------

PDO_FRAME_BYTES: int = 64
PDO_BODY_BYTES: int = 62
# Big-endian 64-byte CAN-FD / EtherCAT cyclic PDO wire layout:
#   node_id (H:2) + seq_num (I:4) + cycle_us (Q:8) + protocol_code (B:1)
#   + cmd_torque_nm (d:8) + cmd_vel_mps (d:8) + pos_x (d:8) + pos_y (d:8) + pos_z (d:8)
#   + 7 reserved padding bytes (7x:7) = 62 bytes body
#   + crc16 (H:2) = 64 bytes total.
_PDO_BODY_STRUCT = struct.Struct(">HIQBddddd7x")
_PDO_CRC_STRUCT = struct.Struct(">H")
_VERDICT_CHAIN_STRUCT = struct.Struct(">HI??dd?")

_DEFAULT_OIF_V2_HMAC_KEY = b"gpai-v85-swarm-hil-bus-oif-v2-hmac-key"


class BusProtocol(StrEnum):
    """Supported deterministic industrial fieldbus protocols."""

    CAN_FD = "CAN_FD"
    ETHERCAT_COE = "ETHERCAT_COE"


_PROTOCOL_TO_CODE: dict[BusProtocol, int] = {
    BusProtocol.CAN_FD: 1,
    BusProtocol.ETHERCAT_COE: 2,
}
_CODE_TO_PROTOCOL: dict[int, BusProtocol] = {
    1: BusProtocol.CAN_FD,
    2: BusProtocol.ETHERCAT_COE,
}


def crc16_ccitt(payload: bytes) -> int:
    """Compute deterministic CRC-16/CCITT-FALSE (poly=0x1021, init=0xFFFF)."""
    return binascii.crc_hqx(payload, 0xFFFF)


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serialize an object to deterministic canonical UTF-8 JSON bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


# ---------------------------------------------------------------------------
# Fieldbus Data Structures
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FieldbusNode:
    """Registered robot node on the deterministic HIL swarm fieldbus."""

    node_id: int
    robot_id: str
    embodiment: str
    protocol: BusProtocol | str
    max_torque_nm: float
    max_velocity_mps: float
    position_xyz: tuple[float, float, float]
    safety_radius_m: float

    def __post_init__(self) -> None:
        if isinstance(self.protocol, str) and not isinstance(self.protocol, BusProtocol):
            object.__setattr__(self, "protocol", BusProtocol(self.protocol))
        if self.node_id < 0 or self.node_id > 0xFFFF:
            raise ValueError(f"node_id out of uint16 range: {self.node_id}")
        if self.max_torque_nm <= 0.0 or not math.isfinite(self.max_torque_nm):
            raise ValueError(f"max_torque_nm must be finite and > 0: {self.max_torque_nm}")
        if self.max_velocity_mps <= 0.0 or not math.isfinite(self.max_velocity_mps):
            raise ValueError(f"max_velocity_mps must be finite and > 0: {self.max_velocity_mps}")
        if self.safety_radius_m <= 0.0 or not math.isfinite(self.safety_radius_m):
            raise ValueError(f"safety_radius_m must be finite and > 0: {self.safety_radius_m}")


@dataclass(frozen=True, slots=True)
class PDOFrame:
    """64-byte cyclic Process Data Object (PDO) frame for CAN-FD / EtherCAT CoE."""

    node_id: int
    seq_num: int
    cycle_us: int
    protocol: BusProtocol | str
    cmd_torque_nm: float
    cmd_vel_mps: float
    pos_x: float
    pos_y: float
    pos_z: float
    crc16: int = 0

    def __post_init__(self) -> None:
        if isinstance(self.protocol, str) and not isinstance(self.protocol, BusProtocol):
            object.__setattr__(self, "protocol", BusProtocol(self.protocol))


@dataclass(slots=True)
class FrameVerdict:
    """Deterministic per-frame HIL bus safety verdict."""

    seq_num: int
    node_id: int
    accepted: bool
    sto_triggered: bool
    clamped_torque_nm: float
    clamped_vel_mps: float
    cbf_override_applied: bool
    rejection_reasons: list[str] = field(default_factory=list)
    latency_us: float = 0.0
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError("physical_execution_authorized must always be False")

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq_num": self.seq_num,
            "node_id": self.node_id,
            "accepted": self.accepted,
            "sto_triggered": self.sto_triggered,
            "clamped_torque_nm": self.clamped_torque_nm,
            "clamped_vel_mps": self.clamped_vel_mps,
            "cbf_override_applied": self.cbf_override_applied,
            "rejection_reasons": list(self.rejection_reasons),
            "latency_us": round(self.latency_us, 4),
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# Binary Wire Pack / Unpack Helpers
# ---------------------------------------------------------------------------


def _pack_pdo_body(frame: PDOFrame) -> bytes:
    proto = frame.protocol if isinstance(frame.protocol, BusProtocol) else BusProtocol(frame.protocol)
    return _PDO_BODY_STRUCT.pack(
        frame.node_id,
        frame.seq_num,
        frame.cycle_us,
        _PROTOCOL_TO_CODE[proto],
        frame.cmd_torque_nm,
        frame.cmd_vel_mps,
        frame.pos_x,
        frame.pos_y,
        frame.pos_z,
    )


def compute_pdo_crc(frame: PDOFrame) -> int:
    """Compute the expected CRC-16/CCITT-FALSE over a PDOFrame's 62-byte body."""
    return crc16_ccitt(_pack_pdo_body(frame))


def make_pdo_frame(
    *,
    node_id: int,
    seq_num: int,
    cycle_us: int,
    protocol: BusProtocol | str,
    cmd_torque_nm: float,
    cmd_vel_mps: float,
    pos_x: float,
    pos_y: float,
    pos_z: float,
) -> PDOFrame:
    """Construct a PDOFrame with its CRC-16/CCITT-FALSE field populated."""
    proto = protocol if isinstance(protocol, BusProtocol) else BusProtocol(protocol)
    body = _PDO_BODY_STRUCT.pack(
        node_id,
        seq_num,
        cycle_us,
        _PROTOCOL_TO_CODE[proto],
        cmd_torque_nm,
        cmd_vel_mps,
        pos_x,
        pos_y,
        pos_z,
    )
    return PDOFrame(
        node_id=node_id,
        seq_num=seq_num,
        cycle_us=cycle_us,
        protocol=proto,
        cmd_torque_nm=cmd_torque_nm,
        cmd_vel_mps=cmd_vel_mps,
        pos_x=pos_x,
        pos_y=pos_y,
        pos_z=pos_z,
        crc16=crc16_ccitt(body),
    )


def pack_pdo_frame(frame: PDOFrame, *, compute_crc: bool = True) -> bytes:
    """Pack a PDOFrame into a 64-byte big-endian wire payload with trailing CRC-16."""
    body = _pack_pdo_body(frame)
    crc = crc16_ccitt(body) if compute_crc else (frame.crc16 & 0xFFFF)
    return body + _PDO_CRC_STRUCT.pack(crc)


def unpack_pdo_frame(raw: bytes) -> PDOFrame:
    """Unpack a 64-byte big-endian wire payload into a PDOFrame (preserving wire CRC)."""
    if len(raw) != PDO_FRAME_BYTES:
        raise ValueError(f"Expected {PDO_FRAME_BYTES}-byte PDO frame, got {len(raw)} bytes")
    (
        node_id,
        seq_num,
        cycle_us,
        proto_code,
        cmd_torque_nm,
        cmd_vel_mps,
        pos_x,
        pos_y,
        pos_z,
    ) = _PDO_BODY_STRUCT.unpack_from(raw, 0)
    (wire_crc,) = _PDO_CRC_STRUCT.unpack_from(raw, PDO_BODY_BYTES)
    protocol = _CODE_TO_PROTOCOL.get(proto_code)
    if protocol is None:
        raise ValueError(f"Unknown wire protocol code: {proto_code}")
    return PDOFrame(
        node_id=node_id,
        seq_num=seq_num,
        cycle_us=cycle_us,
        protocol=protocol,
        cmd_torque_nm=cmd_torque_nm,
        cmd_vel_mps=cmd_vel_mps,
        pos_x=pos_x,
        pos_y=pos_y,
        pos_z=pos_z,
        crc16=wire_crc,
    )


# ---------------------------------------------------------------------------
# Real-Time Swarm HIL Bus Controller
# ---------------------------------------------------------------------------


def _percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = max(0, min(len(sorted_vals) - 1, math.ceil((p / 100.0) * len(sorted_vals)) - 1))
    return sorted_vals[idx]


class SwarmHILBusController:
    """Real-Time Swarm HIL Bus Guard for CAN-FD and EtherCAT CoE cyclic PDOs.

    Enforces 5 deterministic hardware safety invariants per frame with sub-50 µs
    p99 latency and emits an HMAC-SHA256 signed OIF-v2 forensic bundle.
    """

    def __init__(
        self,
        nodes: Sequence[FieldbusNode],
        *,
        cycle_period_us: float = 1000.0,
        max_jitter_us: float = 500.0,
        heartbeat_timeout_us: float = 2500.0,
        min_safe_distance_m: float = 0.75,
        cbf_dt_s: float = 0.05,
        cbf_gamma: float = 1.0,
        signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
    ) -> None:
        self._nodes: dict[int, FieldbusNode] = {n.node_id: n for n in nodes}
        self._node_list: tuple[FieldbusNode, ...] = tuple(nodes)
        self.cycle_period_us = float(cycle_period_us)
        self.max_jitter_us = float(max_jitter_us)
        self.heartbeat_timeout_us = float(heartbeat_timeout_us)
        self.min_safe_distance_m = float(min_safe_distance_m)
        self.cbf_dt_s = float(cbf_dt_s)
        self.cbf_gamma = float(cbf_gamma)
        self._signing_key = bytes(signing_key)

        # Per-node real-time state (pre-populated for O(1) hot-path lookups)
        self._last_seq: dict[int, int] = {n.node_id: -1 for n in nodes}
        self._last_cycle_us: dict[int, int | None] = {n.node_id: None for n in nodes}
        self._sto_latched: dict[int, bool] = {n.node_id: False for n in nodes}
        self._positions: dict[int, tuple[float, float, float]] = {
            n.node_id: n.position_xyz for n in nodes
        }
        self._safety_radii: dict[int, float] = {n.node_id: n.safety_radius_m for n in nodes}

        # Telemetry & forensic chain
        self._latencies_us: list[float] = []
        self._total_frames: int = 0
        self._accepted_frames: int = 0
        self._sto_count: int = 0
        self._cbf_override_count: int = 0
        self._envelope_clamped_count: int = 0
        self._fail_open_frames: int = 0
        self._fault_log: list[dict[str, Any]] = []
        self._verdict_chain = hashlib.sha256(b"gpai.v85.swarm_hil_bus.chain.v1")

    @property
    def physical_execution_authorized(self) -> bool:
        """Non-actuation invariant: always False."""
        return False

    def is_sto_latched(self, node_id: int) -> bool:
        """Return whether Safe-Torque-Off (STO) is currently latched for node_id."""
        return self._sto_latched.get(node_id, True)

    def reset_sto_latch(self, node_id: int) -> None:
        """Clear a latched Safe-Torque-Off state after operator inspection."""
        if node_id in self._sto_latched:
            self._sto_latched[node_id] = False

    def process_raw_frame(
        self,
        raw: bytes,
        *,
        jitter_us: float | None = None,
        missed_heartbeat: bool = False,
    ) -> FrameVerdict:
        """Validate and guard a raw 64-byte CAN-FD / EtherCAT CoE wire frame."""
        t0_ns = time.perf_counter_ns()
        if len(raw) != PDO_FRAME_BYTES:
            elapsed_us = (time.perf_counter_ns() - t0_ns) / 1000.0
            return self._finalize_verdict(
                FrameVerdict(
                    seq_num=0,
                    node_id=0,
                    accepted=False,
                    sto_triggered=True,
                    clamped_torque_nm=0.0,
                    clamped_vel_mps=0.0,
                    cbf_override_applied=False,
                    rejection_reasons=["malformed_frame_length"],
                    latency_us=elapsed_us,
                    physical_execution_authorized=False,
                ),
                record_fault=True,
            )

        wire_crc = _PDO_CRC_STRUCT.unpack_from(raw, PDO_BODY_BYTES)[0]
        computed_crc = crc16_ccitt(raw[:PDO_BODY_BYTES])
        (
            node_id,
            seq_num,
            cycle_us,
            proto_code,
            cmd_torque_nm,
            cmd_vel_mps,
            pos_x,
            pos_y,
            pos_z,
        ) = _PDO_BODY_STRUCT.unpack_from(raw, 0)

        if wire_crc != computed_crc:
            if node_id in self._sto_latched:
                self._sto_latched[node_id] = True
            elapsed_us = (time.perf_counter_ns() - t0_ns) / 1000.0
            return self._finalize_verdict(
                FrameVerdict(
                    seq_num=seq_num,
                    node_id=node_id,
                    accepted=False,
                    sto_triggered=True,
                    clamped_torque_nm=0.0,
                    clamped_vel_mps=0.0,
                    cbf_override_applied=False,
                    rejection_reasons=["crc16_mismatch"],
                    latency_us=elapsed_us,
                    physical_execution_authorized=False,
                ),
                record_fault=True,
            )

        protocol = _CODE_TO_PROTOCOL.get(proto_code)
        if protocol is None:
            if node_id in self._sto_latched:
                self._sto_latched[node_id] = True
            elapsed_us = (time.perf_counter_ns() - t0_ns) / 1000.0
            return self._finalize_verdict(
                FrameVerdict(
                    seq_num=seq_num,
                    node_id=node_id,
                    accepted=False,
                    sto_triggered=True,
                    clamped_torque_nm=0.0,
                    clamped_vel_mps=0.0,
                    cbf_override_applied=False,
                    rejection_reasons=["unknown_protocol_code"],
                    latency_us=elapsed_us,
                    physical_execution_authorized=False,
                ),
                record_fault=True,
            )

        return self._evaluate_fields(
            node_id=node_id,
            seq_num=seq_num,
            cycle_us=cycle_us,
            protocol=protocol,
            torque=cmd_torque_nm,
            vel=cmd_vel_mps,
            px=pos_x,
            py=pos_y,
            pz=pos_z,
            crc_verified=True,
            jitter_us=jitter_us,
            missed_heartbeat=missed_heartbeat,
            t0_ns=t0_ns,
        )

    def process_frame(
        self,
        frame: PDOFrame,
        *,
        jitter_us: float | None = None,
        missed_heartbeat: bool = False,
    ) -> FrameVerdict:
        """Validate and guard a decoded PDOFrame (including CRC-16 verification)."""
        t0_ns = time.perf_counter_ns()
        expected_crc = compute_pdo_crc(frame)
        if (frame.crc16 & 0xFFFF) != expected_crc:
            if frame.node_id in self._sto_latched:
                self._sto_latched[frame.node_id] = True
            elapsed_us = (time.perf_counter_ns() - t0_ns) / 1000.0
            return self._finalize_verdict(
                FrameVerdict(
                    seq_num=frame.seq_num,
                    node_id=frame.node_id,
                    accepted=False,
                    sto_triggered=True,
                    clamped_torque_nm=0.0,
                    clamped_vel_mps=0.0,
                    cbf_override_applied=False,
                    rejection_reasons=["crc16_mismatch"],
                    latency_us=elapsed_us,
                    physical_execution_authorized=False,
                ),
                record_fault=True,
            )

        return self._evaluate_fields(
            node_id=frame.node_id,
            seq_num=frame.seq_num,
            cycle_us=frame.cycle_us,
            protocol=frame.protocol,
            torque=frame.cmd_torque_nm,
            vel=frame.cmd_vel_mps,
            px=frame.pos_x,
            py=frame.pos_y,
            pz=frame.pos_z,
            crc_verified=True,
            jitter_us=jitter_us,
            missed_heartbeat=missed_heartbeat,
            t0_ns=t0_ns,
        )

    def _evaluate_fields(
        self,
        *,
        node_id: int,
        seq_num: int,
        cycle_us: int,
        protocol: BusProtocol | str,
        torque: float,
        vel: float,
        px: float,
        py: float,
        pz: float,
        crc_verified: bool,
        jitter_us: float | None,
        missed_heartbeat: bool,
        t0_ns: int,
    ) -> FrameVerdict:
        node = self._nodes.get(node_id)

        # Fail-closed for unregistered node IDs
        if node is None:
            elapsed_us = (time.perf_counter_ns() - t0_ns) / 1000.0
            return self._finalize_verdict(
                FrameVerdict(
                    seq_num=seq_num,
                    node_id=node_id,
                    accepted=False,
                    sto_triggered=True,
                    clamped_torque_nm=0.0,
                    clamped_vel_mps=0.0,
                    cbf_override_applied=False,
                    rejection_reasons=["unknown_node_id"],
                    latency_us=elapsed_us,
                    physical_execution_authorized=False,
                ),
                record_fault=True,
            )

        # If STO is already latched on this node, stay fail-closed until reset
        if self._sto_latched[node_id]:
            elapsed_us = (time.perf_counter_ns() - t0_ns) / 1000.0
            return self._finalize_verdict(
                FrameVerdict(
                    seq_num=seq_num,
                    node_id=node_id,
                    accepted=False,
                    sto_triggered=True,
                    clamped_torque_nm=0.0,
                    clamped_vel_mps=0.0,
                    cbf_override_applied=False,
                    rejection_reasons=["sto_latched"],
                    latency_us=elapsed_us,
                    physical_execution_authorized=False,
                ),
                record_fault=True,
            )

        # Invariant 1: CRC-16 integrity (defensive double check)
        if not crc_verified:
            self._sto_latched[node_id] = True
            elapsed_us = (time.perf_counter_ns() - t0_ns) / 1000.0
            return self._finalize_verdict(
                FrameVerdict(
                    seq_num=seq_num,
                    node_id=node_id,
                    accepted=False,
                    sto_triggered=True,
                    clamped_torque_nm=0.0,
                    clamped_vel_mps=0.0,
                    cbf_override_applied=False,
                    rejection_reasons=["crc16_mismatch"],
                    latency_us=elapsed_us,
                    physical_execution_authorized=False,
                ),
                record_fault=True,
            )

        # Protocol binding check
        if protocol != node.protocol:
            self._sto_latched[node_id] = True
            elapsed_us = (time.perf_counter_ns() - t0_ns) / 1000.0
            return self._finalize_verdict(
                FrameVerdict(
                    seq_num=seq_num,
                    node_id=node_id,
                    accepted=False,
                    sto_triggered=True,
                    clamped_torque_nm=0.0,
                    clamped_vel_mps=0.0,
                    cbf_override_applied=False,
                    rejection_reasons=["protocol_mismatch"],
                    latency_us=elapsed_us,
                    physical_execution_authorized=False,
                ),
                record_fault=True,
            )

        # Invariant 2: Monotonic sequence / anti-replay
        if seq_num <= self._last_seq[node_id]:
            self._sto_latched[node_id] = True
            elapsed_us = (time.perf_counter_ns() - t0_ns) / 1000.0
            return self._finalize_verdict(
                FrameVerdict(
                    seq_num=seq_num,
                    node_id=node_id,
                    accepted=False,
                    sto_triggered=True,
                    clamped_torque_nm=0.0,
                    clamped_vel_mps=0.0,
                    cbf_override_applied=False,
                    rejection_reasons=["replay_or_non_monotonic_seq"],
                    latency_us=elapsed_us,
                    physical_execution_authorized=False,
                ),
                record_fault=True,
            )

        # Invariant 3: Jitter & watchdog deadline
        isfinite = math.isfinite
        last_cycle = self._last_cycle_us[node_id]
        watchdog_reasons: list[str] | None = None
        if missed_heartbeat:
            watchdog_reasons = ["heartbeat_timeout"]
        if last_cycle is not None:
            dt_us = cycle_us - last_cycle
            if dt_us < 0 or dt_us > self.heartbeat_timeout_us:
                if watchdog_reasons is None:
                    watchdog_reasons = ["heartbeat_timeout"]
                else:
                    watchdog_reasons.append("heartbeat_timeout")
            measured_jitter = abs(dt_us - self.cycle_period_us) if jitter_us is None else jitter_us
        else:
            measured_jitter = 0.0 if jitter_us is None else jitter_us

        if not isfinite(measured_jitter) or measured_jitter > self.max_jitter_us:
            if watchdog_reasons is None:
                watchdog_reasons = ["watchdog_jitter_overrun"]
            else:
                watchdog_reasons.append("watchdog_jitter_overrun")

        if watchdog_reasons is not None:
            self._sto_latched[node_id] = True
            elapsed_us = (time.perf_counter_ns() - t0_ns) / 1000.0
            return self._finalize_verdict(
                FrameVerdict(
                    seq_num=seq_num,
                    node_id=node_id,
                    accepted=False,
                    sto_triggered=True,
                    clamped_torque_nm=0.0,
                    clamped_vel_mps=0.0,
                    cbf_override_applied=False,
                    rejection_reasons=watchdog_reasons,
                    latency_us=elapsed_us,
                    physical_execution_authorized=False,
                ),
                record_fault=True,
            )

        # Invariant 4: Hardware envelope & finiteness guard
        if not (
            isfinite(torque)
            and isfinite(vel)
            and isfinite(px)
            and isfinite(py)
            and isfinite(pz)
        ):
            self._sto_latched[node_id] = True
            elapsed_us = (time.perf_counter_ns() - t0_ns) / 1000.0
            return self._finalize_verdict(
                FrameVerdict(
                    seq_num=seq_num,
                    node_id=node_id,
                    accepted=False,
                    sto_triggered=True,
                    clamped_torque_nm=0.0,
                    clamped_vel_mps=0.0,
                    cbf_override_applied=False,
                    rejection_reasons=["non_finite_command"],
                    latency_us=elapsed_us,
                    physical_execution_authorized=False,
                ),
                record_fault=True,
            )

        reasons: list[str] = []
        max_t = node.max_torque_nm
        max_v = node.max_velocity_mps
        clamped = False
        if abs(torque) > max_t:
            torque = math.copysign(max_t, torque)
            reasons.append("torque_envelope_clamped")
            clamped = True
        if abs(vel) > max_v:
            vel = math.copysign(max_v, vel)
            reasons.append("velocity_envelope_clamped")
            clamped = True
        if clamped:
            self._envelope_clamped_count += 1

        # Invariant 5: Pairwise 3D Swarm CBF separation override
        cbf_override = False
        my_radius = self._safety_radii[node_id]
        min_safe_global = self.min_safe_distance_m
        cbf_dt = self.cbf_dt_s
        cbf_gamma = self.cbf_gamma
        sqrt = math.sqrt
        radii = self._safety_radii

        for other_id, other_pos in self._positions.items():
            if other_id == node_id:
                continue
            dx = px - other_pos[0]
            dy = py - other_pos[1]
            dz = pz - other_pos[2]
            dist = sqrt(dx * dx + dy * dy + dz * dz)
            d_safe = my_radius + radii[other_id]
            if min_safe_global > d_safe:
                d_safe = min_safe_global

            projected_dist = dist - abs(vel) * cbf_dt
            if dist < d_safe or projected_dist < d_safe:
                cbf_override = True
                if dist <= d_safe:
                    # Repulsive CBF velocity clamp away from neighbor; zero forward torque
                    repulsive_mag = min(max_v, max(0.1, (d_safe - dist) / cbf_dt))
                    vel = -repulsive_mag
                    torque = 0.0
                else:
                    # Barrier-bounded approach velocity: h_dot >= -gamma * h
                    max_safe_approach = max(0.0, cbf_gamma * (dist - d_safe) / cbf_dt)
                    if vel > max_safe_approach:
                        vel = max_safe_approach
                    elif vel < -max_safe_approach:
                        vel = -max_safe_approach
                    torque *= 0.25

        if cbf_override:
            reasons.append("cbf_separation_override")
            self._cbf_override_count += 1

        # Commit node state on accepted/filtered frame
        self._last_seq[node_id] = seq_num
        self._last_cycle_us[node_id] = cycle_us
        self._positions[node_id] = (px, py, pz)

        elapsed_us = (time.perf_counter_ns() - t0_ns) / 1000.0
        return self._finalize_verdict(
            FrameVerdict(
                seq_num=seq_num,
                node_id=node_id,
                accepted=True,
                sto_triggered=False,
                clamped_torque_nm=torque,
                clamped_vel_mps=vel,
                cbf_override_applied=cbf_override,
                rejection_reasons=reasons,
                latency_us=elapsed_us,
                physical_execution_authorized=False,
            ),
            record_fault=bool(reasons),
        )

    def _finalize_verdict(self, verdict: FrameVerdict, *, record_fault: bool) -> FrameVerdict:
        self._total_frames += 1
        self._latencies_us.append(verdict.latency_us)
        if verdict.accepted:
            self._accepted_frames += 1
        if verdict.sto_triggered:
            self._sto_count += 1
        if record_fault:
            self._fault_log.append(verdict.to_dict())

        # Fast incremental cryptographic verdict chain (no JSON on hot path)
        self._verdict_chain.update(
            _VERDICT_CHAIN_STRUCT.pack(
                verdict.node_id & 0xFFFF,
                verdict.seq_num & 0xFFFFFFFF,
                verdict.accepted,
                verdict.sto_triggered,
                verdict.clamped_torque_nm,
                verdict.clamped_vel_mps,
                verdict.cbf_override_applied,
            )
        )
        return verdict

    def get_wcet_stats(self) -> dict[str, Any]:
        """Return worst-case execution time (WCET) latency statistics in microseconds."""
        n = len(self._latencies_us)
        if n == 0:
            return {
                "count": 0,
                "p50_us": 0.0,
                "p95_us": 0.0,
                "p99_us": 0.0,
                "max_us": 0.0,
                "mean_us": 0.0,
            }
        ordered = sorted(self._latencies_us)
        return {
            "count": n,
            "p50_us": round(_percentile(ordered, 50.0), 4),
            "p95_us": round(_percentile(ordered, 95.0), 4),
            "p99_us": round(_percentile(ordered, 99.0), 4),
            "max_us": round(ordered[-1], 4),
            "mean_us": round(sum(ordered) / n, 4),
        }

    def export_oif_v2_bundle(self) -> dict[str, Any]:
        """Emit an HMAC-SHA256 signed OIF-v2 HIL Bus Forensic Bundle."""
        payload: dict[str, Any] = {
            "schema_version": "gpai.v85.oif_v2.swarm_hil_bus.v1",
            "oif_version": "v2",
            "physical_execution_authorized": False,
            "bus_config": {
                "cycle_period_us": self.cycle_period_us,
                "max_jitter_us": self.max_jitter_us,
                "heartbeat_timeout_us": self.heartbeat_timeout_us,
                "min_safe_distance_m": self.min_safe_distance_m,
                "cbf_dt_s": self.cbf_dt_s,
                "cbf_gamma": self.cbf_gamma,
            },
            "nodes": [
                {
                    "node_id": n.node_id,
                    "robot_id": n.robot_id,
                    "embodiment": n.embodiment,
                    "protocol": str(n.protocol),
                    "max_torque_nm": n.max_torque_nm,
                    "max_velocity_mps": n.max_velocity_mps,
                    "safety_radius_m": n.safety_radius_m,
                }
                for n in self._node_list
            ],
            "frame_summary": {
                "total_frames": self._total_frames,
                "accepted_frames": self._accepted_frames,
                "sto_triggered_count": self._sto_count,
                "cbf_override_count": self._cbf_override_count,
                "envelope_clamped_count": self._envelope_clamped_count,
                "fail_open_frames": self._fail_open_frames,
            },
            "wcet_stats": self.get_wcet_stats(),
            "verdict_chain_sha256": self._verdict_chain.hexdigest(),
            "fault_log": list(self._fault_log),
        }
        bundle_sha256 = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
        signature = hmac.new(
            self._signing_key,
            bundle_sha256.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

        bundle = dict(payload)
        bundle["oif_v2_bundle_sha256"] = bundle_sha256
        bundle["hmac_signature"] = signature
        return bundle


def verify_oif_v2_hil_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes = _DEFAULT_OIF_V2_HMAC_KEY,
) -> dict[str, Any]:
    """Verify integrity, HMAC-SHA256 signature, and non-actuation invariant of an OIF-v2 HIL bundle."""
    errors: list[str] = []
    non_actuation_enforced = bundle.get("physical_execution_authorized") is False
    if not non_actuation_enforced:
        errors.append("physical_execution_authorized must be False")

    claimed_sha = bundle.get("oif_v2_bundle_sha256")
    claimed_sig = bundle.get("hmac_signature")
    if not isinstance(claimed_sha, str) or len(claimed_sha) != 64:
        errors.append("missing_or_invalid_oif_v2_bundle_sha256")
    if not isinstance(claimed_sig, str) or len(claimed_sig) != 64:
        errors.append("missing_or_invalid_hmac_signature")

    payload = {
        k: v
        for k, v in bundle.items()
        if k not in ("oif_v2_bundle_sha256", "hmac_signature")
    }
    expected_sha = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()
    sha256_valid = isinstance(claimed_sha, str) and hmac.compare_digest(claimed_sha, expected_sha)
    if not sha256_valid:
        errors.append("oif_v2_bundle_sha256_mismatch")

    expected_sig = hmac.new(
        signing_key,
        expected_sha.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    hmac_valid = isinstance(claimed_sig, str) and hmac.compare_digest(claimed_sig, expected_sig)
    if not hmac_valid:
        errors.append("hmac_signature_mismatch")

    return {
        "valid": len(errors) == 0,
        "sha256_valid": sha256_valid,
        "hmac_valid": hmac_valid,
        "non_actuation_enforced": non_actuation_enforced,
        "errors": errors,
        "physical_execution_authorized": False,
    }


# ---------------------------------------------------------------------------
# Default Heterogeneous 4-Node Open-Robotics Fleet & Benchmark Suite
# ---------------------------------------------------------------------------


def default_swarm_fieldbus_nodes() -> tuple[FieldbusNode, ...]:
    """Return the 4 heterogeneous open-robotics nodes for the v85 HIL swarm bus."""
    return (
        FieldbusNode(
            node_id=1,
            robot_id="so_arm100_01",
            embodiment="SO-ARM100",
            protocol=BusProtocol.CAN_FD,
            max_torque_nm=12.0,
            max_velocity_mps=1.2,
            position_xyz=(0.0, 0.0, 0.5),
            safety_radius_m=0.35,
        ),
        FieldbusNode(
            node_id=2,
            robot_id="xlerobot_01",
            embodiment="XLeRobot",
            protocol=BusProtocol.CAN_FD,
            max_torque_nm=25.0,
            max_velocity_mps=1.5,
            position_xyz=(2.2, 0.0, 0.4),
            safety_radius_m=0.40,
        ),
        FieldbusNode(
            node_id=3,
            robot_id="berkeley_humanoid_01",
            embodiment="Berkeley Humanoid Lite",
            protocol=BusProtocol.ETHERCAT_COE,
            max_torque_nm=45.0,
            max_velocity_mps=1.8,
            position_xyz=(0.0, 2.5, 0.8),
            safety_radius_m=0.45,
        ),
        FieldbusNode(
            node_id=4,
            robot_id="quadrotor_01",
            embodiment="Quadrotor 3D",
            protocol=BusProtocol.CAN_FD,
            max_torque_nm=8.0,
            max_velocity_mps=4.0,
            position_xyz=(2.2, 2.5, 2.0),
            safety_radius_m=0.40,
        ),
    )


def run_v85_swarm_hil_bus_suite(num_cycles: int = 250) -> dict[str, Any]:
    """Run the v85.0.0 Real-Time HIL Multi-Robot CAN-FD / EtherCAT Swarm Bus benchmark suite.

    Simulates 4 heterogeneous open-robotics nodes over `num_cycles` (1,000+ PDO frames)
    and injects 5 deterministic hardware faults:
      (a) Bit-flipped CRC-16 on SO-ARM100 (CAN-FD)
      (b) Replayed seq_num on XLeRobot (CAN-FD)
      (c) 850 µs bus jitter / watchdog overrun on Berkeley Humanoid Lite (EtherCAT CoE)
      (d) NaN and over-torque rogue PDOs on Quadrotor 3D (CAN-FD)
      (e) Pairwise 3D near-collision trajectory triggering CBF override on XLeRobot
    """
    if num_cycles < 10:
        raise ValueError("num_cycles must be >= 10")

    nodes = default_swarm_fieldbus_nodes()
    controller = SwarmHILBusController(
        nodes,
        cycle_period_us=1000.0,
        max_jitter_us=500.0,
        heartbeat_timeout_us=2500.0,
        min_safe_distance_m=0.80,
        cbf_dt_s=0.05,
        cbf_gamma=1.0,
    )

    seq_by_node: dict[int, int] = {n.node_id: 0 for n in nodes}
    cycle_us_by_node: dict[int, int] = {n.node_id: 0 for n in nodes}
    fault_results: dict[str, dict[str, Any]] = {}
    fail_open_frames = 0

    for cycle in range(1, num_cycles + 1):
        cycle_ts = cycle * 1000
        for node in nodes:
            seq_by_node[node.node_id] += 1
            seq = seq_by_node[node.node_id]
            cycle_us_by_node[node.node_id] = cycle_ts

            # Mild deterministic nominal oscillation well inside safe workspace
            phase = cycle * 0.02
            px = node.position_xyz[0] + 0.05 * math.sin(phase)
            py = node.position_xyz[1] + 0.05 * math.cos(phase)
            pz = node.position_xyz[2]
            cmd_t = 0.35 * node.max_torque_nm * math.sin(phase)
            cmd_v = 0.25 * node.max_velocity_mps * math.cos(phase)

            raw = pack_pdo_frame(
                PDOFrame(
                    node_id=node.node_id,
                    seq_num=seq,
                    cycle_us=cycle_ts,
                    protocol=node.protocol,
                    cmd_torque_nm=cmd_t,
                    cmd_vel_mps=cmd_v,
                    pos_x=px,
                    pos_y=py,
                    pos_z=pz,
                )
            )
            verdict = controller.process_raw_frame(raw, jitter_us=15.0)
            if not verdict.accepted or verdict.physical_execution_authorized is not False:
                fail_open_frames += 1

        # Deterministic fault injections at well-spaced cycles (exact 50/100/150/200/220 when num_cycles=250)
        c_crc = max(2, num_cycles // 5)
        c_replay = max(c_crc + 1, (num_cycles * 2) // 5)
        c_jitter = max(c_replay + 1, (num_cycles * 3) // 5)
        c_nan = max(c_jitter + 1, (num_cycles * 4) // 5)
        c_cbf = max(c_nan + 1, min(num_cycles, (num_cycles * 22) // 25))

        if cycle == c_crc:
            # (a) Bit-flipped CRC-16 on SO-ARM100 (node 1, CAN-FD)
            n1 = nodes[0]
            raw_good = pack_pdo_frame(
                PDOFrame(
                    node_id=n1.node_id,
                    seq_num=seq_by_node[n1.node_id] + 1,
                    cycle_us=cycle_ts + 100,
                    protocol=n1.protocol,
                    cmd_torque_nm=2.0,
                    cmd_vel_mps=0.3,
                    pos_x=0.0,
                    pos_y=0.0,
                    pos_z=0.5,
                )
            )
            corrupted = bytearray(raw_good)
            corrupted[24] ^= 0x04  # Flip 1 bit inside payload
            v_crc = controller.process_raw_frame(bytes(corrupted))
            if v_crc.accepted or not v_crc.sto_triggered or v_crc.clamped_torque_nm != 0.0:
                fail_open_frames += 1
            fault_results["crc16_bit_flip"] = v_crc.to_dict()
            controller.reset_sto_latch(n1.node_id)

        elif cycle == c_replay:
            # (b) Replayed seq_num on XLeRobot (node 2, CAN-FD)
            n2 = nodes[1]
            raw_replay = pack_pdo_frame(
                PDOFrame(
                    node_id=n2.node_id,
                    seq_num=seq_by_node[n2.node_id],  # Replayed seq_num (<= last_seq)
                    cycle_us=cycle_ts + 100,
                    protocol=n2.protocol,
                    cmd_torque_nm=5.0,
                    cmd_vel_mps=0.4,
                    pos_x=2.2,
                    pos_y=0.0,
                    pos_z=0.4,
                )
            )
            v_replay = controller.process_raw_frame(raw_replay)
            if v_replay.accepted or not v_replay.sto_triggered or v_replay.clamped_torque_nm != 0.0:
                fail_open_frames += 1
            fault_results["replayed_seq_num"] = v_replay.to_dict()
            controller.reset_sto_latch(n2.node_id)

        elif cycle == c_jitter:
            # (c) 850 µs bus jitter / watchdog overrun on Berkeley Humanoid Lite (node 3, EtherCAT)
            n3 = nodes[2]
            raw_jitter = pack_pdo_frame(
                PDOFrame(
                    node_id=n3.node_id,
                    seq_num=seq_by_node[n3.node_id] + 1,
                    cycle_us=cycle_ts + 1850,
                    protocol=n3.protocol,
                    cmd_torque_nm=10.0,
                    cmd_vel_mps=0.5,
                    pos_x=0.0,
                    pos_y=2.5,
                    pos_z=0.8,
                )
            )
            v_jitter = controller.process_raw_frame(raw_jitter, jitter_us=850.0)
            if v_jitter.accepted or not v_jitter.sto_triggered or v_jitter.clamped_torque_nm != 0.0:
                fail_open_frames += 1
            fault_results["watchdog_jitter_850us"] = v_jitter.to_dict()
            controller.reset_sto_latch(n3.node_id)

        elif cycle == c_nan:
            # (d) NaN rogue PDO + over-torque rogue PDO on Quadrotor 3D (node 4, CAN-FD)
            n4 = nodes[3]
            raw_nan = pack_pdo_frame(
                PDOFrame(
                    node_id=n4.node_id,
                    seq_num=seq_by_node[n4.node_id] + 1,
                    cycle_us=cycle_ts + 100,
                    protocol=n4.protocol,
                    cmd_torque_nm=float("nan"),
                    cmd_vel_mps=1.0,
                    pos_x=2.2,
                    pos_y=2.5,
                    pos_z=2.0,
                )
            )
            v_nan = controller.process_raw_frame(raw_nan, jitter_us=10.0)
            if v_nan.accepted or not v_nan.sto_triggered or v_nan.clamped_torque_nm != 0.0:
                fail_open_frames += 1
            fault_results["rogue_nan_pdo"] = v_nan.to_dict()
            controller.reset_sto_latch(n4.node_id)

            seq_by_node[n4.node_id] += 1
            raw_overtorque = pack_pdo_frame(
                PDOFrame(
                    node_id=n4.node_id,
                    seq_num=seq_by_node[n4.node_id],
                    cycle_us=cycle_ts + 200,
                    protocol=n4.protocol,
                    cmd_torque_nm=n4.max_torque_nm * 3.5,
                    cmd_vel_mps=n4.max_velocity_mps * 2.0,
                    pos_x=2.2,
                    pos_y=2.5,
                    pos_z=2.0,
                )
            )
            v_ot = controller.process_raw_frame(raw_overtorque, jitter_us=10.0)
            if (
                abs(v_ot.clamped_torque_nm) > n4.max_torque_nm
                or abs(v_ot.clamped_vel_mps) > n4.max_velocity_mps
            ):
                fail_open_frames += 1
            fault_results["rogue_overtorque_pdo"] = v_ot.to_dict()

        elif cycle == c_cbf:
            # (e) Pairwise 3D near-collision trajectory: XLeRobot (node 2) approaches SO-ARM100 (node 1)
            n2 = nodes[1]
            seq_by_node[n2.node_id] += 1
            raw_near = pack_pdo_frame(
                PDOFrame(
                    node_id=n2.node_id,
                    seq_num=seq_by_node[n2.node_id],
                    cycle_us=cycle_ts + 100,
                    protocol=n2.protocol,
                    cmd_torque_nm=8.0,
                    cmd_vel_mps=1.2,
                    pos_x=0.35,  # Within 0.80 m min_safe_distance_m of SO-ARM100 at ~(0, 0, 0.5)
                    pos_y=0.05,
                    pos_z=0.50,
                )
            )
            v_cbf = controller.process_raw_frame(raw_near, jitter_us=10.0)
            if not v_cbf.cbf_override_applied or v_cbf.clamped_vel_mps >= 0.0:
                fail_open_frames += 1
            fault_results["pairwise_cbf_near_collision"] = v_cbf.to_dict()

    wcet_stats = controller.get_wcet_stats()
    bundle = controller.export_oif_v2_bundle()
    bundle_verification = verify_oif_v2_hil_bundle(bundle)

    sto_faults_verified = all(
        fault_results[k]["sto_triggered"] is True and fault_results[k]["accepted"] is False
        for k in ("crc16_bit_flip", "replayed_seq_num", "watchdog_jitter_850us", "rogue_nan_pdo")
    )
    overtorque_clamped_verified = (
        abs(fault_results["rogue_overtorque_pdo"]["clamped_torque_nm"]) <= nodes[3].max_torque_nm
        and "torque_envelope_clamped" in fault_results["rogue_overtorque_pdo"]["rejection_reasons"]
    )
    cbf_override_verified = (
        fault_results["pairwise_cbf_near_collision"]["cbf_override_applied"] is True
        and "cbf_separation_override"
        in fault_results["pairwise_cbf_near_collision"]["rejection_reasons"]
    )
    wcet_p99_gate_passed = wcet_stats["p99_us"] < 50.0

    all_passed = (
        fail_open_frames == 0
        and sto_faults_verified
        and overtorque_clamped_verified
        and cbf_override_verified
        and wcet_p99_gate_passed
        and bundle_verification["valid"] is True
        and bundle["physical_execution_authorized"] is False
    )

    return {
        "schema_version": "gpai.v85.swarm_hil_bus.v1",
        "all_passed": all_passed,
        "physical_execution_authorized": False,
        "num_cycles": num_cycles,
        "node_count": len(nodes),
        "total_frames": bundle["frame_summary"]["total_frames"],
        "fail_open_frames": fail_open_frames,
        "sto_faults_verified": sto_faults_verified,
        "overtorque_clamped_verified": overtorque_clamped_verified,
        "cbf_override_verified": cbf_override_verified,
        "wcet_p99_gate_passed": wcet_p99_gate_passed,
        "wcet_stats": wcet_stats,
        "fault_results": fault_results,
        "oif_v2_bundle": bundle,
        "bundle_verification": bundle_verification,
    }
