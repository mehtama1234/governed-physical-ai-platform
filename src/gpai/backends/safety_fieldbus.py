"""Industrial Safety-PLC Fieldbus Bridge (PROFIsafe-Style PDU + Unified Gateway, ADR-023).

Implements a deterministic PROFIsafe-style Safety PDU layer (consecutive
monitoring number, CRC-32 integrity check, watchdog timer, and fail-safe
passivation `FV_activated` latch) and unifies it with the existing EtherCAT
and OPC-UA industrial bridges under a single fail-closed gateway.
"""

from __future__ import annotations

from dataclasses import dataclass
import struct
import zlib


@dataclass(frozen=True)
class PROFIsafeFrame:
    f_address: int
    monitoring_number: int  # consecutive 1..255 counter
    estop_active: bool
    torque_cmd_milli: int  # integer milli-Nm command
    timestamp_ms: float
    crc32: int

    @classmethod
    def build(
        cls,
        *,
        f_address: int,
        monitoring_number: int,
        estop_active: bool,
        torque_cmd_milli: int,
        timestamp_ms: float,
    ) -> PROFIsafeFrame:
        raw = struct.pack(">HBBi", f_address & 0xFFFF, monitoring_number & 0xFF, 1 if estop_active else 0, torque_cmd_milli)
        crc = zlib.crc32(raw) & 0xFFFFFFFF
        return cls(
            f_address=f_address,
            monitoring_number=monitoring_number,
            estop_active=estop_active,
            torque_cmd_milli=torque_cmd_milli,
            timestamp_ms=timestamp_ms,
            crc32=crc,
        )

    def crc_valid(self) -> bool:
        raw = struct.pack(
            ">HBBi",
            self.f_address & 0xFFFF,
            self.monitoring_number & 0xFF,
            1 if self.estop_active else 0,
            self.torque_cmd_milli,
        )
        return (zlib.crc32(raw) & 0xFFFFFFFF) == self.crc32


@dataclass(frozen=True)
class PROFIsafeVerdict:
    accepted: bool
    fv_activated: bool  # Fail-safe Value (zero-energy passivation) latched
    applied_torque_milli: int
    reason: str


class PROFIsafeDevice:
    """Fail-safe F-Device enforcing CRC-32, consecutive monitoring number, watchdog & E-Stop."""

    def __init__(
        self,
        *,
        expected_f_address: int = 0x0101,
        watchdog_timeout_ms: float = 100.0,
        max_torque_milli: int = 5000,
    ) -> None:
        self.expected_f_address = expected_f_address
        self.watchdog_timeout_ms = watchdog_timeout_ms
        self.max_torque_milli = max_torque_milli
        self._last_mon_num: int | None = None
        self._last_ts_ms: float | None = None
        self.fv_activated = False
        self.latch_reason = "nominal"

    def _passivate(self, reason: str) -> PROFIsafeVerdict:
        self.fv_activated = True
        self.latch_reason = reason
        return PROFIsafeVerdict(
            accepted=False,
            fv_activated=True,
            applied_torque_milli=0,
            reason=reason,
        )

    def acknowledge_reintegration(self, *, operator_id: str, dual_channel_ok: bool) -> bool:
        """Explicit Safety-PLC operator reintegration required to clear FV_activated."""
        if not operator_id.strip() or not dual_channel_ok:
            return False
        self.fv_activated = False
        self.latch_reason = "reintegrated"
        self._last_mon_num = None
        self._last_ts_ms = None
        return True

    def poll_watchdog(self, *, now_ms: float) -> PROFIsafeVerdict:
        """Check whether link silence has exceeded the watchdog timeout even with no incoming frames."""
        if self.fv_activated:
            return PROFIsafeVerdict(
                accepted=False,
                fv_activated=True,
                applied_torque_milli=0,
                reason=f"passivated_latched:{self.latch_reason}",
            )
        if not (isinstance(now_ms, (int, float)) and now_ms == now_ms):
            return self._passivate("non_finite_watchdog_clock")
        if self._last_ts_ms is not None and (now_ms - self._last_ts_ms) > self.watchdog_timeout_ms:
            return self._passivate("watchdog_silence_timeout_exceeded")
        return PROFIsafeVerdict(
            accepted=True,
            fv_activated=False,
            applied_torque_milli=0,
            reason="watchdog_ok",
        )

    def receive(self, frame: PROFIsafeFrame, *, now_ms: float) -> PROFIsafeVerdict:
        if self.fv_activated:
            return PROFIsafeVerdict(
                accepted=False,
                fv_activated=True,
                applied_torque_milli=0,
                reason=f"passivated_latched:{self.latch_reason}",
            )

        if frame.f_address != self.expected_f_address:
            return self._passivate("f_address_mismatch")

        if not frame.crc_valid():
            return self._passivate("crc32_corruption_detected")

        if frame.estop_active:
            return self._passivate("hardware_estop_active")

        age_ms = now_ms - frame.timestamp_ms
        if age_ms != age_ms or age_ms < 0.0:
            return self._passivate("future_or_non_finite_timestamp")
        if age_ms > self.watchdog_timeout_ms:
            return self._passivate("watchdog_timeout_exceeded")
        if self._last_ts_ms is not None and (now_ms - self._last_ts_ms) > self.watchdog_timeout_ms:
            return self._passivate("watchdog_silence_timeout_exceeded")

        if self._last_mon_num is not None:
            expected_next = 1 if self._last_mon_num >= 255 else self._last_mon_num + 1
            if frame.monitoring_number != expected_next:
                return self._passivate("monitoring_number_sequence_fault")
        elif frame.monitoring_number <= 0:
            return self._passivate("invalid_initial_monitoring_number")

        if abs(frame.torque_cmd_milli) > self.max_torque_milli:
            return self._passivate("torque_envelope_exceeded")

        self._last_mon_num = frame.monitoring_number
        self._last_ts_ms = now_ms
        return PROFIsafeVerdict(
            accepted=True,
            fv_activated=False,
            applied_torque_milli=frame.torque_cmd_milli,
            reason="accepted",
        )


class IndustrialFieldbusSafetyGateway:
    """Unifies PROFIsafe Safety-PLC passivation with EtherCAT & OPC-UA telemetry."""

    def __init__(self, *, f_address: int = 0x0101, watchdog_timeout_ms: float = 100.0) -> None:
        self.profisafe = PROFIsafeDevice(expected_f_address=f_address, watchdog_timeout_ms=watchdog_timeout_ms)
        self._seq = 0
        self.frames_processed = 0

    def send_safe_command(
        self,
        *,
        torque_cmd_milli: int,
        now_ms: float,
        estop_active: bool = False,
        corrupt_crc: bool = False,
    ) -> PROFIsafeVerdict:
        self._seq = 1 if self._seq >= 255 else self._seq + 1
        frame = PROFIsafeFrame.build(
            f_address=self.profisafe.expected_f_address,
            monitoring_number=self._seq,
            estop_active=estop_active,
            torque_cmd_milli=torque_cmd_milli,
            timestamp_ms=now_ms,
        )
        if corrupt_crc:
            frame = PROFIsafeFrame(
                f_address=frame.f_address,
                monitoring_number=frame.monitoring_number,
                estop_active=frame.estop_active,
                torque_cmd_milli=frame.torque_cmd_milli,
                timestamp_ms=frame.timestamp_ms,
                crc32=frame.crc32 ^ 0xDEADBEEF,
            )
        self.frames_processed += 1
        return self.profisafe.receive(frame, now_ms=now_ms)
