"""Deterministic cyclic EtherCAT / CANopen CiA-402 servo-drive PDO/SDO simulator.

Models a 1 kHz (1.0 ms) cyclic synchronous position (CSP) and cyclic synchronous
torque (CST) EtherCAT bus with CiA-402 drive state machines, working-counter
(WKC) validation, fail-closed cycle-time overrun fault detection, and acyclic
SDO object-dictionary parameter read/write validation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum
import math
import struct
from types import MappingProxyType
from typing import Mapping, Sequence


# Standard CiA-402 Controlword (0x6040) commands
CW_DISABLE_VOLTAGE: int = 0x0000
CW_QUICK_STOP: int = 0x0002
CW_SHUTDOWN: int = 0x0006
CW_SWITCH_ON: int = 0x0007
CW_ENABLE_OPERATION: int = 0x000F
CW_FAULT_RESET: int = 0x0080

# Standard CiA-402 Modes of Operation (0x6060)
MODE_CSP: int = 8  # Cyclic Synchronous Position
MODE_CST: int = 10  # Cyclic Synchronous Torque
SUPPORTED_MODES: frozenset[int] = frozenset({MODE_CSP, MODE_CST})

# CiA-402 / CoE Emergency Error Codes (0x603F)
ERR_NONE: int = 0x0000
ERR_WKC_MISMATCH: int = 0x8130  # Life guard / heartbeat / WKC communication fault
ERR_CYCLE_OVERRUN: int = 0xFF01  # Deterministic 1 kHz cycle-time overrun fault
ERR_CYCLE_AND_WKC: int = 0xFF03  # Simultaneous cycle overrun and WKC fault

# Binary PDO frame formats (little-endian, matching EtherCAT wire order)
# RxPDO: slave_id(H), controlword(H), mode(b), pad(3x), target_pos(d), target_torque(d) -> 24 bytes
_RX_PDO_STRUCT = struct.Struct("<HHb3xdd")
# TxPDO: slave_id(H), statusword(H), state_code(B), mode(b), error_code(H),
#        actual_pos(d), actual_vel(d), actual_torque(d) -> 32 bytes
_TX_PDO_STRUCT = struct.Struct("<HHBbHddd")


class CiA402State(str, Enum):
    """Canonical CiA-402 servo-drive state machine states."""

    SWITCH_ON_DISABLED = "SWITCH_ON_DISABLED"
    READY_TO_SWITCH_ON = "READY_TO_SWITCH_ON"
    SWITCHED_ON = "SWITCHED_ON"
    OPERATION_ENABLED = "OPERATION_ENABLED"
    FAULT = "FAULT"


# CiA-402 Statusword (0x6041) bit patterns for each state
_STATE_TO_STATUSWORD: dict[CiA402State, int] = {
    CiA402State.SWITCH_ON_DISABLED: 0x0040,  # bit 6: Switch on disabled
    CiA402State.READY_TO_SWITCH_ON: 0x0021,  # bit 5 (Quick stop=1) | bit 0 (Ready)
    CiA402State.SWITCHED_ON: 0x0023,  # bit 5 | bit 1 (Switched on) | bit 0
    CiA402State.OPERATION_ENABLED: 0x0027,  # bit 5 | bit 2 (Op enabled) | bit 1 | bit 0
    CiA402State.FAULT: 0x0008,  # bit 3: Fault
}

_STATE_TO_CODE: dict[CiA402State, int] = {
    CiA402State.SWITCH_ON_DISABLED: 0,
    CiA402State.READY_TO_SWITCH_ON: 1,
    CiA402State.SWITCHED_ON: 2,
    CiA402State.OPERATION_ENABLED: 3,
    CiA402State.FAULT: 4,
}
_CODE_TO_STATE: dict[int, CiA402State] = {v: k for k, v in _STATE_TO_CODE.items()}


class SDOAbortCode(IntEnum):
    """Standard CANopen / CoE SDO abort codes."""

    OK = 0x00000000
    WRITE_ONLY = 0x06010001
    READ_ONLY = 0x06010002
    OBJECT_NOT_FOUND = 0x06020000
    TYPE_MISMATCH = 0x06070010
    SUBINDEX_NOT_FOUND = 0x06090011
    VALUE_RANGE_EXCEEDED = 0x06090030
    GENERAL_ERROR = 0x08000000


class SDOError(ValueError):
    """Raised when an SDO read/write violates object-dictionary rules."""

    def __init__(self, abort_code: SDOAbortCode, message: str) -> None:
        super().__init__(f"[0x{int(abort_code):08X}] {message}")
        self.abort_code = abort_code


@dataclass(frozen=True)
class RxPDO:
    """Master-to-slave cyclic Process Data Object (RxPDO)."""

    slave_id: int
    controlword: int = CW_DISABLE_VOLTAGE
    target_position: float = 0.0
    target_torque: float = 0.0
    mode_of_operation: int = MODE_CSP

    def __post_init__(self) -> None:
        if not isinstance(self.slave_id, int) or isinstance(self.slave_id, bool) or not (1 <= self.slave_id <= 0xFFFF):
            raise ValueError(f"slave_id must be an integer in [1, 65535], got {self.slave_id!r}")
        if not isinstance(self.controlword, int) or isinstance(self.controlword, bool) or not (0 <= self.controlword <= 0xFFFF):
            raise ValueError(f"controlword must be a uint16 in [0, 0xFFFF], got {self.controlword!r}")
        if not math.isfinite(self.target_position):
            raise ValueError(f"target_position must be finite, got {self.target_position!r}")
        if not math.isfinite(self.target_torque):
            raise ValueError(f"target_torque must be finite, got {self.target_torque!r}")
        if not isinstance(self.mode_of_operation, int) or isinstance(self.mode_of_operation, bool) or not (-128 <= self.mode_of_operation <= 127):
            raise ValueError(f"mode_of_operation must be an int8, got {self.mode_of_operation!r}")

    def to_bytes(self) -> bytes:
        """Pack RxPDO into a deterministic 24-byte little-endian EtherCAT payload."""
        return _RX_PDO_STRUCT.pack(
            self.slave_id,
            self.controlword,
            self.mode_of_operation,
            float(self.target_position),
            float(self.target_torque),
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "RxPDO":
        """Unpack a 24-byte EtherCAT payload into an RxPDO."""
        if len(data) != _RX_PDO_STRUCT.size:
            raise ValueError(f"RxPDO frame must be {_RX_PDO_STRUCT.size} bytes, got {len(data)}")
        slave_id, controlword, mode, target_pos, target_torque = _RX_PDO_STRUCT.unpack(data)
        return cls(
            slave_id=slave_id,
            controlword=controlword,
            target_position=target_pos,
            target_torque=target_torque,
            mode_of_operation=mode,
        )


@dataclass(frozen=True)
class TxPDO:
    """Slave-to-master cyclic Process Data Object (TxPDO)."""

    slave_id: int
    statusword: int
    state: CiA402State
    actual_position: float
    actual_velocity: float
    actual_torque: float
    mode_of_operation_display: int = MODE_CSP
    error_code: int = ERR_NONE

    def to_bytes(self) -> bytes:
        """Pack TxPDO into a deterministic 32-byte little-endian EtherCAT payload."""
        return _TX_PDO_STRUCT.pack(
            self.slave_id,
            self.statusword,
            _STATE_TO_CODE[self.state],
            self.mode_of_operation_display,
            self.error_code,
            float(self.actual_position),
            float(self.actual_velocity),
            float(self.actual_torque),
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "TxPDO":
        """Unpack a 32-byte EtherCAT payload into a TxPDO."""
        if len(data) != _TX_PDO_STRUCT.size:
            raise ValueError(f"TxPDO frame must be {_TX_PDO_STRUCT.size} bytes, got {len(data)}")
        slave_id, statusword, state_code, mode, error_code, pos, vel, torque = _TX_PDO_STRUCT.unpack(data)
        if state_code not in _CODE_TO_STATE:
            raise ValueError(f"Unknown CiA-402 state code: {state_code}")
        return cls(
            slave_id=slave_id,
            statusword=statusword,
            state=_CODE_TO_STATE[state_code],
            actual_position=pos,
            actual_velocity=vel,
            actual_torque=torque,
            mode_of_operation_display=mode,
            error_code=error_code,
        )


@dataclass(frozen=True)
class SDORequest:
    """Acyclic CoE Service Data Object (SDO) read/write request."""

    slave_id: int
    index: int
    subindex: int = 0
    is_write: bool = False
    value: int | float | str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.slave_id, int) or isinstance(self.slave_id, bool) or not (1 <= self.slave_id <= 0xFFFF):
            raise ValueError(f"slave_id must be in [1, 65535], got {self.slave_id!r}")
        if not isinstance(self.index, int) or isinstance(self.index, bool) or not (0 <= self.index <= 0xFFFF):
            raise ValueError(f"index must be a uint16 in [0x0000, 0xFFFF], got {self.index!r}")
        if not isinstance(self.subindex, int) or isinstance(self.subindex, bool) or not (0 <= self.subindex <= 0xFF):
            raise ValueError(f"subindex must be a uint8 in [0x00, 0xFF], got {self.subindex!r}")
        if self.is_write and self.value is None:
            raise ValueError("SDO write request must provide a non-None value")


@dataclass(frozen=True)
class SDOResponse:
    """Result of an acyclic SDO read/write transfer."""

    slave_id: int
    index: int
    subindex: int
    is_write: bool
    value: int | float | str | None
    abort_code: SDOAbortCode = SDOAbortCode.OK

    @property
    def ok(self) -> bool:
        return self.abort_code == SDOAbortCode.OK


@dataclass(frozen=True)
class EtherCATCycleReport:
    """Deterministic telemetry report for a single cyclic EtherCAT bus exchange."""

    cycle_index: int
    cycle_period_ms: float
    cycle_elapsed_ms: float
    expected_wkc: int
    actual_wkc: int
    overrun_fault: bool
    wkc_fault: bool
    fault_tripped: bool
    fault_reason: str | None
    tx_pdos: Mapping[int, TxPDO]
    timestamp_ms: float


@dataclass
class _SDOEntry:
    """Internal object-dictionary entry specification."""

    name: str
    value: int | float | str
    writable: bool
    value_type: type[int] | type[float] | type[str]
    min_value: float | None = None
    max_value: float | None = None
    allowed_values: frozenset[int] | None = None


@dataclass
class EtherCATSlaveSim:
    """Deterministic CiA-402 servo-drive slave simulator."""

    slave_id: int
    state: CiA402State = CiA402State.SWITCH_ON_DISABLED
    actual_position: float = 0.0
    actual_velocity: float = 0.0
    actual_torque: float = 0.0
    mode_of_operation: int = MODE_CSP
    error_code: int = ERR_NONE
    _last_controlword: int = field(default=CW_DISABLE_VOLTAGE, repr=False)
    _od: dict[tuple[int, int], _SDOEntry] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if not self._od:
            self._od = {
                (0x1000, 0x00): _SDOEntry("Device Type", 0x00020192, False, int),
                (0x1008, 0x00): _SDOEntry("Manufacturer Device Name", "GPAI-CiA402-Servo", False, str),
                (0x1018, 0x01): _SDOEntry("Vendor ID", 0x00000402, False, int),
                (0x603F, 0x00): _SDOEntry("Error Code", self.error_code, False, int),
                (0x6040, 0x00): _SDOEntry("Controlword", self._last_controlword, True, int, 0, 0xFFFF),
                (0x6041, 0x00): _SDOEntry("Statusword", self.statusword, False, int),
                (0x6060, 0x00): _SDOEntry(
                    "Modes of Operation",
                    self.mode_of_operation,
                    True,
                    int,
                    allowed_values=SUPPORTED_MODES,
                ),
                (0x6061, 0x00): _SDOEntry("Modes of Operation Display", self.mode_of_operation, False, int),
                (0x6064, 0x00): _SDOEntry("Position Actual Value", self.actual_position, False, float),
                (0x606C, 0x00): _SDOEntry("Velocity Actual Value", self.actual_velocity, False, float),
                (0x6071, 0x00): _SDOEntry("Target Torque", 0.0, True, float, -500.0, 500.0),
                (0x6072, 0x00): _SDOEntry("Max Torque", 50.0, True, float, 0.1, 500.0),
                (0x607A, 0x00): _SDOEntry("Target Position", 0.0, True, float, -100.0, 100.0),
                (0x607D, 0x01): _SDOEntry("Min Position Limit", -100.0, True, float, -10000.0, 0.0),
                (0x607D, 0x02): _SDOEntry("Max Position Limit", 100.0, True, float, 0.0, 10000.0),
                (0x607F, 0x00): _SDOEntry("Max Profile Velocity", 20.0, True, float, 0.1, 200.0),
                (0x6081, 0x00): _SDOEntry("Profile Velocity", 10.0, True, float, 0.1, 200.0),
            }
        self._sync_live_od()

    @property
    def statusword(self) -> int:
        return _STATE_TO_STATUSWORD[self.state]

    def _sync_live_od(self) -> None:
        self._od[(0x603F, 0x00)].value = self.error_code
        self._od[(0x6040, 0x00)].value = self._last_controlword
        self._od[(0x6041, 0x00)].value = self.statusword
        self._od[(0x6060, 0x00)].value = self.mode_of_operation
        self._od[(0x6061, 0x00)].value = self.mode_of_operation
        self._od[(0x6064, 0x00)].value = self.actual_position
        self._od[(0x606C, 0x00)].value = self.actual_velocity

    def trip_fault(self, error_code: int) -> TxPDO:
        """Immediately transition fail-closed to FAULT with strictly zero torque."""
        self.state = CiA402State.FAULT
        self.error_code = error_code
        self.actual_torque = 0.0
        self.actual_velocity = 0.0
        self._sync_live_od()
        return self.build_tx_pdo()

    def _advance_state_machine(self, controlword: int) -> None:
        """Apply CiA-402 controlword state transitions."""
        prev_fault_reset = bool(self._last_controlword & CW_FAULT_RESET)
        fault_reset = bool(controlword & CW_FAULT_RESET)
        enable_voltage = bool(controlword & 0x0002)
        quick_stop = bool(controlword & 0x0004)
        switch_on = bool(controlword & 0x0001)
        enable_operation = bool(controlword & 0x0008)

        if self.state == CiA402State.FAULT:
            # CiA-402 requires a 0 -> 1 rising edge on bit 7 (Fault Reset)
            if fault_reset and not prev_fault_reset:
                self.state = CiA402State.SWITCH_ON_DISABLED
                self.error_code = ERR_NONE
                self.actual_torque = 0.0
        elif not enable_voltage:
            self.state = CiA402State.SWITCH_ON_DISABLED
        elif self.state == CiA402State.SWITCH_ON_DISABLED:
            if enable_voltage and quick_stop and not switch_on:
                self.state = CiA402State.READY_TO_SWITCH_ON
        elif self.state == CiA402State.READY_TO_SWITCH_ON:
            if enable_voltage and quick_stop and switch_on:
                self.state = CiA402State.SWITCHED_ON
        elif self.state == CiA402State.SWITCHED_ON:
            if not quick_stop:
                self.state = CiA402State.SWITCH_ON_DISABLED
            elif not switch_on:
                self.state = CiA402State.READY_TO_SWITCH_ON
            elif enable_operation:
                self.state = CiA402State.OPERATION_ENABLED
        elif self.state == CiA402State.OPERATION_ENABLED:
            if not quick_stop:
                self.state = CiA402State.SWITCH_ON_DISABLED
            elif not switch_on:
                self.state = CiA402State.READY_TO_SWITCH_ON
            elif not enable_operation:
                self.state = CiA402State.SWITCHED_ON

        self._last_controlword = controlword

    def step(self, rx_pdo: RxPDO, dt_s: float) -> TxPDO:
        """Process one nominal cyclic RxPDO frame and advance servo dynamics."""
        if rx_pdo.mode_of_operation not in SUPPORTED_MODES:
            self._last_controlword = rx_pdo.controlword
            return self.trip_fault(0x6320)  # Parameter error (unsupported mode)

        self.mode_of_operation = rx_pdo.mode_of_operation
        self._advance_state_machine(rx_pdo.controlword)

        max_torque = float(self._od[(0x6072, 0x00)].value)
        max_vel = float(self._od[(0x607F, 0x00)].value)
        min_pos = float(self._od[(0x607D, 0x01)].value)
        max_pos = float(self._od[(0x607D, 0x02)].value)

        if self.state != CiA402State.OPERATION_ENABLED:
            # Torque must be strictly zero outside OPERATION_ENABLED
            self.actual_torque = 0.0
            self.actual_velocity = 0.0
        elif self.mode_of_operation == MODE_CSP:
            clamped_target = max(min_pos, min(max_pos, rx_pdo.target_position))
            pos_error = clamped_target - self.actual_position
            desired_vel = max(-max_vel, min(max_vel, pos_error / dt_s))
            # Deterministic proportional-derivative torque estimate (J=0.05 kg*m^2)
            raw_torque = 25.0 * pos_error + 0.5 * (desired_vel - self.actual_velocity)
            self.actual_torque = max(-max_torque, min(max_torque, raw_torque))
            self.actual_velocity = desired_vel
            self.actual_position = max(min_pos, min(max_pos, self.actual_position + desired_vel * dt_s))
            self._od[(0x607A, 0x00)].value = clamped_target
        elif self.mode_of_operation == MODE_CST:
            clamped_torque = max(-max_torque, min(max_torque, rx_pdo.target_torque))
            self.actual_torque = clamped_torque
            # Simple deterministic rigid-body inertia (J = 0.05 kg*m^2, viscous b = 0.1)
            accel = (clamped_torque - 0.1 * self.actual_velocity) / 0.05
            self.actual_velocity = max(-max_vel, min(max_vel, self.actual_velocity + accel * dt_s))
            self.actual_position = max(min_pos, min(max_pos, self.actual_position + self.actual_velocity * dt_s))
            self._od[(0x6071, 0x00)].value = clamped_torque

        self._sync_live_od()
        return self.build_tx_pdo()

    def build_tx_pdo(self) -> TxPDO:
        """Construct the current TxPDO snapshot for this slave."""
        return TxPDO(
            slave_id=self.slave_id,
            statusword=self.statusword,
            state=self.state,
            actual_position=self.actual_position,
            actual_velocity=self.actual_velocity,
            actual_torque=self.actual_torque,
            mode_of_operation_display=self.mode_of_operation,
            error_code=self.error_code,
        )

    def handle_sdo(self, request: SDORequest) -> SDOResponse:
        """Execute and validate an acyclic SDO read or write against the object dictionary."""
        key = (request.index, request.subindex)
        if key not in self._od:
            # Distinguish missing index vs missing subindex per CANopen CiA-301
            has_index = any(idx == request.index for idx, _ in self._od)
            if has_index:
                raise SDOError(
                    SDOAbortCode.SUBINDEX_NOT_FOUND,
                    f"Slave {self.slave_id}: subindex 0x{request.subindex:02X} not found on index 0x{request.index:04X}",
                )
            raise SDOError(
                SDOAbortCode.OBJECT_NOT_FOUND,
                f"Slave {self.slave_id}: object 0x{request.index:04X}:{request.subindex:02X} does not exist",
            )

        self._sync_live_od()
        entry = self._od[key]

        if not request.is_write:
            return SDOResponse(
                slave_id=self.slave_id,
                index=request.index,
                subindex=request.subindex,
                is_write=False,
                value=entry.value,
                abort_code=SDOAbortCode.OK,
            )

        if not entry.writable:
            raise SDOError(
                SDOAbortCode.READ_ONLY,
                f"Slave {self.slave_id}: object 0x{request.index:04X}:{request.subindex:02X} ({entry.name}) is read-only",
            )

        val = request.value
        if entry.value_type is int:
            if not isinstance(val, int) or isinstance(val, bool):
                raise SDOError(
                    SDOAbortCode.TYPE_MISMATCH,
                    f"Slave {self.slave_id}: object 0x{request.index:04X}:{request.subindex:02X} requires int, got {type(val).__name__}",
                )
            coerced: int | float | str = val
        elif entry.value_type is float:
            if not isinstance(val, (int, float)) or isinstance(val, bool) or not math.isfinite(float(val)):
                raise SDOError(
                    SDOAbortCode.TYPE_MISMATCH,
                    f"Slave {self.slave_id}: object 0x{request.index:04X}:{request.subindex:02X} requires finite float, got {val!r}",
                )
            coerced = float(val)
        else:
            if not isinstance(val, str):
                raise SDOError(
                    SDOAbortCode.TYPE_MISMATCH,
                    f"Slave {self.slave_id}: object 0x{request.index:04X}:{request.subindex:02X} requires str, got {type(val).__name__}",
                )
            coerced = val

        if entry.allowed_values is not None and coerced not in entry.allowed_values:
            raise SDOError(
                SDOAbortCode.VALUE_RANGE_EXCEEDED,
                f"Slave {self.slave_id}: value {coerced!r} not in allowed set {sorted(entry.allowed_values)} for 0x{request.index:04X}:{request.subindex:02X}",
            )

        if isinstance(coerced, (int, float)):
            if entry.min_value is not None and coerced < entry.min_value:
                raise SDOError(
                    SDOAbortCode.VALUE_RANGE_EXCEEDED,
                    f"Slave {self.slave_id}: value {coerced} < min {entry.min_value} for 0x{request.index:04X}:{request.subindex:02X}",
                )
            if entry.max_value is not None and coerced > entry.max_value:
                raise SDOError(
                    SDOAbortCode.VALUE_RANGE_EXCEEDED,
                    f"Slave {self.slave_id}: value {coerced} > max {entry.max_value} for 0x{request.index:04X}:{request.subindex:02X}",
                )

        # Cross-parameter consistency check for software position limits
        if key == (0x607D, 0x01) and float(coerced) >= float(self._od[(0x607D, 0x02)].value):
            raise SDOError(
                SDOAbortCode.VALUE_RANGE_EXCEEDED,
                f"Slave {self.slave_id}: min position limit {coerced} must be < max position limit {self._od[(0x607D, 0x02)].value}",
            )
        if key == (0x607D, 0x02) and float(coerced) <= float(self._od[(0x607D, 0x01)].value):
            raise SDOError(
                SDOAbortCode.VALUE_RANGE_EXCEEDED,
                f"Slave {self.slave_id}: max position limit {coerced} must be > min position limit {self._od[(0x607D, 0x01)].value}",
            )

        entry.value = coerced
        if key == (0x6060, 0x00):
            self.mode_of_operation = int(coerced)
            self._od[(0x6061, 0x00)].value = self.mode_of_operation
        elif key == (0x6040, 0x00):
            self._advance_state_machine(int(coerced))
        self._sync_live_od()

        return SDOResponse(
            slave_id=self.slave_id,
            index=request.index,
            subindex=request.subindex,
            is_write=True,
            value=entry.value,
            abort_code=SDOAbortCode.OK,
        )


class EtherCATMasterSim:
    """Deterministic 1 kHz EtherCAT master simulator managing CiA-402 slaves."""

    def __init__(
        self,
        slave_ids: Sequence[int] = (1,),
        *,
        cycle_period_ms: float = 1.0,
        wkc_per_slave: int = 3,
    ) -> None:
        if not slave_ids:
            raise ValueError("slave_ids must contain at least one slave")
        if len(set(slave_ids)) != len(slave_ids):
            raise ValueError(f"slave_ids must be unique, got {list(slave_ids)!r}")
        for sid in slave_ids:
            if not isinstance(sid, int) or isinstance(sid, bool) or not (1 <= sid <= 0xFFFF):
                raise ValueError(f"Invalid slave_id {sid!r}; must be int in [1, 65535]")
        if not math.isfinite(cycle_period_ms) or cycle_period_ms <= 0.0:
            raise ValueError(f"cycle_period_ms must be finite and > 0, got {cycle_period_ms!r}")
        if not isinstance(wkc_per_slave, int) or isinstance(wkc_per_slave, bool) or wkc_per_slave < 1:
            raise ValueError(f"wkc_per_slave must be an integer >= 1, got {wkc_per_slave!r}")

        self._cycle_period_ms: float = float(cycle_period_ms)
        self._wkc_per_slave: int = wkc_per_slave
        self._slaves: dict[int, EtherCATSlaveSim] = {sid: EtherCATSlaveSim(slave_id=sid) for sid in slave_ids}
        self._cycle_index: int = 0

    @property
    def cycle_period_ms(self) -> float:
        return self._cycle_period_ms

    @property
    def expected_wkc(self) -> int:
        return len(self._slaves) * self._wkc_per_slave

    @property
    def cycle_index(self) -> int:
        return self._cycle_index

    @property
    def slaves(self) -> Mapping[int, EtherCATSlaveSim]:
        return MappingProxyType(self._slaves)

    def _normalize_rx_pdos(self, rx_pdos: Sequence[RxPDO] | Mapping[int, RxPDO]) -> dict[int, RxPDO]:
        if isinstance(rx_pdos, Mapping):
            result: dict[int, RxPDO] = {}
            for sid, pdo in rx_pdos.items():
                if sid != pdo.slave_id:
                    raise ValueError(f"Mapping key {sid} does not match RxPDO.slave_id {pdo.slave_id}")
                if sid not in self._slaves:
                    raise ValueError(f"Unknown slave_id {sid}")
                result[sid] = pdo
            return result

        result = {}
        for pdo in rx_pdos:
            if pdo.slave_id not in self._slaves:
                raise ValueError(f"Unknown slave_id {pdo.slave_id}")
            if pdo.slave_id in result:
                raise ValueError(f"Duplicate RxPDO for slave_id {pdo.slave_id}")
            result[pdo.slave_id] = pdo
        return result

    def exchange_cycle(
        self,
        rx_pdos: Sequence[RxPDO] | Mapping[int, RxPDO],
        *,
        cycle_elapsed_ms: float = 0.5,
        actual_wkc: int | None = None,
    ) -> EtherCATCycleReport:
        """Execute one deterministic cyclic PDO exchange across all configured slaves.

        Fail-closed safety guarantee:
        If ``cycle_elapsed_ms > cycle_period_ms`` or ``actual_wkc < expected_wkc``,
        every slave immediately transitions to ``CiA402State.FAULT`` with ``0.0``
        torque and commanded targets are not applied.
        """
        if not math.isfinite(cycle_elapsed_ms) or cycle_elapsed_ms < 0.0:
            raise ValueError(f"cycle_elapsed_ms must be finite and >= 0, got {cycle_elapsed_ms!r}")

        pdo_map = self._normalize_rx_pdos(rx_pdos)
        if actual_wkc is None:
            resolved_wkc = len(pdo_map) * self._wkc_per_slave
        else:
            if not isinstance(actual_wkc, int) or isinstance(actual_wkc, bool) or actual_wkc < 0:
                raise ValueError(f"actual_wkc must be an integer >= 0, got {actual_wkc!r}")
            resolved_wkc = actual_wkc

        self._cycle_index += 1
        timestamp_ms = round(self._cycle_index * self._cycle_period_ms, 6)

        overrun_fault = cycle_elapsed_ms > self._cycle_period_ms
        wkc_fault = resolved_wkc < self.expected_wkc
        fault_tripped = overrun_fault or wkc_fault

        tx_pdos: dict[int, TxPDO] = {}
        fault_reason: str | None = None

        if fault_tripped:
            if overrun_fault and wkc_fault:
                err_code = ERR_CYCLE_AND_WKC
                fault_reason = (
                    f"cycle overrun ({cycle_elapsed_ms:.3f} ms > {self._cycle_period_ms:.3f} ms) "
                    f"and WKC mismatch ({resolved_wkc} < {self.expected_wkc})"
                )
            elif overrun_fault:
                err_code = ERR_CYCLE_OVERRUN
                fault_reason = f"cycle overrun ({cycle_elapsed_ms:.3f} ms > {self._cycle_period_ms:.3f} ms)"
            else:
                err_code = ERR_WKC_MISMATCH
                fault_reason = f"WKC mismatch ({resolved_wkc} < {self.expected_wkc})"

            for sid, slave in self._slaves.items():
                # Round-trip through TxPDO wire serialization for deterministic framing
                tx = slave.trip_fault(err_code)
                tx_pdos[sid] = TxPDO.from_bytes(tx.to_bytes())
        else:
            dt_s = self._cycle_period_ms / 1000.0
            for sid, slave in self._slaves.items():
                # Round-trip RxPDO and TxPDO through deterministic binary frames
                wire_rx = RxPDO.from_bytes(pdo_map[sid].to_bytes())
                tx = slave.step(wire_rx, dt_s)
                tx_pdos[sid] = TxPDO.from_bytes(tx.to_bytes())

        return EtherCATCycleReport(
            cycle_index=self._cycle_index,
            cycle_period_ms=self._cycle_period_ms,
            cycle_elapsed_ms=float(cycle_elapsed_ms),
            expected_wkc=self.expected_wkc,
            actual_wkc=resolved_wkc,
            overrun_fault=overrun_fault,
            wkc_fault=wkc_fault,
            fault_tripped=fault_tripped,
            fault_reason=fault_reason,
            tx_pdos=MappingProxyType(tx_pdos),
            timestamp_ms=timestamp_ms,
        )

    def startup_sequence(
        self,
        *,
        mode_of_operation: int = MODE_CSP,
        cycle_elapsed_ms: float = 0.25,
    ) -> list[EtherCATCycleReport]:
        """Run the canonical 3-step CiA-402 startup sequence to OPERATION_ENABLED.

        Transitions:
          1. CW_SHUTDOWN (0x0006): SWITCH_ON_DISABLED -> READY_TO_SWITCH_ON
          2. CW_SWITCH_ON (0x0007): READY_TO_SWITCH_ON -> SWITCHED_ON
          3. CW_ENABLE_OPERATION (0x000F): SWITCHED_ON -> OPERATION_ENABLED
        """
        reports: list[EtherCATCycleReport] = []
        for cw in (CW_SHUTDOWN, CW_SWITCH_ON, CW_ENABLE_OPERATION):
            rx = [
                RxPDO(
                    slave_id=sid,
                    controlword=cw,
                    target_position=slave.actual_position,
                    target_torque=0.0,
                    mode_of_operation=mode_of_operation,
                )
                for sid, slave in self._slaves.items()
            ]
            reports.append(self.exchange_cycle(rx, cycle_elapsed_ms=cycle_elapsed_ms))
        return reports

    def fault_reset(self, *, cycle_elapsed_ms: float = 0.25) -> list[EtherCATCycleReport]:
        """Issue a CiA-402 rising-edge fault reset (0x0000 -> 0x0080) to clear FAULT."""
        reports: list[EtherCATCycleReport] = []
        for cw in (CW_DISABLE_VOLTAGE, CW_FAULT_RESET):
            rx = [
                RxPDO(
                    slave_id=sid,
                    controlword=cw,
                    target_position=slave.actual_position,
                    target_torque=0.0,
                    mode_of_operation=slave.mode_of_operation,
                )
                for sid, slave in self._slaves.items()
            ]
            reports.append(self.exchange_cycle(rx, cycle_elapsed_ms=cycle_elapsed_ms))
        return reports

    def sdo_transfer(self, request: SDORequest) -> SDOResponse:
        """Execute an acyclic SDO read/write request against the addressed slave."""
        if request.slave_id not in self._slaves:
            raise SDOError(
                SDOAbortCode.GENERAL_ERROR,
                f"Unknown slave_id {request.slave_id}",
            )
        return self._slaves[request.slave_id].handle_sdo(request)

    def read_sdo(self, slave_id: int, index: int, subindex: int = 0) -> SDOResponse:
        """Convenience wrapper for an SDO upload (read)."""
        return self.sdo_transfer(SDORequest(slave_id=slave_id, index=index, subindex=subindex, is_write=False))

    def write_sdo(
        self,
        slave_id: int,
        index: int,
        subindex: int,
        value: int | float | str,
    ) -> SDOResponse:
        """Convenience wrapper for an SDO download (write)."""
        return self.sdo_transfer(
            SDORequest(slave_id=slave_id, index=index, subindex=subindex, is_write=True, value=value)
        )
