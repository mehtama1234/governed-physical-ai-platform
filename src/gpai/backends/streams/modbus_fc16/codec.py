"""Hardened Modbus TCP multi-register framing, server, and client (FC03/FC04/FC16).

Implements strict Modbus TCP MBAP ADU bounds checking (<= 260 bytes),
unit-ID routing, exception PDU encoding/decoding, atomic FC16 multi-register
writes, and exact-read framing resilient to arbitrary TCP fragmentation.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import IntEnum
import socket
import socketserver
import struct
import threading

MODBUS_PROTOCOL_ID = 0x0000
MBAP_HEADER_SIZE = 7
MAX_MODBUS_TCP_ADU_BYTES = 260
MAX_MODBUS_PDU_BYTES = MAX_MODBUS_TCP_ADU_BYTES - MBAP_HEADER_SIZE  # 253
MIN_MBAP_LENGTH = 2  # 1-byte unit_id + at least 1-byte function code
MAX_MBAP_LENGTH = MAX_MODBUS_PDU_BYTES + 1  # 254 (6 + 254 == 260 ADU bytes)

FC_READ_HOLDING_REGISTERS = 0x03
FC_READ_INPUT_REGISTERS = 0x04
FC_WRITE_MULTIPLE_REGISTERS = 0x10

MAX_READ_REGISTERS = 125  # 2 + 250 = 252 PDU bytes <= 253
MAX_WRITE_REGISTERS = 123  # 6 + 246 = 252 PDU bytes <= 253


class ModbusExceptionCode(IntEnum):
    """Standard Modbus exception codes."""

    ILLEGAL_FUNCTION = 0x01
    ILLEGAL_DATA_ADDRESS = 0x02
    ILLEGAL_DATA_VALUE = 0x03
    SERVER_DEVICE_FAILURE = 0x04
    GATEWAY_TARGET_FAILED = 0x0B


class ModbusFramingError(ValueError):
    """Raised when an MBAP header, ADU, or PDU violates Modbus TCP framing rules."""


class ModbusExceptionError(Exception):
    """Raised when a Modbus server responds with an exception PDU."""

    def __init__(
        self,
        function_code: int,
        exception_code: int,
        *,
        unit_id: int | None = None,
    ) -> None:
        self.function_code = function_code
        self.exception_code = exception_code
        self.unit_id = unit_id
        unit_suffix = f" (unit_id={unit_id})" if unit_id is not None else ""
        super().__init__(
            f"Modbus exception on FC 0x{function_code:02X}: "
            f"code 0x{exception_code:02X}{unit_suffix}"
        )


@dataclass(frozen=True, slots=True)
class MBAPHeader:
    """Decoded 7-byte Modbus TCP MBAP header."""

    tx_id: int
    proto_id: int
    length: int
    unit_id: int

    @property
    def pdu_length(self) -> int:
        return self.length - 1

    @property
    def adu_length(self) -> int:
        return 6 + self.length


@dataclass(frozen=True, slots=True)
class ModbusFrame:
    """Decoded Modbus TCP ADU frame."""

    tx_id: int
    unit_id: int
    pdu: bytes


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    """Read exactly `size` bytes from a stream socket, handling arbitrary fragmentation."""
    if size < 0:
        raise ValueError(f"size must be non-negative, got {size}")
    if size == 0:
        return b""
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ConnectionError(
                f"unexpected EOF on Modbus TCP stream (got {len(buf)} of {size} bytes)"
            )
        buf.extend(chunk)
    return bytes(buf)


def _send_all(sock: socket.socket, data: bytes, chunk_size: int | None = None) -> None:
    """Send all bytes, optionally splitting into fixed-size chunks for fragmentation tests."""
    if chunk_size is None or chunk_size <= 0:
        sock.sendall(data)
        return
    view = memoryview(data)
    for offset in range(0, len(view), chunk_size):
        sock.sendall(view[offset : offset + chunk_size])


def encode_mbap_header(
    tx_id: int,
    pdu_length: int,
    unit_id: int,
    *,
    proto_id: int = MODBUS_PROTOCOL_ID,
) -> bytes:
    """Encode a 7-byte MBAP header with strict 260-byte ADU bounds checking."""
    if not (0 <= tx_id <= 0xFFFF):
        raise ModbusFramingError(f"tx_id out of range: {tx_id}")
    if proto_id != MODBUS_PROTOCOL_ID:
        raise ModbusFramingError(f"invalid Modbus protocol_id: 0x{proto_id:04X}")
    if not (0 <= unit_id <= 0xFF):
        raise ModbusFramingError(f"unit_id out of range: {unit_id}")
    if not (1 <= pdu_length <= MAX_MODBUS_PDU_BYTES):
        raise ModbusFramingError(
            f"PDU length {pdu_length} exceeds Modbus TCP bounds [1, {MAX_MODBUS_PDU_BYTES}]"
        )
    mbap_length = pdu_length + 1
    return struct.pack(">HHHB", tx_id, proto_id, mbap_length, unit_id)


def decode_mbap_header(header: bytes) -> MBAPHeader:
    """Decode and validate a 7-byte MBAP header."""
    if len(header) != MBAP_HEADER_SIZE:
        raise ModbusFramingError(
            f"MBAP header must be {MBAP_HEADER_SIZE} bytes, got {len(header)}"
        )
    tx_id, proto_id, length, unit_id = struct.unpack(">HHHB", header)
    if proto_id != MODBUS_PROTOCOL_ID:
        raise ModbusFramingError(f"unsupported Modbus protocol_id: 0x{proto_id:04X}")
    if length < MIN_MBAP_LENGTH or length > MAX_MBAP_LENGTH:
        raise ModbusFramingError(
            f"MBAP length {length} implies ADU size {6 + length}, "
            f"outside allowed bounds [8, {MAX_MODBUS_TCP_ADU_BYTES}]"
        )
    return MBAPHeader(tx_id=tx_id, proto_id=proto_id, length=length, unit_id=unit_id)


def encode_adu(tx_id: int, unit_id: int, pdu: bytes) -> bytes:
    """Encode a full Modbus TCP ADU (MBAP header + PDU) with <= 260 byte guarantee."""
    header = encode_mbap_header(tx_id, len(pdu), unit_id)
    adu = header + pdu
    if len(adu) > MAX_MODBUS_TCP_ADU_BYTES:
        raise ModbusFramingError(
            f"ADU size {len(adu)} exceeds {MAX_MODBUS_TCP_ADU_BYTES} bytes"
        )
    return adu


def decode_adu(adu: bytes) -> ModbusFrame:
    """Decode and validate a full Modbus TCP ADU."""
    if len(adu) < MBAP_HEADER_SIZE + 1:
        raise ModbusFramingError(f"ADU too short: {len(adu)} bytes")
    if len(adu) > MAX_MODBUS_TCP_ADU_BYTES:
        raise ModbusFramingError(
            f"ADU size {len(adu)} exceeds {MAX_MODBUS_TCP_ADU_BYTES} bytes"
        )
    header = decode_mbap_header(adu[:MBAP_HEADER_SIZE])
    if len(adu) != header.adu_length:
        raise ModbusFramingError(
            f"ADU byte length {len(adu)} does not match MBAP length {header.adu_length}"
        )
    return ModbusFrame(
        tx_id=header.tx_id,
        unit_id=header.unit_id,
        pdu=adu[MBAP_HEADER_SIZE:],
    )


def encode_exception_pdu(function_code: int, exception_code: int) -> bytes:
    """Encode a 2-byte Modbus exception PDU."""
    if not (0x01 <= function_code <= 0x7F):
        raise ModbusFramingError(f"invalid function code for exception: 0x{function_code:02X}")
    if not (0x00 <= exception_code <= 0xFF):
        raise ModbusFramingError(f"invalid exception code: 0x{exception_code:02X}")
    return struct.pack(">BB", function_code | 0x80, exception_code)


def is_exception_pdu(pdu: bytes) -> bool:
    """Return True if the PDU carries the Modbus exception high bit (0x80)."""
    return len(pdu) >= 1 and bool(pdu[0] & 0x80)


def decode_exception_pdu(pdu: bytes) -> tuple[int, int]:
    """Decode a 2-byte Modbus exception PDU into (original_function_code, exception_code)."""
    if len(pdu) != 2 or not (pdu[0] & 0x80):
        raise ModbusFramingError(f"invalid exception PDU: {pdu.hex()}")
    return (pdu[0] & 0x7F, pdu[1])


def encode_read_registers_request(function_code: int, start_addr: int, count: int) -> bytes:
    """Encode an FC03 (holding) or FC04 (input) read registers request PDU."""
    if function_code not in (FC_READ_HOLDING_REGISTERS, FC_READ_INPUT_REGISTERS):
        raise ModbusFramingError(f"unsupported read function code: 0x{function_code:02X}")
    if not (0 <= start_addr <= 0xFFFF):
        raise ModbusFramingError(f"start_addr out of range: {start_addr}")
    if not (1 <= count <= MAX_READ_REGISTERS):
        raise ModbusFramingError(
            f"register read count {count} outside [1, {MAX_READ_REGISTERS}]"
        )
    return struct.pack(">BHH", function_code, start_addr, count)


def decode_read_registers_response(
    pdu: bytes,
    expected_fc: int,
    *,
    expected_count: int | None = None,
    unit_id: int | None = None,
) -> list[int]:
    """Decode an FC03/FC04 response PDU into a list of uint16 register values."""
    if not pdu:
        raise ModbusFramingError("empty response PDU")
    if is_exception_pdu(pdu):
        orig_fc, exc_code = decode_exception_pdu(pdu)
        raise ModbusExceptionError(orig_fc, exc_code, unit_id=unit_id)
    if pdu[0] != expected_fc:
        raise ModbusFramingError(
            f"unexpected function code 0x{pdu[0]:02X}, expected 0x{expected_fc:02X}"
        )
    if len(pdu) < 2:
        raise ModbusFramingError("truncated read response PDU")
    byte_count = pdu[1]
    if byte_count % 2 != 0 or len(pdu) != 2 + byte_count:
        raise ModbusFramingError(
            f"malformed read response byte_count={byte_count} for PDU length={len(pdu)}"
        )
    count = byte_count // 2
    if count < 1 or count > MAX_READ_REGISTERS:
        raise ModbusFramingError(f"response register count {count} out of bounds")
    if expected_count is not None and count != expected_count:
        raise ModbusFramingError(
            f"expected {expected_count} registers, received {count}"
        )
    return list(struct.unpack(f">{count}H", pdu[2:]))


def encode_write_multiple_registers_request(
    start_addr: int,
    values: Sequence[int],
) -> bytes:
    """Encode an FC16 (0x10) Write Multiple Registers request PDU."""
    if not (0 <= start_addr <= 0xFFFF):
        raise ModbusFramingError(f"start_addr out of range: {start_addr}")
    count = len(values)
    if not (1 <= count <= MAX_WRITE_REGISTERS):
        raise ModbusFramingError(
            f"FC16 register count {count} outside [1, {MAX_WRITE_REGISTERS}]"
        )
    for idx, val in enumerate(values):
        if not (0 <= val <= 0xFFFF):
            raise ModbusFramingError(f"register value[{idx}] out of uint16 range: {val}")
    byte_count = count * 2
    header = struct.pack(">BHHB", FC_WRITE_MULTIPLE_REGISTERS, start_addr, count, byte_count)
    payload = struct.pack(f">{count}H", *values)
    return header + payload


def decode_write_multiple_registers_response(
    pdu: bytes,
    *,
    unit_id: int | None = None,
) -> tuple[int, int]:
    """Decode an FC16 response PDU into (start_addr, quantity)."""
    if not pdu:
        raise ModbusFramingError("empty response PDU")
    if is_exception_pdu(pdu):
        orig_fc, exc_code = decode_exception_pdu(pdu)
        raise ModbusExceptionError(orig_fc, exc_code, unit_id=unit_id)
    if len(pdu) != 5 or pdu[0] != FC_WRITE_MULTIPLE_REGISTERS:
        raise ModbusFramingError(f"malformed FC16 response PDU: {pdu.hex()}")
    start_addr, quantity = struct.unpack(">HH", pdu[1:5])
    return (start_addr, quantity)


class UnitRegisterBank:
    """Thread-safe register store for a single Modbus unit ID."""

    def __init__(self, register_count: int = 1024) -> None:
        if not (1 <= register_count <= 65536):
            raise ValueError(f"register_count must be in [1, 65536], got {register_count}")
        self.register_count = register_count
        self._lock = threading.Lock()
        self._holding = [0] * register_count
        self._input = [0] * register_count

    def _check_range(self, start_addr: int, count: int) -> None:
        if start_addr < 0 or count < 1 or start_addr + count > self.register_count:
            raise IndexError(
                f"register range [{start_addr}, {start_addr + count}) "
                f"out of bounds for size {self.register_count}"
            )

    def read_holding(self, start_addr: int, count: int) -> list[int]:
        with self._lock:
            self._check_range(start_addr, count)
            return list(self._holding[start_addr : start_addr + count])

    def read_input(self, start_addr: int, count: int) -> list[int]:
        with self._lock:
            self._check_range(start_addr, count)
            return list(self._input[start_addr : start_addr + count])

    def write_holding_atomic(self, start_addr: int, values: Sequence[int]) -> None:
        """Atomically write all registers under the unit lock (no torn writes)."""
        count = len(values)
        normalized = [int(v) & 0xFFFF for v in values]
        with self._lock:
            self._check_range(start_addr, count)
            self._holding[start_addr : start_addr + count] = normalized

    def set_input_registers(self, start_addr: int, values: Sequence[int]) -> None:
        """Atomically update read-only input registers (FC04 backing store)."""
        count = len(values)
        normalized = [int(v) & 0xFFFF for v in values]
        with self._lock:
            self._check_range(start_addr, count)
            self._input[start_addr : start_addr + count] = normalized


class _ThreadedTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class ModbusBatchServer:
    """Hardened, thread-safe Modbus TCP server with FC03/FC04/FC16 and unit-ID routing."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        socket_timeout_s: float = 2.0,
        unit_ids: Sequence[int] = (1,),
        register_count: int = 1024,
        send_chunk_size: int | None = None,
    ) -> None:
        self.host = host
        self.socket_timeout_s = socket_timeout_s
        self.send_chunk_size = send_chunk_size
        self._units_lock = threading.Lock()
        self._units: dict[int, UnitRegisterBank] = {}
        for uid in unit_ids:
            if not (0 <= uid <= 0xFF):
                raise ValueError(f"unit_id out of range: {uid}")
            self._units[uid] = UnitRegisterBank(register_count=register_count)

        parent = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                self.request.settimeout(parent.socket_timeout_s)
                while True:
                    try:
                        raw_header = _recv_exact(self.request, MBAP_HEADER_SIZE)
                    except (ConnectionError, TimeoutError, OSError):
                        return
                    try:
                        header = decode_mbap_header(raw_header)
                    except ModbusFramingError:
                        # Malformed MBAP (wrong proto_id, length < 2, or ADU > 260 bytes):
                        # close connection cleanly without crashing or blocking other clients.
                        return
                    try:
                        pdu = _recv_exact(self.request, header.pdu_length)
                    except (ConnectionError, TimeoutError, OSError):
                        return
                    response_pdu = parent._dispatch_pdu(header.unit_id, pdu)
                    try:
                        resp_adu = encode_adu(header.tx_id, header.unit_id, response_pdu)
                        _send_all(self.request, resp_adu, chunk_size=parent.send_chunk_size)
                    except (ModbusFramingError, OSError):
                        return

        self._server = _ThreadedTCPServer((host, port), Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name=f"modbus-batch-server-{self.port}",
            daemon=True,
        )
        self._thread.start()

    def get_unit(self, unit_id: int) -> UnitRegisterBank:
        with self._units_lock:
            return self._units[unit_id]

    def register_unit(self, unit_id: int, *, register_count: int = 1024) -> UnitRegisterBank:
        if not (0 <= unit_id <= 0xFF):
            raise ValueError(f"unit_id out of range: {unit_id}")
        with self._units_lock:
            bank = UnitRegisterBank(register_count=register_count)
            self._units[unit_id] = bank
            return bank

    def set_input_registers(
        self,
        unit_id: int,
        start_addr: int,
        values: Sequence[int],
    ) -> None:
        self.get_unit(unit_id).set_input_registers(start_addr, values)

    def set_holding_registers(
        self,
        unit_id: int,
        start_addr: int,
        values: Sequence[int],
    ) -> None:
        self.get_unit(unit_id).write_holding_atomic(start_addr, values)

    def _dispatch_pdu(self, unit_id: int, pdu: bytes) -> bytes:
        if not pdu:
            return encode_exception_pdu(0x01, ModbusExceptionCode.ILLEGAL_FUNCTION)
        fc = pdu[0]
        if fc & 0x80:
            return encode_exception_pdu(fc & 0x7F, ModbusExceptionCode.ILLEGAL_FUNCTION)

        with self._units_lock:
            bank = self._units.get(unit_id)
        if bank is None:
            return encode_exception_pdu(fc, ModbusExceptionCode.GATEWAY_TARGET_FAILED)

        if fc in (FC_READ_HOLDING_REGISTERS, FC_READ_INPUT_REGISTERS):
            if len(pdu) != 5:
                return encode_exception_pdu(fc, ModbusExceptionCode.ILLEGAL_DATA_VALUE)
            start_addr, count = struct.unpack(">HH", pdu[1:5])
            if count < 1 or count > MAX_READ_REGISTERS:
                return encode_exception_pdu(fc, ModbusExceptionCode.ILLEGAL_DATA_VALUE)
            try:
                values = (
                    bank.read_holding(start_addr, count)
                    if fc == FC_READ_HOLDING_REGISTERS
                    else bank.read_input(start_addr, count)
                )
            except IndexError:
                return encode_exception_pdu(fc, ModbusExceptionCode.ILLEGAL_DATA_ADDRESS)
            payload = struct.pack(f">{count}H", *values)
            return struct.pack(">BB", fc, len(payload)) + payload

        if fc == FC_WRITE_MULTIPLE_REGISTERS:
            if len(pdu) < 6:
                return encode_exception_pdu(fc, ModbusExceptionCode.ILLEGAL_DATA_VALUE)
            start_addr, count, byte_count = struct.unpack(">HHB", pdu[1:6])
            if (
                count < 1
                or count > MAX_WRITE_REGISTERS
                or byte_count != count * 2
                or len(pdu) != 6 + byte_count
            ):
                return encode_exception_pdu(fc, ModbusExceptionCode.ILLEGAL_DATA_VALUE)
            values = struct.unpack(f">{count}H", pdu[6:])
            try:
                bank.write_holding_atomic(start_addr, values)
            except IndexError:
                return encode_exception_pdu(fc, ModbusExceptionCode.ILLEGAL_DATA_ADDRESS)
            return struct.pack(">BHH", fc, start_addr, count)

        return encode_exception_pdu(fc, ModbusExceptionCode.ILLEGAL_FUNCTION)

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)

    def __enter__(self) -> ModbusBatchServer:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


class ModbusBatchClient:
    """Thread-safe Modbus TCP client supporting FC03, FC04, FC16, and fragmented I/O."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int,
        timeout_s: float = 2.0,
        default_unit_id: int = 1,
        send_chunk_size: int | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.timeout_s = timeout_s
        self.default_unit_id = default_unit_id
        self.send_chunk_size = send_chunk_size
        self._lock = threading.Lock()
        self._tx_id = 0
        self._sock: socket.socket | None = None

    def _ensure_connected(self) -> socket.socket:
        if self._sock is None:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout_s)
            sock.settimeout(self.timeout_s)
            self._sock = sock
        return self._sock

    def _drop_socket(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def exchange_pdu(self, pdu: bytes, *, unit_id: int | None = None) -> bytes:
        """Send a raw PDU wrapped in MBAP and return the response PDU."""
        uid = self.default_unit_id if unit_id is None else unit_id
        with self._lock:
            self._tx_id = (self._tx_id % 0xFFFF) + 1
            tx_id = self._tx_id
            req_adu = encode_adu(tx_id, uid, pdu)
            sock = self._ensure_connected()
            try:
                _send_all(sock, req_adu, chunk_size=self.send_chunk_size)
                raw_header = _recv_exact(sock, MBAP_HEADER_SIZE)
                header = decode_mbap_header(raw_header)
                if header.tx_id != tx_id:
                    raise ModbusFramingError(
                        f"transaction ID mismatch: expected {tx_id}, got {header.tx_id}"
                    )
                if header.unit_id != uid:
                    raise ModbusFramingError(
                        f"unit ID mismatch: expected {uid}, got {header.unit_id}"
                    )
                return _recv_exact(sock, header.pdu_length)
            except (ConnectionError, TimeoutError, OSError, ModbusFramingError):
                self._drop_socket()
                raise

    def read_holding_registers(
        self,
        start_addr: int,
        count: int,
        *,
        unit_id: int | None = None,
    ) -> list[int]:
        uid = self.default_unit_id if unit_id is None else unit_id
        req = encode_read_registers_request(FC_READ_HOLDING_REGISTERS, start_addr, count)
        resp = self.exchange_pdu(req, unit_id=uid)
        return decode_read_registers_response(
            resp,
            FC_READ_HOLDING_REGISTERS,
            expected_count=count,
            unit_id=uid,
        )

    def read_input_registers(
        self,
        start_addr: int,
        count: int,
        *,
        unit_id: int | None = None,
    ) -> list[int]:
        uid = self.default_unit_id if unit_id is None else unit_id
        req = encode_read_registers_request(FC_READ_INPUT_REGISTERS, start_addr, count)
        resp = self.exchange_pdu(req, unit_id=uid)
        return decode_read_registers_response(
            resp,
            FC_READ_INPUT_REGISTERS,
            expected_count=count,
            unit_id=uid,
        )

    def write_multiple_registers(
        self,
        start_addr: int,
        values: Sequence[int],
        *,
        unit_id: int | None = None,
    ) -> tuple[int, int]:
        uid = self.default_unit_id if unit_id is None else unit_id
        req = encode_write_multiple_registers_request(start_addr, values)
        resp = self.exchange_pdu(req, unit_id=uid)
        echo_addr, echo_count = decode_write_multiple_registers_response(resp, unit_id=uid)
        if echo_addr != start_addr or echo_count != len(values):
            raise ModbusFramingError(
                f"FC16 echo mismatch: expected ({start_addr}, {len(values)}), "
                f"got ({echo_addr}, {echo_count})"
            )
        return (echo_addr, echo_count)

    def close(self) -> None:
        with self._lock:
            self._drop_socket()

    def __enter__(self) -> ModbusBatchClient:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()
