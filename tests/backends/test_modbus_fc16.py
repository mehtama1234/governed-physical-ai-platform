"""Unit and localhost TCP integration tests for hardened Modbus FC03/FC04/FC16 framing."""

from __future__ import annotations

import socket
import struct
import threading
import unittest

from gpai.backends.streams.modbus_fc16 import (
    FC_READ_HOLDING_REGISTERS,
    FC_READ_INPUT_REGISTERS,
    FC_WRITE_MULTIPLE_REGISTERS,
    MAX_MBAP_LENGTH,
    MAX_MODBUS_PDU_BYTES,
    MAX_MODBUS_TCP_ADU_BYTES,
    MAX_READ_REGISTERS,
    MAX_WRITE_REGISTERS,
    MBAP_HEADER_SIZE,
    ModbusBatchClient,
    ModbusBatchServer,
    ModbusExceptionCode,
    ModbusExceptionError,
    ModbusFramingError,
    _recv_exact,
    decode_adu,
    decode_exception_pdu,
    decode_mbap_header,
    encode_adu,
    encode_exception_pdu,
    encode_mbap_header,
    encode_read_registers_request,
    encode_write_multiple_registers_request,
    is_exception_pdu,
)


class _OneByteChunkSocket:
    """Test double that yields at most 1 byte per recv() call."""

    def __init__(self, payload: bytes) -> None:
        self._data = payload
        self._pos = 0
        self.recv_calls = 0

    def recv(self, bufsize: int) -> bytes:
        self.recv_calls += 1
        if self._pos >= len(self._data) or bufsize <= 0:
            return b""
        byte = self._data[self._pos : self._pos + 1]
        self._pos += 1
        return byte


class TestModbusCodecAndFraming(unittest.TestCase):
    def test_adu_exact_260_byte_boundary(self) -> None:
        max_pdu = bytes([FC_READ_HOLDING_REGISTERS]) + bytes(MAX_MODBUS_PDU_BYTES - 1)
        adu = encode_adu(tx_id=0x1234, unit_id=7, pdu=max_pdu)
        self.assertEqual(len(adu), MAX_MODBUS_TCP_ADU_BYTES)

        frame = decode_adu(adu)
        self.assertEqual(frame.tx_id, 0x1234)
        self.assertEqual(frame.unit_id, 7)
        self.assertEqual(frame.pdu, max_pdu)

        # 261 bytes (PDU = 254 bytes) must be rejected.
        with self.assertRaises(ModbusFramingError):
            encode_adu(tx_id=1, unit_id=1, pdu=b"\x03" * (MAX_MODBUS_PDU_BYTES + 1))

        oversized_header = struct.pack(">HHHB", 1, 0, MAX_MBAP_LENGTH + 1, 1)
        with self.assertRaises(ModbusFramingError):
            decode_mbap_header(oversized_header)

    def test_mbap_rejects_wrong_protocol_and_short_length(self) -> None:
        bad_proto = struct.pack(">HHHB", 1, 0x0001, 6, 1)
        with self.assertRaises(ModbusFramingError):
            decode_mbap_header(bad_proto)

        short_len = struct.pack(">HHHB", 1, 0, 1, 1)
        with self.assertRaises(ModbusFramingError):
            decode_mbap_header(short_len)

        with self.assertRaises(ModbusFramingError):
            encode_mbap_header(1, 5, 1, proto_id=1)

    def test_exception_pdu_roundtrip(self) -> None:
        for code in (
            ModbusExceptionCode.ILLEGAL_FUNCTION,
            ModbusExceptionCode.ILLEGAL_DATA_ADDRESS,
            ModbusExceptionCode.ILLEGAL_DATA_VALUE,
            ModbusExceptionCode.GATEWAY_TARGET_FAILED,
        ):
            pdu = encode_exception_pdu(FC_WRITE_MULTIPLE_REGISTERS, code)
            self.assertTrue(is_exception_pdu(pdu))
            fc, decoded_code = decode_exception_pdu(pdu)
            self.assertEqual(fc, FC_WRITE_MULTIPLE_REGISTERS)
            self.assertEqual(decoded_code, code)

    def test_request_bounds_validation(self) -> None:
        self.assertEqual(
            len(encode_read_registers_request(FC_READ_HOLDING_REGISTERS, 0, MAX_READ_REGISTERS)),
            5,
        )
        with self.assertRaises(ModbusFramingError):
            encode_read_registers_request(FC_READ_HOLDING_REGISTERS, 0, 0)
        with self.assertRaises(ModbusFramingError):
            encode_read_registers_request(FC_READ_INPUT_REGISTERS, 0, MAX_READ_REGISTERS + 1)

        max_fc16 = encode_write_multiple_registers_request(0, [0xABCD] * MAX_WRITE_REGISTERS)
        self.assertEqual(len(max_fc16), 6 + MAX_WRITE_REGISTERS * 2)
        self.assertLessEqual(MBAP_HEADER_SIZE + len(max_fc16), MAX_MODBUS_TCP_ADU_BYTES)

        with self.assertRaises(ModbusFramingError):
            encode_write_multiple_registers_request(0, [])
        with self.assertRaises(ModbusFramingError):
            encode_write_multiple_registers_request(0, [1] * (MAX_WRITE_REGISTERS + 1))
        with self.assertRaises(ModbusFramingError):
            encode_write_multiple_registers_request(0, [0x10000])

    def test_recv_exact_one_byte_at_a_time(self) -> None:
        pdu = encode_write_multiple_registers_request(10, [100, 200, 300, 400])
        adu = encode_adu(tx_id=99, unit_id=3, pdu=pdu)
        chunk_sock = _OneByteChunkSocket(adu)

        raw_hdr = _recv_exact(chunk_sock, MBAP_HEADER_SIZE)  # type: ignore[arg-type]
        hdr = decode_mbap_header(raw_hdr)
        raw_pdu = _recv_exact(chunk_sock, hdr.pdu_length)  # type: ignore[arg-type]

        self.assertEqual(chunk_sock.recv_calls, len(adu))
        self.assertEqual(raw_hdr + raw_pdu, adu)
        self.assertEqual(hdr.tx_id, 99)
        self.assertEqual(hdr.unit_id, 3)
        self.assertEqual(raw_pdu, pdu)

        # Truncated stream raises ConnectionError.
        short_sock = _OneByteChunkSocket(adu[:-1])
        with self.assertRaises(ConnectionError):
            _recv_exact(short_sock, len(adu))  # type: ignore[arg-type]


class TestModbusBatchServerAndClient(unittest.TestCase):
    def test_fc16_atomic_write_and_fc03_fc04_batch_readback(self) -> None:
        with ModbusBatchServer(unit_ids=(1, 2), register_count=256) as server:
            input_batch = [(i * 37) & 0xFFFF for i in range(MAX_READ_REGISTERS)]
            server.set_input_registers(unit_id=1, start_addr=10, values=input_batch)
            server.set_input_registers(unit_id=2, start_addr=0, values=[9001, 9002, 9003])

            with ModbusBatchClient(port=server.port, default_unit_id=1) as client:
                holding_batch = [(0x1000 + i * 13) & 0xFFFF for i in range(MAX_WRITE_REGISTERS)]
                echo_addr, echo_qty = client.write_multiple_registers(20, holding_batch, unit_id=1)
                self.assertEqual((echo_addr, echo_qty), (20, MAX_WRITE_REGISTERS))

                readback = client.read_holding_registers(20, MAX_WRITE_REGISTERS, unit_id=1)
                self.assertEqual(readback, holding_batch)

                inputs_u1 = client.read_input_registers(10, MAX_READ_REGISTERS, unit_id=1)
                self.assertEqual(inputs_u1, input_batch)

                # Unit-ID routing isolation: unit 2 has independent holding/input banks.
                self.assertEqual(client.read_holding_registers(20, 4, unit_id=2), [0, 0, 0, 0])
                client.write_multiple_registers(20, [11, 22, 33, 44], unit_id=2)
                self.assertEqual(client.read_holding_registers(20, 4, unit_id=2), [11, 22, 33, 44])
                self.assertEqual(client.read_holding_registers(20, 4, unit_id=1), holding_batch[:4])
                self.assertEqual(client.read_input_registers(0, 3, unit_id=2), [9001, 9002, 9003])

                # Unknown unit ID returns 0x0B Gateway Target Failed.
                with self.assertRaises(ModbusExceptionError) as ctx:
                    client.read_holding_registers(0, 1, unit_id=99)
                self.assertEqual(ctx.exception.exception_code, ModbusExceptionCode.GATEWAY_TARGET_FAILED)

    def test_fc16_concurrent_atomicity_no_torn_reads(self) -> None:
        with ModbusBatchServer(unit_ids=(1,), register_count=64) as server:
            pattern_a = [0xAAAA] * 16
            pattern_b = [0x5555] * 16
            server.set_holding_registers(1, 0, pattern_a)

            stop = threading.Event()
            torn_reads: list[list[int]] = []
            errors: list[BaseException] = []

            def writer() -> None:
                try:
                    with ModbusBatchClient(port=server.port) as cli:
                        for i in range(60):
                            cli.write_multiple_registers(0, pattern_a if i % 2 == 0 else pattern_b)
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    stop.set()

            def reader() -> None:
                try:
                    with ModbusBatchClient(port=server.port) as cli:
                        while not stop.is_set():
                            vals = cli.read_holding_registers(0, 16)
                            if vals != pattern_a and vals != pattern_b:
                                torn_reads.append(vals)
                except BaseException as exc:
                    errors.append(exc)

            threads = [
                threading.Thread(target=writer),
                threading.Thread(target=reader),
                threading.Thread(target=reader),
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)

            self.assertEqual(errors, [])
            self.assertEqual(torn_reads, [])

    def test_modbus_exception_codes_01_02_03(self) -> None:
        with ModbusBatchServer(unit_ids=(1,), register_count=32) as server:
            server.set_holding_registers(1, 0, [10, 20, 30, 40])

            with ModbusBatchClient(port=server.port) as client:
                # 0x01 Illegal Function (unsupported FC 0x07).
                resp_fc = client.exchange_pdu(struct.pack(">BHH", 0x07, 0, 1))
                self.assertTrue(is_exception_pdu(resp_fc))
                self.assertEqual(decode_exception_pdu(resp_fc), (0x07, ModbusExceptionCode.ILLEGAL_FUNCTION))

                # 0x02 Illegal Data Address (FC03, FC04, FC16 out of bounds).
                with self.assertRaises(ModbusExceptionError) as ctx_r:
                    client.read_holding_registers(30, 5)
                self.assertEqual(ctx_r.exception.exception_code, ModbusExceptionCode.ILLEGAL_DATA_ADDRESS)

                with self.assertRaises(ModbusExceptionError) as ctx_i:
                    client.read_input_registers(31, 2)
                self.assertEqual(ctx_i.exception.exception_code, ModbusExceptionCode.ILLEGAL_DATA_ADDRESS)

                with self.assertRaises(ModbusExceptionError) as ctx_w:
                    client.write_multiple_registers(30, [1, 2, 3])
                self.assertEqual(ctx_w.exception.exception_code, ModbusExceptionCode.ILLEGAL_DATA_ADDRESS)
                # Verify untouched registers after rejected FC16.
                self.assertEqual(client.read_holding_registers(0, 4), [10, 20, 30, 40])

                # 0x03 Illegal Data Value: count=0, count>125 (FC03/04), count>123 (FC16), byte_count mismatch.
                bad_pdus = [
                    (FC_READ_HOLDING_REGISTERS, struct.pack(">BHH", FC_READ_HOLDING_REGISTERS, 0, 0)),
                    (FC_READ_HOLDING_REGISTERS, struct.pack(">BHH", FC_READ_HOLDING_REGISTERS, 0, 126)),
                    (FC_READ_INPUT_REGISTERS, struct.pack(">BHH", FC_READ_INPUT_REGISTERS, 0, 0)),
                    (FC_READ_INPUT_REGISTERS, struct.pack(">BHH", FC_READ_INPUT_REGISTERS, 0, 126)),
                    (FC_WRITE_MULTIPLE_REGISTERS, struct.pack(">BHHB", FC_WRITE_MULTIPLE_REGISTERS, 0, 0, 0)),
                    (
                        FC_WRITE_MULTIPLE_REGISTERS,
                        struct.pack(">BHHB", FC_WRITE_MULTIPLE_REGISTERS, 0, 124, 248) + b"\x00" * 2,
                    ),
                    (
                        FC_WRITE_MULTIPLE_REGISTERS,
                        struct.pack(">BHHB", FC_WRITE_MULTIPLE_REGISTERS, 0, 2, 2) + b"\x00\x01",
                    ),
                    (
                        FC_WRITE_MULTIPLE_REGISTERS,
                        struct.pack(">BHHB", FC_WRITE_MULTIPLE_REGISTERS, 0, 2, 4) + b"\x00\x01",
                    ),
                ]
                for expected_fc, raw_pdu in bad_pdus:
                    resp = client.exchange_pdu(raw_pdu)
                    self.assertTrue(is_exception_pdu(resp), f"expected exception for {raw_pdu.hex()}")
                    self.assertEqual(
                        decode_exception_pdu(resp),
                        (expected_fc, ModbusExceptionCode.ILLEGAL_DATA_VALUE),
                    )

    def test_malformed_and_oversized_adu_closes_cleanly_without_blocking(self) -> None:
        with ModbusBatchServer(unit_ids=(1,), register_count=64, socket_timeout_s=0.3) as server:
            malformed_frames = [
                # Oversized ADU: length=255 -> 261 bytes (> 260)
                struct.pack(">HHHB", 1, 0, 255, 1) + b"\x03" * 254,
                # Wildly oversized ADU: length=1000
                struct.pack(">HHHB", 2, 0, 1000, 1) + b"\x03" * 10,
                # Wrong protocol ID (0x0001 != 0x0000)
                struct.pack(">HHHB", 3, 1, 6, 1) + struct.pack(">BHH", FC_READ_HOLDING_REGISTERS, 0, 1),
                # Illegal MBAP length < 2
                struct.pack(">HHHB", 4, 0, 1, 1),
                struct.pack(">HHHB", 5, 0, 0, 1),
            ]

            for raw in malformed_frames:
                with socket.create_connection(("127.0.0.1", server.port), timeout=1.0) as sock:
                    sock.settimeout(1.0)
                    sock.sendall(raw)
                    # Server must close connection cleanly (EOF) without sending garbage.
                    self.assertEqual(sock.recv(64), b"")

            # Also hold open a stalled slow client that never sends a full header;
            # another healthy client must still succeed immediately.
            stalled = socket.create_connection(("127.0.0.1", server.port), timeout=1.0)
            try:
                stalled.sendall(b"\x00\x01\x00")  # incomplete 3-byte MBAP header
                with ModbusBatchClient(port=server.port) as healthy:
                    healthy.write_multiple_registers(0, [42, 43, 44])
                    self.assertEqual(healthy.read_holding_registers(0, 3), [42, 43, 44])
            finally:
                stalled.close()

    def test_fragmented_one_byte_tcp_delivery_both_directions(self) -> None:
        # Both server and client fragment every TCP frame into 1-byte sends.
        with ModbusBatchServer(
            unit_ids=(1,),
            register_count=256,
            send_chunk_size=1,
        ) as server:
            expected_inputs = [0x2000 + i for i in range(64)]
            server.set_input_registers(1, 0, expected_inputs)

            with ModbusBatchClient(
                port=server.port,
                default_unit_id=1,
                send_chunk_size=1,
            ) as client:
                payload = [0x3000 + i for i in range(MAX_WRITE_REGISTERS)]
                echo = client.write_multiple_registers(5, payload)
                self.assertEqual(echo, (5, MAX_WRITE_REGISTERS))
                self.assertEqual(client.read_holding_registers(5, MAX_WRITE_REGISTERS), payload)
                self.assertEqual(client.read_input_registers(0, 64), expected_inputs)


if __name__ == "__main__":
    unittest.main()
