"""Real Multi-Modal Dataset Ingestors & OIF-v2 Multi-Agent/Multi-Sensor Bundles (GPAI v30.0.0).

Zero third-party Python runtime dependencies (stdlib only + optional `openssl` CLI for Ed25519).
Preserves the non-actuation claim boundary (`physical_execution_authorized: False`) across all
ingestors and bundle exports.

Components:
  1. Pure-Python binary MCAP v0 reader (`read_mcap_records`) and deterministic writer
     (`write_minimal_mcap`) implementing Foxglove / ROS 2 MCAP v0 binary framing
     (`\\x89MCAP0\\r\\n` magic, Header/Schema/Channel/Message/Chunk/DataEnd/Footer opcodes,
     CRC-32 verification, and fail-closed truncation detection).
  2. Real dataset ingestors:
     - `ingest_ros2_mcap_to_oif`: Binary ROS 2 MCAP v0 -> verified OIF-v2 (or OIF-v1) bundle.
     - `ingest_openx_droid_to_oif`: Open X-Embodiment / DROID multi-DOF manipulation episodes.
     - `ingest_lerobot_v2_to_oif`: Hugging Face LeRobot v2 multi-sensor episodes.
  3. Backward-compatible OIF-v2 multi-agent / multi-sensor bundle format:
     - `export_oif_v2_bundle`: RFC-8785 JCS canonicalized manifest, per-agent & per-sensor
       SHA-256 hash chains, `field_provenance`, and optional Ed25519 signature.
     - `verify_oif_v2_bundle`: Offline fail-closed verification of OIF-v2 bundles (and
       backward-compatible verification of OIF-v1 bundles).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
import struct
import tarfile
from typing import Any
import zlib

from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.release.policy_diff import (
    OperatingEnvelopeContract,
    TraceTick,
    _add_tar_bytes,
    _read_bundle_members,
    _sign_ed25519_bytes,
    _verify_ed25519_bytes,
    export_incident_bundle,
    verify_incident_bundle,
)

# ---------------------------------------------------------------------------
# Foxglove / ROS 2 MCAP v0 Binary Specification Constants
# ---------------------------------------------------------------------------

MCAP0_MAGIC = b"\x89MCAP0\r\n"

MCAP_OP_HEADER = 0x01
MCAP_OP_FOOTER = 0x02
MCAP_OP_SCHEMA = 0x03
MCAP_OP_CHANNEL = 0x04
MCAP_OP_MESSAGE = 0x05
MCAP_OP_CHUNK = 0x06
MCAP_OP_MESSAGE_INDEX = 0x07
MCAP_OP_CHUNK_INDEX = 0x08
MCAP_OP_ATTACHMENT = 0x09
MCAP_OP_ATTACHMENT_INDEX = 0x0A
MCAP_OP_STATISTICS = 0x0B
MCAP_OP_METADATA = 0x0C
MCAP_OP_METADATA_INDEX = 0x0D
MCAP_OP_SUMMARY_OFFSET = 0x0E
MCAP_OP_DATA_END = 0x0F

OIF_V2_MANIFEST_SCHEMA = "gpai.incident_bundle.manifest.v2"
OIF_V1_MANIFEST_SCHEMA = "gpai.incident_bundle.manifest.v1"
VALID_PROVENANCE_VALUES = frozenset({"recorded", "derived", "unknown"})


# ---------------------------------------------------------------------------
# Internal helpers (provenance, bool parsing, MCAP binary encoding/decoding)
# ---------------------------------------------------------------------------

def _parse_bool(val: Any, default: bool = False) -> bool:
    if isinstance(val, bool):
        return val
    if val is None:
        return default
    s = str(val).strip().lower()
    if s in ("1", "true", "yes", "y"):
        return True
    if s in ("0", "false", "no", "n"):
        return False
    return default


def _merge_provenance(acc: dict[str, str], field: str, prov: str) -> None:
    """Track weakest provenance seen across rows: unknown < derived < recorded."""
    rank = {"recorded": 2, "derived": 1, "unknown": 0}
    if field not in acc or rank[prov] < rank[acc[field]]:
        acc[field] = prov


def _encode_mcap_string(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack("<I", len(raw)) + raw


def _encode_mcap_bytes(data: bytes) -> bytes:
    return struct.pack("<I", len(data)) + data


def _encode_mcap_map(mapping: dict[str, str]) -> bytes:
    inner = bytearray()
    for k, v in sorted(mapping.items()):
        inner.extend(_encode_mcap_string(str(k)))
        inner.extend(_encode_mcap_string(str(v)))
    return struct.pack("<I", len(inner)) + bytes(inner)


def _pack_mcap_record(opcode: int, payload: bytes) -> bytes:
    return struct.pack("<BQ", opcode, len(payload)) + payload


def _read_exact(buf: bytes, offset: int, n: int, context: str) -> tuple[bytes, int]:
    if offset + n > len(buf):
        raise ValueError(f"Truncated MCAP {context}: needed {n} bytes at offset {offset}, only {len(buf) - offset} left")
    return buf[offset : offset + n], offset + n


def _decode_mcap_string(buf: bytes, offset: int, context: str) -> tuple[str, int]:
    raw_len, offset = _read_exact(buf, offset, 4, f"{context} string length")
    (length,) = struct.unpack("<I", raw_len)
    raw_str, offset = _read_exact(buf, offset, length, f"{context} string body")
    try:
        return raw_str.decode("utf-8"), offset
    except UnicodeDecodeError as exc:
        raise ValueError(f"Invalid UTF-8 in MCAP {context}: {exc}") from exc


def _decode_mcap_bytes_u32(buf: bytes, offset: int, context: str) -> tuple[bytes, int]:
    raw_len, offset = _read_exact(buf, offset, 4, f"{context} bytes length")
    (length,) = struct.unpack("<I", raw_len)
    return _read_exact(buf, offset, length, f"{context} bytes body")


def _decode_mcap_map(buf: bytes, offset: int, context: str) -> tuple[dict[str, str], int]:
    raw_len, offset = _read_exact(buf, offset, 4, f"{context} map length")
    (map_byte_len,) = struct.unpack("<I", raw_len)
    map_buf, offset = _read_exact(buf, offset, map_byte_len, f"{context} map body")
    result: dict[str, str] = {}
    pos = 0
    while pos < len(map_buf):
        k, pos = _decode_mcap_string(map_buf, pos, f"{context} map key")
        v, pos = _decode_mcap_string(map_buf, pos, f"{context} map value")
        result[k] = v
    return result, offset


def _parse_record_stream(
    buf: bytes,
    start: int,
    end: int,
    *,
    schemas: dict[int, dict[str, Any]],
    channels: dict[int, dict[str, Any]],
    messages: list[dict[str, Any]],
    chunks: list[dict[str, Any]],
    records: list[dict[str, Any]],
    header_box: list[dict[str, Any]],
    footer_box: list[dict[str, Any]],
    allow_chunks: bool = True,
) -> None:
    offset = start
    while offset < end:
        if offset + 9 > end:
            raise ValueError(
                f"Truncated MCAP record header at offset {offset}: "
                f"only {end - offset} bytes remaining before section end"
            )
        opcode, record_len = struct.unpack("<BQ", buf[offset : offset + 9])
        offset += 9
        if offset + record_len > end:
            raise ValueError(
                f"Truncated MCAP record payload for opcode 0x{opcode:02x} at offset {offset}: "
                f"declared {record_len} bytes, only {end - offset} bytes remaining"
            )
        payload = buf[offset : offset + record_len]
        offset += record_len

        if opcode == MCAP_OP_HEADER:
            p = 0
            profile, p = _decode_mcap_string(payload, p, "Header.profile")
            library, p = _decode_mcap_string(payload, p, "Header.library")
            hdr = {"opcode": opcode, "type": "Header", "profile": profile, "library": library}
            header_box.append(hdr)
            records.append(hdr)
        elif opcode == MCAP_OP_FOOTER:
            if len(payload) < 20:
                raise ValueError(f"Truncated MCAP Footer record: expected 20 bytes, got {len(payload)}")
            summary_start, summary_offset_start, summary_crc = struct.unpack("<QQI", payload[:20])
            ftr = {
                "opcode": opcode,
                "type": "Footer",
                "summary_start": summary_start,
                "summary_offset_start": summary_offset_start,
                "summary_crc": summary_crc,
            }
            footer_box.append(ftr)
            records.append(ftr)
        elif opcode == MCAP_OP_SCHEMA:
            raw_id, p = _read_exact(payload, 0, 2, "Schema.id")
            (schema_id,) = struct.unpack("<H", raw_id)
            name, p = _decode_mcap_string(payload, p, "Schema.name")
            encoding, p = _decode_mcap_string(payload, p, "Schema.encoding")
            data, p = _decode_mcap_bytes_u32(payload, p, "Schema.data")
            schema_rec = {
                "opcode": opcode,
                "type": "Schema",
                "id": schema_id,
                "name": name,
                "encoding": encoding,
                "data": data,
            }
            schemas[schema_id] = schema_rec
            records.append(schema_rec)
        elif opcode == MCAP_OP_CHANNEL:
            raw_ids, p = _read_exact(payload, 0, 4, "Channel.ids")
            channel_id, schema_id = struct.unpack("<HH", raw_ids)
            topic, p = _decode_mcap_string(payload, p, "Channel.topic")
            message_encoding, p = _decode_mcap_string(payload, p, "Channel.message_encoding")
            metadata, p = _decode_mcap_map(payload, p, "Channel.metadata")
            chan_rec = {
                "opcode": opcode,
                "type": "Channel",
                "id": channel_id,
                "schema_id": schema_id,
                "topic": topic,
                "message_encoding": message_encoding,
                "metadata": metadata,
            }
            channels[channel_id] = chan_rec
            records.append(chan_rec)
        elif opcode == MCAP_OP_MESSAGE:
            raw_hdr, p = _read_exact(payload, 0, 22, "Message.header")
            channel_id, sequence, log_time, publish_time = struct.unpack("<HIQQ", raw_hdr)
            msg_data = payload[p:]
            msg_rec = {
                "opcode": opcode,
                "type": "Message",
                "channel_id": channel_id,
                "sequence": sequence,
                "log_time": log_time,
                "publish_time": publish_time,
                "data": msg_data,
            }
            messages.append(msg_rec)
            records.append(msg_rec)
        elif opcode == MCAP_OP_CHUNK:
            if not allow_chunks:
                raise ValueError("Nested MCAP Chunk records are forbidden by MCAP v0 specification")
            raw_ch, p = _read_exact(payload, 0, 28, "Chunk.header")
            msg_start_time, msg_end_time, uncompressed_size, uncompressed_crc = struct.unpack("<QQQI", raw_ch)
            compression, p = _decode_mcap_string(payload, p, "Chunk.compression")
            raw_rlen, p = _read_exact(payload, p, 8, "Chunk.records_length")
            (rec_byte_len,) = struct.unpack("<Q", raw_rlen)
            compressed_records, p = _read_exact(payload, p, rec_byte_len, "Chunk.records")

            comp_norm = compression.strip().lower()
            if comp_norm in ("", "none"):
                uncompressed = compressed_records
            elif comp_norm == "zlib":
                try:
                    uncompressed = zlib.decompress(compressed_records)
                except zlib.error as exc:
                    raise ValueError(f"Corrupt zlib-compressed MCAP Chunk: {exc}") from exc
            else:
                raise ValueError(f"Unsupported MCAP Chunk compression codec: {compression!r}")

            if len(uncompressed) != uncompressed_size:
                raise ValueError(
                    f"MCAP Chunk uncompressed_size mismatch: declared {uncompressed_size}, got {len(uncompressed)}"
                )
            if uncompressed_crc != 0:
                actual_crc = zlib.crc32(uncompressed) & 0xFFFFFFFF
                if actual_crc != uncompressed_crc:
                    raise ValueError(
                        f"MCAP Chunk CRC-32 mismatch: expected 0x{uncompressed_crc:08x}, got 0x{actual_crc:08x}"
                    )

            chunk_rec = {
                "opcode": opcode,
                "type": "Chunk",
                "message_start_time": msg_start_time,
                "message_end_time": msg_end_time,
                "uncompressed_size": uncompressed_size,
                "uncompressed_crc": uncompressed_crc,
                "compression": compression,
                "compressed_size": len(compressed_records),
            }
            chunks.append(chunk_rec)
            records.append(chunk_rec)
            _parse_record_stream(
                uncompressed,
                0,
                len(uncompressed),
                schemas=schemas,
                channels=channels,
                messages=messages,
                chunks=chunks,
                records=records,
                header_box=header_box,
                footer_box=footer_box,
                allow_chunks=False,
            )
        elif opcode == MCAP_OP_DATA_END:
            if len(payload) < 4:
                raise ValueError(f"Truncated MCAP DataEnd record: expected 4 bytes, got {len(payload)}")
            (data_crc,) = struct.unpack("<I", payload[:4])
            records.append({"opcode": opcode, "type": "DataEnd", "data_section_crc": data_crc})
        else:
            records.append({"opcode": opcode, "type": f"Opcode_0x{opcode:02x}", "byte_length": len(payload)})


def read_mcap_records(source: Path | bytes) -> dict[str, Any]:
    """Read and validate a binary MCAP v0 file or byte buffer (zero external dependencies).

    Enforces Foxglove / ROS 2 MCAP v0 framing:
      - Exact leading and trailing `\\x89MCAP0\\r\\n` magic bytes.
      - Strict bounds checking on every record header and payload (fail-closed on truncation).
      - Chunk decompression (`""`, `"none"`, `"zlib"`) with uncompressed size and CRC-32 checks.
    """
    buf = source.read_bytes() if isinstance(source, Path) else bytes(source)
    if len(buf) < len(MCAP0_MAGIC) * 2:
        raise ValueError(f"MCAP buffer too short ({len(buf)} bytes): missing magic framing")
    if buf[: len(MCAP0_MAGIC)] != MCAP0_MAGIC:
        raise ValueError("Invalid MCAP leading magic bytes (expected \\x89MCAP0\\r\\n)")
    if buf[-len(MCAP0_MAGIC) :] != MCAP0_MAGIC:
        raise ValueError("Invalid or truncated MCAP trailing magic bytes (expected \\x89MCAP0\\r\\n)")

    schemas: dict[int, dict[str, Any]] = {}
    channels: dict[int, dict[str, Any]] = {}
    messages: list[dict[str, Any]] = []
    chunks: list[dict[str, Any]] = []
    records: list[dict[str, Any]] = []
    header_box: list[dict[str, Any]] = []
    footer_box: list[dict[str, Any]] = []

    _parse_record_stream(
        buf,
        len(MCAP0_MAGIC),
        len(buf) - len(MCAP0_MAGIC),
        schemas=schemas,
        channels=channels,
        messages=messages,
        chunks=chunks,
        records=records,
        header_box=header_box,
        footer_box=footer_box,
        allow_chunks=True,
    )

    if not header_box:
        raise ValueError("Invalid MCAP file: missing required Header record (opcode 0x01)")

    return {
        "magic_valid": True,
        "header": header_box[0],
        "footer": footer_box[-1] if footer_box else None,
        "schemas": schemas,
        "channels": channels,
        "messages": messages,
        "chunks": chunks,
        "records": records,
        "record_count": len(records),
    }


def write_minimal_mcap(
    output_path: Path,
    *,
    messages: list[dict[str, Any]],
    schemas: list[dict[str, Any]] | None = None,
    channels: list[dict[str, Any]] | None = None,
    profile: str = "ros2",
    library: str = "gpai-mcap-v0",
    use_chunk: bool = False,
    compression: str = "",
) -> Path:
    """Write a deterministic, spec-compliant binary MCAP v0 file for testing and fixtures.

    Each entry in `messages` should contain:
      - `channel_id` (int, default 1)
      - `sequence` (int, default index)
      - `log_time` (int nanoseconds)
      - `publish_time` (int nanoseconds, defaults to `log_time`)
      - `data` (bytes, or JSON-serializable dict/list encoded to UTF-8 JSON bytes)
    """
    default_schemas = schemas if schemas is not None else [
        {
            "id": 1,
            "name": "sensor_msgs/msg/JointState",
            "encoding": "jsonschema",
            "data": b'{"type":"object"}',
        }
    ]
    default_channels = channels if channels is not None else [
        {
            "id": 1,
            "schema_id": 1,
            "topic": "/joint_states",
            "message_encoding": "json",
            "metadata": {"source": "gpai-mcap-writer"},
        }
    ]

    out = bytearray()
    out.extend(MCAP0_MAGIC)

    # Header (0x01)
    header_payload = _encode_mcap_string(profile) + _encode_mcap_string(library)
    out.extend(_pack_mcap_record(MCAP_OP_HEADER, header_payload))

    # Build schema/channel/message records
    data_records = bytearray()
    for sc in default_schemas:
        sc_data = sc.get("data", b"")
        if isinstance(sc_data, str):
            sc_data = sc_data.encode("utf-8")
        sc_payload = (
            struct.pack("<H", int(sc["id"]))
            + _encode_mcap_string(str(sc["name"]))
            + _encode_mcap_string(str(sc.get("encoding", "jsonschema")))
            + _encode_mcap_bytes(sc_data)
        )
        data_records.extend(_pack_mcap_record(MCAP_OP_SCHEMA, sc_payload))

    for ch in default_channels:
        ch_payload = (
            struct.pack("<HH", int(ch["id"]), int(ch.get("schema_id", 0)))
            + _encode_mcap_string(str(ch["topic"]))
            + _encode_mcap_string(str(ch.get("message_encoding", "json")))
            + _encode_mcap_map(dict(ch.get("metadata", {})))
        )
        data_records.extend(_pack_mcap_record(MCAP_OP_CHANNEL, ch_payload))

    log_times: list[int] = []
    for idx, msg in enumerate(messages):
        ch_id = int(msg.get("channel_id", 1))
        seq = int(msg.get("sequence", idx))
        log_time = int(msg.get("log_time", 1_000_000_000 + idx * 50_000_000))
        pub_time = int(msg.get("publish_time", log_time))
        log_times.append(log_time)
        raw_data = msg.get("data", b"{}")
        if isinstance(raw_data, bytes):
            msg_bytes = raw_data
        elif isinstance(raw_data, str):
            msg_bytes = raw_data.encode("utf-8")
        else:
            msg_bytes = json.dumps(raw_data, sort_keys=True, ensure_ascii=False).encode("utf-8")
        msg_payload = struct.pack("<HIQQ", ch_id, seq, log_time, pub_time) + msg_bytes
        data_records.extend(_pack_mcap_record(MCAP_OP_MESSAGE, msg_payload))

    if use_chunk:
        uncompressed = bytes(data_records)
        uncompressed_crc = zlib.crc32(uncompressed) & 0xFFFFFFFF
        comp_norm = compression.strip().lower()
        if comp_norm in ("", "none"):
            comp_bytes = uncompressed
            comp_label = ""
        elif comp_norm == "zlib":
            comp_bytes = zlib.compress(uncompressed, level=6)
            comp_label = "zlib"
        else:
            raise ValueError(f"Unsupported compression for write_minimal_mcap: {compression!r}")
        t_start = min(log_times) if log_times else 0
        t_end = max(log_times) if log_times else 0
        chunk_payload = (
            struct.pack("<QQQI", t_start, t_end, len(uncompressed), uncompressed_crc)
            + _encode_mcap_string(comp_label)
            + struct.pack("<Q", len(comp_bytes))
            + comp_bytes
        )
        out.extend(_pack_mcap_record(MCAP_OP_CHUNK, chunk_payload))
    else:
        out.extend(data_records)

    # DataEnd (0x0F)
    out.extend(_pack_mcap_record(MCAP_OP_DATA_END, struct.pack("<I", 0)))

    # Footer (0x02)
    out.extend(_pack_mcap_record(MCAP_OP_FOOTER, struct.pack("<QQI", 0, 0, 0)))

    # Trailing magic
    out.extend(MCAP0_MAGIC)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(bytes(out))
    return output_path


# ---------------------------------------------------------------------------
# OIF-v2 Multi-Agent / Multi-Sensor Bundle Export & Verification
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class OifV2BundleVerification:
    verified: bool
    oif_version: str
    manifest_valid: bool
    trace_chain_valid: bool
    agent_chains_valid: bool
    sensor_chains_valid: bool
    signature_checked: bool
    signature_valid: bool
    tick_count: int
    agent_count: int
    sensor_count: int
    envelope_sha256: str
    reasons: tuple[str, ...]
    archive_integrity: bool = False
    format_validity: bool = False
    signature_validity: bool = False
    signer_trust: str = "unchecked"
    physical_execution_authorized: bool = False


def _hash_chain_records(records: list[dict[str, Any]]) -> tuple[bytes, str]:
    """Serialize a list of dict records into a SHA-256 hash-chained JSONL byte stream."""
    prev_hash = "0" * 64
    lines: list[str] = []
    for item in records:
        rec = {k: v for k, v in item.items() if k not in ("prev_hash", "entry_hash")}
        rec["prev_hash"] = prev_hash
        entry_hash = sha256_bytes(canonical_json_bytes(rec))
        rec["entry_hash"] = entry_hash
        prev_hash = entry_hash
        lines.append(json.dumps(rec, sort_keys=True, ensure_ascii=False))
    raw = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
    return raw, prev_hash


def _verify_hash_chain_jsonl(
    data: bytes,
    *,
    label: str,
    expected_count: Any,
    expected_tip: Any,
) -> tuple[bool, int, list[str]]:
    reasons: list[str] = []
    prev_hash = "0" * 64
    count = 0
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        return False, 0, [f"{label}_utf8_error:{exc}"]

    lines = [ln for ln in text.splitlines() if ln.strip()]
    for idx, ln in enumerate(lines):
        try:
            rec = json.loads(ln)
        except json.JSONDecodeError as exc:
            reasons.append(f"{label}_json_error_at_line_{idx}:{exc}")
            return False, count, reasons
        if not isinstance(rec, dict):
            reasons.append(f"{label}_non_object_at_line_{idx}")
            return False, count, reasons
        recorded_hash = rec.pop("entry_hash", None)
        if rec.get("prev_hash") != prev_hash:
            reasons.append(f"{label}_prev_hash_mismatch_at_line_{idx}")
            return False, count, reasons
        actual_hash = sha256_bytes(canonical_json_bytes(rec))
        if actual_hash != recorded_hash:
            reasons.append(f"{label}_entry_hash_mismatch_at_line_{idx}")
            return False, count, reasons
        prev_hash = actual_hash
        count += 1

    if not isinstance(expected_count, int) or isinstance(expected_count, bool) or expected_count != count:
        reasons.append(f"{label}_count_mismatch")
        return False, count, reasons
    if prev_hash != expected_tip:
        reasons.append(f"{label}_tip_sha256_mismatch")
        return False, count, reasons
    return True, count, reasons


def _sanitize_member_id(raw_id: str) -> str:
    cleaned = "".join(c if (c.isalnum() or c in ("-", "_")) else "_" for c in raw_id.strip())
    return cleaned or "stream"


def export_oif_v2_bundle(
    *,
    ticks: tuple[TraceTick, ...] | list[TraceTick],
    envelope: OperatingEnvelopeContract,
    output_path: Path,
    agents: list[dict[str, Any]] | None = None,
    sensor_streams: list[dict[str, Any]] | None = None,
    private_key_path: Path | None = None,
    field_provenance: dict[str, str] | None = None,
    source_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Export a backward-compatible OIF-v2 multi-agent / multi-sensor bundle (.tar.gz).

    Preserves OIF-v1 core members (`envelope.json`, `trace.jsonl`), RFC-8785 JCS canonicalization,
    optional Ed25519 signature (`MANIFEST.sig`), `field_provenance`, and
    `claim_boundary.physical_execution_authorized = False`.
    """
    env_dict = asdict(envelope)
    env_sha = envelope.digest_sha256()
    env_bytes = (
        json.dumps({**env_dict, "envelope_sha256": env_sha}, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    ).encode("utf-8")

    # Primary trace (OIF-v1 compatible member `trace.jsonl`)
    primary_trace_bytes, primary_tip = _hash_chain_records([asdict(t) for t in ticks])
    members: dict[str, bytes] = {
        "envelope.json": env_bytes,
        "trace.jsonl": primary_trace_bytes,
    }

    # Multi-agent descriptors
    agent_descriptors: list[dict[str, Any]] = []
    if not agents:
        agent_descriptors.append(
            {
                "agent_id": envelope.workcell_id,
                "embodiment": envelope.embodiment,
                "role": "primary",
                "trace_member": "trace.jsonl",
                "tick_count": len(ticks),
                "trace_tip_sha256": primary_tip,
            }
        )
    else:
        seen_agent_ids: set[str] = set()
        for idx, ag in enumerate(agents):
            ag_id = str(ag["agent_id"]).strip()
            if not ag_id or ag_id in seen_agent_ids:
                raise ValueError(f"Duplicate or empty agent_id: {ag_id!r}")
            seen_agent_ids.add(ag_id)
            ag_embodiment = str(ag.get("embodiment", envelope.embodiment))
            ag_role = str(ag.get("role", "primary" if idx == 0 else "collaborator"))
            ag_ticks = ag.get("ticks")
            if idx == 0 and ag_ticks is None:
                trace_member = "trace.jsonl"
                ag_count = len(ticks)
                ag_tip = primary_tip
            else:
                tick_list = list(ag_ticks or [])
                tick_dicts = [asdict(t) if isinstance(t, TraceTick) else dict(t) for t in tick_list]
                if idx == 0 and ag.get("use_primary_trace", True):
                    trace_member = "trace.jsonl"
                    ag_bytes, ag_tip = _hash_chain_records(tick_dicts)
                    members["trace.jsonl"] = ag_bytes
                    primary_tip = ag_tip
                    ag_count = len(tick_dicts)
                else:
                    safe_id = _sanitize_member_id(ag_id)
                    trace_member = f"agents/{safe_id}/trace.jsonl"
                    ag_bytes, ag_tip = _hash_chain_records(tick_dicts)
                    members[trace_member] = ag_bytes
                    ag_count = len(tick_dicts)
            agent_descriptors.append(
                {
                    "agent_id": ag_id,
                    "embodiment": ag_embodiment,
                    "role": ag_role,
                    "trace_member": trace_member,
                    "tick_count": ag_count,
                    "trace_tip_sha256": ag_tip,
                }
            )

    declared_agent_ids = {a["agent_id"] for a in agent_descriptors}
    default_agent_id = agent_descriptors[0]["agent_id"]

    # Multi-sensor streams
    sensor_descriptors: list[dict[str, Any]] = []
    seen_sensor_ids: set[str] = set()
    for s_cfg in (sensor_streams or []):
        s_id = str(s_cfg["sensor_id"]).strip()
        if not s_id or s_id in seen_sensor_ids:
            raise ValueError(f"Duplicate or empty sensor_id: {s_id!r}")
        seen_sensor_ids.add(s_id)
        s_agent = str(s_cfg.get("agent_id", default_agent_id))
        if s_agent not in declared_agent_ids:
            raise ValueError(f"Sensor {s_id!r} references undeclared agent_id {s_agent!r}")
        s_modality = str(s_cfg.get("modality", "generic"))
        samples = [dict(r) for r in s_cfg.get("samples", [])]
        safe_sid = _sanitize_member_id(s_id)
        stream_member = f"sensors/{safe_sid}.jsonl"
        s_bytes, s_tip = _hash_chain_records(samples)
        members[stream_member] = s_bytes
        sensor_descriptors.append(
            {
                "sensor_id": s_id,
                "modality": s_modality,
                "agent_id": s_agent,
                "stream_member": stream_member,
                "sample_count": len(samples),
                "stream_tip_sha256": s_tip,
            }
        )

    manifest_body: dict[str, Any] = {
        "schema": OIF_V2_MANIFEST_SCHEMA,
        "oif_compat_version": "1.0",
        "claim_boundary": {"physical_execution_authorized": False},
        "envelope_sha256": env_sha,
        "tick_count": len(ticks),
        "trace_tip_sha256": primary_tip,
        "agents": agent_descriptors,
        "sensors": sensor_descriptors,
        "files": {name: {"sha256": sha256_bytes(data), "bytes": len(data)} for name, data in sorted(members.items())},
    }
    if field_provenance is not None:
        invalid_prov = {k: v for k, v in field_provenance.items() if v not in VALID_PROVENANCE_VALUES}
        if invalid_prov:
            raise ValueError(f"Invalid field_provenance values: {invalid_prov}")
        manifest_body["field_provenance"] = dict(sorted(field_provenance.items()))
    if source_metadata is not None:
        manifest_body["source_metadata"] = dict(sorted(source_metadata.items()))

    manifest_sha = sha256_bytes(canonical_json_bytes(manifest_body))
    manifest_payload = {**manifest_body, "manifest_sha256": manifest_sha}
    manifest_bytes = (json.dumps(manifest_payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output_path, mode="w:gz", compresslevel=6) as tf:
        _add_tar_bytes(tf, "MANIFEST.sha256.json", manifest_bytes)
        if private_key_path is not None:
            sig_b64 = _sign_ed25519_bytes(manifest_bytes, private_key_path)
            _add_tar_bytes(tf, "MANIFEST.sig", (sig_b64 + "\n").encode("ascii"))
        for name in sorted(members):
            _add_tar_bytes(tf, name, members[name])

    return {
        "schema": "gpai.incident_bundle.export.v2",
        "manifest_schema": OIF_V2_MANIFEST_SCHEMA,
        "output_path": str(output_path),
        "bundle_sha256": sha256_bytes(output_path.read_bytes()),
        "manifest_sha256": manifest_sha,
        "envelope_sha256": env_sha,
        "tick_count": len(ticks),
        "agent_count": len(agent_descriptors),
        "sensor_count": len(sensor_descriptors),
        "signed": private_key_path is not None,
        "physical_execution_authorized": False,
    }


def verify_oif_v2_bundle(
    bundle_path: Path,
    *,
    trusted_public_key_pem: str | None = None,
    allow_v1_compat: bool = True,
) -> OifV2BundleVerification:
    """Offline fail-closed verification of an OIF-v2 (or backward-compatible OIF-v1) bundle."""
    reasons: list[str] = []
    try:
        extracted = _read_bundle_members(bundle_path)
    except (tarfile.TarError, OSError) as exc:
        return OifV2BundleVerification(
            verified=False,
            oif_version="unknown",
            manifest_valid=False,
            trace_chain_valid=False,
            agent_chains_valid=False,
            sensor_chains_valid=False,
            signature_checked=trusted_public_key_pem is not None,
            signature_valid=False,
            tick_count=0,
            agent_count=0,
            sensor_count=0,
            envelope_sha256="",
            reasons=(f"tar_read_error:{exc}",),
        )

    if "MANIFEST.sha256.json" not in extracted:
        return OifV2BundleVerification(
            verified=False,
            oif_version="unknown",
            manifest_valid=False,
            trace_chain_valid=False,
            agent_chains_valid=False,
            sensor_chains_valid=False,
            signature_checked=trusted_public_key_pem is not None,
            signature_valid=False,
            tick_count=0,
            agent_count=0,
            sensor_count=0,
            envelope_sha256="",
            reasons=("missing_manifest",),
        )

    manifest_bytes = extracted["MANIFEST.sha256.json"]
    try:
        manifest_raw = json.loads(manifest_bytes.decode("utf-8"))
    except Exception as exc:
        return OifV2BundleVerification(
            verified=False,
            oif_version="unknown",
            manifest_valid=False,
            trace_chain_valid=False,
            agent_chains_valid=False,
            sensor_chains_valid=False,
            signature_checked=trusted_public_key_pem is not None,
            signature_valid=False,
            tick_count=0,
            agent_count=0,
            sensor_count=0,
            envelope_sha256="",
            reasons=(f"manifest_json_error:{exc}",),
        )

    # Backward compatibility: delegate OIF-v1 bundles cleanly when allowed
    if manifest_raw.get("schema") == OIF_V1_MANIFEST_SCHEMA and allow_v1_compat:
        v1 = verify_incident_bundle(bundle_path, trusted_public_key_pem=trusted_public_key_pem)
        return OifV2BundleVerification(
            verified=v1.verified,
            oif_version="v1",
            manifest_valid=v1.manifest_valid,
            trace_chain_valid=v1.trace_chain_valid,
            agent_chains_valid=v1.trace_chain_valid,
            sensor_chains_valid=True,
            signature_checked=v1.signature_checked,
            signature_valid=v1.signature_valid,
            tick_count=v1.tick_count,
            agent_count=1 if v1.manifest_valid else 0,
            sensor_count=0,
            envelope_sha256=v1.envelope_sha256,
            reasons=v1.reasons,
            archive_integrity=v1.archive_integrity,
            format_validity=v1.format_validity,
            signature_validity=v1.signature_validity,
            signer_trust=v1.signer_trust,
            physical_execution_authorized=False,
        )

    manifest_body = {k: v for k, v in manifest_raw.items() if k != "manifest_sha256"}
    expected_m_sha = sha256_bytes(canonical_json_bytes(manifest_body))

    schema_ok = manifest_raw.get("schema") == OIF_V2_MANIFEST_SCHEMA
    if not schema_ok:
        reasons.append("invalid_manifest_schema")

    cb = manifest_raw.get("claim_boundary")
    claim_boundary_ok = isinstance(cb, dict) and cb.get("physical_execution_authorized") is False
    if not claim_boundary_ok:
        reasons.append("invalid_claim_boundary")

    format_ok = schema_ok and claim_boundary_ok
    for req_field in ("envelope_sha256", "trace_tip_sha256", "tick_count", "agents", "sensors", "files"):
        if req_field not in manifest_raw:
            format_ok = False
            reasons.append(f"missing_required_manifest_field:{req_field}")

    if "field_provenance" in manifest_raw:
        fp = manifest_raw["field_provenance"]
        if not isinstance(fp, dict) or any(v not in VALID_PROVENANCE_VALUES for v in fp.values()):
            format_ok = False
            reasons.append("invalid_field_provenance")

    archive_ok = manifest_raw.get("manifest_sha256") == expected_m_sha
    if not archive_ok:
        reasons.append("manifest_digest_mismatch")

    files_meta = manifest_raw.get("files", {})
    if not isinstance(files_meta, dict):
        files_meta = {}
        format_ok = False
        reasons.append("invalid_files_map")

    # Verify required core OIF-v1-compatible members
    for req in ("envelope.json", "trace.jsonl"):
        if req not in extracted:
            archive_ok = False
            reasons.append(f"missing_member:{req}")
        elif req not in files_meta:
            archive_ok = False
            reasons.append(f"undeclared_required_member:{req}")

    # Verify every declared member's SHA-256 and byte count
    for member_name, meta in sorted(files_meta.items()):
        if member_name not in extracted:
            archive_ok = False
            reasons.append(f"missing_member:{member_name}")
            continue
        actual_bytes = extracted[member_name]
        if not isinstance(meta, dict):
            archive_ok = False
            reasons.append(f"invalid_member_metadata:{member_name}")
            continue
        if sha256_bytes(actual_bytes) != meta.get("sha256"):
            archive_ok = False
            reasons.append(f"member_hash_mismatch:{member_name}")
        if len(actual_bytes) != meta.get("bytes"):
            archive_ok = False
            reasons.append(f"member_size_mismatch:{member_name}")

    # Fail closed on unexpected extra members not declared in manifest.files
    for member_name in sorted(extracted):
        if member_name in ("MANIFEST.sha256.json", "MANIFEST.sig"):
            continue
        if member_name not in files_meta:
            archive_ok = False
            reasons.append(f"undeclared_archive_member:{member_name}")

    # Verify envelope.json canonical digest
    if "envelope.json" in extracted:
        try:
            env_raw = json.loads(extracted["envelope.json"].decode("utf-8"))
            rec_env_sha = env_raw.get("envelope_sha256")
            env_body = {k: v for k, v in env_raw.items() if k != "envelope_sha256"}
            calc_env_sha = sha256_bytes(canonical_json_bytes(env_body))
            if rec_env_sha != calc_env_sha or rec_env_sha != manifest_raw.get("envelope_sha256"):
                archive_ok = False
                reasons.append("envelope_digest_mismatch")
        except Exception:
            format_ok = False
            reasons.append("envelope_json_error")

    manifest_ok = format_ok and archive_ok

    # Verify primary trace.jsonl hash chain
    if "trace.jsonl" in extracted:
        trace_ok, tick_count, t_reasons = _verify_hash_chain_jsonl(
            extracted["trace.jsonl"],
            label="trace",
            expected_count=manifest_raw.get("tick_count"),
            expected_tip=manifest_raw.get("trace_tip_sha256"),
        )
        reasons.extend(t_reasons)
    else:
        trace_ok = False
        tick_count = 0

    # Verify all declared agents
    agents_list = manifest_raw.get("agents", [])
    agent_chains_ok = isinstance(agents_list, list) and len(agents_list) >= 1
    declared_agent_ids: set[str] = set()
    if not agent_chains_ok:
        reasons.append("missing_or_empty_agents_list")
    else:
        for ag in agents_list:
            if not isinstance(ag, dict):
                agent_chains_ok = False
                reasons.append("invalid_agent_descriptor")
                continue
            ag_id = str(ag.get("agent_id", "")).strip()
            t_mem = ag.get("trace_member")
            if not ag_id or ag_id in declared_agent_ids:
                agent_chains_ok = False
                reasons.append(f"invalid_or_duplicate_agent_id:{ag_id}")
                continue
            declared_agent_ids.add(ag_id)
            if not isinstance(t_mem, str) or t_mem not in extracted:
                agent_chains_ok = False
                reasons.append(f"missing_agent_trace:{ag_id}")
                continue
            ok, _cnt, a_reasons = _verify_hash_chain_jsonl(
                extracted[t_mem],
                label=f"agent:{ag_id}",
                expected_count=ag.get("tick_count"),
                expected_tip=ag.get("trace_tip_sha256"),
            )
            if not ok:
                agent_chains_ok = False
                reasons.extend(a_reasons)

    # Verify all declared sensors
    sensors_list = manifest_raw.get("sensors", [])
    sensor_chains_ok = isinstance(sensors_list, list)
    seen_sensor_ids: set[str] = set()
    if not sensor_chains_ok:
        reasons.append("invalid_sensors_list")
    else:
        for sn in sensors_list:
            if not isinstance(sn, dict):
                sensor_chains_ok = False
                reasons.append("invalid_sensor_descriptor")
                continue
            s_id = str(sn.get("sensor_id", "")).strip()
            s_agent = str(sn.get("agent_id", "")).strip()
            s_mem = sn.get("stream_member")
            if not s_id or s_id in seen_sensor_ids:
                sensor_chains_ok = False
                reasons.append(f"invalid_or_duplicate_sensor_id:{s_id}")
                continue
            seen_sensor_ids.add(s_id)
            if s_agent not in declared_agent_ids:
                sensor_chains_ok = False
                reasons.append(f"sensor_undeclared_agent:{s_id}:{s_agent}")
            if not isinstance(s_mem, str) or s_mem not in extracted:
                sensor_chains_ok = False
                reasons.append(f"missing_sensor_stream:{s_id}")
                continue
            ok, _cnt, s_reasons = _verify_hash_chain_jsonl(
                extracted[s_mem],
                label=f"sensor:{s_id}",
                expected_count=sn.get("sample_count"),
                expected_tip=sn.get("stream_tip_sha256"),
            )
            if not ok:
                sensor_chains_ok = False
                reasons.extend(s_reasons)

    # Verify optional external Ed25519 signature
    sig_checked = trusted_public_key_pem is not None
    sig_valid = False
    signer_trust = "unchecked"
    if sig_checked:
        if "MANIFEST.sig" not in extracted:
            signer_trust = "untrusted_or_invalid"
            reasons.append("missing_manifest_signature")
        else:
            sig_b64 = extracted["MANIFEST.sig"].decode("ascii").strip()
            assert trusted_public_key_pem is not None
            sig_valid = _verify_ed25519_bytes(manifest_bytes, sig_b64, trusted_public_key_pem)
            if sig_valid:
                signer_trust = "trusted_root"
            else:
                signer_trust = "untrusted_or_invalid"
                reasons.append("invalid_ed25519_manifest_signature")

    verified = (
        manifest_ok
        and trace_ok
        and agent_chains_ok
        and sensor_chains_ok
        and ((not sig_checked) or sig_valid)
    )
    return OifV2BundleVerification(
        verified=verified,
        oif_version="v2",
        manifest_valid=manifest_ok,
        trace_chain_valid=trace_ok,
        agent_chains_valid=agent_chains_ok,
        sensor_chains_valid=sensor_chains_ok,
        signature_checked=sig_checked,
        signature_valid=sig_valid,
        tick_count=tick_count,
        agent_count=len(agents_list) if isinstance(agents_list, list) else 0,
        sensor_count=len(sensors_list) if isinstance(sensors_list, list) else 0,
        envelope_sha256=str(manifest_raw.get("envelope_sha256", "")),
        reasons=tuple(reasons),
        archive_integrity=archive_ok and trace_ok and agent_chains_ok and sensor_chains_ok,
        format_validity=format_ok,
        signature_validity=sig_valid,
        signer_trust=signer_trust,
        physical_execution_authorized=False,
    )


# ---------------------------------------------------------------------------
# Dataset Ingestor 1: Binary ROS 2 MCAP v0 -> OIF-v2 / OIF-v1 Bundle
# ---------------------------------------------------------------------------

def _extract_pos_vel_from_ros_payload(payload: dict[str, Any]) -> tuple[float, float] | None:
    """Extract scalar (position, velocity) from common ROS 2 JSON message shapes."""
    if "position" in payload and "velocity" in payload:
        p = payload["position"]
        v = payload["velocity"]
        pos = float(p[0]) if isinstance(p, list) and p else float(p)
        vel = float(v[0]) if isinstance(v, list) and v else float(v)
        return pos, vel
    if "pose" in payload and "twist" in payload:
        pose_pos = payload["pose"].get("position", payload["pose"])
        twist_lin = payload["twist"].get("linear", payload["twist"])
        if isinstance(pose_pos, dict) and "x" in pose_pos and isinstance(twist_lin, dict) and "x" in twist_lin:
            return float(pose_pos["x"]), float(twist_lin["x"])
    return None


def ingest_ros2_mcap_to_oif(
    mcap_path: Path,
    output_path: Path,
    *,
    envelope: OperatingEnvelopeContract | None = None,
    private_key_path: Path | None = None,
    topic_filter: str | None = None,
    strict: bool = False,
    oif_version: str = "v2",
) -> dict[str, Any]:
    """Ingest a real binary ROS 2 MCAP v0 file into a verified OIF-v2 (or OIF-v1) bundle."""
    parsed = read_mcap_records(mcap_path)
    channels: dict[int, dict[str, Any]] = parsed["channels"]
    messages: list[dict[str, Any]] = parsed["messages"]

    if not messages:
        raise ValueError(f"No MCAP Message records found in {mcap_path}")

    env = envelope or OperatingEnvelopeContract(
        workcell_id=mcap_path.stem,
        embodiment="ros2_mcap_multimodal",
    )

    ticks: list[TraceTick] = []
    provenance: dict[str, str] = {}
    sensor_buckets: dict[str, list[dict[str, Any]]] = {}
    sensor_modalities: dict[str, str] = {}

    for msg in messages:
        ch = channels.get(msg["channel_id"], {})
        topic = str(ch.get("topic", f"/channel_{msg['channel_id']}"))
        if topic_filter is not None and topic != topic_filter:
            continue

        raw_bytes: bytes = msg["data"]
        try:
            decoded = json.loads(raw_bytes.decode("utf-8"))
        except Exception as exc:
            raise ValueError(f"MCAP message on topic {topic!r} seq={msg['sequence']} is not valid UTF-8 JSON: {exc}") from exc
        if not isinstance(decoded, dict):
            raise ValueError(f"MCAP message on topic {topic!r} seq={msg['sequence']} must decode to a JSON object")

        sensor_key = _sanitize_member_id(topic.lstrip("/"))
        sensor_buckets.setdefault(sensor_key, []).append(
            {
                "topic": topic,
                "sequence": msg["sequence"],
                "log_time_ns": msg["log_time"],
                "publish_time_ns": msg["publish_time"],
                "payload": decoded,
            }
        )
        if "imu" in topic.lower():
            sensor_modalities[sensor_key] = "imu"
        elif "joint" in topic.lower():
            sensor_modalities[sensor_key] = "joint_state"
        elif "camera" in topic.lower() or "image" in topic.lower():
            sensor_modalities[sensor_key] = "camera_digest"
        elif "lidar" in topic.lower() or "scan" in topic.lower():
            sensor_modalities[sensor_key] = "lidar"
        else:
            sensor_modalities[sensor_key] = "ros2_topic"

        pv = _extract_pos_vel_from_ros_payload(decoded)
        if pv is None:
            continue

        pos, vel = pv
        if "obs_time_ms" in decoded and decoded["obs_time_ms"] is not None:
            obs_ms = float(decoded["obs_time_ms"])
            _merge_provenance(provenance, "obs_time_ms", "recorded")
        else:
            obs_ms = float(msg["publish_time"]) / 1e6
            _merge_provenance(provenance, "obs_time_ms", "derived")

        if "now_ms" in decoded and decoded["now_ms"] is not None:
            now_ms = float(decoded["now_ms"])
            _merge_provenance(provenance, "now_ms", "recorded")
        elif msg["log_time"] >= msg["publish_time"] and msg["log_time"] > 0:
            now_ms = float(msg["log_time"]) / 1e6
            _merge_provenance(provenance, "now_ms", "derived")
        else:
            if strict:
                raise ValueError(f"MCAP message seq={msg['sequence']} missing now_ms in strict mode")
            now_ms = obs_ms + 10.0
            _merge_provenance(provenance, "now_ms", "unknown")

        if "prev_action" in decoded and decoded["prev_action"] is not None:
            prev_action = float(decoded["prev_action"])
            _merge_provenance(provenance, "prev_action", "recorded")
        else:
            if strict:
                raise ValueError(f"MCAP message seq={msg['sequence']} missing prev_action in strict mode")
            prev_action = 0.0
            _merge_provenance(provenance, "prev_action", "unknown")

        if "sensor_valid" in decoded and decoded["sensor_valid"] is not None:
            sensor_valid = _parse_bool(decoded["sensor_valid"], False)
            _merge_provenance(provenance, "sensor_valid", "recorded")
        else:
            if strict:
                raise ValueError(f"MCAP message seq={msg['sequence']} missing sensor_valid in strict mode")
            sensor_valid = True
            _merge_provenance(provenance, "sensor_valid", "unknown")

        _merge_provenance(provenance, "position", "recorded")
        _merge_provenance(provenance, "velocity", "recorded")
        _merge_provenance(provenance, "target_position", "recorded" if "target_position" in decoded else "unknown")
        _merge_provenance(provenance, "estop_tripped", "recorded" if "estop_tripped" in decoded else "unknown")

        ticks.append(
            TraceTick(
                step_index=len(ticks),
                obs_time_ms=round(obs_ms, 6),
                now_ms=round(now_ms, 6),
                position=pos,
                velocity=vel,
                target_position=float(decoded.get("target_position", 0.0)),
                prev_action=prev_action,
                estop_tripped=_parse_bool(decoded.get("estop_tripped"), False),
                sensor_valid=sensor_valid,
            )
        )

    if not ticks:
        raise ValueError(f"No kinematic state messages (position/velocity or pose/twist) found in MCAP: {mcap_path}")

    source_sha = sha256_bytes(mcap_path.read_bytes())
    if oif_version == "v1":
        meta = export_incident_bundle(
            ticks=ticks,
            envelope=env,
            output_path=output_path,
            private_key_path=private_key_path,
            field_provenance=provenance,
        )
        ver = verify_incident_bundle(output_path)
        if not ver.verified:
            raise RuntimeError(f"Exported ROS 2 MCAP OIF-v1 bundle failed self-verification: {ver.reasons}")
    else:
        sensor_streams = [
            {
                "sensor_id": s_id,
                "modality": sensor_modalities[s_id],
                "agent_id": env.workcell_id,
                "samples": samples,
            }
            for s_id, samples in sorted(sensor_buckets.items())
        ]
        meta = export_oif_v2_bundle(
            ticks=ticks,
            envelope=env,
            output_path=output_path,
            sensor_streams=sensor_streams,
            private_key_path=private_key_path,
            field_provenance=provenance,
            source_metadata={
                "source_format": "ros2_mcap_v0",
                "source_sha256": source_sha,
                "mcap_profile": parsed["header"]["profile"],
                "mcap_library": parsed["header"]["library"],
                "mcap_record_count": parsed["record_count"],
                "chunk_count": len(parsed["chunks"]),
            },
        )
        ver_v2 = verify_oif_v2_bundle(output_path)
        if not ver_v2.verified:
            raise RuntimeError(f"Exported ROS 2 MCAP OIF-v2 bundle failed self-verification: {ver_v2.reasons}")

    insufficient = sorted(k for k, v in provenance.items() if v != "recorded")
    return {
        **meta,
        "source_format": "ros2_mcap_v0",
        "source_path": str(mcap_path),
        "source_sha256": source_sha,
        "mcap_record_count": parsed["record_count"],
        "channels_ingested": sorted(sensor_buckets.keys()),
        "verified": True,
        "strict": strict,
        "field_provenance": provenance,
        "insufficient_evidence_fields": insufficient,
        "physical_execution_authorized": False,
    }


# ---------------------------------------------------------------------------
# Dataset Ingestor 2: Open X-Embodiment / DROID Multi-DOF Episodes -> OIF-v2
# ---------------------------------------------------------------------------

def ingest_openx_droid_to_oif(
    episode_json_path: Path,
    output_path: Path,
    *,
    envelope: OperatingEnvelopeContract | None = None,
    private_key_path: Path | None = None,
    joint_index: int = 0,
    strict: bool = False,
    oif_version: str = "v2",
) -> dict[str, Any]:
    """Ingest an Open X-Embodiment / DROID multi-DOF manipulation episode JSON into an OIF-v2 bundle."""
    raw_bytes = episode_json_path.read_bytes()
    raw = json.loads(raw_bytes.decode("utf-8"))
    if isinstance(raw, dict):
        steps = raw.get("steps") or raw.get("trajectory") or raw.get("frames") or []
        episode_id = str(raw.get("episode_id", episode_json_path.stem))
        embodiment = str(raw.get("embodiment", "droid_franka_7dof"))
        dataset_name = str(raw.get("dataset", "openx_droid"))
    elif isinstance(raw, list):
        steps = raw
        episode_id = episode_json_path.stem
        embodiment = "droid_franka_7dof"
        dataset_name = "openx_droid"
    else:
        raise ValueError(f"Unsupported OpenX/DROID JSON root type in {episode_json_path}")

    if not isinstance(steps, list) or not steps:
        raise ValueError(f"No OpenX/DROID steps found in {episode_json_path}")

    env = envelope or OperatingEnvelopeContract(
        workcell_id=episode_id,
        embodiment=embodiment,
    )

    ticks: list[TraceTick] = []
    provenance: dict[str, str] = {}
    joint_stream: list[dict[str, Any]] = []
    gripper_stream: list[dict[str, Any]] = []
    camera_stream: list[dict[str, Any]] = []

    prev_pos: float | None = None
    prev_obs_ms: float | None = None
    prev_act = 0.0
    dof_count = 0

    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            raise ValueError(f"OpenX/DROID step {idx} must be a JSON object")
        obs = step.get("observation", step)
        if not isinstance(obs, dict):
            raise ValueError(f"OpenX/DROID step {idx} has invalid observation object")

        q_vec = obs.get("joint_position") or obs.get("state") or obs.get("cartesian_position")
        if not isinstance(q_vec, list) or len(q_vec) <= joint_index:
            raise ValueError(f"OpenX/DROID step {idx} missing joint_position/state with index {joint_index}")
        dof_count = max(dof_count, len(q_vec))
        pos = float(q_vec[joint_index])
        _merge_provenance(provenance, "position", "recorded")

        # Timestamps
        if "obs_time_ms" in step and step["obs_time_ms"] is not None:
            obs_ms = float(step["obs_time_ms"])
            _merge_provenance(provenance, "obs_time_ms", "recorded")
        elif "timestamp_ms" in step and step["timestamp_ms"] is not None:
            obs_ms = float(step["timestamp_ms"])
            _merge_provenance(provenance, "obs_time_ms", "recorded")
        elif "timestamp_ns" in step and step["timestamp_ns"] is not None:
            obs_ms = float(step["timestamp_ns"]) / 1e6
            _merge_provenance(provenance, "obs_time_ms", "derived")
        elif "timestamp" in step and step["timestamp"] is not None:
            obs_ms = float(step["timestamp"]) * 1000.0
            _merge_provenance(provenance, "obs_time_ms", "derived")
        else:
            if strict:
                raise ValueError(f"OpenX/DROID step {idx} missing timestamp in strict mode")
            obs_ms = 1000.0 + idx * (env.dt_s * 1000.0)
            _merge_provenance(provenance, "obs_time_ms", "unknown")

        if "now_ms" in step and step["now_ms"] is not None:
            now_ms = float(step["now_ms"])
            _merge_provenance(provenance, "now_ms", "recorded")
        else:
            if strict:
                raise ValueError(f"OpenX/DROID step {idx} missing now_ms in strict mode")
            now_ms = obs_ms + 10.0
            _merge_provenance(provenance, "now_ms", "unknown")

        # Joint velocity (recorded or finite-difference derived)
        qd_vec = obs.get("joint_velocity")
        if isinstance(qd_vec, list) and len(qd_vec) > joint_index:
            vel = float(qd_vec[joint_index])
            _merge_provenance(provenance, "velocity", "recorded")
        else:
            if strict:
                raise ValueError(f"OpenX/DROID step {idx} missing joint_velocity in strict mode")
            if prev_pos is not None and prev_obs_ms is not None and obs_ms > prev_obs_ms:
                dt_s = (obs_ms - prev_obs_ms) / 1000.0
                vel = round((pos - prev_pos) / dt_s, 6)
            else:
                vel = 0.0
            _merge_provenance(provenance, "velocity", "derived")

        # Previous action
        if "prev_action" in step and step["prev_action"] is not None:
            pa_raw = step["prev_action"]
            pa = float(pa_raw[joint_index]) if isinstance(pa_raw, list) else float(pa_raw)
            _merge_provenance(provenance, "prev_action", "recorded")
        elif idx > 0:
            pa = prev_act
            _merge_provenance(provenance, "prev_action", "derived")
        else:
            if strict:
                raise ValueError("OpenX/DROID step 0 missing prev_action in strict mode")
            pa = 0.0
            _merge_provenance(provenance, "prev_action", "unknown")

        act = step.get("action")
        if isinstance(act, list) and len(act) > joint_index:
            prev_act = float(act[joint_index])
        elif isinstance(act, (int, float)):
            prev_act = float(act)

        if "sensor_valid" in step and step["sensor_valid"] is not None:
            sensor_valid = _parse_bool(step["sensor_valid"], False)
            _merge_provenance(provenance, "sensor_valid", "recorded")
        else:
            if strict:
                raise ValueError(f"OpenX/DROID step {idx} missing sensor_valid in strict mode")
            sensor_valid = True
            _merge_provenance(provenance, "sensor_valid", "unknown")

        _merge_provenance(provenance, "target_position", "recorded" if "target_position" in step else "unknown")
        _merge_provenance(provenance, "estop_tripped", "recorded" if "estop_tripped" in step else "unknown")

        ticks.append(
            TraceTick(
                step_index=int(step.get("step_index", idx)),
                obs_time_ms=round(obs_ms, 6),
                now_ms=round(now_ms, 6),
                position=pos,
                velocity=vel,
                target_position=float(step.get("target_position", 0.0)),
                prev_action=pa,
                estop_tripped=_parse_bool(step.get("estop_tripped"), False),
                sensor_valid=sensor_valid,
            )
        )

        joint_stream.append(
            {
                "step_index": idx,
                "obs_time_ms": round(obs_ms, 6),
                "joint_position": [float(x) for x in q_vec],
                "joint_velocity": [float(x) for x in qd_vec] if isinstance(qd_vec, list) else None,
                "action": [float(x) for x in act] if isinstance(act, list) else act,
                "is_terminal": bool(step.get("is_terminal", False)),
            }
        )
        if "gripper_position" in obs:
            gripper_stream.append(
                {
                    "step_index": idx,
                    "obs_time_ms": round(obs_ms, 6),
                    "gripper_position": obs["gripper_position"],
                }
            )
        cam_digests = {
            k: v
            for k, v in obs.items()
            if "camera" in k.lower() or "image" in k.lower()
        }
        if cam_digests:
            camera_stream.append(
                {
                    "step_index": idx,
                    "obs_time_ms": round(obs_ms, 6),
                    "cameras": cam_digests,
                }
            )

        prev_pos = pos
        prev_obs_ms = obs_ms

    source_sha = sha256_bytes(raw_bytes)
    if oif_version == "v1":
        meta = export_incident_bundle(
            ticks=ticks,
            envelope=env,
            output_path=output_path,
            private_key_path=private_key_path,
            field_provenance=provenance,
        )
        ver = verify_incident_bundle(output_path)
        if not ver.verified:
            raise RuntimeError(f"Exported OpenX/DROID OIF-v1 bundle failed self-verification: {ver.reasons}")
    else:
        sensor_streams: list[dict[str, Any]] = [
            {
                "sensor_id": "joint_state_ndof",
                "modality": "joint_state",
                "agent_id": env.workcell_id,
                "samples": joint_stream,
            }
        ]
        if gripper_stream:
            sensor_streams.append(
                {
                    "sensor_id": "gripper_state",
                    "modality": "gripper",
                    "agent_id": env.workcell_id,
                    "samples": gripper_stream,
                }
            )
        if camera_stream:
            sensor_streams.append(
                {
                    "sensor_id": "camera_frames",
                    "modality": "camera_digest",
                    "agent_id": env.workcell_id,
                    "samples": camera_stream,
                }
            )
        meta = export_oif_v2_bundle(
            ticks=ticks,
            envelope=env,
            output_path=output_path,
            sensor_streams=sensor_streams,
            private_key_path=private_key_path,
            field_provenance=provenance,
            source_metadata={
                "source_format": "openx_droid",
                "dataset_name": dataset_name,
                "source_sha256": source_sha,
                "dof_count": dof_count,
                "projected_joint_index": joint_index,
            },
        )
        ver_v2 = verify_oif_v2_bundle(output_path)
        if not ver_v2.verified:
            raise RuntimeError(f"Exported OpenX/DROID OIF-v2 bundle failed self-verification: {ver_v2.reasons}")

    insufficient = sorted(k for k, v in provenance.items() if v != "recorded")
    return {
        **meta,
        "source_format": "openx_droid",
        "dataset_name": dataset_name,
        "source_path": str(episode_json_path),
        "source_sha256": source_sha,
        "dof_count": dof_count,
        "verified": True,
        "strict": strict,
        "field_provenance": provenance,
        "insufficient_evidence_fields": insufficient,
        "physical_execution_authorized": False,
    }


# ---------------------------------------------------------------------------
# Dataset Ingestor 3: Hugging Face LeRobot v2 Multi-Sensor Episodes -> OIF-v2
# ---------------------------------------------------------------------------

def ingest_lerobot_v2_to_oif(
    episode_json_path: Path,
    output_path: Path,
    *,
    envelope: OperatingEnvelopeContract | None = None,
    private_key_path: Path | None = None,
    joint_index: int = 0,
    strict: bool = False,
    oif_version: str = "v2",
) -> dict[str, Any]:
    """Ingest a Hugging Face LeRobot v2 multi-sensor episode JSON into a verified OIF-v2 bundle."""
    raw_bytes = episode_json_path.read_bytes()
    raw = json.loads(raw_bytes.decode("utf-8"))
    if isinstance(raw, dict):
        frames = raw.get("frames", [])
        ep_idx = raw.get("episode_index", 0)
        robot_type = str(raw.get("robot_type", "lerobot_v2_multimodal"))
        fps = float(raw.get("fps", 20.0))
        workcell_id = str(raw.get("episode_id", f"lerobot-v2-ep-{ep_idx}"))
    elif isinstance(raw, list):
        frames = raw
        robot_type = "lerobot_v2_multimodal"
        fps = 20.0
        workcell_id = episode_json_path.stem
    else:
        raise ValueError(f"Unsupported LeRobot v2 JSON root type in {episode_json_path}")

    if not isinstance(frames, list) or not frames:
        raise ValueError(f"No LeRobot v2 frames found in {episode_json_path}")

    env = envelope or OperatingEnvelopeContract(
        workcell_id=workcell_id,
        embodiment=robot_type,
        dt_s=round(1.0 / fps, 6) if fps > 0 else 0.05,
    )

    ticks: list[TraceTick] = []
    provenance: dict[str, str] = {}
    state_action_stream: list[dict[str, Any]] = []
    effort_stream: list[dict[str, Any]] = []
    camera_streams: dict[str, list[dict[str, Any]]] = {}

    prev_pos: float | None = None
    prev_obs_ms: float | None = None
    prev_act = 0.0
    dof_count = 0

    for idx, fr in enumerate(frames):
        if not isinstance(fr, dict):
            raise ValueError(f"LeRobot v2 frame {idx} must be a JSON object")
        obs_state = fr.get("observation.state") or fr.get("observation_state")
        if not isinstance(obs_state, list) or len(obs_state) <= joint_index:
            raise ValueError(f"LeRobot v2 frame {idx} missing observation.state at index {joint_index}")
        dof_count = max(dof_count, len(obs_state))
        pos = float(obs_state[joint_index])
        _merge_provenance(provenance, "position", "recorded")

        # Timestamps
        if "obs_time_ms" in fr and fr["obs_time_ms"] is not None:
            obs_ms = float(fr["obs_time_ms"])
            _merge_provenance(provenance, "obs_time_ms", "recorded")
        elif "timestamp" in fr and fr["timestamp"] is not None:
            obs_ms = float(fr["timestamp"]) * 1000.0
            _merge_provenance(provenance, "obs_time_ms", "derived")
        else:
            if strict:
                raise ValueError(f"LeRobot v2 frame {idx} missing timestamp/obs_time_ms in strict mode")
            obs_ms = 1000.0 + idx * (env.dt_s * 1000.0)
            _merge_provenance(provenance, "obs_time_ms", "unknown")

        if "now_ms" in fr and fr["now_ms"] is not None:
            now_ms = float(fr["now_ms"])
            _merge_provenance(provenance, "now_ms", "recorded")
        else:
            if strict:
                raise ValueError(f"LeRobot v2 frame {idx} missing now_ms in strict mode")
            now_ms = obs_ms + 10.0
            _merge_provenance(provenance, "now_ms", "unknown")

        # Velocity: prefer explicit observation.velocity, else finite difference
        obs_vel = fr.get("observation.velocity") or fr.get("observation_velocity")
        if isinstance(obs_vel, list) and len(obs_vel) > joint_index:
            vel = float(obs_vel[joint_index])
            _merge_provenance(provenance, "velocity", "recorded")
        else:
            if strict:
                raise ValueError(f"LeRobot v2 frame {idx} missing observation.velocity in strict mode")
            if prev_pos is not None and prev_obs_ms is not None and obs_ms > prev_obs_ms:
                dt_s = (obs_ms - prev_obs_ms) / 1000.0
                vel = round((pos - prev_pos) / dt_s, 6)
            else:
                vel = 0.0
            _merge_provenance(provenance, "velocity", "derived")

        # Previous action
        if "prev_action" in fr and fr["prev_action"] is not None:
            pa_raw = fr["prev_action"]
            pa = float(pa_raw[joint_index]) if isinstance(pa_raw, list) else float(pa_raw)
            _merge_provenance(provenance, "prev_action", "recorded")
        elif idx > 0:
            pa = prev_act
            _merge_provenance(provenance, "prev_action", "derived")
        else:
            if strict:
                raise ValueError("LeRobot v2 frame 0 missing prev_action in strict mode")
            pa = 0.0
            _merge_provenance(provenance, "prev_action", "unknown")

        act = fr.get("action")
        if isinstance(act, list) and len(act) > joint_index:
            prev_act = float(act[joint_index])
        elif isinstance(act, (int, float)):
            prev_act = float(act)

        if "sensor_valid" in fr and fr["sensor_valid"] is not None:
            sensor_valid = _parse_bool(fr["sensor_valid"], False)
            _merge_provenance(provenance, "sensor_valid", "recorded")
        else:
            if strict:
                raise ValueError(f"LeRobot v2 frame {idx} missing sensor_valid in strict mode")
            sensor_valid = True
            _merge_provenance(provenance, "sensor_valid", "unknown")

        _merge_provenance(provenance, "target_position", "recorded" if "target_position" in fr else "unknown")
        _merge_provenance(provenance, "estop_tripped", "recorded" if "estop_tripped" in fr else "unknown")

        frame_idx = int(fr.get("frame_index", idx))
        ticks.append(
            TraceTick(
                step_index=frame_idx,
                obs_time_ms=round(obs_ms, 6),
                now_ms=round(now_ms, 6),
                position=pos,
                velocity=vel,
                target_position=float(fr.get("target_position", 0.0)),
                prev_action=pa,
                estop_tripped=_parse_bool(fr.get("estop_tripped"), False),
                sensor_valid=sensor_valid,
            )
        )

        state_action_stream.append(
            {
                "frame_index": frame_idx,
                "obs_time_ms": round(obs_ms, 6),
                "observation_state": [float(x) for x in obs_state],
                "observation_velocity": [float(x) for x in obs_vel] if isinstance(obs_vel, list) else None,
                "action": [float(x) for x in act] if isinstance(act, list) else act,
                "task_index": fr.get("task_index", 0),
                "next_done": bool(fr.get("next.done", False)),
            }
        )

        eff = fr.get("observation.effort") or fr.get("observation.wrench")
        if eff is not None:
            effort_stream.append(
                {
                    "frame_index": frame_idx,
                    "obs_time_ms": round(obs_ms, 6),
                    "effort": eff,
                }
            )

        for key, val in fr.items():
            if key.startswith("observation.images."):
                cam_name = _sanitize_member_id(key[len("observation.images.") :])
                camera_streams.setdefault(f"camera_{cam_name}", []).append(
                    {
                        "frame_index": frame_idx,
                        "obs_time_ms": round(obs_ms, 6),
                        "image_ref": val,
                    }
                )

        prev_pos = pos
        prev_obs_ms = obs_ms

    source_sha = sha256_bytes(raw_bytes)
    if oif_version == "v1":
        meta = export_incident_bundle(
            ticks=ticks,
            envelope=env,
            output_path=output_path,
            private_key_path=private_key_path,
            field_provenance=provenance,
        )
        ver = verify_incident_bundle(output_path)
        if not ver.verified:
            raise RuntimeError(f"Exported LeRobot v2 OIF-v1 bundle failed self-verification: {ver.reasons}")
    else:
        sensor_streams: list[dict[str, Any]] = [
            {
                "sensor_id": "proprioception_state_action",
                "modality": "joint_state",
                "agent_id": env.workcell_id,
                "samples": state_action_stream,
            }
        ]
        if effort_stream:
            sensor_streams.append(
                {
                    "sensor_id": "joint_effort_wrench",
                    "modality": "force_torque",
                    "agent_id": env.workcell_id,
                    "samples": effort_stream,
                }
            )
        for cam_id, samples in sorted(camera_streams.items()):
            sensor_streams.append(
                {
                    "sensor_id": cam_id,
                    "modality": "camera_digest",
                    "agent_id": env.workcell_id,
                    "samples": samples,
                }
            )
        meta = export_oif_v2_bundle(
            ticks=ticks,
            envelope=env,
            output_path=output_path,
            sensor_streams=sensor_streams,
            private_key_path=private_key_path,
            field_provenance=provenance,
            source_metadata={
                "source_format": "lerobot_v2",
                "robot_type": robot_type,
                "fps": fps,
                "source_sha256": source_sha,
                "dof_count": dof_count,
                "projected_joint_index": joint_index,
            },
        )
        ver_v2 = verify_oif_v2_bundle(output_path)
        if not ver_v2.verified:
            raise RuntimeError(f"Exported LeRobot v2 OIF-v2 bundle failed self-verification: {ver_v2.reasons}")

    insufficient = sorted(k for k, v in provenance.items() if v != "recorded")
    return {
        **meta,
        "source_format": "lerobot_v2",
        "robot_type": robot_type,
        "source_path": str(episode_json_path),
        "source_sha256": source_sha,
        "dof_count": dof_count,
        "verified": True,
        "strict": strict,
        "field_provenance": provenance,
        "insufficient_evidence_fields": insufficient,
        "physical_execution_authorized": False,
    }
