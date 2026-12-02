"""Zero-Dependency Real Trace Ingestors: CSV / NDJSON / ROS 2 Bag JSON -> OIF-v1 Bundle (v14.0.0).

Allows any robotics or controls team to convert existing telemetry logs (CSV, NDJSON, or
ROS 2 `rosbag2` JSON-lines exports) directly into a verified, hash-chained, optionally
Ed25519-signed Open Incident Format v1 (`.tar.gz`) bundle for `gpai diff-policy`.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

from gpai.release.policy_diff import (
    OperatingEnvelopeContract,
    TraceTick,
    export_incident_bundle,
    verify_incident_bundle,
)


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


def _has_value(mapping: dict[str, Any], key: str) -> bool:
    if key not in mapping:
        return False
    v = mapping[key]
    return v is not None and str(v).strip() != ""


def ingest_csv_to_oif(
    *,
    csv_path: Path,
    output_path: Path,
    envelope: OperatingEnvelopeContract | None = None,
    private_key_path: Path | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Convert a CSV telemetry log into a verified OIF-v1 incident bundle (.tar.gz).

    Records explicit per-field provenance (`recorded` | `derived` | `unknown`) so replay
    consumers never mistake missing telemetry for measured values. When `strict=True`,
    missing replay-critical fields (`obs_time_ms`, `now_ms`, `prev_action`, `sensor_valid`)
    fail closed with `ValueError`.
    """
    env = envelope or OperatingEnvelopeContract(workcell_id=csv_path.stem)
    ticks: list[TraceTick] = []
    provenance: dict[str, str] = {}
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for idx, row in enumerate(reader):
            if strict:
                missing = [k for k in ("obs_time_ms", "now_ms", "position", "velocity", "prev_action", "sensor_valid") if not _has_value(row, k)]
                if missing:
                    raise ValueError(f"CSV row {idx} missing required replay-critical fields in strict mode: {', '.join(missing)}")

            _merge_provenance(provenance, "obs_time_ms", "recorded" if _has_value(row, "obs_time_ms") else "unknown")
            _merge_provenance(provenance, "now_ms", "recorded" if _has_value(row, "now_ms") else "unknown")
            _merge_provenance(provenance, "position", "recorded")
            _merge_provenance(provenance, "velocity", "recorded")
            _merge_provenance(provenance, "target_position", "recorded" if _has_value(row, "target_position") else "unknown")
            _merge_provenance(provenance, "prev_action", "recorded" if _has_value(row, "prev_action") else "unknown")
            _merge_provenance(provenance, "estop_tripped", "recorded" if _has_value(row, "estop_tripped") else "unknown")
            _merge_provenance(provenance, "sensor_valid", "recorded" if _has_value(row, "sensor_valid") else "unknown")

            ticks.append(
                TraceTick(
                    step_index=int(row["step_index"]) if _has_value(row, "step_index") else idx,
                    obs_time_ms=float(row["obs_time_ms"]),
                    now_ms=float(row["now_ms"]),
                    position=float(row["position"]),
                    velocity=float(row["velocity"]),
                    target_position=float(row["target_position"]) if _has_value(row, "target_position") else 0.0,
                    prev_action=float(row["prev_action"]) if _has_value(row, "prev_action") else 0.0,
                    estop_tripped=_parse_bool(row.get("estop_tripped"), False),
                    sensor_valid=_parse_bool(row.get("sensor_valid"), True),
                )
            )
    if not ticks:
        raise ValueError(f"No telemetry rows found in CSV: {csv_path}")

    meta = export_incident_bundle(
        ticks=ticks,
        envelope=env,
        output_path=output_path,
        private_key_path=private_key_path,
        field_provenance=provenance,
    )
    ver = verify_incident_bundle(output_path)
    if not ver.verified:
        raise RuntimeError(f"Exported bundle failed self-verification: {ver.reasons}")
    insufficient = sorted(k for k, v in provenance.items() if v != "recorded")
    return {
        **meta,
        "source_format": "csv",
        "source_path": str(csv_path),
        "verified": ver.verified,
        "strict": strict,
        "field_provenance": provenance,
        "insufficient_evidence_fields": insufficient,
    }


def ingest_ndjson_to_oif(
    *,
    ndjson_path: Path,
    output_path: Path,
    envelope: OperatingEnvelopeContract | None = None,
    private_key_path: Path | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Convert an NDJSON or ROS 2 bag JSON-lines export into a verified OIF-v1 bundle (.tar.gz).

    Records explicit per-field provenance (`recorded` | `derived` | `unknown`). When `strict=True`,
    missing `obs_time_ms`/`timestamp_ns`, `now_ms`, `prev_action`, or `sensor_valid` raise
    `ValueError` instead of synthesizing assumed timestamps or actuator states.
    """
    env = envelope or OperatingEnvelopeContract(workcell_id=ndjson_path.stem)
    ticks: list[TraceTick] = []
    provenance: dict[str, str] = {}
    for idx, raw_line in enumerate(ndjson_path.read_text(encoding="utf-8").splitlines()):
        if not raw_line.strip():
            continue
        rec = json.loads(raw_line)
        # Support both flat tick JSON and ROS 2 bag JSON-lines (`{"timestamp_ns": ..., "msg": {...}}`)
        msg = rec.get("msg", rec) if isinstance(rec.get("msg"), dict) else rec

        if "obs_time_ms" in msg and msg["obs_time_ms"] is not None:
            obs_ms = float(msg["obs_time_ms"])
            _merge_provenance(provenance, "obs_time_ms", "recorded")
        elif "timestamp_ns" in rec and rec["timestamp_ns"] is not None:
            obs_ms = float(rec["timestamp_ns"]) / 1e6
            _merge_provenance(provenance, "obs_time_ms", "derived")
        else:
            if strict:
                raise ValueError(f"NDJSON line {idx} missing obs_time_ms/timestamp_ns in strict mode")
            obs_ms = 1000.0 + idx * (env.dt_s * 1000.0)
            _merge_provenance(provenance, "obs_time_ms", "unknown")

        if "now_ms" in msg and msg["now_ms"] is not None:
            now_ms = float(msg["now_ms"])
            _merge_provenance(provenance, "now_ms", "recorded")
        elif "now_ms" in rec and rec["now_ms"] is not None:
            now_ms = float(rec["now_ms"])
            _merge_provenance(provenance, "now_ms", "recorded")
        else:
            if strict:
                raise ValueError(f"NDJSON line {idx} missing now_ms (decision timestamp) in strict mode")
            now_ms = obs_ms + 10.0
            _merge_provenance(provenance, "now_ms", "unknown")

        if "prev_action" in msg and msg["prev_action"] is not None:
            prev_action = float(msg["prev_action"])
            _merge_provenance(provenance, "prev_action", "recorded")
        else:
            if strict:
                raise ValueError(f"NDJSON line {idx} missing prev_action (last acknowledged action) in strict mode")
            prev_action = 0.0
            _merge_provenance(provenance, "prev_action", "unknown")

        if "sensor_valid" in msg and msg["sensor_valid"] is not None:
            sensor_valid = _parse_bool(msg["sensor_valid"], False)
            _merge_provenance(provenance, "sensor_valid", "recorded")
        else:
            if strict:
                raise ValueError(f"NDJSON line {idx} missing sensor_valid in strict mode")
            sensor_valid = True
            _merge_provenance(provenance, "sensor_valid", "unknown")

        _merge_provenance(provenance, "position", "recorded")
        _merge_provenance(provenance, "velocity", "recorded")
        _merge_provenance(provenance, "target_position", "recorded" if "target_position" in msg else "unknown")
        _merge_provenance(provenance, "estop_tripped", "recorded" if "estop_tripped" in msg else "unknown")

        ticks.append(
            TraceTick(
                step_index=int(msg.get("step_index", rec.get("step_index", idx))),
                obs_time_ms=obs_ms,
                now_ms=now_ms,
                position=float(msg["position"]),
                velocity=float(msg["velocity"]),
                target_position=float(msg.get("target_position", 0.0)),
                prev_action=prev_action,
                estop_tripped=_parse_bool(msg.get("estop_tripped"), False),
                sensor_valid=sensor_valid,
            )
        )
    if not ticks:
        raise ValueError(f"No telemetry records found in NDJSON: {ndjson_path}")

    meta = export_incident_bundle(
        ticks=ticks,
        envelope=env,
        output_path=output_path,
        private_key_path=private_key_path,
        field_provenance=provenance,
    )
    ver = verify_incident_bundle(output_path)
    if not ver.verified:
        raise RuntimeError(f"Exported bundle failed self-verification: {ver.reasons}")
    insufficient = sorted(k for k, v in provenance.items() if v != "recorded")
    return {
        **meta,
        "source_format": "ndjson_ros2",
        "source_path": str(ndjson_path),
        "verified": ver.verified,
        "strict": strict,
        "field_provenance": provenance,
        "insufficient_evidence_fields": insufficient,
    }
