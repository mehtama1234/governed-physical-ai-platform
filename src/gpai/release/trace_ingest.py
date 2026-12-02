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


def ingest_csv_to_oif(
    *,
    csv_path: Path,
    output_path: Path,
    envelope: OperatingEnvelopeContract | None = None,
    private_key_path: Path | None = None,
) -> dict[str, Any]:
    """Convert a CSV telemetry log into a verified OIF-v1 incident bundle (.tar.gz)."""
    env = envelope or OperatingEnvelopeContract(workcell_id=csv_path.stem)
    ticks: list[TraceTick] = []
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        for idx, row in enumerate(reader):
            ticks.append(
                TraceTick(
                    step_index=int(row.get("step_index", idx)),
                    obs_time_ms=float(row["obs_time_ms"]),
                    now_ms=float(row["now_ms"]),
                    position=float(row["position"]),
                    velocity=float(row["velocity"]),
                    target_position=float(row.get("target_position", 0.0)),
                    prev_action=float(row.get("prev_action", 0.0)),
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
    )
    ver = verify_incident_bundle(output_path)
    if not ver.verified:
        raise RuntimeError(f"Exported bundle failed self-verification: {ver.reasons}")
    return {**meta, "source_format": "csv", "source_path": str(csv_path), "verified": ver.verified}


def ingest_ndjson_to_oif(
    *,
    ndjson_path: Path,
    output_path: Path,
    envelope: OperatingEnvelopeContract | None = None,
    private_key_path: Path | None = None,
) -> dict[str, Any]:
    """Convert an NDJSON or ROS 2 bag JSON-lines export into a verified OIF-v1 bundle (.tar.gz)."""
    env = envelope or OperatingEnvelopeContract(workcell_id=ndjson_path.stem)
    ticks: list[TraceTick] = []
    for idx, raw_line in enumerate(ndjson_path.read_text(encoding="utf-8").splitlines()):
        if not raw_line.strip():
            continue
        rec = json.loads(raw_line)
        # Support both flat tick JSON and ROS 2 bag JSON-lines (`{"timestamp_ns": ..., "msg": {...}}`)
        msg = rec.get("msg", rec) if isinstance(rec.get("msg"), dict) else rec
        if "obs_time_ms" in msg:
            obs_ms = float(msg["obs_time_ms"])
        elif "timestamp_ns" in rec:
            obs_ms = float(rec["timestamp_ns"]) / 1e6
        else:
            obs_ms = 1000.0 + idx * (env.dt_s * 1000.0)
        now_ms = float(msg.get("now_ms", rec.get("now_ms", obs_ms + 10.0)))
        ticks.append(
            TraceTick(
                step_index=int(msg.get("step_index", rec.get("step_index", idx))),
                obs_time_ms=obs_ms,
                now_ms=now_ms,
                position=float(msg["position"]),
                velocity=float(msg["velocity"]),
                target_position=float(msg.get("target_position", 0.0)),
                prev_action=float(msg.get("prev_action", 0.0)),
                estop_tripped=_parse_bool(msg.get("estop_tripped"), False),
                sensor_valid=_parse_bool(msg.get("sensor_valid"), True),
            )
        )
    if not ticks:
        raise ValueError(f"No telemetry records found in NDJSON: {ndjson_path}")

    meta = export_incident_bundle(
        ticks=ticks,
        envelope=env,
        output_path=output_path,
        private_key_path=private_key_path,
    )
    ver = verify_incident_bundle(output_path)
    if not ver.verified:
        raise RuntimeError(f"Exported bundle failed self-verification: {ver.reasons}")
    return {**meta, "source_format": "ndjson_ros2", "source_path": str(ndjson_path), "verified": ver.verified}
