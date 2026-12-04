"""Zero-Dependency Real Trace Ingestors: CSV / NDJSON / ROS 2 Bag JSON -> OIF-v1 Bundle (v14.0.0).

Allows any robotics or controls team to convert existing telemetry logs (CSV, NDJSON, or
ROS 2 `rosbag2` JSON-lines exports) directly into a verified, hash-chained, optionally
Ed25519-signed Open Incident Format v1 (`.tar.gz`) bundle for `gpai diff-policy`.
"""

from __future__ import annotations

import csv
import json
import math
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


def ingest_lerobot_to_oif(
    *,
    episode_json_path: Path,
    output_path: Path,
    envelope: OperatingEnvelopeContract | None = None,
    private_key_path: Path | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Convert a Hugging Face LeRobot episode JSON into a verified OIF-v1 bundle (.tar.gz).

    Accepts either `{"episode_index": ..., "frames": [...]}` or a JSON list of frame dicts
    with `observation.state` (`[pos, vel, ...]`), `action`, and `timestamp` (seconds).
    """
    raw = json.loads(episode_json_path.read_text(encoding="utf-8"))
    frames = raw.get("frames", raw) if isinstance(raw, dict) else raw
    if not isinstance(frames, list) or not frames:
        raise ValueError(f"No LeRobot frames found in {episode_json_path}")

    env = envelope or OperatingEnvelopeContract(
        workcell_id=f"lerobot-ep-{raw.get('episode_index', 0)}" if isinstance(raw, dict) else episode_json_path.stem,
        embodiment="lerobot_joint_1d",
    )
    ticks: list[TraceTick] = []
    provenance: dict[str, str] = {}
    prev_act = 0.0
    for idx, fr in enumerate(frames):
        obs_state = fr.get("observation.state") or fr.get("observation_state")
        if not isinstance(obs_state, list) or len(obs_state) < 2:
            raise ValueError(f"LeRobot frame {idx} missing observation.state [pos, vel]")
        pos = float(obs_state[0])
        vel = float(obs_state[1])

        if "timestamp" in fr and fr["timestamp"] is not None:
            obs_ms = float(fr["timestamp"]) * 1000.0
            _merge_provenance(provenance, "obs_time_ms", "derived")
        elif "obs_time_ms" in fr and fr["obs_time_ms"] is not None:
            obs_ms = float(fr["obs_time_ms"])
            _merge_provenance(provenance, "obs_time_ms", "recorded")
        else:
            if strict:
                raise ValueError(f"LeRobot frame {idx} missing timestamp in strict mode")
            obs_ms = 1000.0 + idx * (env.dt_s * 1000.0)
            _merge_provenance(provenance, "obs_time_ms", "unknown")

        if "now_ms" in fr and fr["now_ms"] is not None:
            now_ms = float(fr["now_ms"])
            _merge_provenance(provenance, "now_ms", "recorded")
        else:
            if strict:
                raise ValueError(f"LeRobot frame {idx} missing now_ms in strict mode")
            now_ms = obs_ms + 10.0
            _merge_provenance(provenance, "now_ms", "unknown")

        if "prev_action" in fr and fr["prev_action"] is not None:
            pa = float(fr["prev_action"])
            _merge_provenance(provenance, "prev_action", "recorded")
        elif idx > 0:
            pa = prev_act
            _merge_provenance(provenance, "prev_action", "derived")
        else:
            if strict:
                raise ValueError(f"LeRobot frame 0 missing prev_action in strict mode")
            pa = 0.0
            _merge_provenance(provenance, "prev_action", "unknown")

        act = fr.get("action")
        if isinstance(act, list) and act:
            prev_act = float(act[0])
        elif isinstance(act, (int, float)):
            prev_act = float(act)

        _merge_provenance(provenance, "position", "recorded")
        _merge_provenance(provenance, "velocity", "recorded")
        _merge_provenance(provenance, "target_position", "recorded" if "target_position" in fr else "unknown")
        _merge_provenance(provenance, "estop_tripped", "recorded" if "estop_tripped" in fr else "unknown")
        _merge_provenance(provenance, "sensor_valid", "recorded" if "sensor_valid" in fr else "unknown")

        ticks.append(
            TraceTick(
                step_index=int(fr.get("frame_index", idx)),
                obs_time_ms=round(obs_ms, 6),
                now_ms=round(now_ms, 6),
                position=pos,
                velocity=vel,
                target_position=float(fr.get("target_position", 0.5)),
                prev_action=pa,
                estop_tripped=_parse_bool(fr.get("estop_tripped"), False),
                sensor_valid=_parse_bool(fr.get("sensor_valid"), True),
            )
        )

    meta = export_incident_bundle(
        ticks=ticks,
        envelope=env,
        output_path=output_path,
        private_key_path=private_key_path,
        field_provenance=provenance,
    )
    ver = verify_incident_bundle(output_path)
    if not ver.verified:
        raise RuntimeError(f"Exported LeRobot bundle failed self-verification: {ver.reasons}")
    insufficient = sorted(k for k, v in provenance.items() if v != "recorded")
    return {
        **meta,
        "source_format": "lerobot_episode",
        "source_path": str(episode_json_path),
        "verified": ver.verified,
        "strict": strict,
        "field_provenance": provenance,
        "insufficient_evidence_fields": insufficient,
    }


def ingest_123d_to_oif(
    *,
    scene_json_path: Path,
    output_path: Path,
    envelope: OperatingEnvelopeContract | None = None,
    private_key_path: Path | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Convert a 123D ISO-8855 scene JSON export into a verified OIF-v1 bundle (.tar.gz)."""
    raw = json.loads(scene_json_path.read_text(encoding="utf-8"))
    frames = raw.get("frames", []) if isinstance(raw, dict) else raw
    if not isinstance(frames, list) or not frames:
        raise ValueError(f"No 123D scene frames found in {scene_json_path}")

    rig_digest = str(raw.get("sensor_rig_digest", "")) if isinstance(raw, dict) else ""
    env = envelope or OperatingEnvelopeContract(
        workcell_id=str(raw.get("scene_id", scene_json_path.stem)) if isinstance(raw, dict) else scene_json_path.stem,
        embodiment="av_corridor_1d",
        model_digest_sha256=rig_digest,
    )
    ticks: list[TraceTick] = []
    provenance: dict[str, str] = {}
    for idx, fr in enumerate(frames):
        ego_pose = fr.get("ego_pose", {})
        ego_vel = fr.get("ego_velocity", {})
        pos = float(ego_pose["x"] if isinstance(ego_pose, dict) and "x" in ego_pose else fr["ego_x_m"])
        vel = float(ego_vel["vx"] if isinstance(ego_vel, dict) and "vx" in ego_vel else fr["ego_vx_mps"])

        if "timestamp_us" in fr and fr["timestamp_us"] is not None:
            obs_ms = float(fr["timestamp_us"]) / 1000.0
            _merge_provenance(provenance, "obs_time_ms", "derived")
        elif "obs_time_ms" in fr and fr["obs_time_ms"] is not None:
            obs_ms = float(fr["obs_time_ms"])
            _merge_provenance(provenance, "obs_time_ms", "recorded")
        else:
            if strict:
                raise ValueError(f"123D frame {idx} missing timestamp_us/obs_time_ms in strict mode")
            obs_ms = 1000.0 + idx * (env.dt_s * 1000.0)
            _merge_provenance(provenance, "obs_time_ms", "unknown")

        if "now_ms" in fr and fr["now_ms"] is not None:
            now_ms = float(fr["now_ms"])
            _merge_provenance(provenance, "now_ms", "recorded")
        else:
            if strict:
                raise ValueError(f"123D frame {idx} missing now_ms in strict mode")
            now_ms = obs_ms + 10.0
            _merge_provenance(provenance, "now_ms", "unknown")

        if "prev_action" in fr and fr["prev_action"] is not None:
            pa = float(fr["prev_action"])
            _merge_provenance(provenance, "prev_action", "recorded")
        else:
            if strict:
                raise ValueError(f"123D frame {idx} missing prev_action in strict mode")
            pa = 0.0
            _merge_provenance(provenance, "prev_action", "unknown")

        _merge_provenance(provenance, "position", "recorded")
        _merge_provenance(provenance, "velocity", "recorded")
        _merge_provenance(provenance, "target_position", "recorded" if "target_x_m" in fr else "unknown")
        _merge_provenance(provenance, "estop_tripped", "recorded" if "estop_tripped" in fr else "unknown")
        _merge_provenance(provenance, "sensor_valid", "recorded" if "sensor_valid" in fr else "unknown")

        ticks.append(
            TraceTick(
                step_index=int(fr.get("step_index", idx)),
                obs_time_ms=round(obs_ms, 6),
                now_ms=round(now_ms, 6),
                position=pos,
                velocity=vel,
                target_position=float(fr.get("target_x_m", 1.0)),
                prev_action=pa,
                estop_tripped=_parse_bool(fr.get("estop_tripped"), False),
                sensor_valid=_parse_bool(fr.get("sensor_valid"), True),
            )
        )

    meta = export_incident_bundle(
        ticks=ticks,
        envelope=env,
        output_path=output_path,
        private_key_path=private_key_path,
        field_provenance=provenance,
    )
    ver = verify_incident_bundle(output_path)
    if not ver.verified:
        raise RuntimeError(f"Exported 123D bundle failed self-verification: {ver.reasons}")
    insufficient = sorted(k for k, v in provenance.items() if v != "recorded")
    return {
        **meta,
        "source_format": "123d_iso8855",
        "source_path": str(scene_json_path),
        "verified": ver.verified,
        "strict": strict,
        "field_provenance": provenance,
        "insufficient_evidence_fields": insufficient,
    }


def ingest_ros2_twist_to_oif(
    *,
    ndjson_path: Path,
    output_path: Path,
    envelope: OperatingEnvelopeContract | None = None,
    private_key_path: Path | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Convert ROS 2 nav_msgs/Odometry or geometry_msgs/Twist NDJSON logs into a verified OIF-v1 bundle."""
    env = envelope or OperatingEnvelopeContract(workcell_id=ndjson_path.stem, embodiment="ros2_mobile_base")
    ticks: list[TraceTick] = []
    provenance: dict[str, str] = {}
    for idx, line in enumerate(ndjson_path.read_text(encoding="utf-8").splitlines()):
        if not line.strip():
            continue
        rec = json.loads(line)
        msg = rec.get("msg", rec)
        pos = float(msg.get("pose", {}).get("position", {}).get("x", msg.get("position", 0.0)))
        vel = float(msg.get("twist", {}).get("linear", {}).get("x", msg.get("velocity", 0.0)))
        if "timestamp_ns" in rec and rec["timestamp_ns"] is not None:
            obs_ms = float(rec["timestamp_ns"]) / 1e6
            _merge_provenance(provenance, "obs_time_ms", "derived")
        elif "obs_time_ms" in msg:
            obs_ms = float(msg["obs_time_ms"])
            _merge_provenance(provenance, "obs_time_ms", "recorded")
        else:
            if strict:
                raise ValueError(f"ROS 2 line {idx} missing timestamp_ns in strict mode")
            obs_ms = 1000.0 + idx * (env.dt_s * 1000.0)
            _merge_provenance(provenance, "obs_time_ms", "unknown")

        if "now_ms" in rec and rec["now_ms"] is not None:
            now_ms = float(rec["now_ms"])
            _merge_provenance(provenance, "now_ms", "recorded")
        else:
            if strict:
                raise ValueError(f"ROS 2 line {idx} missing now_ms in strict mode")
            now_ms = obs_ms + 10.0
            _merge_provenance(provenance, "now_ms", "unknown")

        if "prev_action" in msg and msg["prev_action"] is not None:
            pa = float(msg["prev_action"])
            _merge_provenance(provenance, "prev_action", "recorded")
        else:
            if strict:
                raise ValueError(f"ROS 2 line {idx} missing prev_action in strict mode")
            pa = 0.0
            _merge_provenance(provenance, "prev_action", "unknown")

        _merge_provenance(provenance, "position", "recorded")
        _merge_provenance(provenance, "velocity", "recorded")
        _merge_provenance(provenance, "target_position", "recorded" if "target_position" in msg else "unknown")
        _merge_provenance(provenance, "estop_tripped", "recorded" if "estop_tripped" in msg else "unknown")
        _merge_provenance(provenance, "sensor_valid", "recorded" if "sensor_valid" in msg else "unknown")

        ticks.append(
            TraceTick(
                step_index=idx,
                obs_time_ms=round(obs_ms, 6),
                now_ms=round(now_ms, 6),
                position=pos,
                velocity=vel,
                target_position=float(msg.get("target_position", 0.5)),
                prev_action=pa,
                estop_tripped=_parse_bool(msg.get("estop_tripped"), False),
                sensor_valid=_parse_bool(msg.get("sensor_valid"), True),
            )
        )
    if not ticks:
        raise ValueError(f"No ROS 2 Twist/Odometry records found in {ndjson_path}")

    meta = export_incident_bundle(
        ticks=ticks,
        envelope=env,
        output_path=output_path,
        private_key_path=private_key_path,
        field_provenance=provenance,
    )
    ver = verify_incident_bundle(output_path)
    if not ver.verified:
        raise RuntimeError(f"Exported ROS 2 bundle failed self-verification: {ver.reasons}")
    insufficient = sorted(k for k, v in provenance.items() if v != "recorded")
    return {
        **meta,
        "source_format": "ros2_twist",
        "source_path": str(ndjson_path),
        "verified": ver.verified,
        "strict": strict,
        "field_provenance": provenance,
        "insufficient_evidence_fields": insufficient,
    }


def _read_opengigaflow_bin_ego(bin_path: Path, max_frames: int = 80) -> dict[str, Any]:
    """Pure-Python struct reader for OpenGigaflow/nuPlan .bin scenario files (zero deps, fail-closed)."""
    import struct

    cols_order = ("x", "y", "z", "h", "vx", "vy", "len", "wid", "hgt")
    with bin_path.open("rb") as f:
        hdr = f.read(16)
        if len(hdr) < 16:
            raise ValueError(f"Truncated OpenGigaflow .bin header in {bin_path}")
        num_agents, _num_roads, _num_traffic, _num_objects = struct.unpack("<iiii", hdr)
        if num_agents <= 0 or num_agents > 100_000:
            raise ValueError(f"Invalid agent count {num_agents} in OpenGigaflow .bin: {bin_path}")
        chosen = None
        for _ in range(num_agents):
            a_hdr = f.read(12)
            if len(a_hdr) < 12:
                raise ValueError(f"Truncated agent record in OpenGigaflow .bin: {bin_path}")
            agent_id, _agent_type, t_len = struct.unpack("<iii", a_hdr)
            if t_len < 0 or t_len > 1_000_000:
                raise ValueError(f"Invalid trajectory length {t_len} in OpenGigaflow .bin: {bin_path}")
            cols: dict[str, tuple[float, ...]] = {}
            for k in cols_order:
                buf = f.read(4 * t_len)
                if len(buf) < 4 * t_len:
                    raise ValueError(f"Truncated column {k!r} in OpenGigaflow .bin: {bin_path}")
                cols[k] = struct.unpack(f"<{t_len}f", buf) if t_len else ()
            v_buf = f.read(4 * t_len)
            if len(v_buf) < 4 * t_len:
                raise ValueError(f"Truncated valid mask in OpenGigaflow .bin: {bin_path}")
            valid = struct.unpack(f"<{t_len}i", v_buf) if t_len else ()
            r_hdr = f.read(4)
            if len(r_hdr) < 4:
                raise ValueError(f"Truncated route header in OpenGigaflow .bin: {bin_path}")
            (route_n,) = struct.unpack("<i", r_hdr)
            if route_n < 0 or route_n > 1_000_000:
                raise ValueError(f"Invalid route length {route_n} in OpenGigaflow .bin: {bin_path}")
            if route_n:
                if len(f.read(4 * route_n)) < 4 * route_n:
                    raise ValueError(f"Truncated route list in OpenGigaflow .bin: {bin_path}")
            tail = f.read(20)  # route_gt_len(i) + goal(3f) + mark_as_expert(i)
            if len(tail) < 20:
                raise ValueError(f"Truncated agent footer in OpenGigaflow .bin: {bin_path}")
            mark_as_expert = struct.unpack("<i", tail[16:20])[0]
            valid_count = sum(1 for v in valid if v)
            if chosen is None or (mark_as_expert and valid_count > 10):
                chosen = (agent_id, cols, valid, bool(mark_as_expert))
                if mark_as_expert and valid_count >= 20:
                    break

    if chosen is None:
        raise ValueError(f"No agents found in OpenGigaflow .bin file: {bin_path}")
    agent_id, cols, valid, is_expert = chosen
    dt_s = 0.1
    frames: list[dict[str, Any]] = []
    origin_x = None
    origin_y = None
    prev_v = None
    prev_h = None
    for idx in range(len(valid)):
        if not valid[idx]:
            continue
        x, y, h = float(cols["x"][idx]), float(cols["y"][idx]), float(cols["h"][idx])
        vx, vy = float(cols["vx"][idx]), float(cols["vy"][idx])
        if not all(math.isfinite(val) for val in (x, y, h, vx, vy)):
            raise ValueError(f"Non-finite state value at frame {idx} in {bin_path}")
        speed = math.hypot(vx, vy)
        if origin_x is None:
            origin_x, origin_y = x, y
        # Express in local scenario frame (origin at first valid ego pose)
        lx, ly = x - origin_x, y - origin_y
        accel = 0.0 if prev_v is None else max(-4.0, min(2.4, (speed - prev_v) / dt_s))
        if prev_h is None or speed < 0.2:
            steer = 0.0
        else:
            dh = math.atan2(math.sin(h - prev_h), math.cos(h - prev_h))
            steer = max(-0.5, min(0.5, math.atan(2.7 * (dh / dt_s) / max(speed, 0.5))))
        frames.append(
            {
                "step_index": len(frames),
                "timestamp": round(1.0 + len(frames) * dt_s, 6),
                "x": round(lx, 6),
                "y": round(ly, 6),
                "yaw": round(h, 6),
                "v": round(speed, 6),
                "raw_action": [round(accel, 6), round(steer, 6)],
            }
        )
        prev_v, prev_h = speed, h
        if len(frames) >= max_frames:
            break
    return {
        "map_name": bin_path.stem,
        "seed": agent_id,
        "episode_id": 1 if is_expert else 0,
        "dt_s": dt_s,
        "frames": frames,
    }


def ingest_opengigaflow_to_oif(
    *,
    replay_path: Path,
    output_path: Path,
    config: Any | None = None,
    private_key_path: Path | None = None,
    actions_out_path: Path | None = None,
    strict: bool = False,
    max_frames: int = 80,
) -> dict[str, Any]:
    """Convert an OpenGigaflow JSON, ``.replay.zlib``, or nuPlan ``.bin`` file into a 2D OIF-v1 bundle.

    Follows OpenGigaflow's ``eval_replay.py`` / ``render_obs_html.py`` / ``mirror_map_bin.py`` conventions:
    - ``dt_s = 0.1`` (nuPlan 10 Hz step) and longitudinal bounds ``[-4.05, 2.40] m/s^2`` by default.
    - Tracks ``collision``, ``offroad``, ``red_light``, ``stop_sign`` infractions and optional
      ``raw_action`` / ``clipped_action`` pairs for direct 2D ``diff-policy`` checkpoint gating.
    """
    import zlib

    from gpai.systems.bicycle_2d import (
        Bicycle2DConfig,
        Bicycle2DTraceTick,
        export_bicycle2d_incident_bundle,
    )

    if replay_path.suffix.lower() == ".bin":
        payload: Any = _read_opengigaflow_bin_ego(replay_path, max_frames=max_frames)
    else:
        raw_bytes = replay_path.read_bytes()
        if replay_path.suffix == ".zlib" or replay_path.name.endswith(".replay.zlib"):
            raw_bytes = zlib.decompress(raw_bytes)
        payload = json.loads(raw_bytes.decode("utf-8"))

    frames = payload.get("frames", payload) if isinstance(payload, dict) else payload
    if not isinstance(frames, list) or not frames:
        raise ValueError(f"No OpenGigaflow frames found in {replay_path}")

    dt_s = float(payload.get("dt_s", 0.1)) if isinstance(payload, dict) else 0.1
    xs = [float(fr["x"]) for fr in frames if "x" in fr]
    ys = [float(fr["y"]) for fr in frames if "y" in fr]
    vs = [float(fr.get("v", fr.get("speed", 0.0))) for fr in frames]
    cfg = config or Bicycle2DConfig(
        accel_low=-4.05,
        accel_high=2.40,
        dt_s=dt_s,
        x_max=max(25.0, max(xs) + 5.0) if xs else 25.0,
        y_min=min(-1.8, min(ys) - 2.0) if ys else -1.8,
        y_max=max(1.8, max(ys) + 2.0) if ys else 1.8,
        v_max=max(15.0, (max(vs) + 5.0) if vs else 15.0),
    )

    ticks: list[Bicycle2DTraceTick] = []
    action_rows: list[dict[str, Any]] = []
    provenance: dict[str, str] = {}
    infraction_counts: dict[str, int] = {"collision": 0, "offroad": 0, "red_light": 0, "stop_sign": 0}
    prev_accel = 0.0
    prev_steer = 0.0

    for idx, fr in enumerate(frames):
        if "x" not in fr or "y" not in fr:
            raise ValueError(f"OpenGigaflow frame {idx} missing required 2D coordinates (x, y)")
        x = float(fr["x"])
        y = float(fr["y"])
        yaw = float(fr.get("yaw", fr.get("heading", 0.0)))
        v = float(fr.get("v", fr.get("speed", 0.0)))

        if "timestamp_ms" in fr:
            obs_ms = float(fr["timestamp_ms"])
            _merge_provenance(provenance, "obs_time_ms", "recorded")
        elif "timestamp" in fr:
            obs_ms = float(fr["timestamp"]) * 1000.0
            _merge_provenance(provenance, "obs_time_ms", "recorded")
        else:
            if strict:
                raise ValueError(f"OpenGigaflow frame {idx} missing timestamp in strict mode")
            obs_ms = 1000.0 + idx * (dt_s * 1000.0)
            _merge_provenance(provenance, "obs_time_ms", "derived")

        now_ms = float(fr.get("now_ms", obs_ms + 10.0))
        _merge_provenance(provenance, "now_ms", "recorded" if "now_ms" in fr else "derived")
        _merge_provenance(provenance, "x", "recorded")
        _merge_provenance(provenance, "y", "recorded")
        _merge_provenance(provenance, "yaw", "recorded" if ("yaw" in fr or "heading" in fr) else "unknown")
        _merge_provenance(provenance, "v", "recorded" if ("v" in fr or "speed" in fr) else "unknown")

        raw_act = fr.get("raw_action") or fr.get("clipped_action")
        if isinstance(raw_act, list) and len(raw_act) >= 2:
            pa, ps = float(raw_act[0]), float(raw_act[1])
        else:
            pa = float(fr.get("proposed_accel", fr.get("accel", prev_accel)))
            ps = float(fr.get("proposed_steer", fr.get("steer", prev_steer)))
        action_rows.append({"step_index": idx, "proposed_accel": pa, "proposed_steer": ps})

        infr = fr.get("infractions", {})
        if isinstance(infr, dict):
            for k in infraction_counts:
                if infr.get(k):
                    infraction_counts[k] += 1

        ticks.append(
            Bicycle2DTraceTick(
                step_index=int(fr.get("step_index", idx)),
                obs_time_ms=round(obs_ms, 6),
                now_ms=round(now_ms, 6),
                x=x,
                y=y,
                yaw=yaw,
                v=v,
                prev_accel=prev_accel,
                prev_steer=prev_steer,
                estop_tripped=_parse_bool(fr.get("estop_tripped"), False),
            )
        )
        prev_accel, prev_steer = pa, ps

    meta = export_bicycle2d_incident_bundle(
        ticks=ticks,
        cfg=cfg,
        output_path=output_path,
        private_key_path=private_key_path,
    )
    ver = verify_incident_bundle(output_path)
    if not ver.verified:
        raise RuntimeError(f"Exported OpenGigaflow 2D bundle failed self-verification: {ver.reasons}")

    if actions_out_path is not None:
        actions_out_path.parent.mkdir(parents=True, exist_ok=True)
        actions_out_path.write_text(
            "\n".join(json.dumps(r) for r in action_rows) + "\n",
            encoding="utf-8",
        )

    insufficient = sorted(k for k, v in provenance.items() if v != "recorded")
    return {
        **meta,
        "source_format": "opengigaflow",
        "source_path": str(replay_path),
        "map_name": payload.get("map_name", "unknown") if isinstance(payload, dict) else "unknown",
        "seed": payload.get("seed", 0) if isinstance(payload, dict) else 0,
        "episode_id": payload.get("episode_id", 0) if isinstance(payload, dict) else 0,
        "infraction_counts": infraction_counts,
        "actions_out_path": str(actions_out_path) if actions_out_path is not None else None,
        "verified": ver.verified,
        "strict": strict,
        "field_provenance": provenance,
        "insufficient_evidence_fields": insufficient,
        "physical_execution_authorized": False,
    }


def ingest_raceline_csv_to_oif(
    *,
    csv_path: Path,
    output_path: Path,
    config: Any | None = None,
    private_key_path: Path | None = None,
    actions_out_path: Path | None = None,
    wheelbase_m: float = 0.33,
    max_rows: int = 80,
) -> dict[str, Any]:
    """Convert an F1TENTH / TUM Autonomous Motorsport raceline CSV into a signed 2D OIF-v1 bundle.

    Parses semicolon-delimited ``s_m; x_m; y_m; psi_rad; kappa_radpm; vx_mps; ax_mps2`` rows,
    deriving bicycle steering ``atan(L * kappa)`` and elapsed timestamps ``ds / vx``.
    """
    from gpai.systems.bicycle_2d import (
        Bicycle2DConfig,
        Bicycle2DTraceTick,
        export_bicycle2d_incident_bundle,
    )

    rows: list[tuple[float, float, float, float, float, float, float]] = []
    for raw_line in csv_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(";")]
        if len(parts) < 7:
            continue
        vals = tuple(float(parts[i]) for i in range(7))
        if not all(math.isfinite(v) for v in vals):
            raise ValueError(f"Non-finite raceline value in {csv_path}: {line!r}")
        rows.append(vals)  # type: ignore[arg-type]
        if len(rows) >= max_rows:
            break
    if not rows:
        raise ValueError(f"No raceline telemetry rows found in {csv_path}")

    xs = [r[1] for r in rows]
    ys = [r[2] for r in rows]
    vs = [r[5] for r in rows]
    axs = [r[6] for r in rows]
    accel_low = min(-4.0, min(axs) - 1.0)
    v_max = max(15.0, max(vs) + 5.0)
    lat_margin = max(5.0, 0.35 * max(vs))
    stop_margin = (v_max ** 2) / (2.0 * max(abs(accel_low), 1.0)) + 10.0
    cfg = config or Bicycle2DConfig(
        accel_low=accel_low,
        accel_high=max(4.0, max(axs) + 1.0),
        steer_low=-0.5,
        steer_high=0.5,
        x_max=max(25.0, max(xs) + stop_margin),
        y_min=min(ys) - lat_margin,
        y_max=max(ys) + lat_margin,
        v_max=v_max,
        wheelbase_m=wheelbase_m,
        dt_s=0.05,
    )

    ticks: list[Bicycle2DTraceTick] = []
    action_rows: list[dict[str, Any]] = []
    t_ms = 1000.0
    prev_s = rows[0][0]
    prev_accel = 0.0
    prev_steer = 0.0
    for idx, (s_m, x_m, y_m, psi_rad, kappa, vx, ax) in enumerate(rows):
        if idx > 0:
            ds = max(0.0, s_m - prev_s)
            dt_step = ds / max(abs(vx), 0.5)
            t_ms += dt_step * 1000.0
            prev_s = s_m
        steer = max(-0.49, min(0.49, math.atan(wheelbase_m * kappa)))
        accel = max(cfg.accel_low + 0.05, min(cfg.accel_high - 0.05, ax))
        ticks.append(
            Bicycle2DTraceTick(
                step_index=idx,
                obs_time_ms=round(t_ms, 6),
                now_ms=round(t_ms + 10.0, 6),
                x=round(x_m, 6),
                y=round(y_m, 6),
                yaw=round(psi_rad, 6),
                v=round(vx, 6),
                prev_accel=round(prev_accel, 6),
                prev_steer=round(prev_steer, 6),
            )
        )
        action_rows.append({"step_index": idx, "proposed_accel": round(accel, 6), "proposed_steer": round(steer, 6)})
        prev_accel, prev_steer = accel, steer

    meta = export_bicycle2d_incident_bundle(
        ticks=ticks,
        cfg=cfg,
        output_path=output_path,
        private_key_path=private_key_path,
    )
    ver = verify_incident_bundle(output_path)
    if not ver.verified:
        raise RuntimeError(f"Exported raceline 2D bundle failed self-verification: {ver.reasons}")
    if actions_out_path is not None:
        actions_out_path.parent.mkdir(parents=True, exist_ok=True)
        actions_out_path.write_text("\n".join(json.dumps(r) for r in action_rows) + "\n", encoding="utf-8")

    return {
        **meta,
        "source_format": "raceline_csv",
        "source_path": str(csv_path),
        "rows_ingested": len(ticks),
        "wheelbase_m": wheelbase_m,
        "max_speed_mps": round(max(vs), 4),
        "actions_out_path": str(actions_out_path) if actions_out_path is not None else None,
        "verified": ver.verified,
        "physical_execution_authorized": False,
    }


