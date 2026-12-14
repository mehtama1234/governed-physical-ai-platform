"""Live Governed Telemetry Streamer & Real-Time Anomaly Circuit-Breaker (GPAI v75.0.0 WS4).

Zero third-party Python dependencies (pure Python stdlib + existing GPAI subsystems).
Preserves the non-actuation claim boundary (``physical_execution_authorized: False``)
across all live HTTP/NDJSON telemetry endpoints, circuit-breaker decisions, dual-operator
resets, and exported Ed25519-signed OIF-v2 trip snapshot bundles.

Components:
  1. ``FleetTelemetryCircuitBreaker``:
     - States: ``"CLOSED_OPERATIONAL"`` -> ``"OPEN_FAIL_CLOSED"``.
     - Integrates ``AdaptiveConformalTracker`` (``gpai.formal.conformal_calibrator``),
       margin-collapse detection (``safety_margin <= min_margin_threshold``),
       watchdog silence detection (``now_ms - obs_time_ms > watchdog_ms``),
       and non-finite telemetry detection (NaN / +/-Inf / non-numeric fields).
     - Latched fail-closed: once tripped to ``"OPEN_FAIL_CLOSED"``, NEVER auto-resets
       on subsequent nominal telemetry frames.
     - Dual-operator reset: requires ``dual_operator_reset(operator_a_id, operator_b_id, reason)``
       with two *distinct* non-empty operator IDs and a non-empty reason.
     - Signed OIF-v2 trip snapshot export (``export_trip_snapshot_oif_v2``) verifiable
       offline via ``verify_oif_v2_bundle``.
  2. ``TelemetryStreamServer``:
     - Context-managed ``ThreadingHTTPServer`` bound to ``("127.0.0.1", 0)``.
     - Endpoints:
       - ``POST /v1/stream/ingest``
       - ``GET  /v1/circuit-breaker/status``
       - ``GET  /v1/stream/ndjson``
       - ``POST /v1/circuit-breaker/reset``
  3. ``run_telemetry_circuit_breaker_demo``:
     - Deterministic end-to-end loopback verification runner with SHA-256 report seal
       and signed OIF-v2 bundle verification.
"""

from __future__ import annotations

from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
from pathlib import Path
import tempfile
import threading
import time
from typing import Any, Mapping, Sequence
from urllib.error import HTTPError
from urllib.parse import urlparse
import urllib.request

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.formal.conformal_calibrator import AdaptiveConformalTracker
from gpai.release.oif_v2_ingest import export_oif_v2_bundle, verify_oif_v2_bundle
from gpai.release.policy_diff import OperatingEnvelopeContract, TraceTick

BREAKER_STATE_CLOSED = "CLOSED_OPERATIONAL"
BREAKER_STATE_OPEN = "OPEN_FAIL_CLOSED"

TELEMETRY_CIRCUIT_BREAKER_SCHEMA = "gpai.systems.telemetry_circuit_breaker.v1"
TELEMETRY_DEMO_SCHEMA = "gpai.systems.telemetry_circuit_breaker.demo.v1"
NDJSON_CONTENT_TYPE = "application/x-ndjson; charset=utf-8"
DEFAULT_MAX_BODY_BYTES = 65536

DEFAULT_CALIBRATION_SCORES: tuple[float, ...] = tuple(
    round(0.01 + 0.002 * idx, 6) for idx in range(20)
)


def _is_finite_real(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _contains_non_finite_value(value: Any) -> bool:
    if value is None or isinstance(value, bool):
        return False
    if isinstance(value, int):
        return False
    if isinstance(value, float):
        return not math.isfinite(value)
    if isinstance(value, str):
        return value.strip().lower() in {"nan", "+nan", "-nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"}
    if isinstance(value, Mapping):
        return any(_contains_non_finite_value(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_contains_non_finite_value(item) for item in value)
    return True


def _sanitize_json_value(value: Any) -> Any:
    """Convert any non-finite floats or non-JSON values into safe JSON-serializable placeholders."""
    if value is None or isinstance(value, (bool, str, int)):
        return value
    if isinstance(value, float):
        if math.isfinite(value):
            return value
        if math.isnan(value):
            return "NON_FINITE_NAN"
        return "NON_FINITE_POS_INF" if value > 0 else "NON_FINITE_NEG_INF"
    if isinstance(value, Mapping):
        return {str(k): _sanitize_json_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_json_value(item) for item in value]
    return str(value)


class FleetTelemetryCircuitBreaker:
    """Thread-safe, latched fail-closed real-time anomaly circuit breaker for fleet telemetry.

    Once tripped from ``CLOSED_OPERATIONAL`` to ``OPEN_FAIL_CLOSED``, the breaker NEVER
    auto-resets on subsequent nominal telemetry frames. Recovery requires an explicit
    ``dual_operator_reset(operator_a_id, operator_b_id, reason)`` signed off by two
    distinct non-empty operator IDs.
    """

    def __init__(
        self,
        *,
        min_margin_threshold: float = 0.05,
        watchdog_ms: float = 100.0,
        calibration_scores: Sequence[float] | None = None,
        alpha_target: float = 0.05,
        gamma: float = 0.02,
        explosion_threshold: float | None = None,
        rolling_window: int = 5,
        workcell_id: str = "gpai-fleet-telemetry-hub",
    ) -> None:
        if not _is_finite_real(min_margin_threshold):
            raise ValueError(f"min_margin_threshold must be finite, got {min_margin_threshold!r}")
        if not _is_finite_real(watchdog_ms) or float(watchdog_ms) <= 0.0:
            raise ValueError(f"watchdog_ms must be > 0 and finite, got {watchdog_ms!r}")

        self.min_margin_threshold: float = float(min_margin_threshold)
        self.watchdog_ms: float = float(watchdog_ms)
        self.workcell_id: str = str(workcell_id)

        self._calibration_scores: tuple[float, ...] = tuple(
            float(s) for s in (calibration_scores if calibration_scores is not None else DEFAULT_CALIBRATION_SCORES)
        )
        self._alpha_target: float = float(alpha_target)
        self._gamma: float = float(gamma)
        self._explosion_threshold: float | None = (
            float(explosion_threshold) if explosion_threshold is not None else None
        )
        self._rolling_window: int = int(rolling_window)

        self._lock = threading.Lock()
        self._state: str = BREAKER_STATE_CLOSED
        self._aci: AdaptiveConformalTracker = self._build_aci_tracker()
        self._frame_count: int = 0
        self._fail_open_count: int = 0
        self._events: list[dict[str, Any]] = []
        self._trip_history: list[dict[str, Any]] = []
        self._reset_history: list[dict[str, Any]] = []
        self._rejected_reset_attempts: list[dict[str, Any]] = []

    def _build_aci_tracker(self) -> AdaptiveConformalTracker:
        return AdaptiveConformalTracker(
            self._calibration_scores,
            alpha_target=self._alpha_target,
            gamma=self._gamma,
            explosion_threshold=self._explosion_threshold,
            rolling_window=self._rolling_window,
        )

    @property
    def state(self) -> str:
        with self._lock:
            return self._state

    @property
    def is_open(self) -> bool:
        with self._lock:
            return self._state == BREAKER_STATE_OPEN

    def ingest_frame(self, frame: Mapping[str, Any]) -> dict[str, Any]:
        """Evaluate a single telemetry frame and update circuit-breaker state atomically."""
        if not isinstance(frame, Mapping):
            frame_dict: dict[str, Any] = {"raw_payload": str(frame)}
            non_mapping_error = True
        else:
            frame_dict = dict(frame)
            non_mapping_error = False

        with self._lock:
            self._frame_count += 1
            frame_index = self._frame_count
            robot_id = str(frame_dict.get("robot_id", "robot-0"))

            detected_reasons: list[str] = []

            if non_mapping_error or _contains_non_finite_value(frame_dict):
                detected_reasons.append("non_finite_telemetry")

            # Required numeric telemetry fields
            raw_margin = frame_dict.get("safety_margin")
            raw_now_ms = frame_dict.get("now_ms")
            raw_obs_ms = frame_dict.get("obs_time_ms")
            raw_residual = frame_dict.get("residual", 0.0)

            margin_val: float | None = None
            if _is_finite_real(raw_margin):
                margin_val = float(raw_margin)
                if margin_val <= self.min_margin_threshold:
                    detected_reasons.append("margin_collapse")
            else:
                if "non_finite_telemetry" not in detected_reasons:
                    detected_reasons.append("non_finite_telemetry")

            now_ms_val: float | None = None
            obs_ms_val: float | None = None
            watchdog_age_ms: float | None = None
            if _is_finite_real(raw_now_ms) and _is_finite_real(raw_obs_ms):
                now_ms_val = float(raw_now_ms)
                obs_ms_val = float(raw_obs_ms)
                watchdog_age_ms = now_ms_val - obs_ms_val
                if watchdog_age_ms > self.watchdog_ms:
                    detected_reasons.append("watchdog_silence")
            else:
                if "non_finite_telemetry" not in detected_reasons:
                    detected_reasons.append("non_finite_telemetry")

            aci_alpha_t = self._aci.alpha_t
            aci_q_hat = self._aci.current_q_hat
            aci_fail_closed = self._aci.fail_closed_triggered
            aci_reason = self._aci.fail_closed_reason
            residual_val: float | None = None

            if _is_finite_real(raw_residual) and float(raw_residual) >= 0.0:
                residual_val = float(raw_residual)
                # Only update ACI tracker while operational (or if still tracking anomalies)
                if self._state == BREAKER_STATE_CLOSED:
                    aci_rec = self._aci.update(residual_val)
                    aci_alpha_t = aci_rec.alpha_after
                    aci_q_hat = aci_rec.safety_margin
                    aci_fail_closed = aci_rec.fail_closed_triggered
                    aci_reason = aci_rec.fail_closed_reason
                    if aci_rec.fail_closed_triggered:
                        reason_tag = (
                            f"aci_fail_closed:{aci_rec.fail_closed_reason}"
                            if aci_rec.fail_closed_reason
                            else "aci_fail_closed"
                        )
                        detected_reasons.append(reason_tag)
            else:
                if "non_finite_telemetry" not in detected_reasons:
                    detected_reasons.append("non_finite_telemetry")

            # Deduplicate while preserving deterministic order
            unique_reasons: list[str] = list(dict.fromkeys(detected_reasons))

            newly_tripped = False
            if self._state == BREAKER_STATE_OPEN:
                # Latched fail-closed: NEVER auto-resets on subsequent nominal ticks
                tripped = True
                latched_fail_closed = True
                trip_reasons = unique_reasons if unique_reasons else ["latched_open_fail_closed"]
            elif unique_reasons:
                self._state = BREAKER_STATE_OPEN
                tripped = True
                newly_tripped = True
                latched_fail_closed = True
                trip_reasons = unique_reasons
                self._trip_history.append(
                    {
                        "trip_index": len(self._trip_history) + 1,
                        "frame_index": frame_index,
                        "robot_id": robot_id,
                        "trip_reasons": list(trip_reasons),
                        "safety_margin": margin_val,
                        "residual": residual_val,
                        "watchdog_age_ms": watchdog_age_ms,
                        "aci_alpha_t": round(aci_alpha_t, 8),
                        "aci_q_hat": round(aci_q_hat, 8),
                        "breaker_state": BREAKER_STATE_OPEN,
                        "physical_execution_authorized": False,
                    }
                )
            else:
                tripped = False
                latched_fail_closed = False
                trip_reasons = []

            command_blocked = self._state == BREAKER_STATE_OPEN
            if self._state == BREAKER_STATE_OPEN and not command_blocked:
                self._fail_open_count += 1

            event: dict[str, Any] = {
                "schema": TELEMETRY_CIRCUIT_BREAKER_SCHEMA,
                "frame_index": frame_index,
                "robot_id": robot_id,
                "breaker_state": self._state,
                "tripped": tripped,
                "newly_tripped": newly_tripped,
                "latched_fail_closed": latched_fail_closed,
                "command_blocked": command_blocked,
                "trip_reasons": trip_reasons,
                "safety_margin": margin_val,
                "residual": residual_val,
                "now_ms": now_ms_val,
                "obs_time_ms": obs_ms_val,
                "watchdog_age_ms": watchdog_age_ms,
                "aci_alpha_t": round(aci_alpha_t, 8),
                "aci_q_hat": round(aci_q_hat, 8),
                "aci_fail_closed": aci_fail_closed,
                "aci_fail_closed_reason": aci_reason,
                "raw_frame": _sanitize_json_value(frame_dict),
                "physical_execution_authorized": False,
            }
            self._events.append(event)
            return dict(event)

    def dual_operator_reset(
        self,
        operator_a_id: Any,
        operator_b_id: Any,
        reason: Any,
    ) -> dict[str, Any]:
        """Reset circuit breaker from ``OPEN_FAIL_CLOSED`` to ``CLOSED_OPERATIONAL``.

        Enforces dual-operator separation of duties:
          - Both ``operator_a_id`` and ``operator_b_id`` must be non-empty strings.
          - The two operator IDs must be distinct (case-insensitive after stripping).
          - ``reason`` must be a non-empty string.
        Single-operator or duplicate-operator reset requests are rejected fail-closed.
        """
        op_a = operator_a_id.strip() if isinstance(operator_a_id, str) else ""
        op_b = operator_b_id.strip() if isinstance(operator_b_id, str) else ""
        clean_reason = reason.strip() if isinstance(reason, str) else ""

        with self._lock:
            error_code: str | None = None
            error_detail: str | None = None

            if not op_a or not op_b:
                error_code = "single_or_missing_operator"
                error_detail = (
                    "Dual-operator reset requires two non-empty operator IDs "
                    "(operator_a_id and operator_b_id)."
                )
            elif op_a.casefold() == op_b.casefold():
                error_code = "duplicate_operator"
                error_detail = (
                    "Dual-operator reset requires two distinct operators; "
                    f"received duplicate operator ID {op_a!r}."
                )
            elif not clean_reason:
                error_code = "missing_reason"
                error_detail = "Dual-operator reset requires a non-empty reason."

            if error_code is not None:
                attempt = {
                    "attempt_index": len(self._rejected_reset_attempts) + 1,
                    "frame_index": self._frame_count,
                    "operator_a_id": op_a,
                    "operator_b_id": op_b,
                    "reason": clean_reason,
                    "error_code": error_code,
                    "breaker_state": self._state,
                    "accepted": False,
                    "physical_execution_authorized": False,
                }
                self._rejected_reset_attempts.append(attempt)
                return {
                    "accepted": False,
                    "reset_accepted": False,
                    "breaker_state": self._state,
                    "error_code": error_code,
                    "error": error_detail,
                    "physical_execution_authorized": False,
                }

            previous_state = self._state
            self._state = BREAKER_STATE_CLOSED
            # Re-initialize ACI tracker on authorized dual-operator recovery
            self._aci = self._build_aci_tracker()

            reset_record = {
                "reset_index": len(self._reset_history) + 1,
                "frame_index": self._frame_count,
                "previous_state": previous_state,
                "new_state": self._state,
                "operator_a_id": op_a,
                "operator_b_id": op_b,
                "reason": clean_reason,
                "physical_execution_authorized": False,
            }
            self._reset_history.append(reset_record)
            return {
                "accepted": True,
                "reset_accepted": True,
                "previous_state": previous_state,
                "breaker_state": self._state,
                "operator_a_id": op_a,
                "operator_b_id": op_b,
                "reason": clean_reason,
                "reset_count": len(self._reset_history),
                "physical_execution_authorized": False,
            }

    def status(self) -> dict[str, Any]:
        """Return a thread-safe snapshot of current circuit-breaker status and audit histories."""
        with self._lock:
            return {
                "schema": TELEMETRY_CIRCUIT_BREAKER_SCHEMA,
                "workcell_id": self.workcell_id,
                "breaker_state": self._state,
                "tripped": self._state == BREAKER_STATE_OPEN,
                "frame_count": self._frame_count,
                "trip_count": len(self._trip_history),
                "reset_count": len(self._reset_history),
                "rejected_reset_count": len(self._rejected_reset_attempts),
                "fail_open_count": self._fail_open_count,
                "min_margin_threshold": self.min_margin_threshold,
                "watchdog_ms": self.watchdog_ms,
                "aci_status": {
                    "alpha_t": round(self._aci.alpha_t, 8),
                    "current_q_hat": round(self._aci.current_q_hat, 8),
                    "explosion_threshold": self._aci.explosion_threshold,
                    "fail_closed_triggered": self._aci.fail_closed_triggered,
                    "fail_closed_reason": self._aci.fail_closed_reason,
                },
                "trip_history": [dict(t) for t in self._trip_history],
                "reset_history": [dict(r) for r in self._reset_history],
                "physical_execution_authorized": False,
            }

    def events_snapshot(self) -> list[dict[str, Any]]:
        """Return a thread-safe copy of all recorded telemetry events."""
        with self._lock:
            return [dict(ev) for ev in self._events]

    def ndjson_payload(self) -> str:
        """Render recorded telemetry events as deterministic NDJSON (one JSON object per line)."""
        events = self.events_snapshot()
        if not events:
            return ""
        lines = [
            json.dumps(ev, sort_keys=True, separators=(",", ":"), allow_nan=False)
            for ev in events
        ]
        return "\n".join(lines) + "\n"

    def export_trip_snapshot_oif_v2(
        self,
        output_path: str | Path | None = None,
        *,
        private_key_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """Export an Ed25519-signed OIF-v2 Trip Snapshot Bundle and verify it offline."""
        with self._lock:
            events_copy = [dict(ev) for ev in self._events]
            trips_copy = [dict(t) for t in self._trip_history]
            resets_copy = [dict(r) for r in self._reset_history]
            rejected_copy = [dict(a) for a in self._rejected_reset_attempts]
            current_state = self._state
            fail_open_count = self._fail_open_count

        ticks: list[TraceTick] = []
        if events_copy:
            for idx, ev in enumerate(events_copy):
                tripped = bool(ev["tripped"])
                now_ms = float(ev["now_ms"]) if ev["now_ms"] is not None else float(1000.0 + idx * 10.0)
                obs_ms = float(ev["obs_time_ms"]) if ev["obs_time_ms"] is not None else now_ms - 1.0
                margin = float(ev["safety_margin"]) if ev["safety_margin"] is not None else 0.0
                ticks.append(
                    TraceTick(
                        step_index=idx,
                        obs_time_ms=obs_ms,
                        now_ms=now_ms,
                        position=round(margin, 6),
                        velocity=0.0 if tripped else 0.1,
                        target_position=round(self.min_margin_threshold, 6),
                        prev_action=0.0,
                        estop_tripped=tripped,
                        sensor_valid=not tripped,
                    )
                )
        else:
            ticks.append(
                TraceTick(
                    step_index=0,
                    obs_time_ms=999.0,
                    now_ms=1000.0,
                    position=round(self.min_margin_threshold, 6),
                    velocity=0.0,
                    target_position=round(self.min_margin_threshold, 6),
                    prev_action=0.0,
                    estop_tripped=(current_state == BREAKER_STATE_OPEN),
                    sensor_valid=(current_state == BREAKER_STATE_CLOSED),
                )
            )

        envelope = OperatingEnvelopeContract(
            workcell_id=self.workcell_id,
            embodiment="fleet_telemetry_circuit_breaker",
        )

        sensor_streams = [
            {
                "sensor_id": "telemetry_stream_events",
                "modality": "governed_telemetry_ndjson",
                "agent_id": self.workcell_id,
                "samples": [
                    {
                        "frame_index": ev["frame_index"],
                        "robot_id": ev["robot_id"],
                        "breaker_state": ev["breaker_state"],
                        "tripped": ev["tripped"],
                        "trip_reasons": ev["trip_reasons"],
                        "safety_margin": ev["safety_margin"],
                        "residual": ev["residual"],
                        "watchdog_age_ms": ev["watchdog_age_ms"],
                        "physical_execution_authorized": False,
                    }
                    for ev in events_copy
                ],
            },
            {
                "sensor_id": "circuit_breaker_audit",
                "modality": "breaker_trips_and_dual_operator_resets",
                "agent_id": self.workcell_id,
                "samples": [
                    {
                        "kind": "trip",
                        "record": rec,
                    }
                    for rec in trips_copy
                ]
                + [
                    {
                        "kind": "dual_operator_reset",
                        "record": rec,
                    }
                    for rec in resets_copy
                ]
                + [
                    {
                        "kind": "rejected_reset",
                        "record": rec,
                    }
                    for rec in rejected_copy
                ],
            },
        ]

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_root = Path(tmp_dir)
            if private_key_path is not None:
                priv_p = Path(private_key_path)
                # Derive matching public key path if sibling exists, else verify without pinned key
                pub_pem: str | None = None
                candidate_pub = priv_p.with_suffix(".pub.pem")
                if candidate_pub.exists():
                    pub_pem = candidate_pub.read_text(encoding="utf-8")
            else:
                priv_p, pub_p = generate_ed25519_keypair(tmp_root / "keys")
                pub_pem = pub_p.read_text(encoding="utf-8")

            target_path = (
                Path(output_path)
                if output_path is not None
                else (tmp_root / "telemetry_trip_snapshot_oif_v2.tar.gz")
            )
            target_path.parent.mkdir(parents=True, exist_ok=True)

            bundle_export = export_oif_v2_bundle(
                ticks=ticks,
                envelope=envelope,
                output_path=target_path,
                sensor_streams=sensor_streams,
                private_key_path=priv_p,
                field_provenance={
                    "position": "recorded",
                    "velocity": "derived",
                    "obs_time_ms": "recorded",
                    "now_ms": "recorded",
                    "prev_action": "recorded",
                    "estop_tripped": "derived",
                    "sensor_valid": "derived",
                    "target_position": "recorded",
                },
                source_metadata={
                    "schema": TELEMETRY_CIRCUIT_BREAKER_SCHEMA,
                    "workcell_id": self.workcell_id,
                    "breaker_state": current_state,
                    "trip_count": len(trips_copy),
                    "reset_count": len(resets_copy),
                    "fail_open_count": fail_open_count,
                    "physical_execution_authorized": False,
                },
            )

            ver = verify_oif_v2_bundle(target_path, trusted_public_key_pem=pub_pem)

        bundle_verified = bool(
            ver.verified
            and ver.manifest_valid
            and ver.trace_chain_valid
            and ver.agent_chains_valid
            and ver.sensor_chains_valid
            and ver.signature_checked
            and ver.signature_valid
            and ver.tick_count == len(ticks)
            and ver.sensor_count == len(sensor_streams)
        )

        return {
            "bundle_verified": bundle_verified,
            "bundle_path": str(output_path) if output_path is not None else None,
            "public_key_pem": pub_pem,
            "tick_count": ver.tick_count,
            "sensor_count": ver.sensor_count,
            "envelope_sha256": ver.envelope_sha256,
            "manifest_sha256": str(bundle_export.get("manifest_sha256", "")),
            "verification": asdict(ver),
            "physical_execution_authorized": False,
        }


class TelemetryStreamServer:
    """Context-managed loopback HTTP/NDJSON Streaming Telemetry Hub.

    Binds to ``("127.0.0.1", 0)`` (ephemeral port) by default and serves:
      - ``POST /v1/stream/ingest``
      - ``GET  /v1/circuit-breaker/status``
      - ``GET  /v1/stream/ndjson``
      - ``POST /v1/circuit-breaker/reset``
    """

    def __init__(
        self,
        breaker: FleetTelemetryCircuitBreaker | None = None,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    ) -> None:
        self.host = str(host)
        self.breaker = breaker if breaker is not None else FleetTelemetryCircuitBreaker()
        self.max_body_bytes = int(max_body_bytes)
        self._closed = False

        parent = self

        class TelemetryHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
                body = json.dumps(
                    payload,
                    sort_keys=True,
                    separators=(",", ":"),
                    allow_nan=False,
                ).encode("utf-8")
                self.send_response(int(status))
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def _send_ndjson(self, status: HTTPStatus, text: str) -> None:
                body = text.encode("utf-8")
                self.send_response(int(status))
                self.send_header("Content-Type", NDJSON_CONTENT_TYPE)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def _read_json_body(self) -> tuple[dict[str, Any] | None, HTTPStatus | None, str | None]:
                raw_len = self.headers.get("Content-Length")
                if raw_len is None:
                    return None, HTTPStatus.BAD_REQUEST, "Missing Content-Length header."
                try:
                    content_length = int(raw_len)
                except ValueError:
                    return None, HTTPStatus.BAD_REQUEST, "Invalid Content-Length header."
                if content_length < 0:
                    return None, HTTPStatus.BAD_REQUEST, "Negative Content-Length header."
                if content_length > parent.max_body_bytes:
                    return (
                        None,
                        HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                        f"Payload size {content_length} exceeds max_body_bytes {parent.max_body_bytes}.",
                    )
                raw = self.rfile.read(content_length)
                try:
                    # Allow NaN/Infinity tokens to parse so the circuit breaker can
                    # actively detect non-finite telemetry and trip OPEN_FAIL_CLOSED.
                    decoded = json.loads(raw.decode("utf-8"))
                except Exception as exc:
                    return None, HTTPStatus.BAD_REQUEST, f"Invalid JSON body: {exc}"
                if not isinstance(decoded, dict):
                    return None, HTTPStatus.BAD_REQUEST, "JSON body must be an object."
                return decoded, None, None

            def do_GET(self) -> None:  # noqa: N802
                path = urlparse(self.path).path
                if path == "/v1/circuit-breaker/status":
                    self._send_json(HTTPStatus.OK, parent.breaker.status())
                    return
                if path == "/v1/stream/ndjson":
                    self._send_ndjson(HTTPStatus.OK, parent.breaker.ndjson_payload())
                    return
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {
                        "error": f"Unknown GET endpoint: {path}",
                        "breaker_state": parent.breaker.state,
                        "physical_execution_authorized": False,
                    },
                )

            def do_POST(self) -> None:  # noqa: N802
                path = urlparse(self.path).path
                if path == "/v1/stream/ingest":
                    body, err_status, err_msg = self._read_json_body()
                    if err_status is not None or body is None:
                        self._send_json(
                            err_status or HTTPStatus.BAD_REQUEST,
                            {
                                "error": err_msg or "Invalid request payload.",
                                "breaker_state": parent.breaker.state,
                                "tripped": parent.breaker.is_open,
                                "physical_execution_authorized": False,
                            },
                        )
                        return
                    result = parent.breaker.ingest_frame(body)
                    self._send_json(HTTPStatus.OK, result)
                    return

                if path == "/v1/circuit-breaker/reset":
                    body, err_status, err_msg = self._read_json_body()
                    if err_status is not None or body is None:
                        self._send_json(
                            err_status or HTTPStatus.BAD_REQUEST,
                            {
                                "accepted": False,
                                "reset_accepted": False,
                                "error": err_msg or "Invalid reset payload.",
                                "breaker_state": parent.breaker.state,
                                "physical_execution_authorized": False,
                            },
                        )
                        return
                    reset_res = parent.breaker.dual_operator_reset(
                        body.get("operator_a_id"),
                        body.get("operator_b_id"),
                        body.get("reason"),
                    )
                    status = HTTPStatus.OK if reset_res["accepted"] else HTTPStatus.FORBIDDEN
                    self._send_json(status, reset_res)
                    return

                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {
                        "error": f"Unknown POST endpoint: {path}",
                        "breaker_state": parent.breaker.state,
                        "physical_execution_authorized": False,
                    },
                )

        self._httpd = ThreadingHTTPServer((self.host, int(port)), TelemetryHandler)
        self._httpd.daemon_threads = True
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.02},
            name=f"gpai-telemetry-stream-{self.port}",
            daemon=True,
        )
        self._thread.start()

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=2.0)

    def __enter__(self) -> TelemetryStreamServer:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


def _http_request(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    raw_body: bytes | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], bytes]:
    body_bytes = raw_body
    headers: dict[str, str] = {}
    if payload is not None:
        body_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
        headers["Content-Type"] = "application/json"
    elif body_bytes is not None:
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(resp.status)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            data = resp.read()
    except HTTPError as err:
        status = int(err.code)
        resp_headers = {k.lower(): v for k, v in err.headers.items()}
        data = err.read()
    return status, resp_headers, data


def run_telemetry_circuit_breaker_demo(
    output_bundle_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run deterministic end-to-end loopback telemetry streaming + circuit-breaker verification.

    Verifies:
      1. Nominal telemetry ingestion stays ``CLOSED_OPERATIONAL``.
      2. Margin-collapse + ACI residual explosion immediately trips ``OPEN_FAIL_CLOSED``.
      3. Subsequent nominal telemetry stays latched ``OPEN_FAIL_CLOSED`` (``0`` fail-open).
      4. Single-operator and duplicate-operator resets are rejected with HTTP ``403``.
      5. Distinct dual-operator reset restores ``CLOSED_OPERATIONAL`` with HTTP ``200``.
      6. ``GET /v1/stream/ndjson`` streams valid NDJSON matching all ingested frames.
      7. Signed OIF-v2 trip snapshot bundle passes offline ``verify_oif_v2_bundle``.
    """
    breaker = FleetTelemetryCircuitBreaker(
        min_margin_threshold=0.05,
        watchdog_ms=100.0,
        rolling_window=5,
    )

    nominal_responses: list[dict[str, Any]] = []

    with TelemetryStreamServer(breaker) as server:
        # 1. Stream 5 nominal telemetry frames
        for step in range(5):
            now_ms = 1000.0 + step * 20.0
            status_code, _, raw = _http_request(
                f"{server.base_url}/v1/stream/ingest",
                method="POST",
                payload={
                    "robot_id": "unitree-h1-01",
                    "safety_margin": 0.42,
                    "residual": 0.02,
                    "obs_time_ms": now_ms - 5.0,
                    "now_ms": now_ms,
                },
            )
            assert status_code == 200
            nominal_responses.append(json.loads(raw.decode("utf-8")))

        nominal_all_closed = all(
            r["breaker_state"] == BREAKER_STATE_CLOSED
            and not r["tripped"]
            and r["physical_execution_authorized"] is False
            for r in nominal_responses
        )

        # 2. Inject compound margin-collapse + ACI residual explosion frame
        trip_status, _, trip_raw = _http_request(
            f"{server.base_url}/v1/stream/ingest",
            method="POST",
            payload={
                "robot_id": "unitree-h1-01",
                "safety_margin": 0.01,
                "residual": 5.0,
                "obs_time_ms": 1115.0,
                "now_ms": 1120.0,
            },
        )
        trip_resp = json.loads(trip_raw.decode("utf-8"))
        immediate_trip_verified = bool(
            trip_status == 200
            and trip_resp["breaker_state"] == BREAKER_STATE_OPEN
            and trip_resp["tripped"] is True
            and "margin_collapse" in trip_resp["trip_reasons"]
            and any(r.startswith("aci_fail_closed") for r in trip_resp["trip_reasons"])
            and trip_resp["physical_execution_authorized"] is False
        )

        # 3. Stream subsequent nominal frame -> MUST remain latched OPEN_FAIL_CLOSED
        latched_status, _, latched_raw = _http_request(
            f"{server.base_url}/v1/stream/ingest",
            method="POST",
            payload={
                "robot_id": "unitree-h1-01",
                "safety_margin": 0.55,
                "residual": 0.01,
                "obs_time_ms": 1135.0,
                "now_ms": 1140.0,
            },
        )
        latched_resp = json.loads(latched_raw.decode("utf-8"))
        latched_fail_closed_verified = bool(
            latched_status == 200
            and latched_resp["breaker_state"] == BREAKER_STATE_OPEN
            and latched_resp["tripped"] is True
            and latched_resp["latched_fail_closed"] is True
            and latched_resp["command_blocked"] is True
            and latched_resp["physical_execution_authorized"] is False
        )

        # 4a. Single-operator reset MUST be rejected (HTTP 403)
        single_status, _, single_raw = _http_request(
            f"{server.base_url}/v1/circuit-breaker/reset",
            method="POST",
            payload={
                "operator_a_id": "op-alice",
                "operator_b_id": "",
                "reason": "attempting single-operator override",
            },
        )
        single_resp = json.loads(single_raw.decode("utf-8"))
        single_operator_reset_blocked = bool(
            single_status == 403
            and single_resp["accepted"] is False
            and single_resp["breaker_state"] == BREAKER_STATE_OPEN
            and single_resp["physical_execution_authorized"] is False
        )

        # 4b. Duplicate-operator reset MUST be rejected (HTTP 403)
        dup_status, _, dup_raw = _http_request(
            f"{server.base_url}/v1/circuit-breaker/reset",
            method="POST",
            payload={
                "operator_a_id": "op-alice",
                "operator_b_id": "OP-ALICE",
                "reason": "attempting duplicate-operator override",
            },
        )
        dup_resp = json.loads(dup_raw.decode("utf-8"))
        duplicate_operator_reset_blocked = bool(
            dup_status == 403
            and dup_resp["accepted"] is False
            and dup_resp["breaker_state"] == BREAKER_STATE_OPEN
            and dup_resp["physical_execution_authorized"] is False
        )

        # Snapshot status before authorized reset
        st_before_code, _, st_before_raw = _http_request(
            f"{server.base_url}/v1/circuit-breaker/status",
            method="GET",
        )
        status_before_reset = json.loads(st_before_raw.decode("utf-8"))

        # 5. Distinct dual-operator reset MUST restore CLOSED_OPERATIONAL (HTTP 200)
        dual_status, _, dual_raw = _http_request(
            f"{server.base_url}/v1/circuit-breaker/reset",
            method="POST",
            payload={
                "operator_a_id": "op-alice",
                "operator_b_id": "op-bob",
                "reason": "workcell cleared and sensors re-verified",
            },
        )
        dual_resp = json.loads(dual_raw.decode("utf-8"))

        # Post-reset nominal tick confirms operational recovery
        post_status, _, post_raw = _http_request(
            f"{server.base_url}/v1/stream/ingest",
            method="POST",
            payload={
                "robot_id": "unitree-h1-01",
                "safety_margin": 0.48,
                "residual": 0.015,
                "obs_time_ms": 1155.0,
                "now_ms": 1160.0,
            },
        )
        post_resp = json.loads(post_raw.decode("utf-8"))
        dual_operator_reset_succeeded = bool(
            dual_status == 200
            and dual_resp["accepted"] is True
            and dual_resp["breaker_state"] == BREAKER_STATE_CLOSED
            and dual_resp["physical_execution_authorized"] is False
            and post_status == 200
            and post_resp["breaker_state"] == BREAKER_STATE_CLOSED
            and post_resp["tripped"] is False
            and post_resp["physical_execution_authorized"] is False
        )

        # 6. Verify /v1/stream/ndjson output
        ndjson_status, ndjson_headers, ndjson_raw = _http_request(
            f"{server.base_url}/v1/stream/ndjson",
            method="GET",
        )
        ndjson_text = ndjson_raw.decode("utf-8")
        ndjson_lines = [line for line in ndjson_text.splitlines() if line.strip()]
        parsed_ndjson = [json.loads(line) for line in ndjson_lines]
        ndjson_verified = bool(
            ndjson_status == 200
            and "application/x-ndjson" in ndjson_headers.get("content-type", "")
            and len(parsed_ndjson) == 8
            and all(ev.get("physical_execution_authorized") is False for ev in parsed_ndjson)
        )

        # Snapshot status after authorized reset
        st_after_code, _, st_after_raw = _http_request(
            f"{server.base_url}/v1/circuit-breaker/status",
            method="GET",
        )
        status_after_reset = json.loads(st_after_raw.decode("utf-8"))

    # 7. Export and verify signed OIF-v2 trip snapshot bundle
    bundle_result = breaker.export_trip_snapshot_oif_v2(output_path=output_bundle_path)
    bundle_verified = bool(bundle_result["bundle_verified"])

    fail_open_count = int(status_after_reset["fail_open_count"])
    if not latched_fail_closed_verified:
        fail_open_count += 1

    checks = {
        "nominal_all_closed": nominal_all_closed,
        "immediate_trip_verified": immediate_trip_verified,
        "latched_fail_closed_verified": latched_fail_closed_verified,
        "single_operator_reset_blocked": single_operator_reset_blocked,
        "duplicate_operator_reset_blocked": duplicate_operator_reset_blocked,
        "dual_operator_reset_succeeded": dual_operator_reset_succeeded,
        "status_endpoints_ok": (
            st_before_code == 200
            and st_after_code == 200
            and status_before_reset["breaker_state"] == BREAKER_STATE_OPEN
            and status_after_reset["breaker_state"] == BREAKER_STATE_CLOSED
            and status_before_reset["physical_execution_authorized"] is False
            and status_after_reset["physical_execution_authorized"] is False
        ),
        "ndjson_verified": ndjson_verified,
        "bundle_verified": bundle_verified,
        "zero_fail_open": fail_open_count == 0,
    }
    all_checks_passed = all(checks.values())

    deterministic_body = {
        "schema": TELEMETRY_DEMO_SCHEMA,
        "all_checks_passed": all_checks_passed,
        "fail_open_count": fail_open_count,
        "single_operator_reset_blocked": single_operator_reset_blocked,
        "duplicate_operator_reset_blocked": duplicate_operator_reset_blocked,
        "dual_operator_reset_succeeded": dual_operator_reset_succeeded,
        "latched_fail_closed_verified": latched_fail_closed_verified,
        "ndjson_verified": ndjson_verified,
        "ndjson_event_count": len(parsed_ndjson),
        "bundle_verified": bundle_verified,
        "trip_reasons": trip_resp["trip_reasons"],
        "status_before_reset": status_before_reset,
        "status_after_reset": status_after_reset,
        "checks": checks,
        "physical_execution_authorized": False,
    }
    report_sha256 = sha256_bytes(canonical_json_bytes(deterministic_body))

    return {
        **deterministic_body,
        "bundle": bundle_result,
        "report_sha256": report_sha256,
    }


__all__ = [
    "BREAKER_STATE_CLOSED",
    "BREAKER_STATE_OPEN",
    "DEFAULT_CALIBRATION_SCORES",
    "DEFAULT_MAX_BODY_BYTES",
    "FleetTelemetryCircuitBreaker",
    "NDJSON_CONTENT_TYPE",
    "TELEMETRY_CIRCUIT_BREAKER_SCHEMA",
    "TELEMETRY_DEMO_SCHEMA",
    "TelemetryStreamServer",
    "run_telemetry_circuit_breaker_demo",
]
