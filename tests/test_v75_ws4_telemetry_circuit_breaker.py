"""Tests for GPAI v75.0.0 WS4: Live Governed Telemetry Streamer & Real-Time Anomaly Circuit-Breaker."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
import urllib.request

import pytest

from gpai.release.oif_v2_ingest import verify_oif_v2_bundle
from gpai.systems.telemetry_circuit_breaker import (
    BREAKER_STATE_CLOSED,
    BREAKER_STATE_OPEN,
    FleetTelemetryCircuitBreaker,
    TelemetryStreamServer,
    run_telemetry_circuit_breaker_demo,
)


def _http_call(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    raw_body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    body = raw_body
    headers: dict[str, str] = {}
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    elif body is not None:
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return int(resp.status), {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except HTTPError as err:
        return int(err.code), {k.lower(): v for k, v in err.headers.items()}, err.read()


def _nominal_frame(step: int = 0) -> dict[str, Any]:
    now_ms = 2000.0 + step * 20.0
    return {
        "robot_id": "g1-fleet-07",
        "safety_margin": 0.45,
        "residual": 0.02,
        "obs_time_ms": now_ms - 5.0,
        "now_ms": now_ms,
    }


def test_nominal_ingest_stays_closed_operational() -> None:
    breaker = FleetTelemetryCircuitBreaker(min_margin_threshold=0.05, watchdog_ms=100.0)
    for step in range(5):
        res = breaker.ingest_frame(_nominal_frame(step))
        assert res["breaker_state"] == BREAKER_STATE_CLOSED
        assert res["tripped"] is False
        assert res["trip_reasons"] == []
        assert res["command_blocked"] is False
        assert res["physical_execution_authorized"] is False

    st = breaker.status()
    assert st["breaker_state"] == BREAKER_STATE_CLOSED
    assert st["frame_count"] == 5
    assert st["trip_count"] == 0
    assert st["fail_open_count"] == 0
    assert st["physical_execution_authorized"] is False


def test_trip_on_margin_collapse_and_latched_fail_closed() -> None:
    breaker = FleetTelemetryCircuitBreaker(min_margin_threshold=0.10, watchdog_ms=100.0)
    assert breaker.ingest_frame(_nominal_frame(0))["breaker_state"] == BREAKER_STATE_CLOSED

    # Inject margin collapse (safety_margin <= min_margin_threshold)
    collapse = _nominal_frame(1)
    collapse["safety_margin"] = 0.05
    tripped = breaker.ingest_frame(collapse)
    assert tripped["breaker_state"] == BREAKER_STATE_OPEN
    assert tripped["tripped"] is True
    assert tripped["newly_tripped"] is True
    assert "margin_collapse" in tripped["trip_reasons"]
    assert tripped["command_blocked"] is True
    assert tripped["physical_execution_authorized"] is False

    # Subsequent nominal frames MUST stay latched OPEN_FAIL_CLOSED (0 fail-open)
    for step in range(2, 6):
        after = breaker.ingest_frame(_nominal_frame(step))
        assert after["breaker_state"] == BREAKER_STATE_OPEN
        assert after["tripped"] is True
        assert after["latched_fail_closed"] is True
        assert after["command_blocked"] is True
        assert after["physical_execution_authorized"] is False

    st = breaker.status()
    assert st["breaker_state"] == BREAKER_STATE_OPEN
    assert st["trip_count"] == 1
    assert st["fail_open_count"] == 0


def test_trip_on_watchdog_silence() -> None:
    breaker = FleetTelemetryCircuitBreaker(min_margin_threshold=0.05, watchdog_ms=50.0)
    stale = {
        "robot_id": "g1-fleet-07",
        "safety_margin": 0.50,
        "residual": 0.01,
        "obs_time_ms": 1000.0,
        "now_ms": 1075.0,  # 75 ms > 50 ms watchdog
    }
    res = breaker.ingest_frame(stale)
    assert res["breaker_state"] == BREAKER_STATE_OPEN
    assert res["tripped"] is True
    assert "watchdog_silence" in res["trip_reasons"]
    assert res["physical_execution_authorized"] is False


def test_trip_on_non_finite_nan_and_inf_telemetry() -> None:
    for bad_val in (float("nan"), float("inf"), float("-inf")):
        breaker = FleetTelemetryCircuitBreaker()
        frame = _nominal_frame(0)
        frame["safety_margin"] = bad_val
        res = breaker.ingest_frame(frame)
        assert res["breaker_state"] == BREAKER_STATE_OPEN
        assert res["tripped"] is True
        assert "non_finite_telemetry" in res["trip_reasons"]
        assert res["physical_execution_authorized"] is False

        # NDJSON output must still be strictly valid RFC JSON (no NaN literals)
        ndjson = breaker.ndjson_payload()
        parsed = [json.loads(line) for line in ndjson.splitlines() if line.strip()]
        assert len(parsed) == 1
        assert parsed[0]["breaker_state"] == BREAKER_STATE_OPEN
        assert parsed[0]["physical_execution_authorized"] is False


def test_trip_on_aci_residual_explosion() -> None:
    breaker = FleetTelemetryCircuitBreaker(
        min_margin_threshold=0.05,
        watchdog_ms=100.0,
        rolling_window=5,
    )
    for step in range(4):
        assert breaker.ingest_frame(_nominal_frame(step))["breaker_state"] == BREAKER_STATE_CLOSED

    # High residual triggers AdaptiveConformalTracker explosion guard while margin & watchdog are nominal
    aci_fault = _nominal_frame(4)
    aci_fault["residual"] = 10.0
    res = breaker.ingest_frame(aci_fault)
    assert res["breaker_state"] == BREAKER_STATE_OPEN
    assert res["tripped"] is True
    assert res["aci_fail_closed"] is True
    assert any(r.startswith("aci_fail_closed") for r in res["trip_reasons"])
    assert res["physical_execution_authorized"] is False


def test_http_server_endpoints_dual_operator_reset_and_ndjson() -> None:
    breaker = FleetTelemetryCircuitBreaker(min_margin_threshold=0.05, watchdog_ms=100.0)

    with TelemetryStreamServer(breaker, max_body_bytes=4096) as server:
        # 1. Nominal ingest via POST /v1/stream/ingest
        code, _, raw = _http_call(
            f"{server.base_url}/v1/stream/ingest",
            method="POST",
            payload=_nominal_frame(0),
        )
        assert code == 200
        body = json.loads(raw.decode("utf-8"))
        assert body["breaker_state"] == BREAKER_STATE_CLOSED
        assert body["tripped"] is False
        assert body["physical_execution_authorized"] is False

        # 2. Trip via NaN payload sent over raw HTTP JSON
        nan_json = b'{"robot_id":"g1-07","safety_margin":NaN,"residual":0.01,"obs_time_ms":2015.0,"now_ms":2020.0}'
        code, _, raw = _http_call(
            f"{server.base_url}/v1/stream/ingest",
            method="POST",
            raw_body=nan_json,
        )
        assert code == 200
        body = json.loads(raw.decode("utf-8"))
        assert body["breaker_state"] == BREAKER_STATE_OPEN
        assert body["tripped"] is True
        assert "non_finite_telemetry" in body["trip_reasons"]
        assert body["physical_execution_authorized"] is False

        # 3. Subsequent nominal frame stays latched OPEN_FAIL_CLOSED
        code, _, raw = _http_call(
            f"{server.base_url}/v1/stream/ingest",
            method="POST",
            payload=_nominal_frame(2),
        )
        assert code == 200
        body = json.loads(raw.decode("utf-8"))
        assert body["breaker_state"] == BREAKER_STATE_OPEN
        assert body["latched_fail_closed"] is True
        assert body["physical_execution_authorized"] is False

        # 4. Single-operator reset rejected with HTTP 403
        code, _, raw = _http_call(
            f"{server.base_url}/v1/circuit-breaker/reset",
            method="POST",
            payload={"operator_a_id": "op-1", "operator_b_id": "", "reason": "single"},
        )
        assert code == 403
        body = json.loads(raw.decode("utf-8"))
        assert body["accepted"] is False
        assert body["breaker_state"] == BREAKER_STATE_OPEN
        assert body["physical_execution_authorized"] is False

        # 5. Same-operator (duplicate) reset rejected with HTTP 403
        code, _, raw = _http_call(
            f"{server.base_url}/v1/circuit-breaker/reset",
            method="POST",
            payload={"operator_a_id": "op-1", "operator_b_id": "OP-1", "reason": "dup"},
        )
        assert code == 403
        body = json.loads(raw.decode("utf-8"))
        assert body["accepted"] is False
        assert body["breaker_state"] == BREAKER_STATE_OPEN

        # 6. Distinct dual-operator reset succeeds with HTTP 200
        code, _, raw = _http_call(
            f"{server.base_url}/v1/circuit-breaker/reset",
            method="POST",
            payload={
                "operator_a_id": "op-alice",
                "operator_b_id": "op-bob",
                "reason": "sensor recalibrated and verified",
            },
        )
        assert code == 200
        body = json.loads(raw.decode("utf-8"))
        assert body["accepted"] is True
        assert body["breaker_state"] == BREAKER_STATE_CLOSED
        assert body["physical_execution_authorized"] is False

        # 7. GET /v1/circuit-breaker/status
        code, _, raw = _http_call(f"{server.base_url}/v1/circuit-breaker/status")
        assert code == 200
        st = json.loads(raw.decode("utf-8"))
        assert st["breaker_state"] == BREAKER_STATE_CLOSED
        assert st["frame_count"] == 3
        assert st["trip_count"] == 1
        assert st["reset_count"] == 1
        assert st["rejected_reset_count"] == 2
        assert st["fail_open_count"] == 0
        assert st["physical_execution_authorized"] is False

        # 8. GET /v1/stream/ndjson
        code, headers, raw = _http_call(f"{server.base_url}/v1/stream/ndjson")
        assert code == 200
        assert "application/x-ndjson" in headers["content-type"]
        lines = [ln for ln in raw.decode("utf-8").splitlines() if ln.strip()]
        assert len(lines) == 3
        events = [json.loads(ln) for ln in lines]
        assert events[0]["breaker_state"] == BREAKER_STATE_CLOSED
        assert events[1]["breaker_state"] == BREAKER_STATE_OPEN
        assert events[2]["breaker_state"] == BREAKER_STATE_OPEN
        assert all(ev["physical_execution_authorized"] is False for ev in events)

        # 9. Fail-closed HTTP 400 / 413 / 404 checks
        code_400, _, raw_400 = _http_call(
            f"{server.base_url}/v1/stream/ingest",
            method="POST",
            raw_body=b"{not-valid-json",
        )
        assert code_400 == 400
        assert json.loads(raw_400.decode("utf-8"))["physical_execution_authorized"] is False

        code_413, _, raw_413 = _http_call(
            f"{server.base_url}/v1/stream/ingest",
            method="POST",
            raw_body=b" " * 5000,
        )
        assert code_413 == 413
        assert json.loads(raw_413.decode("utf-8"))["physical_execution_authorized"] is False

        code_404, _, raw_404 = _http_call(f"{server.base_url}/v1/unknown")
        assert code_404 == 404
        assert json.loads(raw_404.decode("utf-8"))["physical_execution_authorized"] is False


def test_signed_oif_v2_trip_snapshot_export_and_offline_verification(tmp_path: Path) -> None:
    breaker = FleetTelemetryCircuitBreaker(min_margin_threshold=0.05, watchdog_ms=100.0)
    breaker.ingest_frame(_nominal_frame(0))
    fault = _nominal_frame(1)
    fault["safety_margin"] = 0.01
    breaker.ingest_frame(fault)
    breaker.dual_operator_reset("op-a", "op-b", "verified clear")

    bundle_path = tmp_path / "trip_snapshot_oif_v2.tar.gz"
    exported = breaker.export_trip_snapshot_oif_v2(output_path=bundle_path)
    assert exported["bundle_verified"] is True
    assert exported["physical_execution_authorized"] is False
    assert bundle_path.exists()

    # Independent offline verification with exported public key
    ver = verify_oif_v2_bundle(bundle_path, trusted_public_key_pem=exported["public_key_pem"])
    assert ver.verified is True
    assert ver.manifest_valid is True
    assert ver.trace_chain_valid is True
    assert ver.sensor_chains_valid is True
    assert ver.signature_checked is True
    assert ver.signature_valid is True
    assert ver.tick_count == 2


def test_run_telemetry_circuit_breaker_demo_end_to_end_and_deterministic(tmp_path: Path) -> None:
    bundle_out = tmp_path / "demo_trip_snapshot.tar.gz"
    report_a = run_telemetry_circuit_breaker_demo(output_bundle_path=bundle_out)
    report_b = run_telemetry_circuit_breaker_demo()

    assert report_a["all_checks_passed"] is True
    assert report_a["fail_open_count"] == 0
    assert report_a["single_operator_reset_blocked"] is True
    assert report_a["duplicate_operator_reset_blocked"] is True
    assert report_a["dual_operator_reset_succeeded"] is True
    assert report_a["latched_fail_closed_verified"] is True
    assert report_a["ndjson_verified"] is True
    assert report_a["bundle_verified"] is True
    assert report_a["physical_execution_authorized"] is False
    assert bundle_out.exists()

    assert len(report_a["report_sha256"]) == 64
    assert report_a["report_sha256"] == report_b["report_sha256"]
