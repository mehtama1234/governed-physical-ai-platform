"""Tests for live ControlPlaneServer HTTP API and 4-mission industrial benchmark suite."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from gpai.benchmarks import run_industrial_benchmarks
from gpai.server import create_control_plane_server


def _http_json(url: str, *, method: str = "GET", payload: dict | None = None) -> tuple[int, dict]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = Request(url, data=data, headers=headers, method=method)
    try:
        with urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class TestServerAndBenchmarks(unittest.TestCase):
    def test_control_plane_http_api_lifecycle_and_merkle_proofs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            server = create_control_plane_server(
                host="127.0.0.1",
                port=0,
                ledger_path=Path(tmp) / "api_ledger.jsonl",
            )
            try:
                # 1. Health & Readiness
                code, body = _http_json(f"{server.base_url}/health")
                self.assertEqual(code, 200)
                self.assertEqual(body["status"], "ok")

                code, body = _http_json(f"{server.base_url}/ready")
                self.assertEqual(code, 200)
                self.assertTrue(body["ready"])

                # 2. Execute 3 governed steps
                for _ in range(3):
                    code, step = _http_json(
                        f"{server.base_url}/api/v1/step",
                        method="POST",
                        payload={"target_position": 0.6},
                    )
                    self.assertEqual(code, 200)
                    self.assertEqual(step["gateway_status"], "accepted")

                # 3. Prometheus /metrics exposition
                with urlopen(f"{server.base_url}/metrics", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    prom = resp.read().decode("utf-8")
                self.assertIn("gpai_runtime_step_latency_ms", prom)
                self.assertIn("gpai_runtime_decisions_total", prom)

                # 4. Live O(log N) Merkle proof endpoint
                code, proof = _http_json(f"{server.base_url}/api/v1/ledger/proof?index=1")
                self.assertEqual(code, 200)
                self.assertTrue(proof["verified"])
                self.assertEqual(len(proof["merkle_root"]), 64)

                # 5. Live E-stop trip -> /ready returns 503 & step is rejected
                code, trip = _http_json(
                    f"{server.base_url}/api/v1/estop/trip",
                    method="POST",
                    payload={"reason": "test_emergency_stop"},
                )
                self.assertEqual(code, 200)
                self.assertFalse(trip["actuation_allowed"])

                code, ready = _http_json(f"{server.base_url}/ready")
                self.assertEqual(code, 503)
                self.assertFalse(ready["ready"])

                # 6. Dual-channel E-stop reset restores readiness
                code, rst = _http_json(
                    f"{server.base_url}/api/v1/estop/reset",
                    method="POST",
                    payload={
                        "operator_id": "op-42",
                        "channel_a_ok": True,
                        "channel_b_ok": True,
                        "reason": "fault_cleared",
                    },
                )
                self.assertEqual(code, 200)
                self.assertTrue(rst["reset_accepted"])
                self.assertTrue(rst["actuation_allowed"])

                # 7. Malformed request fails closed with 400
                code, err = _http_json(
                    f"{server.base_url}/api/v1/step",
                    method="POST",
                    payload={"target_position": "not-a-number"},
                )
                self.assertEqual(code, 400)
                self.assertIn("error", err)
                # 8. Benchmarks API endpoint
                code, b_json = _http_json(f"{server.base_url}/api/v1/benchmarks")
                self.assertEqual(code, 200)
                self.assertIn("missions", b_json)

                # 9. SSE Telemetry Stream & Fleet Control-Plane API
                with urlopen(f"{server.base_url}/api/v1/stream?events=2", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
                    sse = resp.read().decode("utf-8")
                self.assertIn("event: telemetry", sse)

                code, acq = _http_json(
                    f"{server.base_url}/api/v1/fleet/acquire",
                    method="POST",
                    payload={"zone_id": "aisle-north", "asset_id": "amr-01", "ttl_ms": 5000.0},
                )
                self.assertEqual(code, 200)
                self.assertTrue(acq["granted"])

                code, fest = _http_json(
                    f"{server.base_url}/api/v1/fleet/estop",
                    method="POST",
                    payload={"reason": "test_fleet_estop"},
                )
                self.assertEqual(code, 200)
                self.assertEqual(fest["leases_revoked"], 1)
            finally:
                server.close()

    def test_twenty_three_mission_industrial_benchmark_suite(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "benchmarks.json"
            report = run_industrial_benchmarks(repo_root=repo_root, output_path=out_json)
            self.assertTrue(report.all_passed, f"Benchmark failed: {report.missions}")
            self.assertEqual(len(report.missions), 23)
            self.assertEqual(len(report.evidence_sha256), 64)
            self.assertTrue(out_json.is_file())
