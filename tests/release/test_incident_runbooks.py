"""Unit tests for Stream 53 executable operational incident runbooks."""

from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from gpai.release.streams.incident_runbooks import (
    MANDATORY_DRILLS,
    SCHEMA_VERSION,
    IncidentDrillResult,
    PostmortemReport,
    compute_evidence_digest,
    run_all_incident_drills,
    run_bad_deploy_drill,
    run_plc_disconnect_drill,
    run_stale_sensor_drill,
    run_tampered_log_drill,
)


class TestIncidentRunbooks(unittest.TestCase):
    def test_stale_sensor_drill(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = run_stale_sensor_drill(Path(tmp))
            self.assertIsInstance(result, IncidentDrillResult)
            self.assertEqual(result.drill_id, "stale_sensor")
            self.assertTrue(result.passed)
            self.assertEqual(result.ledger_entries_verified, 2)
            self.assertEqual(result.evidence["fresh_status"], "accepted")
            self.assertEqual(result.evidence["stale_status"], "fallback")
            self.assertEqual(result.evidence["stale_reason"], "stale_observation")
            self.assertEqual(result.evidence["fallback_action"], [0.0])

    def test_plc_disconnect_drill(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = run_plc_disconnect_drill(Path(tmp))
            self.assertEqual(result.drill_id, "plc_disconnect")
            self.assertTrue(result.passed)
            self.assertEqual(result.ledger_entries_verified, 3)
            self.assertTrue(result.evidence["baseline_applied"])
            self.assertGreaterEqual(result.evidence["baseline_rtt_ms"], 0.0)
            self.assertEqual(result.evidence["drop_ack_status"], "timeout")
            self.assertTrue(result.evidence["kill_switch_tripped"])
            self.assertTrue(result.evidence["kill_switch_blocked_assert"])

    def test_bad_deploy_drill(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = run_bad_deploy_drill(Path(tmp))
            self.assertEqual(result.drill_id, "bad_deploy")
            self.assertTrue(result.passed)
            self.assertTrue(result.evidence["active_overwrite_blocked"])
            self.assertFalse(result.evidence["verdict_approved"])
            self.assertFalse(result.evidence["promoted"])
            self.assertEqual(result.evidence["active_version"], "baseline-v1")
            self.assertEqual(len(result.evidence["verdict_reasons"]), 4)
            self.assertIn("promotion_blocked", result.evidence["ledger_event_types"])
            self.assertNotIn("candidate_promoted", result.evidence["ledger_event_types"])

    def test_tampered_log_drill(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = run_tampered_log_drill(Path(tmp))
            self.assertEqual(result.drill_id, "tampered_log")
            self.assertTrue(result.passed)
            self.assertEqual(result.evidence["pre_tamper_verified"], 3)
            self.assertEqual(result.evidence["bytes_changed"], 1)
            self.assertTrue(result.evidence["tamper_detected"])
            self.assertIn("hash mismatch", result.evidence["tamper_error"])

    def test_run_all_incident_drills_emits_valid_postmortem_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            output_file = tmp_path / "postmortem.json"
            report = run_all_incident_drills(tmp_path / "drills", output_path=output_file)

            self.assertIsInstance(report, PostmortemReport)
            self.assertEqual(report.schema_version, SCHEMA_VERSION)
            self.assertTrue(report.all_passed)
            self.assertEqual(report.passed_count, 4)
            self.assertEqual(report.total_count, 4)
            self.assertEqual(tuple(d.drill_id for d in report.drills), MANDATORY_DRILLS)
            self.assertTrue(all(d.passed for d in report.drills))
            self.assertEqual(len(report.evidence_sha256), 64)
            self.assertTrue(report.verify_evidence_digest())

            # Verify written JSON artifact parses cleanly and matches digest.
            self.assertTrue(output_file.exists())
            parsed = json.loads(output_file.read_text(encoding="utf-8"))
            self.assertEqual(parsed, json.loads(report.to_json()))
            self.assertTrue(parsed["all_passed"])
            self.assertEqual(len(parsed["drills"]), 4)

            digest_from_file = parsed.pop("evidence_sha256")
            self.assertEqual(digest_from_file, compute_evidence_digest(parsed))

            # Verify tampered report fails evidence digest verification.
            tampered_report = replace(report, all_passed=False)
            self.assertFalse(tampered_report.verify_evidence_digest())

    def test_run_all_incident_drills_default_tempdir(self) -> None:
        report = run_all_incident_drills()
        self.assertTrue(report.all_passed)
        self.assertEqual(report.passed_count, 4)
        self.assertTrue(report.verify_evidence_digest())


if __name__ == "__main__":
    unittest.main()
