"""Unit and integration tests for v9.0.0: GSN Safety Case, Live Airworthiness Certificate & Regulator Audit Portal."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from gpai.attestation import measure_platform_pcr_bank
from gpai.release import (
    AirworthinessMonitor,
    build_gsn_safety_case,
    build_regulator_audit_packet,
    issue_airworthiness_certificate,
    verify_airworthiness_signature,
)


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestV9ContinuousCertification(unittest.TestCase):
    def test_gsn_safety_case_graph_completeness_and_claim_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "gsn.json"
            case = build_gsn_safety_case(repo_root=REPO_ROOT, output_path=out)
            self.assertTrue(case.complete_and_valid)
            self.assertEqual(case.orphan_count, 0)
            self.assertEqual(case.unverified_solutions, 0)
            self.assertFalse(case.physical_execution_authorized)
            self.assertGreaterEqual(len(case.standards_covered), 6)
            self.assertTrue(out.is_file())

    def test_live_airworthiness_certificate_auto_revocation_and_sod_recertification(self) -> None:
        pcr = measure_platform_pcr_bank(REPO_ROOT).composite_digest()
        gsn = build_gsn_safety_case(repo_root=REPO_ROOT)
        cert = issue_airworthiness_certificate(
            cert_id="aw-test-01",
            site_id="site-test",
            pcr_composite_sha256=pcr,
            gsn_case_sha256=gsn.case_sha256,
        )
        self.assertTrue(verify_airworthiness_signature(cert))
        self.assertFalse(cert.physical_execution_authorized)

        mon = AirworthinessMonitor(cert)
        r_ok = mon.evaluate_telemetry(live_pcr_composite_sha256=pcr, wcet_p999_us=85.0, world_model_ewma=0.03)
        self.assertEqual(r_ok.status, "ACTIVE")

        # Tamper + SLA breach -> auto-revokes immediately
        r_rev = mon.evaluate_telemetry(live_pcr_composite_sha256="00" * 32, wcet_p999_us=999.0, world_model_ewma=0.40)
        self.assertEqual(r_rev.status, "REVOKED")
        self.assertIn("pcr_binary_tamper_detected", r_rev.reasons)

        # Same officer cannot recertify alone (SoD enforced)
        self.assertFalse(mon.recertify(safety_officer_id="officer-a", qa_auditor_id="officer-a", new_cert=cert))
        new_cert = issue_airworthiness_certificate(
            cert_id="aw-test-02",
            site_id="site-test",
            pcr_composite_sha256=pcr,
            gsn_case_sha256=gsn.case_sha256,
        )
        self.assertTrue(mon.recertify(safety_officer_id="officer-a", qa_auditor_id="officer-b", new_cert=new_cert))
        self.assertEqual(mon.status, "ACTIVE")

    def test_read_only_regulator_audit_portal_packet(self) -> None:
        pkt = build_regulator_audit_packet(repo_root=REPO_ROOT, site_id="site-audit-01")
        self.assertTrue(pkt.verified)
        self.assertTrue(pkt.read_only)
        self.assertTrue(pkt.gsn_complete)
        self.assertTrue(pkt.airworthiness_signature_valid)
        self.assertFalse(pkt.physical_execution_authorized)
        self.assertEqual(pkt.actuarial_summary["fail_opens_recorded"], 0)
