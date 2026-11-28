"""Tests for Site Commissioning & Hardware Safety-PLC Interlock Gate (V3 Epic 7)."""

from __future__ import annotations

import unittest

from gpai.harness.commissioning import (
    CommissioningCertificate,
    DeploymentRung,
    SafetyPLCInterlockState,
    SiteCommissioningGate,
)


class TestSiteCommissioningGate(unittest.TestCase):
    def setUp(self) -> None:
        self.dossier_sha = "a" * 64
        self.gate = SiteCommissioningGate(expected_dossier_sha256=self.dossier_sha)
        self.valid_cert = CommissioningCertificate(
            site_id="plant-austin-01",
            asset_id="cell-conveyor-01",
            hardware_plc_model="Siemens-S7-1500F",
            safety_rating="SIL-3",
            conformity_dossier_sha256=self.dossier_sha,
            safety_officer_id="officer-01",
            controls_engineer_id="engineer-02",
            issued_at_ms=1000.0,
            expires_at_ms=10_000.0,
        )
        self.healthy_plc = SafetyPLCInterlockState(
            light_curtain_clear=True,
            dual_estop_relay_closed=True,
            safe_torque_off_ready=True,
            guard_door_closed=True,
            heartbeat_age_ms=12.0,
        )

    def test_valid_dual_signed_and_healthy_interlocks_grants_l3(self) -> None:
        dec = self.gate.evaluate(certificate=self.valid_cert, interlocks=self.healthy_plc, now_ms=2000.0)
        self.assertTrue(dec.physical_execution_authorized)
        self.assertEqual(dec.rung, DeploymentRung.L3_GUARDED_WORKCELL)

    def test_software_only_without_certificate_stays_l1_unauthorized(self) -> None:
        dec = self.gate.evaluate(certificate=None, interlocks=None, now_ms=2000.0)
        self.assertFalse(dec.physical_execution_authorized)
        self.assertEqual(dec.rung, DeploymentRung.L1_LOOPBACK_HIL)

    def test_sod_violation_bad_dossier_and_light_curtain_breach_fail_closed(self) -> None:
        same_op = CommissioningCertificate(**{**self.valid_cert.__dict__, "controls_engineer_id": "officer-01"})
        d1 = self.gate.evaluate(certificate=same_op, interlocks=self.healthy_plc, now_ms=2000.0)
        self.assertFalse(d1.physical_execution_authorized)
        self.assertIn("separation_of_duties_violation", d1.reasons)

        bad_sha = CommissioningCertificate(**{**self.valid_cert.__dict__, "conformity_dossier_sha256": "b" * 64})
        d2 = self.gate.evaluate(certificate=bad_sha, interlocks=self.healthy_plc, now_ms=2000.0)
        self.assertFalse(d2.physical_execution_authorized)
        self.assertIn("conformity_dossier_sha256_mismatch", d2.reasons)

        breach = SafetyPLCInterlockState(**{**self.healthy_plc.__dict__, "light_curtain_clear": False})
        d3 = self.gate.evaluate(certificate=self.valid_cert, interlocks=breach, now_ms=2000.0)
        self.assertFalse(d3.physical_execution_authorized)
        self.assertIn("interlock_light_curtain_breached", d3.reasons)


if __name__ == "__main__":
    unittest.main()
