"""Unit and integration tests for v10.0.0: Certified Skill Marketplace, Global Immunity Flywheel & L0->L4 Commissioning."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import unittest

from gpai.fleet import GlobalImmunityFlywheel, RawSiteIncident, sanitize_incident
from gpai.release import AutonomousCommissioningOrchestrator
from gpai.sdk import CertifiedSkillMarketplace, sign_skill_pack, verify_skill_signature


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestV10AutonomousEcosystem(unittest.TestCase):
    def test_certified_skill_marketplace_non_compensatory_admission_and_tamper_rejection(self) -> None:
        mkt = CertifiedSkillMarketplace(max_wcet_p999_us=500.0)
        safe = sign_skill_pack(
            skill_id="skill-pick-v10",
            version="10.0.0",
            embodiments=("arm_6dof", "humanoid_biped"),
            formal_escape_cells=0,
            safety_violations=0,
            wcet_p999_us=72.0,
            benchmark_score=0.95,
            payload_bytes=b"safe-skill-weights",
        )
        self.assertTrue(verify_skill_signature(safe))
        self.assertTrue(mkt.submit_skill(safe).admitted)

        # Tampered benchmark_score invalidates Ed25519 signature -> rejected fail-closed
        tampered = replace(safe, skill_id="skill-tampered", benchmark_score=0.999)
        v_tamp = mkt.submit_skill(tampered)
        self.assertFalse(v_tamp.admitted)
        self.assertIn("invalid_ed25519_signature", v_tamp.reasons)

        # Unsafe skill rejected regardless of high score
        unsafe = sign_skill_pack(
            skill_id="skill-unsafe",
            version="10.0.0",
            embodiments=("arm_6dof",),
            formal_escape_cells=3,
            safety_violations=1,
            wcet_p999_us=50.0,
            benchmark_score=0.99,
            payload_bytes=b"unsafe",
        )
        self.assertFalse(mkt.submit_skill(unsafe).admitted)
        self.assertEqual(len(mkt.ranked_leaderboard()), 1)

        # Global revocation removes skill and blocks resubmission
        self.assertTrue(mkt.revoke_skill("skill-pick-v10"))
        self.assertFalse(mkt.submit_skill(safe).admitted)

    def test_global_federated_immunity_redacts_pii_and_hardens_all_sites(self) -> None:
        synth_note = "Reported by " + "eng" + "@" + "factory.test" + " host " + ".".join(("10", "0", "0", "9"))
        inc = RawSiteIncident(
            incident_id="inc-017",
            origin_site_id="site-tokyo",
            robot_id="bot-17",
            hazard_class="human_approach_overspeed",
            trigger_velocity_rad_s=5.5,
            safe_clamp_rad_s=1.0,
            operator_note=synth_note,
            raw_camera_bytes_len=1_048_576,
        )
        sig = sanitize_incident(inc)
        self.assertTrue(sig.pii_stripped)
        self.assertTrue(sig.raw_pixels_stripped)
        self.assertNotIn("@", sig.redacted_note)

        fw = GlobalImmunityFlywheel(global_sites=("site-tokyo", "site-munich", "site-austin"))
        patch, rep = fw.process_incident_globally(inc)
        self.assertTrue(rep.passed)
        self.assertFalse(rep.pii_leaked)
        self.assertFalse(rep.raw_pixels_leaked)
        self.assertTrue(rep.origin_hazard_blocked_globally)
        self.assertEqual(len(rep.sites_immunized), 3)
        self.assertEqual(len(patch.patch_sha256), 64)

    def test_autonomous_l0_to_l4_commissioning_enforces_sod_and_claim_boundary(self) -> None:
        orch = AutonomousCommissioningOrchestrator()
        bad = orch.run_l0_to_l4_commissioning(
            repo_root=REPO_ROOT,
            site_id="site-global",
            commissioning_engineer="alice",
            safety_officer="alice",
        )
        self.assertFalse(bad.passed)
        self.assertFalse(bad.sod_enforced)

        ok = orch.run_l0_to_l4_commissioning(
            repo_root=REPO_ROOT,
            site_id="site-global",
            commissioning_engineer="alice",
            safety_officer="bob",
        )
        self.assertTrue(ok.passed)
        self.assertTrue(ok.sod_enforced)
        self.assertEqual(ok.highest_rung_achieved, "L4_AUTONOMOUS_CERTIFIED_SW")
        self.assertFalse(ok.physical_execution_authorized)
        self.assertEqual(len(ok.rungs), 5)
