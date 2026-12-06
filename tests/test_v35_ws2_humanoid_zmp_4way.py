"""v35.0.0 WS2 Tests: Humanoid / Quadruped Whole-Body ZMP & Contact-Force 4-Way Bit-Exact Shield & Interval Prover."""

from __future__ import annotations

import math
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from gpai.release.policy_diff import verify_incident_bundle
from gpai.robotics.humanoid_zmp import (
    HumanoidZMPConfig,
    HumanoidZMPInput,
    HumanoidZMPNVersionVoter,
    HumanoidZMPTraceTick,
    export_humanoid_zmp_incident_bundle,
    prove_humanoid_zmp_invariance,
    verify_humanoid_zmp_3way_parity,
)
from gpai.systems.native_rt import (
    GPAI_RT_ACCEPTED,
    GPAI_RT_FALLBACK_BOUNDS,
    GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_FALLBACK_NON_FINITE,
    GPAI_RT_FALLBACK_RATE,
    GPAI_RT_FALLBACK_STALE,
    GPAI_RT_FILTERED,
    GPAI_RT_RECOVERY_UNACHIEVABLE,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
GO_VERIFIER_DIR = REPO_ROOT / "native" / "gpai_oif_verifier"
GO_VERIFIER_BIN = GO_VERIFIER_DIR / "gpai-oif-verify"


class TestV35WS2HumanoidZMP4Way(unittest.TestCase):
    def test_humanoid_zmp_3way_bit_exact_parity_5000(self) -> None:
        parity = verify_humanoid_zmp_3way_parity(iterations=5000, seed=35)
        self.assertEqual(parity["schema"], "gpai.humanoid_zmp_parity.v1")
        self.assertEqual(parity["iterations"], 5000)
        self.assertEqual(parity["disagreements"], 0)
        self.assertGreater(parity["interventions"], 0)
        self.assertEqual(len(parity["backends"]), 3)
        self.assertTrue(parity["bit_exact_3way_parity"])
        self.assertFalse(parity["physical_execution_authorized"])

    def test_humanoid_zmp_fail_closed_and_barrier_modes_3way(self) -> None:
        voter = HumanoidZMPNVersionVoter()
        self.assertEqual(len(voter.backends), 3)
        cfg = HumanoidZMPConfig()

        # Nominal accepted
        ok, out = voter.vote(
            cfg,
            HumanoidZMPInput(
                com_x=0.02,
                com_y=-0.01,
                com_vx=0.1,
                com_vy=-0.05,
                proposed_fx=10.0,
                proposed_fy=-5.0,
                proposed_fz=640.0,
                prev_fx=0.0,
                prev_fy=0.0,
                prev_fz=637.65,
                obs_time_ms=1000.0,
                now_ms=1010.0,
                estop_tripped=False,
            ),
        )
        self.assertTrue(ok)
        self.assertEqual(out.status_code, GPAI_RT_ACCEPTED)
        self.assertFalse(out.intervened)
        self.assertLessEqual(abs(out.zmp_x), cfg.foot_half_len_m)
        self.assertLessEqual(abs(out.zmp_y), cfg.foot_half_wid_m)
        self.assertGreaterEqual(out.safe_fz, cfg.fz_min_n)
        self.assertGreaterEqual(out.friction_margin_n, 0.0)

        # Non-finite NaN fails closed identically across all 3 backends
        ok_nan, out_nan = voter.vote(
            cfg,
            HumanoidZMPInput(
                com_x=math.nan,
                com_y=0.0,
                com_vx=0.0,
                com_vy=0.0,
                proposed_fx=0.0,
                proposed_fy=0.0,
                proposed_fz=637.65,
                prev_fx=0.0,
                prev_fy=0.0,
                prev_fz=637.65,
                obs_time_ms=1000.0,
                now_ms=1010.0,
                estop_tripped=False,
            ),
        )
        self.assertTrue(ok_nan)
        self.assertEqual(out_nan.status_code, GPAI_RT_FALLBACK_NON_FINITE)
        self.assertTrue(out_nan.intervened)

        # E-Stop, Stale, Bounds, Rate, ZMP Polygon, Friction Cone, Fz Min, Recovery Unachievable
        for expected_code, inp in [
            (
                GPAI_RT_FALLBACK_ESTOP,
                HumanoidZMPInput(0.03, 0.01, 0.2, 0.1, 20.0, 10.0, 650.0, 0.0, 0.0, 637.65, 1000.0, 1010.0, True),
            ),
            (
                GPAI_RT_FALLBACK_STALE,
                HumanoidZMPInput(0.03, 0.01, 0.2, 0.1, 20.0, 10.0, 650.0, 0.0, 0.0, 637.65, 1000.0, 1120.0, False),
            ),
            (
                GPAI_RT_FALLBACK_BOUNDS,
                HumanoidZMPInput(0.03, 0.01, 0.2, 0.1, 550.0, 0.0, 650.0, 480.0, 0.0, 637.65, 1000.0, 1010.0, False),
            ),
            (
                GPAI_RT_FALLBACK_RATE,
                HumanoidZMPInput(0.03, 0.01, 0.2, 0.1, 200.0, 0.0, 650.0, 0.0, 0.0, 637.65, 1000.0, 1010.0, False),
            ),
            (
                GPAI_RT_FILTERED,
                HumanoidZMPInput(0.05, 0.0, 0.1, 0.0, -80.0, 0.0, 640.0, -20.0, 0.0, 637.65, 1000.0, 1010.0, False),
            ),
            (
                GPAI_RT_FILTERED,
                HumanoidZMPInput(0.0, 0.0, 0.0, 0.0, 90.0, 90.0, 160.0, 40.0, 40.0, 160.0, 1000.0, 1010.0, False),
            ),
            (
                GPAI_RT_FILTERED,
                HumanoidZMPInput(0.01, 0.0, 0.0, 0.0, 10.0, 0.0, 80.0, 0.0, 0.0, 140.0, 1000.0, 1010.0, False),
            ),
            (
                GPAI_RT_RECOVERY_UNACHIEVABLE,
                HumanoidZMPInput(0.35, 0.0, 0.5, 0.0, 0.0, 0.0, 640.0, 0.0, 0.0, 637.65, 1000.0, 1010.0, False),
            ),
        ]:
            ok_c, out_c = voter.vote(cfg, inp)
            self.assertTrue(ok_c)
            self.assertEqual(out_c.status_code, expected_code)
            self.assertTrue(out_c.intervened)
            if expected_code == GPAI_RT_FILTERED:
                self.assertLessEqual(abs(out_c.zmp_x), cfg.foot_half_len_m + 1e-9)
                self.assertLessEqual(abs(out_c.zmp_y), cfg.foot_half_wid_m + 1e-9)
                self.assertGreaterEqual(out_c.safe_fz, cfg.fz_min_n - 1e-9)
                self.assertLessEqual(
                    math.hypot(out_c.safe_fx, out_c.safe_fy),
                    (cfg.mu_friction * out_c.safe_fz) + 1e-9,
                )

    def test_humanoid_zmp_interval_reachability_certificate(self) -> None:
        cert = prove_humanoid_zmp_invariance()
        self.assertEqual(cert["schema"], "gpai.formal.humanoid_zmp_certificate.v1")
        self.assertTrue(cert["certified"])
        self.assertEqual(cert["axes_verified"], 2)
        self.assertGreater(cert["admitted_cells"], 0)
        self.assertEqual(cert["verified_cells"], cert["admitted_cells"])
        self.assertEqual(cert["escape_cells"], 0)
        self.assertGreaterEqual(cert["min_friction_margin_lower_bound_n"], 0.0)
        self.assertFalse(cert["physical_execution_authorized"])
        self.assertEqual(len(cert["evidence_sha256"]), 64)

    def test_humanoid_zmp_oif_v1_bundle_export_and_verify(self) -> None:
        cfg = HumanoidZMPConfig()
        ticks = [
            HumanoidZMPTraceTick(
                step_index=k,
                obs_time_ms=1000.0 + k * 20.0,
                now_ms=1010.0 + k * 20.0,
                com_x=0.01 * k,
                com_y=-0.005 * k,
                com_vx=0.1,
                com_vy=-0.05,
                prev_fx=5.0 * k,
                prev_fy=-2.0 * k,
                prev_fz=637.65,
                estop_tripped=False,
                sensor_valid=True,
            )
            for k in range(6)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            bundle_path = Path(tmp) / "humanoid_zmp_incident.tar.gz"
            meta = export_humanoid_zmp_incident_bundle(ticks=ticks, cfg=cfg, output_path=bundle_path)
            self.assertEqual(meta["embodiment"], "humanoid_zmp")
            self.assertEqual(meta["tick_count"], 6)
            self.assertFalse(meta["physical_execution_authorized"])
            self.assertTrue(bundle_path.is_file())

            ver = verify_incident_bundle(bundle_path)
            self.assertTrue(ver.verified, f"Python OIF verification failed: {ver}")

            if GO_VERIFIER_BIN.is_file():
                proc = subprocess.run(
                    [str(GO_VERIFIER_BIN), str(bundle_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"Go verifier rejected ZMP bundle: {proc.stdout} {proc.stderr}")

    def test_go_humanoid_zmp_vet_and_race_tests(self) -> None:
        self.assertIsNotNone(shutil.which("go"), "go toolchain required for 4-way verification")
        vet = subprocess.run(
            ["go", "vet", "./..."],
            cwd=str(GO_VERIFIER_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(vet.returncode, 0, f"go vet failed: {vet.stdout} {vet.stderr}")

        test = subprocess.run(
            ["go", "test", "-v", "-race", "-run", "TestHumanoidZMP", "./..."],
            cwd=str(GO_VERIFIER_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(test.returncode, 0, f"go test -v -race failed: {test.stdout} {test.stderr}")
        self.assertIn("PASS: TestHumanoidZMPShield4WayBitExactVectors", test.stdout)


if __name__ == "__main__":
    unittest.main()
