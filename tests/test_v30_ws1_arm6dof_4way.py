"""v30.0.0 WS1 Tests: 6-DOF Manipulator 4-Way Bit-Exact Shield (Python == C99 == Rust == Go) & Interval Prover."""

from __future__ import annotations

import math
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from gpai.release.policy_diff import verify_incident_bundle
from gpai.robotics.arm6dof_nversion import (
    Arm6DOFConfig,
    Arm6DOFInput,
    Arm6DOFNVersionVoter,
    Arm6DOFTraceTick,
    export_arm6dof_incident_bundle,
    prove_arm6dof_invariance,
    verify_arm6dof_3way_parity,
)
from gpai.systems.native_rt import (
    GPAI_RT_ACCEPTED,
    GPAI_RT_FALLBACK_BOUNDS,
    GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_FALLBACK_NON_FINITE,
    GPAI_RT_FALLBACK_RATE,
    GPAI_RT_FALLBACK_STALE,
    GPAI_RT_FILTERED,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
GO_VERIFIER_DIR = REPO_ROOT / "native" / "gpai_oif_verifier"
GO_VERIFIER_BIN = GO_VERIFIER_DIR / "gpai-oif-verify"


class TestV30WS1Arm6DOF4Way(unittest.TestCase):
    def test_arm6dof_3way_bit_exact_parity_5000(self) -> None:
        parity = verify_arm6dof_3way_parity(iterations=5000, seed=30)
        self.assertEqual(parity["schema"], "gpai.arm6dof_parity.v1")
        self.assertEqual(parity["iterations"], 5000)
        self.assertEqual(parity["disagreements"], 0)
        self.assertGreater(parity["interventions"], 0)
        self.assertEqual(len(parity["backends"]), 3)
        self.assertTrue(parity["bit_exact_3way_parity"])
        self.assertFalse(parity["physical_execution_authorized"])

    def test_arm6dof_fail_closed_and_cbf_modes_3way(self) -> None:
        voter = Arm6DOFNVersionVoter()
        self.assertEqual(len(voter.backends), 3)
        cfg = Arm6DOFConfig()

        # Nominal accepted
        ok, out = voter.vote(
            cfg,
            Arm6DOFInput(
                q=(0.1, -0.2, 0.3, 0.1, -0.1, 0.05),
                qdot=(0.1, 0.0, -0.1, 0.05, 0.0, 0.0),
                proposed_torque=(1.0, -0.5, 0.5, 0.2, 0.0, -0.1),
                prev_torque=(0.5, 0.0, 0.0, 0.0, 0.0, 0.0),
                human_xyz=(2.2, 0.5, 1.0),
                human_vel_xyz=(0.0, 0.0, 0.0),
                obs_time_ms=1000.0,
                now_ms=1010.0,
                estop_tripped=False,
            ),
        )
        self.assertTrue(ok)
        self.assertEqual(out.status_code, GPAI_RT_ACCEPTED)
        self.assertFalse(out.intervened)

        # Non-finite NaN fails closed identically across all 3 backends
        ok_nan, out_nan = voter.vote(
            cfg,
            Arm6DOFInput(
                q=(math.nan, 0.0, 0.0, 0.0, 0.0, 0.0),
                qdot=(0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                proposed_torque=(0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                prev_torque=(0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                human_xyz=(2.0, 0.0, 1.0),
                human_vel_xyz=(0.0, 0.0, 0.0),
                obs_time_ms=1000.0,
                now_ms=1010.0,
                estop_tripped=False,
            ),
        )
        self.assertTrue(ok_nan)
        self.assertEqual(out_nan.status_code, GPAI_RT_FALLBACK_NON_FINITE)
        self.assertTrue(out_nan.intervened)

        # E-Stop, Stale, Bounds, Rate, and ISO/TS 15066 SSM CBF filter
        for expected_code, inp in [
            (
                GPAI_RT_FALLBACK_ESTOP,
                Arm6DOFInput(
                    (0.0,) * 6, (0.0,) * 6, (0.0,) * 6, (0.0,) * 6, (2.0, 0.0, 1.0), (0.0, 0.0, 0.0), 1000.0, 1010.0, True
                ),
            ),
            (
                GPAI_RT_FALLBACK_STALE,
                Arm6DOFInput(
                    (0.0,) * 6, (0.0,) * 6, (0.0,) * 6, (0.0,) * 6, (2.0, 0.0, 1.0), (0.0, 0.0, 0.0), 1000.0, 1500.0, False
                ),
            ),
            (
                GPAI_RT_FALLBACK_BOUNDS,
                Arm6DOFInput(
                    (0.0,) * 6, (0.0,) * 6, (40.0, 0.0, 0.0, 0.0, 0.0, 0.0), (35.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                    (2.0, 0.0, 1.0), (0.0, 0.0, 0.0), 1000.0, 1010.0, False,
                ),
            ),
            (
                GPAI_RT_FALLBACK_RATE,
                Arm6DOFInput(
                    (0.0,) * 6, (0.0,) * 6, (15.0, 0.0, 0.0, 0.0, 0.0, 0.0), (0.0,) * 6,
                    (2.0, 0.0, 1.0), (0.0, 0.0, 0.0), 1000.0, 1010.0, False,
                ),
            ),
            (
                GPAI_RT_FILTERED,
                Arm6DOFInput(
                    (0.0,) * 6, (1.0, 0.0, 0.0, 0.0, 0.0, 0.0), (5.0, 0.0, 0.0, 0.0, 0.0, 0.0), (0.0,) * 6,
                    (1.2, 0.65, 0.35), (0.0, -0.4, 0.0), 1000.0, 1010.0, False,
                ),
            ),
        ]:
            ok_c, out_c = voter.vote(cfg, inp)
            self.assertTrue(ok_c)
            self.assertEqual(out_c.status_code, expected_code)
            self.assertTrue(out_c.intervened)

    def test_arm6dof_interval_reachability_certificate(self) -> None:
        cert = prove_arm6dof_invariance()
        self.assertEqual(cert["schema"], "gpai.formal.arm6dof_certificate.v1")
        self.assertTrue(cert["certified"])
        self.assertEqual(cert["joints_verified"], 6)
        self.assertGreater(cert["admitted_cells"], 0)
        self.assertEqual(cert["verified_cells"], cert["admitted_cells"])
        self.assertEqual(cert["escape_cells"], 0)
        self.assertFalse(cert["physical_execution_authorized"])
        self.assertEqual(len(cert["evidence_sha256"]), 64)

    def test_arm6dof_oif_v1_bundle_export_and_verify(self) -> None:
        cfg = Arm6DOFConfig()
        ticks = [
            Arm6DOFTraceTick(
                step_index=k,
                obs_time_ms=1000.0 + k * 50.0,
                now_ms=1010.0 + k * 50.0,
                q=(0.1 * k, -0.05 * k, 0.1, 0.0, 0.0, 0.0),
                qdot=(0.2, 0.0, 0.0, 0.0, 0.0, 0.0),
                prev_torque=(0.5, 0.0, 0.0, 0.0, 0.0, 0.0),
                human_xyz=(1.8 - 0.05 * k, 0.4, 0.8),
                human_vel_xyz=(-0.2, 0.0, 0.0),
                estop_tripped=False,
                sensor_valid=True,
            )
            for k in range(6)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            bundle_path = Path(tmp) / "arm6dof_incident.tar.gz"
            meta = export_arm6dof_incident_bundle(ticks=ticks, cfg=cfg, output_path=bundle_path)
            self.assertEqual(meta["embodiment"], "arm_6dof")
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
                self.assertEqual(proc.returncode, 0, f"Go verifier rejected 6-DOF bundle: {proc.stdout} {proc.stderr}")

    def test_go_arm6dof_vet_and_race_tests(self) -> None:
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
            ["go", "test", "-v", "-race", "./..."],
            cwd=str(GO_VERIFIER_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(test.returncode, 0, f"go test -v -race failed: {test.stdout} {test.stderr}")
        self.assertIn("PASS: TestArm6DOFShield4WayBitExactVectors", test.stdout)


if __name__ == "__main__":
    unittest.main()
