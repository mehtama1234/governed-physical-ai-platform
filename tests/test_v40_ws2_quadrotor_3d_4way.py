"""v40.0.0 WS2 Tests: Quadrotor / Drone 3D Control-Barrier 4-Way Bit-Exact Shield & Interval Prover."""

from __future__ import annotations

import math
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from gpai.release.policy_diff import verify_incident_bundle
from gpai.robotics.quadrotor_3d import (
    Quadrotor3DConfig,
    Quadrotor3DInput,
    Quadrotor3DNVersionVoter,
    Quadrotor3DTraceTick,
    eval_quadrotor_3d_shield,
    export_quadrotor_3d_incident_bundle,
    prove_quadrotor_3d_invariance,
    verify_quadrotor_3d_3way_parity,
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


class TestV40WS2Quadrotor3D4Way(unittest.TestCase):
    def test_quadrotor_3d_3way_bit_exact_parity_5000(self) -> None:
        parity = verify_quadrotor_3d_3way_parity(iterations=5000, seed=40)
        self.assertEqual(parity["schema"], "gpai.quadrotor_3d_parity.v1")
        self.assertEqual(parity["iterations"], 5000)
        self.assertEqual(parity["disagreements"], 0)
        self.assertGreater(parity["interventions"], 0)
        self.assertEqual(len(parity["backends"]), 3)
        self.assertTrue(parity["bit_exact_3way_parity"])
        self.assertFalse(parity["physical_execution_authorized"])

    def test_quadrotor_3d_fail_closed_and_barrier_modes_3way(self) -> None:
        voter = Quadrotor3DNVersionVoter()
        self.assertEqual(len(voter.backends), 3)
        cfg = Quadrotor3DConfig()

        # Nominal accepted
        ok, out = voter.vote(
            cfg,
            Quadrotor3DInput(
                x=0.0,
                y=0.0,
                z=5.0,
                vx=0.5,
                vy=-0.2,
                vz=0.1,
                proposed_ax=0.4,
                proposed_ay=-0.3,
                proposed_az=0.2,
                prev_ax=0.0,
                prev_ay=0.0,
                prev_az=0.0,
                obs_time_ms=1000.0,
                now_ms=1010.0,
                estop_tripped=False,
            ),
        )
        self.assertTrue(ok)
        self.assertEqual(out.status_code, GPAI_RT_ACCEPTED)
        self.assertFalse(out.intervened)
        self.assertGreaterEqual(out.geofence_margin_m, 0.0)
        self.assertGreaterEqual(out.obstacle_margin_m, 0.0)
        self.assertGreaterEqual(out.tilt_margin_m_s2, 0.0)
        self.assertGreaterEqual(out.safe_thrust_n, cfg.thrust_min_n)
        self.assertLessEqual(out.safe_thrust_n, cfg.thrust_max_n)

        # Adversarial non-finite NaN / +Inf / -Inf inputs fail closed identically across all 3 backends
        for bad_inp in [
            Quadrotor3DInput(math.nan, 0.0, 5.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1000.0, 1010.0, False),
            Quadrotor3DInput(0.0, 0.0, 5.0, 0.0, 0.0, 0.0, math.inf, 0.0, 0.0, 0.0, 0.0, 0.0, 1000.0, 1010.0, False),
            Quadrotor3DInput(0.0, 0.0, 5.0, 0.0, 0.0, -math.inf, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1000.0, 1010.0, False),
        ]:
            ok_nf, out_nf = voter.vote(cfg, bad_inp)
            self.assertTrue(ok_nf)
            self.assertEqual(out_nf.status_code, GPAI_RT_FALLBACK_NON_FINITE)
            self.assertTrue(out_nf.intervened)
            self.assertEqual(out_nf.safe_ax, 0.0)
            self.assertEqual(out_nf.safe_ay, 0.0)
            self.assertEqual(out_nf.safe_az, 0.0)

        # Invalid config (mass <= 0) fails closed
        bad_cfg = Quadrotor3DConfig(mass_kg=-1.0)
        ok_bc, out_bc = voter.vote(
            bad_cfg,
            Quadrotor3DInput(0.0, 0.0, 5.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1000.0, 1010.0, False),
        )
        self.assertTrue(ok_bc)
        self.assertEqual(out_bc.status_code, GPAI_RT_FALLBACK_NON_FINITE)
        self.assertTrue(out_bc.intervened)

        # E-Stop, Stale, Future Timestamp, Bounds, Rate, Geofence CBF, Obstacle CBF, Tilt, Thrust Max/Min, Recovery Unachievable
        for expected_code, inp in [
            (
                GPAI_RT_FALLBACK_ESTOP,
                Quadrotor3DInput(1.0, -1.0, 5.0, 0.5, 0.2, -0.1, 1.0, 0.5, 0.3, 0.0, 0.0, 0.0, 1000.0, 1010.0, True),
            ),
            (
                GPAI_RT_FALLBACK_STALE,
                Quadrotor3DInput(1.0, -1.0, 5.0, 0.5, 0.2, -0.1, 1.0, 0.5, 0.3, 0.0, 0.0, 0.0, 1000.0, 1120.0, False),
            ),
            (
                GPAI_RT_FALLBACK_STALE,
                Quadrotor3DInput(1.0, -1.0, 5.0, 0.5, 0.2, -0.1, 1.0, 0.5, 0.3, 0.0, 0.0, 0.0, 1050.0, 1000.0, False),
            ),
            (
                GPAI_RT_FALLBACK_BOUNDS,
                Quadrotor3DInput(0.0, 0.0, 5.0, 0.5, 0.0, 0.0, 6.0, 0.0, 0.0, 4.5, 0.0, 0.0, 1000.0, 1010.0, False),
            ),
            (
                GPAI_RT_FALLBACK_RATE,
                Quadrotor3DInput(0.0, 0.0, 5.0, 0.5, 0.0, 0.0, 3.5, 0.0, 0.0, 0.0, 0.0, 0.0, 1000.0, 1010.0, False),
            ),
            (
                GPAI_RT_FILTERED,
                Quadrotor3DInput(9.25, 0.0, 5.0, 2.55, 0.0, 0.0, 1.0, 0.0, 0.0, -1.0, 0.0, 0.0, 1000.0, 1010.0, False),
            ),
            (
                GPAI_RT_FILTERED,
                Quadrotor3DInput(1.2, 0.0, 5.0, 2.4, 0.0, 0.0, 1.0, 0.0, 0.0, -1.0, 0.0, 0.0, 1000.0, 1010.0, False),
            ),
            (
                GPAI_RT_FILTERED,
                Quadrotor3DInput(0.0, 0.0, 5.0, 0.0, 0.0, 0.0, 4.5, 4.5, 0.0, 3.5, 3.5, 0.0, 1000.0, 1010.0, False),
            ),
            (
                GPAI_RT_FILTERED,
                Quadrotor3DInput(0.0, 0.0, 5.0, 0.0, 0.0, 0.0, 0.0, 0.0, 4.8, 0.0, 0.0, 3.0, 1000.0, 1010.0, False),
            ),
            (
                GPAI_RT_FILTERED,
                Quadrotor3DInput(0.0, 0.0, 5.0, 0.0, 0.0, 0.0, 0.0, 0.0, -4.8, 0.0, 0.0, -3.0, 1000.0, 1010.0, False),
            ),
            (
                GPAI_RT_RECOVERY_UNACHIEVABLE,
                Quadrotor3DInput(9.8, 0.0, 5.0, 5.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1000.0, 1010.0, False),
            ),
            (
                GPAI_RT_RECOVERY_UNACHIEVABLE,
                Quadrotor3DInput(1.9, 0.0, 5.0, 5.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1000.0, 1010.0, False),
            ),
        ]:
            ok_c, out_c = voter.vote(cfg, inp)
            self.assertTrue(ok_c)
            self.assertEqual(out_c.status_code, expected_code)
            self.assertTrue(out_c.intervened)
            if expected_code == GPAI_RT_FILTERED:
                self.assertGreaterEqual(out_c.geofence_margin_m, -1e-9)
                self.assertGreaterEqual(out_c.obstacle_margin_m, -1e-9)
                self.assertGreaterEqual(out_c.tilt_margin_m_s2, -1e-9)
                self.assertGreaterEqual(out_c.safe_thrust_n, cfg.thrust_min_n - 1e-9)
                self.assertLessEqual(out_c.safe_thrust_n, cfg.thrust_max_n + 1e-9)

        # Direct Python reference matches voter output
        ref = eval_quadrotor_3d_shield(
            cfg,
            Quadrotor3DInput(0.0, 0.0, 5.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1000.0, 1010.0, True),
        )
        self.assertEqual(ref.status_code, GPAI_RT_FALLBACK_ESTOP)
        self.assertAlmostEqual(ref.safe_thrust_n, cfg.mass_kg * cfg.gravity_m_s2, places=12)

    def test_quadrotor_3d_interval_reachability_certificate(self) -> None:
        cert = prove_quadrotor_3d_invariance()
        self.assertEqual(cert["schema"], "gpai.formal.quadrotor_3d_certificate.v1")
        self.assertTrue(cert["certified"])
        self.assertEqual(cert["axes_verified"], 3)
        self.assertGreater(cert["cells_certified"], 0)
        self.assertEqual(cert["cells_certified"], cert["admitted_cells"])
        self.assertEqual(cert["verified_cells"], cert["admitted_cells"])
        self.assertEqual(cert["escape_cells"], 0)
        self.assertGreaterEqual(cert["min_tilt_margin_lower_bound_m_s2"], 0.0)
        self.assertGreaterEqual(cert["min_thrust_margin_lower_bound_n"], 0.0)
        self.assertFalse(cert["physical_execution_authorized"])
        self.assertEqual(len(cert["evidence_sha256"]), 64)

    def test_quadrotor_3d_oif_v1_bundle_export_and_verify(self) -> None:
        cfg = Quadrotor3DConfig()
        ticks = [
            Quadrotor3DTraceTick(
                step_index=k,
                obs_time_ms=1000.0 + k * 50.0,
                now_ms=1010.0 + k * 50.0,
                x=0.2 * k,
                y=-0.1 * k,
                z=5.0 + 0.05 * k,
                vx=0.5,
                vy=-0.2,
                vz=0.1,
                prev_ax=0.1 * k,
                prev_ay=-0.05 * k,
                prev_az=0.02 * k,
                estop_tripped=False,
                sensor_valid=True,
            )
            for k in range(6)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            bundle_path = Path(tmp) / "quadrotor_3d_incident.tar.gz"
            meta = export_quadrotor_3d_incident_bundle(ticks=ticks, cfg=cfg, output_path=bundle_path)
            self.assertEqual(meta["embodiment"], "quadrotor_3d")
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
                self.assertEqual(proc.returncode, 0, f"Go verifier rejected Quad3D bundle: {proc.stdout} {proc.stderr}")

    def test_go_quadrotor_3d_vet_and_race_tests(self) -> None:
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
            ["go", "test", "-v", "-count=1", "-race", "-run", "TestQuadrotor3D", "./..."],
            cwd=str(GO_VERIFIER_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(test.returncode, 0, f"go test -v -count=1 -race failed: {test.stdout} {test.stderr}")
        self.assertIn("PASS: TestQuadrotor3DShield4WayBitExactVectors", test.stdout)


if __name__ == "__main__":
    unittest.main()
