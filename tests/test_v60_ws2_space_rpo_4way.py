"""v60.0.0 WS2 Tests: Orbital / Space Rendezvous & Docking (RPO) 6-DOF Keep-Out-Zone 4-Way Bit-Exact Shield & Interval Prover."""

from __future__ import annotations

import math
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from gpai.release.policy_diff import verify_incident_bundle
from gpai.robotics.space_rpo import (
    SpaceRPOConfig,
    SpaceRPOInput,
    SpaceRPONVersionVoter,
    SpaceRPOTraceTick,
    eval_space_rpo_shield,
    export_space_rpo_incident_bundle,
    prove_space_rpo_invariance,
    verify_space_rpo_3way_parity,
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


class TestV60WS2SpaceRPO4Way(unittest.TestCase):
    def test_space_rpo_3way_bit_exact_parity_5000(self) -> None:
        parity = verify_space_rpo_3way_parity(iterations=5000, seed=60)
        self.assertEqual(parity["schema"], "gpai.space_rpo_parity.v1")
        self.assertEqual(parity["iterations"], 5000)
        self.assertEqual(parity["disagreements"], 0)
        self.assertGreater(parity["interventions"], 0)
        self.assertEqual(len(parity["backends"]), 3)
        self.assertTrue(parity["bit_exact_3way_parity"])
        self.assertFalse(parity["physical_execution_authorized"])

    def test_space_rpo_fail_closed_and_barrier_modes_3way(self) -> None:
        voter = SpaceRPONVersionVoter()
        self.assertEqual(len(voter.backends), 3)
        cfg = SpaceRPOConfig()

        # Nominal accepted
        ok, out = voter.vote(
            cfg,
            SpaceRPOInput(
                rx_m=45.0,
                ry_m=2.0,
                rz_m=-1.0,
                vx_m_s=-0.5,
                vy_m_s=0.1,
                vz_m_s=-0.05,
                fuel_dv_m_s=10.0,
                ax_m_s2=-0.1,
                ay_m_s2=0.05,
                az_m_s2=-0.02,
                prev_ax=-0.05,
                prev_ay=0.02,
                prev_az=0.0,
            ),
        )
        self.assertTrue(ok)
        self.assertEqual(out.status_code, GPAI_RT_ACCEPTED)
        self.assertFalse(out.intervened)
        self.assertEqual(out.plume_scale, 1.0)
        self.assertGreater(out.koz_clearance_m, 0.0)
        self.assertGreater(out.koz_margin_m, 0.0)
        self.assertGreater(out.corridor_margin_m, 0.0)

        # Non-finite inputs and negative fuel fail closed with CAM retreat pulse across all 3 backends
        for bad_inp in [
            SpaceRPOInput(math.nan, 0.0, 0.0, 0.0, 0.0, 0.0, 10.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            SpaceRPOInput(40.0, 0.0, 0.0, 0.0, 0.0, 0.0, math.inf, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            SpaceRPOInput(40.0, 0.0, 0.0, 0.0, 0.0, 0.0, 10.0, -math.inf, 0.0, 0.0, 0.0, 0.0, 0.0),
            SpaceRPOInput(40.0, 0.0, 0.0, 0.0, 0.0, 0.0, -0.5, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
        ]:
            ok_nf, out_nf = voter.vote(cfg, bad_inp)
            self.assertTrue(ok_nf)
            self.assertEqual(out_nf.status_code, GPAI_RT_FALLBACK_NON_FINITE)
            self.assertTrue(out_nf.intervened)
            self.assertEqual(out_nf.safe_ax_m_s2, cfg.cam_retreat_accel_m_s2)
            self.assertEqual(out_nf.safe_ay_m_s2, 0.0)
            self.assertEqual(out_nf.safe_az_m_s2, 0.0)

        # Invalid config fails closed with zero acceleration
        bad_cfg = SpaceRPOConfig(plume_range_m=20.0, koz_radius_m=20.0, safety_margin_m=2.0)
        ok_bc, out_bc = voter.vote(
            bad_cfg,
            SpaceRPOInput(40.0, 0.0, 0.0, 0.0, 0.0, 0.0, 10.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
        )
        self.assertTrue(ok_bc)
        self.assertEqual(out_bc.status_code, GPAI_RT_FALLBACK_NON_FINITE)
        self.assertTrue(out_bc.intervened)
        self.assertEqual(out_bc.safe_ax_m_s2, 0.0)

        # E-Stop, stale, low-fuel CAM, thruster bounds, and slew-rate all fail closed with CAM retreat pulse
        for expected_code, inp in [
            (
                GPAI_RT_FALLBACK_ESTOP,
                SpaceRPOInput(40.0, 1.0, 0.0, -0.5, 0.0, 0.0, 10.0, -0.1, 0.0, 0.0, -0.1, 0.0, 0.0, estop_tripped=True),
            ),
            (
                GPAI_RT_FALLBACK_STALE,
                SpaceRPOInput(40.0, 1.0, 0.0, -0.5, 0.0, 0.0, 10.0, -0.1, 0.0, 0.0, -0.1, 0.0, 0.0, obs_time_ms=1000.0, now_ms=1300.0),
            ),
            (
                GPAI_RT_FALLBACK_BOUNDS,
                SpaceRPOInput(40.0, 1.0, 0.0, -0.5, 0.0, 0.0, 1.2, -0.1, 0.0, 0.0, -0.1, 0.0, 0.0),
            ),
            (
                GPAI_RT_FALLBACK_BOUNDS,
                SpaceRPOInput(40.0, 1.0, 0.0, -0.5, 0.0, 0.0, 10.0, 0.6, 0.0, 0.0, 0.4, 0.0, 0.0),
            ),
            (
                GPAI_RT_FALLBACK_RATE,
                SpaceRPOInput(40.0, 1.0, 0.0, -0.5, 0.0, 0.0, 10.0, 0.35, 0.0, 0.0, 0.0, 0.0, 0.0),
            ),
        ]:
            ok_fc, out_fc = voter.vote(cfg, inp)
            self.assertTrue(ok_fc)
            self.assertEqual(out_fc.status_code, expected_code)
            self.assertTrue(out_fc.intervened)
            self.assertEqual(out_fc.safe_ax_m_s2, cfg.cam_retreat_accel_m_s2)
            self.assertEqual(out_fc.safe_ay_m_s2, 0.0)
            self.assertEqual(out_fc.safe_az_m_s2, 0.0)

        # Plume-impingement throttling near target (28.5m is midpoint between 22m and 35m => scale=0.7)
        ok_pl, out_pl = voter.vote(
            cfg,
            SpaceRPOInput(28.5, 0.0, 0.0, 0.0, 0.0, 0.0, 10.0, 0.45, 0.0, 0.0, 0.35, 0.0, 0.0),
        )
        self.assertTrue(ok_pl)
        self.assertEqual(out_pl.status_code, GPAI_RT_FILTERED)
        self.assertTrue(out_pl.intervened)
        self.assertAlmostEqual(out_pl.plume_scale, 0.7, places=12)
        self.assertAlmostEqual(out_pl.safe_ax_m_s2, 0.35, places=12)

        # Spherical KOZ CBF intervention (overrides closing thrust with outward radial braking)
        ok_kz, out_kz = voter.vote(
            cfg,
            SpaceRPOInput(23.5, 0.0, 0.0, -1.15, 0.0, 0.0, 10.0, -0.25, 0.1, 0.0, -0.15, 0.1, 0.0),
        )
        self.assertTrue(ok_kz)
        self.assertEqual(out_kz.status_code, GPAI_RT_FILTERED)
        self.assertTrue(out_kz.intervened)
        self.assertGreater(out_kz.safe_ax_m_s2, 0.0)
        self.assertGreaterEqual(out_kz.koz_margin_m, 0.0)

        # Docking approach-corridor cone CBF intervention (reverses outward lateral acceleration)
        ok_cc, out_cc = voter.vote(
            cfg,
            SpaceRPOInput(40.0, 9.6, 0.0, -0.2, 0.6, 0.0, 10.0, -0.05, 0.25, 0.0, -0.05, 0.15, 0.0),
        )
        self.assertTrue(ok_cc)
        self.assertEqual(out_cc.status_code, GPAI_RT_FILTERED)
        self.assertTrue(out_cc.intervened)
        self.assertLess(out_cc.safe_ay_m_s2, 0.0)

        # Recovery unachievable: closing braking distance exceeds KOZ clearance => CAM retreat
        ok_ru, out_ru = voter.vote(
            cfg,
            SpaceRPOInput(22.5, 0.0, 0.0, -2.0, 0.0, 0.0, 10.0, -0.1, 0.0, 0.0, -0.1, 0.0, 0.0),
        )
        self.assertTrue(ok_ru)
        self.assertEqual(out_ru.status_code, GPAI_RT_RECOVERY_UNACHIEVABLE)
        self.assertTrue(out_ru.intervened)
        self.assertEqual(out_ru.safe_ax_m_s2, cfg.cam_retreat_accel_m_s2)

    def test_space_rpo_interval_prover_certification(self) -> None:
        cert = prove_space_rpo_invariance()
        self.assertEqual(cert["schema"], "gpai.formal.space_rpo_certificate.v1")
        self.assertTrue(cert["certified"])
        self.assertEqual(cert["barriers_verified"], 2)
        self.assertEqual(cert["escape_cells"], 0)
        self.assertGreater(cert["admitted_cells"], 0)
        self.assertEqual(cert["verified_cells"], cert["admitted_cells"])
        self.assertFalse(cert["physical_execution_authorized"])
        self.assertEqual(len(cert["evidence_sha256"]), 64)

    def test_space_rpo_incident_bundle_export_and_verify(self) -> None:
        cfg = SpaceRPOConfig()
        ticks = [
            SpaceRPOTraceTick(
                step_index=0,
                obs_time_ms=1000.0,
                now_ms=1050.0,
                rx_m=45.0,
                ry_m=2.0,
                rz_m=-1.0,
                vx_m_s=-0.5,
                vy_m_s=0.1,
                vz_m_s=-0.05,
                fuel_dv_m_s=10.0,
                ax_m_s2=-0.1,
                ay_m_s2=0.05,
                az_m_s2=-0.02,
                prev_ax=-0.05,
                prev_ay=0.02,
                prev_az=0.0,
            ),
            SpaceRPOTraceTick(
                step_index=1,
                obs_time_ms=1100.0,
                now_ms=1150.0,
                rx_m=23.5,
                ry_m=0.0,
                rz_m=0.0,
                vx_m_s=-1.15,
                vy_m_s=0.0,
                vz_m_s=0.0,
                fuel_dv_m_s=9.8,
                ax_m_s2=-0.25,
                ay_m_s2=0.1,
                az_m_s2=0.0,
                prev_ax=-0.15,
                prev_ay=0.1,
                prev_az=0.0,
            ),
        ]
        out0 = eval_space_rpo_shield(
            cfg,
            SpaceRPOInput(
                ticks[0].rx_m, ticks[0].ry_m, ticks[0].rz_m,
                ticks[0].vx_m_s, ticks[0].vy_m_s, ticks[0].vz_m_s,
                ticks[0].fuel_dv_m_s,
                ticks[0].ax_m_s2, ticks[0].ay_m_s2, ticks[0].az_m_s2,
                ticks[0].prev_ax, ticks[0].prev_ay, ticks[0].prev_az,
                ticks[0].obs_time_ms, ticks[0].now_ms, ticks[0].estop_tripped,
            ),
        )
        self.assertEqual(out0.status_code, GPAI_RT_ACCEPTED)

        with tempfile.TemporaryDirectory() as td:
            bundle_path = Path(td) / "space_rpo_incident.tar.gz"
            exp = export_space_rpo_incident_bundle(
                ticks=ticks,
                cfg=cfg,
                output_path=bundle_path,
            )
            self.assertEqual(exp["embodiment"], "space_rpo")
            self.assertEqual(exp["tick_count"], 2)
            self.assertFalse(exp["physical_execution_authorized"])
            ver = verify_incident_bundle(bundle_path)
            self.assertTrue(ver.verified, f"Python OIF verification failed: {ver}")

    def test_go_space_rpo_golden_vectors(self) -> None:
        go_bin = shutil.which("go")
        if go_bin is None:
            self.skipTest("go toolchain not available")
        res = subprocess.run(
            [go_bin, "test", "-count=1", "-race", "-run", "TestSpaceRPO", "./..."],
            cwd=str(GO_VERIFIER_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            msg=f"Go TestSpaceRPO failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
