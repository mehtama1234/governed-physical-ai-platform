"""v50.0.0 WS2 Tests: Subsea / Maritime AUV 3D Buoyancy, Depth & Current-Disturbance 4-Way Bit-Exact Shield & Interval Prover."""

from __future__ import annotations

import math
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from gpai.release.policy_diff import verify_incident_bundle
from gpai.robotics.auv_3d import (
    AUV3DConfig,
    AUV3DInput,
    AUV3DNVersionVoter,
    AUV3DTraceTick,
    eval_auv_3d_shield,
    export_auv_3d_incident_bundle,
    prove_auv_3d_invariance,
    verify_auv_3d_3way_parity,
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


class TestV50WS2AUV3D4Way(unittest.TestCase):
    def test_auv_3d_3way_bit_exact_parity_5000(self) -> None:
        parity = verify_auv_3d_3way_parity(iterations=5000, seed=50)
        self.assertEqual(parity["schema"], "gpai.auv_3d_parity.v1")
        self.assertEqual(parity["iterations"], 5000)
        self.assertEqual(parity["disagreements"], 0)
        self.assertGreater(parity["interventions"], 0)
        self.assertEqual(len(parity["backends"]), 3)
        self.assertTrue(parity["bit_exact_3way_parity"])
        self.assertFalse(parity["physical_execution_authorized"])

    def test_auv_3d_fail_closed_and_barrier_modes_3way(self) -> None:
        voter = AUV3DNVersionVoter()
        self.assertEqual(len(voter.backends), 3)
        cfg = AUV3DConfig()

        # Nominal accepted
        ok, out = voter.vote(
            cfg,
            AUV3DInput(
                x=10.0,
                y=-5.0,
                depth_z=30.0,
                vx=0.5,
                vy=-0.2,
                vz=0.1,
                cur_x=0.1,
                cur_y=-0.05,
                cur_z=0.0,
                seabed_z_m=120.0,
                ax=0.2,
                ay=-0.1,
                az=0.05,
                prev_ax=0.1,
                prev_ay=-0.1,
                prev_az=0.0,
            ),
        )
        self.assertTrue(ok)
        self.assertEqual(out.status_code, GPAI_RT_ACCEPTED)
        self.assertFalse(out.intervened)
        self.assertGreater(out.depth_margin_m, 0.0)
        self.assertGreater(out.seabed_margin_m, 0.0)
        self.assertGreater(out.tether_margin_m, 0.0)

        # Non-finite inputs fail closed with positive-buoyancy ascent across all 3 backends
        for bad_inp in [
            AUV3DInput(math.nan, 0.0, 30.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 120.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            AUV3DInput(0.0, 0.0, 30.0, 0.0, 0.0, 0.0, math.inf, 0.0, 0.0, 120.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            AUV3DInput(0.0, 0.0, 30.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, -math.inf, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            AUV3DInput(0.0, 0.0, 30.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 120.0, math.nan, 0.0, 0.0, 0.0, 0.0, 0.0),
        ]:
            ok_nf, out_nf = voter.vote(cfg, bad_inp)
            self.assertTrue(ok_nf)
            self.assertEqual(out_nf.status_code, GPAI_RT_FALLBACK_NON_FINITE)
            self.assertTrue(out_nf.intervened)
            self.assertEqual(out_nf.safe_ax, 0.0)
            self.assertEqual(out_nf.safe_ay, 0.0)
            self.assertEqual(out_nf.safe_az, -cfg.safe_ascent_accel_m_s2)

        # Invalid config fails closed
        bad_cfg = AUV3DConfig(min_depth_m=20.0, max_depth_m=10.0)
        ok_bc, out_bc = voter.vote(
            bad_cfg,
            AUV3DInput(0.0, 0.0, 15.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 120.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
        )
        self.assertTrue(ok_bc)
        self.assertEqual(out_bc.status_code, GPAI_RT_FALLBACK_NON_FINITE)
        self.assertTrue(out_bc.intervened)
        self.assertEqual(out_bc.safe_az, 0.0)

        # E-Stop, stale, bounds, rate all fail closed with positive-buoyancy safe ascent
        for expected_code, inp in [
            (
                GPAI_RT_FALLBACK_ESTOP,
                AUV3DInput(10.0, 0.0, 40.0, 0.4, 0.0, 0.2, 0.0, 0.0, 0.0, 120.0, 0.1, 0.0, 0.1, 0.1, 0.0, 0.1, estop_tripped=True),
            ),
            (
                GPAI_RT_FALLBACK_STALE,
                AUV3DInput(10.0, 0.0, 40.0, 0.4, 0.0, 0.2, 0.0, 0.0, 0.0, 120.0, 0.1, 0.0, 0.1, 0.1, 0.0, 0.1, obs_time_ms=1000.0, now_ms=1150.0),
            ),
            (
                GPAI_RT_FALLBACK_BOUNDS,
                AUV3DInput(10.0, 0.0, 40.0, 0.4, 0.0, 0.0, 0.0, 0.0, 0.0, 120.0, 2.5, 0.0, 0.0, 1.9, 0.0, 0.0),
            ),
            (
                GPAI_RT_FALLBACK_RATE,
                AUV3DInput(10.0, 0.0, 40.0, 0.4, 0.0, 0.0, 0.0, 0.0, 0.0, 120.0, 1.2, 0.0, 0.0, 0.0, 0.0, 0.0),
            ),
        ]:
            ok_fc, out_fc = voter.vote(cfg, inp)
            self.assertTrue(ok_fc)
            self.assertEqual(out_fc.status_code, expected_code)
            self.assertTrue(out_fc.intervened)
            self.assertEqual(out_fc.safe_ax, 0.0)
            self.assertEqual(out_fc.safe_ay, 0.0)
            self.assertEqual(out_fc.safe_az, -cfg.safe_ascent_accel_m_s2)

        # Seabed terrain-clearance CBF filtering
        ok_sb, out_sb = voter.vote(
            cfg,
            AUV3DInput(5.0, 5.0, 51.3, 0.2, 0.0, 1.4, 0.0, 0.0, 0.1, 55.0, 0.0, 0.0, 0.5, 0.0, 0.0, 0.2),
        )
        self.assertTrue(ok_sb)
        self.assertEqual(out_sb.status_code, GPAI_RT_FILTERED)
        self.assertTrue(out_sb.intervened)
        self.assertLess(out_sb.safe_az, 0.0)
        self.assertGreaterEqual(out_sb.seabed_margin_m, 0.0)

        # Horizontal tether-radius geofence CBF with current-disturbance feedforward compensation
        ok_cc, out_cc = voter.vote(
            cfg,
            AUV3DInput(40.0, 0.0, 30.0, 0.3, 0.0, 0.0, 1.4, 0.0, 0.0, 120.0, 0.2, 0.0, 0.0, 0.1, 0.0, 0.0),
        )
        self.assertTrue(ok_cc)
        self.assertEqual(out_cc.status_code, GPAI_RT_FILTERED)
        self.assertTrue(out_cc.intervened)
        self.assertGreater(out_cc.current_comp_norm_m_s2, 0.0)
        self.assertLess(out_cc.safe_ax, 0.2)

        # Recovery unachievable: seabed and tether braking distance exceeded
        ok_rs, out_rs = voter.vote(
            cfg,
            AUV3DInput(5.0, 0.0, 51.8, 0.0, 0.0, 2.2, 0.0, 0.0, 0.0, 55.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
        )
        self.assertTrue(ok_rs)
        self.assertEqual(out_rs.status_code, GPAI_RT_RECOVERY_UNACHIEVABLE)
        self.assertTrue(out_rs.intervened)
        self.assertEqual(out_rs.safe_az, -cfg.max_accel_m_s2)

        ok_rt, out_rt = voter.vote(
            cfg,
            AUV3DInput(49.5, 0.0, 30.0, 2.4, 0.0, 0.0, 0.0, 0.0, 0.0, 120.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
        )
        self.assertTrue(ok_rt)
        self.assertEqual(out_rt.status_code, GPAI_RT_RECOVERY_UNACHIEVABLE)
        self.assertTrue(out_rt.intervened)
        self.assertEqual(out_rt.safe_ax, -cfg.max_accel_m_s2)

    def test_auv_3d_interval_prover_certification(self) -> None:
        cert = prove_auv_3d_invariance()
        self.assertEqual(cert["schema"], "gpai.formal.auv_3d_certificate.v1")
        self.assertTrue(cert["certified"])
        self.assertEqual(cert["barriers_verified"], 4)
        self.assertEqual(cert["escape_cells"], 0)
        self.assertGreater(cert["admitted_cells"], 0)
        self.assertEqual(cert["verified_cells"], cert["admitted_cells"])
        self.assertFalse(cert["physical_execution_authorized"])
        self.assertEqual(len(cert["evidence_sha256"]), 64)

    def test_auv_3d_incident_bundle_export_and_verify(self) -> None:
        cfg = AUV3DConfig()
        ticks = [
            AUV3DTraceTick(
                step_index=0,
                obs_time_ms=1000.0,
                now_ms=1010.0,
                x=10.0,
                y=0.0,
                depth_z=30.0,
                vx=0.5,
                vy=0.0,
                vz=0.1,
                cur_x=0.2,
                cur_y=0.0,
                cur_z=0.0,
                seabed_z_m=120.0,
                ax=0.1,
                ay=0.0,
                az=0.0,
                prev_ax=0.0,
                prev_ay=0.0,
                prev_az=0.0,
            ),
            AUV3DTraceTick(
                step_index=1,
                obs_time_ms=1100.0,
                now_ms=1110.0,
                x=40.0,
                y=0.0,
                depth_z=51.3,
                vx=0.4,
                vy=0.0,
                vz=1.4,
                cur_x=1.4,
                cur_y=0.0,
                cur_z=0.1,
                seabed_z_m=55.0,
                ax=0.2,
                ay=0.0,
                az=0.5,
                prev_ax=0.1,
                prev_ay=0.0,
                prev_az=0.2,
            ),
        ]
        # Verify Python reference evaluates cleanly on trace ticks
        out0 = eval_auv_3d_shield(
            cfg,
            AUV3DInput(
                ticks[0].x, ticks[0].y, ticks[0].depth_z,
                ticks[0].vx, ticks[0].vy, ticks[0].vz,
                ticks[0].cur_x, ticks[0].cur_y, ticks[0].cur_z,
                ticks[0].seabed_z_m,
                ticks[0].ax, ticks[0].ay, ticks[0].az,
                ticks[0].prev_ax, ticks[0].prev_ay, ticks[0].prev_az,
                ticks[0].obs_time_ms, ticks[0].now_ms, ticks[0].estop_tripped,
            ),
        )
        self.assertEqual(out0.status_code, GPAI_RT_ACCEPTED)

        with tempfile.TemporaryDirectory() as td:
            bundle_path = Path(td) / "auv_3d_incident.tar.gz"
            exp = export_auv_3d_incident_bundle(
                ticks=ticks,
                cfg=cfg,
                output_path=bundle_path,
            )
            self.assertEqual(exp["embodiment"], "auv_3d")
            self.assertEqual(exp["tick_count"], 2)
            self.assertFalse(exp["physical_execution_authorized"])
            ver = verify_incident_bundle(bundle_path)
            self.assertTrue(ver.verified, f"Python OIF verification failed: {ver}")

    def test_go_auv_3d_golden_vectors(self) -> None:
        go_bin = shutil.which("go")
        if go_bin is None:
            self.skipTest("go toolchain not available")
        res = subprocess.run(
            [go_bin, "test", "-count=1", "-race", "-run", "TestAUV3D", "./..."],
            cwd=str(GO_VERIFIER_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            msg=f"Go TestAUV3D failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
