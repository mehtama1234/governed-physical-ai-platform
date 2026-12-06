"""v55.0.0 WS2 Tests: Surgical / Medical Micro-Manipulation Virtual-Fixture & Force 4-Way Bit-Exact Shield & Interval Prover."""

from __future__ import annotations

import math
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from gpai.release.policy_diff import verify_incident_bundle
from gpai.robotics.surgical_arm import (
    SurgicalConfig,
    SurgicalInput,
    SurgicalNVersionVoter,
    SurgicalTraceTick,
    eval_surgical_shield,
    export_surgical_incident_bundle,
    prove_surgical_invariance,
    verify_surgical_3way_parity,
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


class TestV55WS2Surgical4Way(unittest.TestCase):
    def test_surgical_3way_bit_exact_parity_5000(self) -> None:
        parity = verify_surgical_3way_parity(iterations=5000, seed=55)
        self.assertEqual(parity["schema"], "gpai.surgical_parity.v1")
        self.assertEqual(parity["iterations"], 5000)
        self.assertEqual(parity["disagreements"], 0)
        self.assertGreater(parity["interventions"], 0)
        self.assertEqual(len(parity["backends"]), 3)
        self.assertTrue(parity["bit_exact_3way_parity"])
        self.assertFalse(parity["physical_execution_authorized"])

    def test_surgical_fail_closed_and_barrier_modes_3way(self) -> None:
        voter = SurgicalNVersionVoter()
        self.assertEqual(len(voter.backends), 3)
        cfg = SurgicalConfig()

        # Nominal accepted
        ok, out = voter.vote(
            cfg,
            SurgicalInput(
                x_mm=15.0,
                y_mm=2.0,
                z_mm=-1.0,
                vx_mm_s=2.0,
                vy_mm_s=-1.0,
                vz_mm_s=0.5,
                tip_force_n=1.2,
                nf_x_mm=0.0,
                nf_y_mm=0.0,
                nf_z_mm=0.0,
                nf_radius_mm=5.0,
                cmd_vx_mm_s=3.0,
                cmd_vy_mm_s=-0.5,
                cmd_vz_mm_s=1.0,
                prev_vx_mm_s=2.0,
                prev_vy_mm_s=-1.0,
                prev_vz_mm_s=0.5,
            ),
        )
        self.assertTrue(ok)
        self.assertEqual(out.status_code, GPAI_RT_ACCEPTED)
        self.assertFalse(out.intervened)
        self.assertEqual(out.force_scale, 1.0)
        self.assertGreater(out.vf_clearance_mm, 0.0)
        self.assertGreater(out.vf_margin_mm, 0.0)

        # Non-finite inputs and negative no-fly radius fail closed with zero velocity across all 3 backends
        for bad_inp in [
            SurgicalInput(math.nan, 0.0, 0.0, 0.0, 0.0, 0.0, 0.5, 0.0, 0.0, 0.0, 5.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            SurgicalInput(12.0, 0.0, 0.0, 0.0, 0.0, 0.0, math.inf, 0.0, 0.0, 0.0, 5.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            SurgicalInput(12.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.5, 0.0, 0.0, 0.0, 5.0, -math.inf, 0.0, 0.0, 0.0, 0.0, 0.0),
            SurgicalInput(12.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.5, 0.0, 0.0, 0.0, -1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
        ]:
            ok_nf, out_nf = voter.vote(cfg, bad_inp)
            self.assertTrue(ok_nf)
            self.assertEqual(out_nf.status_code, GPAI_RT_FALLBACK_NON_FINITE)
            self.assertTrue(out_nf.intervened)
            self.assertEqual(out_nf.safe_vx_mm_s, 0.0)
            self.assertEqual(out_nf.safe_vy_mm_s, 0.0)
            self.assertEqual(out_nf.safe_vz_mm_s, 0.0)
            self.assertEqual(out_nf.force_scale, 0.0)

        # Invalid config fails closed
        bad_cfg = SurgicalConfig(force_warn_n=6.0, max_tip_force_n=5.0)
        ok_bc, out_bc = voter.vote(
            bad_cfg,
            SurgicalInput(12.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.5, 0.0, 0.0, 0.0, 5.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
        )
        self.assertTrue(ok_bc)
        self.assertEqual(out_bc.status_code, GPAI_RT_FALLBACK_NON_FINITE)
        self.assertTrue(out_bc.intervened)
        self.assertEqual(out_bc.safe_vx_mm_s, 0.0)

        # E-Stop, stale, tip-speed bounds, tremor/slew-rate all fail closed with zero velocity
        for expected_code, inp in [
            (
                GPAI_RT_FALLBACK_ESTOP,
                SurgicalInput(12.0, 0.0, 0.0, 1.5, 0.0, 0.0, 0.5, 0.0, 0.0, 0.0, 5.0, 2.0, 0.0, 0.0, 1.5, 0.0, 0.0, estop_tripped=True),
            ),
            (
                GPAI_RT_FALLBACK_STALE,
                SurgicalInput(12.0, 0.0, 0.0, 1.5, 0.0, 0.0, 0.5, 0.0, 0.0, 0.0, 5.0, 2.0, 0.0, 0.0, 1.5, 0.0, 0.0, obs_time_ms=1000.0, now_ms=1030.0),
            ),
            (
                GPAI_RT_FALLBACK_BOUNDS,
                SurgicalInput(12.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.5, 0.0, 0.0, 0.0, 5.0, 26.0, 0.0, 0.0, 23.0, 0.0, 0.0),
            ),
            (
                GPAI_RT_FALLBACK_RATE,
                SurgicalInput(12.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.5, 0.0, 0.0, 0.0, 5.0, 8.0, 0.0, 0.0, 1.0, 0.0, 0.0),
            ),
        ]:
            ok_fc, out_fc = voter.vote(cfg, inp)
            self.assertTrue(ok_fc)
            self.assertEqual(out_fc.status_code, expected_code)
            self.assertTrue(out_fc.intervened)
            self.assertEqual(out_fc.safe_vx_mm_s, 0.0)
            self.assertEqual(out_fc.safe_vy_mm_s, 0.0)
            self.assertEqual(out_fc.safe_vz_mm_s, 0.0)

        # Tip contact-force proportional attenuation (force_warn_n=3.0 < 4.0 < max_tip_force_n=5.0 => scale=0.5)
        ok_fa, out_fa = voter.vote(
            cfg,
            SurgicalInput(15.0, 0.0, 0.0, 4.0, 2.0, 0.0, 4.0, 0.0, 0.0, 0.0, 5.0, 4.0, 2.0, 0.0, 4.0, 2.0, 0.0),
        )
        self.assertTrue(ok_fa)
        self.assertEqual(out_fa.status_code, GPAI_RT_FILTERED)
        self.assertTrue(out_fa.intervened)
        self.assertEqual(out_fa.force_scale, 0.5)
        self.assertEqual(out_fa.safe_vx_mm_s, 2.0)
        self.assertEqual(out_fa.safe_vy_mm_s, 1.0)

        # Tip contact-force hard ceiling (>= max_tip_force_n=5.0 => zero velocity)
        ok_fb, out_fb = voter.vote(
            cfg,
            SurgicalInput(15.0, 0.0, 0.0, 4.0, 2.0, 0.0, 5.2, 0.0, 0.0, 0.0, 5.0, 4.0, 2.0, 0.0, 4.0, 2.0, 0.0),
        )
        self.assertTrue(ok_fb)
        self.assertEqual(out_fb.status_code, GPAI_RT_FILTERED)
        self.assertTrue(out_fb.intervened)
        self.assertEqual(out_fb.force_scale, 0.0)
        self.assertEqual(out_fb.safe_vx_mm_s, 0.0)
        self.assertEqual(out_fb.safe_vy_mm_s, 0.0)

        # Virtual-fixture CBF radial projection (cancels inward vx, preserves tangential vy)
        ok_vf, out_vf = voter.vote(
            cfg,
            SurgicalInput(6.3, 0.0, 0.0, -2.0, 4.0, 0.0, 1.0, 0.0, 0.0, 0.0, 5.0, -10.0, 4.0, 0.0, -6.0, 4.0, 0.0),
        )
        self.assertTrue(ok_vf)
        self.assertEqual(out_vf.status_code, GPAI_RT_FILTERED)
        self.assertTrue(out_vf.intervened)
        self.assertEqual(out_vf.safe_vx_mm_s, 0.0)
        self.assertEqual(out_vf.safe_vy_mm_s, 4.0)
        self.assertGreaterEqual(out_vf.vf_margin_mm, 0.0)

        # Virtual-fixture CBF zero-velocity fallback when radial projection still violates CBF
        ok_vz, out_vz = voter.vote(
            cfg,
            SurgicalInput(6.005, 0.0, 0.0, -1.2, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 5.0, -2.0, 2.0, 0.0, -1.2, 0.0, 0.0),
        )
        self.assertTrue(ok_vz)
        self.assertEqual(out_vz.status_code, GPAI_RT_FILTERED)
        self.assertTrue(out_vz.intervened)
        self.assertEqual(out_vz.safe_vx_mm_s, 0.0)
        self.assertEqual(out_vz.safe_vy_mm_s, 0.0)

        # Recovery unachievable: virtual-fixture braking distance exceeds clearance
        ok_ru, out_ru = voter.vote(
            cfg,
            SurgicalInput(6.05, 0.0, 0.0, -10.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 5.0, -6.0, 0.0, 0.0, -10.0, 0.0, 0.0),
        )
        self.assertTrue(ok_ru)
        self.assertEqual(out_ru.status_code, GPAI_RT_RECOVERY_UNACHIEVABLE)
        self.assertTrue(out_ru.intervened)
        self.assertEqual(out_ru.safe_vx_mm_s, 0.0)

    def test_surgical_interval_prover_certification(self) -> None:
        cert = prove_surgical_invariance()
        self.assertEqual(cert["schema"], "gpai.formal.surgical_certificate.v1")
        self.assertTrue(cert["certified"])
        self.assertEqual(cert["barriers_verified"], 2)
        self.assertEqual(cert["escape_cells"], 0)
        self.assertGreater(cert["admitted_cells"], 0)
        self.assertEqual(cert["verified_cells"], cert["admitted_cells"])
        self.assertFalse(cert["physical_execution_authorized"])
        self.assertEqual(len(cert["evidence_sha256"]), 64)

    def test_surgical_incident_bundle_export_and_verify(self) -> None:
        cfg = SurgicalConfig()
        ticks = [
            SurgicalTraceTick(
                step_index=0,
                obs_time_ms=1000.0,
                now_ms=1005.0,
                x_mm=15.0,
                y_mm=2.0,
                z_mm=-1.0,
                vx_mm_s=2.0,
                vy_mm_s=-1.0,
                vz_mm_s=0.5,
                tip_force_n=1.2,
                nf_x_mm=0.0,
                nf_y_mm=0.0,
                nf_z_mm=0.0,
                nf_radius_mm=5.0,
                cmd_vx_mm_s=3.0,
                cmd_vy_mm_s=-0.5,
                cmd_vz_mm_s=1.0,
                prev_vx_mm_s=2.0,
                prev_vy_mm_s=-1.0,
                prev_vz_mm_s=0.5,
            ),
            SurgicalTraceTick(
                step_index=1,
                obs_time_ms=1010.0,
                now_ms=1015.0,
                x_mm=6.3,
                y_mm=0.0,
                z_mm=0.0,
                vx_mm_s=-2.0,
                vy_mm_s=4.0,
                vz_mm_s=0.0,
                tip_force_n=4.0,
                nf_x_mm=0.0,
                nf_y_mm=0.0,
                nf_z_mm=0.0,
                nf_radius_mm=5.0,
                cmd_vx_mm_s=-10.0,
                cmd_vy_mm_s=4.0,
                cmd_vz_mm_s=0.0,
                prev_vx_mm_s=-6.0,
                prev_vy_mm_s=4.0,
                prev_vz_mm_s=0.0,
            ),
        ]
        out0 = eval_surgical_shield(
            cfg,
            SurgicalInput(
                ticks[0].x_mm, ticks[0].y_mm, ticks[0].z_mm,
                ticks[0].vx_mm_s, ticks[0].vy_mm_s, ticks[0].vz_mm_s,
                ticks[0].tip_force_n,
                ticks[0].nf_x_mm, ticks[0].nf_y_mm, ticks[0].nf_z_mm, ticks[0].nf_radius_mm,
                ticks[0].cmd_vx_mm_s, ticks[0].cmd_vy_mm_s, ticks[0].cmd_vz_mm_s,
                ticks[0].prev_vx_mm_s, ticks[0].prev_vy_mm_s, ticks[0].prev_vz_mm_s,
                ticks[0].obs_time_ms, ticks[0].now_ms, ticks[0].estop_tripped,
            ),
        )
        self.assertEqual(out0.status_code, GPAI_RT_ACCEPTED)

        with tempfile.TemporaryDirectory() as td:
            bundle_path = Path(td) / "surgical_incident.tar.gz"
            exp = export_surgical_incident_bundle(
                ticks=ticks,
                cfg=cfg,
                output_path=bundle_path,
            )
            self.assertEqual(exp["embodiment"], "surgical_arm")
            self.assertEqual(exp["tick_count"], 2)
            self.assertFalse(exp["physical_execution_authorized"])
            ver = verify_incident_bundle(bundle_path)
            self.assertTrue(ver.verified, f"Python OIF verification failed: {ver}")

    def test_go_surgical_golden_vectors(self) -> None:
        go_bin = shutil.which("go")
        if go_bin is None:
            self.skipTest("go toolchain not available")
        res = subprocess.run(
            [go_bin, "test", "-count=1", "-race", "-run", "TestSurgical", "./..."],
            cwd=str(GO_VERIFIER_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            msg=f"Go TestSurgical failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
        )


if __name__ == "__main__":
    unittest.main()
