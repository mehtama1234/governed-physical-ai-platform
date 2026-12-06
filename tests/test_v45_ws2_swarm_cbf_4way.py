"""v45.0.0 WS2 Tests: Multi-Robot Swarm & Multi-Agent Deconfliction 4-Way Bit-Exact Shield & Interval Prover."""

from __future__ import annotations

import math
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from gpai.release.policy_diff import verify_incident_bundle
from gpai.robotics.swarm_cbf import (
    SwarmConfig,
    SwarmInput,
    SwarmNVersionVoter,
    SwarmTraceTick,
    eval_swarm_shield,
    export_swarm_incident_bundle,
    prove_swarm_invariance,
    verify_swarm_3way_parity,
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


class TestV45WS2SwarmCBF4Way(unittest.TestCase):
    def test_swarm_cbf_3way_bit_exact_parity_5000(self) -> None:
        parity = verify_swarm_3way_parity(iterations=5000, seed=45)
        self.assertEqual(parity["schema"], "gpai.swarm_cbf_parity.v1")
        self.assertEqual(parity["iterations"], 5000)
        self.assertEqual(parity["disagreements"], 0)
        self.assertGreater(parity["interventions"], 0)
        self.assertEqual(len(parity["backends"]), 3)
        self.assertTrue(parity["bit_exact_3way_parity"])
        self.assertFalse(parity["physical_execution_authorized"])

    def test_swarm_cbf_fail_closed_and_barrier_modes_3way(self) -> None:
        voter = SwarmNVersionVoter()
        self.assertEqual(len(voter.backends), 3)
        cfg = SwarmConfig()

        # Nominal accepted
        ok, out = voter.vote(
            cfg,
            SwarmInput(
                px=0.0,
                py=0.0,
                vx=0.5,
                vy=0.1,
                cmd_vx=0.55,
                cmd_vy=0.12,
                prev_vx=0.5,
                prev_vy=0.1,
                neighbor_px=(3.5, -2.5, 0.0, 0.0),
                neighbor_py=(0.5, 2.0, 0.0, 0.0),
                neighbor_vx=(-0.2, 0.3, 0.0, 0.0),
                neighbor_vy=(0.0, -0.1, 0.0, 0.0),
                neighbor_alive=(1, 1, 1, 1),
                num_neighbors=2,
                obs_time_ms=1000.0,
                now_ms=1010.0,
                estop_tripped=False,
            ),
        )
        self.assertTrue(ok)
        self.assertEqual(out.status_code, GPAI_RT_ACCEPTED)
        self.assertFalse(out.intervened)
        self.assertGreater(out.min_clearance_m, 0.0)
        self.assertGreater(out.min_braking_margin_m, 0.0)

        # Adversarial non-finite NaN / +Inf / -Inf and invalid neighbor count fail closed across all 3 backends
        for bad_inp in [
            SwarmInput(math.nan, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            SwarmInput(0.0, 0.0, 0.0, 0.0, math.inf, 0.0, 0.0, 0.0),
            SwarmInput(
                0.0,
                0.0,
                0.0,
                0.0,
                0.0,
                0.0,
                0.0,
                0.0,
                neighbor_px=(-math.inf, 0.0, 0.0, 0.0),
                num_neighbors=1,
            ),
            SwarmInput(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, num_neighbors=5),
        ]:
            ok_nf, out_nf = voter.vote(cfg, bad_inp)
            self.assertTrue(ok_nf)
            self.assertEqual(out_nf.status_code, GPAI_RT_FALLBACK_NON_FINITE)
            self.assertTrue(out_nf.intervened)
            self.assertEqual(out_nf.safe_vx, 0.0)
            self.assertEqual(out_nf.safe_vy, 0.0)

        # Invalid config fails closed
        bad_cfg = SwarmConfig(min_separation_m=-0.2)
        ok_bc, out_bc = voter.vote(bad_cfg, SwarmInput(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
        self.assertTrue(ok_bc)
        self.assertEqual(out_bc.status_code, GPAI_RT_FALLBACK_NON_FINITE)
        self.assertTrue(out_bc.intervened)

        # Dead-neighbor fail-closed inflation test:
        # Same geometry where alive peer moving away is ACCEPTED,
        # but dead peer (alive=0) is treated as stationary obstacle + dead_neighbor_margin_m and FILTERED!
        alive_peer = SwarmInput(
            px=0.0,
            py=0.0,
            vx=0.8,
            vy=0.15,
            cmd_vx=0.95,
            cmd_vy=0.15,
            prev_vx=0.8,
            prev_vy=0.15,
            neighbor_px=(1.62, 0.0, 0.0, 0.0),
            neighbor_py=(0.1, 0.0, 0.0, 0.0),
            neighbor_vx=(1.2, 0.5, 0.0, 0.0),
            neighbor_vy=(0.8, 0.0, 0.0, 0.0),
            neighbor_alive=(1, 1, 1, 1),
            num_neighbors=1,
        )
        dead_peer = SwarmInput(
            px=0.0,
            py=0.0,
            vx=0.8,
            vy=0.15,
            cmd_vx=0.95,
            cmd_vy=0.15,
            prev_vx=0.8,
            prev_vy=0.15,
            neighbor_px=(1.62, 0.0, 0.0, 0.0),
            neighbor_py=(0.1, 0.0, 0.0, 0.0),
            neighbor_vx=(1.2, 0.5, 0.0, 0.0),
            neighbor_vy=(0.8, 0.0, 0.0, 0.0),
            neighbor_alive=(0, 1, 1, 1),
            num_neighbors=1,
        )
        ok_a, out_a = voter.vote(cfg, alive_peer)
        ok_d, out_d = voter.vote(cfg, dead_peer)
        self.assertTrue(ok_a and ok_d)
        self.assertEqual(out_a.status_code, GPAI_RT_ACCEPTED)
        self.assertEqual(out_a.dead_neighbor_count, 0)
        self.assertEqual(out_d.status_code, GPAI_RT_FILTERED)
        self.assertEqual(out_d.dead_neighbor_count, 1)
        self.assertGreaterEqual(out_d.min_clearance_m, 0.0)
        self.assertGreaterEqual(out_d.min_braking_margin_m, 0.0)

        # Reciprocal head-on right-hand tie-breaking test (prevents symmetric deadlock):
        ego_east = SwarmInput(
            px=0.0,
            py=0.0,
            vx=0.9,
            vy=0.0,
            cmd_vx=1.05,
            cmd_vy=0.0,
            prev_vx=0.9,
            prev_vy=0.0,
            neighbor_px=(1.45, 0.0, 0.0, 0.0),
            neighbor_py=(0.0, 0.0, 0.0, 0.0),
            neighbor_vx=(-0.9, 0.0, 0.0, 0.0),
            neighbor_vy=(0.0, 0.0, 0.0, 0.0),
            neighbor_alive=(1, 1, 1, 1),
            num_neighbors=1,
        )
        peer_west = SwarmInput(
            px=1.45,
            py=0.0,
            vx=-0.9,
            vy=0.0,
            cmd_vx=-1.05,
            cmd_vy=0.0,
            prev_vx=-0.9,
            prev_vy=0.0,
            neighbor_px=(0.0, 0.0, 0.0, 0.0),
            neighbor_py=(0.0, 0.0, 0.0, 0.0),
            neighbor_vx=(0.9, 0.0, 0.0, 0.0),
            neighbor_vy=(0.0, 0.0, 0.0, 0.0),
            neighbor_alive=(1, 1, 1, 1),
            num_neighbors=1,
        )
        ok_e, out_e = voter.vote(cfg, ego_east)
        ok_w, out_w = voter.vote(cfg, peer_west)
        self.assertTrue(ok_e and ok_w)
        self.assertEqual(out_e.status_code, GPAI_RT_FILTERED)
        self.assertEqual(out_w.status_code, GPAI_RT_FILTERED)
        self.assertGreater(out_e.tie_break_deflection_m_s, 0.0)
        self.assertLess(out_e.safe_vy, 0.0)  # Right-hand of East is South (-y)
        self.assertGreater(out_w.safe_vy, 0.0)  # Right-hand of West is North (+y)
        self.assertAlmostEqual(out_e.safe_vy, -out_w.safe_vy, places=12)

        # E-Stop, Stale, Future Timestamp, Bounds, Rate, Pairwise CBF, Recovery Unachievable
        for expected_code, inp in [
            (
                GPAI_RT_FALLBACK_ESTOP,
                SwarmInput(0.0, 0.0, 0.5, 0.0, 0.5, 0.0, 0.5, 0.0, estop_tripped=True),
            ),
            (
                GPAI_RT_FALLBACK_STALE,
                SwarmInput(0.0, 0.0, 0.5, 0.0, 0.5, 0.0, 0.5, 0.0, obs_time_ms=1000.0, now_ms=1120.0),
            ),
            (
                GPAI_RT_FALLBACK_STALE,
                SwarmInput(0.0, 0.0, 0.5, 0.0, 0.5, 0.0, 0.5, 0.0, obs_time_ms=1050.0, now_ms=1000.0),
            ),
            (
                GPAI_RT_FALLBACK_BOUNDS,
                SwarmInput(0.0, 0.0, 1.9, 0.0, 2.05, 0.0, 1.9, 0.0),
            ),
            (
                GPAI_RT_FALLBACK_RATE,
                SwarmInput(0.0, 0.0, 0.2, 0.0, 0.9, 0.0, 0.2, 0.0),
            ),
            (
                GPAI_RT_FILTERED,
                SwarmInput(
                    0.0,
                    0.0,
                    0.9,
                    0.2,
                    1.05,
                    0.2,
                    0.9,
                    0.2,
                    neighbor_px=(1.35, 0.0, 0.0, 0.0),
                    neighbor_py=(0.25, 0.0, 0.0, 0.0),
                    neighbor_vx=(-0.5, 0.0, 0.0, 0.0),
                    neighbor_vy=(0.0, 0.0, 0.0, 0.0),
                    num_neighbors=1,
                ),
            ),
            (
                GPAI_RT_RECOVERY_UNACHIEVABLE,
                SwarmInput(
                    0.0,
                    0.0,
                    1.6,
                    0.0,
                    1.6,
                    0.0,
                    1.6,
                    0.0,
                    neighbor_px=(1.25, 0.0, 0.0, 0.0),
                    neighbor_py=(0.0, 0.0, 0.0, 0.0),
                    neighbor_vx=(-1.0, 0.0, 0.0, 0.0),
                    neighbor_vy=(0.0, 0.0, 0.0, 0.0),
                    num_neighbors=1,
                ),
            ),
        ]:
            ok_c, out_c = voter.vote(cfg, inp)
            self.assertTrue(ok_c)
            self.assertEqual(out_c.status_code, expected_code)
            self.assertTrue(out_c.intervened)

        # Direct Python reference sanity
        ref = eval_swarm_shield(cfg, SwarmInput(0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, estop_tripped=True))
        self.assertEqual(ref.status_code, GPAI_RT_FALLBACK_ESTOP)
        self.assertEqual(ref.safe_vx, 0.0)
        self.assertEqual(ref.safe_vy, 0.0)

    def test_swarm_pairwise_interval_reachability_certificate(self) -> None:
        cert = prove_swarm_invariance()
        self.assertEqual(cert["schema"], "gpai.formal.swarm_cbf_certificate.v1")
        self.assertTrue(cert["certified"])
        self.assertEqual(cert["modes_verified"], 2)
        self.assertEqual(cert["max_neighbors_supported"], 4)
        self.assertGreater(cert["cells_certified"], 0)
        self.assertEqual(cert["cells_certified"], cert["admitted_cells"])
        self.assertEqual(cert["verified_cells"], cert["admitted_cells"])
        self.assertEqual(cert["escape_cells"], 0)
        self.assertGreater(cert["min_dead_inflation_lower_bound_m"], 0.0)
        self.assertGreaterEqual(cert["min_next_clearance_lower_bound_m"], 0.0)
        self.assertFalse(cert["physical_execution_authorized"])
        self.assertEqual(len(cert["evidence_sha256"]), 64)

    def test_swarm_oif_v1_bundle_export_and_verify(self) -> None:
        cfg = SwarmConfig()
        ticks = [
            SwarmTraceTick(
                step_index=k,
                obs_time_ms=1000.0 + k * 50.0,
                now_ms=1010.0 + k * 50.0,
                px=0.1 * k,
                py=0.0,
                vx=0.5,
                vy=0.0,
                cmd_vx=0.5,
                cmd_vy=0.0,
                prev_vx=0.5,
                prev_vy=0.0,
                num_neighbors=2,
                neighbor_px=(3.0 - 0.05 * k, -2.0, 0.0, 0.0),
                neighbor_py=(0.0, 1.5, 0.0, 0.0),
                neighbor_vx=(-0.5, 0.0, 0.0, 0.0),
                neighbor_vy=(0.0, 0.0, 0.0, 0.0),
                neighbor_alive=(1, 0, 1, 1),
                estop_tripped=False,
                sensor_valid=True,
            )
            for k in range(6)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            bundle_path = Path(tmp) / "swarm_cbf_incident.tar.gz"
            meta = export_swarm_incident_bundle(ticks=ticks, cfg=cfg, output_path=bundle_path)
            self.assertEqual(meta["embodiment"], "swarm_cbf_2d")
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
                self.assertEqual(proc.returncode, 0, f"Go verifier rejected Swarm bundle: {proc.stdout} {proc.stderr}")

    def test_go_swarm_vet_and_race_tests(self) -> None:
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
            ["go", "test", "-v", "-count=1", "-race", "-run", "TestSwarm", "./..."],
            cwd=str(GO_VERIFIER_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(test.returncode, 0, f"go test -v -count=1 -race failed: {test.stdout} {test.stderr}")
        self.assertIn("PASS: TestSwarmShield4WayBitExactVectors", test.stdout)


if __name__ == "__main__":
    unittest.main()
