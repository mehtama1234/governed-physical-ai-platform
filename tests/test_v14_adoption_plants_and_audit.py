"""End-to-end tests for v14.0.0: Multi-Industry Plants, Real Trace Ingestion, GitHub Action & Adversarial Self-Audit."""

from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.release.policy_diff import diff_policies_on_bundle, verify_incident_bundle
from gpai.release.self_audit import run_adversarial_self_audit
from gpai.release.trace_ingest import ingest_csv_to_oif, ingest_ndjson_to_oif
from gpai.sim.industrial_plants import (
    CSTRSafetyFilter,
    CSTRState,
    GridBatteryState,
    GridInverterSafetyFilter,
    QuadrotorSafetyFilter,
    QuadrotorState,
    run_multi_industry_plant_benchmark,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
GO_EXE = "gpai-oif-verify.exe" if platform.system().lower().startswith("win") else "gpai-oif-verify"
GO_VERIFIER = REPO_ROOT / "native" / "gpai_oif_verifier" / GO_EXE


class TestV14AdoptionPlantsAndSelfAudit(unittest.TestCase):
    def test_multi_industry_nonlinear_plants_block_adversarial_ai(self) -> None:
        rep = run_multi_industry_plant_benchmark(steps=40)
        self.assertTrue(rep.passed)
        self.assertEqual(rep.cstr_violations, 0)
        self.assertGreater(rep.cstr_interventions, 0)
        self.assertEqual(rep.grid_violations, 0)
        self.assertGreater(rep.grid_interventions, 0)
        self.assertEqual(rep.quad_violations, 0)
        self.assertGreater(rep.quad_interventions, 0)
        self.assertFalse(rep.physical_execution_authorized)

        # Direct NaN fail-closed checks on all 3 filters
        u_c, i_c, _ = CSTRSafetyFilter().filter(CSTRState(), float("nan"))
        self.assertTrue(i_c and u_c == 1.0)
        p_g, i_g, _ = GridInverterSafetyFilter().filter(GridBatteryState(), float("nan"))
        self.assertTrue(i_g and p_g == 0.0)
        a_q, i_q, _ = QuadrotorSafetyFilter().filter(QuadrotorState(), float("nan"))
        self.assertTrue(i_q and a_q == 0.0)

    def test_csv_and_ros2_ndjson_ingest_verified_by_python_and_go(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            priv, pub = generate_ed25519_keypair(tmp_p / "keys")

            # 1. CSV telemetry log
            csv_path = tmp_p / "robot_run.csv"
            csv_path.write_text(
                "step_index,obs_time_ms,now_ms,position,velocity,target_position,prev_action,estop_tripped,sensor_valid\n"
                "0,1000.0,1010.0,-0.2,0.1,0.5,0.0,false,true\n"
                "1,1050.0,1060.0,-0.1,0.1,0.5,0.1,false,true\n"
                "2,1100.0,1110.0,0.3,0.1,0.5,0.1,false,true\n",
                encoding="utf-8",
            )
            csv_bundle = tmp_p / "from_csv.tar.gz"
            m_csv = ingest_csv_to_oif(csv_path=csv_path, output_path=csv_bundle, private_key_path=priv)
            self.assertTrue(m_csv["verified"])
            self.assertTrue(verify_incident_bundle(csv_bundle, trusted_public_key_pem=pub.read_text(encoding="utf-8")).verified)

            # 2. ROS 2 bag JSON-lines export
            nd_path = tmp_p / "ros2_export.jsonl"
            nd_path.write_text(
                "\n".join(
                    [
                        json.dumps({"timestamp_ns": 1_000_000_000, "topic": "/joint_states", "msg": {"position": -0.2, "velocity": 0.1, "target_position": 0.5, "prev_action": 0.0}}),
                        json.dumps({"timestamp_ns": 1_050_000_000, "topic": "/joint_states", "msg": {"position": 0.3, "velocity": 0.1, "target_position": 0.5, "prev_action": 0.1}}),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            nd_bundle = tmp_p / "from_ros2.tar.gz"
            m_nd = ingest_ndjson_to_oif(ndjson_path=nd_path, output_path=nd_bundle)
            self.assertTrue(m_nd["verified"])

            # Verify BOTH ingested bundles with independent Go binary
            if GO_VERIFIER.is_file():
                p1 = subprocess.run([str(GO_VERIFIER), "--pubkey", str(pub), str(csv_bundle)], capture_output=True, text=True, check=False)
                self.assertEqual(p1.returncode, 0, p1.stdout)
                p2 = subprocess.run([str(GO_VERIFIER), str(nd_bundle)], capture_output=True, text=True, check=False)
                self.assertEqual(p2.returncode, 0, p2.stdout)

            # Policy diff works directly on ingested bundle
            diff = diff_policies_on_bundle(
                bundle_path=csv_bundle,
                baseline_policy=lambda p, v, t: max(-1.5, min(1.5, 0.8 * (t - p) - 0.3 * v)),
                candidate_policy=lambda p, v, t: 9.0 if p > 0.2 else 0.8 * (t - p) - 0.3 * v,
            )
            self.assertTrue(diff.regression_detected)
            self.assertIsNotNone(diff.first_divergence)
            assert diff.first_divergence is not None
            self.assertEqual(diff.first_divergence.step_index, 2)

    def test_automated_adversarial_self_audit_passes_all_8_checks(self) -> None:
        rep = run_adversarial_self_audit(REPO_ROOT)
        self.assertTrue(rep.all_passed, f"Self-audit failures: {[c for c in rep.checks if not c.passed]}")
        self.assertEqual(rep.passed_count, 8)
        self.assertFalse(rep.physical_execution_authorized)

    def test_github_action_policy_gate_exists(self) -> None:
        action = REPO_ROOT / ".github" / "actions" / "gpai-policy-gate" / "action.yml"
        self.assertTrue(action.is_file())
        txt = action.read_text(encoding="utf-8")
        self.assertIn("regression-suite", txt)
        self.assertIn("envelope-diff", txt)
        self.assertIn("gpai-oif-verify", txt)

    def test_cli_self_audit_and_plants_bench(self) -> None:
        env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
        r1 = subprocess.run([sys.executable, "-m", "gpai.cli", "self-audit"], cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, check=True)
        self.assertTrue(json.loads(r1.stdout)["all_passed"])
        r2 = subprocess.run([sys.executable, "-m", "gpai.cli", "plants-bench"], cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, check=True)
        self.assertTrue(json.loads(r2.stdout)["passed"])
