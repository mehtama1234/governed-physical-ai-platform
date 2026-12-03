"""v18.0.0 End-to-End Tests: 123D Self-Play RL -> OIF-v1 -> N-Version Shield -> Cross-Rig Envelope -> Prebuilt Action Fast Path."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from gpai.sim.self_play_bridge import run_self_play_governance_bridge


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestV18SelfPlayBridgeAndDistribution(unittest.TestCase):
    def test_self_play_reward_hacker_blocked_by_shield_and_pr_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "sp_out"
            rep = run_self_play_governance_bridge(repo_root=REPO_ROOT, output_dir=out_dir)
            self.assertTrue(rep.passed, f"Self-play bridge failed: {rep}")
            self.assertTrue(rep.candidate_wins_naive_aggregate)
            self.assertGreater(rep.candidate_aggregate_score, rep.baseline_aggregate_score)
            self.assertTrue(rep.oif_bundle_verified_python)
            self.assertTrue(rep.oif_bundle_verified_go)
            self.assertTrue(rep.regression_detected)
            self.assertGreater(rep.new_candidate_interventions, 0)
            self.assertGreater(rep.unshielded_boundary_violations, 0)
            self.assertEqual(rep.shielded_boundary_violations, 0)
            self.assertTrue(rep.cross_rig_promotion_blocked)
            self.assertFalse(rep.physical_execution_authorized)
            self.assertTrue((out_dir / "selfplay_123d_nearmiss.tar.gz").is_file())
            self.assertTrue((out_dir / "baseline_outputs.jsonl").is_file())
            self.assertTrue((out_dir / "candidate_reward_hacker_outputs.jsonl").is_file())

    def test_cli_self_play_bridge_runs_cleanly(self) -> None:
        env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
        proc = subprocess.run(
            [sys.executable, "-m", "gpai.cli", "self-play-bridge"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr}")
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["passed"])
        self.assertTrue(payload["regression_detected"])
        self.assertFalse(payload["physical_execution_authorized"])

    def test_action_yml_supports_prebuilt_binary_sha256_verification(self) -> None:
        action_txt = (REPO_ROOT / ".github" / "actions" / "gpai-policy-gate" / "action.yml").read_text(encoding="utf-8")
        self.assertIn("use-prebuilt-binary", action_txt)
        self.assertIn("SHA256SUMS.txt", action_txt)
        self.assertIn("old-envelope", action_txt)
        self.assertIn("new-envelope", action_txt)


if __name__ == "__main__":
    unittest.main()
