"""Tests for the v10.1.0 Developer Experience (DX) Pack: gpai.shield_policy, gpai init, and runnable examples."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from gpai import scaffold_project, shield_policy


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestDXEasyAPIAndExamples(unittest.TestCase):
    def test_shield_policy_1d_and_6dof_fail_closed(self) -> None:
        # 1D conveyor mode catches hallucinations, NaN, missing state, stale obs, and E-Stop
        safe_1d = shield_policy(lambda p, v: 999.0 if p > 0 else -1.0 * p, embodiment="conveyor_1d", max_action=2.0)
        d_ok = safe_1d(-0.5, 0.0, prev_action=0.0, obs_time_ms=1000.0, now_ms=1010.0, sensor_valid=True)
        self.assertFalse(d_ok.intervened)
        self.assertEqual(d_ok.reason, "accepted")

        # Omitting safety-critical timestamps/prev_action MUST fail closed (never fabricate defaults)
        d_missing = safe_1d(-0.5, 0.0)
        self.assertTrue(d_missing.intervened)
        self.assertEqual(d_missing.safe_action, 0.0)
        self.assertEqual(d_missing.reason, "missing_required_observation_state")

        d_hal = safe_1d(0.5, 0.0, prev_action=0.0, obs_time_ms=1000.0, now_ms=1010.0, sensor_valid=True)
        self.assertTrue(d_hal.intervened)
        self.assertEqual(d_hal.reason, "action_out_of_bounds")
        self.assertLessEqual(abs(d_hal.safe_action), 2.0)

        safe_nan = shield_policy(lambda p, v: float("nan"), embodiment="conveyor_1d")
        d_nan = safe_nan(0.0, 0.0, prev_action=0.0, obs_time_ms=1000.0, now_ms=1010.0)
        self.assertTrue(d_nan.intervened)
        self.assertEqual(d_nan.safe_action, 0.0)

        # 6-DOF arm mode enforces ISO/TS 15066 CBF and rejects missing human_xyz
        safe_6d = shield_policy(lambda q: (10.0, -10.0, 10.0, 0.0, 0.0, 0.0), embodiment="arm_6dof", max_action=1.5)
        d_6d_missing = safe_6d((0.0, 0.45, -0.35, 0.0, 0.2, 0.0))
        self.assertTrue(d_6d_missing.intervened)
        self.assertEqual(d_6d_missing.reason, "missing_required_observation_state")

        d_6d = safe_6d(
            (0.0, 0.45, -0.35, 0.0, 0.2, 0.0),
            human_xyz=(0.85, 0.30, 0.55),
            obs_time_ms=1000.0,
            now_ms=1010.0,
        )
        self.assertTrue(d_6d.intervened)
        self.assertEqual(len(d_6d.safe_action), 6)
        self.assertTrue(all(abs(v) <= 1.5 + 1e-6 for v in d_6d.safe_action))

    def test_gpai_init_scaffolds_and_protects_existing_files(self) -> None:
        env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "my-cobot-cell"
            created = scaffold_project(proj, embodiment="arm_6dof")
            self.assertEqual(len(created), 3)
            with self.assertRaises(FileExistsError):
                scaffold_project(proj, embodiment="arm_6dof", force=False)
            # With force=True it succeeds
            scaffold_project(proj, embodiment="arm_6dof", force=True)
            res = subprocess.run(
                [sys.executable, str(proj / "run_safe.py")],
                cwd=str(proj),
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("embodiment=arm_6dof", res.stdout)

    def test_all_four_persona_examples_execute_cleanly(self) -> None:
        env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
        examples = (
            "examples/01_wrap_your_ai_in_10_lines.py",
            "examples/02_ros2_live_client.py",
            "examples/03_vla_action_chunk_firewall.py",
            "examples/04_auditor_offline_verify.py",
        )
        for rel in examples:
            res = subprocess.run(
                [sys.executable, str(REPO_ROOT / rel)],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(res.returncode, 0, f"Example {rel} failed: {res.stderr}")
