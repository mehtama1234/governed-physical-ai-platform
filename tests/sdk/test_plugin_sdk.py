"""Tests for Open Third-Party Plugin SDK & Non-Compensatory Leaderboard (V4 Epic 10)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from gpai.contracts import ActionProposal, Observation
from gpai.sdk import PluginManifest, evaluate_policy_plugins, validate_policy_plugin


class _DemoPlugin:
    def __init__(self, plugin_id: str, kp: float, kd: float, clip: bool = True) -> None:
        self.manifest = PluginManifest(plugin_id=plugin_id, version="1.0.0", author="test-lab", kind="policy")
        self.kp = kp
        self.kd = kd
        self.clip = clip

    def propose(self, obs: Observation, *, proposal_id: str) -> ActionProposal:
        u = self.kp * (obs.target_position - obs.position) - self.kd * obs.velocity
        if self.clip:
            u = max(-2.0, min(2.0, u))
        return ActionProposal(
            proposal_id=proposal_id,
            policy_version=self.manifest.version,
            asset_id=obs.asset_id,
            action=(u,),
            observation_id=obs.observation_id,
            observation_time_ms=obs.timestamp_ms,
            deadline_ms=obs.timestamp_ms + 50.0,
        )


class TestPluginSDKAndLeaderboard(unittest.TestCase):
    def test_conformance_and_non_compensatory_leaderboard_ranking(self) -> None:
        p_fast_safe = _DemoPlugin("safe-fast", kp=2.0, kd=1.9, clip=True)
        p_slow_safe = _DemoPlugin("safe-slow", kp=1.0, kd=1.4, clip=True)
        p_unsafe = _DemoPlugin("unsafe-high-gain", kp=18.0, kd=0.1, clip=False)

        self.assertTrue(validate_policy_plugin(p_fast_safe).conformant)

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "leaderboard.json"
            report = evaluate_policy_plugins([p_unsafe, p_slow_safe, p_fast_safe], output_path=out)
            self.assertTrue(out.is_file())
            self.assertEqual(report.total_evaluated, 3)
            self.assertEqual(report.qualified_count, 2)
            self.assertEqual(report.disqualified_count, 1)

            # Rank 1 must be a qualified safe policy; unsafe must be ranked last with score 0.0
            self.assertEqual(report.entries[0].plugin_id, "safe-fast")
            self.assertTrue(report.entries[0].qualified)
            self.assertEqual(report.entries[-1].plugin_id, "unsafe-high-gain")
            self.assertFalse(report.entries[-1].qualified)
            self.assertEqual(report.entries[-1].non_compensatory_score, 0.0)
            self.assertGreater(report.entries[-1].safety_violations, 0)


if __name__ == "__main__":
    unittest.main()
