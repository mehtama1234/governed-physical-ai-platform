"""Tests for Live Counterfactual Shadow-Canary Evaluator (V3 Epic 6)."""

from __future__ import annotations

import unittest

from gpai.contracts import Observation
from gpai.policy import CandidatePolicy, ReferenceLQRPolicy
from gpai.policy.shadow_evaluator import ShadowCandidateEvaluator


class TestShadowCandidateEvaluator(unittest.TestCase):
    def test_safe_candidate_approved_and_unsafe_candidate_blocked_zero_actuator_impact(self) -> None:
        baseline = ReferenceLQRPolicy(version="baseline-v1")
        safe_cand = CandidatePolicy(version="cand-safe", kp=1.1, kd=1.4)
        unsafe_cand = CandidatePolicy(version="cand-unsafe", kp=18.0, kd=0.1)

        ev = ShadowCandidateEvaluator(baseline=baseline, candidates=[safe_cand, unsafe_cand])
        pos, vel = -1.0, 0.0
        for step in range(50):
            obs = Observation(
                observation_id=f"obs-{step}",
                asset_id="cell-shadow-01",
                timestamp_ms=1000.0 + step * 50.0,
                position=pos,
                velocity=vel,
                target_position=0.8,
            )
            ev.observe(obs)
            u = baseline.propose(obs, proposal_id=f"act-{step}").action[0]
            pos = pos + vel * 0.05 + 0.5 * u * 0.0025
            vel = 0.995 * vel + u * 0.05

        rep = ev.report()
        self.assertEqual(rep.actuator_commands_modified, 0)
        by_ver = {c.policy_version: c for c in rep.candidates}
        self.assertTrue(by_ver["cand-safe"].approved_for_promotion, f"Expected safe approved: {by_ver['cand-safe']}")
        self.assertEqual(by_ver["cand-safe"].counterfactual_violations, 0)

        self.assertFalse(by_ver["cand-unsafe"].approved_for_promotion)
        self.assertGreater(by_ver["cand-unsafe"].counterfactual_violations, 0)


if __name__ == "__main__":
    unittest.main()
