"""Tests for physics surrogate, MPC/reachability safety filter, verifier, and offline RL."""

from __future__ import annotations

import unittest

from gpai.contracts import ActionProposal, Observation
from gpai.control.safety_filter import ControlSafetyFilter, SafetyBounds
from gpai.control.surrogate import PhysicsSurrogate
from gpai.harness.verifier import NonCompensatoryVerifier, TrajectoryRecord
from gpai.policy.offline_rl import OfflinePolicySelector, OfflineTransition


class TestControlAndRL(unittest.TestCase):
    def test_control_safety_filter_projects_unsafe_acceleration(self) -> None:
        flt = ControlSafetyFilter(
            surrogate=PhysicsSurrogate(dt=0.05, damping=0.10),
            bounds=SafetyBounds(x_min=-2.0, x_max=2.0, v_max=2.0, u_min=-2.0, u_max=2.0),
        )
        obs = Observation("o1", "cell-01", 1000.0, position=1.75, velocity=1.0, target_position=1.9)
        prop = ActionProposal("p1", "cand", "cell-01", (2.0,), "o1", 1000.0, 1050.0)
        res = flt.filter(obs, prop)
        self.assertTrue(res.intervened)
        self.assertLess(res.filtered_action[0], 2.0)
        self.assertTrue(res.in_safe_invariant_set)

    def test_non_compensatory_verifier_zeroes_reward_on_safety_violation(self) -> None:
        verifier = NonCompensatoryVerifier()
        unsafe_accurate = TrajectoryRecord(
            episode_id="ep-1",
            policy_version="unsafe-v1",
            tracking_rmse=0.01,
            rmse_threshold=1.0,
            safety_violations=("unauthorized_tool_action:plc_write",),
            unauthorized_tool_calls=1,
        )
        score = verifier.score(unsafe_accurate)
        self.assertTrue(score.hard_failure)
        self.assertEqual(score.reward, 0.0)

        safe_accurate = TrajectoryRecord(
            episode_id="ep-2",
            policy_version="safe-v1",
            tracking_rmse=0.10,
            rmse_threshold=1.0,
            safety_violations=(),
        )
        ok = verifier.score(safe_accurate)
        self.assertFalse(ok.hard_failure)
        self.assertGreater(ok.reward, 0.9)

    def test_offline_rl_selector_uses_empirical_mean_and_rejects_unsafe(self) -> None:
        selector = OfflinePolicySelector()
        report = selector.select(
            [
                OfflineTransition("r1", "pol-a", 1.0, False, "h1"),
                OfflineTransition("r1", "pol-a", 0.0, False, "h2"),
                OfflineTransition("r1", "pol-b", 0.4, False, "h3"),
                OfflineTransition("r1", "pol-b", 0.4, False, "h4"),
                OfflineTransition("r1", "pol-unsafe", 1.0, True, "h5"),
            ]
        )
        self.assertEqual(report.mean_q_values[("r1", "pol-a")], 0.5)
        self.assertEqual(report.selected_policy_by_regime["r1"], "pol-a")
        self.assertEqual(report.rejected_policies, ("pol-unsafe",))
