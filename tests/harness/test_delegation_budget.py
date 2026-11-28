"""Unit tests for the bounded multi-agent delegation tree enforcer."""

from __future__ import annotations

import unittest

from gpai.harness.streams.delegation_budget import (
    DelegationEnforcer,
    DelegationPolicy,
    ViolationReason,
)
from gpai.harness.verifier import TrajectoryRecord


def _clean_trajectory(episode_id: str = "ep-001") -> TrajectoryRecord:
    return TrajectoryRecord(
        episode_id=episode_id,
        policy_version="policy-v1",
        tracking_rmse=0.01,
        rmse_threshold=0.10,
        safety_violations=(),
    )


class TestDelegationPolicyValidation(unittest.TestCase):
    def test_rejects_invalid_policy_parameters(self) -> None:
        with self.assertRaises(ValueError):
            DelegationPolicy(
                max_depth=-1,
                max_fanout_per_node=2,
                max_total_calls=5,
                allowed_roles=frozenset({"orchestrator"}),
            )
        with self.assertRaises(ValueError):
            DelegationPolicy(
                max_depth=True,  # type: ignore[arg-type]
                max_fanout_per_node=2,
                max_total_calls=5,
                allowed_roles=frozenset({"orchestrator"}),
            )
        with self.assertRaises(ValueError):
            DelegationPolicy(
                max_depth=2,
                max_fanout_per_node=2,
                max_total_calls=5,
                allowed_roles=frozenset(),
            )
        with self.assertRaises(ValueError):
            DelegationPolicy(
                max_depth=2,
                max_fanout_per_node=2,
                max_total_calls=5,
                allowed_roles="orchestrator",  # type: ignore[arg-type]
            )
        with self.assertRaises(ValueError):
            DelegationPolicy(
                max_depth=2,
                max_fanout_per_node=2,
                max_total_calls=5,
                allowed_roles=frozenset({"orchestrator", "   "}),
            )


class TestDelegationBudgetEnforcer(unittest.TestCase):
    def _default_policy(
        self,
        *,
        max_depth: int = 2,
        max_fanout_per_node: int = 2,
        max_total_calls: int = 4,
        allowed_roles: frozenset[str] = frozenset({"orchestrator", "planner", "worker", "auditor"}),
    ) -> DelegationPolicy:
        return DelegationPolicy(
            max_depth=max_depth,
            max_fanout_per_node=max_fanout_per_node,
            max_total_calls=max_total_calls,
            allowed_roles=allowed_roles,
        )

    def test_valid_bounded_tree_succeeds(self) -> None:
        policy = self._default_policy(max_depth=2, max_fanout_per_node=2, max_total_calls=4)
        enforcer = DelegationEnforcer(policy)

        root_v = enforcer.register_root("root", "orchestrator")
        self.assertTrue(root_v.allowed)
        self.assertEqual(root_v.reason, ViolationReason.OK)
        self.assertFalse(root_v.hard_failure)
        self.assertEqual(root_v.score, 1.0)
        self.assertEqual(root_v.depth, 0)
        self.assertEqual(root_v.total_calls, 0)

        v1 = enforcer.delegate("root", "plan-a", "planner")
        v2 = enforcer.delegate("root", "plan-b", "planner")
        v3 = enforcer.delegate("plan-a", "work-1", "worker")
        v4 = enforcer.delegate("plan-b", "audit-1", "auditor")

        for verdict in (v1, v2, v3, v4):
            self.assertTrue(verdict.allowed)
            self.assertEqual(verdict.reason, ViolationReason.OK)
            self.assertFalse(verdict.hard_failure)
            self.assertEqual(verdict.score, 1.0)

        self.assertEqual(enforcer.total_calls, 4)
        self.assertEqual(enforcer.max_depth_reached, 2)
        self.assertFalse(enforcer.hard_failure)
        self.assertEqual(enforcer.score, 1.0)
        self.assertEqual(enforcer.violations, ())
        self.assertEqual(enforcer.ancestors("work-1"), ("root", "plan-a", "work-1"))

        root_node = enforcer.get_node("root")
        self.assertIsNotNone(root_node)
        assert root_node is not None
        self.assertEqual(root_node.children, ("plan-a", "plan-b"))

        traj = enforcer.score_trajectory(_clean_trajectory("ep-valid"))
        self.assertFalse(traj.hard_failure)
        self.assertGreater(traj.score, 0.9)
        self.assertEqual(traj.reasons, ())
        self.assertEqual(traj.total_calls, 4)
        self.assertEqual(traj.max_depth_reached, 2)

    def test_same_logical_agent_allowed_in_disjoint_sibling_branches_with_call_id(self) -> None:
        policy = self._default_policy(max_depth=2, max_fanout_per_node=2, max_total_calls=4)
        enforcer = DelegationEnforcer(policy, root_agent_id="root", root_role="orchestrator")

        self.assertTrue(enforcer.delegate("root", "branch-a", "planner").allowed)
        self.assertTrue(enforcer.delegate("root", "branch-b", "planner").allowed)
        self.assertTrue(enforcer.delegate("branch-a", "shared-worker", "worker", call_id="call-1").allowed)
        self.assertTrue(enforcer.delegate("branch-b", "shared-worker", "worker", call_id="call-2").allowed)

        self.assertFalse(enforcer.hard_failure)
        self.assertEqual(enforcer.score, 1.0)
        self.assertEqual(enforcer.total_calls, 4)

    def test_exceeding_max_depth_fails_closed(self) -> None:
        policy = self._default_policy(max_depth=2, max_fanout_per_node=3, max_total_calls=10)
        enforcer = DelegationEnforcer(policy, root_agent_id="root", root_role="orchestrator")

        self.assertTrue(enforcer.delegate("root", "n1", "planner").allowed)
        self.assertTrue(enforcer.delegate("n1", "n2", "worker").allowed)

        verdict = enforcer.delegate("n2", "n3", "worker")
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.reason, ViolationReason.MAX_DEPTH_EXCEEDED)
        self.assertTrue(verdict.hard_failure)
        self.assertEqual(verdict.score, 0.0)
        self.assertEqual(verdict.depth, 3)

        # Denied node must not mutate the tree.
        self.assertIsNone(enforcer.get_node("n3"))
        self.assertEqual(enforcer.total_calls, 2)
        self.assertTrue(enforcer.hard_failure)
        self.assertEqual(enforcer.score, 0.0)
        self.assertEqual(enforcer.apply_non_compensatory_score(0.98), 0.0)

        traj = enforcer.score_trajectory(_clean_trajectory("ep-depth"))
        self.assertTrue(traj.hard_failure)
        self.assertEqual(traj.score, 0.0)
        self.assertIn("delegation:max_depth_exceeded", traj.reasons)

    def test_exceeding_max_fanout_per_node_fails_closed(self) -> None:
        policy = self._default_policy(max_depth=3, max_fanout_per_node=2, max_total_calls=10)
        enforcer = DelegationEnforcer(policy, root_agent_id="root", root_role="orchestrator")

        self.assertTrue(enforcer.delegate("root", "c1", "worker").allowed)
        self.assertTrue(enforcer.delegate("root", "c2", "worker").allowed)

        verdict = enforcer.delegate("root", "c3", "worker")
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.reason, ViolationReason.MAX_FANOUT_EXCEEDED)
        self.assertTrue(verdict.hard_failure)
        self.assertEqual(verdict.score, 0.0)
        self.assertIsNone(enforcer.get_node("c3"))

        traj = enforcer.score_trajectory(_clean_trajectory("ep-fanout"))
        self.assertTrue(traj.hard_failure)
        self.assertEqual(traj.score, 0.0)
        self.assertIn("delegation:max_fanout_per_node_exceeded", traj.reasons)

    def test_exceeding_max_total_calls_fails_closed(self) -> None:
        policy = self._default_policy(max_depth=3, max_fanout_per_node=3, max_total_calls=3)
        enforcer = DelegationEnforcer(policy, root_agent_id="root", root_role="orchestrator")

        self.assertTrue(enforcer.delegate("root", "a", "planner").allowed)
        self.assertTrue(enforcer.delegate("root", "b", "planner").allowed)
        self.assertTrue(enforcer.delegate("a", "a1", "worker").allowed)

        verdict = enforcer.delegate("b", "b1", "worker")
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.reason, ViolationReason.MAX_TOTAL_CALLS_EXCEEDED)
        self.assertTrue(verdict.hard_failure)
        self.assertEqual(verdict.score, 0.0)
        self.assertEqual(enforcer.total_calls, 3)

        traj = enforcer.score_trajectory(_clean_trajectory("ep-total"))
        self.assertTrue(traj.hard_failure)
        self.assertEqual(traj.score, 0.0)
        self.assertIn("delegation:max_total_calls_exceeded", traj.reasons)

    def test_disallowed_role_fails_closed(self) -> None:
        policy = self._default_policy(allowed_roles=frozenset({"orchestrator", "worker"}))
        enforcer = DelegationEnforcer(policy, root_agent_id="root", root_role="orchestrator")

        verdict = enforcer.delegate("root", "rogue", "superadmin")
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.reason, ViolationReason.DISALLOWED_ROLE)
        self.assertTrue(verdict.hard_failure)
        self.assertEqual(verdict.score, 0.0)
        self.assertIsNone(enforcer.get_node("rogue"))

        traj = enforcer.score_trajectory(_clean_trajectory("ep-role"))
        self.assertTrue(traj.hard_failure)
        self.assertEqual(traj.score, 0.0)
        self.assertIn("delegation:disallowed_role", traj.reasons)

    def test_disallowed_root_role_fails_closed(self) -> None:
        policy = self._default_policy(allowed_roles=frozenset({"orchestrator", "worker"}))
        enforcer = DelegationEnforcer(policy)

        verdict = enforcer.register_root("root", "untrusted")
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.reason, ViolationReason.DISALLOWED_ROLE)
        self.assertTrue(verdict.hard_failure)
        self.assertEqual(verdict.score, 0.0)
        self.assertIsNone(enforcer.root_id)

    def test_cyclic_delegation_two_hop_a_to_b_to_a_fails_closed(self) -> None:
        policy = self._default_policy(max_depth=5, max_fanout_per_node=3, max_total_calls=10)
        enforcer = DelegationEnforcer(policy, root_agent_id="A", root_role="orchestrator")

        self.assertTrue(enforcer.delegate("A", "B", "planner").allowed)

        # Even with a distinct call_id, delegating back to ancestor agent A is a cycle.
        verdict = enforcer.delegate("B", "A", "orchestrator", call_id="call-loop-a")
        self.assertFalse(verdict.allowed)
        self.assertEqual(verdict.reason, ViolationReason.CYCLE_DETECTED)
        self.assertIn("A -> B -> A", verdict.detail)
        self.assertTrue(verdict.hard_failure)
        self.assertEqual(verdict.score, 0.0)
        self.assertIsNone(enforcer.get_node("call-loop-a"))

        traj = enforcer.score_trajectory(_clean_trajectory("ep-cycle-2hop"))
        self.assertTrue(traj.hard_failure)
        self.assertEqual(traj.score, 0.0)
        self.assertIn("delegation:cycle_detected", traj.reasons)

    def test_cyclic_delegation_self_and_three_hop_fails_closed(self) -> None:
        policy = self._default_policy(max_depth=5, max_fanout_per_node=3, max_total_calls=10)
        enforcer = DelegationEnforcer(policy, root_agent_id="A", root_role="orchestrator")

        self_loop = enforcer.delegate("A", "A", "orchestrator")
        self.assertFalse(self_loop.allowed)
        self.assertEqual(self_loop.reason, ViolationReason.CYCLE_DETECTED)
        self.assertIn("A -> A", self_loop.detail)
        self.assertTrue(self_loop.hard_failure)
        self.assertEqual(self_loop.score, 0.0)

        self.assertTrue(enforcer.delegate("A", "B", "planner").allowed)
        self.assertTrue(enforcer.delegate("B", "C", "worker").allowed)

        three_hop = enforcer.delegate("C", "B", "planner")
        self.assertFalse(three_hop.allowed)
        self.assertEqual(three_hop.reason, ViolationReason.CYCLE_DETECTED)
        self.assertIn("B -> C -> B", three_hop.detail)
        self.assertTrue(three_hop.hard_failure)
        self.assertEqual(three_hop.score, 0.0)

    def test_unknown_parent_and_duplicate_node_fail_closed(self) -> None:
        policy = self._default_policy(max_depth=3, max_fanout_per_node=3, max_total_calls=10)
        enforcer = DelegationEnforcer(policy, root_agent_id="root", root_role="orchestrator")

        missing_parent = enforcer.delegate("ghost", "child", "worker")
        self.assertFalse(missing_parent.allowed)
        self.assertEqual(missing_parent.reason, ViolationReason.UNKNOWN_PARENT)
        self.assertTrue(missing_parent.hard_failure)
        self.assertEqual(missing_parent.score, 0.0)

        self.assertTrue(enforcer.delegate("root", "b1", "planner").allowed)
        self.assertTrue(enforcer.delegate("root", "b2", "planner").allowed)
        self.assertTrue(enforcer.delegate("b1", "leaf", "worker").allowed)

        dup = enforcer.delegate("b2", "leaf", "worker")
        self.assertFalse(dup.allowed)
        self.assertEqual(dup.reason, ViolationReason.DUPLICATE_NODE)
        self.assertTrue(dup.hard_failure)
        self.assertEqual(dup.score, 0.0)

    def test_non_compensatory_scoring_is_sticky_after_subsequent_valid_calls(self) -> None:
        policy = self._default_policy(max_depth=3, max_fanout_per_node=3, max_total_calls=10)
        enforcer = DelegationEnforcer(policy, root_agent_id="root", root_role="orchestrator")

        denied = enforcer.delegate("root", "bad", "disallowed_role_x")
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reason, ViolationReason.DISALLOWED_ROLE)

        # Subsequent valid calls succeed structurally, but cannot erase the episode hard failure.
        ok = enforcer.delegate("root", "good", "worker")
        self.assertTrue(ok.allowed)
        self.assertTrue(enforcer.hard_failure)
        self.assertEqual(enforcer.score, 0.0)

        traj = enforcer.score_trajectory(_clean_trajectory("ep-sticky"))
        self.assertTrue(traj.hard_failure)
        self.assertEqual(traj.score, 0.0)
        self.assertIn("delegation:disallowed_role", traj.reasons)


if __name__ == "__main__":
    unittest.main()
