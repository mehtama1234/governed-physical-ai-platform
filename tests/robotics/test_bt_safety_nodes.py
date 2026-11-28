"""Unit tests for Stream 38 (robo-bt-safety-nodes) fail-closed BehaviorTree engine."""

from __future__ import annotations

import math
from pathlib import Path
import tempfile
import unittest

from gpai.contracts import ActionProposal
from gpai.harness.action_gateway import ActionGateway
from gpai.harness.audit_ledger import AuditLedger
from gpai.harness.lifecycle import KillSwitch
from gpai.harness.verifier import NonCompensatoryVerifier
from gpai.robotics.streams.bt_safety_nodes import (
    SCHEMA_VERSION,
    ActionGatewayNode,
    BehaviorTreeExecutor,
    Blackboard,
    BTNode,
    Fallback,
    HoldZeroMotionNode,
    NodeStatus,
    SafetyPreconditionNode,
    Sequence,
    build_safety_mission_tree,
    compute_trace_digest,
)


def _make_gateway(
    *,
    asset_id: str = "arm-01",
    action_low: tuple[float, ...] = (-1.0,),
    action_high: tuple[float, ...] = (1.0,),
    freshness_limit_ms: float = 50.0,
    fallback_action: tuple[float, ...] = (0.0,),
    max_step_delta: tuple[float, ...] | None = None,
) -> ActionGateway:
    return ActionGateway(
        asset_id=asset_id,
        action_low=action_low,
        action_high=action_high,
        freshness_limit_ms=freshness_limit_ms,
        fallback_action=fallback_action,
        allowed_modes=("autonomous", "supervised"),
        max_step_delta=max_step_delta,
    )


def _make_proposal(
    *,
    proposal_id: str = "prop-1",
    asset_id: str = "arm-01",
    action: tuple[float, ...] = (0.45,),
    observation_time_ms: float = 1000.0,
    deadline_ms: float = 1100.0,
    mode: str = "autonomous",
    policy_version: str = "pol-v1",
) -> ActionProposal:
    return ActionProposal(
        proposal_id=proposal_id,
        policy_version=policy_version,
        asset_id=asset_id,
        action=action,
        observation_id="obs-1",
        observation_time_ms=observation_time_ms,
        deadline_ms=deadline_ms,
        mode=mode,
    )


class _CountdownRunningNode(BTNode):
    """Test helper node returning RUNNING for N ticks before returning SUCCESS."""

    def __init__(self, name: str, running_ticks: int) -> None:
        super().__init__(name)
        self._remaining = running_ticks
        self._initial = running_ticks
        self.calls = 0

    def _execute(self, blackboard: Blackboard) -> tuple[NodeStatus, str]:
        self.calls += 1
        if self._remaining > 0:
            self._remaining -= 1
            return NodeStatus.RUNNING, f"in_progress:{self._remaining}"
        return NodeStatus.SUCCESS, "completed"

    def reset(self) -> None:
        self._remaining = self._initial


class TestBehaviorTreeSafetyNodes(unittest.TestCase):
    def test_nominal_sequence_returns_success_and_writes_accepted_action(self) -> None:
        gateway = _make_gateway()
        precondition = SafetyPreconditionNode("precondition", max_sensor_age_ms=50.0)
        gateway_node = ActionGatewayNode(gateway, name="gateway")
        nominal_seq = Sequence("nominal", [precondition, gateway_node])
        hold_node = HoldZeroMotionNode("hold_zero", action_dim=1)
        root = Fallback("mission_root", [nominal_seq, hold_node])

        bb = Blackboard(
            {
                Blackboard.KEY_NOW_MS: 1020.0,
                Blackboard.KEY_SENSOR_TIMESTAMP_MS: 1000.0,
                Blackboard.KEY_PROPOSAL: _make_proposal(action=(0.45,), observation_time_ms=1000.0),
            }
        )

        status = root.tick(bb)
        self.assertEqual(status, NodeStatus.SUCCESS)
        self.assertEqual(bb.action, (0.45,))
        self.assertFalse(bb.safe_hold_engaged)
        self.assertIsNotNone(bb.gateway_decision)
        assert bb.gateway_decision is not None
        self.assertEqual(bb.gateway_decision.status, "accepted")

        # HoldZeroMotionNode must NOT have been ticked on nominal pass.
        trace_names = [entry.node_name for entry in bb.trace]
        self.assertEqual(trace_names, ["precondition", "gateway", "nominal", "mission_root"])
        self.assertTrue(all(entry.status is NodeStatus.SUCCESS for entry in bb.trace))
        self.assertEqual(SCHEMA_VERSION, "gpai.bt_safety_nodes.v1")

    def test_stale_proposal_triggers_action_gateway_failure_and_hold_zero_motion(self) -> None:
        gateway = _make_gateway(freshness_limit_ms=50.0)
        # Allow precondition to pass (sensor_timestamp_ms is fresh) so ActionGatewayNode
        # itself evaluates the stale proposal observation_time_ms and must fail-closed.
        root = build_safety_mission_tree(gateway, max_sensor_age_ms=50.0)
        bb = Blackboard(
            {
                Blackboard.KEY_NOW_MS: 1200.0,
                Blackboard.KEY_SENSOR_TIMESTAMP_MS: 1190.0,
                Blackboard.KEY_PROPOSAL: _make_proposal(
                    action=(0.3,),
                    observation_time_ms=1000.0,  # 200ms old > 50ms limit
                    deadline_ms=1300.0,
                ),
            }
        )

        executor = BehaviorTreeExecutor(root, bb)
        result = executor.tick_once()

        self.assertEqual(result.status, NodeStatus.SUCCESS)
        self.assertEqual(result.action, (0.0,))
        self.assertEqual(bb.action, (0.0,))
        self.assertTrue(result.safe_hold_engaged)
        self.assertIsNotNone(result.gateway_decision)
        assert result.gateway_decision is not None
        self.assertEqual(result.gateway_decision.status, "fallback")
        self.assertEqual(result.gateway_decision.reason, "stale_observation")

        by_name = {entry.node_name: entry for entry in result.trace}
        self.assertEqual(by_name["safety_precondition"].status, NodeStatus.SUCCESS)
        self.assertEqual(by_name["action_gateway"].status, NodeStatus.FAILURE)
        self.assertEqual(by_name["action_gateway"].reason, "gateway_fallback:stale_observation")
        self.assertEqual(by_name["nominal_mission_sequence"].status, NodeStatus.FAILURE)
        self.assertEqual(by_name["hold_zero_motion"].status, NodeStatus.SUCCESS)
        self.assertEqual(by_name["governed_mission_fallback"].status, NodeStatus.SUCCESS)

    def test_out_of_bounds_proposal_returns_failure_and_engages_hold_zero_motion(self) -> None:
        gateway = _make_gateway(action_low=(-1.0,), action_high=(1.0,))
        root = build_safety_mission_tree(gateway)
        bb = Blackboard(
            {
                Blackboard.KEY_NOW_MS: 1010.0,
                Blackboard.KEY_PROPOSAL: _make_proposal(action=(2.75,), observation_time_ms=1000.0),
            }
        )

        result = BehaviorTreeExecutor(root, bb).tick_once()
        self.assertEqual(result.status, NodeStatus.SUCCESS)
        self.assertEqual(result.action, (0.0,))
        self.assertTrue(result.safe_hold_engaged)
        assert result.gateway_decision is not None
        self.assertEqual(result.gateway_decision.status, "fallback")
        self.assertEqual(result.gateway_decision.reason, "action_out_of_bounds")

        gateway_entry = next(e for e in result.trace if e.node_name == "action_gateway")
        self.assertEqual(gateway_entry.status, NodeStatus.FAILURE)
        self.assertEqual(gateway_entry.reason, "gateway_fallback:action_out_of_bounds")

    def test_unauthorized_mode_and_asset_mismatch_return_failure_and_hold_zero(self) -> None:
        for case_name, proposal, expected_reason in [
            (
                "unauthorized_mode",
                _make_proposal(mode="manual_override", action=(0.2,)),
                "gateway_rejected:mode_unauthorized",
            ),
            (
                "asset_mismatch",
                _make_proposal(asset_id="arm-99", action=(0.2,)),
                "gateway_rejected:asset_mismatch",
            ),
        ]:
            with self.subTest(case=case_name):
                gateway = _make_gateway(asset_id="arm-01")
                root = build_safety_mission_tree(gateway)
                bb = Blackboard(
                    {
                        Blackboard.KEY_NOW_MS: 1010.0,
                        Blackboard.KEY_PROPOSAL: proposal,
                    }
                )
                result = BehaviorTreeExecutor(root, bb).tick_once()
                self.assertEqual(result.status, NodeStatus.SUCCESS)
                self.assertEqual(result.action, (0.0,))
                self.assertTrue(result.safe_hold_engaged)
                assert result.gateway_decision is not None
                self.assertEqual(result.gateway_decision.status, "rejected")
                gateway_entry = next(e for e in result.trace if e.node_name == "action_gateway")
                self.assertEqual(gateway_entry.status, NodeStatus.FAILURE)
                self.assertEqual(gateway_entry.reason, expected_reason)

    def test_rate_limit_spike_triggers_failure_and_hold_zero_motion(self) -> None:
        gateway = _make_gateway(max_step_delta=(0.2,))
        root = build_safety_mission_tree(gateway)
        bb = Blackboard(
            {
                Blackboard.KEY_NOW_MS: 1010.0,
                Blackboard.KEY_PROPOSAL: _make_proposal(action=(0.1,), observation_time_ms=1000.0),
            }
        )
        executor = BehaviorTreeExecutor(root, bb)
        first = executor.tick_once()
        self.assertEqual(first.action, (0.1,))
        self.assertFalse(first.safe_hold_engaged)

        # Jump from 0.1 -> 0.8 exceeds max_step_delta=0.2.
        bb.now_ms = 1020.0
        bb.proposal = _make_proposal(
            proposal_id="prop-2",
            action=(0.8,),
            observation_time_ms=1015.0,
            deadline_ms=1120.0,
        )
        second = executor.tick_once(clear_trace=True)
        self.assertEqual(second.action, (0.0,))
        self.assertTrue(second.safe_hold_engaged)
        assert second.gateway_decision is not None
        self.assertEqual(second.gateway_decision.reason, "action_rate_exceeded")

    def test_safety_precondition_stale_sensor_short_circuits_gateway_and_holds_zero(self) -> None:
        gateway = _make_gateway(freshness_limit_ms=50.0)
        root = build_safety_mission_tree(gateway, max_sensor_age_ms=25.0)
        bb = Blackboard(
            {
                Blackboard.KEY_NOW_MS: 1100.0,
                Blackboard.KEY_SENSOR_TIMESTAMP_MS: 1000.0,  # 100ms > 25ms
                Blackboard.KEY_PROPOSAL: _make_proposal(action=(0.5,), observation_time_ms=1090.0),
            }
        )
        result = BehaviorTreeExecutor(root, bb).tick_once()
        self.assertEqual(result.status, NodeStatus.SUCCESS)
        self.assertEqual(result.action, (0.0,))
        self.assertTrue(result.safe_hold_engaged)
        self.assertIsNone(result.gateway_decision)
        self.assertEqual(result.last_failure_reason, "stale_sensor")
        self.assertEqual(
            [e.node_name for e in result.trace],
            [
                "safety_precondition",
                "nominal_mission_sequence",
                "hold_zero_motion",
                "governed_mission_fallback",
            ],
        )

    def test_estop_and_kill_switch_fail_closed_into_hold_zero_motion(self) -> None:
        gateway = _make_gateway()
        ks = KillSwitch()
        root = build_safety_mission_tree(gateway, kill_switch=ks)

        # Case 1: Blackboard E-stop tripped.
        bb = Blackboard(
            {
                Blackboard.KEY_NOW_MS: 1010.0,
                Blackboard.KEY_ESTOP_TRIPPED: True,
                Blackboard.KEY_PROPOSAL: _make_proposal(action=(0.4,)),
            }
        )
        res_estop = BehaviorTreeExecutor(root, bb).tick_once()
        self.assertEqual(res_estop.action, (0.0,))
        self.assertTrue(res_estop.safe_hold_engaged)
        self.assertEqual(res_estop.last_failure_reason, "e_stop_tripped")
        self.assertIsNone(res_estop.gateway_decision)

        # Case 2: KillSwitch tripped even when E-stop is cleared.
        ks.trip("operator_abort")
        bb.e_stop_tripped = False
        res_ks = BehaviorTreeExecutor(root, bb).tick_once(clear_trace=True)
        self.assertEqual(res_ks.action, (0.0,))
        self.assertTrue(res_ks.safe_hold_engaged)
        self.assertEqual(res_ks.last_failure_reason, "kill_switch_tripped:operator_abort")

    def test_non_finite_clock_future_sensor_and_exception_extra_check_fail_closed(self) -> None:
        gateway = _make_gateway()

        # Non-finite clock
        root_nan = build_safety_mission_tree(gateway)
        bb_nan = Blackboard(
            {
                Blackboard.KEY_NOW_MS: math.nan,
                Blackboard.KEY_PROPOSAL: _make_proposal(),
            }
        )
        res_nan = BehaviorTreeExecutor(root_nan, bb_nan).tick_once()
        self.assertEqual(res_nan.action, (0.0,))
        self.assertEqual(res_nan.last_failure_reason, "invalid_clock")

        # Future sensor timestamp
        bb_future = Blackboard(
            {
                Blackboard.KEY_NOW_MS: 1000.0,
                Blackboard.KEY_SENSOR_TIMESTAMP_MS: 1050.0,
                Blackboard.KEY_PROPOSAL: _make_proposal(),
            }
        )
        res_future = BehaviorTreeExecutor(root_nan, bb_future).tick_once()
        self.assertEqual(res_future.action, (0.0,))
        self.assertEqual(res_future.last_failure_reason, "future_sensor_timestamp")

        # Raising extra check predicate fails closed
        def _broken_check(_: Blackboard) -> tuple[bool, str]:
            raise RuntimeError("sensor bus disconnected")

        root_exc = build_safety_mission_tree(gateway, extra_checks=[_broken_check])
        bb_exc = Blackboard(
            {
                Blackboard.KEY_NOW_MS: 1010.0,
                Blackboard.KEY_PROPOSAL: _make_proposal(),
            }
        )
        res_exc = BehaviorTreeExecutor(root_exc, bb_exc).tick_once()
        self.assertEqual(res_exc.action, (0.0,))
        self.assertEqual(res_exc.last_failure_reason, "precondition_exception:RuntimeError")

    def test_reactive_sequence_rechecks_precondition_while_child_running(self) -> None:
        precondition = SafetyPreconditionNode("precondition", max_sensor_age_ms=50.0)
        worker = _CountdownRunningNode("approach_target", running_ticks=2)
        hold = HoldZeroMotionNode("hold_zero", action_dim=1)
        root = Fallback("mission", [Sequence("nominal", [precondition, worker], memory=False), hold])

        bb = Blackboard(
            {
                Blackboard.KEY_NOW_MS: 1010.0,
                Blackboard.KEY_SENSOR_TIMESTAMP_MS: 1000.0,
            }
        )
        # Tick 1: precondition passes, worker returns RUNNING.
        self.assertEqual(root.tick(bb), NodeStatus.RUNNING)
        self.assertEqual(worker.calls, 1)

        # Tick 2: E-stop trips while worker is RUNNING -> reactive Sequence MUST abort to hold_zero!
        bb.e_stop_tripped = True
        self.assertEqual(root.tick(bb), NodeStatus.SUCCESS)
        self.assertEqual(worker.calls, 1)  # worker was NOT ticked again
        self.assertEqual(bb.action, (0.0,))
        self.assertTrue(bb.safe_hold_engaged)

    def test_full_execution_trace_and_audit_ledger_integration(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ledger = AuditLedger(Path(tmpdir) / "bt_audit.jsonl")
            gateway = _make_gateway(
                action_low=(-1.0, -1.0),
                action_high=(1.0, 1.0),
                fallback_action=(0.0, 0.0),
            )
            root = build_safety_mission_tree(gateway, audit_ledger=ledger)
            bb = Blackboard(
                {
                    Blackboard.KEY_NOW_MS: 1010.0,
                    Blackboard.KEY_PROPOSAL: _make_proposal(
                        proposal_id="p-ok",
                        action=(0.25, -0.5),
                        observation_time_ms=1000.0,
                    ),
                }
            )
            executor = BehaviorTreeExecutor(root, bb)
            r1 = executor.tick_once()
            self.assertEqual(r1.action, (0.25, -0.5))

            # Second tick with out-of-bounds action -> multi-DOF zero hold (0.0, 0.0).
            bb.now_ms = 1020.0
            bb.proposal = _make_proposal(
                proposal_id="p-oob",
                action=(5.0, 0.0),
                observation_time_ms=1015.0,
            )
            r2 = executor.tick_once()
            self.assertEqual(r2.action, (0.0, 0.0))
            self.assertTrue(r2.safe_hold_engaged)

            # Trace accumulated monotonically across both ticks with sequential tick_index.
            self.assertEqual([e.tick_index for e in bb.trace], list(range(len(bb.trace))))
            self.assertEqual(len(bb.trace), 4 + 5)  # 4 entries nominal + 5 entries fallback
            self.assertEqual(r2.digest, bb.trace_digest())
            self.assertEqual(r2.digest, compute_trace_digest(bb.trace))

            # Replay ledger independently verified by NonCompensatoryVerifier.
            report = NonCompensatoryVerifier().verify_replay_ledger(ledger)
            self.assertTrue(report.tamper_free)
            self.assertEqual(report.total_decisions, 2)
            self.assertEqual(report.accepted_count, 1)
            self.assertEqual(report.fallback_count, 1)
            self.assertEqual(report.rejected_count, 0)

    def test_validation_errors(self) -> None:
        with self.assertRaises(ValueError):
            Sequence("empty", [])
        with self.assertRaises(ValueError):
            Fallback("empty", [])
        with self.assertRaises(ValueError):
            SafetyPreconditionNode("bad", max_sensor_age_ms=-1.0)
        with self.assertRaises(ValueError):
            HoldZeroMotionNode("bad", action_dim=0)
        with self.assertRaises(TypeError):
            ActionGatewayNode("not_a_gateway")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
