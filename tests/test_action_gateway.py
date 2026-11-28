"""Comprehensive tests for ActionGateway & ToolAuthorizer fail-closed guarantees."""

from __future__ import annotations

import unittest

from gpai.contracts import ActionProposal, Authority
from gpai.harness.action_gateway import ActionGateway
from gpai.harness.authorizer import AgentIdentity, ToolAuthorizer, ToolCall


def _gateway() -> ActionGateway:
    return ActionGateway(
        asset_id="cell-01",
        action_low=(-2.0,),
        action_high=(2.0,),
        freshness_limit_ms=100.0,
        fallback_action=(0.0,),
        max_step_delta=(0.5,),
    )


class TestActionGatewayAndAuthorizer(unittest.TestCase):
    def test_rejects_invalid_constructor_bounds(self) -> None:
        with self.assertRaises(ValueError):
            ActionGateway(
                asset_id="c",
                action_low=(float("nan"),),
                action_high=(1.0,),
                freshness_limit_ms=10.0,
                fallback_action=(0.0,),
            )
        with self.assertRaises(ValueError):
            ActionGateway(
                asset_id="c",
                action_low=(-1.0,),
                action_high=(1.0,),
                freshness_limit_ms=10.0,
                fallback_action=(2.0,),
            )

    def test_blocks_nan_clock_future_obs_and_nan_deadline(self) -> None:
        gw = _gateway()
        base = ActionProposal("p1", "v1", "cell-01", (0.2,), "o1", 1000.0, 1050.0)

        d_nan = gw.evaluate(base, now_ms=float("nan"))
        self.assertEqual((d_nan.status, d_nan.reason), ("fallback", "non_finite_clock"))

        d_inf = gw.evaluate(base, now_ms=float("inf"))
        self.assertEqual((d_inf.status, d_inf.reason), ("fallback", "non_finite_clock"))

        future = ActionProposal("p2", "v1", "cell-01", (0.2,), "o2", 1050.0, 1100.0)
        d_fut = gw.evaluate(future, now_ms=1010.0)
        self.assertEqual((d_fut.status, d_fut.reason), ("fallback", "future_observation"))

        nan_dl = ActionProposal("p3", "v1", "cell-01", (0.2,), "o3", 1000.0, float("nan"))
        d_dl = gw.evaluate(nan_dl, now_ms=1010.0)
        self.assertEqual((d_dl.status, d_dl.reason), ("fallback", "missed_deadline"))

    def test_synchronizes_last_action_on_fallback(self) -> None:
        gw = _gateway()
        p1 = ActionProposal("p1", "v1", "cell-01", (0.4,), "o1", 1000.0, 1050.0)
        self.assertEqual(gw.evaluate(p1, now_ms=1010.0).status, "accepted")

        stale = ActionProposal("p2", "v1", "cell-01", (0.4,), "o2", 800.0, 1050.0)
        self.assertEqual(gw.evaluate(stale, now_ms=1010.0).status, "fallback")

        jump = ActionProposal("p3", "v1", "cell-01", (0.8,), "o3", 1010.0, 1060.0)
        dec = gw.evaluate(jump, now_ms=1015.0)
        self.assertEqual((dec.status, dec.reason), ("fallback", "action_rate_exceeded"))

    def test_tool_authorizer_blocks_none_asset_id_on_physical_authority(self) -> None:
        identity = AgentIdentity(
            agent_id="agent-1",
            tenant="t1",
            site="s1",
            cell="c1",
            max_authority=Authority.EXECUTE,
            allowed_assets=frozenset({"cell-01"}),
        )
        auth = ToolAuthorizer(identity)
        auth.authorize(ToolCall(name="read_telemetry", authority=Authority.READ, asset_id=None))

        with self.assertRaisesRegex(PermissionError, "asset_id is mandatory"):
            auth.authorize(ToolCall(name="execute_bounded_action", authority=Authority.EXECUTE, asset_id=None))
        with self.assertRaisesRegex(PermissionError, "asset_id is mandatory"):
            auth.authorize(ToolCall(name="propose_bounded_action", authority=Authority.PROPOSE, asset_id=""))

        auth.authorize(ToolCall(name="execute_bounded_action", authority=Authority.EXECUTE, asset_id="cell-01"))
