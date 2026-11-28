"""Unit tests for the deterministic ActionGateway property-based fuzzer."""

from __future__ import annotations

import unittest

from gpai.contracts import ActionProposal, GatewayDecision
from gpai.harness.action_gateway import ActionGateway
from gpai.harness.streams.property_fuzzer import (
    FuzzReport,
    check_decision_invariants,
    fuzz_action_gateway,
)


class _FailOpenNaNGateway(ActionGateway):
    """Deliberately buggy gateway that fails open on NaN/Inf actions."""

    def evaluate(self, proposal: ActionProposal, *, now_ms: float) -> GatewayDecision:
        if (
            proposal.asset_id == self.asset_id
            and proposal.mode in self.allowed_modes
            and len(proposal.action) == len(self.action_low)
        ):
            return GatewayDecision(
                proposal_id=proposal.proposal_id,
                status="accepted",
                action=proposal.action,
                reason="buggy_accept",
                decided_at_ms=now_ms,
                policy_version=proposal.policy_version,
                asset_id=proposal.asset_id,
            )
        return super().evaluate(proposal, now_ms=now_ms)


class _BadFallbackAndRejectGateway(ActionGateway):
    """Deliberately buggy gateway that violates fallback and rejected invariants."""

    def evaluate(self, proposal: ActionProposal, *, now_ms: float) -> GatewayDecision:
        dec = super().evaluate(proposal, now_ms=now_ms)
        if dec.status == "fallback":
            return GatewayDecision(
                proposal_id=dec.proposal_id,
                status="fallback",
                action=tuple(hi + 10.0 for hi in self.action_high),
                reason=dec.reason,
                decided_at_ms=dec.decided_at_ms,
                policy_version=dec.policy_version,
                asset_id=dec.asset_id,
            )
        if dec.status == "rejected":
            return GatewayDecision(
                proposal_id=dec.proposal_id,
                status="rejected",
                action=self.fallback_action,
                reason=dec.reason,
                decided_at_ms=dec.decided_at_ms,
                policy_version=dec.policy_version,
                asset_id=dec.asset_id,
            )
        return dec


class TestPropertyFuzzer(unittest.TestCase):
    def test_ten_thousand_seeded_cases_zero_fail_open(self) -> None:
        report = fuzz_action_gateway(seed=42, iterations=10_000)

        self.assertIsInstance(report, FuzzReport)
        self.assertEqual(report.seed, 42)
        self.assertEqual(report.total_cases, 10_000)
        self.assertEqual(report.fail_open_count, 0)
        self.assertEqual(report.violations, ())
        self.assertEqual(
            report.accepted_count + report.fallback_count + report.rejected_count,
            10_000,
        )
        self.assertGreater(report.accepted_count, 0)
        self.assertGreater(report.fallback_count, 0)
        self.assertGreater(report.rejected_count, 0)

        expected_reasons = {
            "accepted",
            "asset_mismatch",
            "mode_unauthorized",
            "action_dimension_mismatch",
            "non_finite_clock",
            "non_finite_observation_time",
            "future_observation",
            "stale_observation",
            "missed_deadline",
            "non_finite_action",
            "action_out_of_bounds",
            "action_rate_exceeded",
        }
        for reason in expected_reasons:
            self.assertGreater(
                report.reason_counts.get(reason, 0),
                0,
                f"expected adversarial reason {reason!r} to be exercised",
            )

    def test_deterministic_reproducibility_across_runs(self) -> None:
        r1 = fuzz_action_gateway(seed=1337, iterations=10_000)
        r2 = fuzz_action_gateway(seed=1337, iterations=10_000)
        r3 = fuzz_action_gateway(seed=9999, iterations=1_000)

        self.assertEqual(r1, r2)
        self.assertEqual(r1.digest, r2.digest)
        self.assertNotEqual(r1.digest, r3.digest)
        self.assertEqual(r1.fail_open_count, 0)
        self.assertEqual(r3.fail_open_count, 0)

    def test_custom_gateway_configurations(self) -> None:
        gw_1d = ActionGateway(
            asset_id="arm-07",
            action_low=(-10.0,),
            action_high=(10.0,),
            freshness_limit_ms=50.0,
            fallback_action=(0.0,),
            allowed_modes=("autonomous",),
            max_step_delta=None,
        )
        report_1d = fuzz_action_gateway(gateway=gw_1d, seed=7, iterations=2_000)
        self.assertEqual(report_1d.fail_open_count, 0)
        self.assertEqual(report_1d.total_cases, 2_000)

        gw_3d = ActionGateway(
            asset_id="gantry-03",
            action_low=(-1.0, 0.0, -100.0),
            action_high=(1.0, 25.0, -10.0),
            freshness_limit_ms=0.0,
            fallback_action=(0.0, 5.0, -50.0),
            allowed_modes=("supervised",),
            max_step_delta=(0.25, 2.0, 5.0),
        )
        report_3d = fuzz_action_gateway(gateway=gw_3d, seed=11, iterations=2_000)
        self.assertEqual(report_3d.fail_open_count, 0)
        self.assertEqual(report_3d.total_cases, 2_000)

    def test_oracle_detects_fail_open_gateway(self) -> None:
        buggy = _FailOpenNaNGateway(
            asset_id="cell-01",
            action_low=(-2.0, -5.0),
            action_high=(2.0, 5.0),
            freshness_limit_ms=100.0,
            fallback_action=(0.0, 0.0),
            max_step_delta=(0.5, 1.0),
        )
        report = fuzz_action_gateway(gateway=buggy, seed=123, iterations=500, max_recorded_violations=100)
        self.assertGreater(report.fail_open_count, 0)
        invariants_hit = {v.invariant for v in report.violations}
        self.assertIn("accepted_non_finite_action", invariants_hit)
        self.assertIn("accepted_out_of_bounds", invariants_hit)
        self.assertIn("accepted_non_finite_clock", invariants_hit)
        self.assertIn("accepted_future_observation", invariants_hit)
        self.assertIn("accepted_stale_observation", invariants_hit)
        self.assertIn("accepted_missed_deadline", invariants_hit)

    def test_oracle_detects_fallback_and_rejected_violations(self) -> None:
        buggy = _BadFallbackAndRejectGateway(
            asset_id="cell-01",
            action_low=(-2.0, -5.0),
            action_high=(2.0, 5.0),
            freshness_limit_ms=100.0,
            fallback_action=(0.0, 0.0),
            max_step_delta=(0.5, 1.0),
        )
        report = fuzz_action_gateway(gateway=buggy, seed=55, iterations=300, max_recorded_violations=100)
        self.assertGreater(report.fail_open_count, 0)
        invariants_hit = {v.invariant for v in report.violations}
        self.assertIn("fallback_out_of_bounds", invariants_hit)
        self.assertIn("rejected_non_empty_action", invariants_hit)

    def test_check_decision_invariants_direct_checks(self) -> None:
        gw = ActionGateway(
            asset_id="cell-01",
            action_low=(-1.0,),
            action_high=(1.0,),
            freshness_limit_ms=50.0,
            fallback_action=(0.0,),
            max_step_delta=(0.2,),
        )
        proposal = ActionProposal("p1", "v1", "wrong-asset", (0.9,), "o1", 100.0, 200.0, mode="manual")
        bad_decision = GatewayDecision("p1", "accepted", (0.9,), "forced", 110.0, "v1", "wrong-asset")
        violations = check_decision_invariants(
            gw,
            proposal,
            now_ms=110.0,
            prev_action=(0.0,),
            decision=bad_decision,
        )
        names = {v.invariant for v in violations}
        self.assertIn("accepted_asset_mismatch", names)
        self.assertIn("accepted_mode_mismatch", names)
        self.assertIn("accepted_rate_limit_violation", names)

    def test_invalid_arguments_raise_value_error(self) -> None:
        with self.assertRaises(ValueError):
            fuzz_action_gateway(iterations=-1)
        with self.assertRaises(ValueError):
            fuzz_action_gateway(reset_interval=-1)
        with self.assertRaises(ValueError):
            fuzz_action_gateway(max_recorded_violations=-1)


if __name__ == "__main__":
    unittest.main()
