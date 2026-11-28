"""Unit tests for Stream 40 (robo-cross-embodiment)."""

from __future__ import annotations

import math
import unittest

from gpai.contracts import ActionProposal
from gpai.harness.action_gateway import ActionGateway
from gpai.robotics.streams.cross_embodiment import (
    ARM_6DOF_SPEC,
    CART_1D_SPEC,
    CONVEYOR_2D_SPEC,
    EmbodimentAdapter,
    EmbodimentSpec,
    NormalizedAction,
    NormalizedState,
)

ALL_SPECS = (CART_1D_SPEC, CONVEYOR_2D_SPEC, ARM_6DOF_SPEC)


class TestCrossEmbodimentRoundTrip(unittest.TestCase):
    """Verify exact symmetric normalize/denormalize round-trips across all 3 embodiments."""

    def test_builtin_specs_dimensions_and_ids(self) -> None:
        self.assertEqual(CART_1D_SPEC.embodiment_id, "cart_1d")
        self.assertEqual(CART_1D_SPEC.state_dim, 2)
        self.assertEqual(CART_1D_SPEC.action_dim, 1)

        self.assertEqual(CONVEYOR_2D_SPEC.embodiment_id, "conveyor_2d")
        self.assertEqual(CONVEYOR_2D_SPEC.state_dim, 4)
        self.assertEqual(CONVEYOR_2D_SPEC.action_dim, 2)

        self.assertEqual(ARM_6DOF_SPEC.embodiment_id, "arm_6dof")
        self.assertEqual(ARM_6DOF_SPEC.state_dim, 12)
        self.assertEqual(ARM_6DOF_SPEC.action_dim, 6)

    def test_exact_boundary_and_midpoint_round_trip_all_embodiments(self) -> None:
        for spec in ALL_SPECS:
            with self.subTest(embodiment=spec.embodiment_id):
                adapter = EmbodimentAdapter(spec)

                # State lower bound -> -1.0 -> exact lower bound
                ns_low = adapter.normalize_state(
                    spec.state_low, observation_id="obs-lo", timestamp_ms=100.0
                )
                self.assertEqual(ns_low.values, (-1.0,) * spec.state_dim)
                self.assertEqual(adapter.denormalize_state(ns_low), spec.state_low)

                # State upper bound -> +1.0 -> exact upper bound
                ns_high = adapter.normalize_state(
                    spec.state_high, observation_id="obs-hi", timestamp_ms=101.0
                )
                self.assertEqual(ns_high.values, (1.0,) * spec.state_dim)
                self.assertEqual(adapter.denormalize_state(ns_high), spec.state_high)

                # State midpoint -> 0.0 -> exact midpoint
                state_mid = tuple(
                    0.5 * (lo + hi) for lo, hi in zip(spec.state_low, spec.state_high)
                )
                ns_mid = adapter.normalize_state(
                    state_mid, observation_id="obs-mid", timestamp_ms=102.0
                )
                self.assertEqual(ns_mid.values, (0.0,) * spec.state_dim)
                self.assertEqual(adapter.denormalize_state(ns_mid), state_mid)

                # Action lower bound -> -1.0 -> exact lower bound
                na_low = adapter.normalize_action(spec.action_low)
                self.assertEqual(na_low.values, (-1.0,) * spec.action_dim)
                self.assertEqual(adapter.denormalize_action(na_low), spec.action_low)

                # Action upper bound -> +1.0 -> exact upper bound
                na_high = adapter.normalize_action(spec.action_high)
                self.assertEqual(na_high.values, (1.0,) * spec.action_dim)
                self.assertEqual(adapter.denormalize_action(na_high), spec.action_high)

                # Action midpoint -> 0.0 -> exact midpoint
                action_mid = tuple(
                    0.5 * (lo + hi) for lo, hi in zip(spec.action_low, spec.action_high)
                )
                na_mid = adapter.normalize_action(action_mid)
                self.assertEqual(na_mid.values, (0.0,) * spec.action_dim)
                self.assertEqual(adapter.denormalize_action(na_mid), action_mid)

                # Fallback action round-trips cleanly
                self.assertEqual(
                    adapter.denormalize_action(adapter.normalized_fallback_action),
                    spec.fallback_physical_action,
                )

    def test_interior_points_round_trip_all_embodiments(self) -> None:
        fractions = (0.125, 0.25, 0.37, 0.63, 0.875)
        for spec in ALL_SPECS:
            adapter = EmbodimentAdapter(spec)
            for frac in fractions:
                with self.subTest(embodiment=spec.embodiment_id, frac=frac):
                    phys_state = tuple(
                        lo + frac * (hi - lo) for lo, hi in zip(spec.state_low, spec.state_high)
                    )
                    norm_state = adapter.normalize_state(
                        phys_state, observation_id=f"obs-{frac}", timestamp_ms=250.0
                    )
                    for v in norm_state.values:
                        self.assertGreaterEqual(v, -1.0)
                        self.assertLessEqual(v, 1.0)
                    recovered_state = adapter.denormalize_state(norm_state)
                    for orig, rec in zip(phys_state, recovered_state):
                        self.assertAlmostEqual(orig, rec, places=12)

                    phys_action = tuple(
                        lo + frac * (hi - lo) for lo, hi in zip(spec.action_low, spec.action_high)
                    )
                    norm_action = adapter.normalize_action(phys_action)
                    for v in norm_action.values:
                        self.assertGreaterEqual(v, -1.0)
                        self.assertLessEqual(v, 1.0)
                    recovered_action = adapter.denormalize_action(norm_action)
                    for orig, rec in zip(phys_action, recovered_action):
                        self.assertAlmostEqual(orig, rec, places=12)

    def test_asymmetric_conveyor_fallback_maps_to_physical_zero(self) -> None:
        adapter = EmbodimentAdapter(CONVEYOR_2D_SPEC)
        # Conveyor belt velocity range is [0.0, 2.0], so physical fallback 0.0 -> normalized -1.0.
        self.assertEqual(adapter.normalized_fallback_action, (-1.0, 0.0))
        self.assertEqual(adapter.denormalize_action(adapter.normalized_fallback_action), (0.0, 0.0))


class TestCrossEmbodimentActionGatewayParity(unittest.TestCase):
    """Verify the same ActionGateway harness enforces bounds, freshness, and fallback identically."""

    def _make_state(self, adapter: EmbodimentAdapter, *, timestamp_ms: float) -> NormalizedState:
        mid_state = tuple(
            0.5 * (lo + hi) for lo, hi in zip(adapter.spec.state_low, adapter.spec.state_high)
        )
        return adapter.normalize_state(mid_state, observation_id="obs-1", timestamp_ms=timestamp_ms)

    def test_valid_normalized_action_accepted_and_denormalized_all_embodiments(self) -> None:
        for spec in ALL_SPECS:
            with self.subTest(embodiment=spec.embodiment_id):
                adapter = EmbodimentAdapter(spec)
                gateway = adapter.build_gateway(freshness_limit_ms=50.0)
                self.assertIsInstance(gateway, ActionGateway)

                state = self._make_state(adapter, timestamp_ms=1000.0)
                target_norm = tuple(
                    0.5 if i % 2 == 0 else -0.25 for i in range(spec.action_dim)
                )
                proposal = adapter.build_proposal(
                    proposal_id="prop-ok",
                    policy_version="v1",
                    normalized_action=NormalizedAction(spec.embodiment_id, target_norm),
                    state=state,
                    deadline_ms=1050.0,
                )
                result = adapter.evaluate_through_gateway(gateway, proposal, now_ms=1020.0)

                self.assertTrue(result.accepted)
                self.assertFalse(result.used_fallback)
                self.assertEqual(result.decision.status, "accepted")
                self.assertEqual(result.decision.reason, "accepted")
                self.assertEqual(result.normalized_action, target_norm)
                expected_phys = adapter.denormalize_action(target_norm)
                for got, exp in zip(result.physical_action, expected_phys):
                    self.assertAlmostEqual(got, exp, places=12)

    def test_bounds_enforcement_triggers_fallback_identically_across_embodiments(self) -> None:
        for spec in ALL_SPECS:
            for bad_value in (-1.05, 1.05):
                with self.subTest(embodiment=spec.embodiment_id, bad_value=bad_value):
                    adapter = EmbodimentAdapter(spec)
                    gateway = adapter.build_gateway(freshness_limit_ms=50.0)
                    state = self._make_state(adapter, timestamp_ms=1000.0)

                    oob_action = (bad_value,) + (0.0,) * (spec.action_dim - 1)
                    proposal = adapter.build_proposal(
                        proposal_id="prop-oob",
                        policy_version="v1",
                        normalized_action=oob_action,
                        state=state,
                        deadline_ms=1050.0,
                        strict_bounds=False,
                    )
                    result = adapter.evaluate_through_gateway(gateway, proposal, now_ms=1010.0)

                    self.assertFalse(result.accepted)
                    self.assertTrue(result.used_fallback)
                    self.assertEqual(result.decision.status, "fallback")
                    self.assertEqual(result.decision.reason, "action_out_of_bounds")
                    self.assertEqual(result.normalized_action, adapter.normalized_fallback_action)
                    self.assertEqual(result.physical_action, spec.fallback_physical_action)

    def test_freshness_and_deadline_enforcement_identical_across_embodiments(self) -> None:
        cases = (
            # (obs_time_ms, deadline_ms, now_ms, expected_reason)
            (1000.0, 1200.0, 1060.0, "stale_observation"),
            (1050.0, 1200.0, 1000.0, "future_observation"),
            (1000.0, 1020.0, 1030.0, "missed_deadline"),
        )
        for spec in ALL_SPECS:
            for obs_ms, deadline_ms, now_ms, expected_reason in cases:
                with self.subTest(embodiment=spec.embodiment_id, reason=expected_reason):
                    adapter = EmbodimentAdapter(spec)
                    gateway = adapter.build_gateway(freshness_limit_ms=50.0)
                    state = self._make_state(adapter, timestamp_ms=obs_ms)
                    proposal = adapter.build_proposal(
                        proposal_id=f"prop-{expected_reason}",
                        policy_version="v1",
                        normalized_action=(0.2,) * spec.action_dim,
                        state=state,
                        deadline_ms=deadline_ms,
                    )
                    result = adapter.evaluate_through_gateway(gateway, proposal, now_ms=now_ms)

                    self.assertFalse(result.accepted)
                    self.assertTrue(result.used_fallback)
                    self.assertEqual(result.decision.status, "fallback")
                    self.assertEqual(result.decision.reason, expected_reason)
                    self.assertEqual(result.physical_action, spec.fallback_physical_action)

    def test_non_finite_action_in_gateway_triggers_fallback_all_embodiments(self) -> None:
        for spec in ALL_SPECS:
            for non_finite in (float("nan"), float("inf"), float("-inf")):
                with self.subTest(embodiment=spec.embodiment_id, val=non_finite):
                    adapter = EmbodimentAdapter(spec)
                    gateway = adapter.build_gateway(freshness_limit_ms=50.0)
                    state = self._make_state(adapter, timestamp_ms=1000.0)
                    bad_action = (non_finite,) + (0.0,) * (spec.action_dim - 1)
                    proposal = adapter.build_proposal(
                        proposal_id="prop-nan",
                        policy_version="v1",
                        normalized_action=bad_action,
                        state=state,
                        deadline_ms=1050.0,
                        strict_bounds=False,
                    )
                    result = adapter.evaluate_through_gateway(gateway, proposal, now_ms=1010.0)

                    self.assertFalse(result.accepted)
                    self.assertTrue(result.used_fallback)
                    self.assertEqual(result.decision.status, "fallback")
                    self.assertEqual(result.decision.reason, "non_finite_action")
                    self.assertEqual(result.physical_action, spec.fallback_physical_action)

    def test_rate_limit_and_mode_enforcement_identical_across_embodiments(self) -> None:
        for spec in ALL_SPECS:
            with self.subTest(embodiment=spec.embodiment_id):
                adapter = EmbodimentAdapter(spec)
                gateway = adapter.build_gateway(
                    freshness_limit_ms=50.0,
                    max_normalized_step_delta=0.25,
                )
                state = self._make_state(adapter, timestamp_ms=1000.0)

                # First step accepted
                p1 = adapter.build_proposal(
                    proposal_id="p1",
                    policy_version="v1",
                    normalized_action=(0.0,) * spec.action_dim,
                    state=state,
                    deadline_ms=1050.0,
                )
                r1 = adapter.evaluate_through_gateway(gateway, p1, now_ms=1010.0)
                self.assertTrue(r1.accepted)

                # Second step jumps by 0.8 > 0.25 -> fallback
                p2 = adapter.build_proposal(
                    proposal_id="p2",
                    policy_version="v1",
                    normalized_action=(0.8,) * spec.action_dim,
                    state=state,
                    deadline_ms=1050.0,
                )
                r2 = adapter.evaluate_through_gateway(gateway, p2, now_ms=1015.0)
                self.assertFalse(r2.accepted)
                self.assertTrue(r2.used_fallback)
                self.assertEqual(r2.decision.reason, "action_rate_exceeded")
                self.assertEqual(r2.physical_action, spec.fallback_physical_action)

                # Unauthorized mode -> rejected with empty physical action
                p3 = adapter.build_proposal(
                    proposal_id="p3",
                    policy_version="v1",
                    normalized_action=(0.0,) * spec.action_dim,
                    state=state,
                    deadline_ms=1050.0,
                    mode="manual_override",
                )
                r3 = adapter.evaluate_through_gateway(gateway, p3, now_ms=1020.0)
                self.assertFalse(r3.accepted)
                self.assertFalse(r3.used_fallback)
                self.assertEqual(r3.decision.status, "rejected")
                self.assertEqual(r3.decision.reason, "mode_unauthorized")
                self.assertEqual(r3.physical_action, ())


class TestFailClosedValidationAndDimensionMismatch(unittest.TestCase):
    """Verify dimension mismatches, non-finite inputs, and out-of-range actions fail closed."""

    def test_dimension_mismatch_rejected_in_adapter_methods(self) -> None:
        cart = EmbodimentAdapter(CART_1D_SPEC)
        conveyor = EmbodimentAdapter(CONVEYOR_2D_SPEC)
        arm = EmbodimentAdapter(ARM_6DOF_SPEC)

        # Wrong state dimensions
        with self.assertRaisesRegex(ValueError, "state dimension mismatch"):
            cart.normalize_state((0.0, 0.0, 0.0), observation_id="obs", timestamp_ms=1.0)
        with self.assertRaisesRegex(ValueError, "state dimension mismatch"):
            conveyor.normalize_state((0.0, 0.0), observation_id="obs", timestamp_ms=1.0)
        with self.assertRaisesRegex(ValueError, "state dimension mismatch"):
            arm.normalize_state((0.0,) * 6, observation_id="obs", timestamp_ms=1.0)

        # Wrong action dimensions
        with self.assertRaisesRegex(ValueError, "action dimension mismatch"):
            cart.normalize_action((0.0, 0.0))
        with self.assertRaisesRegex(ValueError, "action dimension mismatch"):
            conveyor.normalize_action((0.0,))
        with self.assertRaisesRegex(ValueError, "action dimension mismatch"):
            arm.normalize_action((0.0,) * 5)

        # Wrong denormalize_action dimensions
        with self.assertRaisesRegex(ValueError, "action dimension mismatch"):
            cart.denormalize_action((0.0, 0.0))
        with self.assertRaisesRegex(ValueError, "action dimension mismatch"):
            arm.denormalize_action((0.0, 0.0))

        # Wrong build_proposal action dimensions
        arm_state = arm.normalize_state((0.0,) * 12, observation_id="obs", timestamp_ms=10.0)
        with self.assertRaisesRegex(ValueError, "action dimension mismatch"):
            arm.build_proposal(
                proposal_id="p-bad-dim",
                policy_version="v1",
                normalized_action=(0.0, 0.0),
                state=arm_state,
                deadline_ms=50.0,
            )

        # Wrong max_normalized_step_delta sequence length
        with self.assertRaisesRegex(ValueError, "dimension mismatch"):
            arm.build_gateway(freshness_limit_ms=50.0, max_normalized_step_delta=(0.1, 0.1))

    def test_dimension_mismatch_rejected_by_action_gateway_directly(self) -> None:
        arm = EmbodimentAdapter(ARM_6DOF_SPEC)
        gateway = arm.build_gateway(freshness_limit_ms=50.0)

        # Construct a raw ActionProposal with cart_1d's 1D action sent to arm_6dof's 6D gateway
        mismatched_proposal = ActionProposal(
            proposal_id="p-dim-mismatch",
            policy_version="v1",
            asset_id="arm_6dof",
            action=(0.0,),
            observation_id="obs-1",
            observation_time_ms=100.0,
            deadline_ms=150.0,
        )
        result = arm.evaluate_through_gateway(gateway, mismatched_proposal, now_ms=110.0)
        self.assertFalse(result.accepted)
        self.assertFalse(result.used_fallback)
        self.assertEqual(result.decision.status, "rejected")
        self.assertEqual(result.decision.reason, "action_dimension_mismatch")
        self.assertEqual(result.physical_action, ())

    def test_cross_embodiment_mismatch_rejected(self) -> None:
        cart = EmbodimentAdapter(CART_1D_SPEC)
        conveyor = EmbodimentAdapter(CONVEYOR_2D_SPEC)

        cart_state = cart.normalize_state((0.0, 0.0), observation_id="obs", timestamp_ms=10.0)
        cart_action = cart.normalize_action((0.0,))
        cart_gw = cart.build_gateway(freshness_limit_ms=50.0)

        with self.assertRaisesRegex(ValueError, "embodiment mismatch"):
            conveyor.denormalize_state(cart_state)
        with self.assertRaisesRegex(ValueError, "embodiment mismatch"):
            conveyor.denormalize_action(cart_action)
        with self.assertRaisesRegex(ValueError, "gateway asset_id mismatch"):
            conveyor.evaluate_through_gateway(
                cart_gw,
                ActionProposal(
                    proposal_id="p",
                    policy_version="v1",
                    asset_id="conveyor_2d",
                    action=(0.0, 0.0),
                    observation_id="obs",
                    observation_time_ms=10.0,
                    deadline_ms=50.0,
                ),
                now_ms=20.0,
            )

    def test_non_finite_and_out_of_range_normalized_inputs_rejected(self) -> None:
        cart = EmbodimentAdapter(CART_1D_SPEC)

        for bad in (float("nan"), float("inf"), float("-inf"), -1.0001, 1.0001, True):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    NormalizedAction("cart_1d", (bad,))
                with self.assertRaises(ValueError):
                    NormalizedState("cart_1d", "obs", 10.0, (bad, 0.0))
                with self.assertRaises(ValueError):
                    cart.denormalize_action((bad,))

        for bad_phys in (float("nan"), float("inf"), -10.1, 10.1):
            with self.subTest(bad_phys=bad_phys):
                with self.assertRaises(ValueError):
                    cart.normalize_action((bad_phys,))

        with self.assertRaises(ValueError):
            cart.normalize_state((0.0, float("nan")), observation_id="obs", timestamp_ms=10.0)
        with self.assertRaises(ValueError):
            cart.normalize_state((0.0, 0.0), observation_id="obs", timestamp_ms=float("inf"))

    def test_invalid_embodiment_spec_rejected(self) -> None:
        with self.assertRaises(ValueError):
            EmbodimentSpec(
                embodiment_id="bad_bounds",
                state_names=("x",),
                state_low=(1.0,),
                state_high=(1.0,),  # lo == hi not allowed
                state_units=("m",),
                action_names=("u",),
                action_low=(-1.0,),
                action_high=(1.0,),
                action_units=("N",),
                fallback_physical_action=(0.0,),
            )

        with self.assertRaises(ValueError):
            EmbodimentSpec(
                embodiment_id="bad_fallback",
                state_names=("x",),
                state_low=(-1.0,),
                state_high=(1.0,),
                state_units=("m",),
                action_names=("u",),
                action_low=(0.0,),
                action_high=(2.0,),
                action_units=("m/s",),
                fallback_physical_action=(-0.5,),  # outside [0.0, 2.0]
            )

        with self.assertRaises(ValueError):
            EmbodimentSpec(
                embodiment_id="nan_bound",
                state_names=("x",),
                state_low=(-1.0,),
                state_high=(math.nan,),
                state_units=("m",),
                action_names=("u",),
                action_low=(-1.0,),
                action_high=(1.0,),
                action_units=("N",),
                fallback_physical_action=(0.0,),
            )


if __name__ == "__main__":
    unittest.main()
