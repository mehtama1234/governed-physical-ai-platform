"""Unit tests for Wave 5 Stream 13: Robust Backward-Reachable Tube & Control-Invariant Set."""

from __future__ import annotations

import unittest

from gpai.control.streams.robust_reachability import (
    DisturbanceBound,
    InvarianceVerificationResult,
    ReachabilityConfigError,
    ReachabilitySpec,
    ReachabilityTube,
    compute_robust_backward_reachable_set,
    verify_disturbance_invariance,
)


class TestRobustReachability(unittest.TestCase):
    """Tests for 1D double-integrator robust backward reachability and invariance."""

    def _base_spec(self, w_max: float = 0.0, horizon: int = 60) -> ReachabilitySpec:
        return ReachabilitySpec(
            p_min=-2.0,
            p_max=2.0,
            v_min=-2.0,
            v_max=2.0,
            u_min=-2.0,
            u_max=2.0,
            dt=0.2,
            num_positions=41,
            num_velocities=41,
            num_controls=21,
            horizon=horizon,
            disturbance=DisturbanceBound(w_max=w_max),
        )

    def test_larger_disturbance_strictly_shrinks_reachable_set(self) -> None:
        """Requirement (1): larger w_max strictly shrinks the robust backward-reachable set."""
        tube_zero = compute_robust_backward_reachable_set(self._base_spec(w_max=0.0))
        tube_med = compute_robust_backward_reachable_set(self._base_spec(w_max=0.5))
        tube_high = compute_robust_backward_reachable_set(self._base_spec(w_max=1.0))

        self.assertTrue(tube_zero.converged)
        self.assertTrue(tube_med.converged)
        self.assertTrue(tube_high.converged)

        # Strict size reduction: |R*(1.0)| < |R*(0.5)| < |R*(0.0)| < |R_0|
        self.assertGreater(tube_high.safe_count, 0)
        self.assertLess(tube_high.safe_count, tube_med.safe_count)
        self.assertLess(tube_med.safe_count, tube_zero.safe_count)
        self.assertLess(tube_zero.safe_count, tube_zero.total_states)

        # Strict subset inclusion: every state safe under larger w_max is safe under smaller w_max
        for i in range(len(tube_zero.positions)):
            for j in range(len(tube_zero.velocities)):
                if tube_high.invariant_mask[i][j]:
                    self.assertTrue(tube_med.invariant_mask[i][j])
                if tube_med.invariant_mask[i][j]:
                    self.assertTrue(tube_zero.invariant_mask[i][j])

    def test_every_certified_state_is_invariant_under_worst_case_disturbances(self) -> None:
        """Requirement (2): every certified state has u in U staying in R* for all +-w_max."""
        for w_max in (0.0, 0.3, 0.6):
            spec = self._base_spec(w_max=w_max)
            tube = compute_robust_backward_reachable_set(spec)
            self.assertTrue(tube.converged)
            self.assertGreater(tube.safe_count, 0)

            # Independent verifier on worst-case extremes
            result: InvarianceVerificationResult = verify_disturbance_invariance(tube)
            self.assertTrue(result.is_invariant)
            self.assertEqual(result.checked_states, tube.safe_count)
            self.assertEqual(result.violating_states, ())

            # Also verify intermediate disturbance samples in [-w_max, +w_max]
            dense_samples = (
                (-w_max, -0.5 * w_max, 0.0, 0.5 * w_max, w_max)
                if w_max > 0.0
                else (0.0,)
            )
            dense_result = verify_disturbance_invariance(
                tube, disturbance_samples=dense_samples
            )
            self.assertTrue(dense_result.is_invariant)
            self.assertEqual(dense_result.violating_states, ())

            # Direct check that the recorded witnessing control itself is admissible and safe
            for i, p in enumerate(tube.positions):
                for j, v in enumerate(tube.velocities):
                    if not tube.invariant_mask[i][j]:
                        self.assertIsNone(tube.get_safe_control(i, j))
                        continue
                    u = tube.get_safe_control(i, j)
                    self.assertIsNotNone(u)
                    assert u is not None
                    self.assertGreaterEqual(u, spec.u_min - 1e-12)
                    self.assertLessEqual(u, spec.u_max + 1e-12)
                    for w in (-w_max, 0.0, w_max):
                        np_, nv_ = spec.step(p, v, u, w)
                        self.assertTrue(
                            tube.is_state_safe(np_, nv_),
                            msg=(
                                f"State ({p}, {v}) with u={u}, w={w} stepped to "
                                f"({np_}, {nv_}) outside invariant set (w_max={w_max})"
                            ),
                        )

    def test_boundary_unsafe_high_velocity_states_are_excluded(self) -> None:
        """Requirement (3): boundary-unsafe high-velocity states must be excluded."""
        tube = compute_robust_backward_reachable_set(self._base_spec(w_max=0.4))
        self.assertTrue(tube.converged)

        # Origin (0, 0) is comfortably inside the invariant set
        self.assertTrue(tube.is_state_safe(0.0, 0.0))

        # High positive velocity near upper position boundary cannot brake in time
        self.assertFalse(tube.is_state_safe(2.0, 2.0))
        self.assertFalse(tube.is_state_safe(1.9, 1.5))
        self.assertFalse(tube.is_state_safe(1.5, 1.8))

        # High negative velocity near lower position boundary cannot brake in time
        self.assertFalse(tube.is_state_safe(-2.0, -2.0))
        self.assertFalse(tube.is_state_safe(-1.9, -1.5))
        self.assertFalse(tube.is_state_safe(-1.5, -1.8))

        # States outside the safe box R_0 are excluded
        self.assertFalse(tube.is_state_safe(2.1, 0.0))
        self.assertFalse(tube.is_state_safe(0.0, -2.5))

        # Moving inward from the boundary is safe
        self.assertTrue(tube.is_state_safe(1.8, -1.0))
        self.assertTrue(tube.is_state_safe(-1.8, 1.0))

    def test_tube_monotone_nesting_and_convergence(self) -> None:
        """Backward-reachable tube satisfies R_0 >= R_1 >= ... >= R_K."""
        tube = compute_robust_backward_reachable_set(self._base_spec(w_max=0.4))
        self.assertIsInstance(tube, ReachabilityTube)
        self.assertTrue(tube.converged)
        self.assertGreater(tube.iterations, 1)
        self.assertEqual(len(tube.tube_masks), tube.iterations + 1)

        counts = tube.tube_counts
        self.assertEqual(counts[0], tube.total_states)
        for prev_count, next_count in zip(counts, counts[1:]):
            self.assertGreaterEqual(prev_count, next_count)
        # Last two masks must be identical upon convergence
        self.assertEqual(tube.tube_masks[-1], tube.tube_masks[-2])

    def test_conservative_rounding_requires_all_enclosing_corners(self) -> None:
        """Continuous state inside a cell is safe only if all 4 enclosing corners are safe."""
        spec = self._base_spec(w_max=0.0)
        # Exact grid point has 1 enclosing corner
        exact = spec.enclosing_cell_indices(0.0, 0.0)
        self.assertEqual(exact, ((20, 20),))

        # Interior cell point has 4 enclosing corners
        interior = spec.enclosing_cell_indices(0.05, 0.05)
        self.assertEqual(interior, ((20, 20), (20, 21), (21, 20), (21, 21)))

        # Out-of-bounds state returns None
        self.assertIsNone(spec.enclosing_cell_indices(2.01, 0.0))
        self.assertIsNone(spec.enclosing_cell_indices(0.0, -2.01))

    def test_overpowering_disturbance_empties_invariant_set(self) -> None:
        """When w_max > u_max, worst-case disturbance overpowers actuation -> empty set."""
        spec = ReachabilitySpec(
            p_min=-1.0,
            p_max=1.0,
            v_min=-1.0,
            v_max=1.0,
            u_min=-1.0,
            u_max=1.0,
            dt=0.2,
            num_positions=21,
            num_velocities=21,
            num_controls=11,
            horizon=60,
            disturbance=DisturbanceBound(w_max=2.0),
        )
        tube = compute_robust_backward_reachable_set(spec)
        self.assertTrue(tube.converged)
        self.assertEqual(tube.safe_count, 0)
        self.assertEqual(tube.safe_states(), [])
        verification = verify_disturbance_invariance(tube)
        self.assertTrue(verification.is_invariant)
        self.assertEqual(verification.checked_states, 0)

    def test_unconverged_short_horizon_fails_invariance_check(self) -> None:
        """A truncated 1-step tube R_1 is not yet control-invariant."""
        tube = compute_robust_backward_reachable_set(
            self._base_spec(w_max=0.4, horizon=1)
        )
        self.assertFalse(tube.converged)
        self.assertEqual(tube.iterations, 1)
        verification = verify_disturbance_invariance(tube)
        self.assertFalse(verification.is_invariant)
        self.assertGreater(len(verification.violating_states), 0)

    def test_config_validation_errors(self) -> None:
        """Invalid parameters raise ReachabilityConfigError."""
        with self.assertRaises(ReachabilityConfigError):
            DisturbanceBound(w_max=-0.1)
        with self.assertRaises(ReachabilityConfigError):
            DisturbanceBound(w_max=float("nan"))
        with self.assertRaises(ReachabilityConfigError):
            ReachabilitySpec(p_min=1.0, p_max=1.0)
        with self.assertRaises(ReachabilityConfigError):
            ReachabilitySpec(v_min=2.0, v_max=-2.0)
        with self.assertRaises(ReachabilityConfigError):
            ReachabilitySpec(u_min=1.0, u_max=-1.0)
        with self.assertRaises(ReachabilityConfigError):
            ReachabilitySpec(dt=0.0)
        with self.assertRaises(ReachabilityConfigError):
            ReachabilitySpec(num_positions=1)
        with self.assertRaises(ReachabilityConfigError):
            ReachabilitySpec(num_velocities=1)
        with self.assertRaises(ReachabilityConfigError):
            ReachabilitySpec(num_controls=0)
        with self.assertRaises(ReachabilityConfigError):
            ReachabilitySpec(horizon=-1)


if __name__ == "__main__":
    unittest.main()
