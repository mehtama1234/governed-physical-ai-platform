"""Unit tests for Wave 7 Stream 16: Multi-Step Long-Horizon Surrogate Rollout Evaluator."""

from __future__ import annotations

import math
import unittest

from gpai.control.streams.long_horizon_rollout import (
    REQUIRED_HORIZONS,
    RolloutConfigError,
    RolloutGateConfig,
    RolloutHorizonReport,
    damped_oscillator_rk4_step,
    evaluate_long_horizon_rollout,
)


class TestLongHorizonRollout(unittest.TestCase):
    """Tests for open-loop multi-step rollout evaluation and CL-008 detection."""

    def _sinusoidal_controls(self, n: int = 100) -> list[float]:
        return [0.4 * math.sin(0.15 * k) for k in range(n)]

    def test_exact_physics_surrogate_passes_all_four_horizons(self) -> None:
        """An exact physics surrogate has zero error and passes horizons 1, 10, 50, 100."""
        controls = self._sinusoidal_controls(100)

        def true_step(state: tuple[float, ...], u: float, dt: float) -> tuple[float, float]:
            return damped_oscillator_rk4_step(state, u, dt, mass=1.0, stiffness=2.0, damping=0.2)

        report = evaluate_long_horizon_rollout(
            initial_state=(1.0, 0.0),
            controls=controls,
            true_step_fn=true_step,
            surrogate_step_fn=true_step,
            dt=0.05,
        )

        self.assertIsInstance(report, RolloutHorizonReport)
        self.assertTrue(report.passed)
        self.assertEqual(report.horizons, REQUIRED_HORIZONS)
        self.assertEqual(report.failing_horizons, ())
        self.assertEqual(report.failure_reasons, ())
        self.assertFalse(report.non_finite_detected)
        self.assertIsNone(report.first_non_finite_step)
        self.assertFalse(report.cl008_short_horizon_masking)
        self.assertEqual(report.steps_evaluated, 100)

        for h in REQUIRED_HORIZONS:
            m = report.metrics[h]
            self.assertTrue(m.passed)
            self.assertEqual(m.reason, "ok")
            self.assertAlmostEqual(m.rmse, 0.0, places=12)
            self.assertAlmostEqual(m.max_error, 0.0, places=12)
            self.assertAlmostEqual(m.endpoint_l2_error, 0.0, places=12)

    def test_accurate_slightly_perturbed_surrogate_passes_all_four_horizons(self) -> None:
        """An accurate physics surrogate with tiny parameter mismatch passes all 4 gates."""
        controls = self._sinusoidal_controls(100)

        def true_step(state: tuple[float, ...], u: float, dt: float) -> tuple[float, float]:
            return damped_oscillator_rk4_step(state, u, dt, mass=1.0, stiffness=2.0, damping=0.2)

        def accurate_surrogate(state: tuple[float, ...], u: float, dt: float) -> tuple[float, float]:
            return damped_oscillator_rk4_step(
                state, u, dt, mass=1.001, stiffness=2.002, damping=0.201
            )

        report = evaluate_long_horizon_rollout(
            initial_state=(1.0, 0.0),
            controls=controls,
            true_step_fn=true_step,
            surrogate_step_fn=accurate_surrogate,
            dt=0.05,
            config=RolloutGateConfig(
                max_1step_rmse=0.01,
                max_10step_rmse=0.05,
                max_50step_rmse=0.25,
                max_100step_rmse=0.50,
            ),
        )

        self.assertTrue(report.passed)
        self.assertEqual(report.failing_horizons, ())
        self.assertLess(report.rmse_1step, 0.01)
        self.assertLess(report.rmse_10step, 0.05)
        self.assertLess(report.rmse_50step, 0.25)
        self.assertLess(report.rmse_100step, 0.50)

    def test_cl008_subtly_biased_surrogate_passes_1step_but_fails_50_and_100_step(self) -> None:
        """Catch PIML CL-008: tiny 1-step error (< 0.01) yet catastrophic 50/100-step divergence."""
        controls = self._sinusoidal_controls(100)

        def true_step(state: tuple[float, ...], u: float, dt: float) -> tuple[float, float]:
            return damped_oscillator_rk4_step(state, u, dt, mass=1.0, stiffness=2.0, damping=0.20)

        # Surrogate with subtle negative damping bias: injects energy on every step.
        # On 1 step (dt=0.05) the error is tiny (< 0.01), but over 50-100 autoregressive
        # steps the amplitude grows exponentially instead of decaying.
        def biased_surrogate(state: tuple[float, ...], u: float, dt: float) -> tuple[float, float]:
            return damped_oscillator_rk4_step(state, u, dt, mass=1.0, stiffness=2.0, damping=-0.60)

        cfg = RolloutGateConfig(
            max_1step_rmse=0.01,
            max_10step_rmse=0.05,
            max_50step_rmse=0.25,
            max_100step_rmse=0.50,
        )
        report = evaluate_long_horizon_rollout(
            initial_state=(1.0, 0.0),
            controls=controls,
            true_step_fn=true_step,
            surrogate_step_fn=biased_surrogate,
            dt=0.05,
            config=cfg,
        )

        # Overall gate MUST fail closed.
        self.assertFalse(report.passed)
        self.assertFalse(report.non_finite_detected)
        self.assertTrue(report.cl008_short_horizon_masking)

        # 1-step horizon looks deceptively clean (< 0.01).
        self.assertTrue(report.metrics[1].passed)
        self.assertLess(report.rmse_1step, 0.01)

        # 50-step and 100-step horizons MUST fail with explicit ceiling reasons.
        self.assertFalse(report.metrics[50].passed)
        self.assertFalse(report.metrics[100].passed)
        self.assertIn(50, report.failing_horizons)
        self.assertIn(100, report.failing_horizons)
        self.assertGreater(report.rmse_50step, cfg.max_50step_rmse)
        self.assertGreater(report.rmse_100step, cfg.max_100step_rmse)

        joined_reasons = " | ".join(report.failure_reasons)
        self.assertIn("horizon=50", joined_reasons)
        self.assertIn("max_50step_rmse", joined_reasons)
        self.assertIn("horizon=100", joined_reasons)
        self.assertIn("max_100step_rmse", joined_reasons)

    def test_exact_open_loop_rmse_and_max_error_formula(self) -> None:
        """Verify exact analytical open-loop RMSE and max error at horizons 1, 10, 50, 100."""
        # 1D integrator: true x_{k+1} = x_k + u_k * dt; surrogate adds constant bias delta = 0.005.
        # After k open-loop steps, error is exactly e_k = k * delta.
        # RMSE(H) = delta * sqrt((H + 1) * (2H + 1) / 6), max_error(H) = H * delta.
        delta = 0.005
        controls = [0.0] * 100

        def true_step(state: tuple[float, ...], u: float, dt: float) -> tuple[float, ...]:
            return (state[0] + u * dt,)

        def drifting_surrogate(state: tuple[float, ...], u: float, dt: float) -> tuple[float, ...]:
            return (state[0] + u * dt + delta,)

        cfg = RolloutGateConfig(
            max_1step_rmse=0.01,
            max_10step_rmse=0.05,
            max_50step_rmse=0.10,
            max_100step_rmse=0.20,
        )
        report = evaluate_long_horizon_rollout(
            initial_state=(0.0,),
            controls=controls,
            true_step_fn=true_step,
            surrogate_step_fn=drifting_surrogate,
            dt=0.1,
            config=cfg,
        )

        for h in REQUIRED_HORIZONS:
            expected_rmse = delta * math.sqrt((h + 1) * (2 * h + 1) / 6.0)
            expected_max = h * delta
            self.assertAlmostEqual(report.metrics[h].rmse, expected_rmse, places=12)
            self.assertAlmostEqual(report.metrics[h].max_error, expected_max, places=12)
            self.assertAlmostEqual(report.metrics[h].endpoint_l2_error, expected_max, places=12)

        # At delta=0.005: H=1 rmse=0.005 (pass), H=10 rmse=0.03102 (pass),
        # H=50 rmse=0.14648 (fail > 0.10), H=100 rmse=0.29018 (fail > 0.20).
        self.assertFalse(report.passed)
        self.assertEqual(report.failing_horizons, (50, 100))
        self.assertTrue(report.cl008_short_horizon_masking)

    def test_non_finite_nan_mid_rollout_fails_closed(self) -> None:
        """NaN emitted by surrogate at step 25 fails closed on horizons 50 and 100."""
        controls = [0.0] * 100
        step_counter = {"k": 0}

        def true_step(state: tuple[float, ...], u: float, dt: float) -> tuple[float, ...]:
            return (state[0], state[1])

        def nan_surrogate(state: tuple[float, ...], u: float, dt: float) -> tuple[float, ...]:
            step_counter["k"] += 1
            if step_counter["k"] == 25:
                return (math.nan, 0.0)
            return (state[0], state[1])

        report = evaluate_long_horizon_rollout(
            initial_state=(1.0, 0.0),
            controls=controls,
            true_step_fn=true_step,
            surrogate_step_fn=nan_surrogate,
            dt=0.05,
        )

        self.assertFalse(report.passed)
        self.assertTrue(report.non_finite_detected)
        self.assertEqual(report.first_non_finite_step, 25)
        self.assertEqual(report.steps_evaluated, 24)
        self.assertTrue(report.metrics[1].passed)
        self.assertTrue(report.metrics[10].passed)
        self.assertFalse(report.metrics[50].passed)
        self.assertFalse(report.metrics[100].passed)
        self.assertTrue(math.isinf(report.rmse_50step))
        self.assertTrue(math.isinf(report.rmse_100step))
        self.assertEqual(report.failing_horizons, (50, 100))
        self.assertTrue(all("non-finite" in r for r in report.failure_reasons))

    def test_non_finite_overflow_blowup_fails_closed(self) -> None:
        """Runaway quadratic blowup causing OverflowError or inf fails closed cleanly."""
        controls = [0.0] * 100

        def true_step(state: tuple[float, ...], u: float, dt: float) -> tuple[float, ...]:
            return (state[0],)

        def exploding_surrogate(state: tuple[float, ...], u: float, dt: float) -> tuple[float, ...]:
            x = state[0]
            return (x * x + 2.0,)

        report = evaluate_long_horizon_rollout(
            initial_state=(2.0,),
            controls=controls,
            true_step_fn=true_step,
            surrogate_step_fn=exploding_surrogate,
            dt=0.05,
        )

        self.assertFalse(report.passed)
        self.assertTrue(report.non_finite_detected)
        self.assertIsNotNone(report.first_non_finite_step)
        self.assertGreater(len(report.failing_horizons), 0)
        self.assertIn(100, report.failing_horizons)

    def test_non_finite_initial_state_and_control_fail_closed(self) -> None:
        """Non-finite initial state or control input fails closed immediately."""
        controls = [0.0] * 100

        def identity_step(state: tuple[float, ...], u: float, dt: float) -> tuple[float, ...]:
            return state

        report_init = evaluate_long_horizon_rollout(
            initial_state=(math.inf, 0.0),
            controls=controls,
            true_step_fn=identity_step,
            surrogate_step_fn=identity_step,
            dt=0.05,
        )
        self.assertFalse(report_init.passed)
        self.assertTrue(report_init.non_finite_detected)
        self.assertEqual(report_init.first_non_finite_step, 0)
        self.assertEqual(report_init.failing_horizons, REQUIRED_HORIZONS)

        bad_controls = [0.0] * 100
        bad_controls[5] = math.nan
        report_ctrl = evaluate_long_horizon_rollout(
            initial_state=(0.0, 0.0),
            controls=bad_controls,
            true_step_fn=identity_step,
            surrogate_step_fn=identity_step,
            dt=0.05,
        )
        self.assertFalse(report_ctrl.passed)
        self.assertTrue(report_ctrl.non_finite_detected)
        self.assertEqual(report_ctrl.first_non_finite_step, 6)
        self.assertEqual(report_ctrl.failing_horizons, (10, 50, 100))

    def test_invalid_config_and_arguments_raise_config_error(self) -> None:
        """Invalid gate ceilings, dt, state, or short controls raise RolloutConfigError."""
        with self.assertRaises(RolloutConfigError):
            RolloutGateConfig(max_1step_rmse=0.0)
        with self.assertRaises(RolloutConfigError):
            RolloutGateConfig(max_10step_rmse=-0.1)
        with self.assertRaises(RolloutConfigError):
            RolloutGateConfig(max_50step_rmse=math.nan)
        with self.assertRaises(RolloutConfigError):
            RolloutGateConfig(max_100step_rmse=math.inf)
        with self.assertRaises(RolloutConfigError):
            RolloutGateConfig(max_1step_rmse=True)  # type: ignore[arg-type]

        def identity_step(state: tuple[float, ...], u: float, dt: float) -> tuple[float, ...]:
            return state

        with self.assertRaises(RolloutConfigError):
            evaluate_long_horizon_rollout(
                initial_state=(),
                controls=[0.0] * 100,
                true_step_fn=identity_step,
                surrogate_step_fn=identity_step,
            )
        with self.assertRaises(RolloutConfigError):
            evaluate_long_horizon_rollout(
                initial_state=(0.0,),
                controls=[0.0] * 50,
                true_step_fn=identity_step,
                surrogate_step_fn=identity_step,
            )
        with self.assertRaises(RolloutConfigError):
            evaluate_long_horizon_rollout(
                initial_state=(0.0,),
                controls=[0.0] * 100,
                true_step_fn=identity_step,
                surrogate_step_fn=identity_step,
                dt=0.0,
            )


if __name__ == "__main__":
    unittest.main()
