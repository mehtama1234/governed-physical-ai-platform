"""Unit tests for Wave 6 Stream 15: Noise-Robust SINDy System Identification."""

from __future__ import annotations

import math
import random
import unittest

from gpai.control.streams.sindy_sysid import (
    FEATURE_NAMES,
    SINDyConfig,
    SINDyConfigError,
    SINDyResult,
    damped_oscillator_rhs,
    double_integrator_rhs,
    finite_difference_derivative,
    fit_sindy_stlsq,
    savitzky_golay_derivative,
    simulate_rk4,
)


def _signal_std(values: list[float]) -> float:
    mean = sum(values) / len(values)
    var = sum((val - mean) ** 2 for val in values) / len(values)
    return math.sqrt(var)


def _add_relative_gaussian_noise(
    values: list[float], noise_fraction: float, rng: random.Random
) -> list[float]:
    sigma = noise_fraction * _signal_std(values)
    return [val + rng.gauss(0.0, sigma) for val in values]


def _rmse(a: list[float], b: list[float]) -> float:
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)) / len(a))


class TestSINDySysID(unittest.TestCase):
    """Tests for RK4 simulation, Savitzky-Golay differentiation, and STLSQ SINDy."""

    def test_damped_oscillator_recovery_under_2_percent_gaussian_noise(self) -> None:
        """Requirement (1a): recover damped oscillator under 2% Gaussian sensor noise."""
        stiffness = 2.5
        damping = 0.6
        input_gain = 1.4
        dt = 0.01
        num_steps = 1500  # 15 seconds

        def excitation(t: float) -> float:
            return (
                1.5 * math.sin(1.1 * t)
                + 1.0 * math.cos(2.3 * t)
                + 0.7 * math.sin(3.7 * t)
            )

        rhs = damped_oscillator_rhs(stiffness, damping, input_gain)
        _t, x_true, v_true, u = simulate_rk4(
            rhs=rhs,
            initial_state=(0.8, -0.3),
            dt=dt,
            num_steps=num_steps,
            control_fn=excitation,
        )

        rng = random.Random(42)
        x_noisy = _add_relative_gaussian_noise(x_true, 0.02, rng)
        v_noisy = _add_relative_gaussian_noise(v_true, 0.02, rng)

        config = SINDyConfig(
            dt=dt,
            threshold=0.08,
            max_iter=10,
            sg_window=25,
            sg_poly_order=3,
            smooth_states=True,
        )
        result: SINDyResult = fit_sindy_stlsq(x_noisy, v_noisy, u, config)

        # Exact sparse support: dx/dt = v, dv/dt = -k*x - c*v + b*u
        self.assertEqual(result.feature_names, FEATURE_NAMES)
        self.assertEqual(result.dx_support, ("v",))
        self.assertEqual(result.dv_support, ("x", "v", "u"))

        dx_map = result.dx_dict()
        dv_map = result.dv_dict()

        # Spurious nonlinear and constant terms strictly zeroed out
        for spurious in ("1", "x", "u", "x^2", "x*v", "v^2"):
            self.assertEqual(dx_map[spurious], 0.0)
        for spurious in ("1", "x^2", "x*v", "v^2"):
            self.assertEqual(dv_map[spurious], 0.0)

        # Parameter relative error < 5%
        self.assertLess(abs(dx_map["v"] - 1.0) / 1.0, 0.05)
        self.assertLess(abs(dv_map["x"] - (-stiffness)) / stiffness, 0.05)
        self.assertLess(abs(dv_map["v"] - (-damping)) / damping, 0.05)
        self.assertLess(abs(dv_map["u"] - input_gain) / input_gain, 0.05)

        self.assertGreater(result.dx_r2, 0.95)
        self.assertGreater(result.dv_r2, 0.95)

        # Verify identified model rolls out accurately with RK4
        def identified_rhs(_t: float, state: tuple[float, float], ctrl: float) -> tuple[float, float]:
            return result.predict_derivatives(state[0], state[1], ctrl)

        _t_id, x_id, v_id, _u_id = simulate_rk4(
            rhs=identified_rhs,
            initial_state=(0.8, -0.3),
            dt=dt,
            num_steps=num_steps,
            control_fn=excitation,
        )
        self.assertLess(_rmse(x_id, x_true), 0.05)
        self.assertLess(_rmse(v_id, v_true), 0.05)

    def test_double_integrator_recovery_under_2_percent_gaussian_noise(self) -> None:
        """Requirement (1b): recover double integrator under 2% Gaussian sensor noise."""
        input_gain = 1.25
        dt = 0.01
        num_steps = 1500

        # Zero-mean multi-frequency excitation keeps double-integrator trajectory bounded
        def excitation(t: float) -> float:
            return (
                1.8 * math.cos(1.5 * t)
                - 1.2 * math.cos(2.9 * t)
                + 0.9 * math.sin(4.1 * t)
            )

        rhs = double_integrator_rhs(input_gain)
        _t, x_true, v_true, u = simulate_rk4(
            rhs=rhs,
            initial_state=(0.2, 0.0),
            dt=dt,
            num_steps=num_steps,
            control_fn=excitation,
        )

        rng = random.Random(123)
        x_noisy = _add_relative_gaussian_noise(x_true, 0.02, rng)
        v_noisy = _add_relative_gaussian_noise(v_true, 0.02, rng)

        config = SINDyConfig(
            dt=dt,
            threshold=0.08,
            max_iter=10,
            sg_window=25,
            sg_poly_order=3,
            smooth_states=True,
        )
        result = fit_sindy_stlsq(x_noisy, v_noisy, u, config)

        # Exact sparse support: dx/dt = v, dv/dt = b*u
        self.assertEqual(result.dx_support, ("v",))
        self.assertEqual(result.dv_support, ("u",))

        dx_map = result.dx_dict()
        dv_map = result.dv_dict()

        for spurious in ("1", "x", "v", "x^2", "x*v", "v^2"):
            self.assertEqual(dv_map[spurious], 0.0)

        # Parameter relative error < 5%
        self.assertLess(abs(dx_map["v"] - 1.0) / 1.0, 0.05)
        self.assertLess(abs(dv_map["u"] - input_gain) / input_gain, 0.05)
        self.assertGreater(result.dx_r2, 0.95)
        self.assertGreater(result.dv_r2, 0.95)

    def test_nonlinear_quadratic_system_retains_true_nonlinear_term(self) -> None:
        """Verify STLSQ keeps genuine nonlinear terms (x^2) while zeroing absent ones."""
        dt = 0.01
        num_steps = 1500

        def excitation(t: float) -> float:
            return 1.6 * math.sin(1.2 * t) + 1.1 * math.cos(2.5 * t)

        def nonlinear_rhs(_t: float, state: tuple[float, float], u: float) -> tuple[float, float]:
            x, v = state
            return v, -2.0 * x - 0.5 * v + 1.0 * u + 0.45 * (x * x)

        _t, x_true, v_true, u = simulate_rk4(
            rhs=nonlinear_rhs,
            initial_state=(0.6, 0.1),
            dt=dt,
            num_steps=num_steps,
            control_fn=excitation,
        )

        rng = random.Random(7)
        x_noisy = _add_relative_gaussian_noise(x_true, 0.02, rng)
        v_noisy = _add_relative_gaussian_noise(v_true, 0.02, rng)

        config = SINDyConfig(
            dt=dt,
            threshold=0.08,
            max_iter=10,
            sg_window=25,
            sg_poly_order=3,
            smooth_states=True,
        )
        result = fit_sindy_stlsq(x_noisy, v_noisy, u, config)

        self.assertEqual(result.dx_support, ("v",))
        self.assertEqual(result.dv_support, ("x", "v", "u", "x^2"))

        dv_map = result.dv_dict()
        self.assertEqual(dv_map["1"], 0.0)
        self.assertEqual(dv_map["x*v"], 0.0)
        self.assertEqual(dv_map["v^2"], 0.0)

        self.assertLess(abs(dv_map["x"] - (-2.0)) / 2.0, 0.05)
        self.assertLess(abs(dv_map["v"] - (-0.5)) / 0.5, 0.05)
        self.assertLess(abs(dv_map["u"] - 1.0) / 1.0, 0.05)
        self.assertLess(abs(dv_map["x^2"] - 0.45) / 0.45, 0.05)

    def test_savitzky_golay_dramatically_beats_raw_finite_difference_under_noise(self) -> None:
        """Requirement (2): Savitzky-Golay derivative dramatically outperforms finite difference."""
        dt = 0.01
        n = 1001
        ts = [i * dt for i in range(n)]
        # Smooth multi-frequency test signal with known analytic derivative
        y_true = [math.sin(2.0 * t) + 0.5 * math.cos(3.5 * t) for t in ts]
        dy_true = [2.0 * math.cos(2.0 * t) - 1.75 * math.sin(3.5 * t) for t in ts]

        rng = random.Random(99)
        y_noisy = _add_relative_gaussian_noise(y_true, 0.02, rng)

        dy_fd = finite_difference_derivative(y_noisy, dt)
        dy_sg = savitzky_golay_derivative(y_noisy, dt, window_length=25, poly_order=3, deriv=1)

        # Evaluate on interior points where both methods are centered
        trim = 12
        fd_rmse = _rmse(dy_fd[trim:-trim], dy_true[trim:-trim])
        sg_rmse = _rmse(dy_sg[trim:-trim], dy_true[trim:-trim])

        # Savitzky-Golay should reduce derivative RMSE by well over 10x
        self.assertLess(sg_rmse, 0.15)
        self.assertGreater(fd_rmse, 1.0)
        self.assertGreater(fd_rmse / sg_rmse, 10.0)

    def test_savitzky_golay_exact_on_cubic_polynomial(self) -> None:
        """Savitzky-Golay with poly_order=3 reproduces cubic derivatives to machine precision."""
        dt = 0.05
        n = 51
        ts = [i * dt for i in range(n)]
        # p(t) = 0.4 t^3 - 1.2 t^2 + 0.7 t + 2.0
        y = [0.4 * t**3 - 1.2 * t**2 + 0.7 * t + 2.0 for t in ts]
        dy_exact = [1.2 * t**2 - 2.4 * t + 0.7 for t in ts]
        d2y_exact = [2.4 * t - 2.4 for t in ts]

        y_smooth = savitzky_golay_derivative(y, dt, window_length=11, poly_order=3, deriv=0)
        dy_sg = savitzky_golay_derivative(y, dt, window_length=11, poly_order=3, deriv=1)
        d2y_sg = savitzky_golay_derivative(y, dt, window_length=11, poly_order=3, deriv=2)

        # Exact everywhere including boundaries
        self.assertLess(_rmse(y_smooth, y), 1e-10)
        self.assertLess(_rmse(dy_sg, dy_exact), 1e-9)
        self.assertLess(_rmse(d2y_sg, d2y_exact), 1e-8)

    def test_rk4_fourth_order_accuracy_on_undamped_oscillator(self) -> None:
        """Confirm RK4 preserves harmonic oscillator energy with 4th-order accuracy."""
        rhs = damped_oscillator_rhs(stiffness=4.0, damping=0.0, input_gain=0.0)
        dt = 0.01
        num_steps = 1000  # T = 10s, omega = 2 rad/s
        ts, xs, vs, _us = simulate_rk4(
            rhs=rhs,
            initial_state=(1.0, 0.0),
            dt=dt,
            num_steps=num_steps,
            control_fn=lambda _t: 0.0,
        )
        # Analytic solution: x(t) = cos(2t), v(t) = -2 sin(2t)
        x_exact = [math.cos(2.0 * t) for t in ts]
        v_exact = [-2.0 * math.sin(2.0 * t) for t in ts]
        self.assertLess(_rmse(xs, x_exact), 1e-7)
        self.assertLess(_rmse(vs, v_exact), 2e-7)

    def test_validation_and_equation_formatting(self) -> None:
        """Verify config/data validation errors and human-readable equation formatting."""
        with self.assertRaises(SINDyConfigError):
            SINDyConfig(dt=0.0)
        with self.assertRaises(SINDyConfigError):
            SINDyConfig(dt=0.01, sg_window=10)  # even window
        with self.assertRaises(SINDyConfigError):
            SINDyConfig(dt=0.01, sg_window=5, sg_poly_order=5)  # poly_order >= window
        with self.assertRaises(SINDyConfigError):
            fit_sindy_stlsq([0.0] * 10, [0.0] * 9, [0.0] * 10, SINDyConfig(dt=0.01, sg_window=5))

        # Formatting sanity check
        rhs = damped_oscillator_rhs(2.0, 0.5, 1.0)
        _t, x, v, u = simulate_rk4(rhs, (1.0, 0.0), 0.01, 500, lambda t: math.sin(2.0 * t))
        res = fit_sindy_stlsq(x, v, u, SINDyConfig(dt=0.01, threshold=0.05, sg_window=11))
        eq_dx, eq_dv = res.format_equations(precision=2)
        self.assertIn("dx/dt =", eq_dx)
        self.assertIn("*v", eq_dx)
        self.assertIn("dv/dt =", eq_dv)
        self.assertIn("*x", eq_dv)
        self.assertIn("*u", eq_dv)


if __name__ == "__main__":
    unittest.main()
