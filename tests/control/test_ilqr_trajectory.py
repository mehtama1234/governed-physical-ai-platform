"""Unit tests for Wave 3 Stream 10: Iterative LQR (iLQR) nonlinear trajectory optimizer."""

from __future__ import annotations

import math
import unittest

from gpai.control.streams.ilqr_trajectory import (
    evaluate_trajectory_cost,
    iLQRConfig,
    iLQRConfigError,
    iLQRResult,
    pendulum_jacobians,
    pendulum_step,
    rollout_pendulum,
    solve_ilqr_pendulum,
)


class TestILQRTrajectory(unittest.TestCase):
    def test_analytical_jacobians_match_central_finite_differences(self) -> None:
        cfg = iLQRConfig(dt=0.05, mass=1.2, length=0.8, gravity=9.81, damping=0.2)
        eps = 1e-6
        test_points = [
            ((0.0, 0.0), 0.0),
            ((0.7, -1.3), 2.5),
            ((math.pi / 2.0, 2.1), -4.0),
            ((math.pi, -0.4), 1.1),
        ]

        for state, u in test_points:
            f_x, f_u = pendulum_jacobians(state, u, cfg)

            # Numerical df/dtheta
            xp = pendulum_step((state[0] + eps, state[1]), u, cfg)
            xm = pendulum_step((state[0] - eps, state[1]), u, cfg)
            df_dtheta = ((xp[0] - xm[0]) / (2.0 * eps), (xp[1] - xm[1]) / (2.0 * eps))

            # Numerical df/domega
            xp = pendulum_step((state[0], state[1] + eps), u, cfg)
            xm = pendulum_step((state[0], state[1] - eps), u, cfg)
            df_domega = ((xp[0] - xm[0]) / (2.0 * eps), (xp[1] - xm[1]) / (2.0 * eps))

            # Numerical df/du
            up = pendulum_step(state, u + eps, cfg)
            um = pendulum_step(state, u - eps, cfg)
            df_du = ((up[0] - um[0]) / (2.0 * eps), (up[1] - um[1]) / (2.0 * eps))

            self.assertAlmostEqual(f_x[0][0], df_dtheta[0], places=7)
            self.assertAlmostEqual(f_x[1][0], df_dtheta[1], places=7)
            self.assertAlmostEqual(f_x[0][1], df_domega[0], places=7)
            self.assertAlmostEqual(f_x[1][1], df_domega[1], places=7)
            self.assertAlmostEqual(f_u[0], df_du[0], places=7)
            self.assertAlmostEqual(f_u[1], df_du[1], places=7)

    def test_swing_up_monotonic_cost_decrease_and_box_constraints(self) -> None:
        # Underactuated swing-up: u_max = 6.0 < m*g*l = 9.81 forces nonlinear pumping
        cfg = iLQRConfig(
            dt=0.04,
            horizon=120,
            u_min=-6.0,
            u_max=6.0,
            q_theta=2.0,
            q_omega=0.2,
            q_terminal_theta=80.0,
            q_terminal_omega=8.0,
            r_torque=0.02,
            max_iters=100,
        )
        res = solve_ilqr_pendulum(x0=(0.0, 0.0), target=(math.pi, 0.0), config=cfg)

        self.assertIsInstance(res, iLQRResult)
        self.assertEqual(len(res.states), cfg.horizon + 1)
        self.assertEqual(len(res.controls), cfg.horizon)
        self.assertGreater(res.accepted_iterations, 0)
        self.assertEqual(len(res.cost_history), res.accepted_iterations + 1)

        # (1) Strict monotonic cost decrease across every accepted iLQR iteration
        for prev_cost, next_cost in zip(res.cost_history, res.cost_history[1:]):
            self.assertLess(next_cost, prev_cost)
        self.assertEqual(res.initial_cost, res.cost_history[0])
        self.assertEqual(res.final_cost, res.cost_history[-1])
        self.assertLess(res.final_cost, 0.25 * res.initial_cost)

        # (2) Strict torque box-constraint satisfaction at every step
        self.assertEqual(res.max_control_violation, 0.0)
        for u in res.controls:
            self.assertGreaterEqual(u, cfg.u_min)
            self.assertLessEqual(u, cfg.u_max)

        # Verify trajectory rollout consistency with returned controls
        replay_states = rollout_pendulum((0.0, 0.0), res.controls, cfg)
        replay_cost = evaluate_trajectory_cost(replay_states, res.controls, (math.pi, 0.0), cfg)
        self.assertAlmostEqual(replay_cost, res.final_cost, places=9)

        # (3) Stabilizes pendulum near target upright angle (pi, 0)
        final_theta, final_omega = res.states[-1]
        self.assertLess(abs(final_theta - math.pi), 0.15)
        self.assertLess(abs(final_omega), 0.25)
        self.assertLess(res.final_state_error, 0.25)

    def test_upright_stabilization_tight_convergence(self) -> None:
        cfg = iLQRConfig(
            dt=0.03,
            horizon=80,
            u_min=-8.0,
            u_max=8.0,
            q_theta=5.0,
            q_omega=0.5,
            q_terminal_theta=100.0,
            q_terminal_omega=10.0,
            r_torque=0.05,
            max_iters=60,
        )
        x0 = (math.pi - 0.7, 0.9)
        target = (math.pi, 0.0)
        res = solve_ilqr_pendulum(x0=x0, target=target, config=cfg)

        self.assertTrue(res.converged)
        self.assertGreater(res.accepted_iterations, 0)
        for prev_cost, next_cost in zip(res.cost_history, res.cost_history[1:]):
            self.assertLess(next_cost, prev_cost)

        self.assertEqual(res.max_control_violation, 0.0)
        for u in res.controls:
            self.assertGreaterEqual(u, cfg.u_min)
            self.assertLessEqual(u, cfg.u_max)

        # Very low terminal error and cost for upright stabilization
        self.assertLess(abs(res.states[-1][0] - math.pi), 0.02)
        self.assertLess(abs(res.states[-1][1]), 0.05)
        self.assertLess(res.final_cost, 0.1 * res.initial_cost)

    def test_tight_asymmetric_torque_bounds_actively_clamped(self) -> None:
        cfg = iLQRConfig(
            dt=0.04,
            horizon=60,
            u_min=-2.5,
            u_max=3.0,
            q_theta=4.0,
            q_omega=0.3,
            q_terminal_theta=50.0,
            q_terminal_omega=5.0,
            r_torque=0.01,
            max_iters=50,
        )
        # Warm start intentionally outside bounds to verify initial clamping
        bad_warm_start = [10.0 if k % 2 == 0 else -10.0 for k in range(cfg.horizon)]
        res = solve_ilqr_pendulum(
            x0=(math.pi - 0.5, 0.0),
            target=(math.pi, 0.0),
            config=cfg,
            initial_controls=bad_warm_start,
        )

        self.assertEqual(res.max_control_violation, 0.0)
        for u in res.controls:
            self.assertGreaterEqual(u, cfg.u_min)
            self.assertLessEqual(u, cfg.u_max)

        for prev_cost, next_cost in zip(res.cost_history, res.cost_history[1:]):
            self.assertLess(next_cost, prev_cost)

    def test_config_validation_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(iLQRConfigError):
            iLQRConfig(dt=0.0)
        with self.assertRaises(iLQRConfigError):
            iLQRConfig(horizon=0)
        with self.assertRaises(iLQRConfigError):
            iLQRConfig(u_min=2.0, u_max=1.0)
        with self.assertRaises(iLQRConfigError):
            iLQRConfig(r_torque=0.0)
        with self.assertRaises(iLQRConfigError):
            iLQRConfig(mu_min=1.0, mu_init=0.1, mu_max=10.0)
        with self.assertRaises(iLQRConfigError):
            solve_ilqr_pendulum(
                x0=(0.0, 0.0),
                config=iLQRConfig(horizon=10),
                initial_controls=[0.0] * 5,
            )


if __name__ == "__main__":
    unittest.main()
