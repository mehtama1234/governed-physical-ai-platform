"""Unit tests for Wave 4 Stream 12: Control Barrier Function (CBF) QP safety filter."""

from __future__ import annotations

import math
import unittest

from gpai.control.streams.cbf_qp_filter import (
    CBFConfigError,
    CBFConstraint,
    CBFFilterResult,
    CBFQPFilter,
    CircularObstacle,
    VelocityBounds,
    WorkspaceBounds,
    solve_2d_box_halfspace_qp,
)


class TestCBFQPFilter(unittest.TestCase):
    def test_obstacle_deflection_200_step_closed_loop_trajectory(self) -> None:
        """Nominal velocity heading straight into an obstacle is smoothly deflected with h(x_k) >= 0."""
        obstacle = CircularObstacle(center=(2.0, 0.0), radius=0.6, name="pillar")
        vel_bounds = VelocityBounds(vx_min=-1.5, vx_max=1.5, vy_min=-1.5, vy_max=1.5)
        cbf = CBFQPFilter(
            obstacles=(obstacle,),
            velocity_bounds=vel_bounds,
            alpha=3.0,
        )

        # Start slightly off the symmetry axis so the straight-line path to the goal
        # passes deep through the obstacle interior (|0.05| << 0.6) while allowing
        # smooth tangential deflection around it.
        state = (0.0, 0.05)
        goal = (4.0, 0.0)
        dt = 0.05
        steps = 200

        interventions = 0
        min_h = float("inf")
        prev_u: tuple[float, float] | None = None
        max_du = 0.0

        for _ in range(steps):
            h_curr = obstacle.h(state)
            self.assertGreaterEqual(h_curr, -1e-9)
            min_h = min(min_h, h_curr)

            # Proportional nominal velocity heading straight toward the goal
            gx = goal[0] - state[0]
            gy = goal[1] - state[1]
            dist = math.hypot(gx, gy)
            speed = min(1.2, 1.5 * dist)
            u_nom = (speed * gx / dist, speed * gy / dist) if dist > 1e-9 else (0.0, 0.0)

            next_state, res = cbf.step(state, u_nom, dt)
            self.assertIsInstance(res, CBFFilterResult)
            self.assertTrue(res.feasible)
            self.assertEqual(res.slack, 0.0)
            self.assertTrue(math.isfinite(res.u_safe[0]) and math.isfinite(res.u_safe[1]))
            self.assertTrue(vel_bounds.contains(res.u_safe))

            # CBF condition holds at every step
            for c in res.constraints:
                self.assertTrue(c.is_satisfied(res.u_safe, tol=1e-7))

            if res.intervened:
                interventions += 1
            if prev_u is not None:
                max_du = max(max_du, math.hypot(res.u_safe[0] - prev_u[0], res.u_safe[1] - prev_u[1]))
            prev_u = res.u_safe
            state = next_state

        # Final state also remains strictly safe
        self.assertGreaterEqual(obstacle.h(state), -1e-9)
        self.assertGreaterEqual(min_h, -1e-9)
        # Filter actively deflected the trajectory and cleared the obstacle to reach near the goal
        self.assertGreater(interventions, 10)
        self.assertGreater(state[0], 3.5)
        self.assertLess(math.hypot(state[0] - goal[0], state[1] - goal[1]), 0.15)
        # Deflection velocity changes remain smooth (no chattering jumps)
        self.assertLess(max_du, 0.6)

    def test_safe_nominal_velocity_passes_through_untouched(self) -> None:
        """Safe nominal velocity inside bounds passes through with intervened=False."""
        obstacle = CircularObstacle(center=(5.0, 5.0), radius=0.5, name="far_obstacle")
        workspace = WorkspaceBounds(x_min=-4.0, x_max=4.0, y_min=-4.0, y_max=4.0)
        vel_bounds = VelocityBounds(vx_min=-2.0, vx_max=2.0, vy_min=-2.0, vy_max=2.0)
        cbf = CBFQPFilter(
            obstacles=(obstacle,),
            workspace_bounds=workspace,
            velocity_bounds=vel_bounds,
            alpha=2.0,
        )

        state = (0.0, 0.0)
        u_nom = (0.75, -0.4)
        res = cbf.filter(state, u_nom)

        self.assertFalse(res.intervened)
        self.assertEqual(res.u_safe, u_nom)
        self.assertEqual(res.deviation, 0.0)
        self.assertTrue(res.feasible)
        self.assertEqual(res.slack, 0.0)
        self.assertEqual(res.active_constraints, ())
        self.assertGreater(res.min_barrier_value, 0.0)

    def test_simultaneous_obstacle_and_boundary_wall_constraints(self) -> None:
        """Simultaneous obstacle + workspace wall constraints are satisfied without NaN/infeasibility."""
        # Narrow corridor near top wall y_max=1.5 with an obstacle at (1.0, 0.65) of radius 0.70
        # Clearance between obstacle top (y = 1.35) and wall (y = 1.50) is 0.15.
        obstacle = CircularObstacle(center=(1.0, 0.65), radius=0.70, name="corridor_obs")
        workspace = WorkspaceBounds(x_min=-1.0, x_max=3.0, y_min=-1.0, y_max=1.5)
        vel_bounds = VelocityBounds(vx_min=-1.5, vx_max=1.5, vy_min=-1.5, vy_max=1.5)
        cbf = CBFQPFilter(
            obstacles=(obstacle,),
            workspace_bounds=workspace,
            velocity_bounds=vel_bounds,
            alpha=2.5,
        )

        # Place agent right in the pinch zone near both the obstacle and the top wall
        # and command velocity diagonally upward-right into both constraints simultaneously.
        pinch_state = (0.65, 1.38)
        self.assertTrue(cbf.is_safe_state(pinch_state))
        res_pinch = cbf.filter(pinch_state, (1.4, 1.2))
        self.assertTrue(res_pinch.feasible)
        self.assertTrue(res_pinch.intervened)
        self.assertEqual(res_pinch.slack, 0.0)
        self.assertTrue(math.isfinite(res_pinch.u_safe[0]) and math.isfinite(res_pinch.u_safe[1]))
        self.assertTrue(vel_bounds.contains(res_pinch.u_safe))
        for c in res_pinch.constraints:
            self.assertTrue(c.is_satisfied(res_pinch.u_safe, tol=1e-7))

        # Roll out 150 steps driving into the obstacle and squeezing through the top-wall corridor
        state = (0.0, 0.85)
        dt = 0.05
        saw_simultaneous_active = False
        for _ in range(150):
            u_nom = (1.2, 0.35)
            next_state, res = cbf.step(state, u_nom, dt)
            self.assertTrue(res.feasible)
            self.assertTrue(math.isfinite(next_state[0]) and math.isfinite(next_state[1]))
            self.assertGreaterEqual(cbf.min_barrier(next_state), -1e-8)
            self.assertTrue(vel_bounds.contains(res.u_safe))
            if "wall_y_max" in res.active_constraints and "corridor_obs" in res.active_constraints:
                saw_simultaneous_active = True
            state = next_state

        self.assertTrue(saw_simultaneous_active)
        self.assertLessEqual(state[0], workspace.x_max + 1e-8)
        self.assertLessEqual(state[1], workspace.y_max + 1e-8)
        self.assertGreaterEqual(obstacle.h(state), -1e-8)

    def test_qp_exact_minimum_deviation_optimality(self) -> None:
        """Verify 2D active-set QP achieves exact minimum Euclidean deviation from u_nom."""
        # Two non-parallel half-spaces:
        #   vx + vy >= 1.0  (h=0, lf=0, rhs=1.0 -> lf + alpha*h = -1.0)
        #   vx - vy >= 0.0  (rhs=0.0)
        c1 = CBFConstraint(name="c1", h_value=-1.0, lf_h=0.0, lg_h=(1.0, 1.0), alpha=1.0)
        c2 = CBFConstraint(name="c2", h_value=0.0, lf_h=0.0, lg_h=(1.0, -1.0), alpha=1.0)
        vel_bounds = VelocityBounds(vx_min=-2.0, vx_max=2.0, vy_min=-2.0, vy_max=2.0)

        # Nominal (-1.0, 2.0): closest point in {vx+vy>=1, vx>=vy} is vertex (0.5, 0.5)?
        # Wait: projection of (-1, 2) onto line vx - vy = 0 is (0.5, 0.5), where vx+vy = 1.0!
        # Try u_nom = (-1.0, 0.0): projection onto vx+vy=1 is (0.0, 1.0) which violates vx>=vy,
        # projection onto vx-vy=0 is (-0.5, -0.5) which violates vx+vy>=1,
        # so the unique optimum MUST be the 2-active vertex (0.5, 0.5).
        u_nom = (-1.0, 0.0)
        u_safe, feasible, slack = solve_2d_box_halfspace_qp(u_nom, (c1, c2), vel_bounds)
        self.assertTrue(feasible)
        self.assertEqual(slack, 0.0)
        self.assertAlmostEqual(u_safe[0], 0.5, places=9)
        self.assertAlmostEqual(u_safe[1], 0.5, places=9)

        # Confirm no feasible grid point beats u_safe's distance to u_nom
        opt_dist = math.hypot(u_safe[0] - u_nom[0], u_safe[1] - u_nom[1])
        for ix in range(-20, 21):
            for iy in range(-20, 21):
                cand = (ix * 0.1, iy * 0.1)
                if c1.is_satisfied(cand, tol=0.0) and c2.is_satisfied(cand, tol=0.0):
                    cand_dist = math.hypot(cand[0] - u_nom[0], cand[1] - u_nom[1])
                    self.assertGreaterEqual(cand_dist, opt_dist - 1e-9)

    def test_nonzero_drift_term_preserves_safety(self) -> None:
        """Drift f(x) pushing toward a wall is compensated via L_f h(x) in the CBF condition."""
        workspace = WorkspaceBounds(x_min=-2.0, x_max=2.0, y_min=-2.0, y_max=2.0)
        vel_bounds = VelocityBounds(vx_min=-3.0, vx_max=3.0, vy_min=-3.0, vy_max=3.0)
        # Constant rightward wind drift of +1.0 m/s
        cbf = CBFQPFilter(
            workspace_bounds=workspace,
            velocity_bounds=vel_bounds,
            alpha=2.0,
            drift_fn=lambda _x: (1.0, 0.0),
        )

        # At x = 1.99 with zero nominal command, wind alone would push past x_max = 2.0
        state = (1.99, 0.0)
        for _ in range(50):
            state, res = cbf.step(state, (0.0, 0.0), dt=0.05)
            self.assertTrue(res.feasible)
            self.assertLessEqual(state[0], workspace.x_max + 1e-8)

    def test_infeasible_hard_constraints_use_finite_min_slack_fallback(self) -> None:
        """Mutually infeasible CBF constraints never produce NaN and strictly obey velocity box."""
        # Contradictory half-spaces: vx >= 1.0 and -vx >= 1.0 (i.e. vx <= -1.0)
        c_pos = CBFConstraint(name="push_right", h_value=-1.0, lf_h=0.0, lg_h=(1.0, 0.0), alpha=1.0)
        c_neg = CBFConstraint(name="push_left", h_value=-1.0, lf_h=0.0, lg_h=(-1.0, 0.0), alpha=1.0)
        vel_bounds = VelocityBounds(vx_min=-0.5, vx_max=0.5, vy_min=-0.5, vy_max=0.5)
        cbf = CBFQPFilter(velocity_bounds=vel_bounds)

        res = cbf.filter((0.0, 0.0), (0.2, -0.1), extra_constraints=(c_pos, c_neg))
        self.assertFalse(res.feasible)
        self.assertGreater(res.slack, 0.0)
        self.assertTrue(math.isfinite(res.u_safe[0]) and math.isfinite(res.u_safe[1]))
        self.assertTrue(vel_bounds.contains(res.u_safe))
        # Minimum-slack midpoint between vx >= 1 and vx <= -1 is vx = 0
        self.assertAlmostEqual(res.u_safe[0], 0.0, places=5)
        self.assertAlmostEqual(res.u_safe[1], -0.1, places=5)

    def test_invalid_configurations_and_inputs_raise_config_error(self) -> None:
        with self.assertRaises(CBFConfigError):
            CircularObstacle(center=(0.0, 0.0), radius=0.0)
        with self.assertRaises(CBFConfigError):
            WorkspaceBounds(x_min=2.0, x_max=1.0)
        with self.assertRaises(CBFConfigError):
            VelocityBounds(vx_min=1.0, vx_max=-1.0)
        with self.assertRaises(CBFConfigError):
            CBFQPFilter(alpha=0.0)

        cbf = CBFQPFilter()
        with self.assertRaises(CBFConfigError):
            cbf.filter((float("nan"), 0.0), (0.0, 0.0))
        with self.assertRaises(CBFConfigError):
            cbf.filter((0.0, 0.0), (0.0, float("inf")))
        with self.assertRaises(CBFConfigError):
            cbf.step((0.0, 0.0), (0.0, 0.0), dt=0.0)


if __name__ == "__main__":
    unittest.main()
