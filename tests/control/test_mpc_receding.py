"""Unit tests for Wave 2 Stream 11: Receding-Horizon LQ-MPC with Recursive Feasibility."""

from __future__ import annotations

import math
import unittest

from gpai.control.streams.mpc_receding import (
    MPCConfig,
    MPCConfigError,
    MPCInfeasibleError,
    MPCResult,
    RecedingHorizonMPC,
)
from gpai.control.surrogate import PhysicsSurrogate


class TestRecedingHorizonMPC(unittest.TestCase):
    def test_200_step_closed_loop_recursive_feasibility_and_convergence(self) -> None:
        config = MPCConfig(
            dt=0.05,
            damping=0.10,
            horizon=20,
            x_min=-2.0,
            x_max=2.0,
            v_max=1.2,
            u_min=-2.0,
            u_max=2.0,
            Q=((2.0, 0.0), (0.0, 0.5)),
            R=0.5,
        )
        mpc = RecedingHorizonMPC(config)
        plant = PhysicsSurrogate(dt=config.dt, damping=config.damping)

        # Start with nonzero velocity near the negative boundary; regulate to target (0.5, 0.0)
        state = (-1.6, 0.8)
        target = (0.5, 0.0)
        prev_cost: float | None = None

        for step in range(200):
            res = mpc.solve(state, target)
            self.assertIsInstance(res, MPCResult)
            self.assertTrue(res.feasible, f"Infeasible at step {step}")
            self.assertTrue(res.terminal_in_invariant_set, f"Terminal state left X_f at step {step}")
            self.assertLessEqual(res.max_state_violation, config.constraint_tol)
            self.assertLessEqual(res.max_input_violation, config.constraint_tol)

            # Input and state bounds must hold strictly on the actual plant trajectory
            self.assertGreaterEqual(res.u_opt, config.u_min - config.constraint_tol)
            self.assertLessEqual(res.u_opt, config.u_max + config.constraint_tol)
            self.assertGreaterEqual(state[0], config.x_min - config.constraint_tol)
            self.assertLessEqual(state[0], config.x_max + config.constraint_tol)
            self.assertLessEqual(abs(state[1]), config.v_max + config.constraint_tol)

            if step > 0:
                self.assertTrue(res.warm_started)
                self.assertTrue(
                    res.warm_start_feasible,
                    f"Warm-started terminal shift infeasible at step {step}",
                )
                assert prev_cost is not None
                # Optimal finite-horizon cost with DARE terminal P_f is a Lyapunov function
                self.assertLessEqual(res.cost, prev_cost + 1e-5)

            prev_cost = res.cost
            state = plant.predict(state[0], state[1], res.u_opt)

        # Final state must converge to target within < 1e-2 error
        final_err = math.hypot(state[0] - target[0], state[1] - target[1])
        self.assertLess(final_err, 1e-2)

    def test_warm_started_terminal_shift_feasible_every_step_under_tight_constraints(self) -> None:
        # Tight position and velocity constraints where braking & saturation are active
        config = MPCConfig(
            dt=0.05,
            damping=0.10,
            horizon=15,
            x_min=-1.5,
            x_max=1.5,
            v_max=0.9,
            u_min=-1.5,
            u_max=1.5,
            Q=((4.0, 0.0), (0.0, 0.5)),
            R=0.25,
        )
        mpc = RecedingHorizonMPC(config)
        plant = PhysicsSurrogate(dt=config.dt, damping=config.damping)

        # High initial velocity moving toward the upper wall while targeting -0.8
        state = (0.9, 0.85)
        target = (-0.8, 0.0)

        for step in range(200):
            if step > 0:
                warm_seq = mpc.build_warm_start(state, target)
                self.assertIsNotNone(warm_seq)
                assert warm_seq is not None
                self.assertEqual(len(warm_seq), config.horizon)
                warm_states = mpc.rollout(state, warm_seq)
                w_feas, w_s_viol, w_u_viol, w_term_ok = mpc.check_feasibility(
                    warm_states, warm_seq
                )
                self.assertTrue(w_feas, f"Explicit shifted warm start infeasible at step {step}")
                self.assertTrue(w_term_ok)
                self.assertLessEqual(w_s_viol, config.constraint_tol)
                self.assertLessEqual(w_u_viol, config.constraint_tol)
                warm_cost = mpc.evaluate_cost(warm_states, warm_seq, target)
            else:
                warm_cost = None

            res = mpc.solve(state, target)
            self.assertTrue(res.feasible)
            self.assertTrue(res.terminal_in_invariant_set)
            if step > 0:
                self.assertTrue(res.warm_started)
                self.assertTrue(res.warm_start_feasible)
                assert warm_cost is not None
                # Optimized cost must never exceed the feasible warm-start cost
                self.assertLessEqual(res.cost, warm_cost + 1e-8)

            state = plant.predict(state[0], state[1], res.u_opt)

        final_err = math.hypot(state[0] - target[0], state[1] - target[1])
        self.assertLess(final_err, 1e-2)

    def test_explicit_terminal_P_weight_supported(self) -> None:
        config = MPCConfig(
            dt=0.05,
            damping=0.10,
            horizon=16,
            terminal_P=((10.0, 1.0), (1.0, 2.0)),
        )
        mpc = RecedingHorizonMPC(config)
        self.assertEqual(mpc.P_f, ((10.0, 1.0), (1.0, 2.0)))

        plant = PhysicsSurrogate(dt=config.dt, damping=config.damping)
        state = (1.2, -0.3)
        for _ in range(150):
            res = mpc.solve(state, (0.0, 0.0))
            self.assertTrue(res.feasible)
            state = plant.predict(state[0], state[1], res.u_opt)
        self.assertLess(math.hypot(state[0], state[1]), 1e-2)

    def test_rejects_infeasible_horizon_and_constraint_configs(self) -> None:
        # Invalid horizons
        with self.assertRaises(MPCConfigError):
            MPCConfig(horizon=0)
        with self.assertRaises(MPCConfigError):
            MPCConfig(horizon=-5)
        with self.assertRaises(MPCConfigError):
            MPCConfig(horizon=True)  # type: ignore[arg-type]

        # Invalid dynamics
        with self.assertRaises(MPCConfigError):
            MPCConfig(dt=0.0)
        with self.assertRaises(MPCConfigError):
            MPCConfig(dt=-0.05)
        with self.assertRaises(MPCConfigError):
            MPCConfig(damping=-0.1)
        with self.assertRaises(MPCConfigError):
            MPCConfig(dt=0.5, damping=2.0)  # damping * dt == 1.0

        # Invalid position / velocity bounds
        with self.assertRaises(MPCConfigError):
            MPCConfig(x_min=2.0, x_max=2.0)
        with self.assertRaises(MPCConfigError):
            MPCConfig(x_min=3.0, x_max=-1.0)
        with self.assertRaises(MPCConfigError):
            MPCConfig(v_max=0.0)
        with self.assertRaises(MPCConfigError):
            MPCConfig(v_max=-1.0)

        # Invalid input bounds (inverted or non-bidirectional)
        with self.assertRaises(MPCConfigError):
            MPCConfig(u_min=1.0, u_max=-1.0)
        with self.assertRaises(MPCConfigError):
            MPCConfig(u_min=0.0, u_max=2.0)
        with self.assertRaises(MPCConfigError):
            MPCConfig(u_min=-2.0, u_max=0.0)

        # Invalid cost weights
        with self.assertRaises(MPCConfigError):
            MPCConfig(R=0.0)
        with self.assertRaises(MPCConfigError):
            MPCConfig(R=-0.5)
        with self.assertRaises(MPCConfigError):
            MPCConfig(Q=((1.0, 0.0), (0.0, -0.5)))
        with self.assertRaises(MPCConfigError):
            MPCConfig(Q=((1.0, 0.5), (0.0, 1.0)))
        with self.assertRaises(MPCConfigError):
            MPCConfig(terminal_P=((1.0, 2.0), (2.0, 1.0)))

    def test_rejects_infeasible_states_and_targets(self) -> None:
        config = MPCConfig(
            dt=0.05,
            damping=0.10,
            horizon=15,
            x_min=-2.0,
            x_max=2.0,
            v_max=2.0,
            u_min=-2.0,
            u_max=2.0,
        )
        mpc = RecedingHorizonMPC(config)

        # Target outside position bounds
        with self.assertRaises(MPCConfigError):
            mpc.solve((0.0, 0.0), target=(2.5, 0.0))

        # Initial state outside position bounds
        with self.assertRaises(MPCInfeasibleError):
            mpc.solve((2.5, 0.0))

        # Initial state outside velocity bounds
        with self.assertRaises(MPCInfeasibleError):
            mpc.solve((0.0, 2.5))

        # Initial state inside box X, but impossible to stop before x_max=2.0:
        # stopping distance at v=2.0, u_min=-2.0 is v^2/(2*2) = 1.0, so x=1.95 will crash into wall
        with self.assertRaises(MPCInfeasibleError):
            mpc.solve((1.95, 2.0))

        # Wrong warm-start length
        with self.assertRaises(MPCConfigError):
            mpc.solve((0.0, 0.0), warm_start=(0.0, 0.0))


if __name__ == "__main__":
    unittest.main()
