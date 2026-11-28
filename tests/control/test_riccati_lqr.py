"""Unit tests for Wave 1 Stream 09: Pure-Python DARE LQR solver."""

from __future__ import annotations

import math
import unittest

from gpai.control.streams.riccati_lqr import (
    LQRResult,
    RiccatiSolverError,
    dare_residual,
    double_integrator_matrices,
    mat_inv_gauss_jordan,
    mat_mul,
    solve_dare,
    spectral_radius_2x2_or_power,
)
from gpai.control.surrogate import PhysicsSurrogate


def _mat_vec(mat: tuple[tuple[float, ...], ...], vec: list[float]) -> list[float]:
    return [sum(row[j] * vec[j] for j in range(len(vec))) for row in mat]


def _quad_form(vec: list[float], mat: tuple[tuple[float, ...], ...]) -> float:
    mv = _mat_vec(mat, vec)
    return sum(vec[i] * mv[i] for i in range(len(vec)))


class TestRiccatiLQRSolver(unittest.TestCase):
    def test_double_integrator_exact_dare_convergence(self) -> None:
        A, B = double_integrator_matrices(dt=0.05, damping=0.10)
        Q = ((2.0, 0.0), (0.0, 0.5))
        R = ((1.0,),)

        result = solve_dare(A, B, Q, R, max_iters=2000, tol=1e-11)
        self.assertIsInstance(result, LQRResult)
        self.assertTrue(result.converged)
        self.assertLess(result.iterations, 2000)

        # Verify P satisfies the DARE fixed-point equation to < 1e-8
        residual = dare_residual(A, B, Q, R, result.P)
        self.assertLess(residual, 1e-8)
        self.assertLess(result.dare_residual, 1e-8)

        # Verify P is symmetric
        self.assertAlmostEqual(result.P[0][1], result.P[1][0], places=12)

        # Verify A_cl == A - B @ K
        bk = mat_mul(B, result.K)
        for i in range(2):
            for j in range(2):
                self.assertAlmostEqual(
                    result.A_cl[i][j], A[i][j] - bk[i][j], places=12
                )

    def test_double_integrator_stability_and_monotonic_decay(self) -> None:
        dt = 0.05
        damping = 0.10
        A, B = double_integrator_matrices(dt=dt, damping=damping)
        # Overdamped LQR weights (strong velocity damping) yield real closed-loop
        # poles so both Lyapunov norm and Euclidean norm decay strictly monotonically.
        Q = ((0.25, 0.0), (0.0, 4.0))
        R = ((1.0,),)

        result = solve_dare(A, B, Q, R, max_iters=2000, tol=1e-11)
        self.assertLess(result.spectral_radius, 1.0)
        self.assertGreater(result.spectral_radius, 0.0)

        # Simulate closed-loop rollout using PhysicsSurrogate and verify consistency
        surrogate = PhysicsSurrogate(dt=dt, damping=damping)
        state = [1.5, 0.0]
        prev_euclid = math.hypot(state[0], state[1])
        prev_lyap = _quad_form(state, result.P)

        for _ in range(800):
            (u,) = result.control_action(state)
            nx, nv = surrogate.predict(state[0], state[1], u)
            lin_next = _mat_vec(result.A_cl, state)
            self.assertAlmostEqual(nx, lin_next[0], places=12)
            self.assertAlmostEqual(nv, lin_next[1], places=12)

            state = [nx, nv]
            cur_euclid = math.hypot(state[0], state[1])
            cur_lyap = _quad_form(state, result.P)

            # Both Lyapunov energy x^T P x and Euclidean norm ||x||_2 decay monotonically
            self.assertLess(cur_lyap, prev_lyap)
            self.assertLess(cur_euclid, prev_euclid)
            prev_lyap = cur_lyap
            prev_euclid = cur_euclid

        self.assertLess(prev_euclid, 1e-4)

    def test_rejects_non_positive_definite_R(self) -> None:
        A, B = double_integrator_matrices(dt=0.05, damping=0.10)
        Q = ((1.0, 0.0), (0.0, 1.0))

        # Zero R
        with self.assertRaises(RiccatiSolverError):
            solve_dare(A, B, Q, ((0.0,),))

        # Negative R
        with self.assertRaises(RiccatiSolverError):
            solve_dare(A, B, Q, ((-0.5,),))

        # 2x2 indefinite R (positive diagonal, negative determinant)
        A2 = ((0.9, 0.1), (0.0, 0.8))
        B2 = ((1.0, 0.0), (0.0, 1.0))
        R_indef = ((1.0, 2.0), (2.0, 1.0))
        with self.assertRaises(RiccatiSolverError):
            solve_dare(A2, B2, Q, R_indef)

        # Asymmetric R
        R_asym = ((2.0, 0.5), (0.0, 2.0))
        with self.assertRaises(RiccatiSolverError):
            solve_dare(A2, B2, Q, R_asym)

    def test_rejects_invalid_Q_and_dimensions(self) -> None:
        A, B = double_integrator_matrices(dt=0.05, damping=0.10)
        R = ((1.0,),)

        # Indefinite Q (negative eigenvalue)
        with self.assertRaises(RiccatiSolverError):
            solve_dare(A, B, ((1.0, 0.0), (0.0, -0.1)), R)

        # Off-diagonal indefinite Q
        with self.assertRaises(RiccatiSolverError):
            solve_dare(A, B, ((0.0, 1.0), (1.0, 0.0)), R)

        # Asymmetric Q
        with self.assertRaises(RiccatiSolverError):
            solve_dare(A, B, ((1.0, 0.2), (0.0, 1.0)), R)

        # Mismatched B rows
        with self.assertRaises(RiccatiSolverError):
            solve_dare(A, ((1.0,),), ((1.0, 0.0), (0.0, 1.0)), R)

    def test_detects_uncontrollable_unstable_system_divergent_P(self) -> None:
        # Mode 0 (eigenvalue 1.4) is unstable and uncontrollable; Q penalizes it -> P diverges
        A = ((1.4, 0.0), (0.0, 0.5))
        B = ((0.0,), (1.0,))
        Q = ((1.0, 0.0), (0.0, 1.0))
        R = ((1.0,),)

        with self.assertRaises(RiccatiSolverError):
            solve_dare(A, B, Q, R, max_iters=500, tol=1e-10)

    def test_detects_uncontrollable_unstable_system_via_spectral_radius(self) -> None:
        # Mode 0 (eigenvalue 1.2) is unstable and uncontrollable with zero Q weight:
        # P converges on mode 1, but A_cl retains eigenvalue 1.2 >= 1.0 -> must reject!
        A = ((1.2, 0.0), (0.0, 0.5))
        B = ((0.0,), (1.0,))
        Q = ((0.0, 0.0), (0.0, 1.0))
        R = ((1.0,),)

        with self.assertRaises(RiccatiSolverError):
            solve_dare(A, B, Q, R, max_iters=500, tol=1e-10)

    def test_mimo_3x3_state_2x2_input_solver(self) -> None:
        A = (
            (1.0, 0.1, 0.0),
            (0.0, 0.95, 0.05),
            (0.0, 0.0, 1.05),
        )
        B = (
            (0.0, 0.0),
            (0.1, 0.02),
            (0.0, 0.15),
        )
        Q = (
            (2.0, 0.0, 0.0),
            (0.0, 1.0, 0.0),
            (0.0, 0.0, 3.0),
        )
        R = (
            (1.0, 0.1),
            (0.1, 0.8),
        )

        result = solve_dare(A, B, Q, R, max_iters=3000, tol=1e-11)
        self.assertTrue(result.converged)
        self.assertLess(result.dare_residual, 1e-8)
        self.assertLess(result.spectral_radius, 1.0)
        self.assertEqual(len(result.K), 2)
        self.assertEqual(len(result.K[0]), 3)

        # Verify closed-loop state decays to near zero
        x = [1.0, -0.5, 0.8]
        for _ in range(300):
            x = _mat_vec(result.A_cl, x)
        self.assertLess(math.sqrt(sum(v * v for v in x)), 1e-5)

    def test_spectral_radius_2x2_and_power_iteration(self) -> None:
        # 1x1
        self.assertAlmostEqual(spectral_radius_2x2_or_power(((-0.75,),)), 0.75, places=12)

        # 2x2 real eigenvalues {0.8, -0.9}
        self.assertAlmostEqual(
            spectral_radius_2x2_or_power(((0.8, 0.0), (0.0, -0.9))), 0.9, places=12
        )

        # 2x2 complex conjugate eigenvalues: 0.85 * rotation(pi/3) -> rho = 0.85
        theta = math.pi / 3.0
        r = 0.85
        rot = (
            (r * math.cos(theta), -r * math.sin(theta)),
            (r * math.sin(theta), r * math.cos(theta)),
        )
        self.assertAlmostEqual(spectral_radius_2x2_or_power(rot), 0.85, places=12)

        # 3x3 block-diagonal with complex conjugate dominant block (r=0.92) + real block (0.4)
        r3 = 0.92
        m3 = (
            (r3 * math.cos(theta), -r3 * math.sin(theta), 0.0),
            (r3 * math.sin(theta), r3 * math.cos(theta), 0.0),
            (0.0, 0.0, 0.4),
        )
        self.assertAlmostEqual(spectral_radius_2x2_or_power(m3), 0.92, places=3)

        # 3x3 with dominant real mode isolated in last coordinate
        m3_decoupled = (
            (0.2, 0.0, 0.0),
            (0.0, 0.3, 0.0),
            (0.0, 0.0, 1.15),
        )
        self.assertAlmostEqual(spectral_radius_2x2_or_power(m3_decoupled), 1.15, places=6)

    def test_gauss_jordan_inversion(self) -> None:
        m = (
            (4.0, 1.0, 2.0),
            (1.0, 3.0, 0.5),
            (2.0, 0.5, 5.0),
        )
        inv = mat_inv_gauss_jordan(m)
        prod = mat_mul(m, inv)
        for i in range(3):
            for j in range(3):
                expected = 1.0 if i == j else 0.0
                self.assertAlmostEqual(prod[i][j], expected, places=12)

        with self.assertRaises(RiccatiSolverError):
            mat_inv_gauss_jordan(((1.0, 2.0), (2.0, 4.0)))


if __name__ == "__main__":
    unittest.main()
