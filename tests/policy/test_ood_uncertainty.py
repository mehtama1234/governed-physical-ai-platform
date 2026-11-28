"""Unit tests for Wave 7 Stream 07: State OOD & ensemble uncertainty estimator."""

from __future__ import annotations

import math
import random
import unittest

from gpai.policy.streams.ood_uncertainty import (
    EnsembleUncertaintyEstimator,
    MahalanobisOODDetector,
    OODConfig,
    OODVerdict,
    invert_matrix_gauss_jordan,
)


def _generate_correlated_calibration_states(
    n: int = 200, seed: int = 42
) -> list[list[float]]:
    """Generate deterministic 3D correlated Gaussian in-distribution states."""
    rng = random.Random(seed)
    states: list[list[float]] = []
    for _ in range(n):
        z0 = rng.gauss(0.0, 1.0)
        z1 = rng.gauss(0.0, 1.0)
        z2 = rng.gauss(0.0, 1.0)
        x0 = 1.0 + 0.5 * z0
        x1 = -2.0 + 0.45 * z0 + 0.15 * z1  # Strongly correlated with x0
        x2 = 0.25 + 0.3 * z2
        states.append([x0, x1, x2])
    return states


class TestGaussJordanInversion(unittest.TestCase):
    """Verify pure-Python Gauss-Jordan matrix inversion."""

    def test_exact_inverse_and_identity_product(self) -> None:
        mat = [
            [4.0, 2.0, 1.0],
            [2.0, 5.0, 3.0],
            [1.0, 3.0, 6.0],
        ]
        inv = invert_matrix_gauss_jordan(mat)
        for i in range(3):
            for j in range(3):
                prod = sum(mat[i][k] * inv[k][j] for k in range(3))
                expected = 1.0 if i == j else 0.0
                self.assertAlmostEqual(prod, expected, places=10)

    def test_requires_partial_pivoting(self) -> None:
        # Zero on [0][0] forces partial pivoting.
        mat = [
            [0.0, 2.0],
            [3.0, 4.0],
        ]
        inv = invert_matrix_gauss_jordan(mat)
        self.assertAlmostEqual(inv[0][0], -2.0 / 3.0, places=10)
        self.assertAlmostEqual(inv[0][1], 1.0 / 3.0, places=10)
        self.assertAlmostEqual(inv[1][0], 0.5, places=10)
        self.assertAlmostEqual(inv[1][1], 0.0, places=10)

    def test_singular_and_invalid_matrices_raise(self) -> None:
        with self.assertRaises(ValueError):
            invert_matrix_gauss_jordan([])
        with self.assertRaises(ValueError):
            invert_matrix_gauss_jordan([[1.0, 2.0]])
        with self.assertRaises(ValueError):
            invert_matrix_gauss_jordan([[1.0, 2.0], [2.0, 4.0]])
        with self.assertRaises(ValueError):
            invert_matrix_gauss_jordan([[1.0, math.nan], [0.0, 1.0]])


class TestMahalanobisOODDetector(unittest.TestCase):
    """Verify exact Mahalanobis distance and in/out-of-distribution verdicts."""

    def test_exact_mahalanobis_distance_analytical(self) -> None:
        # Symmetric dataset with mean=(0, 0) and exact sample covariance:
        # cov = [[1.0, 0.5], [0.5, 1.0]] when unbiased_cov=False
        # Points: (+1, +1), (-1, -1) -> cov contribution 1; (+1, 0), (-1, 0) etc.
        # Construct exact 4-point dataset:
        # (1, 1), (-1, -1), (1, -1), (-1, 1) -> mean=(0,0), cov=diag(1, 1) (unbiased=False)
        pts = [[1.0, 1.0], [-1.0, -1.0], [1.0, -1.0], [-1.0, 1.0]]
        cfg = OODConfig(d_max=3.0, cov_reg=1e-9, unbiased_cov=False)
        detector = MahalanobisOODDetector(cfg).fit(pts)

        self.assertEqual(detector.mean, (0.0, 0.0))
        self.assertAlmostEqual(detector.distance([0.0, 0.0]), 0.0, places=12)
        self.assertAlmostEqual(detector.distance([3.0, 4.0]), 5.0, places=7)

    def test_correlated_covariance_mahalanobis_distance(self) -> None:
        # Correlated 2D points: mean = (0, 0), unbiased_cov=False
        # x = (1, 1), (-1, -1), (1, 0), (-1, 0)
        # sum(x0^2)/4 = 1.0, sum(x1^2)/4 = 0.5, sum(x0*x1)/4 = 0.5
        # Sigma = [[1.0, 0.5], [0.5, 0.5]], det = 0.25
        # Sigma^-1 = [[2.0, -2.0], [-2.0, 4.0]]
        pts = [[1.0, 1.0], [-1.0, -1.0], [1.0, 0.0], [-1.0, 0.0]]
        cfg = OODConfig(d_max=3.0, cov_reg=1e-12, unbiased_cov=False)
        detector = MahalanobisOODDetector(cfg).fit(pts)

        # For x = (1, -1): z^T Sigma^-1 z = 2(1) - 4(-1) + 4(1) = 10 -> sqrt(10)
        self.assertAlmostEqual(
            detector.distance([1.0, -1.0]), math.sqrt(10.0), places=7
        )
        # For x = (1, 1): z^T Sigma^-1 z = 2 - 4 + 4 = 2 -> sqrt(2)
        self.assertAlmostEqual(
            detector.distance([1.0, 1.0]), math.sqrt(2.0), places=7
        )

    def test_in_distribution_states_stay_autonomous(self) -> None:
        cal = _generate_correlated_calibration_states(n=250, seed=101)
        cfg = OODConfig(d_max=3.5, std_max=0.25, cov_reg=1e-6)
        detector = MahalanobisOODDetector(cfg).fit(cal)

        # Sample well-centered in-distribution states near the mean.
        mu = detector.mean
        in_dist_states = [
            list(mu),
            [mu[0] + 0.1, mu[1] + 0.09, mu[2] - 0.05],
            [mu[0] - 0.2, mu[1] - 0.18, mu[2] + 0.10],
            [mu[0] + 0.25, mu[1] + 0.22, mu[2] + 0.02],
            [mu[0] - 0.15, mu[1] - 0.14, mu[2] - 0.08],
        ]
        for state in in_dist_states:
            verdict = detector.evaluate(state)
            self.assertIsInstance(verdict, OODVerdict)
            self.assertFalse(verdict.is_ood)
            self.assertEqual(verdict.recommended_mode, "autonomous")
            self.assertLessEqual(verdict.mahalanobis_distance, cfg.d_max)
            self.assertEqual(verdict.reasons, ())

    def test_out_of_envelope_states_100_percent_supervised(self) -> None:
        cal = _generate_correlated_calibration_states(n=250, seed=202)
        cfg = OODConfig(d_max=3.5, cov_reg=1e-6)
        detector = MahalanobisOODDetector(cfg).fit(cal)
        mu = detector.mean

        out_of_envelope_states = [
            [mu[0] + 5.0, mu[1], mu[2]],
            [mu[0], mu[1] - 5.0, mu[2]],
            [mu[0], mu[1], mu[2] + 4.0],
            [mu[0] + 10.0, mu[1] + 10.0, mu[2] - 10.0],
            # Correlation-breaking point: small Euclidean shift but high Mahalanobis distance.
            [mu[0] + 1.0, mu[1] - 1.0, mu[2]],
            [mu[0] - 1.0, mu[1] + 1.0, mu[2]],
        ]
        flagged = 0
        for state in out_of_envelope_states:
            verdict = detector.evaluate(state)
            if verdict.is_ood and verdict.recommended_mode == "supervised":
                flagged += 1
            self.assertIn("mahalanobis_exceeded", verdict.reasons)
            self.assertGreater(verdict.mahalanobis_distance, cfg.d_max)

        self.assertEqual(flagged, len(out_of_envelope_states))

    def test_non_finite_states_fail_closed_to_supervised(self) -> None:
        cal = _generate_correlated_calibration_states(n=50, seed=303)
        detector = MahalanobisOODDetector(OODConfig(d_max=3.0)).fit(cal)

        non_finite_states = [
            [math.nan, -2.0, 0.25],
            [1.0, math.inf, 0.25],
            [1.0, -2.0, -math.inf],
            [math.nan, math.inf, -math.inf],
        ]
        for state in non_finite_states:
            self.assertTrue(math.isinf(detector.distance(state)))
            verdict = detector.evaluate(state)
            self.assertTrue(verdict.is_ood)
            self.assertEqual(verdict.recommended_mode, "supervised")
            self.assertEqual(verdict.reasons, ("non_finite_state",))


class TestEnsembleUncertaintyEstimator(unittest.TestCase):
    """Verify combined Mahalanobis + M-head ensemble disagreement gating."""

    def test_in_distribution_and_low_disagreement_stays_autonomous(self) -> None:
        cal = _generate_correlated_calibration_states(n=200, seed=7)
        cfg = OODConfig(d_max=3.5, std_max=0.20, cov_reg=1e-6)

        # 5 policy heads that closely agree across in-distribution states.
        heads = [
            lambda s, eps=eps: [0.5 * s[0] + eps, -0.2 * s[1] + eps]
            for eps in (-0.02, -0.01, 0.0, 0.01, 0.02)
        ]
        estimator = EnsembleUncertaintyEstimator(cfg, policy_heads=heads).fit(cal)
        mu = estimator.detector.mean

        in_dist_states = [
            list(mu),
            [mu[0] + 0.1, mu[1] + 0.09, mu[2] + 0.05],
            [mu[0] - 0.15, mu[1] - 0.13, mu[2] - 0.04],
            [mu[0] + 0.05, mu[1] + 0.05, mu[2] - 0.09],
        ]
        verdicts = estimator.evaluate_batch(in_dist_states)
        for verdict in verdicts:
            self.assertFalse(verdict.is_ood)
            self.assertEqual(verdict.recommended_mode, "autonomous")
            self.assertLessEqual(verdict.mahalanobis_distance, cfg.d_max)
            self.assertLessEqual(verdict.ensemble_std, cfg.std_max)
            self.assertEqual(len(verdict.per_dim_std), 2)
            self.assertEqual(verdict.reasons, ())

    def test_high_disagreement_in_distribution_100_percent_supervised(self) -> None:
        cal = _generate_correlated_calibration_states(n=200, seed=11)
        cfg = OODConfig(d_max=3.5, std_max=0.20, cov_reg=1e-6)

        # 5 policy heads with high disagreement (offsets -1.0, -0.5, 0.0, +0.5, +1.0 -> std = sqrt(0.5) ≈ 0.707)
        disagreeing_heads = [
            lambda s, offset=offset: 0.3 * s[0] + offset
            for offset in (-1.0, -0.5, 0.0, 0.5, 1.0)
        ]
        estimator = EnsembleUncertaintyEstimator(
            cfg, policy_heads=disagreeing_heads
        ).fit(cal)
        mu = estimator.detector.mean

        # States are well inside the calibration envelope, so ONLY ensemble disagreement triggers.
        states = [
            list(mu),
            [mu[0] + 0.05, mu[1] + 0.04, mu[2]],
            [mu[0] - 0.08, mu[1] - 0.07, mu[2] + 0.03],
            [mu[0] + 0.12, mu[1] + 0.10, mu[2] - 0.02],
        ]
        verdicts = estimator.evaluate_batch(states)
        expected_std = math.sqrt(0.5)
        for verdict in verdicts:
            self.assertTrue(verdict.is_ood)
            self.assertEqual(verdict.recommended_mode, "supervised")
            self.assertLessEqual(verdict.mahalanobis_distance, cfg.d_max)
            self.assertAlmostEqual(verdict.ensemble_std, expected_std, places=10)
            self.assertEqual(verdict.reasons, ("ensemble_disagreement_exceeded",))

    def test_out_of_envelope_and_high_disagreement_both_reported(self) -> None:
        cal = _generate_correlated_calibration_states(n=150, seed=13)
        cfg = OODConfig(d_max=3.0, std_max=0.15, cov_reg=1e-6)
        estimator = EnsembleUncertaintyEstimator(cfg).fit(cal)
        mu = estimator.detector.mean

        ood_state = [mu[0] + 8.0, mu[1] - 8.0, mu[2] + 5.0]
        high_disagreement_actions = [
            [-1.0, 0.0],
            [1.0, 0.0],
            [-1.0, 2.0],
            [1.0, -2.0],
        ]
        verdict = estimator.evaluate(ood_state, head_actions=high_disagreement_actions)
        self.assertTrue(verdict.is_ood)
        self.assertEqual(verdict.recommended_mode, "supervised")
        self.assertIn("mahalanobis_exceeded", verdict.reasons)
        self.assertIn("ensemble_disagreement_exceeded", verdict.reasons)

    def test_non_finite_state_fails_closed_without_calling_heads(self) -> None:
        cal = _generate_correlated_calibration_states(n=60, seed=17)
        called = False

        def failing_head(state: list[float]) -> float:
            nonlocal called
            called = True
            return state[0]

        estimator = EnsembleUncertaintyEstimator(
            OODConfig(d_max=3.0, std_max=0.25), policy_heads=[failing_head]
        ).fit(cal)

        for bad_state in (
            [math.nan, 0.0, 0.0],
            [0.0, math.inf, 0.0],
            [0.0, 0.0, -math.inf],
        ):
            verdict = estimator.evaluate(bad_state)
            self.assertTrue(verdict.is_ood)
            self.assertEqual(verdict.recommended_mode, "supervised")
            self.assertEqual(verdict.reasons, ("non_finite_state",))
            self.assertFalse(called)

    def test_non_finite_action_fails_closed_to_supervised(self) -> None:
        cal = _generate_correlated_calibration_states(n=60, seed=19)
        estimator = EnsembleUncertaintyEstimator(OODConfig(d_max=3.5, std_max=0.25)).fit(
            cal
        )
        mu = estimator.detector.mean

        verdict = estimator.evaluate(mu, head_actions=[0.1, math.nan, 0.1])
        self.assertTrue(verdict.is_ood)
        self.assertEqual(verdict.recommended_mode, "supervised")
        self.assertIn("non_finite_action", verdict.reasons)

    def test_validation_and_edge_cases(self) -> None:
        with self.assertRaises(ValueError):
            OODConfig(d_max=-1.0)
        with self.assertRaises(ValueError):
            OODConfig(std_max=math.nan)
        with self.assertRaises(ValueError):
            OODConfig(cov_reg=0.0)

        unfitted = EnsembleUncertaintyEstimator()
        with self.assertRaises(RuntimeError):
            unfitted.evaluate([0.0, 0.0])

        with self.assertRaises(ValueError):
            MahalanobisOODDetector().fit([])
        with self.assertRaises(ValueError):
            MahalanobisOODDetector().fit([[1.0, math.nan]])

        # Dimension mismatch fails closed to supervised.
        estimator = EnsembleUncertaintyEstimator().fit([[0.0, 0.0], [1.0, 1.0]])
        verdict = estimator.evaluate([0.0, 0.0, 0.0])
        self.assertTrue(verdict.is_ood)
        self.assertEqual(verdict.recommended_mode, "supervised")
        self.assertEqual(verdict.reasons, ("dimension_mismatch",))

        # Single calibration sample uses cov_reg * I cleanly.
        single = MahalanobisOODDetector(OODConfig(d_max=3.0, cov_reg=1.0)).fit(
            [[2.0, 3.0]]
        )
        self.assertAlmostEqual(single.distance([2.0, 3.0]), 0.0, places=12)
        self.assertAlmostEqual(single.distance([5.0, 7.0]), 5.0, places=10)


if __name__ == "__main__":
    unittest.main()
