"""Unit tests for Wave 3 Stream 03 (rl-dagger-loop)."""

from __future__ import annotations

import math
import unittest

from gpai.policy.streams.dagger_loop import (
    DAggerConfig,
    DAggerRoundReport,
    DAggerSample,
    DAggerTrainer,
    LinearFeedbackPolicy,
    fit_ridge_regression_3d,
    solve_3x3_gauss_jordan,
)


class TestGaussJordanAndRidgeRegression(unittest.TestCase):
    """Verify exact 3x3 Gauss-Jordan solver and ridge regression weight recovery."""

    def test_solve_3x3_gauss_jordan_exact_with_pivoting(self) -> None:
        # Row 0 has a zero diagonal entry to exercise partial pivoting
        matrix = (
            (0.0, 2.0, 1.0),
            (3.0, -1.0, 2.0),
            (1.0, 1.0, -1.0),
        )
        expected = (1.5, -0.5, 2.0)
        rhs = tuple(
            sum(matrix[r][c] * expected[c] for c in range(3))
            for r in range(3)
        )
        got = solve_3x3_gauss_jordan(matrix, rhs)
        for g, e in zip(got, expected):
            self.assertAlmostEqual(g, e, places=12)

    def test_solve_3x3_gauss_jordan_rejects_singular_matrix(self) -> None:
        singular = (
            (1.0, 2.0, 3.0),
            (2.0, 4.0, 6.0),
            (1.0, 0.0, 1.0),
        )
        with self.assertRaises(ValueError):
            solve_3x3_gauss_jordan(singular, (1.0, 2.0, 3.0))

    def test_fit_ridge_regression_3d_recovers_linear_feedback_law(self) -> None:
        true_w0, true_w1, true_w2 = 1.6, 1.8, -0.25
        grid = [
            (-1.5, -0.8),
            (-1.0, 0.4),
            (-0.4, -0.2),
            (0.2, 0.9),
            (0.8, -0.5),
            (1.4, 0.3),
        ]
        samples = [
            DAggerSample(
                pos_err=pe,
                neg_vel=nv,
                target_action=true_w0 * pe + true_w1 * nv + true_w2,
                learner_action=0.0,
                intervened=False,
                round_index=0,
            )
            for pe, nv in grid
        ]
        w0, w1, w2 = fit_ridge_regression_3d(samples, ridge_lambda=1e-9)
        self.assertAlmostEqual(w0, true_w0, places=6)
        self.assertAlmostEqual(w1, true_w1, places=6)
        self.assertAlmostEqual(w2, true_w2, places=6)


class TestDAggerLoopConvergenceAndProperties(unittest.TestCase):
    """Verify DAgger loop drops interventions + RMSE, grows dataset, and is deterministic."""

    def test_three_rounds_drop_intervention_rate_and_tracking_rmse(self) -> None:
        cfg = DAggerConfig(
            rounds=3,
            episodes_per_round=6,
            steps_per_episode=60,
            eval_episodes=8,
            eval_steps_per_episode=80,
            beta0=0.7,
            ridge_lambda=1e-3,
            intervention_weight=2.0,
            seed=42,
            initial_weights=(5.5, 0.15, 0.8),
            expert_kp=1.6,
            expert_kd=1.8,
        )
        trainer = DAggerTrainer(cfg)
        initial_eval = trainer.evaluate()
        reports = trainer.train()

        self.assertEqual(len(reports), 3)
        self.assertTrue(all(isinstance(r, DAggerRoundReport) for r in reports))

        # Initial poorly tuned policy must actually trigger substantial safety interventions
        self.assertGreater(initial_eval.intervention_rate, 0.25)

        final_report = reports[-1]
        final_eval = trainer.evaluate()

        # 3 DAgger rounds measurably drop both safety-filter intervention rate and tracking RMSE
        self.assertLess(final_eval.intervention_rate, initial_eval.intervention_rate * 0.25)
        self.assertLess(final_eval.tracking_rmse, initial_eval.tracking_rmse * 0.85)
        self.assertLess(final_eval.mean_abs_action_error, initial_eval.mean_abs_action_error * 0.10)
        self.assertAlmostEqual(final_report.eval_intervention_rate_after, final_eval.intervention_rate, places=12)
        self.assertAlmostEqual(final_report.eval_tracking_rmse_after, final_eval.tracking_rmse, places=12)

        # Learned weights should converge close to the safe LQR expert (kp=1.6, kd=1.8, bias=0.0)
        w0, w1, w2 = trainer.policy.weights
        self.assertTrue(all(math.isfinite(w) for w in (w0, w1, w2)))
        self.assertAlmostEqual(w0, cfg.expert_kp, delta=0.35)
        self.assertAlmostEqual(w1, cfg.expert_kd, delta=0.35)
        self.assertAlmostEqual(w2, 0.0, delta=0.15)

        # Exported CandidatePolicy preserves learned linear-feedback weights
        candidate = trainer.policy.to_candidate_policy(version="dagger-v3")
        self.assertEqual(candidate.version, "dagger-v3")
        self.assertEqual((candidate.kp, candidate.kd, candidate.bias), (w0, w1, w2))

    def test_dataset_size_grows_monotonically_and_beta_schedule_matches_beta0_pow_k(self) -> None:
        cfg = DAggerConfig(
            rounds=4,
            episodes_per_round=4,
            steps_per_episode=40,
            beta0=0.65,
            seed=101,
        )
        trainer = DAggerTrainer(cfg)
        reports = trainer.train()

        expected_per_round = cfg.episodes_per_round * cfg.steps_per_episode
        prev_size = 0
        for k, report in enumerate(reports):
            self.assertEqual(report.round_index, k)
            self.assertAlmostEqual(report.beta, cfg.beta0 ** k, places=12)
            self.assertEqual(report.new_samples, expected_per_round)
            self.assertGreater(report.dataset_size, prev_size)
            self.assertEqual(report.dataset_size, (k + 1) * expected_per_round)
            prev_size = report.dataset_size

        self.assertEqual(len(trainer.dataset), cfg.rounds * expected_per_round)
        self.assertEqual(len(trainer.reports), cfg.rounds)

    def test_deterministic_reproducibility_across_identical_seeds(self) -> None:
        cfg_a = DAggerConfig(rounds=3, episodes_per_round=5, steps_per_episode=50, beta0=0.7, seed=777)
        cfg_b = DAggerConfig(rounds=3, episodes_per_round=5, steps_per_episode=50, beta0=0.7, seed=777)

        trainer_a = DAggerTrainer(cfg_a)
        trainer_b = DAggerTrainer(cfg_b)

        reports_a = trainer_a.train()
        reports_b = trainer_b.train()

        self.assertEqual(reports_a, reports_b)
        self.assertEqual(trainer_a.policy, trainer_b.policy)
        self.assertEqual(trainer_a.dataset, trainer_b.dataset)

    def test_config_validation_rejects_invalid_hyperparameters(self) -> None:
        with self.assertRaises(ValueError):
            DAggerConfig(rounds=0)
        with self.assertRaises(ValueError):
            DAggerConfig(beta0=1.2)
        with self.assertRaises(ValueError):
            DAggerConfig(ridge_lambda=0.0)
        with self.assertRaises(ValueError):
            DAggerConfig(intervention_weight=0.5)
        with self.assertRaises(ValueError):
            LinearFeedbackPolicy(w0=float("nan"), w1=1.0, w2=0.0)


if __name__ == "__main__":
    unittest.main()
