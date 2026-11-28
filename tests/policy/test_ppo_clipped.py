"""Unit tests for Wave 1 Stream 01 (rl-ppo-clipped-core)."""

from __future__ import annotations

import math
import unittest

from gpai.policy.streams.ppo_clipped import (
    LinearGaussianPolicy,
    PPOConfig,
    RolloutStep,
    approx_kl_divergence,
    compute_gae,
    normalize_advantages,
    ppo_clipped_objective,
    ppo_update_linear_gaussian_policy,
)


class TestPPOClippedObjective(unittest.TestCase):
    """Verify exact Schulman et al. (2017) clipping for positive and negative advantages."""

    def test_exact_clipping_positive_and_negative_advantages(self) -> None:
        eps = 0.2

        # A = +2.0 at r = 0.5: min(0.5 * 2.0, 0.8 * 2.0) = min(1.0, 1.6) = 1.0 (unclipped)
        self.assertAlmostEqual(ppo_clipped_objective([0.5], [2.0], eps), 1.0, places=12)

        # A = +2.0 at r = 1.5: min(1.5 * 2.0, 1.2 * 2.0) = min(3.0, 2.4) = 2.4 (clipped)
        self.assertAlmostEqual(ppo_clipped_objective([1.5], [2.0], eps), 2.4, places=12)

        # A = -2.0 at r = 0.5: min(0.5 * -2.0, 0.8 * -2.0) = min(-1.0, -1.6) = -1.6 (clipped)
        self.assertAlmostEqual(ppo_clipped_objective([0.5], [-2.0], eps), -1.6, places=12)

        # A = -2.0 at r = 1.5: min(1.5 * -2.0, 1.2 * -2.0) = min(-3.0, -2.4) = -3.0 (unclipped)
        self.assertAlmostEqual(ppo_clipped_objective([1.5], [-2.0], eps), -3.0, places=12)

    def test_mixed_batch_and_zero_advantage(self) -> None:
        ratios = [0.5, 1.5, 0.5, 1.5, 2.0]
        advantages = [2.0, 2.0, -2.0, -2.0, 0.0]
        expected_mean = (1.0 + 2.4 - 1.6 - 3.0 + 0.0) / 5.0
        self.assertAlmostEqual(
            ppo_clipped_objective(ratios, advantages, clip_epsilon=0.2),
            expected_mean,
            places=12,
        )


class TestGAE(unittest.TestCase):
    """Verify exact GAE calculation and zero-variance advantage stability."""

    def test_hand_computed_gae_with_bootstrap_and_terminal_reset(self) -> None:
        gamma = 0.9
        lam = 0.5
        # Step 0 -> non-terminal, Step 1 -> terminal (resets recursion), Step 2 -> bootstraps V=1.0
        steps = [
            RolloutStep(state=0.0, action=0.0, reward=1.0, value=0.5, log_prob=-1.0, done=False),
            RolloutStep(state=1.0, action=0.0, reward=2.0, value=0.8, log_prob=-1.0, done=True),
            RolloutStep(state=2.0, action=0.0, reward=3.0, value=1.0, log_prob=-1.0, done=False),
        ]
        bootstrap_value = 2.0

        # Hand calculation (backward):
        # t=2: delta_2 = 3.0 + 0.9 * 2.0 - 1.0 = 3.8; A_2 = 3.8
        # t=1: done=True => non_terminal=0 => delta_1 = 2.0 - 0.8 = 1.2; A_1 = 1.2
        # t=0: non_terminal=1 => delta_0 = 1.0 + 0.9 * 0.8 - 0.5 = 1.22;
        #      A_0 = 1.22 + 0.9 * 0.5 * 1.2 = 1.22 + 0.54 = 1.76
        expected_adv = [1.76, 1.2, 3.8]
        expected_ret = [1.76 + 0.5, 1.2 + 0.8, 3.8 + 1.0]

        advantages, returns = compute_gae(
            steps,
            gamma=gamma,
            gae_lambda=lam,
            bootstrap_value=bootstrap_value,
            normalize=False,
        )
        for got, exp in zip(advantages, expected_adv):
            self.assertAlmostEqual(got, exp, places=12)
        for got, exp in zip(returns, expected_ret):
            self.assertAlmostEqual(got, exp, places=12)

        # Normalized advantages have zero mean and unit std, while returns stay unnormalized
        norm_adv, returns_after_norm = compute_gae(
            steps,
            gamma=gamma,
            gae_lambda=lam,
            bootstrap_value=bootstrap_value,
            normalize=True,
        )
        mean_norm = sum(norm_adv) / len(norm_adv)
        std_norm = math.sqrt(sum((a - mean_norm) ** 2 for a in norm_adv) / len(norm_adv))
        self.assertAlmostEqual(mean_norm, 0.0, places=12)
        self.assertAlmostEqual(std_norm, 1.0, places=12)
        for got, exp in zip(returns_after_norm, expected_ret):
            self.assertAlmostEqual(got, exp, places=12)

    def test_zero_variance_advantage_stability(self) -> None:
        # Identical terminal steps produce identical advantages (zero std)
        steps = [
            RolloutStep(state=0.5, action=0.1, reward=1.0, value=0.5, log_prob=-0.9, done=True),
            RolloutStep(state=0.5, action=0.1, reward=1.0, value=0.5, log_prob=-0.9, done=True),
            RolloutStep(state=0.5, action=0.1, reward=1.0, value=0.5, log_prob=-0.9, done=True),
        ]
        norm_adv, returns = compute_gae(steps, normalize=True)
        self.assertEqual(norm_adv, [0.0, 0.0, 0.0])
        self.assertTrue(all(math.isfinite(a) for a in norm_adv))
        self.assertEqual(returns, [1.0, 1.0, 1.0])

        # Single-element batch also has zero variance
        self.assertEqual(normalize_advantages([42.0]), [0.0])


class TestPPOUpdateAndKLEarlyStopping(unittest.TestCase):
    """Verify KL early-stopping and deterministic policy improvement."""

    @staticmethod
    def _build_deterministic_rollout(policy: LinearGaussianPolicy) -> list[RolloutStep]:
        # Target control law: u*(s) = 1.5 * s; reward = -(a - 1.5 * s)^2
        samples = [
            (-2.0, -3.0),
            (-2.0, -0.5),
            (-1.0, -1.5),
            (-1.0, 0.5),
            (1.0, 1.5),
            (1.0, -0.5),
            (2.0, 3.0),
            (2.0, 0.5),
        ]
        steps: list[RolloutStep] = []
        for state, action in samples:
            target = 1.5 * state
            reward = -((action - target) ** 2)
            steps.append(
                RolloutStep(
                    state=state,
                    action=action,
                    reward=reward,
                    value=-2.0,
                    log_prob=policy.log_prob(state, action),
                    done=True,
                )
            )
        return steps

    def test_kl_early_stopping_triggers_on_large_step_size(self) -> None:
        init_policy = LinearGaussianPolicy(weight=0.0, bias=0.0, log_std=0.0)
        steps = self._build_deterministic_rollout(init_policy)
        cfg = PPOConfig(
            clip_epsilon=0.2,
            learning_rate=0.8,
            epochs=15,
            target_kl=0.01,
        )

        result = ppo_update_linear_gaussian_policy(init_policy, steps, cfg)
        self.assertTrue(result.early_stopped)
        self.assertLess(result.epochs_completed, cfg.epochs)
        self.assertGreater(result.approx_kl, cfg.target_kl)
        self.assertGreaterEqual(approx_kl_divergence([0.0, 0.1, -0.1]), 0.0)

    def test_policy_update_improves_expected_objective_deterministically(self) -> None:
        init_policy = LinearGaussianPolicy(weight=0.0, bias=0.0, log_std=0.0)
        steps = self._build_deterministic_rollout(init_policy)
        cfg = PPOConfig(
            clip_epsilon=0.2,
            learning_rate=0.05,
            epochs=8,
            target_kl=0.2,
        )

        result_a = ppo_update_linear_gaussian_policy(init_policy, steps, cfg)
        result_b = ppo_update_linear_gaussian_policy(init_policy, steps, cfg)

        # Deterministic reproducibility
        self.assertEqual(result_a, result_b)

        # Surrogate objective improves strictly
        self.assertGreater(result_a.final_objective, result_a.initial_objective)

        # Policy weight moves toward the true positive proportional gain (1.5)
        self.assertGreater(result_a.policy.weight, init_policy.weight)

        # Expected MSE against u*(s) = 1.5 * s strictly decreases on the rollout states
        def mean_error(pol: LinearGaussianPolicy) -> float:
            states = [-2.0, -1.0, 1.0, 2.0]
            return sum((pol.mean(s) - 1.5 * s) ** 2 for s in states) / len(states)

        self.assertLess(mean_error(result_a.policy), mean_error(init_policy))


if __name__ == "__main__":
    unittest.main()
