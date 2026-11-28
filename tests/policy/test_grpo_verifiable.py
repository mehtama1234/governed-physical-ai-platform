"""Unit tests for Wave 4 Stream 04 (rl-grpo-verifiable)."""

from __future__ import annotations

import math
import unittest

from gpai.policy.streams.grpo_verifiable import (
    GRPOConfig,
    GroupRollout,
    SoftmaxPolicy,
    clipped_surrogate_objective,
    collect_group_rollouts,
    compute_group_advantages,
    grpo_loss_and_update,
    k3_kl_divergence,
    verifiable_reward_wrapper,
)


class TestGroupAdvantageNormalization(unittest.TestCase):
    """Verify group-relative advantage normalization, zero-sigma guard, and safety gating."""

    def test_tied_reward_groups_yield_exact_zero_advantages_and_zero_nan(self) -> None:
        # All G rewards identical (positive, negative, zero)
        for rewards in ([1.0, 1.0, 1.0, 1.0], [-5.0, -5.0, -5.0], [0.0, 0.0, 0.0, 0.0]):
            advs = compute_group_advantages(rewards)
            self.assertEqual(advs, [0.0] * len(rewards))
            self.assertTrue(all(math.isfinite(a) for a in advs))

        # Single-candidate group also has sigma == 0
        self.assertEqual(compute_group_advantages([42.0]), [0.0])

        # Running full GRPO update on a tied-reward group when pi == pi_ref produces zero NaN and zero drift
        policy = SoftmaxPolicy.uniform(num_states=1, num_actions=3)
        lp = policy.log_prob(0, 0)
        tied_group = GroupRollout(
            state=0,
            actions=(0, 1, 2, 0),
            rewards=(3.5, 3.5, 3.5, 3.5),
            old_log_probs=(lp, lp, lp, lp),
            ref_log_probs=(lp, lp, lp, lp),
        )
        result = grpo_loss_and_update(policy, [tied_group], GRPOConfig(epochs=5))
        self.assertEqual(result.group_advantages, ((0.0, 0.0, 0.0, 0.0),))
        self.assertTrue(math.isfinite(result.final_loss))
        self.assertAlmostEqual(result.final_loss, 0.0, places=12)
        self.assertEqual(result.policy, policy)

    def test_non_compensatory_safety_wrapper_zeros_before_normalization(self) -> None:
        # Unsafe candidate has huge raw reward (100.0), yet must be zeroed BEFORE normalization
        wrapped = verifiable_reward_wrapper(
            reward_fn=lambda _s, a: 100.0 if a == 2 else float(a + 1),
            safety_fn=lambda _s, a: a != 2,
        )
        self.assertEqual(wrapped(0, 0), (1.0, True))
        self.assertEqual(wrapped(0, 1), (2.0, True))
        self.assertEqual(wrapped(0, 2), (0.0, False))

        # Compute advantages directly with raw rewards + safety flags:
        # Gated rewards become [1.0, 2.0, 0.0] -> mean = 1.0, std = sqrt(2/3)
        advs = compute_group_advantages([1.0, 2.0, 100.0], is_safe=[True, True, False])
        expected_std = math.sqrt(2.0 / 3.0)
        self.assertAlmostEqual(advs[0], 0.0, places=12)
        self.assertAlmostEqual(advs[1], 1.0 / expected_std, places=12)
        self.assertAlmostEqual(advs[2], -1.0 / expected_std, places=12)

        # If ALL candidates violate safety, gated rewards are all 0.0 -> zero-sigma guard yields exact 0.0
        all_unsafe_advs = compute_group_advantages([10.0, 20.0, 30.0], is_safe=[False, False, False])
        self.assertEqual(all_unsafe_advs, [0.0, 0.0, 0.0])


class TestClippedSurrogateAndK3KL(unittest.TestCase):
    """Verify exact clipped surrogate and unbiased non-negative k3 KL penalty."""

    def test_exact_clipped_surrogate_objective(self) -> None:
        eps = 0.2
        # Positive advantage
        self.assertAlmostEqual(clipped_surrogate_objective([0.5], [2.0], eps), 1.0, places=12)
        self.assertAlmostEqual(clipped_surrogate_objective([1.5], [2.0], eps), 2.4, places=12)
        # Negative advantage
        self.assertAlmostEqual(clipped_surrogate_objective([0.5], [-2.0], eps), -1.6, places=12)
        self.assertAlmostEqual(clipped_surrogate_objective([1.5], [-2.0], eps), -3.0, places=12)

    def test_k3_kl_divergence_exact_and_non_negative(self) -> None:
        # Zero when pi == pi_ref
        self.assertAlmostEqual(k3_kl_divergence([-1.0, -2.0], [-1.0, -2.0]), 0.0, places=12)

        # Hand-computed: delta = log_ref - log_pi = 0.5 -> exp(0.5) - 0.5 - 1.0
        expected = math.exp(0.5) - 0.5 - 1.0
        self.assertAlmostEqual(k3_kl_divergence([-1.5], [-1.0]), expected, places=12)

        # Non-negative for both positive and negative log-ratio shifts
        self.assertGreater(k3_kl_divergence([-0.2, -2.5], [-1.0, -1.0]), 0.0)


class TestGRPOKLAnchorAndVerifiableOptimization(unittest.TestCase):
    """Verify KL drift prevention, deterministic seed parity, and objective improvement."""

    def test_kl_penalty_prevents_policy_drift_from_pi_ref(self) -> None:
        ref_policy = SoftmaxPolicy(logits=((0.4, 0.0, -0.2, -0.6),))
        init_policy = ref_policy

        lps = ref_policy.log_probs(0)
        # Strong reward signal for action 3 (which has lowest probability under pi_ref)
        group = GroupRollout(
            state=0,
            actions=(0, 1, 2, 3, 3, 3),
            rewards=(0.0, 0.0, 0.0, 1.0, 1.0, 1.0),
            old_log_probs=tuple(lps[a] for a in (0, 1, 2, 3, 3, 3)),
            ref_log_probs=tuple(lps[a] for a in (0, 1, 2, 3, 3, 3)),
        )

        res_no_kl = grpo_loss_and_update(
            init_policy,
            [group],
            GRPOConfig(clip_epsilon=0.2, beta_kl=0.0, learning_rate=0.4, epochs=15),
        )
        res_strong_kl = grpo_loss_and_update(
            init_policy,
            [group],
            GRPOConfig(clip_epsilon=0.2, beta_kl=2.0, learning_rate=0.4, epochs=15),
        )

        kl_no_penalty = res_no_kl.policy.exact_kl_divergence(ref_policy, state=0)
        kl_with_penalty = res_strong_kl.policy.exact_kl_divergence(ref_policy, state=0)

        self.assertGreater(kl_no_penalty, kl_with_penalty)
        self.assertLess(kl_with_penalty, 0.25 * kl_no_penalty)

        # Also verify that a drifted policy with tied rewards is pulled back toward pi_ref by k3 KL
        drifted_policy = SoftmaxPolicy(logits=((-1.5, 0.0, 0.5, 2.0),))
        drifted_lps = drifted_policy.log_probs(0)
        tied_group = GroupRollout(
            state=0,
            actions=(0, 1, 2, 3),
            rewards=(1.0, 1.0, 1.0, 1.0),
            old_log_probs=drifted_lps,
            ref_log_probs=lps,
        )
        pulled_back = grpo_loss_and_update(
            drifted_policy,
            [tied_group],
            GRPOConfig(clip_epsilon=0.2, beta_kl=0.5, learning_rate=0.1, epochs=10),
        )
        self.assertLess(
            pulled_back.policy.exact_kl_divergence(ref_policy, state=0),
            drifted_policy.exact_kl_divergence(ref_policy, state=0),
        )
        self.assertLess(pulled_back.final_loss, pulled_back.initial_loss)

    def test_deterministic_seed_parity_and_objective_improvement(self) -> None:
        # 2-state, 4-action verifiable control task:
        # State 0: action 1 is best safe action (reward 1.0), action 3 has high raw reward (5.0) but UNSAFE
        # State 1: action 2 is best safe action (reward 1.0), action 0 has high raw reward (5.0) but UNSAFE
        def raw_reward(state: int, action: int) -> float:
            if state == 0:
                return (0.1, 1.0, 0.3, 5.0)[action]
            return (5.0, 0.2, 1.0, 0.1)[action]

        def is_safe(state: int, action: int) -> bool:
            if state == 0:
                return action != 3
            return action != 0

        verifier = verifiable_reward_wrapper(raw_reward, is_safe)

        def expected_verifiable_reward(pol: SoftmaxPolicy) -> float:
            total = 0.0
            for s in (0, 1):
                probs = pol.probs(s)
                for a, p in enumerate(probs):
                    r, _ = verifier(s, a)
                    total += p * r
            return total / 2.0

        def run_training(seed: int) -> tuple[SoftmaxPolicy, list[float], list[float]]:
            ref_policy = SoftmaxPolicy.uniform(num_states=2, num_actions=4)
            policy = ref_policy
            cfg = GRPOConfig(clip_epsilon=0.2, beta_kl=0.05, learning_rate=0.25, epochs=6)
            step_objectives: list[float] = []
            eval_rewards: list[float] = [expected_verifiable_reward(policy)]

            for iteration in range(6):
                groups = collect_group_rollouts(
                    policy=policy,
                    ref_policy=ref_policy,
                    states=(0, 1),
                    group_size=16,
                    reward_fn=raw_reward,
                    safety_fn=is_safe,
                    seed=seed + iteration,
                )
                result = grpo_loss_and_update(policy, groups, cfg)
                self.assertGreaterEqual(result.final_objective, result.initial_objective)
                self.assertLessEqual(result.final_loss, result.initial_loss)
                self.assertTrue(math.isfinite(result.final_loss))
                policy = result.policy
                step_objectives.append(result.final_objective)
                eval_rewards.append(expected_verifiable_reward(policy))

            return policy, step_objectives, eval_rewards

        pol_a, obj_a, rew_a = run_training(seed=1337)
        pol_b, obj_b, rew_b = run_training(seed=1337)

        # Bit-for-bit deterministic seed parity
        self.assertEqual(pol_a, pol_b)
        self.assertEqual(obj_a, obj_b)
        self.assertEqual(rew_a, rew_b)

        # Expected verifiable reward improves strictly over initial uniform policy
        self.assertGreater(rew_a[-1], rew_a[0] + 0.25)

        # Policy concentrates probability on best safe action and suppresses unsafe action
        probs_s0 = pol_a.probs(0)
        probs_s1 = pol_a.probs(1)
        self.assertEqual(probs_s0.index(max(probs_s0)), 1)
        self.assertEqual(probs_s1.index(max(probs_s1)), 2)
        self.assertLess(probs_s0[3], 0.15)
        self.assertLess(probs_s1[0], 0.15)


if __name__ == "__main__":
    unittest.main()
