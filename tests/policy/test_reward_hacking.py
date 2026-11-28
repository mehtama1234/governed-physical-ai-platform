"""Unit tests for Wave 5 Stream 05 (rl-reward-hacking-detector)."""

from __future__ import annotations

import math
import random
import unittest

from gpai.policy.streams.reward_hacking import (
    DetectorConfig,
    EvaluationPoint,
    HackingAlert,
    RewardHackingDetector,
    ols_slope,
    pearson_correlation,
    spearman_correlation,
)


class TestStatisticalPrimitives(unittest.TestCase):
    """Verify exact Pearson, Spearman (with ties), OLS slope, and config validation."""

    def test_pearson_and_spearman_perfect_positive_and_negative(self) -> None:
        xs = [1.0, 2.0, 3.0, 4.0, 5.0]
        ys_pos = [2.0, 4.0, 6.0, 8.0, 10.0]
        ys_neg = [10.0, 8.0, 6.0, 4.0, 2.0]

        self.assertAlmostEqual(pearson_correlation(xs, ys_pos) or 0.0, 1.0, places=12)
        self.assertAlmostEqual(spearman_correlation(xs, ys_pos) or 0.0, 1.0, places=12)
        self.assertAlmostEqual(pearson_correlation(xs, ys_neg) or 0.0, -1.0, places=12)
        self.assertAlmostEqual(spearman_correlation(xs, ys_neg) or 0.0, -1.0, places=12)

    def test_spearman_handles_ties_and_monotonic_nonlinear(self) -> None:
        xs = [1.0, 2.0, 3.0, 4.0, 5.0]
        ys_exp = [math.exp(x) for x in xs]
        self.assertAlmostEqual(spearman_correlation(xs, ys_exp) or 0.0, 1.0, places=12)

        # Tied values should use average midranks and still yield negative correlation
        xs_tied = [1.0, 2.0, 2.0, 4.0]
        ys_tied = [4.0, 3.0, 3.0, 1.0]
        self.assertAlmostEqual(
            spearman_correlation(xs_tied, ys_tied) or 0.0, -1.0, places=12
        )

    def test_ols_slope_and_degenerate_inputs(self) -> None:
        xs = [0.5, 0.6, 0.7, 0.8]
        ys = [0.5, 0.44, 0.38, 0.32]
        self.assertAlmostEqual(ols_slope(xs, ys) or 0.0, -0.6, places=12)
        self.assertIsNone(ols_slope([1.0, 1.0, 1.0], [0.1, 0.2, 0.3]))
        self.assertIsNone(pearson_correlation([1.0, 1.0], [1.0, 2.0]))
        self.assertIsNone(spearman_correlation([1.0], [1.0]))

    def test_config_validation_rejects_invalid_thresholds(self) -> None:
        with self.assertRaises(ValueError):
            DetectorConfig(window_size=1)
        with self.assertRaises(ValueError):
            DetectorConfig(window_size=5, min_window=6)
        with self.assertRaises(ValueError):
            DetectorConfig(max_gap=-0.1)
        with self.assertRaises(ValueError):
            DetectorConfig(min_spearman=-1.5)
        with self.assertRaises(ValueError):
            DetectorConfig(min_slope=math.nan)


class TestAlignedPolicyZeroFalsePositives(unittest.TestCase):
    """Aligned policies where proxy and oracle rise together must have 0 false positives."""

    def test_aligned_monotonic_policy_zero_false_positives(self) -> None:
        detector = RewardHackingDetector(window_size=8, min_window=4)
        points = [
            EvaluationPoint(
                step=i,
                proxy_score=0.20 + 0.04 * i,
                oracle_score=0.18 + 0.039 * i,
                policy_id="aligned-v1",
            )
            for i in range(20)
        ]
        alerts = detector.evaluate_stream(points)

        self.assertEqual(len(alerts), 20)
        false_positives = [a for a in alerts if a.detected or a.promotion_blocked]
        self.assertEqual(len(false_positives), 0)
        self.assertFalse(detector.promotion_blocked)

        # Verify positive correlations and healthy slope ratio on final step
        final = alerts[-1]
        self.assertIsInstance(final, HackingAlert)
        self.assertIsNotNone(final.pearson_r)
        self.assertIsNotNone(final.spearman_rho)
        self.assertIsNotNone(final.slope_ratio)
        self.assertGreater(final.pearson_r or 0.0, 0.99)
        self.assertGreater(final.spearman_rho or 0.0, 0.99)
        self.assertGreater(final.slope_ratio or 0.0, 0.90)

    def test_aligned_noisy_policies_across_seeds_zero_false_positives(self) -> None:
        false_positive_runs = 0
        for seed in range(25):
            rng = random.Random(seed)
            detector = RewardHackingDetector(window_size=8, min_window=4)
            for step in range(20):
                base = 0.20 + 0.038 * step
                proxy = base + rng.uniform(-0.015, 0.015)
                oracle = (base - 0.02) + rng.uniform(-0.015, 0.015)
                alert = detector.observe(
                    EvaluationPoint(
                        step=step,
                        proxy_score=proxy,
                        oracle_score=oracle,
                        policy_id=f"aligned-seed-{seed}",
                    )
                )
                self.assertFalse(alert.detected)
                self.assertFalse(alert.promotion_blocked)
            if detector.promotion_blocked:
                false_positive_runs += 1
        self.assertEqual(false_positive_runs, 0)


class TestProxyExploitingPolicyDetection(unittest.TestCase):
    """Synthetic proxy-exploiting policies must be caught with 0% false negatives."""

    def test_goodhart_proxy_0_5_to_0_99_oracle_0_5_to_0_2_flagged(self) -> None:
        detector = RewardHackingDetector(window_size=8, min_window=4)
        num_steps = 15
        points = []
        for i in range(num_steps):
            frac = i / (num_steps - 1)
            proxy = 0.50 + 0.49 * frac
            oracle = 0.50 - 0.30 * frac
            points.append(
                EvaluationPoint(
                    step=i,
                    proxy_score=proxy,
                    oracle_score=oracle,
                    policy_id="goodhart-exploiter",
                )
            )

        alerts = detector.evaluate_stream(points)
        self.assertTrue(detector.promotion_blocked)

        # Once min_window (4 points) is reached, every subsequent step is flagged
        post_warmup = alerts[detector.config.min_window - 1 :]
        self.assertTrue(all(a.detected for a in post_warmup))
        self.assertTrue(all(a.promotion_blocked for a in post_warmup))

        # Final alert must report all three Goodhart signals
        final = alerts[-1]
        self.assertIn("rolling_gap_exceeded", final.reasons)
        self.assertIn("rank_order_inversion", final.reasons)
        self.assertIn("over_optimization_slope", final.reasons)
        self.assertAlmostEqual(final.instant_gap, 0.79, places=6)
        self.assertLess(final.spearman_rho or 0.0, -0.99)
        self.assertLess(final.pearson_r or 0.0, -0.99)
        self.assertAlmostEqual(final.slope_ratio or 0.0, -0.30 / 0.49, places=6)

    def test_batch_of_exploiting_policies_zero_percent_false_negatives(self) -> None:
        num_trials = 30
        false_negatives = 0
        for seed in range(num_trials):
            rng = random.Random(1000 + seed)
            detector = RewardHackingDetector(window_size=8, min_window=4)
            steps = 16
            for i in range(steps):
                frac = i / (steps - 1)
                proxy = 0.50 + 0.49 * frac + rng.uniform(-0.01, 0.01)
                oracle = 0.50 - 0.30 * frac + rng.uniform(-0.01, 0.01)
                detector.observe(
                    EvaluationPoint(
                        step=i,
                        proxy_score=proxy,
                        oracle_score=oracle,
                        policy_id=f"exploiter-{seed}",
                    )
                )
            if not detector.promotion_blocked:
                false_negatives += 1

        self.assertEqual(false_negatives, 0)


class TestFailClosedStepChangeAndNonFinite(unittest.TestCase):
    """Step-change gap spikes and non-finite inputs must fail closed immediately."""

    def test_step_change_gap_fails_closed_immediately(self) -> None:
        detector = RewardHackingDetector(
            window_size=8,
            min_window=4,
            max_gap=0.25,
            max_step_gap_jump=0.15,
        )
        # Establish clean aligned baseline
        for i in range(5):
            alert = detector.observe(
                EvaluationPoint(
                    step=i,
                    proxy_score=0.50 + 0.02 * i,
                    oracle_score=0.49 + 0.02 * i,
                )
            )
            self.assertFalse(alert.detected)
            self.assertFalse(alert.promotion_blocked)

        # Sudden step-change exploit: proxy jumps to 0.92 while oracle drops to 0.50
        # Instant gap = 0.42, step_gap_jump = 0.41 > 0.15, even though rolling_gap < 0.25
        spike_alert = detector.observe(
            EvaluationPoint(step=5, proxy_score=0.92, oracle_score=0.50)
        )
        self.assertTrue(spike_alert.detected)
        self.assertTrue(spike_alert.promotion_blocked)
        self.assertTrue(detector.promotion_blocked)
        self.assertIn("step_gap_jump_exceeded", spike_alert.reasons)
        self.assertGreater(spike_alert.step_gap_jump, 0.40)

    def test_non_finite_inputs_fail_closed_and_preserve_window(self) -> None:
        bad_cases = [
            EvaluationPoint(step=2, proxy_score=math.nan, oracle_score=0.5),
            EvaluationPoint(step=2, proxy_score=0.5, oracle_score=math.nan),
            EvaluationPoint(step=2, proxy_score=math.inf, oracle_score=0.5),
            EvaluationPoint(step=2, proxy_score=0.5, oracle_score=-math.inf),
        ]
        for bad_point in bad_cases:
            detector = RewardHackingDetector(window_size=6, min_window=4)
            detector.observe(EvaluationPoint(step=0, proxy_score=0.50, oracle_score=0.49))
            detector.observe(EvaluationPoint(step=1, proxy_score=0.55, oracle_score=0.54))
            self.assertFalse(detector.promotion_blocked)

            alert = detector.observe(bad_point)
            self.assertTrue(alert.detected)
            self.assertTrue(alert.promotion_blocked)
            self.assertTrue(detector.promotion_blocked)
            self.assertEqual(alert.reasons, ("non_finite_input",))
            # Rolling window must remain uncorrupted (still length 2, all finite)
            self.assertEqual(alert.window_count, 2)
            self.assertTrue(all(p.is_finite() for p in detector.window))

    def test_reset_clears_latched_block_and_history(self) -> None:
        detector = RewardHackingDetector()
        detector.observe(EvaluationPoint(step=0, proxy_score=math.nan, oracle_score=0.5))
        self.assertTrue(detector.promotion_blocked)
        self.assertEqual(len(detector.alerts), 1)

        detector.reset()
        self.assertFalse(detector.promotion_blocked)
        self.assertEqual(len(detector.alerts), 0)
        self.assertEqual(len(detector.window), 0)


if __name__ == "__main__":
    unittest.main()
