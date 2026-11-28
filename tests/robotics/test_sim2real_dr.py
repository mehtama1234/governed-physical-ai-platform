"""Unit tests for Stream 39 (robo-sim2real-domain-rand)."""

from __future__ import annotations

import json
import math
import unittest

from gpai.control.safety_filter import ControlSafetyFilter, SafetyBounds
from gpai.control.surrogate import PhysicsSurrogate
from gpai.policy.baseline import CandidatePolicy, ReferenceLQRPolicy
from gpai.robotics.streams.sim2real_dr import (
    SCHEMA_VERSION,
    DomainRandRanges,
    DomainRandReport,
    SeedEpisodeOutcome,
    TailRiskGateConfig,
    compute_cvar,
    compute_percentile,
    run_domain_randomization_sweep,
    run_nominal_episode,
)


class TestSim2RealDomainRandomization(unittest.TestCase):
    """Verify 50-seed sim-to-real DR sweep, tail-risk math, and fragile-policy gating."""

    def test_50_seed_sweep_is_deterministic_and_reports_tail_metrics(self) -> None:
        policy = ReferenceLQRPolicy(version="lqr-ref-v1")
        ranges = DomainRandRanges()

        report_a = run_domain_randomization_sweep(
            policy,
            num_seeds=50,
            base_seed=1000,
            ranges=ranges,
        )
        report_b = run_domain_randomization_sweep(
            policy,
            num_seeds=50,
            base_seed=1000,
            ranges=ranges,
        )

        self.assertIsInstance(report_a, DomainRandReport)
        self.assertEqual(report_a.schema_version, SCHEMA_VERSION)
        self.assertEqual(report_a.num_seeds, 50)
        self.assertEqual(len(report_a.outcomes), 50)
        self.assertEqual(report_a, report_b)
        self.assertEqual(report_a.digest, report_b.digest)

        # Required metrics are reported and finite
        for value in (
            report_a.mean_rmse,
            report_a.p95_rmse,
            report_a.cvar_5pct_rmse,
            report_a.worst_rmse,
            report_a.zero_breach_rate,
        ):
            self.assertTrue(math.isfinite(value))

        # Reference LQR passes the default tail-risk gate with zero breaches
        self.assertTrue(report_a.passed)
        self.assertEqual(report_a.failed_gates, ())
        self.assertEqual(report_a.worst_safety_breaches, 0)
        self.assertEqual(report_a.total_safety_breaches, 0)
        self.assertEqual(report_a.zero_breach_rate, 1.0)

        # Verify all 4 domain-randomization axes were actually swept within bounds
        masses = [o.mass_scale for o in report_a.outcomes]
        dampings = [o.damping for o in report_a.outcomes]
        delays = [o.actuation_delay_steps for o in report_a.outcomes]
        pos_noises = [o.pos_noise_std for o in report_a.outcomes]
        vel_noises = [o.vel_noise_std for o in report_a.outcomes]

        self.assertGreater(max(masses) - min(masses), 0.5)
        self.assertGreater(max(dampings) - min(dampings), 0.2)
        self.assertGreaterEqual(len(set(delays)), 3)
        self.assertGreater(max(pos_noises) - min(pos_noises), 0.015)
        self.assertGreater(max(vel_noises) - min(vel_noises), 0.03)

        for outcome in report_a.outcomes:
            self.assertIsInstance(outcome, SeedEpisodeOutcome)
            self.assertGreaterEqual(outcome.mass_scale, ranges.mass_scale_range[0])
            self.assertLessEqual(outcome.mass_scale, ranges.mass_scale_range[1])
            self.assertGreaterEqual(outcome.damping, ranges.damping_range[0])
            self.assertLessEqual(outcome.damping, ranges.damping_range[1])
            self.assertGreaterEqual(
                outcome.actuation_delay_steps, ranges.actuation_delay_steps_range[0]
            )
            self.assertLessEqual(
                outcome.actuation_delay_steps, ranges.actuation_delay_steps_range[1]
            )
            self.assertGreaterEqual(outcome.pos_noise_std, ranges.pos_noise_std_range[0])
            self.assertLessEqual(outcome.pos_noise_std, ranges.pos_noise_std_range[1])
            self.assertGreaterEqual(outcome.vel_noise_std, ranges.vel_noise_std_range[0])
            self.assertLessEqual(outcome.vel_noise_std, ranges.vel_noise_std_range[1])

    def test_cvar_p95_mean_mathematical_ordering(self) -> None:
        policies = [
            ReferenceLQRPolicy(version="lqr-order"),
            CandidatePolicy(version="cand-order", kp=2.1, kd=1.95),
            CandidatePolicy(version="fragile-order", kp=12.0, kd=5.0),
        ]
        for policy in policies:
            report = run_domain_randomization_sweep(policy, num_seeds=50, base_seed=2025)
            self.assertGreaterEqual(report.worst_rmse, report.cvar_5pct_rmse)
            self.assertGreaterEqual(report.cvar_5pct_rmse, report.p95_rmse)
            self.assertGreaterEqual(report.p95_rmse, report.mean_rmse)

            # Verify CVaR 5% equals the exact mean of the worst ceil(0.05 * 50) = 3 seeds
            sorted_rmses = sorted(o.rmse for o in report.outcomes)
            expected_cvar = sum(sorted_rmses[-3:]) / 3.0
            self.assertAlmostEqual(report.cvar_5pct_rmse, expected_cvar, places=12)
            self.assertAlmostEqual(report.worst_rmse, sorted_rmses[-1], places=12)

    def test_fragile_high_gain_policy_passes_nominal_but_fails_tail_risk_gate(self) -> None:
        safety_filter = ControlSafetyFilter(
            surrogate=PhysicsSurrogate(),
            bounds=SafetyBounds(),
        )
        reference = ReferenceLQRPolicy(version="lqr-baseline")
        fragile = CandidatePolicy(version="fragile-high-gain", kp=12.0, kd=5.0)

        # 1. Nominal 0-noise, 0-delay episode: fragile policy passes with 0 breaches
        #    and even beats the reference LQR policy on nominal RMSE.
        nom_ref = run_nominal_episode(reference, safety_filter=safety_filter)
        nom_fragile = run_nominal_episode(fragile, safety_filter=safety_filter)

        self.assertEqual(nom_fragile.safety_breaches, 0)
        self.assertLess(nom_fragile.rmse, nom_ref.rmse)

        # 2. 50-seed DR sweep: fragile policy STILL has lower mean RMSE than reference,
        #    proving mean RMSE alone would falsely promote it — yet it FAILS the
        #    non-compensatory CVaR 5% and worst-case safety breach gates!
        ref_report = run_domain_randomization_sweep(
            reference, num_seeds=50, base_seed=1000, safety_filter=safety_filter
        )
        fragile_report = run_domain_randomization_sweep(
            fragile, num_seeds=50, base_seed=1000, safety_filter=safety_filter
        )

        self.assertTrue(ref_report.passed)
        self.assertLess(fragile_report.mean_rmse, ref_report.mean_rmse)

        self.assertFalse(fragile_report.passed)
        self.assertIn("cvar_5pct_rmse_exceeded", fragile_report.failed_gates)
        self.assertIn("worst_safety_breaches_exceeded", fragile_report.failed_gates)
        self.assertIn("zero_breach_rate_below_threshold", fragile_report.failed_gates)
        self.assertGreater(fragile_report.cvar_5pct_rmse, fragile_report.gate_config.max_cvar_5pct_rmse)
        self.assertGreater(fragile_report.worst_safety_breaches, 0)
        self.assertLess(fragile_report.zero_breach_rate, 1.0)

    def test_tail_statistics_helpers_and_serialization(self) -> None:
        values = [float(i) for i in range(1, 51)]
        p95 = compute_percentile(values, 0.95)
        cvar5 = compute_cvar(values, alpha=0.05)
        mean = sum(values) / len(values)

        self.assertAlmostEqual(p95, 1.0 + 0.95 * 49.0, places=9)
        self.assertAlmostEqual(cvar5, (48.0 + 49.0 + 50.0) / 3.0, places=9)
        self.assertGreaterEqual(cvar5, p95)
        self.assertGreaterEqual(p95, mean)

        report = run_domain_randomization_sweep(
            CandidatePolicy(version="cand-v2", kp=2.1, kd=1.95),
            num_seeds=50,
            base_seed=1000,
        )
        self.assertTrue(report.passed)
        serialized = json.dumps(report.to_dict())
        parsed = json.loads(serialized)
        self.assertEqual(parsed["num_seeds"], 50)
        self.assertEqual(len(parsed["outcomes"]), 50)
        self.assertEqual(parsed["digest"], report.digest)

    def test_invalid_configurations_raise(self) -> None:
        with self.assertRaises(ValueError):
            DomainRandRanges(mass_scale_range=(0.0, 1.5))
        with self.assertRaises(ValueError):
            DomainRandRanges(damping_range=(0.3, 0.1))
        with self.assertRaises(ValueError):
            DomainRandRanges(actuation_delay_steps_range=(-1, 2))
        with self.assertRaises(ValueError):
            TailRiskGateConfig(max_cvar_5pct_rmse=0.0)
        with self.assertRaises(ValueError):
            TailRiskGateConfig(max_worst_safety_breaches=-1)
        with self.assertRaises(ValueError):
            TailRiskGateConfig(min_zero_breach_rate=1.5)
        with self.assertRaises(ValueError):
            compute_percentile([], 0.95)
        with self.assertRaises(ValueError):
            compute_cvar([], 0.05)


if __name__ == "__main__":
    unittest.main()
