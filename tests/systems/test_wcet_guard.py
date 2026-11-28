"""Unit tests for Stream 41 (sys-wcet-latency-guard)."""

from __future__ import annotations

import math
import time
import unittest

from gpai.systems.streams.wcet_guard import (
    RegressionResult,
    WCETBudget,
    WCETGuard,
    WCETReport,
    check_regression,
    compute_percentile,
)


class TestWCETPercentiles(unittest.TestCase):
    """Verify exact order-statistic percentile math (p50, p95, p99, p99.9, max)."""

    def test_exact_percentiles_on_1001_samples(self) -> None:
        # With N = 1001 samples 0.0, 1.0, ..., 1000.0 (shuffled),
        # idx = 1000 * (pct / 100) lands on exact integer indices:
        # p50 = 500.0, p95 = 950.0, p99 = 990.0, p99.9 = 999.0, max = 1000.0
        samples = [float(i) for i in range(1001)]
        shuffled = samples[::2] + samples[1::2]

        budget = WCETBudget(control_period_ms=1200.0)
        guard = WCETGuard(budget)
        report = guard.evaluate(shuffled)

        self.assertTrue(report.passed)
        self.assertEqual(report.reason, "ok")
        self.assertEqual(report.sample_count, 1001)
        self.assertAlmostEqual(report.min_ms, 0.0, places=9)
        self.assertAlmostEqual(report.mean_ms, 500.0, places=9)
        self.assertAlmostEqual(report.p50_ms, 500.0, places=9)
        self.assertAlmostEqual(report.p95_ms, 950.0, places=9)
        self.assertAlmostEqual(report.p99_ms, 990.0, places=9)
        self.assertAlmostEqual(report.p999_ms, 999.0, places=9)
        self.assertAlmostEqual(report.max_ms, 1000.0, places=9)
        self.assertAlmostEqual(report.jitter_ms, 490.0, places=9)
        self.assertEqual(report.overrun_count, 0)
        self.assertAlmostEqual(report.overrun_rate, 0.0, places=9)

    def test_linear_interpolation_percentiles(self) -> None:
        samples = [10.0, 20.0, 30.0, 40.0]
        self.assertAlmostEqual(compute_percentile(samples, 50.0), 25.0, places=9)
        self.assertAlmostEqual(compute_percentile(samples, 95.0), 38.5, places=9)
        self.assertAlmostEqual(compute_percentile(samples, 99.0), 39.7, places=9)
        self.assertAlmostEqual(compute_percentile(samples, 99.9), 39.97, places=9)
        self.assertAlmostEqual(compute_percentile(samples, 100.0), 40.0, places=9)

    def test_single_sample_percentiles(self) -> None:
        guard = WCETGuard(WCETBudget(control_period_ms=5.0))
        report = guard.evaluate([1.25])
        self.assertTrue(report.passed)
        self.assertEqual(report.sample_count, 1)
        self.assertAlmostEqual(report.p50_ms, 1.25, places=9)
        self.assertAlmostEqual(report.p95_ms, 1.25, places=9)
        self.assertAlmostEqual(report.p99_ms, 1.25, places=9)
        self.assertAlmostEqual(report.p999_ms, 1.25, places=9)
        self.assertAlmostEqual(report.max_ms, 1.25, places=9)
        self.assertAlmostEqual(report.jitter_ms, 0.0, places=9)


class TestWCETBudgetFailClosed(unittest.TestCase):
    """Verify fail-closed behavior on deadline overruns and budget violations."""

    def test_deadline_overrun_fails_closed_with_exact_count_and_reason(self) -> None:
        # 200 Hz control loop -> 5.0 ms control period
        budget = WCETBudget.from_frequency_hz(200.0, max_overrun_rate=0.0)
        self.assertAlmostEqual(budget.control_period_ms, 5.0, places=9)
        self.assertAlmostEqual(budget.frequency_hz, 200.0, places=9)

        guard = WCETGuard(budget)
        # 97 samples <= 5.0 ms, 3 samples > 5.0 ms
        samples = [1.0] * 97 + [5.5, 6.2, 7.1]
        report = guard.evaluate(samples)

        self.assertFalse(report.passed)
        self.assertEqual(report.sample_count, 100)
        self.assertEqual(report.overrun_count, 3)
        self.assertAlmostEqual(report.overrun_rate, 0.03, places=9)
        self.assertIn("3/100", report.reason)
        self.assertIn("deadline overruns", report.reason)
        self.assertGreaterEqual(len(report.reasons), 1)

    def test_20hz_budget_ceiling_violation_without_period_overrun(self) -> None:
        # 20 Hz control loop -> 50.0 ms period, tighter p99 ceiling of 40.0 ms
        budget = WCETBudget(
            control_period_ms=50.0,
            max_p99_ms=40.0,
            max_jitter_ms=30.0,
            max_overrun_rate=0.0,
        )
        guard = WCETGuard(budget)
        samples = [5.0] * 95 + [45.0] * 5  # No sample > 50 ms, but p99=45 ms & jitter=40 ms
        report = guard.evaluate(samples)

        self.assertFalse(report.passed)
        self.assertEqual(report.overrun_count, 0)
        self.assertAlmostEqual(report.overrun_rate, 0.0, places=9)
        self.assertIn("p99_ms", report.reason)
        self.assertIn("jitter_ms", report.reason)

    def test_empty_samples_fails_closed(self) -> None:
        guard = WCETGuard(WCETBudget(control_period_ms=50.0))
        report = guard.evaluate()
        self.assertFalse(report.passed)
        self.assertEqual(report.sample_count, 0)
        self.assertAlmostEqual(report.overrun_rate, 1.0, places=9)
        self.assertIn("no latency samples", report.reason)

    def test_invalid_inputs_rejected(self) -> None:
        with self.assertRaises(ValueError):
            WCETBudget(control_period_ms=0.0)
        with self.assertRaises(ValueError):
            WCETBudget(control_period_ms=50.0, max_overrun_rate=1.5)
        with self.assertRaises(ValueError):
            WCETBudget(control_period_ms=math.nan)

        guard = WCETGuard(WCETBudget(control_period_ms=50.0))
        with self.assertRaises(ValueError):
            guard.record_ms(-0.1)
        with self.assertRaises(ValueError):
            guard.record_ms(math.inf)
        with self.assertRaises(ValueError):
            guard.measure(lambda: None, iterations=0)


class TestWCETLiveMeasurementAndRegression(unittest.TestCase):
    """Verify real monotonic_ns() measurement and regression detection."""

    def test_live_measure_50_iterations_and_detect_simulated_regression(self) -> None:
        budget = WCETBudget(control_period_ms=50.0)
        guard = WCETGuard(budget)

        def fast_control_step() -> float:
            acc = 0.0
            for i in range(100):
                acc += i * 0.001
            return acc

        def regressed_control_step() -> float:
            # Deterministic real wall-clock delay (~1.2 ms) to simulate tail regression
            deadline = time.monotonic_ns() + 1_200_000
            acc = 0.0
            while time.monotonic_ns() < deadline:
                acc += 1.0
            return acc

        baseline_report = guard.measure(fast_control_step, iterations=50, warmup=5)
        self.assertIsInstance(baseline_report, WCETReport)
        self.assertEqual(baseline_report.sample_count, 50)
        self.assertGreaterEqual(baseline_report.min_ms, 0.0)
        self.assertGreaterEqual(baseline_report.p50_ms, 0.0)
        self.assertGreaterEqual(baseline_report.p99_ms, 0.0)
        self.assertGreaterEqual(baseline_report.max_ms, baseline_report.p99_ms)
        self.assertTrue(baseline_report.passed, baseline_report.reason)

        regressed_report = guard.measure(regressed_control_step, iterations=50, warmup=2)
        self.assertEqual(regressed_report.sample_count, 50)
        self.assertGreater(regressed_report.p50_ms, 1.0)
        self.assertTrue(regressed_report.passed, regressed_report.reason)

        reg = guard.check_regression(
            regressed_report,
            baseline_report,
            max_p99_ratio=1.25,
            max_p999_ratio=1.35,
            max_wcet_ratio=1.50,
        )
        self.assertIsInstance(reg, RegressionResult)
        self.assertFalse(reg.passed)
        self.assertGreater(reg.p99_ratio, 1.25)
        self.assertGreater(reg.max_ratio, 1.50)
        self.assertIn("p99 regressed", reg.reason)
        self.assertIn("max_ms regressed", reg.reason)

        payload = reg.to_dict()
        self.assertFalse(payload["passed"])
        self.assertIn("p99_ratio", payload)

    def test_regression_passes_when_within_tolerance(self) -> None:
        budget = WCETBudget(control_period_ms=50.0)
        guard = WCETGuard(budget)
        baseline = guard.evaluate([2.0] * 95 + [4.0] * 5)
        current = guard.evaluate([2.1] * 95 + [4.2] * 5)

        reg = check_regression(
            current,
            baseline,
            max_p95_ratio=1.20,
            max_p99_ratio=1.20,
            max_p999_ratio=1.20,
            max_wcet_ratio=1.20,
        )
        self.assertTrue(reg.passed)
        self.assertEqual(reg.reason, "ok")

    def test_regression_flags_overrun_rate_increase(self) -> None:
        budget = WCETBudget(control_period_ms=10.0, max_overrun_rate=0.05)
        guard = WCETGuard(budget)
        baseline = guard.evaluate([5.0] * 100)
        current = guard.evaluate([5.0] * 99 + [10.5])

        reg = check_regression(
            current,
            baseline,
            max_p99_ratio=10.0,
            max_p999_ratio=10.0,
            max_wcet_ratio=10.0,
            allow_overrun_increase=False,
        )
        self.assertFalse(reg.passed)
        self.assertIn("overrun_rate regressed", reg.reason)

    def test_start_stop_and_measure_once_and_to_dict(self) -> None:
        guard = WCETGuard(WCETBudget(control_period_ms=50.0))
        t0 = guard.start()
        _ = sum(range(200))
        dt_ms = guard.stop(t0)
        self.assertGreater(dt_ms, 0.0)

        value, once_ms = guard.measure_once(lambda: 42)
        self.assertEqual(value, 42)
        self.assertGreater(once_ms, 0.0)
        self.assertEqual(len(guard.samples_ms), 2)

        report = guard.evaluate()
        as_dict = report.to_dict()
        self.assertEqual(as_dict["sample_count"], 2)
        self.assertTrue(as_dict["passed"])
        self.assertEqual(as_dict["reason"], "ok")


if __name__ == "__main__":
    unittest.main()
