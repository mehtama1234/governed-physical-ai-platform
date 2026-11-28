"""Tests for Native C99 Real-Time Hot-Path Core & Bit-Exact Parity (ADR-005)."""

from __future__ import annotations

import random
import unittest

from gpai.systems.native_rt import (
    GPAI_RT_FALLBACK_BOUNDS,
    GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_FALLBACK_NON_FINITE,
    GPAI_RT_FALLBACK_RATE,
    GPAI_RT_FALLBACK_STALE,
    NativeRTBridge,
    RTConfig,
    RTStepInput,
)


class TestNativeRTCore(unittest.TestCase):
    def test_bit_exact_parity_between_c99_and_python_fallback(self) -> None:
        native = NativeRTBridge()
        py = NativeRTBridge(force_python=True)
        self.assertTrue(native.native_loaded, "Expected native/gpai_rt_core/libgpai_rt.so to be compiled")

        cfg = RTConfig()
        rng = random.Random(2026)

        edge_cases = [
            RTStepInput(0.0, 0.0, 0.5, 0.0, 1000.0, 1010.0, True),
            RTStepInput(float("nan"), 0.0, 0.5, 0.0, 1000.0, 1010.0, False),
            RTStepInput(0.0, 0.0, float("inf"), 0.0, 1000.0, 1010.0, False),
            RTStepInput(0.0, 0.0, 0.5, 0.0, 1000.0, 1500.0, False),  # stale
            RTStepInput(0.0, 0.0, 0.5, 0.0, 1010.0, 1000.0, False),  # future
            RTStepInput(0.0, 0.0, 5.0, 0.0, 1000.0, 1010.0, False),  # bounds
            RTStepInput(0.0, 0.0, 1.5, 0.0, 1000.0, 1010.0, False),  # rate
            RTStepInput(1.45, 1.8, 0.2, 0.0, 1000.0, 1010.0, False),  # invariant-set high
            RTStepInput(-1.45, -1.8, -0.2, 0.0, 1000.0, 1010.0, False),  # invariant-set low
        ]
        expected_codes = [
            GPAI_RT_FALLBACK_ESTOP,
            GPAI_RT_FALLBACK_NON_FINITE,
            GPAI_RT_FALLBACK_NON_FINITE,
            GPAI_RT_FALLBACK_STALE,
            GPAI_RT_FALLBACK_STALE,
            GPAI_RT_FALLBACK_BOUNDS,
            GPAI_RT_FALLBACK_RATE,
        ]
        for idx, case in enumerate(edge_cases):
            c_res = native.filter_step(cfg, case)
            p_res = py.filter_step(cfg, case)
            self.assertEqual(c_res, p_res, f"Mismatch on edge case {idx}: {c_res} != {p_res}")
            if idx < len(expected_codes):
                self.assertEqual(c_res.status_code, expected_codes[idx])

        for _ in range(1000):
            prev_u = rng.uniform(-1.5, 1.5)
            inp = RTStepInput(
                position=rng.uniform(-1.6, 1.6),
                velocity=rng.uniform(-2.2, 2.2),
                proposed_action=prev_u + rng.uniform(-1.0, 1.0),
                prev_action=prev_u,
                obs_time_ms=1000.0,
                now_ms=1000.0 + rng.uniform(-5.0, 120.0),
                estop_tripped=rng.random() < 0.05,
            )
            self.assertEqual(native.filter_step(cfg, inp), py.filter_step(cfg, inp))

    def test_100k_tick_native_benchmark_meets_sub_100us_p99_slo(self) -> None:
        native = NativeRTBridge()
        self.assertTrue(native.native_loaded)
        report = native.benchmark(RTConfig(), ticks=100_000, slo_p99_us=100.0)
        self.assertEqual(report.backend, "c99-native")
        self.assertEqual(report.ticks, 100_000)
        self.assertEqual(report.fail_closed_count, 100)
        self.assertTrue(report.slo_passed, f"p99 exceeded 100us SLO: {report}")
        self.assertLess(report.p99_us, 100.0)


if __name__ == "__main__":
    unittest.main()
