"""Unit tests for Stream 43 (sys-roofline-budgeter)."""

from __future__ import annotations

import math
import unittest

from gpai.systems.streams.roofline_budgeter import (
    HARDWARE_TARGETS,
    HardwareTarget,
    PolicyComputeProfile,
    RooflineAssessment,
    assess_roofline,
    get_hardware_target,
)


class TestRooflineMathAndClassification(unittest.TestCase):
    """Verify exact arithmetic intensity, ridge point, and bottleneck classification."""

    def setUp(self) -> None:
        # Synthetic target with clean integer ridge point:
        # peak = 10 TFLOP/s, bw = 100 GB/s -> ridge_point = 100.0 FLOPs/byte
        self.target = HardwareTarget(
            name="synthetic_edge",
            peak_flops_per_s=10.0e12,
            memory_bandwidth_bytes_per_s=100.0e9,
            memory_capacity_bytes=8_000_000_000,
            default_utilization_efficiency=0.5,
        )

    def test_memory_bound_classification_and_exact_metrics(self) -> None:
        # AI = 1e9 / 50e6 = 20.0 FLOPs/byte < ridge_point (100.0) -> memory_bound
        policy = PolicyComputeProfile(
            name="low_ai_mlp",
            flops=1.0e9,
            bytes_moved=50.0e6,
            memory_footprint_bytes=200_000_000,
        )
        res = assess_roofline(self.target, policy, period_ms=5.0, utilization_efficiency=0.5)

        self.assertIsInstance(res, RooflineAssessment)
        self.assertAlmostEqual(res.arithmetic_intensity, 20.0, places=9)
        self.assertAlmostEqual(res.ridge_point, 100.0, places=9)
        self.assertEqual(res.bottleneck, "memory_bound")
        # Attainable = bw * AI = 100e9 * 20 = 2.0e12 FLOP/s
        self.assertAlmostEqual(res.attainable_flops_per_s, 2.0e12, places=3)
        # t_compute = 1e9 / 10e12 * 1000 = 0.1 ms; t_memory = 50e6 / 100e9 * 1000 = 0.5 ms
        self.assertAlmostEqual(res.compute_latency_ms, 0.1, places=9)
        self.assertAlmostEqual(res.memory_latency_ms, 0.5, places=9)
        self.assertAlmostEqual(res.min_latency_ms, 0.5, places=9)
        # Conservative budgeted latency = 0.5 / 0.5 = 1.0 ms
        self.assertAlmostEqual(res.budgeted_latency_ms, 1.0, places=9)
        self.assertAlmostEqual(res.latency_margin_ms, 4.0, places=9)
        self.assertTrue(res.feasible)
        self.assertEqual(res.violations, ())

    def test_compute_bound_classification_and_exact_metrics(self) -> None:
        # AI = 20e9 / 50e6 = 400.0 FLOPs/byte >= ridge_point (100.0) -> compute_bound
        policy = PolicyComputeProfile(
            name="high_ai_conv",
            flops=20.0e9,
            bytes_moved=50.0e6,
            memory_footprint_bytes=400_000_000,
        )
        res = assess_roofline(self.target, policy, period_ms=5.0, utilization_efficiency=0.5)

        self.assertAlmostEqual(res.arithmetic_intensity, 400.0, places=9)
        self.assertAlmostEqual(res.ridge_point, 100.0, places=9)
        self.assertEqual(res.bottleneck, "compute_bound")
        # Attainable saturates at peak_flops_per_s = 10.0e12 FLOP/s
        self.assertAlmostEqual(res.attainable_flops_per_s, 10.0e12, places=3)
        # t_compute = 20e9 / 10e12 * 1000 = 2.0 ms; t_memory = 0.5 ms
        self.assertAlmostEqual(res.compute_latency_ms, 2.0, places=9)
        self.assertAlmostEqual(res.memory_latency_ms, 0.5, places=9)
        self.assertAlmostEqual(res.min_latency_ms, 2.0, places=9)
        # Conservative budgeted latency = 2.0 / 0.5 = 4.0 ms <= 5.0 ms
        self.assertAlmostEqual(res.budgeted_latency_ms, 4.0, places=9)
        self.assertAlmostEqual(res.latency_margin_ms, 1.0, places=9)
        self.assertTrue(res.feasible)
        self.assertEqual(res.violations, ())

    def test_exact_ridge_point_is_compute_bound_and_balanced(self) -> None:
        # AI = 10e9 / 100e6 = 100.0 == ridge_point -> compute_bound, t_compute == t_memory
        policy = PolicyComputeProfile(
            name="ridge_balanced",
            flops=10.0e9,
            bytes_moved=100.0e6,
            memory_footprint_bytes=100_000_000,
        )
        res = assess_roofline(self.target, policy, period_ms=5.0, utilization_efficiency=0.8)

        self.assertAlmostEqual(res.arithmetic_intensity, res.ridge_point, places=9)
        self.assertEqual(res.bottleneck, "compute_bound")
        self.assertAlmostEqual(res.compute_latency_ms, res.memory_latency_ms, places=9)
        self.assertAlmostEqual(res.min_latency_ms, 1.0, places=9)
        self.assertAlmostEqual(res.budgeted_latency_ms, 1.25, places=9)
        self.assertTrue(res.feasible)


class TestEdgeHardwarePresetsAndFeasibility(unittest.TestCase):
    """Verify built-in hardware presets and pass/fail feasibility gating."""

    def test_all_required_presets_present_and_valid(self) -> None:
        expected = {
            "jetson_orin_nano",
            "jetson_orin_agx",
            "industrial_ipc_cpu",
            "rtx_4090",
        }
        self.assertEqual(set(HARDWARE_TARGETS.keys()), expected)
        for name in expected:
            target = get_hardware_target(name)
            self.assertEqual(target.name, name)
            self.assertGreater(target.peak_flops_per_s, 0.0)
            self.assertGreater(target.memory_bandwidth_bytes_per_s, 0.0)
            self.assertGreater(target.memory_capacity_bytes, 0)
            self.assertGreater(target.ridge_point, 0.0)

    def test_lightweight_policy_passes_on_jetson_orin_nano_at_200hz(self) -> None:
        # 200 Hz control loop -> period_ms = 5.0 ms
        # Lightweight state/vision control policy: 2 GFLOPs, 20 MB traffic, 250 MB resident
        lightweight_policy = PolicyComputeProfile(
            name="locomotion_mlp_200hz",
            flops=2.0e9,
            bytes_moved=20.0e6,
            memory_footprint_bytes=250_000_000,
        )
        res = assess_roofline("jetson_orin_nano", lightweight_policy, period_ms=5.0)

        self.assertEqual(res.target_name, "jetson_orin_nano")
        self.assertEqual(res.policy_name, "locomotion_mlp_200hz")
        self.assertTrue(res.feasible)
        self.assertEqual(res.violations, ())
        self.assertLess(res.budgeted_latency_ms, 5.0)
        self.assertGreater(res.latency_margin_ms, 0.0)
        self.assertLess(res.memory_utilization, 0.1)

    def test_oversized_model_fails_both_latency_and_memory_with_explicit_reasons(self) -> None:
        # Oversized 7B FP16 VLA policy on Jetson Orin Nano (8 GB, 68 GB/s) at 200 Hz (5 ms)
        oversized_vla = PolicyComputeProfile(
            name="oversized_vla_7b",
            flops=140.0e9,
            bytes_moved=14.0e9,
            memory_footprint_bytes=16_000_000_000,
        )
        res = assess_roofline("jetson_orin_nano", oversized_vla, period_ms=5.0)

        self.assertFalse(res.feasible)
        self.assertEqual(res.bottleneck, "memory_bound")
        self.assertGreater(res.budgeted_latency_ms, 5.0)
        self.assertLess(res.latency_margin_ms, 0.0)
        self.assertGreater(res.memory_utilization, 1.0)
        self.assertEqual(len(res.violations), 2)
        self.assertTrue(
            any("latency_deadline_exceeded" in v for v in res.violations),
            f"Expected explicit latency violation, got {res.violations}",
        )
        self.assertTrue(
            any("memory_capacity_exceeded" in v for v in res.violations),
            f"Expected explicit memory violation, got {res.violations}",
        )

    def test_latency_only_violation_rejected(self) -> None:
        # Fits in CPU RAM (32 GB) but exceeds 5 ms deadline on industrial_ipc_cpu (1 TFLOP/s)
        heavy_compute_policy = PolicyComputeProfile(
            name="dense_transformer_ipc",
            flops=20.0e9,
            bytes_moved=100.0e6,
            memory_footprint_bytes=2_000_000_000,
        )
        res = assess_roofline("industrial_ipc_cpu", heavy_compute_policy, period_ms=5.0)

        self.assertFalse(res.feasible)
        self.assertEqual(res.bottleneck, "compute_bound")
        self.assertEqual(len(res.violations), 1)
        self.assertIn("latency_deadline_exceeded", res.violations[0])

    def test_memory_only_violation_rejected(self) -> None:
        # Fast on RTX 4090 (tiny active MoE compute/traffic), but resident weights exceed 24 GB VRAM
        sparse_moe_policy = PolicyComputeProfile(
            name="huge_resident_moe",
            flops=10.0e9,
            bytes_moved=100.0e6,
            memory_footprint_bytes=32_000_000_000,
        )
        res = assess_roofline("rtx_4090", sparse_moe_policy, period_ms=5.0)

        self.assertFalse(res.feasible)
        self.assertLess(res.budgeted_latency_ms, 5.0)
        self.assertEqual(len(res.violations), 1)
        self.assertIn("memory_capacity_exceeded", res.violations[0])

    def test_max_memory_fraction_budget_enforced(self) -> None:
        # Uses 5 GB on 8 GB Jetson Orin Nano -> passes at 1.0, fails at 0.5 headroom cap
        policy = PolicyComputeProfile(
            name="mid_size_policy",
            flops=1.0e9,
            bytes_moved=10.0e6,
            memory_footprint_bytes=5_000_000_000,
        )
        res_full = assess_roofline("jetson_orin_nano", policy, period_ms=5.0)
        self.assertTrue(res_full.feasible)

        res_capped = assess_roofline(
            "jetson_orin_nano",
            policy,
            period_ms=5.0,
            max_memory_fraction=0.5,
        )
        self.assertFalse(res_capped.feasible)
        self.assertEqual(len(res_capped.violations), 1)
        self.assertIn("memory_capacity_exceeded", res_capped.violations[0])


class TestRooflineValidation(unittest.TestCase):
    """Verify invalid parameters and unknown targets raise clean errors."""

    def test_unknown_hardware_preset_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            get_hardware_target("unknown_soc")

        policy = PolicyComputeProfile("p", 1e9, 1e6, 1_000_000)
        with self.assertRaises(ValueError):
            assess_roofline("unknown_soc", policy, period_ms=5.0)

    def test_invalid_numeric_inputs_rejected(self) -> None:
        with self.assertRaises(ValueError):
            HardwareTarget("bad", 0.0, 1e9, 1000)
        with self.assertRaises(ValueError):
            HardwareTarget("bad", 1e12, -1.0, 1000)
        with self.assertRaises(ValueError):
            HardwareTarget("bad", 1e12, 1e9, 0)
        with self.assertRaises(ValueError):
            HardwareTarget("bad", 1e12, 1e9, 1000, default_utilization_efficiency=1.5)
        with self.assertRaises(ValueError):
            PolicyComputeProfile("bad", math.nan, 1e6, 1000)
        with self.assertRaises(ValueError):
            PolicyComputeProfile("bad", 1e9, math.inf, 1000)
        with self.assertRaises(ValueError):
            PolicyComputeProfile("bad", 1e9, 1e6, True)  # type: ignore[arg-type]

        policy = PolicyComputeProfile("ok", 1e9, 1e6, 1_000_000)
        with self.assertRaises(ValueError):
            assess_roofline("jetson_orin_nano", policy, period_ms=0.0)
        with self.assertRaises(ValueError):
            assess_roofline("jetson_orin_nano", policy, period_ms=5.0, utilization_efficiency=0.0)
        with self.assertRaises(ValueError):
            assess_roofline("jetson_orin_nano", policy, period_ms=5.0, max_memory_fraction=1.1)


if __name__ == "__main__":
    unittest.main()
