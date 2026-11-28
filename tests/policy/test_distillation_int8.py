"""Unit tests for Wave 6 Stream 06: Policy distillation & symmetric INT8 PTQ."""

from __future__ import annotations

import math
import random
import unittest

from gpai.policy.streams.distillation_int8 import (
    INT8_QMAX,
    INT8_QMIN,
    DistillationConfig,
    QuantizationReport,
    QuantizedLinearLayer,
    QuantizedPolicy,
    dequantize_int8,
    distill_and_quantize_policy,
    evaluate_accuracy_drop_gate,
    quantize_int8,
)


def _sample_observations(n: int, dim: int, seed: int) -> list[tuple[float, ...]]:
    rng = random.Random(seed)
    return [tuple(rng.uniform(-1.5, 1.5) for _ in range(dim)) for _ in range(n)]


class TestSymmetricInt8Quantization(unittest.TestCase):
    """(1) Symmetric INT8 quantization/dequantization accuracy and bit-bounds."""

    def test_roundtrip_accuracy_and_bounds(self) -> None:
        rng = random.Random(7)
        values = [rng.uniform(-3.7, 3.7) for _ in range(256)]
        q_vals, scale = quantize_int8(values)

        self.assertEqual(len(q_vals), len(values))
        self.assertGreater(scale, 0.0)
        for q in q_vals:
            self.assertIsInstance(q, int)
            self.assertGreaterEqual(q, INT8_QMIN)
            self.assertLessEqual(q, INT8_QMAX)
            self.assertGreaterEqual(q, -127)
            self.assertLessEqual(q, 127)

        reconstructed = dequantize_int8(q_vals, scale)
        max_err = max(abs(orig - rec) for orig, rec in zip(values, reconstructed))
        # Symmetric uniform quantization error is strictly bounded by scale / 2.
        self.assertLessEqual(max_err, 0.5 * scale + 1e-12)

    def test_symmetry_and_zero_preservation(self) -> None:
        values = [-2.5, -1.25, 0.0, 1.25, 2.5]
        q_vals, scale = quantize_int8(values)
        self.assertEqual(q_vals[0], -127)
        self.assertEqual(q_vals[4], 127)
        self.assertEqual(q_vals[1], -q_vals[3])
        self.assertEqual(q_vals[2], 0)

        rec = dequantize_int8(q_vals, scale)
        self.assertEqual(rec[2], 0.0)
        self.assertAlmostEqual(rec[0], -2.5, places=12)
        self.assertAlmostEqual(rec[4], 2.5, places=12)

    def test_all_zero_and_empty_tensors(self) -> None:
        q_zeros, scale_zeros = quantize_int8([0.0, 0.0, 0.0])
        self.assertEqual(q_zeros, (0, 0, 0))
        self.assertEqual(scale_zeros, 1.0)
        self.assertEqual(dequantize_int8(q_zeros, scale_zeros), (0.0, 0.0, 0.0))

        q_empty, scale_empty = quantize_int8([])
        self.assertEqual(q_empty, ())
        self.assertEqual(scale_empty, 1.0)

    def test_out_of_bounds_and_invalid_inputs_rejected(self) -> None:
        with self.assertRaises(ValueError):
            dequantize_int8([-128], 0.1)
        with self.assertRaises(ValueError):
            dequantize_int8([128], 0.1)
        with self.assertRaises(ValueError):
            dequantize_int8([0], 0.0)
        with self.assertRaises(ValueError):
            dequantize_int8([0], -0.5)
        with self.assertRaises(ValueError):
            quantize_int8([1.0, float("nan")])
        with self.assertRaises(ValueError):
            quantize_int8([1.0, float("inf")])

    def test_quantized_linear_layer_matches_float(self) -> None:
        weights = ((1.6, -1.8, 0.45), (-0.75, 1.15, 0.9))
        bias = (0.12, -0.34)
        q_layer = QuantizedLinearLayer.from_float(weights, bias)

        for row in q_layer.q_weights:
            for q in row:
                self.assertGreaterEqual(q, -127)
                self.assertLessEqual(q, 127)
        for qb in q_layer.q_bias:
            self.assertGreaterEqual(qb, -127)
            self.assertLessEqual(qb, 127)

        x = (0.8, -0.4, 1.1)
        expected = tuple(
            sum(w * xi for w, xi in zip(row, x)) + b for row, b in zip(weights, bias)
        )
        actual = q_layer.forward(x)
        for e_val, a_val in zip(expected, actual):
            self.assertLess(abs(e_val - a_val), 0.03)


class TestDistillationAndAccuracyGatePass(unittest.TestCase):
    """(2) Distilled INT8 student policy matches teacher within <= 2% RMSE."""

    def test_linear_lqr_teacher_distills_and_passes_gate(self) -> None:
        def lqr_teacher(obs: tuple[float, ...]) -> tuple[float, ...]:
            pos_err, vel, integral_err = obs
            u1 = 1.6 * pos_err - 1.8 * vel + 0.25 * integral_err + 0.1
            u2 = -0.5 * pos_err + 0.9 * vel - 0.15
            return (u1, u2)

        train_obs = _sample_observations(120, 3, seed=101)
        eval_obs = _sample_observations(60, 3, seed=202)
        config = DistillationConfig(hidden_dim=None, l2_reg=1e-6, max_drop_pct=2.0)

        report = distill_and_quantize_policy(
            train_obs,
            lqr_teacher,
            config,
            eval_observations=eval_obs,
        )

        self.assertIsInstance(report, QuantizationReport)
        self.assertTrue(report.gate_passed, msg=report.failure_reason)
        self.assertLessEqual(report.rmse_degradation_pct, 2.0)
        self.assertEqual(report.num_layers, 1)
        self.assertEqual(report.num_samples, len(eval_obs))
        self.assertEqual(report.failure_reason, "")
        self.assertGreater(report.compression_ratio, 1.0)
        for layer in report.layers:
            for row in layer.q_weights:
                for q in row:
                    self.assertTrue(-127 <= q <= 127)
            for qb in layer.q_bias:
                self.assertTrue(-127 <= qb <= 127)

    def test_nonlinear_teacher_2layer_mlp_distills_and_passes_gate(self) -> None:
        def nonlinear_teacher(obs: tuple[float, ...]) -> tuple[float, ...]:
            pos_err, vel = obs
            # Smooth saturating feedback control law
            accel = 2.0 * math.tanh(0.9 * pos_err - 0.7 * vel) + 0.2 * pos_err
            return (accel,)

        train_obs = _sample_observations(140, 2, seed=303)
        eval_obs = _sample_observations(60, 2, seed=404)
        config = DistillationConfig(
            hidden_dim=12,
            activation="tanh",
            learning_rate=0.05,
            epochs=350,
            l2_reg=1e-5,
            max_drop_pct=2.0,
            seed=42,
        )

        report = distill_and_quantize_policy(
            train_obs,
            nonlinear_teacher,
            config,
            eval_observations=eval_obs,
        )

        self.assertTrue(report.gate_passed, msg=report.failure_reason)
        self.assertLessEqual(report.rmse_degradation_pct, 2.0)
        self.assertEqual(report.num_layers, 2)
        self.assertEqual(report.failure_reason, "")

        # Deterministic repeatability with the same seed.
        report_repeat = distill_and_quantize_policy(
            train_obs,
            nonlinear_teacher,
            config,
            eval_observations=eval_obs,
        )
        self.assertEqual(report.layers, report_repeat.layers)
        self.assertAlmostEqual(
            report.rmse_degradation_pct,
            report_repeat.rmse_degradation_pct,
            places=12,
        )


class TestCorruptedQuantizedWeightsFailGate(unittest.TestCase):
    """(3) Artificially degraded/corrupted quantized weights fail the gate cleanly."""

    def _baseline_report(self) -> tuple[list[tuple[float, ...]], list[tuple[float, ...]], QuantizationReport]:
        def teacher(obs: tuple[float, ...]) -> tuple[float, ...]:
            return (1.6 * obs[0] - 1.8 * obs[1] + 0.3 * obs[2],)

        obs = _sample_observations(80, 3, seed=555)
        actions = [teacher(x) for x in obs]
        report = distill_and_quantize_policy(
            obs, actions, DistillationConfig(hidden_dim=None, max_drop_pct=2.0)
        )
        self.assertTrue(report.gate_passed)
        return obs, actions, report

    def test_sign_flipped_quantized_weights_fail_gate(self) -> None:
        obs, actions, report = self._baseline_report()
        good_layer = report.layers[0]
        corrupted_weights = tuple(
            tuple(-q for q in row) for row in good_layer.q_weights
        )
        corrupted_layer = QuantizedLinearLayer(
            in_features=good_layer.in_features,
            out_features=good_layer.out_features,
            q_weights=corrupted_weights,
            weight_scale=good_layer.weight_scale,
            q_bias=good_layer.q_bias,
            bias_scale=good_layer.bias_scale,
        )
        corrupted_policy = QuantizedPolicy(layers=(corrupted_layer,))
        failed_report = evaluate_accuracy_drop_gate(
            obs,
            actions,
            corrupted_policy,
            float_policy=report.float_policy,
            max_drop_pct=2.0,
        )

        self.assertFalse(failed_report.gate_passed)
        self.assertGreater(failed_report.rmse_degradation_pct, 2.0)
        self.assertIn("exceeds", failed_report.failure_reason)

    def test_corrupted_weight_scale_fails_gate(self) -> None:
        obs, actions, report = self._baseline_report()
        good_layer = report.layers[0]
        corrupted_layer = QuantizedLinearLayer(
            in_features=good_layer.in_features,
            out_features=good_layer.out_features,
            q_weights=good_layer.q_weights,
            weight_scale=good_layer.weight_scale * 1.5,
            q_bias=good_layer.q_bias,
            bias_scale=good_layer.bias_scale,
        )
        corrupted_policy = QuantizedPolicy(layers=(corrupted_layer,))
        failed_report = evaluate_accuracy_drop_gate(
            obs,
            actions,
            corrupted_policy,
            float_policy=report.float_policy,
            max_drop_pct=2.0,
        )

        self.assertFalse(failed_report.gate_passed)
        self.assertGreater(failed_report.rmse_degradation_pct, 2.0)
        self.assertNotEqual(failed_report.failure_reason, "")

    def test_zeroed_quantized_weights_fail_gate(self) -> None:
        obs, actions, report = self._baseline_report()
        good_layer = report.layers[0]
        zero_weights = tuple(
            tuple(0 for _ in row) for row in good_layer.q_weights
        )
        zero_layer = QuantizedLinearLayer(
            in_features=good_layer.in_features,
            out_features=good_layer.out_features,
            q_weights=zero_weights,
            weight_scale=good_layer.weight_scale,
            q_bias=tuple(0 for _ in good_layer.q_bias),
            bias_scale=good_layer.bias_scale,
        )
        failed_report = evaluate_accuracy_drop_gate(
            obs,
            actions,
            QuantizedPolicy(layers=(zero_layer,)),
            float_policy=report.float_policy,
            max_drop_pct=2.0,
        )

        self.assertFalse(failed_report.gate_passed)
        self.assertAlmostEqual(failed_report.rmse_degradation_pct, 100.0, places=4)

    def test_underfit_linear_student_on_nonlinear_teacher_fails_gate(self) -> None:
        def quadratic_teacher(obs: tuple[float, ...]) -> tuple[float, ...]:
            return (obs[0] * obs[0] - obs[1] * obs[1],)

        obs = _sample_observations(100, 2, seed=777)
        report = distill_and_quantize_policy(
            obs,
            quadratic_teacher,
            DistillationConfig(hidden_dim=None, max_drop_pct=2.0),
        )
        self.assertFalse(report.gate_passed)
        self.assertGreater(report.rmse_degradation_pct, 2.0)
        self.assertIn("exceeds", report.failure_reason)


if __name__ == "__main__":
    unittest.main()
