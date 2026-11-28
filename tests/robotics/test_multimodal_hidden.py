"""Unit tests for Stream 37 (robo-multimodal-hidden): Calibrated audio-visual fusion."""

from __future__ import annotations

import math
import unittest

from gpai.robotics.streams.multimodal_hidden import (
    SCHEMA_VERSION,
    CalibrationMetrics,
    FusionDecision,
    ModalityPrediction,
    MultimodalHiddenObjectFusion,
    compute_ece,
    compute_fusion_digest,
    jensen_shannon_divergence,
    temperature_scaled_softmax,
)


class TestTemperatureScalingAndJS(unittest.TestCase):
    """Tests for numerical primitives: temperature-scaled softmax and JS divergence."""

    def test_temperature_scaling_softens_and_sharpens(self) -> None:
        log_probs = {"ceramic_mug": -0.1, "metal_can": -2.5, "plastic_bottle": -3.0}
        base = temperature_scaled_softmax(log_probs, temperature=1.0)
        soft = temperature_scaled_softmax(log_probs, temperature=2.5)
        sharp = temperature_scaled_softmax(log_probs, temperature=0.5)

        self.assertAlmostEqual(sum(base.values()), 1.0, places=12)
        self.assertAlmostEqual(sum(soft.values()), 1.0, places=12)
        self.assertAlmostEqual(sum(sharp.values()), 1.0, places=12)
        self.assertLess(soft["ceramic_mug"], base["ceramic_mug"])
        self.assertGreater(sharp["ceramic_mug"], base["ceramic_mug"])

    def test_softmax_numerical_stability_extreme_log_probs(self) -> None:
        log_probs = {"a": -1000.0, "b": -1000.0, "c": -1005.0}
        probs = temperature_scaled_softmax(log_probs, temperature=1.0)
        self.assertAlmostEqual(sum(probs.values()), 1.0, places=12)
        self.assertAlmostEqual(probs["a"], probs["b"], places=12)
        self.assertGreater(probs["a"], probs["c"])

    def test_js_divergence_bounds_and_symmetry(self) -> None:
        p = {"a": 0.9, "b": 0.05, "c": 0.05}
        q = {"a": 0.05, "b": 0.9, "c": 0.05}
        self.assertAlmostEqual(jensen_shannon_divergence(p, p), 0.0, places=12)
        js_pq = jensen_shannon_divergence(p, q)
        js_qp = jensen_shannon_divergence(q, p)
        self.assertAlmostEqual(js_pq, js_qp, places=12)
        expected_js = 0.9 * math.log2(0.9 / 0.475) + 0.05 * math.log2(0.05 / 0.475)
        self.assertAlmostEqual(js_pq, expected_js, places=12)
        self.assertGreater(js_pq, 0.65)
        self.assertLessEqual(js_pq, 1.0)

        # Disjoint one-hot distributions have exact base-2 JS divergence == 1.0.
        one_a = {"a": 1.0, "b": 0.0}
        one_b = {"a": 0.0, "b": 1.0}
        self.assertAlmostEqual(jensen_shannon_divergence(one_a, one_b), 1.0, places=12)


class TestComputeECE(unittest.TestCase):
    """Exact ECE calculation tests catching miscalibrated overconfident predictions."""

    def test_perfectly_calibrated_predictions_have_zero_ece(self) -> None:
        # Bin [0.8, 0.9): 5 samples at 0.80 with 4/5 = 0.80 accuracy -> gap = 0.0
        # Bin [0.2, 0.3): 5 samples at 0.20 with 1/5 = 0.20 accuracy -> gap = 0.0
        confidences = [0.8] * 5 + [0.2] * 5
        correct = [True, True, True, True, False] + [True, False, False, False, False]

        metrics = compute_ece(confidences, correct, num_bins=10)
        self.assertIsInstance(metrics, CalibrationMetrics)
        self.assertAlmostEqual(metrics.ece, 0.0, places=12)
        self.assertAlmostEqual(metrics.mce, 0.0, places=12)
        self.assertEqual(metrics.num_samples, 10)
        self.assertAlmostEqual(metrics.accuracy, 0.5, places=12)
        self.assertAlmostEqual(metrics.avg_confidence, 0.5, places=12)

    def test_overconfident_miscalibrated_predictions_exact_ece(self) -> None:
        # 10 samples all predicting confidence=0.95, but only 5 are correct (acc=0.50).
        # Single non-empty bin -> exact ECE = |0.50 - 0.95| = 0.45.
        confidences = [0.95] * 10
        correct = [1, 1, 1, 1, 1, 0, 0, 0, 0, 0]

        metrics = compute_ece(confidences, correct, num_bins=10)
        self.assertAlmostEqual(metrics.ece, 0.45, places=12)
        self.assertAlmostEqual(metrics.mce, 0.45, places=12)
        self.assertEqual(metrics.bin_counts[9], 10)
        self.assertAlmostEqual(metrics.bin_accuracies[9], 0.50, places=12)
        self.assertAlmostEqual(metrics.bin_confidences[9], 0.95, places=12)

    def test_multi_bin_exact_weighted_ece(self) -> None:
        # Bin 9 ([0.9, 1.0]): 4 samples at 0.95, 2 correct -> acc=0.50, gap=0.45, weight=4/10
        # Bin 7 ([0.7, 0.8)): 6 samples at 0.75, 5 correct -> acc=5/6, gap=|5/6 - 0.75|=1/12, weight=6/10
        # Exact ECE = 0.4 * 0.45 + 0.6 * (1/12) = 0.18 + 0.05 = 0.23
        confidences = [0.95] * 4 + [0.75] * 6
        correct = [True, True, False, False] + [True, True, True, True, True, False]

        metrics = compute_ece(confidences, correct, num_bins=10)
        self.assertAlmostEqual(metrics.ece, 0.23, places=12)
        self.assertAlmostEqual(metrics.mce, 0.45, places=12)
        self.assertEqual(sum(metrics.bin_counts), 10)

    def test_compute_ece_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            compute_ece([], [], num_bins=10)
        with self.assertRaises(ValueError):
            compute_ece([0.5, 0.6], [True], num_bins=10)
        with self.assertRaises(ValueError):
            compute_ece([0.5], [True], num_bins=0)
        with self.assertRaises(ValueError):
            compute_ece([1.05], [True], num_bins=10)
        with self.assertRaises(ValueError):
            compute_ece([float("nan")], [True], num_bins=10)


class TestMultimodalHiddenObjectFusion(unittest.TestCase):
    """End-to-end tests for calibrated audio-visual hidden-object fusion and fail-closed gates."""

    def test_vision_occluded_uniform_plus_strong_acoustic_resolves_hidden_object(self) -> None:
        classes = ("ceramic_mug", "metal_can", "glass_jar", "wood_block")
        uniform_log_p = math.log(1.0 / len(classes))
        visual = ModalityPrediction(
            modality="visual",
            log_probs={c: uniform_log_p for c in classes},
        )
        acoustic = ModalityPrediction(
            modality="acoustic",
            log_probs={
                "ceramic_mug": -4.2,
                "metal_can": -0.05,
                "glass_jar": -4.0,
                "wood_block": -4.5,
            },
        )

        fusion = MultimodalHiddenObjectFusion(
            min_confidence=0.75,
            max_js_divergence=0.65,
            max_ece=0.10,
        )
        decision = fusion.fuse(visual, acoustic)

        self.assertIsInstance(decision, FusionDecision)
        self.assertFalse(decision.abstained)
        self.assertEqual(decision.abstention_reasons, ())
        self.assertEqual(decision.predicted_class, "metal_can")
        self.assertGreater(decision.confidence, 0.90)
        self.assertLess(decision.js_divergence, 0.65)

        # Under uniform visual occlusion, Bayesian log-linear pooling equals acoustic posterior.
        for cls in classes:
            self.assertAlmostEqual(decision.fused_probs[cls], decision.acoustic_probs[cls], places=12)

    def test_strong_cross_modal_conflict_abstains_fail_closed(self) -> None:
        # Vision strongly predicts ceramic_mug; acoustic strongly predicts metal_can.
        visual = ModalityPrediction(
            modality="visual",
            log_probs={"ceramic_mug": -0.05, "metal_can": -4.5, "glass_jar": -4.5, "wood_block": -4.5},
        )
        acoustic = ModalityPrediction(
            modality="acoustic",
            log_probs={"ceramic_mug": -4.5, "metal_can": -0.05, "glass_jar": -4.5, "wood_block": -4.5},
        )

        fusion = MultimodalHiddenObjectFusion(min_confidence=0.70, max_js_divergence=0.65)
        decision = fusion.fuse(visual, acoustic)

        self.assertTrue(decision.abstained)
        self.assertIsNone(decision.predicted_class)
        self.assertIn("cross_modal_conflict", decision.abstention_reasons)
        self.assertIn("low_confidence", decision.abstention_reasons)
        self.assertGreater(decision.js_divergence, 0.65)

    def test_cross_modal_conflict_abstains_even_when_weighted_confidence_is_high(self) -> None:
        # Even if acoustic has 3x weight so fused confidence >= min_confidence,
        # strong cross-modal JS divergence MUST still trigger fail-closed abstention.
        visual = ModalityPrediction(
            modality="visual",
            log_probs={"ceramic_mug": -0.05, "metal_can": -4.5, "glass_jar": -4.5, "wood_block": -4.5},
            weight=0.5,
        )
        acoustic = ModalityPrediction(
            modality="acoustic",
            log_probs={"ceramic_mug": -4.5, "metal_can": -0.05, "glass_jar": -4.5, "wood_block": -4.5},
            weight=2.0,
        )

        fusion = MultimodalHiddenObjectFusion(min_confidence=0.70, max_js_divergence=0.65)
        decision = fusion.fuse(visual, acoustic)

        self.assertGreaterEqual(decision.confidence, 0.70)
        self.assertTrue(decision.abstained)
        self.assertIsNone(decision.predicted_class)
        self.assertEqual(decision.abstention_reasons, ("cross_modal_conflict",))

    def test_low_confidence_without_conflict_abstains_safely(self) -> None:
        # Both modalities agree closely (JS ~ 0), but neither is confident enough.
        log_probs = {"ceramic_mug": -1.1, "metal_can": -1.3, "glass_jar": -1.5, "wood_block": -1.6}
        visual = ModalityPrediction(modality="visual", log_probs=log_probs)
        acoustic = ModalityPrediction(modality="acoustic", log_probs=log_probs)

        fusion = MultimodalHiddenObjectFusion(min_confidence=0.70, max_js_divergence=0.65)
        decision = fusion.fuse(visual, acoustic)

        self.assertAlmostEqual(decision.js_divergence, 0.0, places=12)
        self.assertLess(decision.confidence, 0.70)
        self.assertTrue(decision.abstained)
        self.assertIsNone(decision.predicted_class)
        self.assertEqual(decision.abstention_reasons, ("low_confidence",))

    def test_miscalibrated_ece_forces_fail_closed_abstention(self) -> None:
        # Both modalities strongly agree on ceramic_mug, but calibration ECE is 0.45 > max_ece (0.10).
        agree_log_probs = {"ceramic_mug": -0.05, "metal_can": -4.0, "glass_jar": -4.0}
        visual = ModalityPrediction(modality="visual", log_probs=agree_log_probs)
        acoustic = ModalityPrediction(modality="acoustic", log_probs=agree_log_probs)

        fusion = MultimodalHiddenObjectFusion(min_confidence=0.70, max_js_divergence=0.65, max_ece=0.10)
        metrics = fusion.update_calibration(
            confidences=[0.95] * 10,
            correct=[True] * 5 + [False] * 5,
            num_bins=10,
        )
        self.assertAlmostEqual(metrics.ece, 0.45, places=12)

        decision = fusion.fuse(visual, acoustic)
        self.assertTrue(decision.abstained)
        self.assertIsNone(decision.predicted_class)
        self.assertEqual(decision.abstention_reasons, ("calibration_ece_exceeded",))
        self.assertAlmostEqual(decision.calibration_ece or 0.0, 0.45, places=12)

        # Once recalibrated (ECE = 0.0 <= 0.10), the exact same agreement resolves cleanly.
        fusion.update_calibration(
            confidences=[0.8] * 5 + [0.2] * 5,
            correct=[True, True, True, True, False, True, False, False, False, False],
            num_bins=10,
        )
        resolved = fusion.fuse(visual, acoustic)
        self.assertFalse(resolved.abstained)
        self.assertEqual(resolved.predicted_class, "ceramic_mug")

    def test_temperature_scaling_calibrates_overconfident_fusion(self) -> None:
        # With T=1.0, fused confidence is high; with T=4.0, overconfident logits are softened
        # below min_confidence so the classifier abstains.
        log_probs = {"ceramic_mug": -0.3, "metal_can": -1.5, "glass_jar": -1.8}
        visual = ModalityPrediction(modality="visual", log_probs=log_probs)
        acoustic = ModalityPrediction(modality="acoustic", log_probs=log_probs)

        unscaled = MultimodalHiddenObjectFusion(min_confidence=0.75, visual_temperature=1.0, acoustic_temperature=1.0)
        softened = MultimodalHiddenObjectFusion(min_confidence=0.75, visual_temperature=4.0, acoustic_temperature=4.0)

        d_unscaled = unscaled.fuse(visual, acoustic)
        d_softened = softened.fuse(visual, acoustic)

        self.assertFalse(d_unscaled.abstained)
        self.assertEqual(d_unscaled.predicted_class, "ceramic_mug")
        self.assertTrue(d_softened.abstained)
        self.assertIsNone(d_softened.predicted_class)
        self.assertIn("low_confidence", d_softened.abstention_reasons)

    def test_corrupted_inputs_abstain_fail_closed(self) -> None:
        fusion = MultimodalHiddenObjectFusion()

        # Non-finite log-probability.
        bad_visual = ModalityPrediction(modality="visual", log_probs={"a": float("nan"), "b": -1.0})
        good_acoustic = ModalityPrediction(modality="acoustic", log_probs={"a": -0.1, "b": -3.0})
        d_nan = fusion.fuse(bad_visual, good_acoustic)
        self.assertTrue(d_nan.abstained)
        self.assertIsNone(d_nan.predicted_class)
        self.assertIn("non_finite_visual_log_prob", d_nan.abstention_reasons)

        # Vocabulary mismatch.
        mismatch_visual = ModalityPrediction(modality="visual", log_probs={"a": -0.1, "c": -3.0})
        d_mismatch = fusion.fuse(mismatch_visual, good_acoustic)
        self.assertTrue(d_mismatch.abstained)
        self.assertIsNone(d_mismatch.predicted_class)
        self.assertIn("class_vocabulary_mismatch", d_mismatch.abstention_reasons)

    def test_deterministic_serialization_and_digest(self) -> None:
        classes = ("ceramic_mug", "metal_can", "glass_jar")
        visual = ModalityPrediction(modality="visual", log_probs={c: math.log(1 / 3) for c in classes})
        acoustic = ModalityPrediction(
            modality="acoustic",
            log_probs={"ceramic_mug": -0.05, "metal_can": -4.0, "glass_jar": -4.0},
        )
        fusion = MultimodalHiddenObjectFusion()
        d1 = fusion.fuse(visual, acoustic)
        d2 = fusion.fuse(visual, acoustic)

        self.assertEqual(d1.to_dict()["schema_version"], SCHEMA_VERSION)
        self.assertEqual(compute_fusion_digest([d1]), compute_fusion_digest([d2]))


if __name__ == "__main__":
    unittest.main()
