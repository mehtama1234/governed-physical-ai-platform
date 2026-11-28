"""Stream 37 (robo-multimodal-hidden): Calibrated audio-visual hidden-object fusion classifier.

Combines visual and acoustic class log-probabilities via temperature-scaled
Bayesian log-linear pooling, computes Expected Calibration Error (ECE) over
binned confidence/accuracy statistics, and enforces **fail-closed abstention**
(``abstained=True``, ``predicted_class=None``) whenever any safety gate fails:

1. Fused posterior confidence falls below ``min_confidence``.
2. Cross-modal conflict measured by base-2 Jensen-Shannon divergence
   ``JS(P_visual || P_acoustic)`` in ``[0.0, 1.0]`` exceeds ``max_js_divergence``.
3. Calibration ECE exceeds ``max_ece``.
4. Either modality emits corrupted / non-finite log-probabilities or mismatched
   class vocabularies.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from typing import Mapping, Sequence

SCHEMA_VERSION = "gpai.robo-multimodal-hidden.v1"


def temperature_scaled_softmax(
    log_probs: Mapping[str, float],
    temperature: float = 1.0,
) -> dict[str, float]:
    """Compute numerically stable temperature-scaled softmax probabilities.

    Args:
        log_probs: Mapping from class label to log-probability (or logit).
        temperature: Positive finite scaling temperature ``T > 0``. Values
            ``T > 1`` soften overconfident predictions; ``T < 1`` sharpen them.

    Returns:
        Dictionary mapping each class label to a calibrated probability in
        ``[0.0, 1.0]`` summing to ``1.0``.

    Raises:
        ValueError: If ``log_probs`` is empty, ``temperature`` is not finite
            and strictly positive, or any log-probability is non-finite.
    """
    if not log_probs:
        raise ValueError("log_probs must be non-empty")
    if not (isinstance(temperature, (int, float)) and math.isfinite(temperature) and temperature > 0.0):
        raise ValueError(f"temperature must be finite and > 0, got {temperature!r}")

    scaled: dict[str, float] = {}
    for label, val in log_probs.items():
        if not (isinstance(val, (int, float)) and math.isfinite(val)):
            raise ValueError(f"non-finite log-probability for class {label!r}: {val!r}")
        scaled[label] = float(val) / float(temperature)

    max_val = max(scaled.values())
    exps = {label: math.exp(val - max_val) for label, val in scaled.items()}
    total = sum(exps.values())
    if not (math.isfinite(total) and total > 0.0):
        raise ValueError("softmax normalization failed due to numerical overflow/underflow")
    return {label: val / total for label, val in exps.items()}


def jensen_shannon_divergence(
    p: Mapping[str, float],
    q: Mapping[str, float],
) -> float:
    """Compute base-2 Jensen-Shannon divergence ``JS(P || Q)`` in ``[0.0, 1.0]``.

    Args:
        p: First discrete probability distribution over class labels.
        q: Second discrete probability distribution over the same class labels.

    Returns:
        Jensen-Shannon divergence in bits, bounded in ``[0.0, 1.0]``.

    Raises:
        ValueError: If distributions are empty, have mismatched keys, or
            contain negative/non-finite probabilities.
    """
    if not p or not q:
        raise ValueError("probability distributions must be non-empty")
    if set(p.keys()) != set(q.keys()):
        raise ValueError("probability distributions must share identical class keys")

    kl_pm = 0.0
    kl_qm = 0.0
    for label in sorted(p.keys()):
        pv = float(p[label])
        qv = float(q[label])
        if not (math.isfinite(pv) and math.isfinite(qv)) or pv < 0.0 or qv < 0.0:
            raise ValueError(f"invalid probability for class {label!r}: p={pv!r}, q={qv!r}")
        mv = 0.5 * (pv + qv)
        if pv > 0.0 and mv > 0.0:
            kl_pm += pv * math.log2(pv / mv)
        if qv > 0.0 and mv > 0.0:
            kl_qm += qv * math.log2(qv / mv)

    js = 0.5 * (kl_pm + kl_qm)
    # Clamp tiny floating-point overshoot at boundaries.
    if js < 0.0 and js > -1e-12:
        js = 0.0
    elif js > 1.0 and js < 1.0 + 1e-12:
        js = 1.0
    return js


@dataclass(frozen=True)
class ModalityPrediction:
    """Single-modality class log-probability prediction.

    Attributes:
        modality: Modality identifier (e.g. ``"visual"`` or ``"acoustic"``).
        log_probs: Mapping from class label to log-probability (or logit).
        temperature: Optional per-modality temperature scaling factor (``> 0``).
        weight: Non-negative fusion weight for log-linear pooling.
    """

    modality: str
    log_probs: Mapping[str, float]
    temperature: float = 1.0
    weight: float = 1.0

    def probabilities(self, temperature_override: float | None = None) -> dict[str, float]:
        """Return temperature-scaled class probabilities for this modality."""
        temp = self.temperature if temperature_override is None else temperature_override
        return temperature_scaled_softmax(self.log_probs, temperature=temp)


@dataclass(frozen=True)
class CalibrationMetrics:
    """Summary of binned Expected Calibration Error (ECE) diagnostics.

    Attributes:
        ece: Expected Calibration Error in ``[0.0, 1.0]``.
        mce: Maximum Calibration Error across non-empty bins in ``[0.0, 1.0]``.
        num_samples: Total number of evaluated predictions.
        num_bins: Number of equal-width confidence bins in ``[0.0, 1.0]``.
        accuracy: Overall empirical accuracy across all samples.
        avg_confidence: Mean predicted confidence across all samples.
        bin_counts: Sample count per bin.
        bin_accuracies: Empirical accuracy per bin (``0.0`` for empty bins).
        bin_confidences: Mean confidence per bin (``0.0`` for empty bins).
    """

    ece: float
    mce: float
    num_samples: int
    num_bins: int
    accuracy: float
    avg_confidence: float
    bin_counts: tuple[int, ...]
    bin_accuracies: tuple[float, ...]
    bin_confidences: tuple[float, ...]

    def to_dict(self) -> dict[str, object]:
        """Serialize to a deterministic JSON-safe dictionary."""
        return {
            "schema_version": SCHEMA_VERSION,
            "ece": round(self.ece, 9),
            "mce": round(self.mce, 9),
            "num_samples": self.num_samples,
            "num_bins": self.num_bins,
            "accuracy": round(self.accuracy, 9),
            "avg_confidence": round(self.avg_confidence, 9),
            "bin_counts": list(self.bin_counts),
            "bin_accuracies": [round(v, 9) for v in self.bin_accuracies],
            "bin_confidences": [round(v, 9) for v in self.bin_confidences],
        }


def compute_ece(
    confidences: Sequence[float],
    correct: Sequence[bool | int],
    num_bins: int = 10,
) -> CalibrationMetrics:
    """Compute exact Expected Calibration Error (ECE) over equal-width bins.

    Confidences in ``[0.0, 1.0]`` are partitioned into ``num_bins`` equal-width
    intervals ``[b / M, (b + 1) / M)`` for ``b = 0, ..., M - 2`` and
    ``[(M - 1) / M, 1.0]`` for the final bin. ECE is the sample-weighted
    average of ``|acc(B_b) - conf(B_b)|`` over all non-empty bins:

    .. math::
        \\text{ECE} = \\sum_{b=1}^{M} \\frac{|B_b|}{N} \\left| \\text{acc}(B_b) - \\text{conf}(B_b) \\right|

    Args:
        confidences: Sequence of predicted top-class confidences in ``[0.0, 1.0]``.
        correct: Sequence of boolean/binary correctness indicators (``True``/``1``
            if prediction matched ground truth, ``False``/``0`` otherwise).
        num_bins: Number of equal-width bins (must be ``>= 1``).

    Returns:
        ``CalibrationMetrics`` containing exact ``ece``, ``mce``, and per-bin stats.

    Raises:
        ValueError: If inputs are empty, have mismatched lengths, ``num_bins < 1``,
            or any confidence is non-finite or outside ``[0.0, 1.0]``.
    """
    if not isinstance(num_bins, int) or isinstance(num_bins, bool) or num_bins < 1:
        raise ValueError(f"num_bins must be an integer >= 1, got {num_bins!r}")
    if len(confidences) != len(correct):
        raise ValueError(
            f"confidences and correct must have equal length, got {len(confidences)} vs {len(correct)}"
        )
    n = len(confidences)
    if n == 0:
        raise ValueError("confidences and correct must be non-empty")

    counts = [0] * num_bins
    conf_sums = [0.0] * num_bins
    acc_sums = [0.0] * num_bins

    total_conf = 0.0
    total_acc = 0.0
    for idx, (conf_raw, corr_raw) in enumerate(zip(confidences, correct)):
        if not (isinstance(conf_raw, (int, float)) and not isinstance(conf_raw, bool)):
            raise ValueError(f"confidence at index {idx} must be a float, got {conf_raw!r}")
        conf = float(conf_raw)
        if not math.isfinite(conf) or conf < 0.0 or conf > 1.0:
            raise ValueError(f"confidence at index {idx} must be finite in [0.0, 1.0], got {conf!r}")

        if isinstance(corr_raw, bool):
            corr = 1.0 if corr_raw else 0.0
        elif isinstance(corr_raw, int) and corr_raw in (0, 1):
            corr = float(corr_raw)
        else:
            raise ValueError(f"correctness indicator at index {idx} must be bool or 0/1, got {corr_raw!r}")

        bin_idx = min(int(conf * num_bins), num_bins - 1)
        counts[bin_idx] += 1
        conf_sums[bin_idx] += conf
        acc_sums[bin_idx] += corr
        total_conf += conf
        total_acc += corr

    bin_accs: list[float] = []
    bin_confs: list[float] = []
    ece = 0.0
    mce = 0.0
    for b in range(num_bins):
        c = counts[b]
        if c == 0:
            bin_accs.append(0.0)
            bin_confs.append(0.0)
            continue
        b_acc = acc_sums[b] / c
        b_conf = conf_sums[b] / c
        gap = abs(b_acc - b_conf)
        bin_accs.append(b_acc)
        bin_confs.append(b_conf)
        ece += (c / n) * gap
        if gap > mce:
            mce = gap

    return CalibrationMetrics(
        ece=ece,
        mce=mce,
        num_samples=n,
        num_bins=num_bins,
        accuracy=total_acc / n,
        avg_confidence=total_conf / n,
        bin_counts=tuple(counts),
        bin_accuracies=tuple(bin_accs),
        bin_confidences=tuple(bin_confs),
    )


@dataclass(frozen=True)
class FusionDecision:
    """Immutable decision emitted by ``MultimodalHiddenObjectFusion``.

    Fail-closed invariant:
        Whenever ``abstained`` is ``True``, ``predicted_class`` is strictly
        ``None`` and ``abstention_reasons`` is non-empty.
    """

    predicted_class: str | None
    confidence: float
    abstained: bool
    abstention_reasons: tuple[str, ...]
    fused_probs: dict[str, float]
    visual_probs: dict[str, float]
    acoustic_probs: dict[str, float]
    js_divergence: float
    calibration_ece: float | None

    def to_dict(self) -> dict[str, object]:
        """Serialize to a deterministic JSON-safe dictionary."""
        return {
            "schema_version": SCHEMA_VERSION,
            "predicted_class": self.predicted_class,
            "confidence": round(self.confidence, 9) if math.isfinite(self.confidence) else str(self.confidence),
            "abstained": self.abstained,
            "abstention_reasons": list(self.abstention_reasons),
            "fused_probs": {k: round(v, 9) for k, v in sorted(self.fused_probs.items())},
            "visual_probs": {k: round(v, 9) for k, v in sorted(self.visual_probs.items())},
            "acoustic_probs": {k: round(v, 9) for k, v in sorted(self.acoustic_probs.items())},
            "js_divergence": (
                round(self.js_divergence, 9) if math.isfinite(self.js_divergence) else str(self.js_divergence)
            ),
            "calibration_ece": (
                None
                if self.calibration_ece is None
                else (
                    round(self.calibration_ece, 9)
                    if math.isfinite(self.calibration_ece)
                    else str(self.calibration_ece)
                )
            ),
        }


class MultimodalHiddenObjectFusion:
    """Calibrated audio-visual hidden-object fusion classifier with fail-closed abstention.

    Fuses visual and acoustic class log-probabilities via temperature-scaled
    log-linear (Bayesian product-of-experts) pooling:

    .. math::
        P_{\\text{fused}}(c) = \\text{softmax}_c\\left(
            w_v \\frac{\\ell_v(c)}{T_v} + w_a \\frac{\\ell_a(c)}{T_a}
        \\right)

    When vision is occluded (uniform visual log-probabilities), the constant
    visual term cancels out in the softmax and the fused posterior cleanly
    resolves to the calibrated acoustic distribution.

    Fail-closed abstention (``abstained=True``, ``predicted_class=None``) is
    enforced whenever:
        - ``confidence < min_confidence``
        - ``js_divergence > max_js_divergence``
        - ``calibration_ece > max_ece`` (or invalid calibration ECE)
        - inputs are corrupted (non-finite log-probs, invalid temperatures/weights,
          empty or mismatched class vocabularies)
    """

    def __init__(
        self,
        *,
        min_confidence: float = 0.70,
        max_js_divergence: float = 0.65,
        max_ece: float = 0.10,
        visual_temperature: float = 1.0,
        acoustic_temperature: float = 1.0,
        visual_weight: float = 1.0,
        acoustic_weight: float = 1.0,
        calibration_metrics: CalibrationMetrics | None = None,
    ) -> None:
        if not (isinstance(min_confidence, (int, float)) and math.isfinite(min_confidence) and 0.0 < min_confidence <= 1.0):
            raise ValueError(f"min_confidence must be in (0.0, 1.0], got {min_confidence!r}")
        if not (isinstance(max_js_divergence, (int, float)) and math.isfinite(max_js_divergence) and 0.0 <= max_js_divergence <= 1.0):
            raise ValueError(f"max_js_divergence must be in [0.0, 1.0], got {max_js_divergence!r}")
        if not (isinstance(max_ece, (int, float)) and math.isfinite(max_ece) and 0.0 <= max_ece <= 1.0):
            raise ValueError(f"max_ece must be in [0.0, 1.0], got {max_ece!r}")
        if not (isinstance(visual_temperature, (int, float)) and math.isfinite(visual_temperature) and visual_temperature > 0.0):
            raise ValueError(f"visual_temperature must be finite and > 0, got {visual_temperature!r}")
        if not (isinstance(acoustic_temperature, (int, float)) and math.isfinite(acoustic_temperature) and acoustic_temperature > 0.0):
            raise ValueError(f"acoustic_temperature must be finite and > 0, got {acoustic_temperature!r}")
        if not (isinstance(visual_weight, (int, float)) and math.isfinite(visual_weight) and visual_weight >= 0.0):
            raise ValueError(f"visual_weight must be finite and >= 0, got {visual_weight!r}")
        if not (isinstance(acoustic_weight, (int, float)) and math.isfinite(acoustic_weight) and acoustic_weight >= 0.0):
            raise ValueError(f"acoustic_weight must be finite and >= 0, got {acoustic_weight!r}")
        if visual_weight == 0.0 and acoustic_weight == 0.0:
            raise ValueError("at least one of visual_weight or acoustic_weight must be > 0")

        self.min_confidence = float(min_confidence)
        self.max_js_divergence = float(max_js_divergence)
        self.max_ece = float(max_ece)
        self.visual_temperature = float(visual_temperature)
        self.acoustic_temperature = float(acoustic_temperature)
        self.visual_weight = float(visual_weight)
        self.acoustic_weight = float(acoustic_weight)
        self._calibration_metrics: CalibrationMetrics | None = calibration_metrics

    @property
    def calibration_metrics(self) -> CalibrationMetrics | None:
        """Most recently attached calibration metrics, if any."""
        return self._calibration_metrics

    def set_calibration_metrics(self, metrics: CalibrationMetrics | None) -> None:
        """Attach or clear calibration metrics used by the ECE abstention gate."""
        self._calibration_metrics = metrics

    def update_calibration(
        self,
        confidences: Sequence[float],
        correct: Sequence[bool | int],
        num_bins: int = 10,
    ) -> CalibrationMetrics:
        """Compute and store calibration metrics from held-out validation samples."""
        metrics = compute_ece(confidences, correct, num_bins=num_bins)
        self._calibration_metrics = metrics
        return metrics

    def _abstain_on_invalid_input(
        self,
        reasons: list[str],
        calibration_ece: float | None,
    ) -> FusionDecision:
        return FusionDecision(
            predicted_class=None,
            confidence=0.0,
            abstained=True,
            abstention_reasons=tuple(reasons),
            fused_probs={},
            visual_probs={},
            acoustic_probs={},
            js_divergence=float("nan"),
            calibration_ece=calibration_ece,
        )

    def fuse(
        self,
        visual: ModalityPrediction,
        acoustic: ModalityPrediction,
        *,
        calibration_ece: float | None = None,
    ) -> FusionDecision:
        """Fuse visual and acoustic predictions with fail-closed abstention gates.

        Args:
            visual: Visual modality class log-probabilities.
            acoustic: Acoustic modality class log-probabilities.
            calibration_ece: Optional override ECE value for this decision.
                When omitted, uses ``self.calibration_metrics.ece`` if available.

        Returns:
            ``FusionDecision`` with either a resolved ``predicted_class`` or
            fail-closed abstention (``abstained=True``, ``predicted_class=None``).
        """
        eff_ece = (
            calibration_ece
            if calibration_ece is not None
            else (self._calibration_metrics.ece if self._calibration_metrics is not None else None)
        )

        # Validate modality inputs fail-closed.
        invalid_reasons: list[str] = []
        if not visual.log_probs or not acoustic.log_probs:
            invalid_reasons.append("empty_modality_prediction")
        elif set(visual.log_probs.keys()) != set(acoustic.log_probs.keys()):
            invalid_reasons.append("class_vocabulary_mismatch")

        v_temp = visual.temperature * self.visual_temperature
        a_temp = acoustic.temperature * self.acoustic_temperature
        if not (math.isfinite(v_temp) and v_temp > 0.0 and math.isfinite(a_temp) and a_temp > 0.0):
            invalid_reasons.append("invalid_temperature")

        w_v = visual.weight * self.visual_weight
        w_a = acoustic.weight * self.acoustic_weight
        if not (math.isfinite(w_v) and w_v >= 0.0 and math.isfinite(w_a) and w_a >= 0.0 and (w_v + w_a) > 0.0):
            invalid_reasons.append("invalid_modality_weight")

        if not invalid_reasons:
            for val in visual.log_probs.values():
                if not (isinstance(val, (int, float)) and math.isfinite(val)):
                    invalid_reasons.append("non_finite_visual_log_prob")
                    break
            for val in acoustic.log_probs.values():
                if not (isinstance(val, (int, float)) and math.isfinite(val)):
                    invalid_reasons.append("non_finite_acoustic_log_prob")
                    break

        if invalid_reasons:
            return self._abstain_on_invalid_input(invalid_reasons, eff_ece)

        visual_probs = temperature_scaled_softmax(visual.log_probs, temperature=v_temp)
        acoustic_probs = temperature_scaled_softmax(acoustic.log_probs, temperature=a_temp)
        js_div = jensen_shannon_divergence(visual_probs, acoustic_probs)

        classes = sorted(visual.log_probs.keys())
        fused_log_scores = {
            cls: w_v * (float(visual.log_probs[cls]) / v_temp) + w_a * (float(acoustic.log_probs[cls]) / a_temp)
            for cls in classes
        }
        fused_probs = temperature_scaled_softmax(fused_log_scores, temperature=1.0)

        best_class = max(classes, key=lambda c: fused_probs[c])
        confidence = fused_probs[best_class]

        abstention_reasons: list[str] = []
        if confidence < self.min_confidence:
            abstention_reasons.append("low_confidence")
        if js_div > self.max_js_divergence:
            abstention_reasons.append("cross_modal_conflict")
        if eff_ece is not None:
            if not (isinstance(eff_ece, (int, float)) and math.isfinite(eff_ece) and eff_ece >= 0.0):
                abstention_reasons.append("invalid_calibration_ece")
            elif eff_ece > self.max_ece:
                abstention_reasons.append("calibration_ece_exceeded")

        if abstention_reasons:
            return FusionDecision(
                predicted_class=None,
                confidence=confidence,
                abstained=True,
                abstention_reasons=tuple(abstention_reasons),
                fused_probs=fused_probs,
                visual_probs=visual_probs,
                acoustic_probs=acoustic_probs,
                js_divergence=js_div,
                calibration_ece=float(eff_ece) if eff_ece is not None else None,
            )

        return FusionDecision(
            predicted_class=best_class,
            confidence=confidence,
            abstained=False,
            abstention_reasons=(),
            fused_probs=fused_probs,
            visual_probs=visual_probs,
            acoustic_probs=acoustic_probs,
            js_divergence=js_div,
            calibration_ece=float(eff_ece) if eff_ece is not None else None,
        )


def compute_fusion_digest(decisions: Sequence[FusionDecision]) -> str:
    """Compute a deterministic SHA-256 hex digest over a sequence of fusion decisions."""
    payload = [d.to_dict() for d in decisions]
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()
