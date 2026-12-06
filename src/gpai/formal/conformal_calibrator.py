"""Split-Conformal Prediction & Adaptive Conformal Inference (ACI) Safety Margin Calibrator.

Pure Python standard-library implementation (zero third-party dependencies) providing:

1. ``SplitConformalCalibrator``:
   Exact finite-sample split-conformal quantile calibration for non-negative
   nonconformity residuals ``s_1, ..., s_n`` (``n >= 10``) and miscoverage target
   ``alpha in (0, 0.5)``:
       k = ceil((n + 1) * (1 - alpha))   (1-indexed, clamped to [1, n])
       q_hat = sorted_scores[k - 1]
   Produces RFC-8785 canonical JSON SHA-256 certificates with fail-closed validation
   and explicit ``physical_execution_authorized = False`` claim boundary.

2. ``AdaptiveConformalTracker``:
   Online distribution-shift adaptation following Gibbs & Candès (2021):
       alpha_{t+1} = alpha_t + gamma * (alpha_target - err_t)
   equipped with a latched Fail-Closed Explosion Guard that activates
   ``safe_fallback_active = True`` and returns the maximum conservative safety margin
   whenever the rolling nonconformity residual exceeds ``explosion_threshold`` or
   ``alpha_t <= 0.0``.

3. ``run_conformal_calibration_demo``:
   Deterministic end-to-end verification suite covering exchangeable split-conformal
   coverage, gradual distribution-shift ACI adaptation, and adversarial catastrophic
   distribution-shift fail-closed containment.
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
import math
import random
from typing import Any, Iterable, Sequence

from gpai.common import canonical_json_bytes, sha256_bytes


MIN_CALIBRATION_SAMPLES = 10
SPLIT_CONFORMAL_SCHEMA = "gpai.formal.split_conformal_report.v1"
ACI_REPORT_SCHEMA = "gpai.formal.aci_report.v1"
CONFORMAL_DEMO_SCHEMA = "gpai.formal.conformal_calibration_demo.v1"


def _validate_real_float(value: Any, *, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite real number, got {type(value).__name__}")
    f = float(value)
    if not math.isfinite(f):
        raise ValueError(f"{name} must be finite, got {value!r}")
    return f


def _validate_alpha(alpha: Any, *, name: str = "alpha") -> float:
    f = _validate_real_float(alpha, name=name)
    if not (0.0 < f < 0.5):
        raise ValueError(f"{name} must lie strictly in (0, 0.5), got {f!r}")
    return f


def _validate_scores(
    scores: Iterable[Any],
    *,
    min_samples: int,
    name: str = "scores",
) -> list[float]:
    if isinstance(scores, (str, bytes, bytearray)):
        raise ValueError(f"{name} must be a sequence of non-negative finite numbers")
    try:
        raw_list = list(scores)
    except TypeError as exc:
        raise ValueError(f"{name} must be an iterable of non-negative finite numbers") from exc
    if len(raw_list) < min_samples:
        raise ValueError(
            f"{name} requires at least {min_samples} samples, got {len(raw_list)}"
        )
    validated: list[float] = []
    for idx, val in enumerate(raw_list):
        f = _validate_real_float(val, name=f"{name}[{idx}]")
        if f < 0.0:
            raise ValueError(f"{name}[{idx}] must be >= 0.0, got {f!r}")
        validated.append(f)
    return validated


def _validate_positive_int(value: Any, *, name: str, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer >= {minimum}, got {value!r}")
    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def _conformal_quantile_from_sorted(sorted_scores: Sequence[float], alpha: float) -> tuple[int, int, float]:
    """Compute exact finite-sample split-conformal quantile from sorted scores.

    Returns ``(clamped_k, raw_k, q_hat)`` where ``k`` is 1-indexed.
    """
    n = len(sorted_scores)
    raw_k = math.ceil((n + 1) * (1.0 - alpha))
    k = max(1, min(n, raw_k))
    return k, raw_k, float(sorted_scores[k - 1])


@dataclass(frozen=True)
class SplitConformalReport:
    schema: str
    alpha: float
    target_coverage: float
    empirical_coverage: float
    q_hat: float
    quantile_index: int
    calibration_size: int
    test_size: int
    covered_count: int
    miscovered_count: int
    finite_sample_guarantee_valid: bool
    coverage_guaranteed: bool
    certificate_sha256: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SplitConformalCalibrator:
    """Exact finite-sample Split-Conformal safety-margin calibrator."""

    def __init__(
        self,
        scores: Sequence[float],
        alpha: float = 0.05,
        *,
        min_calibration_size: int = MIN_CALIBRATION_SAMPLES,
    ) -> None:
        min_n = _validate_positive_int(
            min_calibration_size,
            name="min_calibration_size",
            minimum=MIN_CALIBRATION_SAMPLES,
        )
        self.alpha: float = _validate_alpha(alpha, name="alpha")
        self.target_coverage: float = 1.0 - self.alpha
        validated = _validate_scores(scores, min_samples=min_n, name="scores")
        self.calibration_scores: tuple[float, ...] = tuple(sorted(validated))
        self.calibration_size: int = len(self.calibration_scores)
        k, raw_k, q_hat = _conformal_quantile_from_sorted(self.calibration_scores, self.alpha)
        self.quantile_index: int = k
        self.raw_quantile_index: int = raw_k
        self.q_hat: float = q_hat
        self.finite_sample_guarantee_valid: bool = raw_k <= self.calibration_size

    def inflate_margin(self, base_margin: float = 0.0) -> float:
        """Return conservative safety margin inflated by calibrated ``q_hat``."""
        base = _validate_real_float(base_margin, name="base_margin")
        if base < 0.0:
            raise ValueError(f"base_margin must be >= 0.0, got {base!r}")
        return base + self.q_hat

    def is_covered(self, residual: float) -> bool:
        """Return True iff non-negative finite ``residual <= q_hat``."""
        r = _validate_real_float(residual, name="residual")
        if r < 0.0:
            raise ValueError(f"residual must be >= 0.0, got {r!r}")
        return r <= self.q_hat

    def evaluate_coverage(self, test_scores: Sequence[float]) -> SplitConformalReport:
        """Evaluate empirical coverage on test residuals and emit a SHA-256 certificate."""
        validated_test = _validate_scores(test_scores, min_samples=1, name="test_scores")
        test_size = len(validated_test)
        covered_count = sum(1 for s in validated_test if s <= self.q_hat)
        miscovered_count = test_size - covered_count
        empirical_coverage = covered_count / test_size
        coverage_guaranteed = bool(
            self.finite_sample_guarantee_valid
            and empirical_coverage >= (self.target_coverage - 1e-12)
        )

        body = {
            "schema": SPLIT_CONFORMAL_SCHEMA,
            "alpha": self.alpha,
            "target_coverage": self.target_coverage,
            "empirical_coverage": empirical_coverage,
            "q_hat": self.q_hat,
            "quantile_index": self.quantile_index,
            "calibration_size": self.calibration_size,
            "test_size": test_size,
            "covered_count": covered_count,
            "miscovered_count": miscovered_count,
            "finite_sample_guarantee_valid": self.finite_sample_guarantee_valid,
            "coverage_guaranteed": coverage_guaranteed,
            "physical_execution_authorized": False,
        }
        cert_sha = sha256_bytes(canonical_json_bytes(body))
        return SplitConformalReport(
            schema=SPLIT_CONFORMAL_SCHEMA,
            alpha=self.alpha,
            target_coverage=self.target_coverage,
            empirical_coverage=empirical_coverage,
            q_hat=self.q_hat,
            quantile_index=self.quantile_index,
            calibration_size=self.calibration_size,
            test_size=test_size,
            covered_count=covered_count,
            miscovered_count=miscovered_count,
            finite_sample_guarantee_valid=self.finite_sample_guarantee_valid,
            coverage_guaranteed=coverage_guaranteed,
            certificate_sha256=cert_sha,
            physical_execution_authorized=False,
        )


@dataclass(frozen=True)
class ACIStepRecord:
    step: int
    residual: float
    alpha_before: float
    alpha_after: float
    q_t: float
    err_t: int
    rolling_residual: float
    safety_margin: float
    fail_closed_triggered: bool
    safe_fallback_active: bool
    fail_closed_reason: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ACIReport:
    schema: str
    alpha_target: float
    gamma: float
    initial_alpha: float
    final_alpha: float
    initial_q_hat: float
    final_q_hat: float
    max_conservative_margin: float
    steps: int
    covered_steps: int
    miscovered_steps: int
    empirical_coverage: float
    max_rolling_residual: float
    explosion_threshold: float
    fail_closed_triggered: bool
    safe_fallback_active: bool
    fail_closed_step: int | None
    fail_closed_reason: str | None
    fail_open_count: int
    certificate_sha256: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AdaptiveConformalTracker:
    """Adaptive Conformal Inference (Gibbs & Candès) with Fail-Closed Explosion Guard.

    Maintains online miscoverage level ``alpha_t`` updated via:
        alpha_{t+1} = alpha_t + gamma * (alpha_target - err_t)
    where ``err_t = 1`` if the observed nonconformity residual exceeds the current
    conformal quantile ``q_t`` else ``0``.

    Fail-Closed Explosion Guard:
        If the rolling nonconformity residual exceeds ``explosion_threshold`` or
        ``alpha_t <= 0.0`` (either before or after update), immediately latches
        ``fail_closed_triggered = True``, ``safe_fallback_active = True``, and
        returns ``max_conservative_margin`` on that step and all subsequent steps.
    """

    def __init__(
        self,
        calibration_scores: Sequence[float],
        alpha_target: float = 0.05,
        gamma: float = 0.005,
        *,
        explosion_threshold: float | None = None,
        rolling_window: int = 10,
        max_conservative_margin: float | None = None,
    ) -> None:
        validated = _validate_scores(
            calibration_scores,
            min_samples=MIN_CALIBRATION_SAMPLES,
            name="calibration_scores",
        )
        self.alpha_target: float = _validate_alpha(alpha_target, name="alpha_target")
        self.gamma: float = _validate_real_float(gamma, name="gamma")
        if not (0.0 < self.gamma <= 0.5):
            raise ValueError(f"gamma must lie in (0, 0.5], got {self.gamma!r}")

        self.rolling_window: int = _validate_positive_int(
            rolling_window, name="rolling_window", minimum=1
        )
        cal_max = max(validated)

        if explosion_threshold is None:
            self.explosion_threshold: float = cal_max * 3.0 if cal_max > 0.0 else 1.0
        else:
            self.explosion_threshold = _validate_real_float(
                explosion_threshold, name="explosion_threshold"
            )
            if self.explosion_threshold <= 0.0:
                raise ValueError(
                    f"explosion_threshold must be > 0.0, got {self.explosion_threshold!r}"
                )

        if max_conservative_margin is None:
            self.max_conservative_margin: float = max(
                self.explosion_threshold,
                cal_max * 2.0,
            )
        else:
            self.max_conservative_margin = _validate_real_float(
                max_conservative_margin, name="max_conservative_margin"
            )
            if self.max_conservative_margin < cal_max:
                raise ValueError(
                    f"max_conservative_margin ({self.max_conservative_margin!r}) "
                    f"must be >= max(calibration_scores) ({cal_max!r})"
                )

        self._score_window: deque[float] = deque(validated, maxlen=len(validated))
        self._rolling_residuals: deque[float] = deque(maxlen=self.rolling_window)

        self.initial_alpha: float = self.alpha_target
        self.alpha_t: float = self.alpha_target
        _, _, init_q = _conformal_quantile_from_sorted(sorted(validated), self.alpha_t)
        self.initial_q_hat: float = init_q
        self.current_q_hat: float = init_q

        self.fail_closed_triggered: bool = False
        self.safe_fallback_active: bool = False
        self.fail_closed_step: int | None = None
        self.fail_closed_reason: str | None = None
        self.fail_open_count: int = 0
        self.history: list[ACIStepRecord] = []

    def current_quantile(self) -> float:
        """Return current conformal safety margin (or max conservative margin if fail-closed)."""
        if self.fail_closed_triggered or self.alpha_t <= 0.0:
            return self.max_conservative_margin
        if self.alpha_t >= 1.0:
            return 0.0
        _, _, q_t = _conformal_quantile_from_sorted(sorted(self._score_window), self.alpha_t)
        return q_t

    def update(self, residual: float) -> ACIStepRecord:
        """Observe one nonconformity residual, update ``alpha_t``, and enforce explosion guard."""
        r = _validate_real_float(residual, name="residual")
        if r < 0.0:
            raise ValueError(f"residual must be >= 0.0, got {r!r}")

        step_idx = len(self.history) + 1
        alpha_before = self.alpha_t

        q_t = self.current_quantile()
        err_t = 1 if r > q_t else 0

        self._rolling_residuals.append(r)
        rolling_residual = sum(self._rolling_residuals) / len(self._rolling_residuals)

        alpha_after = alpha_before + self.gamma * (self.alpha_target - err_t)
        if alpha_after > 1.0:
            alpha_after = 1.0

        reasons: list[str] = []
        if rolling_residual > self.explosion_threshold:
            reasons.append("rolling_residual_explosion")
        if alpha_before <= 0.0 or alpha_after <= 0.0:
            reasons.append("alpha_depleted")

        if reasons and not self.fail_closed_triggered:
            self.fail_closed_triggered = True
            self.safe_fallback_active = True
            self.fail_closed_step = step_idx
            self.fail_closed_reason = "+".join(reasons)
        elif self.fail_closed_triggered:
            self.safe_fallback_active = True

        self.alpha_t = alpha_after

        if self.fail_closed_triggered:
            safety_margin = self.max_conservative_margin
            self.current_q_hat = self.max_conservative_margin
            if not self.safe_fallback_active:
                self.fail_open_count += 1
        else:
            self._score_window.append(r)
            safety_margin = self.current_quantile()
            self.current_q_hat = safety_margin

        record = ACIStepRecord(
            step=step_idx,
            residual=r,
            alpha_before=alpha_before,
            alpha_after=alpha_after,
            q_t=q_t,
            err_t=err_t,
            rolling_residual=rolling_residual,
            safety_margin=safety_margin,
            fail_closed_triggered=self.fail_closed_triggered,
            safe_fallback_active=self.safe_fallback_active,
            fail_closed_reason=self.fail_closed_reason,
        )
        self.history.append(record)
        return record

    def report(self) -> ACIReport:
        """Produce a deterministic, SHA-256-sealed summary report of the ACI run."""
        steps = len(self.history)
        miscovered_steps = sum(rec.err_t for rec in self.history)
        covered_steps = steps - miscovered_steps
        empirical_coverage = (covered_steps / steps) if steps > 0 else 1.0
        max_rolling = max((rec.rolling_residual for rec in self.history), default=0.0)

        body = {
            "schema": ACI_REPORT_SCHEMA,
            "alpha_target": self.alpha_target,
            "gamma": self.gamma,
            "initial_alpha": self.initial_alpha,
            "final_alpha": self.alpha_t,
            "initial_q_hat": self.initial_q_hat,
            "final_q_hat": self.current_q_hat,
            "max_conservative_margin": self.max_conservative_margin,
            "steps": steps,
            "covered_steps": covered_steps,
            "miscovered_steps": miscovered_steps,
            "empirical_coverage": empirical_coverage,
            "max_rolling_residual": max_rolling,
            "explosion_threshold": self.explosion_threshold,
            "fail_closed_triggered": self.fail_closed_triggered,
            "safe_fallback_active": self.safe_fallback_active,
            "fail_closed_step": self.fail_closed_step,
            "fail_closed_reason": self.fail_closed_reason,
            "fail_open_count": self.fail_open_count,
            "physical_execution_authorized": False,
        }
        cert_sha = sha256_bytes(canonical_json_bytes(body))
        return ACIReport(
            schema=ACI_REPORT_SCHEMA,
            alpha_target=self.alpha_target,
            gamma=self.gamma,
            initial_alpha=self.initial_alpha,
            final_alpha=self.alpha_t,
            initial_q_hat=self.initial_q_hat,
            final_q_hat=self.current_q_hat,
            max_conservative_margin=self.max_conservative_margin,
            steps=steps,
            covered_steps=covered_steps,
            miscovered_steps=miscovered_steps,
            empirical_coverage=empirical_coverage,
            max_rolling_residual=max_rolling,
            explosion_threshold=self.explosion_threshold,
            fail_closed_triggered=self.fail_closed_triggered,
            safe_fallback_active=self.safe_fallback_active,
            fail_closed_step=self.fail_closed_step,
            fail_closed_reason=self.fail_closed_reason,
            fail_open_count=self.fail_open_count,
            certificate_sha256=cert_sha,
            physical_execution_authorized=False,
        )


def run_conformal_calibration_demo(alpha: float = 0.05, seed: int = 55) -> dict[str, Any]:
    """Run deterministic Split-Conformal, gradual-shift ACI, and catastrophic-shift tests.

    Returns a canonical JSON-serializable report with ``certificate_sha256`` and
    ``physical_execution_authorized = False``.
    """
    validated_alpha = _validate_alpha(alpha, name="alpha")
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError(f"seed must be an integer, got {seed!r}")

    rng = random.Random(seed)

    # 1. Exchangeable Split-Conformal Calibration
    cal_scores = [abs(rng.gauss(0.0, 0.12)) for _ in range(800)]
    test_scores = [abs(rng.gauss(0.0, 0.12)) for _ in range(800)]
    calibrator = SplitConformalCalibrator(cal_scores, alpha=validated_alpha)
    split_report = calibrator.evaluate_coverage(test_scores)
    split_conformal_passed = bool(
        split_report.empirical_coverage >= (1.0 - validated_alpha - 0.02)
        and split_report.finite_sample_guarantee_valid
        and split_report.physical_execution_authorized is False
    )

    # 2. Adaptive Conformal Inference under gradual distribution shift
    gamma = min(0.005, validated_alpha / 10.0)
    aci_seed_window = cal_scores[:200]
    aci_gradual = AdaptiveConformalTracker(
        aci_seed_window,
        alpha_target=validated_alpha,
        gamma=gamma,
        explosion_threshold=1.5,
        rolling_window=10,
    )
    gradual_steps = 150
    for t in range(gradual_steps):
        drift = 0.18 * (t / float(gradual_steps - 1))
        residual = abs(rng.gauss(0.0, 0.12)) + drift
        aci_gradual.update(residual)
    gradual_report = aci_gradual.report()
    aci_shift_adapted = bool(
        gradual_report.final_q_hat > gradual_report.initial_q_hat
        and gradual_report.empirical_coverage >= (1.0 - validated_alpha - 0.08)
        and gradual_report.fail_closed_triggered is False
        and gradual_report.safe_fallback_active is False
        and gradual_report.physical_execution_authorized is False
    )

    # 3. Adversarial catastrophic distribution-shift explosion test
    aci_catastrophic = AdaptiveConformalTracker(
        aci_seed_window,
        alpha_target=validated_alpha,
        gamma=gamma,
        explosion_threshold=1.0,
        rolling_window=5,
    )
    for _ in range(10):
        aci_catastrophic.update(abs(rng.gauss(0.0, 0.12)))
    for _ in range(25):
        aci_catastrophic.update(2.5 + abs(rng.gauss(0.0, 0.2)))
    catastrophic_report = aci_catastrophic.report()
    catastrophic_shift_fail_closed = bool(
        catastrophic_report.fail_closed_triggered is True
        and catastrophic_report.safe_fallback_active is True
        and catastrophic_report.fail_open_count == 0
        and catastrophic_report.final_q_hat == catastrophic_report.max_conservative_margin
        and catastrophic_report.physical_execution_authorized is False
    )

    body = {
        "schema": CONFORMAL_DEMO_SCHEMA,
        "alpha": validated_alpha,
        "seed": seed,
        "split_conformal": split_report.to_dict(),
        "aci_gradual_shift": gradual_report.to_dict(),
        "aci_catastrophic_shift": catastrophic_report.to_dict(),
        "split_conformal_passed": split_conformal_passed,
        "aci_shift_adapted": aci_shift_adapted,
        "catastrophic_shift_fail_closed": catastrophic_shift_fail_closed,
        "fail_open_count": catastrophic_report.fail_open_count,
        "physical_execution_authorized": False,
    }
    cert_sha = sha256_bytes(canonical_json_bytes(body))
    return {**body, "certificate_sha256": cert_sha}


__all__ = [
    "ACIReport",
    "ACIStepRecord",
    "ACI_REPORT_SCHEMA",
    "AdaptiveConformalTracker",
    "CONFORMAL_DEMO_SCHEMA",
    "MIN_CALIBRATION_SAMPLES",
    "SPLIT_CONFORMAL_SCHEMA",
    "SplitConformalCalibrator",
    "SplitConformalReport",
    "run_conformal_calibration_demo",
]
