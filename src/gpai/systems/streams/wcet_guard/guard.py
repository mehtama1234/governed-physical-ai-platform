"""Worst-Case Execution Time (WCET) & tail-latency regression guard.

Measures real wall-clock execution times via ``time.monotonic_ns()``, computes
exact order-statistic percentiles (p50, p95, p99, p99.9, max), jitter, and
deadline-overrun rates against a configurable real-time control-period budget,
and enforces fail-closed budget and baseline tail-latency regression gates.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import math
import time
from typing import Any, TypeVar

T = TypeVar("T")


def compute_percentile(sorted_samples: Sequence[float], pct: float) -> float:
    """Compute linear-interpolated percentile (R-7) on a pre-sorted sequence."""
    if not sorted_samples:
        raise ValueError("sorted_samples must be non-empty")
    if not math.isfinite(pct) or pct < 0.0 or pct > 100.0:
        raise ValueError("pct must be finite and within [0.0, 100.0]")
    if len(sorted_samples) == 1:
        return float(sorted_samples[0])
    idx = (len(sorted_samples) - 1) * (pct / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return float(sorted_samples[lo])
    frac = idx - lo
    return float(sorted_samples[lo] * (1.0 - frac) + sorted_samples[hi] * frac)


def _validate_positive_finite(value: float, name: str) -> None:
    if not math.isfinite(value) or value <= 0.0:
        raise ValueError(f"{name} must be finite and > 0.0")


@dataclass(frozen=True)
class WCETBudget:
    """Real-time control-period and tail-latency budget specification."""

    control_period_ms: float
    max_p50_ms: float | None = None
    max_p95_ms: float | None = None
    max_p99_ms: float | None = None
    max_p999_ms: float | None = None
    max_wcet_ms: float | None = None
    max_jitter_ms: float | None = None
    max_overrun_rate: float = 0.0

    def __post_init__(self) -> None:
        _validate_positive_finite(self.control_period_ms, "control_period_ms")
        if (
            not math.isfinite(self.max_overrun_rate)
            or self.max_overrun_rate < 0.0
            or self.max_overrun_rate > 1.0
        ):
            raise ValueError("max_overrun_rate must be finite and within [0.0, 1.0]")
        for field_name in (
            "max_p50_ms",
            "max_p95_ms",
            "max_p99_ms",
            "max_p999_ms",
            "max_wcet_ms",
            "max_jitter_ms",
        ):
            val = getattr(self, field_name)
            if val is not None:
                _validate_positive_finite(val, field_name)

    @property
    def frequency_hz(self) -> float:
        """Control loop frequency in Hz corresponding to control_period_ms."""
        return 1000.0 / self.control_period_ms

    @classmethod
    def from_frequency_hz(
        cls,
        frequency_hz: float,
        *,
        max_p50_ratio: float | None = None,
        max_p95_ratio: float | None = None,
        max_p99_ratio: float | None = 0.90,
        max_p999_ratio: float | None = 1.00,
        max_wcet_ratio: float | None = 1.00,
        max_jitter_ms: float | None = None,
        max_overrun_rate: float = 0.0,
    ) -> WCETBudget:
        """Construct a WCETBudget from a target control frequency in Hz."""
        _validate_positive_finite(frequency_hz, "frequency_hz")
        period_ms = 1000.0 / frequency_hz
        return cls(
            control_period_ms=period_ms,
            max_p50_ms=period_ms * max_p50_ratio if max_p50_ratio is not None else None,
            max_p95_ms=period_ms * max_p95_ratio if max_p95_ratio is not None else None,
            max_p99_ms=period_ms * max_p99_ratio if max_p99_ratio is not None else None,
            max_p999_ms=(
                period_ms * max_p999_ratio if max_p999_ratio is not None else None
            ),
            max_wcet_ms=(
                period_ms * max_wcet_ratio if max_wcet_ratio is not None else None
            ),
            max_jitter_ms=max_jitter_ms,
            max_overrun_rate=max_overrun_rate,
        )


@dataclass(frozen=True)
class WCETReport:
    """Immutable summary of measured execution-time statistics and gate status."""

    sample_count: int
    control_period_ms: float
    min_ms: float
    mean_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    p999_ms: float
    max_ms: float
    jitter_ms: float
    overrun_count: int
    overrun_rate: float
    passed: bool
    reasons: tuple[str, ...] = ()

    @property
    def reason(self) -> str:
        """Human-readable summary of gate outcome."""
        return "ok" if self.passed else "; ".join(self.reasons)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_count": self.sample_count,
            "control_period_ms": self.control_period_ms,
            "min_ms": self.min_ms,
            "mean_ms": self.mean_ms,
            "p50_ms": self.p50_ms,
            "p95_ms": self.p95_ms,
            "p99_ms": self.p99_ms,
            "p999_ms": self.p999_ms,
            "max_ms": self.max_ms,
            "jitter_ms": self.jitter_ms,
            "overrun_count": self.overrun_count,
            "overrun_rate": self.overrun_rate,
            "passed": self.passed,
            "reason": self.reason,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class RegressionResult:
    """Outcome of comparing a current WCETReport against a baseline WCETReport."""

    passed: bool
    baseline_p50_ms: float
    current_p50_ms: float
    baseline_p95_ms: float
    current_p95_ms: float
    baseline_p99_ms: float
    current_p99_ms: float
    baseline_p999_ms: float
    current_p999_ms: float
    baseline_max_ms: float
    current_max_ms: float
    p95_ratio: float
    p99_ratio: float
    p999_ratio: float
    max_ratio: float
    reasons: tuple[str, ...] = ()

    @property
    def reason(self) -> str:
        """Human-readable summary of regression check outcome."""
        return "ok" if self.passed else "; ".join(self.reasons)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "baseline_p50_ms": self.baseline_p50_ms,
            "current_p50_ms": self.current_p50_ms,
            "baseline_p95_ms": self.baseline_p95_ms,
            "current_p95_ms": self.current_p95_ms,
            "baseline_p99_ms": self.baseline_p99_ms,
            "current_p99_ms": self.current_p99_ms,
            "baseline_p999_ms": self.baseline_p999_ms,
            "current_p999_ms": self.current_p999_ms,
            "baseline_max_ms": self.baseline_max_ms,
            "current_max_ms": self.current_max_ms,
            "p95_ratio": self.p95_ratio,
            "p99_ratio": self.p99_ratio,
            "p999_ratio": self.p999_ratio,
            "max_ratio": self.max_ratio,
            "reason": self.reason,
            "reasons": list(self.reasons),
        }


def _safe_ratio(current: float, baseline: float) -> float:
    if baseline == 0.0:
        return 1.0 if current == 0.0 else math.inf
    return current / baseline


def check_regression(
    current: WCETReport,
    baseline: WCETReport,
    *,
    max_p95_ratio: float | None = None,
    max_p99_ratio: float = 1.25,
    max_p999_ratio: float = 1.35,
    max_wcet_ratio: float = 1.50,
    min_delta_ms: float = 0.0,
    allow_overrun_increase: bool = False,
) -> RegressionResult:
    """Compare a current WCETReport against a baseline and flag tail regressions."""
    if max_p95_ratio is not None:
        _validate_positive_finite(max_p95_ratio, "max_p95_ratio")
    _validate_positive_finite(max_p99_ratio, "max_p99_ratio")
    _validate_positive_finite(max_p999_ratio, "max_p999_ratio")
    _validate_positive_finite(max_wcet_ratio, "max_wcet_ratio")
    if not math.isfinite(min_delta_ms) or min_delta_ms < 0.0:
        raise ValueError("min_delta_ms must be finite and >= 0.0")

    p95_ratio = _safe_ratio(current.p95_ms, baseline.p95_ms)
    p99_ratio = _safe_ratio(current.p99_ms, baseline.p99_ms)
    p999_ratio = _safe_ratio(current.p999_ms, baseline.p999_ms)
    max_ratio = _safe_ratio(current.max_ms, baseline.max_ms)

    reasons: list[str] = []
    if current.sample_count <= 0:
        reasons.append("current report has no samples")
    if baseline.sample_count <= 0:
        reasons.append("baseline report has no samples")

    if not reasons:
        checks: list[tuple[str, float, float, float, float | None]] = [
            ("p95", current.p95_ms, baseline.p95_ms, p95_ratio, max_p95_ratio),
            ("p99", current.p99_ms, baseline.p99_ms, p99_ratio, max_p99_ratio),
            ("p99.9", current.p999_ms, baseline.p999_ms, p999_ratio, max_p999_ratio),
            ("max_ms", current.max_ms, baseline.max_ms, max_ratio, max_wcet_ratio),
        ]
        for label, cur_val, base_val, ratio, limit in checks:
            if limit is None:
                continue
            delta = cur_val - base_val
            if ratio > limit and delta > min_delta_ms:
                reasons.append(
                    f"{label} regressed: current={cur_val:.4f}ms vs "
                    f"baseline={base_val:.4f}ms (ratio={ratio:.3f}x > {limit:.3f}x)"
                )

        if not allow_overrun_increase and current.overrun_rate > baseline.overrun_rate:
            reasons.append(
                f"overrun_rate regressed: current={current.overrun_rate:.4%} vs "
                f"baseline={baseline.overrun_rate:.4%}"
            )

    return RegressionResult(
        passed=len(reasons) == 0,
        baseline_p50_ms=baseline.p50_ms,
        current_p50_ms=current.p50_ms,
        baseline_p95_ms=baseline.p95_ms,
        current_p95_ms=current.p95_ms,
        baseline_p99_ms=baseline.p99_ms,
        current_p99_ms=current.p99_ms,
        baseline_p999_ms=baseline.p999_ms,
        current_p999_ms=current.p999_ms,
        baseline_max_ms=baseline.max_ms,
        current_max_ms=current.max_ms,
        p95_ratio=p95_ratio,
        p99_ratio=p99_ratio,
        p999_ratio=p999_ratio,
        max_ratio=max_ratio,
        reasons=tuple(reasons),
    )


class WCETGuard:
    """Fail-closed WCET & tail-latency guard backed by ``time.monotonic_ns()``."""

    def __init__(self, budget: WCETBudget) -> None:
        self.budget = budget
        self._samples_ms: list[float] = []

    @property
    def samples_ms(self) -> tuple[float, ...]:
        """Immutable snapshot of recorded execution-time samples in milliseconds."""
        return tuple(self._samples_ms)

    def reset(self) -> None:
        """Clear all recorded latency samples."""
        self._samples_ms.clear()

    def start(self) -> int:
        """Capture a monotonic nanosecond start timestamp."""
        return time.monotonic_ns()

    def stop(self, start_ns: int) -> float:
        """Record elapsed wall-clock time since ``start_ns`` in milliseconds."""
        elapsed_ns = time.monotonic_ns() - start_ns
        if elapsed_ns < 0:
            raise ValueError("elapsed time must be non-negative")
        return self.record_ns(elapsed_ns)

    def record_ns(self, duration_ns: int) -> float:
        """Record a duration in nanoseconds and return milliseconds."""
        if duration_ns < 0:
            raise ValueError("duration_ns must be non-negative")
        return self.record_ms(duration_ns / 1_000_000.0)

    def record_ms(self, duration_ms: float) -> float:
        """Record a duration in milliseconds."""
        if not math.isfinite(duration_ms) or duration_ms < 0.0:
            raise ValueError("duration_ms must be finite and non-negative")
        val = float(duration_ms)
        self._samples_ms.append(val)
        return val

    def measure_once(self, fn: Callable[[], T]) -> tuple[T, float]:
        """Execute ``fn`` once, record its monotonic wall-clock time, and return (result, ms)."""
        t0 = time.monotonic_ns()
        result = fn()
        elapsed_ms = (time.monotonic_ns() - t0) / 1_000_000.0
        self.record_ms(elapsed_ms)
        return result, elapsed_ms

    def measure(
        self,
        fn: Callable[[], Any],
        *,
        iterations: int = 50,
        warmup: int = 0,
        reset: bool = True,
    ) -> WCETReport:
        """Measure ``fn`` over ``iterations`` real monotonic timings and evaluate budget."""
        if iterations < 1:
            raise ValueError("iterations must be >= 1")
        if warmup < 0:
            raise ValueError("warmup must be >= 0")
        if reset:
            self.reset()
        for _ in range(warmup):
            fn()
        for _ in range(iterations):
            t0 = time.monotonic_ns()
            fn()
            elapsed_ms = (time.monotonic_ns() - t0) / 1_000_000.0
            self.record_ms(elapsed_ms)
        return self.evaluate()

    def evaluate(self, samples_ms: Sequence[float] | None = None) -> WCETReport:
        """Evaluate recorded or supplied latency samples against ``self.budget``."""
        raw = self._samples_ms if samples_ms is None else samples_ms
        if not raw:
            return WCETReport(
                sample_count=0,
                control_period_ms=self.budget.control_period_ms,
                min_ms=0.0,
                mean_ms=0.0,
                p50_ms=0.0,
                p95_ms=0.0,
                p99_ms=0.0,
                p999_ms=0.0,
                max_ms=0.0,
                jitter_ms=0.0,
                overrun_count=0,
                overrun_rate=1.0,
                passed=False,
                reasons=("no latency samples recorded",),
            )

        validated: list[float] = []
        for s in raw:
            if not math.isfinite(s) or s < 0.0:
                raise ValueError("all latency samples must be finite and non-negative")
            validated.append(float(s))

        ordered = sorted(validated)
        count = len(ordered)
        min_ms = ordered[0]
        max_ms = ordered[-1]
        mean_ms = math.fsum(ordered) / count
        p50_ms = compute_percentile(ordered, 50.0)
        p95_ms = compute_percentile(ordered, 95.0)
        p99_ms = compute_percentile(ordered, 99.0)
        p999_ms = compute_percentile(ordered, 99.9)
        jitter_ms = max(0.0, p99_ms - p50_ms)

        overrun_count = sum(1 for s in ordered if s > self.budget.control_period_ms)
        overrun_rate = overrun_count / count

        reasons: list[str] = []
        if overrun_rate > self.budget.max_overrun_rate:
            reasons.append(
                f"deadline overruns: {overrun_count}/{count} "
                f"({overrun_rate:.4%}) exceeded control_period_ms="
                f"{self.budget.control_period_ms:.4f}ms "
                f"(allowed rate <= {self.budget.max_overrun_rate:.4%})"
            )

        ceiling_checks: list[tuple[str, float, float | None]] = [
            ("p50_ms", p50_ms, self.budget.max_p50_ms),
            ("p95_ms", p95_ms, self.budget.max_p95_ms),
            ("p99_ms", p99_ms, self.budget.max_p99_ms),
            ("p999_ms", p999_ms, self.budget.max_p999_ms),
            ("max_ms", max_ms, self.budget.max_wcet_ms),
            ("jitter_ms", jitter_ms, self.budget.max_jitter_ms),
        ]
        for metric_name, observed, ceiling in ceiling_checks:
            if ceiling is not None and observed > ceiling:
                reasons.append(
                    f"{metric_name}={observed:.4f}ms exceeded budget ceiling "
                    f"{ceiling:.4f}ms"
                )

        return WCETReport(
            sample_count=count,
            control_period_ms=self.budget.control_period_ms,
            min_ms=min_ms,
            mean_ms=mean_ms,
            p50_ms=p50_ms,
            p95_ms=p95_ms,
            p99_ms=p99_ms,
            p999_ms=p999_ms,
            max_ms=max_ms,
            jitter_ms=jitter_ms,
            overrun_count=overrun_count,
            overrun_rate=overrun_rate,
            passed=len(reasons) == 0,
            reasons=tuple(reasons),
        )

    @staticmethod
    def check_regression(
        current: WCETReport,
        baseline: WCETReport,
        *,
        max_p95_ratio: float | None = None,
        max_p99_ratio: float = 1.25,
        max_p999_ratio: float = 1.35,
        max_wcet_ratio: float = 1.50,
        min_delta_ms: float = 0.0,
        allow_overrun_increase: bool = False,
    ) -> RegressionResult:
        """Compare a current WCETReport against a baseline report."""
        return check_regression(
            current,
            baseline,
            max_p95_ratio=max_p95_ratio,
            max_p99_ratio=max_p99_ratio,
            max_p999_ratio=max_p999_ratio,
            max_wcet_ratio=max_wcet_ratio,
            min_delta_ms=min_delta_ms,
            allow_overrun_increase=allow_overrun_increase,
        )
