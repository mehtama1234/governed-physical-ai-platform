"""Real monotonic wall-clock latency & jitter profiler (zero synthetic constants)."""

from __future__ import annotations

from dataclasses import dataclass
import math
import time


@dataclass(frozen=True)
class LatencyStats:
    count: int
    min_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    jitter_ms: float  # p99 - p50


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return sorted_vals[lo]
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


class LatencyProfiler:
    """Collect real wall-clock samples using time.monotonic_ns()."""

    def __init__(self) -> None:
        self._samples_ms: list[float] = []

    def start(self) -> int:
        return time.monotonic_ns()

    def stop(self, start_ns: int) -> float:
        elapsed_ms = (time.monotonic_ns() - start_ns) / 1_000_000.0
        self._samples_ms.append(elapsed_ms)
        return elapsed_ms

    def record_ms(self, value_ms: float) -> None:
        if not math.isfinite(value_ms) or value_ms < 0.0:
            raise ValueError("latency sample must be finite and non-negative")
        self._samples_ms.append(float(value_ms))

    def summary(self) -> LatencyStats:
        if not self._samples_ms:
            return LatencyStats(0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
        ordered = sorted(self._samples_ms)
        p50 = _percentile(ordered, 50.0)
        p95 = _percentile(ordered, 95.0)
        p99 = _percentile(ordered, 99.0)
        return LatencyStats(
            count=len(ordered),
            min_ms=round(ordered[0], 4),
            p50_ms=round(p50, 4),
            p95_ms=round(p95, 4),
            p99_ms=round(p99, 4),
            max_ms=round(ordered[-1], 4),
            jitter_ms=round(max(0.0, p99 - p50), 4),
        )
