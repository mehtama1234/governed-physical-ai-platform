"""Canonical deterministic math and percentile helpers shared across all layers."""

from __future__ import annotations

import math
from typing import Sequence


def clamp(value: float, lo: float, hi: float) -> float:
    """Clamp value into closed interval [lo, hi]."""
    if lo > hi:
        raise ValueError(f"clamp lower bound {lo} exceeds upper bound {hi}")
    return lo if value < lo else (hi if value > hi else value)


def dot(a: Sequence[float], b: Sequence[float]) -> float:
    """Exact inner product of two equal-length vectors."""
    if len(a) != len(b):
        raise ValueError(f"vector length mismatch: {len(a)} != {len(b)}")
    return sum(x * y for x, y in zip(a, b))


def vec_norm(v: Sequence[float]) -> float:
    """Euclidean L2 norm of vector v."""
    return math.sqrt(sum(x * x for x in v))


def compute_percentile(sorted_values: Sequence[float], pct: float) -> float:
    """Compute linear-interpolated percentile (0 <= pct <= 100) on pre-sorted values."""
    if not (0.0 <= pct <= 100.0):
        raise ValueError(f"percentile must be in [0, 100], got {pct}")
    if not sorted_values:
        return 0.0
    idx = (len(sorted_values) - 1) * (pct / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return float(sorted_values[lo])
    frac = idx - lo
    return float(sorted_values[lo]) * (1.0 - frac) + float(sorted_values[hi]) * frac
