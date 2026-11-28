"""Canonical numeric and type validation helpers shared across all platform layers."""

from __future__ import annotations

import math
from typing import Any, Iterable


def is_finite_number(value: Any) -> bool:
    """Return True iff value is an int/float (excluding bool) and finite."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def all_finite(values: Iterable[Any]) -> bool:
    """Return True iff every element in values is a finite non-bool number."""
    return all(is_finite_number(v) for v in values)


def validate_positive_finite(value: Any, name: str) -> float:
    """Validate that value is a finite number > 0 and return float(value)."""
    if not is_finite_number(value) or float(value) <= 0.0:
        raise ValueError(f"{name} must be a positive finite number, got {value!r}")
    return float(value)


def validate_positive_int(value: Any, name: str) -> int:
    """Validate that value is an int (excluding bool) > 0."""
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    return value
