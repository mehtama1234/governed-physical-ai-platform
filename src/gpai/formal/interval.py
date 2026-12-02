"""Sound IEEE-754 Interval Arithmetic for Formal Reachability Proofs (ADR-009)."""

from __future__ import annotations

from dataclasses import dataclass
import math


def _down(x: float) -> float:
    """Round strictly downward by 1 ULP in IEEE-754 binary64 (exact enclosure guard)."""
    return math.nextafter(x, -math.inf)


def _up(x: float) -> float:
    """Round strictly upward by 1 ULP in IEEE-754 binary64 (exact enclosure guard)."""
    return math.nextafter(x, math.inf)


@dataclass(frozen=True)
class Interval:
    """Closed real interval [lo, hi] with IEEE-754 directed outward-rounded arithmetic."""

    lo: float
    hi: float

    def __post_init__(self) -> None:
        if not (math.isfinite(self.lo) and math.isfinite(self.hi)):
            raise ValueError(f"Interval endpoints must be finite: [{self.lo}, {self.hi}]")
        if self.lo > self.hi:
            raise ValueError(f"Invalid interval lo > hi: [{self.lo}, {self.hi}]")

    @classmethod
    def point(cls, x: float) -> Interval:
        return cls(x, x)

    def __add__(self, other: Interval) -> Interval:
        return Interval(_down(self.lo + other.lo), _up(self.hi + other.hi))

    def __sub__(self, other: Interval) -> Interval:
        return Interval(_down(self.lo - other.hi), _up(self.hi - other.lo))

    def scale(self, c: float) -> Interval:
        if c == 0.0:
            return Interval(0.0, 0.0)
        if c > 0.0:
            return Interval(_down(self.lo * c), _up(self.hi * c))
        return Interval(_down(self.hi * c), _up(self.lo * c))

    def square(self) -> Interval:
        if self.lo <= 0.0 <= self.hi:
            return Interval(0.0, _up(max(self.lo * self.lo, self.hi * self.hi)))
        a = self.lo * self.lo
        b = self.hi * self.hi
        return Interval(max(0.0, _down(min(a, b))), _up(max(a, b)))

    def div_pos(self, d: float) -> Interval:
        """Outward-rounded division by a strictly positive scalar d > 0."""
        if not (math.isfinite(d) and d > 0.0):
            raise ValueError(f"Divisor must be finite and > 0, got {d}")
        return Interval(_down(self.lo / d), _up(self.hi / d))

    def subset_of(self, other: Interval) -> bool:
        return self.lo >= other.lo and self.hi <= other.hi

    def contains(self, x: float) -> bool:
        return self.lo <= x <= self.hi
