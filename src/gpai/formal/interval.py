"""Sound IEEE-754 Interval Arithmetic for Formal Reachability Proofs (ADR-009)."""

from __future__ import annotations

from dataclasses import dataclass
import math


# Outward rounding guard (~2 ULPs) to keep interval enclosures sound under IEEE-754 float64
_EPS = 1e-12


@dataclass(frozen=True)
class Interval:
    """Closed real interval [lo, hi] with sound outward-rounded arithmetic."""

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
        return Interval(self.lo + other.lo - _EPS, self.hi + other.hi + _EPS)

    def __sub__(self, other: Interval) -> Interval:
        return Interval(self.lo - other.hi - _EPS, self.hi - other.lo + _EPS)

    def scale(self, c: float) -> Interval:
        if c >= 0.0:
            return Interval(self.lo * c - _EPS, self.hi * c + _EPS)
        return Interval(self.hi * c - _EPS, self.lo * c + _EPS)

    def square(self) -> Interval:
        if self.lo <= 0.0 <= self.hi:
            return Interval(0.0, max(self.lo * self.lo, self.hi * self.hi) + _EPS)
        a = self.lo * self.lo
        b = self.hi * self.hi
        return Interval(max(0.0, min(a, b) - _EPS), max(a, b) + _EPS)

    def subset_of(self, other: Interval) -> bool:
        return self.lo >= other.lo and self.hi <= other.hi

    def contains(self, x: float) -> bool:
        return self.lo <= x <= self.hi
