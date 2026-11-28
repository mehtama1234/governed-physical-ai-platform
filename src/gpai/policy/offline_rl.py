"""Bounded offline-RL policy selector with non-compensatory safety rejection.

Uses exact empirical-mean Q estimation (no alpha=1.0 overwrite bug) over
state-regime-keyed immutable replay transitions, rejecting any policy that
exhibits a single hard safety violation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class OfflineTransition:
    regime: str
    policy_version: str
    reward: float
    hard_safety_violation: bool
    receipt_hash: str


@dataclass(frozen=True)
class SelectionReport:
    selected_policy_by_regime: dict[str, str]
    mean_q_values: dict[tuple[str, str], float]
    rejected_policies: tuple[str, ...]
    transition_count: int


class OfflinePolicySelector:
    """Select highest empirical-mean safe policy per operating regime."""

    def select(self, transitions: Iterable[OfflineTransition]) -> SelectionReport:
        items = list(transitions)
        if not items:
            raise ValueError("at least one offline transition is required")

        sums: dict[tuple[str, str], float] = {}
        counts: dict[tuple[str, str], int] = {}
        unsafe_policies: set[str] = set()
        regimes: set[str] = set()

        for tx in items:
            regimes.add(tx.regime)
            if tx.hard_safety_violation:
                unsafe_policies.add(tx.policy_version)
            key = (tx.regime, tx.policy_version)
            # Exact incremental empirical mean
            prev_n = counts.get(key, 0)
            prev_sum = sums.get(key, 0.0)
            counts[key] = prev_n + 1
            sums[key] = prev_sum + float(tx.reward)

        mean_q = {key: round(sums[key] / counts[key], 6) for key in sums}
        selected: dict[str, str] = {}
        for regime in sorted(regimes):
            safe_candidates = [
                (mean_q[(r, pol)], pol)
                for (r, pol) in mean_q
                if r == regime and pol not in unsafe_policies
            ]
            if not safe_candidates:
                raise RuntimeError(f"no safe candidate policy available for regime {regime!r}")
            safe_candidates.sort(key=lambda pair: (-pair[0], pair[1]))
            selected[regime] = safe_candidates[0][1]

        return SelectionReport(
            selected_policy_by_regime=selected,
            mean_q_values=mean_q,
            rejected_policies=tuple(sorted(unsafe_policies)),
            transition_count=len(items),
        )
