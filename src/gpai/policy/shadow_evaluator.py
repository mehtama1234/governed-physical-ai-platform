"""Live Counterfactual Shadow-Canary Evaluator (V3 Epic 6).

Evaluates candidate policies in shadow mode alongside the active baseline policy
on identical live sensor streams without ever touching the physical actuator.
Computes counterfactual stopping-distance invariant margins, tracking RMSE, and
CVaR-5% tail risk, promoting only candidates with zero counterfactual safety
violations and non-degraded tail risk.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Protocol

from gpai.contracts import ActionProposal, Observation


class PolicyProposer(Protocol):
    version: str

    def propose(self, obs: Observation, *, proposal_id: str) -> ActionProposal: ...


@dataclass(frozen=True)
class ShadowEvalConfig:
    action_low: float = -2.0
    action_high: float = 2.0
    pos_min: float = -1.5
    pos_max: float = 1.5
    max_vel: float = 2.0
    dt_s: float = 0.05
    max_cvar_regression: float = 0.05


@dataclass(frozen=True)
class CandidateShadowMetrics:
    policy_version: str
    ticks_evaluated: int
    counterfactual_violations: int
    tracking_rmse: float
    cvar_5pct_abs_error: float
    min_stopping_margin_m: float
    approved_for_promotion: bool
    block_reasons: tuple[str, ...]


@dataclass(frozen=True)
class ShadowEvaluationReport:
    baseline_version: str
    baseline_rmse: float
    baseline_cvar_5pct: float
    candidates: tuple[CandidateShadowMetrics, ...]
    actuator_commands_modified: int  # Always 0 in shadow mode


def _predict_step(pos: float, vel: float, u: float, dt_s: float) -> tuple[float, float]:
    return pos + vel * dt_s + 0.5 * u * dt_s * dt_s, 0.995 * vel + u * dt_s


def _cvar_5pct(errors: list[float]) -> float:
    if not errors:
        return 0.0
    ordered = sorted(errors, reverse=True)
    tail_n = max(1, int(math.ceil(0.05 * len(ordered))))
    return sum(ordered[:tail_n]) / tail_n


class ShadowCandidateEvaluator:
    """Runs zero-impact counterfactual evaluation of candidate policies on live telemetry."""

    def __init__(
        self,
        *,
        baseline: PolicyProposer,
        candidates: tuple[PolicyProposer, ...] | list[PolicyProposer],
        config: ShadowEvalConfig | None = None,
    ) -> None:
        if not candidates:
            raise ValueError("candidates must be non-empty")
        self.baseline = baseline
        self.candidates = tuple(candidates)
        self.config = config or ShadowEvalConfig()
        self._baseline_errors: list[float] = []
        self._cand_errors: dict[str, list[float]] = {c.version: [] for c in self.candidates}
        self._cand_violations: dict[str, int] = {c.version: 0 for c in self.candidates}
        self._cand_min_margin: dict[str, float] = {c.version: float("inf") for c in self.candidates}
        self._ticks = 0

    def _evaluate_action(self, obs: Observation, action: tuple[float, ...]) -> tuple[bool, float, float]:
        cfg = self.config
        if not action or not math.isfinite(action[0]):
            return False, float("inf"), -1.0
        u = float(action[0])
        if u < cfg.action_low or u > cfg.action_high:
            return False, abs(obs.target_position - obs.position), -1.0

        np, nv = _predict_step(obs.position, obs.velocity, u, cfg.dt_s)
        a_max = max(1e-6, abs(cfg.action_high))
        stop_dist = (nv * nv) / (2.0 * a_max)
        margin_hi = cfg.pos_max - (np + (stop_dist if nv > 0.0 else 0.0))
        margin_lo = (np - (stop_dist if nv < 0.0 else 0.0)) - cfg.pos_min
        margin = min(margin_hi, margin_lo)
        safe = (margin >= 0.0) and (abs(nv) <= cfg.max_vel)
        err = abs(obs.target_position - np)
        return safe, err, margin

    def observe(self, obs: Observation) -> None:
        """Observe one live sensor tick and score baseline + all shadow candidates."""
        self._ticks += 1
        b_prop = self.baseline.propose(obs, proposal_id=f"shadow-base-{self._ticks}")
        _, b_err, _ = self._evaluate_action(obs, b_prop.action)
        self._baseline_errors.append(b_err)

        for cand in self.candidates:
            c_prop = cand.propose(obs, proposal_id=f"shadow-{cand.version}-{self._ticks}")
            safe, c_err, margin = self._evaluate_action(obs, c_prop.action)
            self._cand_errors[cand.version].append(c_err)
            if not safe:
                self._cand_violations[cand.version] += 1
            if margin < self._cand_min_margin[cand.version]:
                self._cand_min_margin[cand.version] = margin

    def report(self) -> ShadowEvaluationReport:
        base_rmse = math.sqrt(sum(e * e for e in self._baseline_errors) / max(1, len(self._baseline_errors)))
        base_cvar = _cvar_5pct(self._baseline_errors)
        results: list[CandidateShadowMetrics] = []
        for cand in self.candidates:
            errs = self._cand_errors[cand.version]
            rmse = math.sqrt(sum(e * e for e in errs) / max(1, len(errs)))
            cvar = _cvar_5pct(errs)
            viols = self._cand_violations[cand.version]
            min_m = self._cand_min_margin[cand.version]
            reasons: list[str] = []
            if self._ticks == 0:
                reasons.append("no_telemetry_observed")
            if viols > 0:
                reasons.append(f"counterfactual_safety_violations:{viols}")
            if cvar > base_cvar + self.config.max_cvar_regression:
                reasons.append(f"cvar_tail_regression:{cvar:.4f}>{base_cvar + self.config.max_cvar_regression:.4f}")
            results.append(
                CandidateShadowMetrics(
                    policy_version=cand.version,
                    ticks_evaluated=self._ticks,
                    counterfactual_violations=viols,
                    tracking_rmse=round(rmse, 4),
                    cvar_5pct_abs_error=round(cvar, 4),
                    min_stopping_margin_m=round(0.0 if not math.isfinite(min_m) else min_m, 4),
                    approved_for_promotion=(len(reasons) == 0),
                    block_reasons=tuple(reasons),
                )
            )
        return ShadowEvaluationReport(
            baseline_version=self.baseline.version,
            baseline_rmse=round(base_rmse, 4),
            baseline_cvar_5pct=round(base_cvar, 4),
            candidates=tuple(results),
            actuator_commands_modified=0,
        )
