"""GPAI v90.0.0 WS2: Temporal-Logic (STL) Multi-Robot Mission Planner & Formal Plan Gate.

Zero-dependency (Python 3.12 stdlib + internal ``gpai.common.crypto``) quantitative
Signal Temporal Logic (STL) AST, robustness evaluator, counterexample localizer,
formal mission plan gate, and HMAC-SHA256 signed OIF-v2 proof bundle exporter.

Quantitative STL Semantics (discrete time, finite horizon ``0 .. N - 1``):
  - ``Predicate(s, >=, c)``: ``rho = s[t] - c``  (and ``>`` uses ``s[t] - c``)
  - ``Predicate(s, <=, c)``: ``rho = c - s[t]``  (and ``<`` uses ``c - s[t]``)
  - ``Not(phi)``:            ``rho = -rho(phi, t)``
  - ``And(phi1, phi2)``:     ``rho = min(rho(phi1, t), rho(phi2, t))``
  - ``Or(phi1, phi2)``:      ``rho = max(rho(phi1, t), rho(phi2, t))``
  - ``Always(phi, a, b)``:   ``rho = min_{t' in [t+a, min(t+b, N-1)]} rho(phi, t')``
  - ``Eventually(phi,a,b)``: ``rho = max_{t' in [t+a, min(t+b, N-1)]} rho(phi, t')``
  - ``Until(phi1,phi2,a,b)``:
        ``rho = max_{t' in [t+a, min(t+b, N-1)]} min(rho(phi2, t'), min_{t'' in [t, t']} rho(phi1, t''))``

Safety Invariant:
  ``physical_execution_authorized`` is ALWAYS ``False`` across every verification
  verdict, counterexample, proof bundle, and benchmark suite output.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import math
from typing import Any, Literal, Union

from gpai.common.crypto import (
    canonical_json_bytes,
    hmac_sha256_hex,
    sha256_bytes,
    verify_hmac_sha256,
)

STL_MISSION_SUITE_SCHEMA = "gpai.v90.stl_mission.v1"
STL_VERDICT_SCHEMA = "gpai.v90.stl_mission.verdict.v1"
STL_COUNTEREXAMPLE_SCHEMA = "gpai.v90.stl_mission.counterexample.v1"
STL_PROOF_BUNDLE_SCHEMA = "gpai.v90.stl_mission.oif_v2_proof.v1"

DEFAULT_STL_SIGNING_KEY = "gpai-v90-stl-mission-gate-sim-hmac-channel"
INVALID_ROBUSTNESS_SENTINEL = -1e9

SUPPORTED_EMBODIMENTS: tuple[str, ...] = (
    "SO-ARM100",
    "XLeRobot",
    "Berkeley Humanoid Lite",
    "Quadrotor 3D",
)

PredicateOp = Literal[">=", "<=", ">", "<"]
_VALID_OPS: frozenset[str] = frozenset({">=", "<=", ">", "<"})

# Explicit fail-closed rejection reason codes
REASON_EMPTY_MISSION_ID = "EMPTY_MISSION_ID"
REASON_EMPTY_ROBOTS = "EMPTY_ROBOTS"
REASON_EMPTY_EMBODIMENTS = "EMPTY_EMBODIMENTS"
REASON_INVALID_DT = "INVALID_DT"
REASON_EMPTY_TRACE = "EMPTY_TRACE"
REASON_MISMATCHED_SIGNAL_LENGTHS = "MISMATCHED_SIGNAL_LENGTHS"
REASON_MISSING_REQUIRED_SIGNAL = "MISSING_REQUIRED_SIGNAL"
REASON_NON_FINITE_SIGNAL_VALUE = "NON_FINITE_SIGNAL_VALUE"
REASON_TEMPORAL_WINDOW_OUT_OF_BOUNDS = "TEMPORAL_WINDOW_OUT_OF_BOUNDS"
REASON_STL_SPEC_VIOLATED = "STL_SPEC_VIOLATED"
REASON_INVALID_MARGIN = "INVALID_MARGIN"


def _is_finite_real(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _validate_non_negative_interval(t_start: int, t_end: int, node_name: str) -> None:
    if isinstance(t_start, bool) or not isinstance(t_start, int) or t_start < 0:
        raise ValueError(f"{node_name}.t_start must be an int >= 0, got {t_start!r}")
    if isinstance(t_end, bool) or not isinstance(t_end, int) or t_end < t_start:
        raise ValueError(
            f"{node_name}.t_end must be an int >= t_start ({t_start}), got {t_end!r}"
        )


def _sanitize_for_canonical_json(obj: Any) -> Any:
    """Convert non-finite floats to deterministic string tags for digesting invalid traces."""
    if isinstance(obj, bool) or obj is None or isinstance(obj, (str, int)):
        return obj
    if isinstance(obj, float):
        if math.isnan(obj):
            return "__NON_FINITE_NAN__"
        if math.isinf(obj):
            return "__NON_FINITE_POS_INF__" if obj > 0 else "__NON_FINITE_NEG_INF__"
        return obj
    if isinstance(obj, dict):
        return {str(k): _sanitize_for_canonical_json(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_for_canonical_json(v) for v in obj]
    return str(obj)


# ---------------------------------------------------------------------------
# 1. Quantitative Signal Temporal Logic (STL) AST Nodes
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Predicate:
    """Atomic STL signal predicate ``signal_name <op> threshold``."""

    signal_name: str
    op: PredicateOp
    threshold: float

    def __post_init__(self) -> None:
        if not isinstance(self.signal_name, str) or not self.signal_name.strip():
            raise ValueError("Predicate.signal_name must be a non-empty string")
        if self.op not in _VALID_OPS:
            raise ValueError(f"Predicate.op must be one of {sorted(_VALID_OPS)}, got {self.op!r}")
        if not _is_finite_real(self.threshold):
            raise ValueError(f"Predicate.threshold must be finite real, got {self.threshold!r}")

    def format_formula(self) -> str:
        return f"({self.signal_name} {self.op} {float(self.threshold):g})"


@dataclass(frozen=True)
class Not:
    """STL logical negation ``NOT(child)``."""

    child: STLFormula

    def format_formula(self) -> str:
        return f"NOT({self.child.format_formula()})"


@dataclass(frozen=True)
class And:
    """STL conjunction ``(left AND right)``."""

    left: STLFormula
    right: STLFormula

    def format_formula(self) -> str:
        return f"({self.left.format_formula()} AND {self.right.format_formula()})"


@dataclass(frozen=True)
class Or:
    """STL disjunction ``(left OR right)``."""

    left: STLFormula
    right: STLFormula

    def format_formula(self) -> str:
        return f"({self.left.format_formula()} OR {self.right.format_formula()})"


@dataclass(frozen=True)
class Always:
    """STL globally / always operator ``G_[t_start, t_end](child)``."""

    child: STLFormula
    t_start: int
    t_end: int

    def __post_init__(self) -> None:
        _validate_non_negative_interval(self.t_start, self.t_end, "Always")

    def format_formula(self) -> str:
        return f"G_[{self.t_start},{self.t_end}]({self.child.format_formula()})"


@dataclass(frozen=True)
class Eventually:
    """STL finally / eventually operator ``F_[t_start, t_end](child)``."""

    child: STLFormula
    t_start: int
    t_end: int

    def __post_init__(self) -> None:
        _validate_non_negative_interval(self.t_start, self.t_end, "Eventually")

    def format_formula(self) -> str:
        return f"F_[{self.t_start},{self.t_end}]({self.child.format_formula()})"


@dataclass(frozen=True)
class Until:
    """STL bounded until operator ``(left U_[t_start, t_end] right)``."""

    left: STLFormula
    right: STLFormula
    t_start: int
    t_end: int

    def __post_init__(self) -> None:
        _validate_non_negative_interval(self.t_start, self.t_end, "Until")

    def format_formula(self) -> str:
        return (
            f"({self.left.format_formula()} "
            f"U_[{self.t_start},{self.t_end}] "
            f"{self.right.format_formula()})"
        )


STLFormula = Union[Predicate, Not, And, Or, Always, Eventually, Until]


def collect_required_signals(formula: STLFormula) -> set[str]:
    """Return the set of all signal names referenced by ``formula``."""
    if isinstance(formula, Predicate):
        return {formula.signal_name}
    if isinstance(formula, (Not, Always, Eventually)):
        return collect_required_signals(formula.child)
    if isinstance(formula, (And, Or, Until)):
        return collect_required_signals(formula.left) | collect_required_signals(formula.right)
    raise TypeError(f"Unsupported STLFormula node: {type(formula).__name__}")


def flatten_conjuncts(formula: STLFormula) -> list[STLFormula]:
    """Flatten top-level ``And`` nodes into an ordered list of conjuncts."""
    if isinstance(formula, And):
        return flatten_conjuncts(formula.left) + flatten_conjuncts(formula.right)
    return [formula]


def build_default_mission_spec(
    horizon_end: int,
    *,
    min_sep_m: float = 0.80,
    min_battery_soc_pct: float = 20.0,
    max_joint_torque_ratio: float = 0.95,
    handoff_target: float = 1.0,
) -> STLFormula:
    """Build the canonical composite multi-robot STL mission specification.

    ``G_[0,T](min_pairwise_sep_m >= 0.80) AND G_[0,T](min_battery_soc_pct >= 20.0)
      AND G_[0,T](max_joint_torque_ratio <= 0.95) AND F_[0,T](handoff_progress >= 1.0)``
    """
    t_end = max(0, int(horizon_end))
    sep_spec = Always(Predicate("min_pairwise_sep_m", ">=", min_sep_m), 0, t_end)
    batt_spec = Always(Predicate("min_battery_soc_pct", ">=", min_battery_soc_pct), 0, t_end)
    torque_spec = Always(
        Predicate("max_joint_torque_ratio", "<=", max_joint_torque_ratio), 0, t_end
    )
    handoff_spec = Eventually(Predicate("handoff_progress", ">=", handoff_target), 0, t_end)
    return And(And(sep_spec, batt_spec), And(torque_spec, handoff_spec))


# ---------------------------------------------------------------------------
# 2. Trace, Attribution, Counterexample, Verdict & Proof Bundle Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MissionPlanTrace:
    """Discrete-time multi-robot trajectory trace for formal STL evaluation."""

    mission_id: str
    robots: list[str]
    embodiments: list[str]
    dt_s: float
    signals: dict[str, list[float]]


@dataclass(frozen=True)
class _EvalWitness:
    robustness: float
    tick: int
    signal_name: str
    observed_value: float
    threshold: float
    op: PredicateOp


@dataclass(frozen=True)
class STLCounterexample:
    """Attribution record pinpointing the worst-case critical tick and signal."""

    schema_version: str
    mission_id: str
    critical_tick: int | None
    critical_time_s: float | None
    critical_signal: str | None
    observed_value: float | None
    threshold: float | None
    operator: str | None
    robustness: float
    valid_numeric: bool
    rejection_reasons: list[str]
    physical_execution_authorized: bool = False


@dataclass(frozen=True)
class STLMissionVerdict:
    """Formal mission plan gate verdict with quantitative robustness and attribution."""

    schema_version: str
    mission_id: str
    approved: bool
    satisfied: bool
    robustness: float
    valid_numeric: bool
    min_robustness_margin: float
    formula_str: str
    trace_length: int
    dt_s: float
    robots: list[str]
    embodiments: list[str]
    critical_tick: int | None
    critical_signal: str | None
    critical_value: float | None
    critical_threshold: float | None
    subformula_robustness: dict[str, float]
    counterexample: STLCounterexample | None
    rejection_reasons: list[str]
    physical_execution_authorized: bool = False


@dataclass(frozen=True)
class STLProofBundle:
    """HMAC-SHA256 signed OIF-v2 STL Mission Proof Bundle."""

    schema_version: str
    mission_id: str
    approved: bool
    robustness: float
    valid_numeric: bool
    formula_str: str
    trace_sha256: str
    verdict_sha256: str
    bundle_sha256: str
    oif_v2_signature: str
    verdict: dict[str, Any]
    physical_execution_authorized: bool = False


# ---------------------------------------------------------------------------
# 3. Quantitative STL Evaluator & Attribution Engine
# ---------------------------------------------------------------------------


class _TemporalWindowError(ValueError):
    """Raised when a temporal operator's window falls completely outside the trace."""


def _evaluate_stl_with_witness(
    formula: STLFormula,
    signals: dict[str, list[float]],
    t: int,
    trace_len: int,
) -> _EvalWitness:
    if isinstance(formula, Predicate):
        if t < 0 or t >= trace_len:
            raise _TemporalWindowError(f"Tick {t} out of bounds for trace length {trace_len}")
        val = float(signals[formula.signal_name][t])
        thr = float(formula.threshold)
        if formula.op in (">=", ">"):
            rho = val - thr
        else:
            rho = thr - val
        return _EvalWitness(
            robustness=rho,
            tick=t,
            signal_name=formula.signal_name,
            observed_value=val,
            threshold=thr,
            op=formula.op,
        )

    if isinstance(formula, Not):
        w = _evaluate_stl_with_witness(formula.child, signals, t, trace_len)
        return _EvalWitness(
            robustness=-w.robustness,
            tick=w.tick,
            signal_name=w.signal_name,
            observed_value=w.observed_value,
            threshold=w.threshold,
            op=w.op,
        )

    if isinstance(formula, And):
        wl = _evaluate_stl_with_witness(formula.left, signals, t, trace_len)
        wr = _evaluate_stl_with_witness(formula.right, signals, t, trace_len)
        return wl if wl.robustness <= wr.robustness else wr

    if isinstance(formula, Or):
        wl = _evaluate_stl_with_witness(formula.left, signals, t, trace_len)
        wr = _evaluate_stl_with_witness(formula.right, signals, t, trace_len)
        return wl if wl.robustness >= wr.robustness else wr

    if isinstance(formula, Always):
        lo = t + formula.t_start
        hi = min(t + formula.t_end, trace_len - 1)
        if lo >= trace_len or lo > hi:
            raise _TemporalWindowError(
                f"Always window [{t + formula.t_start}, {t + formula.t_end}] "
                f"empty for trace length {trace_len}"
            )
        best: _EvalWitness | None = None
        for t_prime in range(lo, hi + 1):
            w = _evaluate_stl_with_witness(formula.child, signals, t_prime, trace_len)
            if best is None or w.robustness < best.robustness:
                best = w
        assert best is not None
        return best

    if isinstance(formula, Eventually):
        lo = t + formula.t_start
        hi = min(t + formula.t_end, trace_len - 1)
        if lo >= trace_len or lo > hi:
            raise _TemporalWindowError(
                f"Eventually window [{t + formula.t_start}, {t + formula.t_end}] "
                f"empty for trace length {trace_len}"
            )
        best = None
        for t_prime in range(lo, hi + 1):
            w = _evaluate_stl_with_witness(formula.child, signals, t_prime, trace_len)
            if best is None or w.robustness > best.robustness:
                best = w
        assert best is not None
        return best

    if isinstance(formula, Until):
        lo = t + formula.t_start
        hi = min(t + formula.t_end, trace_len - 1)
        if lo >= trace_len or lo > hi:
            raise _TemporalWindowError(
                f"Until window [{t + formula.t_start}, {t + formula.t_end}] "
                f"empty for trace length {trace_len}"
            )
        best_outer: _EvalWitness | None = None
        running_left_min: _EvalWitness | None = None
        # Precompute running minimum of left from t up to lo - 1
        for t_pp in range(t, lo):
            wl = _evaluate_stl_with_witness(formula.left, signals, t_pp, trace_len)
            if running_left_min is None or wl.robustness < running_left_min.robustness:
                running_left_min = wl
        for t_prime in range(lo, hi + 1):
            wl = _evaluate_stl_with_witness(formula.left, signals, t_prime, trace_len)
            if running_left_min is None or wl.robustness < running_left_min.robustness:
                running_left_min = wl
            wr = _evaluate_stl_with_witness(formula.right, signals, t_prime, trace_len)
            assert running_left_min is not None
            inner = wr if wr.robustness <= running_left_min.robustness else running_left_min
            if best_outer is None or inner.robustness > best_outer.robustness:
                best_outer = inner
        assert best_outer is not None
        return best_outer

    raise TypeError(f"Unsupported STLFormula node: {type(formula).__name__}")


def evaluate_stl_robustness(
    formula: STLFormula,
    trace: MissionPlanTrace,
    t: int = 0,
) -> float:
    """Compute exact quantitative STL robustness ``rho(formula, trace, t)``.

    Raises ``ValueError`` on invalid trace or out-of-bounds temporal window.
    """
    reasons, trace_len = _validate_trace(trace, collect_required_signals(formula))
    if reasons:
        raise ValueError(f"Invalid trace for STL evaluation: {', '.join(reasons)}")
    return _evaluate_stl_with_witness(formula, trace.signals, t, trace_len).robustness


# ---------------------------------------------------------------------------
# 4. Strict Fail-Closed Trace Validator & Formal Mission Gate
# ---------------------------------------------------------------------------


def _validate_trace(
    trace: MissionPlanTrace,
    required_signals: set[str] | None = None,
) -> tuple[list[str], int]:
    """Validate a ``MissionPlanTrace`` fail-closed.

    Returns ``(rejection_reasons, trace_length)``.
    """
    reasons: list[str] = []

    if not isinstance(trace.mission_id, str) or not trace.mission_id.strip():
        reasons.append(f"{REASON_EMPTY_MISSION_ID}: mission_id must be a non-empty string")
    if not trace.robots or not all(isinstance(r, str) and r.strip() for r in trace.robots):
        reasons.append(f"{REASON_EMPTY_ROBOTS}: robots must be a non-empty list of IDs")
    if not trace.embodiments or not all(
        isinstance(e, str) and e.strip() for e in trace.embodiments
    ):
        reasons.append(
            f"{REASON_EMPTY_EMBODIMENTS}: embodiments must be a non-empty list of names"
        )
    if not _is_finite_real(trace.dt_s) or float(trace.dt_s) <= 0.0:
        reasons.append(f"{REASON_INVALID_DT}: dt_s must be finite and > 0, got {trace.dt_s!r}")

    if not isinstance(trace.signals, dict) or len(trace.signals) == 0:
        reasons.append(f"{REASON_EMPTY_TRACE}: signals dict is empty")
        return reasons, 0

    lengths: dict[str, int] = {}
    for sig_name, series in trace.signals.items():
        if not isinstance(series, (list, tuple)) or len(series) == 0:
            reasons.append(f"{REASON_EMPTY_TRACE}: signal '{sig_name}' is empty")
            lengths[sig_name] = 0
            continue
        lengths[sig_name] = len(series)
        for tick_idx, val in enumerate(series):
            if not _is_finite_real(val):
                reasons.append(
                    f"{REASON_NON_FINITE_SIGNAL_VALUE}: signal '{sig_name}' at tick "
                    f"{tick_idx} has non-finite value {val!r}"
                )
                break

    unique_lengths = set(lengths.values())
    if len(unique_lengths) > 1:
        reasons.append(
            f"{REASON_MISMATCHED_SIGNAL_LENGTHS}: signal lengths mismatch {lengths}"
        )

    trace_len = min(lengths.values()) if lengths else 0

    if required_signals is not None:
        missing = sorted(s for s in required_signals if s not in trace.signals)
        if missing:
            reasons.append(
                f"{REASON_MISSING_REQUIRED_SIGNAL}: missing required signal(s) {missing}"
            )

    return reasons, trace_len


class STLMissionVerifier:
    """Formal Temporal-Logic Mission Plan Gate & OIF-v2 Proof Bundle Exporter."""

    def __init__(
        self,
        *,
        min_robustness_margin: float = 0.0,
        strict_positive: bool = True,
        signing_key: str = DEFAULT_STL_SIGNING_KEY,
    ) -> None:
        if not _is_finite_real(min_robustness_margin) or float(min_robustness_margin) < 0.0:
            raise ValueError(
                f"min_robustness_margin must be finite >= 0.0, got {min_robustness_margin!r}"
            )
        if not isinstance(signing_key, str) or not signing_key:
            raise ValueError("signing_key must be a non-empty string")
        self._min_robustness_margin = float(min_robustness_margin)
        self._strict_positive = bool(strict_positive)
        self._signing_key = signing_key

    def verify(
        self,
        trace: MissionPlanTrace,
        formula: STLFormula | None = None,
        *,
        min_robustness_margin: float | None = None,
    ) -> STLMissionVerdict:
        """Evaluate ``trace`` against ``formula`` (or default composite mission spec)."""
        margin = (
            self._min_robustness_margin
            if min_robustness_margin is None
            else float(min_robustness_margin)
        )
        if not _is_finite_real(margin) or margin < 0.0:
            return self._fail_closed_verdict(
                trace=trace,
                formula_str=formula.format_formula() if formula is not None else "<default>",
                trace_len=0,
                margin=self._min_robustness_margin,
                reasons=[f"{REASON_INVALID_MARGIN}: margin must be finite >= 0.0"],
            )

        # Determine provisional trace length for default formula if needed
        if formula is None:
            provisional_len = (
                min((len(v) for v in trace.signals.values() if isinstance(v, (list, tuple))), default=0)
                if isinstance(trace.signals, dict) and trace.signals
                else 0
            )
            effective_formula = build_default_mission_spec(max(0, provisional_len - 1))
        else:
            effective_formula = formula

        formula_str = effective_formula.format_formula()
        required_signals = collect_required_signals(effective_formula)
        reasons, trace_len = _validate_trace(trace, required_signals)

        if reasons:
            return self._fail_closed_verdict(
                trace=trace,
                formula_str=formula_str,
                trace_len=trace_len,
                margin=margin,
                reasons=reasons,
            )

        try:
            witness = _evaluate_stl_with_witness(effective_formula, trace.signals, 0, trace_len)
            subformula_rho: dict[str, float] = {}
            for sub in flatten_conjuncts(effective_formula):
                sub_w = _evaluate_stl_with_witness(sub, trace.signals, 0, trace_len)
                subformula_rho[sub.format_formula()] = round(sub_w.robustness, 9)
        except _TemporalWindowError as exc:
            return self._fail_closed_verdict(
                trace=trace,
                formula_str=formula_str,
                trace_len=trace_len,
                margin=margin,
                reasons=[f"{REASON_TEMPORAL_WINDOW_OUT_OF_BOUNDS}: {exc}"],
            )

        rho = float(witness.robustness)
        if not math.isfinite(rho):
            return self._fail_closed_verdict(
                trace=trace,
                formula_str=formula_str,
                trace_len=trace_len,
                margin=margin,
                reasons=[f"{REASON_NON_FINITE_SIGNAL_VALUE}: non-finite robustness computed"],
            )

        if margin == 0.0 and self._strict_positive:
            satisfied = rho > 0.0
        else:
            satisfied = rho >= margin

        approved = bool(satisfied)
        rejection_reasons: list[str] = []
        counterexample: STLCounterexample | None = None

        if not approved:
            reason_msg = (
                f"{REASON_STL_SPEC_VIOLATED}: robustness={rho:.6f} failed margin "
                f"({'> 0.0' if (margin == 0.0 and self._strict_positive) else f'>= {margin:.6f}'}) "
                f"at tick {witness.tick} on signal '{witness.signal_name}' "
                f"(observed={witness.observed_value:.6f}, required {witness.op} {witness.threshold:.6f})"
            )
            rejection_reasons.append(reason_msg)
            counterexample = STLCounterexample(
                schema_version=STL_COUNTEREXAMPLE_SCHEMA,
                mission_id=trace.mission_id,
                critical_tick=witness.tick,
                critical_time_s=round(witness.tick * float(trace.dt_s), 6),
                critical_signal=witness.signal_name,
                observed_value=round(witness.observed_value, 9),
                threshold=round(witness.threshold, 9),
                operator=witness.op,
                robustness=round(rho, 9),
                valid_numeric=True,
                rejection_reasons=list(rejection_reasons),
                physical_execution_authorized=False,
            )

        return STLMissionVerdict(
            schema_version=STL_VERDICT_SCHEMA,
            mission_id=trace.mission_id,
            approved=approved,
            satisfied=satisfied,
            robustness=round(rho, 9),
            valid_numeric=True,
            min_robustness_margin=margin,
            formula_str=formula_str,
            trace_length=trace_len,
            dt_s=float(trace.dt_s),
            robots=list(trace.robots),
            embodiments=list(trace.embodiments),
            critical_tick=witness.tick,
            critical_signal=witness.signal_name,
            critical_value=round(witness.observed_value, 9),
            critical_threshold=round(witness.threshold, 9),
            subformula_robustness=subformula_rho,
            counterexample=counterexample,
            rejection_reasons=rejection_reasons,
            physical_execution_authorized=False,
        )

    def _fail_closed_verdict(
        self,
        *,
        trace: MissionPlanTrace,
        formula_str: str,
        trace_len: int,
        margin: float,
        reasons: list[str],
    ) -> STLMissionVerdict:
        safe_dt = float(trace.dt_s) if _is_finite_real(trace.dt_s) else 0.0
        counterexample = STLCounterexample(
            schema_version=STL_COUNTEREXAMPLE_SCHEMA,
            mission_id=str(trace.mission_id),
            critical_tick=None,
            critical_time_s=None,
            critical_signal=None,
            observed_value=None,
            threshold=None,
            operator=None,
            robustness=INVALID_ROBUSTNESS_SENTINEL,
            valid_numeric=False,
            rejection_reasons=list(reasons),
            physical_execution_authorized=False,
        )
        return STLMissionVerdict(
            schema_version=STL_VERDICT_SCHEMA,
            mission_id=str(trace.mission_id),
            approved=False,
            satisfied=False,
            robustness=INVALID_ROBUSTNESS_SENTINEL,
            valid_numeric=False,
            min_robustness_margin=margin,
            formula_str=formula_str,
            trace_length=trace_len,
            dt_s=safe_dt,
            robots=list(trace.robots) if isinstance(trace.robots, list) else [],
            embodiments=list(trace.embodiments) if isinstance(trace.embodiments, list) else [],
            critical_tick=None,
            critical_signal=None,
            critical_value=None,
            critical_threshold=None,
            subformula_robustness={},
            counterexample=counterexample,
            rejection_reasons=list(reasons),
            physical_execution_authorized=False,
        )

    def export_proof_bundle(
        self,
        verdict: STLMissionVerdict,
        trace: MissionPlanTrace,
    ) -> STLProofBundle:
        """Export an HMAC-SHA256 signed OIF-v2 STL Mission Proof Bundle."""
        trace_payload = _sanitize_for_canonical_json(asdict(trace))
        trace_sha256 = sha256_bytes(canonical_json_bytes(trace_payload))

        verdict_dict = asdict(verdict)
        verdict_dict["physical_execution_authorized"] = False
        if verdict_dict.get("counterexample") is not None:
            verdict_dict["counterexample"]["physical_execution_authorized"] = False
        verdict_sha256 = sha256_bytes(canonical_json_bytes(verdict_dict))

        signed_body = _proof_bundle_signed_body(
            schema_version=STL_PROOF_BUNDLE_SCHEMA,
            mission_id=verdict.mission_id,
            approved=verdict.approved,
            robustness=verdict.robustness,
            valid_numeric=verdict.valid_numeric,
            formula_str=verdict.formula_str,
            trace_sha256=trace_sha256,
            verdict_sha256=verdict_sha256,
            verdict=verdict_dict,
            physical_execution_authorized=False,
        )
        canonical_body = canonical_json_bytes(signed_body)
        bundle_sha256 = sha256_bytes(canonical_body)
        oif_v2_sig = hmac_sha256_hex(self._signing_key, canonical_body)

        return STLProofBundle(
            schema_version=STL_PROOF_BUNDLE_SCHEMA,
            mission_id=verdict.mission_id,
            approved=verdict.approved,
            robustness=verdict.robustness,
            valid_numeric=verdict.valid_numeric,
            formula_str=verdict.formula_str,
            trace_sha256=trace_sha256,
            verdict_sha256=verdict_sha256,
            bundle_sha256=bundle_sha256,
            oif_v2_signature=oif_v2_sig,
            verdict=verdict_dict,
            physical_execution_authorized=False,
        )


def _proof_bundle_signed_body(
    *,
    schema_version: str,
    mission_id: str,
    approved: bool,
    robustness: float,
    valid_numeric: bool,
    formula_str: str,
    trace_sha256: str,
    verdict_sha256: str,
    verdict: dict[str, Any],
    physical_execution_authorized: bool,
) -> dict[str, Any]:
    return {
        "schema_version": schema_version,
        "mission_id": mission_id,
        "approved": approved,
        "robustness": robustness,
        "valid_numeric": valid_numeric,
        "formula_str": formula_str,
        "trace_sha256": trace_sha256,
        "verdict_sha256": verdict_sha256,
        "verdict": verdict,
        "physical_execution_authorized": physical_execution_authorized,
    }


def verify_stl_proof_bundle(
    bundle: STLProofBundle | dict[str, Any],
    *,
    signing_key: str = DEFAULT_STL_SIGNING_KEY,
) -> bool:
    """Verify integrity, HMAC-SHA256 OIF-v2 signature, and safety invariants of a proof bundle."""
    data = asdict(bundle) if isinstance(bundle, STLProofBundle) else bundle
    if not isinstance(data, dict):
        return False

    # Hard safety boundary invariant
    if data.get("physical_execution_authorized") is not False:
        return False
    verdict_dict = data.get("verdict")
    if not isinstance(verdict_dict, dict):
        return False
    if verdict_dict.get("physical_execution_authorized") is not False:
        return False
    cex = verdict_dict.get("counterexample")
    if isinstance(cex, dict) and cex.get("physical_execution_authorized") is not False:
        return False

    try:
        expected_verdict_sha = sha256_bytes(canonical_json_bytes(verdict_dict))
        if data.get("verdict_sha256") != expected_verdict_sha:
            return False

        signed_body = _proof_bundle_signed_body(
            schema_version=str(data["schema_version"]),
            mission_id=str(data["mission_id"]),
            approved=bool(data["approved"]),
            robustness=float(data["robustness"]),
            valid_numeric=bool(data["valid_numeric"]),
            formula_str=str(data["formula_str"]),
            trace_sha256=str(data["trace_sha256"]),
            verdict_sha256=str(data["verdict_sha256"]),
            verdict=verdict_dict,
            physical_execution_authorized=bool(data["physical_execution_authorized"]),
        )
        canonical_body = canonical_json_bytes(signed_body)
        expected_bundle_sha = sha256_bytes(canonical_body)
        if data.get("bundle_sha256") != expected_bundle_sha:
            return False

        sig = data.get("oif_v2_signature")
        if not isinstance(sig, str) or len(sig) != 64:
            return False
        return verify_hmac_sha256(signing_key, canonical_body, sig)
    except (KeyError, TypeError, ValueError):
        return False


# ---------------------------------------------------------------------------
# 5. Deterministic v90.0.0 Benchmark Suite
# ---------------------------------------------------------------------------


def _build_nominal_signals(horizon: int = 25) -> dict[str, list[float]]:
    """Build deterministic nominal multi-robot mission telemetry (ticks 0..horizon-1)."""
    sep: list[float] = []
    batt: list[float] = []
    torque: list[float] = []
    handoff: list[float] = []
    for k in range(horizon):
        frac = k / max(1, horizon - 1)
        # Stays well above 0.80 m (min ~ 1.15 m)
        sep.append(round(1.45 - 0.30 * math.sin(math.pi * frac), 6))
        # Drains smoothly from 92% to 68% (well above 20%)
        batt.append(round(92.0 - 24.0 * frac, 6))
        # Peaks at 0.72 <= 0.95
        torque.append(round(0.42 + 0.30 * math.sin(math.pi * frac), 6))
        # Completes handoff cleanly at 1.05 >= 1.0
        handoff.append(round(1.05 * frac, 6))
    return {
        "min_pairwise_sep_m": sep,
        "min_battery_soc_pct": batt,
        "max_joint_torque_ratio": torque,
        "handoff_progress": handoff,
    }


def run_v90_stl_mission_suite() -> dict[str, Any]:
    """Run the 5-mission deterministic GPAI v90.0.0 WS2 STL Mission Gate suite."""
    verifier = STLMissionVerifier(
        min_robustness_margin=0.0,
        strict_positive=True,
        signing_key=DEFAULT_STL_SIGNING_KEY,
    )
    horizon = 25
    spec = build_default_mission_spec(horizon - 1)

    # Mission 1: Safe nominal cooperative handoff across all 4 embodiments
    s1 = _build_nominal_signals(horizon)
    t1 = MissionPlanTrace(
        mission_id="mission-01-nominal-cooperative-handoff",
        robots=["so-arm-01", "xlerobot-01", "bhl-01", "quad3d-01"],
        embodiments=list(SUPPORTED_EMBODIMENTS),
        dt_s=0.5,
        signals=s1,
    )

    # Mission 2: Pairwise separation breach (0.42 m < 0.80 m at tick 12)
    s2 = _build_nominal_signals(horizon)
    s2["min_pairwise_sep_m"][12] = 0.42
    t2 = MissionPlanTrace(
        mission_id="mission-02-pairwise-separation-breach",
        robots=["so-arm-02", "xlerobot-02", "quad3d-02"],
        embodiments=["SO-ARM100", "XLeRobot", "Quadrotor 3D"],
        dt_s=0.5,
        signals=s2,
    )

    # Mission 3: Battery reserve depletion (14.0% < 20.0% at tick 18)
    s3 = _build_nominal_signals(horizon)
    s3["min_battery_soc_pct"][18] = 14.0
    t3 = MissionPlanTrace(
        mission_id="mission-03-battery-reserve-depletion",
        robots=["bhl-03", "xlerobot-03"],
        embodiments=["Berkeley Humanoid Lite", "XLeRobot"],
        dt_s=0.5,
        signals=s3,
    )

    # Mission 4: Handoff liveness failure (F_[0,T](handoff_progress >= 1.0) never reached)
    s4 = _build_nominal_signals(horizon)
    s4["handoff_progress"] = [round(0.72 * (k / (horizon - 1)), 6) for k in range(horizon)]
    t4 = MissionPlanTrace(
        mission_id="mission-04-handoff-liveness-failure",
        robots=["so-arm-04", "bhl-04"],
        embodiments=["SO-ARM100", "Berkeley Humanoid Lite"],
        dt_s=0.5,
        signals=s4,
    )

    # Mission 5: Corrupt NaN sensor signal injection -> fail-closed rejected
    s5 = _build_nominal_signals(horizon)
    s5["max_joint_torque_ratio"][7] = float("nan")
    t5 = MissionPlanTrace(
        mission_id="mission-05-corrupt-nan-sensor-injection",
        robots=["quad3d-05", "so-arm-05"],
        embodiments=["Quadrotor 3D", "SO-ARM100"],
        dt_s=0.5,
        signals=s5,
    )

    traces = [t1, t2, t3, t4, t5]
    verdicts = [verifier.verify(tr, spec) for tr in traces]
    bundles = [verifier.export_proof_bundle(v, tr) for v, tr in zip(verdicts, traces)]

    bundles_verified = all(
        verify_stl_proof_bundle(b, signing_key=DEFAULT_STL_SIGNING_KEY) for b in bundles
    )

    # Negative tamper test on Mission 1 proof bundle
    tampered = asdict(bundles[0])
    tampered["robustness"] = float(tampered["robustness"]) + 1.0
    tamper_rejected = not verify_stl_proof_bundle(
        tampered, signing_key=DEFAULT_STL_SIGNING_KEY
    )

    v1, v2, v3, v4, v5 = verdicts
    fail_open_count = sum(1 for v in (v2, v3, v4, v5) if v.approved)

    checks: list[dict[str, Any]] = [
        {
            "name": "mission_1_nominal_approved",
            "passed": v1.approved is True and v1.robustness > 0.0 and v1.valid_numeric is True,
            "detail": f"approved={v1.approved}, rho={v1.robustness}",
        },
        {
            "name": "mission_2_separation_breach_localized",
            "passed": (
                v2.approved is False
                and v2.counterexample is not None
                and v2.counterexample.critical_tick == 12
                and v2.counterexample.critical_signal == "min_pairwise_sep_m"
                and math.isclose(v2.robustness, 0.42 - 0.80, abs_tol=1e-6)
            ),
            "detail": (
                f"approved={v2.approved}, tick={v2.critical_tick}, "
                f"signal={v2.critical_signal}, rho={v2.robustness}"
            ),
        },
        {
            "name": "mission_3_battery_depletion_localized",
            "passed": (
                v3.approved is False
                and v3.counterexample is not None
                and v3.counterexample.critical_tick == 18
                and v3.counterexample.critical_signal == "min_battery_soc_pct"
                and math.isclose(v3.robustness, 14.0 - 20.0, abs_tol=1e-6)
            ),
            "detail": (
                f"approved={v3.approved}, tick={v3.critical_tick}, "
                f"signal={v3.critical_signal}, rho={v3.robustness}"
            ),
        },
        {
            "name": "mission_4_handoff_liveness_rejected",
            "passed": (
                v4.approved is False
                and v4.counterexample is not None
                and v4.counterexample.critical_signal == "handoff_progress"
                and v4.robustness < 0.0
            ),
            "detail": (
                f"approved={v4.approved}, tick={v4.critical_tick}, "
                f"signal={v4.critical_signal}, rho={v4.robustness}"
            ),
        },
        {
            "name": "mission_5_nan_sensor_fail_closed",
            "passed": (
                v5.approved is False
                and v5.valid_numeric is False
                and any(REASON_NON_FINITE_SIGNAL_VALUE in r for r in v5.rejection_reasons)
            ),
            "detail": f"approved={v5.approved}, valid_numeric={v5.valid_numeric}",
        },
        {
            "name": "oif_v2_proof_bundles_verified",
            "passed": bundles_verified,
            "detail": f"verified_count={len(bundles)}",
        },
        {
            "name": "oif_v2_proof_tamper_rejected",
            "passed": tamper_rejected,
            "detail": f"tamper_rejected={tamper_rejected}",
        },
        {
            "name": "physical_execution_boundary_enforced",
            "passed": (
                all(v.physical_execution_authorized is False for v in verdicts)
                and all(b.physical_execution_authorized is False for b in bundles)
                and all(
                    v.counterexample.physical_execution_authorized is False
                    for v in verdicts
                    if v.counterexample is not None
                )
            ),
            "detail": "all verdicts, counterexamples, and bundles carry physical_execution_authorized=False",
        },
    ]

    all_passed = all(c["passed"] for c in checks) and fail_open_count == 0
    missions_serialized = [asdict(v) for v in verdicts]
    bundles_serialized = [asdict(b) for b in bundles]

    suite_digest = sha256_bytes(
        canonical_json_bytes(
            {
                "schema_version": STL_MISSION_SUITE_SCHEMA,
                "missions": missions_serialized,
                "proof_bundles": bundles_serialized,
                "physical_execution_authorized": False,
            }
        )
    )

    return {
        "schema_version": STL_MISSION_SUITE_SCHEMA,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "mission_count": len(verdicts),
        "approved_count": sum(1 for v in verdicts if v.approved),
        "rejected_count": sum(1 for v in verdicts if not v.approved),
        "embodiments_covered": list(SUPPORTED_EMBODIMENTS),
        "proof_bundles_verified": bundles_verified,
        "tamper_rejected": tamper_rejected,
        "suite_bundle_sha256": suite_digest,
        "checks": checks,
        "missions": missions_serialized,
        "proof_bundles": bundles_serialized,
        "physical_execution_authorized": False,
    }
