"""Live shadow-mode and traffic-splitting canary controller (Stream 52).

Runs a baseline policy (actuating) alongside a candidate policy in shadow mode
(0% actuation) or gradual traffic-split canary mode (0%..100%), continuously
computing rolling action/tracking drift and safety-violation counts, and
triggering automatic fail-closed rollback to 0% canary on sustained drift
(<= 5 steps) or immediately on a single hard safety violation.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from enum import Enum
import math
import random
from typing import Any, Callable, Sequence

ActionLike = float | int | Sequence[float | int]
PolicyFn = Callable[[Any], ActionLike]
SafetyCheckerFn = Callable[[Any, tuple[float, ...]], bool]


class CanaryState(str, Enum):
    """Lifecycle state of the shadow/canary rollout."""

    SHADOW = "shadow"
    CANARY = "canary"
    PROMOTED = "promoted"
    ROLLED_BACK = "rolled_back"


@dataclass(frozen=True)
class CanaryConfig:
    """Configuration for :class:`ShadowCanaryController`.

    Defaults guarantee automatic fail-closed rollback within ``<= 5`` steps of
    sustained drift (``max_sustained_drift_steps=3``) and immediately on a
    single hard safety violation (``max_hard_safety_violations=1``).
    """

    initial_traffic_fraction: float = 0.0
    drift_window: int = 5
    action_drift_threshold: float = 0.25
    tracking_drift_threshold: float = 0.25
    max_sustained_drift_steps: int = 3
    max_hard_safety_violations: int = 1
    action_abs_limit: float | None = None
    ramp_schedule: tuple[float, ...] = (0.0, 0.25, 0.50, 1.0)
    traffic_split_mode: str = "deterministic"
    seed: int = 0

    def __post_init__(self) -> None:
        if not (0.0 <= self.initial_traffic_fraction <= 1.0):
            raise ValueError(
                "initial_traffic_fraction must be within [0.0, 1.0], "
                f"got {self.initial_traffic_fraction}"
            )
        if self.drift_window < 1:
            raise ValueError(f"drift_window must be >= 1, got {self.drift_window}")
        if self.action_drift_threshold <= 0.0 or not math.isfinite(
            self.action_drift_threshold
        ):
            raise ValueError(
                "action_drift_threshold must be positive and finite, "
                f"got {self.action_drift_threshold}"
            )
        if self.tracking_drift_threshold <= 0.0 or not math.isfinite(
            self.tracking_drift_threshold
        ):
            raise ValueError(
                "tracking_drift_threshold must be positive and finite, "
                f"got {self.tracking_drift_threshold}"
            )
        if not (1 <= self.max_sustained_drift_steps <= 5):
            raise ValueError(
                "max_sustained_drift_steps must be between 1 and 5 to satisfy "
                f"the <= 5 step rollback SLA, got {self.max_sustained_drift_steps}"
            )
        if self.max_hard_safety_violations < 1:
            raise ValueError(
                "max_hard_safety_violations must be >= 1, "
                f"got {self.max_hard_safety_violations}"
            )
        if self.action_abs_limit is not None and (
            self.action_abs_limit <= 0.0 or not math.isfinite(self.action_abs_limit)
        ):
            raise ValueError(
                "action_abs_limit must be positive and finite when provided, "
                f"got {self.action_abs_limit}"
            )
        if not self.ramp_schedule:
            raise ValueError("ramp_schedule must not be empty")
        prev = -1.0
        for stage in self.ramp_schedule:
            if not (0.0 <= stage <= 1.0):
                raise ValueError(
                    f"ramp_schedule entries must be in [0.0, 1.0], got {stage}"
                )
            if stage < prev:
                raise ValueError(
                    f"ramp_schedule must be non-decreasing, got {self.ramp_schedule}"
                )
            prev = stage
        if self.traffic_split_mode not in {"deterministic", "seeded_random"}:
            raise ValueError(
                "traffic_split_mode must be 'deterministic' or 'seeded_random', "
                f"got {self.traffic_split_mode!r}"
            )


@dataclass(frozen=True)
class CanaryStepResult:
    """Telemetry and actuation outcome for a single control step."""

    step_index: int
    state: CanaryState
    traffic_fraction: float
    actuated_source: str
    actuated_action: tuple[float, ...]
    baseline_action: tuple[float, ...]
    candidate_action: tuple[float, ...] | None
    action_drift: float
    rolling_action_drift: float
    tracking_drift: float
    rolling_tracking_drift: float
    sustained_drift_steps: int
    hard_safety_violation: bool
    safety_violation_count: int
    rollback_triggered: bool
    rollback_reason: str | None


@dataclass(frozen=True)
class CanarySummary:
    """Aggregate rollout telemetry for reporting and gate checks."""

    total_steps: int
    baseline_actuations: int
    candidate_actuations: int
    current_traffic_fraction: float
    state: CanaryState
    rolling_action_drift: float
    rolling_tracking_drift: float
    max_action_drift: float
    max_tracking_drift: float
    safety_violation_count: int
    sustained_drift_steps: int
    rolled_back: bool
    rollback_step: int | None
    rollback_reason: str | None


def _normalize_action(action: ActionLike) -> tuple[float, ...]:
    if isinstance(action, bool):
        raise TypeError("Action values must be numeric, not bool")
    if isinstance(action, (int, float)):
        return (float(action),)
    values = tuple(float(x) for x in action)
    if not values:
        raise ValueError("Action vector must not be empty")
    return values


def _l2_distance(a: tuple[float, ...], b: tuple[float, ...]) -> float:
    if len(a) != len(b):
        raise ValueError(
            f"Action dimension mismatch: baseline has {len(a)}, candidate has {len(b)}"
        )
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))


def _all_finite(values: tuple[float, ...]) -> bool:
    return all(math.isfinite(v) for v in values)


class ShadowCanaryController:
    """Live shadow-mode and traffic-splitting canary controller.

    Executes ``baseline`` and ``candidate`` policies side-by-side on each step.
    In shadow mode (``traffic_fraction == 0.0``), ``baseline`` always actuates
    while ``candidate`` divergence and safety are measured. During canary ramp,
    traffic is split according to ``traffic_fraction`` in ``[0.0, 1.0]``.

    Fail-closed rollback guarantees:
    - Any single hard safety violation (configurable via
      ``max_hard_safety_violations``, default ``1``) immediately rolls back to
      ``0.0`` canary traffic on that exact step and actuates ``baseline``.
    - Sustained action or tracking drift above configured thresholds for
      ``max_sustained_drift_steps`` (default ``3``, capped at ``<= 5``)
      automatically rolls back to ``0.0`` canary traffic and actuates
      ``baseline``.
    """

    def __init__(
        self,
        baseline: PolicyFn,
        candidate: PolicyFn,
        config: CanaryConfig | None = None,
        *,
        safety_checker: SafetyCheckerFn | None = None,
    ) -> None:
        self._baseline = baseline
        self._candidate = candidate
        self._config = config or CanaryConfig()
        self._safety_checker = safety_checker

        self._traffic_fraction: float = self._config.initial_traffic_fraction
        self._state: CanaryState = self._state_for_fraction(self._traffic_fraction)
        self._rng = random.Random(self._config.seed)
        self._phase_accumulator: float = 0.0

        self._step_index: int = 0
        self._baseline_actuations: int = 0
        self._candidate_actuations: int = 0
        self._action_drift_window: deque[float] = deque(
            maxlen=self._config.drift_window
        )
        self._tracking_drift_window: deque[float] = deque(
            maxlen=self._config.drift_window
        )
        self._max_action_drift: float = 0.0
        self._max_tracking_drift: float = 0.0
        self._sustained_drift_steps: int = 0
        self._safety_violation_count: int = 0
        self._rollback_step: int | None = None
        self._rollback_reason: str | None = None
        self._history: list[CanaryStepResult] = []

    @staticmethod
    def _state_for_fraction(fraction: float) -> CanaryState:
        if fraction <= 0.0:
            return CanaryState.SHADOW
        if fraction >= 1.0:
            return CanaryState.PROMOTED
        return CanaryState.CANARY

    @property
    def config(self) -> CanaryConfig:
        return self._config

    @property
    def state(self) -> CanaryState:
        return self._state

    @property
    def traffic_fraction(self) -> float:
        return self._traffic_fraction

    @property
    def rolled_back(self) -> bool:
        return self._state is CanaryState.ROLLED_BACK

    @property
    def rollback_reason(self) -> str | None:
        return self._rollback_reason

    @property
    def rollback_step(self) -> int | None:
        return self._rollback_step

    @property
    def safety_violation_count(self) -> int:
        return self._safety_violation_count

    @property
    def sustained_drift_steps(self) -> int:
        return self._sustained_drift_steps

    @property
    def history(self) -> tuple[CanaryStepResult, ...]:
        return tuple(self._history)

    @property
    def rolling_action_drift(self) -> float:
        if not self._action_drift_window:
            return 0.0
        return sum(self._action_drift_window) / len(self._action_drift_window)

    @property
    def rolling_tracking_drift(self) -> float:
        if not self._tracking_drift_window:
            return 0.0
        return sum(self._tracking_drift_window) / len(self._tracking_drift_window)

    def set_traffic_fraction(self, fraction: float) -> float:
        """Update the active canary traffic fraction in ``[0.0, 1.0]``."""
        if not (0.0 <= fraction <= 1.0):
            raise ValueError(f"traffic_fraction must be in [0.0, 1.0], got {fraction}")
        if self.rolled_back and fraction > 0.0:
            raise RuntimeError(
                "Cannot increase traffic_fraction after fail-closed rollback "
                f"({self._rollback_reason})"
            )
        self._traffic_fraction = float(fraction)
        self._phase_accumulator = 0.0
        if not self.rolled_back:
            self._state = self._state_for_fraction(self._traffic_fraction)
        return self._traffic_fraction

    def advance_ramp(self) -> float:
        """Advance to the next stage in ``config.ramp_schedule``."""
        if self.rolled_back:
            raise RuntimeError(
                "Cannot advance ramp after fail-closed rollback "
                f"({self._rollback_reason})"
            )
        if self._sustained_drift_steps > 0:
            raise RuntimeError(
                "Cannot advance ramp while drift threshold is actively breached"
            )
        for stage in self._config.ramp_schedule:
            if stage > self._traffic_fraction + 1e-12:
                return self.set_traffic_fraction(stage)
        return self._traffic_fraction

    def trigger_rollback(self, reason: str) -> None:
        """Force an immediate fail-closed rollback to 0% canary traffic."""
        if not self.rolled_back:
            self._rollback_step = self._step_index
            self._rollback_reason = reason
        self._traffic_fraction = 0.0
        self._phase_accumulator = 0.0
        self._state = CanaryState.ROLLED_BACK

    def _should_route_candidate(self) -> bool:
        if self.rolled_back or self._traffic_fraction <= 0.0:
            return False
        if self._traffic_fraction >= 1.0:
            return True
        if self._config.traffic_split_mode == "seeded_random":
            return self._rng.random() < self._traffic_fraction
        # Deterministic phase accumulator hits exact split ratios cleanly.
        self._phase_accumulator += self._traffic_fraction
        if self._phase_accumulator >= 1.0 - 1e-12:
            self._phase_accumulator -= 1.0
            return True
        return False

    def _evaluate_candidate_safety(
        self,
        observation: Any,
        candidate_action: tuple[float, ...] | None,
        candidate_error: str | None,
        explicit_violation: bool,
    ) -> tuple[bool, str | None]:
        if explicit_violation:
            return True, "hard_safety_violation:explicit"
        if candidate_error is not None or candidate_action is None:
            return True, f"hard_safety_violation:candidate_exception:{candidate_error}"
        if not _all_finite(candidate_action):
            return True, "hard_safety_violation:non_finite_action"
        if self._config.action_abs_limit is not None:
            limit = self._config.action_abs_limit
            if any(abs(v) > limit for v in candidate_action):
                return (
                    True,
                    f"hard_safety_violation:action_abs_limit_exceeded({limit})",
                )
        if self._safety_checker is not None:
            try:
                is_safe = bool(self._safety_checker(observation, candidate_action))
            except Exception as exc:  # pragma: no cover - defensive fail-closed
                return (
                    True,
                    f"hard_safety_violation:safety_checker_error:{type(exc).__name__}",
                )
            if not is_safe:
                return True, "hard_safety_violation:safety_checker_rejected"
        return False, None

    def step(
        self,
        observation: Any,
        *,
        reference_action: ActionLike | None = None,
        baseline_tracking_error: float | None = None,
        candidate_tracking_error: float | None = None,
        candidate_safety_violation: bool = False,
    ) -> CanaryStepResult:
        """Execute one live shadow/canary control step.

        Args:
            observation: Current plant/environment observation passed to both
                ``baseline`` and ``candidate``.
            reference_action: Optional ground-truth/reference action used to
                compute tracking drift ``max(0, err_cand - err_base)``.
            baseline_tracking_error: Optional scalar tracking error for the
                baseline policy (used with ``candidate_tracking_error``).
            candidate_tracking_error: Optional scalar tracking error for the
                candidate policy.
            candidate_safety_violation: Optional explicit hard safety violation
                flag for fault-injection testing or external safety monitors.
        """
        self._step_index += 1
        step_idx = self._step_index

        baseline_action = _normalize_action(self._baseline(observation))
        if not _all_finite(baseline_action):
            raise ValueError("Baseline policy produced non-finite action")

        candidate_action: tuple[float, ...] | None = None
        candidate_error: str | None = None
        try:
            candidate_action = _normalize_action(self._candidate(observation))
            if len(candidate_action) != len(baseline_action):
                candidate_error = (
                    f"dimension_mismatch({len(candidate_action)}!={len(baseline_action)})"
                )
                candidate_action = None
        except Exception as exc:
            candidate_error = f"{type(exc).__name__}: {exc}"

        hard_violation, violation_reason = self._evaluate_candidate_safety(
            observation,
            candidate_action,
            candidate_error,
            candidate_safety_violation,
        )

        rollback_triggered = False
        step_rollback_reason: str | None = None

        if hard_violation:
            self._safety_violation_count += 1
            if (
                not self.rolled_back
                and self._safety_violation_count
                >= self._config.max_hard_safety_violations
            ):
                rollback_triggered = True
                step_rollback_reason = violation_reason or "hard_safety_violation"
                self.trigger_rollback(step_rollback_reason)

        # Compute instantaneous and rolling action/tracking drift.
        if candidate_action is not None and _all_finite(candidate_action):
            action_drift = _l2_distance(candidate_action, baseline_action)
        else:
            action_drift = self._config.action_drift_threshold * 10.0

        tracking_drift = 0.0
        if (
            baseline_tracking_error is not None
            and candidate_tracking_error is not None
        ):
            tracking_drift = max(
                0.0, float(candidate_tracking_error) - float(baseline_tracking_error)
            )
        elif reference_action is not None and candidate_action is not None:
            ref = _normalize_action(reference_action)
            base_err = _l2_distance(baseline_action, ref)
            cand_err = _l2_distance(candidate_action, ref)
            tracking_drift = max(0.0, cand_err - base_err)

        self._action_drift_window.append(action_drift)
        self._tracking_drift_window.append(tracking_drift)
        self._max_action_drift = max(self._max_action_drift, action_drift)
        self._max_tracking_drift = max(self._max_tracking_drift, tracking_drift)

        rolling_action = self.rolling_action_drift
        rolling_tracking = self.rolling_tracking_drift

        action_breach = (
            action_drift > self._config.action_drift_threshold
            or rolling_action > self._config.action_drift_threshold
        )
        tracking_breach = (
            tracking_drift > self._config.tracking_drift_threshold
            or rolling_tracking > self._config.tracking_drift_threshold
        )

        if action_breach or tracking_breach:
            self._sustained_drift_steps += 1
        else:
            self._sustained_drift_steps = 0

        if (
            not self.rolled_back
            and self._sustained_drift_steps >= self._config.max_sustained_drift_steps
        ):
            rollback_triggered = True
            breach_kind = (
                "action_and_tracking"
                if (action_breach and tracking_breach)
                else ("action" if action_breach else "tracking")
            )
            step_rollback_reason = (
                f"sustained_drift:{breach_kind}"
                f"(steps={self._sustained_drift_steps},"
                f"rolling_action={rolling_action:.4f},"
                f"rolling_tracking={rolling_tracking:.4f})"
            )
            self.trigger_rollback(step_rollback_reason)

        # Fail-closed actuation selection: never actuate candidate if rolled
        # back, on a safety violation step, or if candidate is unavailable.
        route_candidate = (
            not hard_violation
            and candidate_action is not None
            and self._should_route_candidate()
        )
        if route_candidate and candidate_action is not None:
            actuated_source = "candidate"
            actuated_action = candidate_action
            self._candidate_actuations += 1
        else:
            actuated_source = "baseline"
            actuated_action = baseline_action
            self._baseline_actuations += 1

        result = CanaryStepResult(
            step_index=step_idx,
            state=self._state,
            traffic_fraction=self._traffic_fraction,
            actuated_source=actuated_source,
            actuated_action=actuated_action,
            baseline_action=baseline_action,
            candidate_action=candidate_action,
            action_drift=action_drift,
            rolling_action_drift=rolling_action,
            tracking_drift=tracking_drift,
            rolling_tracking_drift=rolling_tracking,
            sustained_drift_steps=self._sustained_drift_steps,
            hard_safety_violation=hard_violation,
            safety_violation_count=self._safety_violation_count,
            rollback_triggered=rollback_triggered,
            rollback_reason=step_rollback_reason,
        )
        self._history.append(result)
        return result

    def summary(self) -> CanarySummary:
        """Return an immutable snapshot of aggregate rollout metrics."""
        return CanarySummary(
            total_steps=self._step_index,
            baseline_actuations=self._baseline_actuations,
            candidate_actuations=self._candidate_actuations,
            current_traffic_fraction=self._traffic_fraction,
            state=self._state,
            rolling_action_drift=self.rolling_action_drift,
            rolling_tracking_drift=self.rolling_tracking_drift,
            max_action_drift=self._max_action_drift,
            max_tracking_drift=self._max_tracking_drift,
            safety_violation_count=self._safety_violation_count,
            sustained_drift_steps=self._sustained_drift_steps,
            rolled_back=self.rolled_back,
            rollback_step=self._rollback_step,
            rollback_reason=self._rollback_reason,
        )
