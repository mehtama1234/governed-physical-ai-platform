"""Wave 7 Stream 16: Multi-Step Long-Horizon Surrogate Rollout Evaluator.

Implements open-loop autoregressive rollout verification across horizons
``(1, 10, 50, 100)`` steps to catch the PIML ``CL-008`` failure mode:
surrogates that achieve tiny 1-step teacher-forced error (``< 0.01``) yet
accumulate bias or inject unphysical energy and diverge catastrophically
over 50--100 autoregressive steps.

Pure Python 3.12 stdlib (``math``). Fails closed on any ceiling violation or
non-finite (``NaN``, ``+/-inf``, ``OverflowError``) divergence.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
import math


REQUIRED_HORIZONS: tuple[int, ...] = (1, 10, 50, 100)
MAX_HORIZON: int = REQUIRED_HORIZONS[-1]

ControlInput = float | Sequence[float]
StepFn = Callable[[tuple[float, ...], ControlInput, float], Sequence[float]]


class RolloutConfigError(ValueError):
    """Raised when rollout gate configuration or invocation arguments are invalid."""


def _is_finite_number(value: object) -> bool:
    """Return True iff *value* is an int/float (excluding bool) and finite."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _validate_control_finite(control: ControlInput) -> bool:
    """Return True iff a scalar or sequence control input contains only finite numbers."""
    if isinstance(control, (int, float)) and not isinstance(control, bool):
        return math.isfinite(control)
    if isinstance(control, Sequence) and not isinstance(control, (str, bytes)):
        return len(control) > 0 and all(_is_finite_number(c) for c in control)
    return False


def _validate_state_finite(state: Sequence[float]) -> bool:
    """Return True iff every component of *state* is a finite number."""
    return all(_is_finite_number(v) for v in state)


@dataclass(frozen=True)
class RolloutGateConfig:
    """Explicit open-loop RMSE ceiling gates for horizons 1, 10, 50, and 100 steps."""

    max_1step_rmse: float = 0.01
    max_10step_rmse: float = 0.05
    max_50step_rmse: float = 0.25
    max_100step_rmse: float = 0.50

    def __post_init__(self) -> None:
        fields = (
            ("max_1step_rmse", self.max_1step_rmse),
            ("max_10step_rmse", self.max_10step_rmse),
            ("max_50step_rmse", self.max_50step_rmse),
            ("max_100step_rmse", self.max_100step_rmse),
        )
        for name, value in fields:
            if not _is_finite_number(value):
                raise RolloutConfigError(f"{name} must be a finite number, got {value!r}")
            if float(value) <= 0.0:
                raise RolloutConfigError(f"{name} must be strictly positive, got {value!r}")

    def ceilings(self) -> dict[int, float]:
        """Return mapping from horizon step count to its configured RMSE ceiling."""
        return {
            1: float(self.max_1step_rmse),
            10: float(self.max_10step_rmse),
            50: float(self.max_50step_rmse),
            100: float(self.max_100step_rmse),
        }

    def ceiling_name(self, horizon: int) -> str:
        """Return the config attribute name for *horizon*."""
        names = {
            1: "max_1step_rmse",
            10: "max_10step_rmse",
            50: "max_50step_rmse",
            100: "max_100step_rmse",
        }
        if horizon not in names:
            raise RolloutConfigError(f"Unsupported horizon {horizon!r}; expected one of {REQUIRED_HORIZONS}")
        return names[horizon]


@dataclass(frozen=True)
class HorizonMetrics:
    """Exact open-loop rollout error statistics and gate verdict at a single horizon."""

    horizon: int
    rmse: float
    max_error: float
    endpoint_l2_error: float
    ceiling: float
    passed: bool
    reason: str


@dataclass(frozen=True)
class RolloutHorizonReport:
    """Aggregate multi-step rollout verification report across horizons 1, 10, 50, and 100."""

    passed: bool
    horizons: tuple[int, ...]
    metrics: dict[int, HorizonMetrics]
    failing_horizons: tuple[int, ...]
    failure_reasons: tuple[str, ...]
    non_finite_detected: bool
    first_non_finite_step: int | None
    cl008_short_horizon_masking: bool
    steps_evaluated: int
    config: RolloutGateConfig

    @property
    def rmse_1step(self) -> float:
        return self.metrics[1].rmse

    @property
    def rmse_10step(self) -> float:
        return self.metrics[10].rmse

    @property
    def rmse_50step(self) -> float:
        return self.metrics[50].rmse

    @property
    def rmse_100step(self) -> float:
        return self.metrics[100].rmse

    @property
    def max_error_1step(self) -> float:
        return self.metrics[1].max_error

    @property
    def max_error_10step(self) -> float:
        return self.metrics[10].max_error

    @property
    def max_error_50step(self) -> float:
        return self.metrics[50].max_error

    @property
    def max_error_100step(self) -> float:
        return self.metrics[100].max_error


def evaluate_long_horizon_rollout(
    initial_state: Sequence[float],
    controls: Sequence[ControlInput],
    true_step_fn: StepFn,
    surrogate_step_fn: StepFn,
    *,
    dt: float = 0.05,
    config: RolloutGateConfig | None = None,
) -> RolloutHorizonReport:
    """Evaluate open-loop autoregressive surrogate rollout at horizons 1, 10, 50, and 100.

    The ground-truth dynamics ``true_step_fn`` and surrogate ``surrogate_step_fn``
    are rolled out independently in open loop from the same ``initial_state``:

    - Ground truth: ``x_true[k] = true_step_fn(x_true[k-1], u[k-1], dt)``
    - Surrogate:    ``x_pred[k] = surrogate_step_fn(x_pred[k-1], u[k-1], dt)``

    At each horizon ``H`` in ``(1, 10, 50, 100)``, this computes:
    - ``rmse``: exact elementwise RMSE over all steps ``1..H`` and state dimensions ``d``:
      ``sqrt(sum_{k=1..H} sum_{j=0..d-1} (x_pred[k][j] - x_true[k][j])^2 / (H * d))``
    - ``max_error``: maximum absolute component error across steps ``1..H``
    - ``endpoint_l2_error``: Euclidean L2 state error at step ``H``

    Fails closed (``passed=False``) if any horizon RMSE exceeds its configured
    ceiling or if any non-finite value (``NaN``, ``+/-inf``) or ``OverflowError``
    occurs during rollout.
    """
    cfg = config if config is not None else RolloutGateConfig()
    if not _is_finite_number(dt) or float(dt) <= 0.0:
        raise RolloutConfigError(f"dt must be a strictly positive finite number, got {dt!r}")
    if isinstance(initial_state, (str, bytes)) or len(initial_state) == 0:
        raise RolloutConfigError("initial_state must be a non-empty sequence of numbers")
    if isinstance(controls, (str, bytes)) or len(controls) < MAX_HORIZON:
        raise RolloutConfigError(
            f"controls must contain at least {MAX_HORIZON} steps, got {len(controls)}"
        )

    dim = len(initial_state)
    dt_f = float(dt)
    ceilings = cfg.ceilings()

    if not _validate_state_finite(initial_state):
        metrics: dict[int, HorizonMetrics] = {}
        reasons: list[str] = []
        for h in REQUIRED_HORIZONS:
            reason = f"horizon={h}: non-finite initial_state detected at step=0"
            metrics[h] = HorizonMetrics(
                horizon=h,
                rmse=math.inf,
                max_error=math.inf,
                endpoint_l2_error=math.inf,
                ceiling=ceilings[h],
                passed=False,
                reason=reason,
            )
            reasons.append(reason)
        return RolloutHorizonReport(
            passed=False,
            horizons=REQUIRED_HORIZONS,
            metrics=metrics,
            failing_horizons=REQUIRED_HORIZONS,
            failure_reasons=tuple(reasons),
            non_finite_detected=True,
            first_non_finite_step=0,
            cl008_short_horizon_masking=False,
            steps_evaluated=0,
            config=cfg,
        )

    x_true: tuple[float, ...] = tuple(float(v) for v in initial_state)
    x_pred: tuple[float, ...] = tuple(float(v) for v in initial_state)

    cumulative_sq_error = 0.0
    running_max_error = 0.0
    metrics = {}
    non_finite_detected = False
    first_non_finite_step: int | None = None
    non_finite_detail = ""
    steps_evaluated = 0

    for step in range(1, MAX_HORIZON + 1):
        u = controls[step - 1]
        if not _validate_control_finite(u):
            non_finite_detected = True
            first_non_finite_step = step
            non_finite_detail = f"non-finite control input at step={step}"
            break

        try:
            raw_true = true_step_fn(x_true, u, dt_f)
        except OverflowError:
            non_finite_detected = True
            first_non_finite_step = step
            non_finite_detail = f"ground-truth dynamics overflow at step={step}"
            break

        try:
            raw_pred = surrogate_step_fn(x_pred, u, dt_f)
        except OverflowError:
            non_finite_detected = True
            first_non_finite_step = step
            non_finite_detail = f"surrogate dynamics overflow at step={step}"
            break

        if len(raw_true) != dim:
            raise RolloutConfigError(
                f"true_step_fn returned state of length {len(raw_true)}, expected {dim}"
            )
        if len(raw_pred) != dim:
            raise RolloutConfigError(
                f"surrogate_step_fn returned state of length {len(raw_pred)}, expected {dim}"
            )

        if not _validate_state_finite(raw_true):
            non_finite_detected = True
            first_non_finite_step = step
            non_finite_detail = f"non-finite ground-truth state at step={step}"
            break

        if not _validate_state_finite(raw_pred):
            non_finite_detected = True
            first_non_finite_step = step
            non_finite_detail = f"non-finite surrogate state divergence at step={step}"
            break

        x_true = tuple(float(v) for v in raw_true)
        x_pred = tuple(float(v) for v in raw_pred)

        step_sq_error = 0.0
        step_max_error = 0.0
        overflow_in_error = False
        for p_val, t_val in zip(x_pred, x_true):
            diff = abs(p_val - t_val)
            if not math.isfinite(diff):
                overflow_in_error = True
                break
            if diff > step_max_error:
                step_max_error = diff
            try:
                sq = diff * diff
            except OverflowError:
                overflow_in_error = True
                break
            if not math.isfinite(sq):
                overflow_in_error = True
                break
            step_sq_error += sq
            if not math.isfinite(step_sq_error):
                overflow_in_error = True
                break

        if overflow_in_error or not math.isfinite(cumulative_sq_error + step_sq_error):
            non_finite_detected = True
            first_non_finite_step = step
            non_finite_detail = f"non-finite error accumulation at step={step}"
            break

        cumulative_sq_error += step_sq_error
        if step_max_error > running_max_error:
            running_max_error = step_max_error
        steps_evaluated = step

        if step in ceilings:
            rmse = math.sqrt(cumulative_sq_error / (step * dim))
            endpoint_l2 = math.sqrt(step_sq_error)
            ceiling = ceilings[step]
            ceiling_attr = cfg.ceiling_name(step)
            if not (math.isfinite(rmse) and math.isfinite(running_max_error) and math.isfinite(endpoint_l2)):
                non_finite_detected = True
                first_non_finite_step = step
                non_finite_detail = f"non-finite horizon metric at step={step}"
                break
            if rmse <= ceiling:
                metrics[step] = HorizonMetrics(
                    horizon=step,
                    rmse=rmse,
                    max_error=running_max_error,
                    endpoint_l2_error=endpoint_l2,
                    ceiling=ceiling,
                    passed=True,
                    reason="ok",
                )
            else:
                metrics[step] = HorizonMetrics(
                    horizon=step,
                    rmse=rmse,
                    max_error=running_max_error,
                    endpoint_l2_error=endpoint_l2,
                    ceiling=ceiling,
                    passed=False,
                    reason=(
                        f"horizon={step}: rmse={rmse:.6f} exceeds "
                        f"{ceiling_attr}={ceiling:.6f} (max_error={running_max_error:.6f})"
                    ),
                )

    if non_finite_detected:
        for h in REQUIRED_HORIZONS:
            if h not in metrics:
                metrics[h] = HorizonMetrics(
                    horizon=h,
                    rmse=math.inf,
                    max_error=math.inf,
                    endpoint_l2_error=math.inf,
                    ceiling=ceilings[h],
                    passed=False,
                    reason=f"horizon={h}: {non_finite_detail}",
                )

    failing_horizons = tuple(h for h in REQUIRED_HORIZONS if not metrics[h].passed)
    failure_reasons = tuple(metrics[h].reason for h in failing_horizons)
    passed = (not non_finite_detected) and len(failing_horizons) == 0
    cl008_masking = metrics[1].passed and any(
        not metrics[h].passed for h in REQUIRED_HORIZONS if h > 1
    )

    return RolloutHorizonReport(
        passed=passed,
        horizons=REQUIRED_HORIZONS,
        metrics=metrics,
        failing_horizons=failing_horizons,
        failure_reasons=failure_reasons,
        non_finite_detected=non_finite_detected,
        first_non_finite_step=first_non_finite_step,
        cl008_short_horizon_masking=cl008_masking,
        steps_evaluated=steps_evaluated,
        config=cfg,
    )


def damped_oscillator_rk4_step(
    state: tuple[float, ...],
    control: ControlInput,
    dt: float,
    *,
    mass: float = 1.0,
    stiffness: float = 2.0,
    damping: float = 0.2,
) -> tuple[float, float]:
    """Reference 4th-order Runge-Kutta step for a 1D damped harmonic oscillator.

    Dynamics:
        dx/dt = v
        dv/dt = (u - damping * v - stiffness * x) / mass
    """
    x, v = float(state[0]), float(state[1])
    u = float(control) if isinstance(control, (int, float)) else float(control[0])

    def deriv(px: float, pv: float) -> tuple[float, float]:
        return pv, (u - damping * pv - stiffness * px) / mass

    k1x, k1v = deriv(x, v)
    k2x, k2v = deriv(x + 0.5 * dt * k1x, v + 0.5 * dt * k1v)
    k3x, k3v = deriv(x + 0.5 * dt * k2x, v + 0.5 * dt * k2v)
    k4x, k4v = deriv(x + dt * k3x, v + dt * k3v)

    next_x = x + (dt / 6.0) * (k1x + 2.0 * k2x + 2.0 * k3x + k4x)
    next_v = v + (dt / 6.0) * (k1v + 2.0 * k2v + 2.0 * k3v + k4v)
    return (next_x, next_v)
