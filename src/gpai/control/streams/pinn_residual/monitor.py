"""Wave 6 Stream 14: Physics-Informed Conservation-Law & ODE/PDE Residual Monitor.

Monitors an online physical trajectory or neural surrogate rollout against three
first-principles governing laws for a 1D damped electromechanical actuator:

1. Mechanical work-energy balance residual:
       delta_KE = 0.5 * mass * (v_{k+1}^2 - v_k^2)
       W_act    = u_k * v_mid * dt,   v_mid = 0.5 * (v_k + v_{k+1})
       W_diss   = damping * v_mid^2 * dt
       r_energy = delta_KE - (W_act - W_diss)

2. Momentum / Newtonian dynamics residual:
       r_momentum = mass * (v_{k+1} - v_k) / dt - (u_k - damping * v_k)

3. Thermal energy balance residual:
       r_thermal  = (T_{k+1} - T_k) / dt - (k_heat * |u_k| - k_cool * (T_k - T_amb))

Fails closed (`unphysical_drift=True`) whenever any residual exceeds its configured
tolerance, any input or intermediate value is non-finite (NaN / +/-inf), or the
time step `dt` is non-positive / below `min_dt`.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import math


class ResidualConfigError(ValueError):
    """Raised when `ResidualConfig` parameters are invalid."""


@dataclass(frozen=True)
class PhysicalSample:
    """Single timestamped physical state-action sample for residual monitoring.

    Non-finite values are intentionally permitted at construction time so that
    `PINNResidualMonitor` can detect them online and fail closed cleanly.
    """

    timestamp: float
    velocity: float
    control: float
    temperature: float
    position: float | None = None

    def is_finite(self) -> bool:
        """Return True iff all numeric fields on this sample are finite."""
        values = (self.timestamp, self.velocity, self.control, self.temperature)
        if not all(isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) for v in values):
            return False
        if self.position is not None:
            if not (
                isinstance(self.position, (int, float))
                and not isinstance(self.position, bool)
                and math.isfinite(self.position)
            ):
                return False
        return True


@dataclass(frozen=True)
class ResidualConfig:
    """Physical plant parameters and online residual drift tolerances."""

    mass: float = 1.0
    damping: float = 0.2
    k_heat: float = 0.5
    k_cool: float = 0.1
    t_amb: float = 293.15
    energy_tol: float = 1e-2
    momentum_tol: float = 1e-2
    thermal_tol: float = 1e-2
    min_dt: float = 1e-9

    def __post_init__(self) -> None:
        numeric_fields = (
            ("mass", self.mass),
            ("damping", self.damping),
            ("k_heat", self.k_heat),
            ("k_cool", self.k_cool),
            ("t_amb", self.t_amb),
            ("energy_tol", self.energy_tol),
            ("momentum_tol", self.momentum_tol),
            ("thermal_tol", self.thermal_tol),
            ("min_dt", self.min_dt),
        )
        for name, value in numeric_fields:
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                raise ResidualConfigError(f"{name} must be a finite number, got {value!r}")

        if self.mass <= 0.0:
            raise ResidualConfigError(f"mass must be strictly positive, got {self.mass!r}")
        for name, value in (
            ("damping", self.damping),
            ("k_heat", self.k_heat),
            ("k_cool", self.k_cool),
        ):
            if value < 0.0:
                raise ResidualConfigError(f"{name} must be non-negative, got {value!r}")
        for name, value in (
            ("energy_tol", self.energy_tol),
            ("momentum_tol", self.momentum_tol),
            ("thermal_tol", self.thermal_tol),
            ("min_dt", self.min_dt),
        ):
            if value <= 0.0:
                raise ResidualConfigError(f"{name} must be strictly positive, got {value!r}")


@dataclass(frozen=True)
class ResidualAlert:
    """Per-step physics residual diagnostic and drift flag."""

    step_index: int
    timestamp: float
    dt: float
    energy_residual: float
    momentum_residual: float
    thermal_residual: float
    unphysical_drift: bool
    violated_laws: tuple[str, ...]
    max_normalized_residual: float
    reason: str


class PINNResidualMonitor:
    """Online physics-informed conservation-law and ODE residual monitor."""

    def __init__(self, config: ResidualConfig | None = None) -> None:
        self._config: ResidualConfig = config if config is not None else ResidualConfig()
        self._prev_sample: PhysicalSample | None = None
        self._step_count: int = 0
        self._drift_count: int = 0
        self._history: list[ResidualAlert] = []

    @property
    def config(self) -> ResidualConfig:
        """Return the active `ResidualConfig`."""
        return self._config

    @property
    def step_count(self) -> int:
        """Total number of samples processed via `update`."""
        return self._step_count

    @property
    def drift_count(self) -> int:
        """Number of updates flagged with `unphysical_drift=True`."""
        return self._drift_count

    @property
    def last_alert(self) -> ResidualAlert | None:
        """Return the most recent `ResidualAlert`, or None if no samples processed."""
        return self._history[-1] if self._history else None

    @property
    def history(self) -> tuple[ResidualAlert, ...]:
        """Return all alerts recorded since initialization or last `reset`."""
        return tuple(self._history)

    def reset(self) -> None:
        """Clear monitor state and alert history."""
        self._prev_sample = None
        self._step_count = 0
        self._drift_count = 0
        self._history.clear()

    def check_transition(
        self,
        prev: PhysicalSample,
        curr: PhysicalSample,
        dt: float | None = None,
        step_index: int = 1,
    ) -> ResidualAlert:
        """Evaluate conservation-law and ODE residuals across a single transition.

        Stateless helper that fails closed on any non-finite input, invalid `dt`,
        numerical overflow, or residual tolerance exceedance.
        """
        cfg = self._config
        curr_ts = curr.timestamp if isinstance(curr.timestamp, (int, float)) and not isinstance(curr.timestamp, bool) else math.nan

        if not prev.is_finite() or not curr.is_finite():
            return ResidualAlert(
                step_index=step_index,
                timestamp=float(curr_ts),
                dt=math.nan,
                energy_residual=math.nan,
                momentum_residual=math.nan,
                thermal_residual=math.nan,
                unphysical_drift=True,
                violated_laws=("non_finite",),
                max_normalized_residual=math.inf,
                reason="fail_closed: non-finite sample input detected",
            )

        if dt is not None:
            if isinstance(dt, bool) or not isinstance(dt, (int, float)) or not math.isfinite(dt):
                return ResidualAlert(
                    step_index=step_index,
                    timestamp=float(curr.timestamp),
                    dt=math.nan,
                    energy_residual=math.nan,
                    momentum_residual=math.nan,
                    thermal_residual=math.nan,
                    unphysical_drift=True,
                    violated_laws=("non_finite",),
                    max_normalized_residual=math.inf,
                    reason="fail_closed: non-finite dt provided",
                )
            step_dt = float(dt)
        else:
            step_dt = float(curr.timestamp) - float(prev.timestamp)

        if not math.isfinite(step_dt):
            return ResidualAlert(
                step_index=step_index,
                timestamp=float(curr.timestamp),
                dt=math.nan,
                energy_residual=math.nan,
                momentum_residual=math.nan,
                thermal_residual=math.nan,
                unphysical_drift=True,
                violated_laws=("non_finite",),
                max_normalized_residual=math.inf,
                reason="fail_closed: non-finite time step dt",
            )

        if step_dt < cfg.min_dt:
            return ResidualAlert(
                step_index=step_index,
                timestamp=float(curr.timestamp),
                dt=step_dt,
                energy_residual=math.nan,
                momentum_residual=math.nan,
                thermal_residual=math.nan,
                unphysical_drift=True,
                violated_laws=("invalid_dt",),
                max_normalized_residual=math.inf,
                reason=f"fail_closed: dt ({step_dt!r}) must be >= min_dt ({cfg.min_dt!r})",
            )

        v0 = float(prev.velocity)
        v1 = float(curr.velocity)
        u0 = float(prev.control)
        t0 = float(prev.temperature)
        t1 = float(curr.temperature)

        try:
            # 1. Mechanical work-energy balance residual:
            #    dKE - (W_actuator - W_viscous_dissipation)
            v_mid = 0.5 * (v0 + v1)
            delta_ke = 0.5 * cfg.mass * (v1 * v1 - v0 * v0)
            work_actuator = u0 * v_mid * step_dt
            work_dissipation = cfg.damping * (v_mid * v_mid) * step_dt
            energy_residual = delta_ke - (work_actuator - work_dissipation)

            # 2. Momentum / Newtonian dynamics residual:
            #    m * (v_{k+1} - v_k) / dt - (u_k - damping * v_k)
            momentum_residual = cfg.mass * (v1 - v0) / step_dt - (u0 - cfg.damping * v0)

            # 3. Thermal energy balance residual:
            #    (T_{k+1} - T_k) / dt - (k_heat * |u_k| - k_cool * (T_k - T_amb))
            thermal_residual = (t1 - t0) / step_dt - (
                cfg.k_heat * abs(u0) - cfg.k_cool * (t0 - cfg.t_amb)
            )
        except OverflowError:
            return ResidualAlert(
                step_index=step_index,
                timestamp=float(curr.timestamp),
                dt=step_dt,
                energy_residual=math.nan,
                momentum_residual=math.nan,
                thermal_residual=math.nan,
                unphysical_drift=True,
                violated_laws=("non_finite",),
                max_normalized_residual=math.inf,
                reason="fail_closed: numerical overflow computing physics residuals",
            )

        if not (
            math.isfinite(energy_residual)
            and math.isfinite(momentum_residual)
            and math.isfinite(thermal_residual)
        ):
            return ResidualAlert(
                step_index=step_index,
                timestamp=float(curr.timestamp),
                dt=step_dt,
                energy_residual=energy_residual,
                momentum_residual=momentum_residual,
                thermal_residual=thermal_residual,
                unphysical_drift=True,
                violated_laws=("non_finite",),
                max_normalized_residual=math.inf,
                reason="fail_closed: non-finite physics residual computed",
            )

        violated: list[str] = []
        if abs(energy_residual) > cfg.energy_tol:
            violated.append("energy")
        if abs(momentum_residual) > cfg.momentum_tol:
            violated.append("momentum")
        if abs(thermal_residual) > cfg.thermal_tol:
            violated.append("thermal")

        max_norm = max(
            abs(energy_residual) / cfg.energy_tol,
            abs(momentum_residual) / cfg.momentum_tol,
            abs(thermal_residual) / cfg.thermal_tol,
        )

        if violated:
            reason = "residual_violation: " + ", ".join(violated)
            unphysical_drift = True
        else:
            reason = "ok"
            unphysical_drift = False

        return ResidualAlert(
            step_index=step_index,
            timestamp=float(curr.timestamp),
            dt=step_dt,
            energy_residual=energy_residual,
            momentum_residual=momentum_residual,
            thermal_residual=thermal_residual,
            unphysical_drift=unphysical_drift,
            violated_laws=tuple(violated),
            max_normalized_residual=max_norm,
            reason=reason,
        )

    def update(self, sample: PhysicalSample) -> ResidualAlert:
        """Ingest the next online sample and return its `ResidualAlert`."""
        step_index = self._step_count
        self._step_count += 1

        if self._prev_sample is None:
            if not sample.is_finite():
                ts = (
                    float(sample.timestamp)
                    if isinstance(sample.timestamp, (int, float))
                    and not isinstance(sample.timestamp, bool)
                    else math.nan
                )
                alert = ResidualAlert(
                    step_index=step_index,
                    timestamp=ts,
                    dt=math.nan,
                    energy_residual=math.nan,
                    momentum_residual=math.nan,
                    thermal_residual=math.nan,
                    unphysical_drift=True,
                    violated_laws=("non_finite",),
                    max_normalized_residual=math.inf,
                    reason="fail_closed: non-finite initial sample detected",
                )
                self._drift_count += 1
                self._history.append(alert)
                return alert

            self._prev_sample = sample
            alert = ResidualAlert(
                step_index=step_index,
                timestamp=float(sample.timestamp),
                dt=0.0,
                energy_residual=0.0,
                momentum_residual=0.0,
                thermal_residual=0.0,
                unphysical_drift=False,
                violated_laws=(),
                max_normalized_residual=0.0,
                reason="initial_sample",
            )
            self._history.append(alert)
            return alert

        alert = self.check_transition(self._prev_sample, sample, step_index=step_index)
        if alert.unphysical_drift:
            self._drift_count += 1
        if sample.is_finite() and math.isfinite(alert.dt) and alert.dt >= self._config.min_dt:
            self._prev_sample = sample
        self._history.append(alert)
        return alert

    def monitor_rollout(self, samples: Sequence[PhysicalSample]) -> tuple[ResidualAlert, ...]:
        """Reset monitor state and evaluate a complete trajectory rollout."""
        self.reset()
        return tuple(self.update(sample) for sample in samples)
