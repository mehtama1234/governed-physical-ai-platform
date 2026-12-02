"""Learned World-Model Divergence Monitor & Quarantine Gate (ADR-021).

Compares a learned world-model or VLA's predicted next state x_hat_{t+1} against
measured physical/3D telemetry x_{t+1} on every control tick. Tracks instantaneous
L2 state error, EWMA residual drift, and consecutive breach counts—tripping a
fail-closed `model_mismatch_quarantine` when sim-to-real drift or sensor spoofing
exceeds calibrated safety bounds.
"""

from __future__ import annotations

from dataclasses import dataclass
import math


@dataclass(frozen=True)
class WorldModelMonitorConfig:
    max_step_error: float = 0.25
    max_ewma_error: float = 0.15
    ewma_alpha: float = 0.30
    consecutive_breach_limit: int = 3


@dataclass(frozen=True)
class WorldModelStepVerdict:
    step_index: int
    step_error_l2: float
    ewma_error: float
    consecutive_breaches: int
    quarantined: bool
    reason: str


class WorldModelDivergenceMonitor:
    """Real-time residual monitor detecting world-model drift and sensor spoofing."""

    def __init__(self, *, config: WorldModelMonitorConfig | None = None) -> None:
        self.config = config or WorldModelMonitorConfig()
        self._step = 0
        self._ewma = 0.0
        self._consecutive_breaches = 0
        self._quarantined = False
        self._quarantine_reason = "nominal"

    @property
    def quarantined(self) -> bool:
        return self._quarantined

    def reset_quarantine(self, *, operator_id: str, reason: str) -> bool:
        if not operator_id.strip() or not reason.strip():
            return False
        self._quarantined = False
        self._consecutive_breaches = 0
        self._ewma = 0.0
        self._quarantine_reason = "operator_reset"
        return True

    def observe_transition(
        self,
        *,
        predicted_next_state: tuple[float, ...],
        actual_next_state: tuple[float, ...],
    ) -> WorldModelStepVerdict:
        self._step += 1
        cfg = self.config

        if len(predicted_next_state) != len(actual_next_state) or len(predicted_next_state) == 0:
            self._quarantined = True
            self._quarantine_reason = "state_dimension_mismatch"
            return WorldModelStepVerdict(
                step_index=self._step,
                step_error_l2=float("inf"),
                ewma_error=round(self._ewma, 6),
                consecutive_breaches=self._consecutive_breaches + 1,
                quarantined=True,
                reason=self._quarantine_reason,
            )

        if not all(math.isfinite(x) for x in (*predicted_next_state, *actual_next_state)):
            self._quarantined = True
            self._quarantine_reason = "non_finite_world_model_state"
            return WorldModelStepVerdict(
                step_index=self._step,
                step_error_l2=float("inf"),
                ewma_error=round(self._ewma, 6),
                consecutive_breaches=self._consecutive_breaches + 1,
                quarantined=True,
                reason=self._quarantine_reason,
            )

        err = math.sqrt(sum((a - b) ** 2 for a, b in zip(predicted_next_state, actual_next_state)))
        self._ewma = err if self._step == 1 else (cfg.ewma_alpha * err + (1.0 - cfg.ewma_alpha) * self._ewma)

        if self._quarantined:
            return WorldModelStepVerdict(
                step_index=self._step,
                step_error_l2=round(err, 6),
                ewma_error=round(self._ewma, 6),
                consecutive_breaches=self._consecutive_breaches,
                quarantined=True,
                reason=self._quarantine_reason,
            )

        if err > cfg.max_step_error:
            self._consecutive_breaches += 1
        else:
            self._consecutive_breaches = 0

        if self._consecutive_breaches >= cfg.consecutive_breach_limit:
            self._quarantined = True
            self._quarantine_reason = "consecutive_step_divergence_quarantine"
        elif self._ewma > cfg.max_ewma_error and self._step >= 3:
            self._quarantined = True
            self._quarantine_reason = "ewma_drift_quarantine"

        return WorldModelStepVerdict(
            step_index=self._step,
            step_error_l2=round(err, 6),
            ewma_error=round(self._ewma, 6),
            consecutive_breaches=self._consecutive_breaches,
            quarantined=self._quarantined,
            reason=self._quarantine_reason if self._quarantined else "nominal",
        )
