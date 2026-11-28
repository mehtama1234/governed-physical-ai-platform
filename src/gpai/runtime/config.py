"""Validated configuration for GovernedAutonomyRuntime."""

from __future__ import annotations

from dataclasses import dataclass

from gpai.common.validation import validate_positive_finite, validate_positive_int


@dataclass(frozen=True)
class RuntimeConfig:
    """Declarative runtime bounds for the unified 7-layer autonomy engine."""

    asset_id: str = "cell-conveyor-01"
    tenant_id: str = "industrial-cell"
    agent_id: str = "gpai-runtime"
    action_low: float = -2.0
    action_high: float = 2.0
    fallback_action: float = 0.0
    max_step_delta: float = 2.5
    freshness_limit_ms: float = 100.0
    lease_ttl_ms: float = 500.0
    watchdog_timeout_ms: float = 250.0
    control_period_ms: float = 50.0
    ring_capacity: int = 1024
    ood_mahalanobis_max: float = 6.0

    def __post_init__(self) -> None:
        if not self.asset_id or not self.tenant_id or not self.agent_id:
            raise ValueError("asset_id, tenant_id, and agent_id must be non-empty")
        if self.action_low >= self.action_high:
            raise ValueError("action_low must be strictly less than action_high")
        if not (self.action_low <= self.fallback_action <= self.action_high):
            raise ValueError("fallback_action must lie within [action_low, action_high]")
        validate_positive_finite(self.max_step_delta, "max_step_delta")
        validate_positive_finite(self.freshness_limit_ms, "freshness_limit_ms")
        validate_positive_finite(self.lease_ttl_ms, "lease_ttl_ms")
        validate_positive_finite(self.watchdog_timeout_ms, "watchdog_timeout_ms")
        validate_positive_finite(self.control_period_ms, "control_period_ms")
        validate_positive_int(self.ring_capacity, "ring_capacity")
        validate_positive_finite(self.ood_mahalanobis_max, "ood_mahalanobis_max")
