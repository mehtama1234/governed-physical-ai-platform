"""Wave 7 Stream 16: Multi-Step Long-Horizon Surrogate Rollout Evaluator."""

from gpai.control.streams.long_horizon_rollout.rollout import (
    MAX_HORIZON,
    REQUIRED_HORIZONS,
    HorizonMetrics,
    RolloutConfigError,
    RolloutGateConfig,
    RolloutHorizonReport,
    damped_oscillator_rk4_step,
    evaluate_long_horizon_rollout,
)

__all__ = [
    "MAX_HORIZON",
    "REQUIRED_HORIZONS",
    "HorizonMetrics",
    "RolloutConfigError",
    "RolloutGateConfig",
    "RolloutHorizonReport",
    "damped_oscillator_rk4_step",
    "evaluate_long_horizon_rollout",
]
