"""Wave 1 Stream 01: Deterministic zero-dependency PPO-Clip core."""

from gpai.policy.streams.ppo_clipped.core import (
    LinearGaussianPolicy,
    PPOConfig,
    PPOUpdateResult,
    RolloutStep,
    approx_kl_divergence,
    compute_gae,
    gaussian_log_prob,
    normalize_advantages,
    ppo_clipped_objective,
    ppo_update_linear_gaussian_policy,
)

__all__ = [
    "LinearGaussianPolicy",
    "PPOConfig",
    "PPOUpdateResult",
    "RolloutStep",
    "approx_kl_divergence",
    "compute_gae",
    "gaussian_log_prob",
    "normalize_advantages",
    "ppo_clipped_objective",
    "ppo_update_linear_gaussian_policy",
]
