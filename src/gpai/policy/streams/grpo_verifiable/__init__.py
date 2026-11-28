"""Wave 4 Stream 04: Deterministic zero-dependency GRPO over verifiable rollouts."""

from gpai.policy.streams.grpo_verifiable.grpo import (
    GRPOConfig,
    GRPOUpdateResult,
    GroupRollout,
    SoftmaxPolicy,
    apply_non_compensatory_safety_gate,
    clipped_surrogate_objective,
    collect_group_rollouts,
    compute_group_advantages,
    grpo_loss_and_update,
    k3_kl_divergence,
    verifiable_reward_wrapper,
)

__all__ = [
    "GRPOConfig",
    "GRPOUpdateResult",
    "GroupRollout",
    "SoftmaxPolicy",
    "apply_non_compensatory_safety_gate",
    "clipped_surrogate_objective",
    "collect_group_rollouts",
    "compute_group_advantages",
    "grpo_loss_and_update",
    "k3_kl_divergence",
    "verifiable_reward_wrapper",
]
