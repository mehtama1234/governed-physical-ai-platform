"""Exact, deterministic, zero-dependency PPO-Clip core for 1D continuous control.

Implements:
- Generalized Advantage Estimation (Schulman et al., 2015) with zero-std normalization guard
- Exact clipped surrogate objective min(r * A, clip(r, 1 - eps, 1 + eps) * A) (Schulman et al., 2017)
- Linear-Gaussian 1D continuous policy update with non-negative k3 KL early-stopping
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Sequence

_LOG_2PI = math.log(2.0 * math.pi)
_MAX_LOG_RATIO = 20.0


@dataclass(frozen=True)
class PPOConfig:
    """Hyperparameters for deterministic PPO-Clip updates."""

    clip_epsilon: float = 0.2
    gamma: float = 0.99
    gae_lambda: float = 0.95
    learning_rate: float = 0.05
    epochs: int = 10
    target_kl: float = 0.02
    normalize_advantages: bool = True
    entropy_coef: float = 0.0
    max_grad_norm: float | None = None
    min_log_std: float = -4.0
    max_log_std: float = 2.0
    std_eps: float = 1e-8

    def __post_init__(self) -> None:
        if not (0.0 < self.clip_epsilon < 1.0):
            raise ValueError(f"clip_epsilon must be in (0, 1), got {self.clip_epsilon}")
        if not (0.0 <= self.gamma <= 1.0):
            raise ValueError(f"gamma must be in [0, 1], got {self.gamma}")
        if not (0.0 <= self.gae_lambda <= 1.0):
            raise ValueError(f"gae_lambda must be in [0, 1], got {self.gae_lambda}")
        if self.learning_rate <= 0.0:
            raise ValueError(f"learning_rate must be positive, got {self.learning_rate}")
        if self.epochs < 1:
            raise ValueError(f"epochs must be >= 1, got {self.epochs}")
        if self.target_kl <= 0.0:
            raise ValueError(f"target_kl must be positive, got {self.target_kl}")
        if self.max_grad_norm is not None and self.max_grad_norm <= 0.0:
            raise ValueError(f"max_grad_norm must be positive, got {self.max_grad_norm}")
        if self.min_log_std > self.max_log_std:
            raise ValueError("min_log_std must be <= max_log_std")
        if self.std_eps <= 0.0:
            raise ValueError(f"std_eps must be positive, got {self.std_eps}")


@dataclass(frozen=True)
class RolloutStep:
    """Single 1D continuous-control transition collected under the behavior policy."""

    state: float
    action: float
    reward: float
    value: float
    log_prob: float
    done: bool = False


@dataclass(frozen=True)
class LinearGaussianPolicy:
    """1D continuous linear-Gaussian policy: a ~ N(weight * s + bias, exp(log_std)^2)."""

    weight: float
    bias: float
    log_std: float = 0.0

    @property
    def std(self) -> float:
        return math.exp(self.log_std)

    def mean(self, state: float) -> float:
        return self.weight * state + self.bias

    def log_prob(self, state: float, action: float) -> float:
        return gaussian_log_prob(action, self.mean(state), self.log_std)


@dataclass(frozen=True)
class PPOUpdateResult:
    """Diagnostics and updated policy returned by a PPO-Clip update."""

    policy: LinearGaussianPolicy
    initial_objective: float
    final_objective: float
    approx_kl: float
    clip_fraction: float
    epochs_completed: int
    early_stopped: bool
    advantages: tuple[float, ...]
    returns: tuple[float, ...]


def gaussian_log_prob(action: float, mean: float, log_std: float) -> float:
    """Exact log-density of N(mean, exp(log_std)^2) at action."""
    std = math.exp(log_std)
    z = (action - mean) / std
    return -0.5 * (z * z + _LOG_2PI) - log_std


def normalize_advantages(
    advantages: Sequence[float],
    *,
    eps: float = 1e-8,
) -> list[float]:
    """Zero-mean, unit-std normalization with a zero-variance guard.

    If the population standard deviation is <= eps (including single-element
    or constant-advantage batches), returns all zeros to guarantee stability.
    """
    n = len(advantages)
    if n == 0:
        return []
    mean = sum(advantages) / n
    var = sum((a - mean) ** 2 for a in advantages) / n
    std = math.sqrt(var)
    if std <= eps:
        return [0.0] * n
    return [(a - mean) / std for a in advantages]


def compute_gae(
    steps: Sequence[RolloutStep],
    *,
    gamma: float = 0.99,
    gae_lambda: float = 0.95,
    bootstrap_value: float = 0.0,
    normalize: bool = False,
    std_eps: float = 1e-8,
) -> tuple[list[float], list[float]]:
    """Compute exact Generalized Advantage Estimation (GAE) and value targets.

    Returns ``(advantages, returns)`` where ``returns[t] = raw_advantages[t] + steps[t].value``.
    When ``normalize=True``, only the returned ``advantages`` are normalized (with a
    zero-std guard); ``returns`` always remain in the original value scale.
    """
    if not steps:
        raise ValueError("at least one rollout step is required")

    n = len(steps)
    raw_advantages = [0.0] * n
    gae = 0.0

    for t in range(n - 1, -1, -1):
        step = steps[t]
        next_value = bootstrap_value if t == n - 1 else steps[t + 1].value
        non_terminal = 0.0 if step.done else 1.0
        delta = step.reward + gamma * non_terminal * next_value - step.value
        gae = delta + gamma * gae_lambda * non_terminal * gae
        raw_advantages[t] = gae

    returns = [raw_advantages[t] + steps[t].value for t in range(n)]
    if normalize:
        return normalize_advantages(raw_advantages, eps=std_eps), returns
    return raw_advantages, returns


def ppo_clipped_objective(
    ratios: Sequence[float],
    advantages: Sequence[float],
    clip_epsilon: float = 0.2,
) -> float:
    """Exact Schulman et al. (2017) PPO-Clip surrogate objective.

    Strictly computes the mean of:
        min(r * A, clip(r, 1 - eps, 1 + eps) * A)
    unconditionally for both A >= 0 and A < 0.
    """
    if len(ratios) != len(advantages):
        raise ValueError("ratios and advantages must have the same length")
    if not ratios:
        raise ValueError("at least one transition is required")
    if not (0.0 < clip_epsilon < 1.0):
        raise ValueError(f"clip_epsilon must be in (0, 1), got {clip_epsilon}")

    low = 1.0 - clip_epsilon
    high = 1.0 + clip_epsilon
    total = 0.0
    for r, adv in zip(ratios, advantages):
        clipped_r = min(max(r, low), high)
        unclipped_obj = r * adv
        clipped_obj = clipped_r * adv
        total += min(unclipped_obj, clipped_obj)
    return total / len(ratios)


def approx_kl_divergence(log_ratios: Sequence[float]) -> float:
    """Non-negative unbiased k3 approximate KL estimator: mean((r - 1) - log(r))."""
    if not log_ratios:
        raise ValueError("at least one log_ratio is required")
    total = 0.0
    for lr in log_ratios:
        clamped_lr = min(max(lr, -_MAX_LOG_RATIO), _MAX_LOG_RATIO)
        r = math.exp(clamped_lr)
        total += (r - 1.0) - clamped_lr
    return total / len(log_ratios)


def _evaluate_policy(
    policy: LinearGaussianPolicy,
    steps: Sequence[RolloutStep],
    advantages: Sequence[float],
    clip_epsilon: float,
) -> tuple[float, float, float, list[float]]:
    """Compute objective, approx KL, clip fraction, and ratios for a policy."""
    log_ratios: list[float] = []
    ratios: list[float] = []
    low = 1.0 - clip_epsilon
    high = 1.0 + clip_epsilon
    clipped_count = 0

    for step, adv in zip(steps, advantages):
        new_lp = policy.log_prob(step.state, step.action)
        lr = new_lp - step.log_prob
        clamped_lr = min(max(lr, -_MAX_LOG_RATIO), _MAX_LOG_RATIO)
        r = math.exp(clamped_lr)
        log_ratios.append(clamped_lr)
        ratios.append(r)
        if (adv > 0.0 and r >= high) or (adv < 0.0 and r <= low):
            clipped_count += 1

    objective = ppo_clipped_objective(ratios, advantages, clip_epsilon)
    kl = approx_kl_divergence(log_ratios)
    clip_fraction = clipped_count / len(steps)
    return objective, kl, clip_fraction, ratios


def ppo_update_linear_gaussian_policy(
    policy: LinearGaussianPolicy,
    steps: Sequence[RolloutStep],
    config: PPOConfig | None = None,
    *,
    bootstrap_value: float = 0.0,
) -> PPOUpdateResult:
    """Perform deterministic multi-epoch PPO-Clip ascent on a 1D linear-Gaussian policy.

    Stops early if the post-epoch approximate KL divergence exceeds ``config.target_kl``.
    """
    cfg = config if config is not None else PPOConfig()
    advantages, returns = compute_gae(
        steps,
        gamma=cfg.gamma,
        gae_lambda=cfg.gae_lambda,
        bootstrap_value=bootstrap_value,
        normalize=cfg.normalize_advantages,
        std_eps=cfg.std_eps,
    )

    current = policy
    initial_objective, approx_kl, clip_fraction, _ = _evaluate_policy(
        current, steps, advantages, cfg.clip_epsilon
    )
    final_objective = initial_objective
    epochs_completed = 0
    early_stopped = False

    n = len(steps)
    low = 1.0 - cfg.clip_epsilon
    high = 1.0 + cfg.clip_epsilon

    for epoch in range(cfg.epochs):
        grad_w = 0.0
        grad_b = 0.0
        grad_log_std = 0.0

        std = current.std
        inv_var = 1.0 / (std * std)

        for step, adv in zip(steps, advantages):
            mean = current.mean(step.state)
            new_lp = gaussian_log_prob(step.action, mean, current.log_std)
            lr = min(max(new_lp - step.log_prob, -_MAX_LOG_RATIO), _MAX_LOG_RATIO)
            r = math.exp(lr)

            # Subgradient of min(r * A, clip(r, 1 - eps, 1 + eps) * A):
            # non-zero strictly when the unclipped term is active.
            unclipped_active = (adv > 0.0 and r < high) or (adv < 0.0 and r > low)
            if unclipped_active:
                diff = step.action - mean
                z = diff / std
                coeff = adv * r
                dlogp_dmu = diff * inv_var
                grad_w += coeff * dlogp_dmu * step.state
                grad_b += coeff * dlogp_dmu
                grad_log_std += coeff * (z * z - 1.0)

        grad_w /= n
        grad_b /= n
        grad_log_std = (grad_log_std / n) + cfg.entropy_coef

        if cfg.max_grad_norm is not None:
            grad_norm = math.sqrt(grad_w * grad_w + grad_b * grad_b + grad_log_std * grad_log_std)
            if grad_norm > cfg.max_grad_norm:
                scale = cfg.max_grad_norm / grad_norm
                grad_w *= scale
                grad_b *= scale
                grad_log_std *= scale

        new_log_std = min(
            max(current.log_std + cfg.learning_rate * grad_log_std, cfg.min_log_std),
            cfg.max_log_std,
        )
        current = LinearGaussianPolicy(
            weight=current.weight + cfg.learning_rate * grad_w,
            bias=current.bias + cfg.learning_rate * grad_b,
            log_std=new_log_std,
        )

        epochs_completed = epoch + 1
        final_objective, approx_kl, clip_fraction, _ = _evaluate_policy(
            current, steps, advantages, cfg.clip_epsilon
        )

        if approx_kl > cfg.target_kl:
            early_stopped = True
            break

    return PPOUpdateResult(
        policy=current,
        initial_objective=initial_objective,
        final_objective=final_objective,
        approx_kl=approx_kl,
        clip_fraction=clip_fraction,
        epochs_completed=epochs_completed,
        early_stopped=early_stopped,
        advantages=tuple(advantages),
        returns=tuple(returns),
    )
