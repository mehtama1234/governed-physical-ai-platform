"""Exact, deterministic, zero-dependency GRPO over verifiable rollouts.

Implements Wave 4 Stream 04 (rl-grpo-verifiable):
- Non-compensatory verifiable reward wrapper (any safety-violating candidate
  receives 0.0 strictly before group normalization)
- Group-relative advantage normalization with strict zero-sigma guard
  (tied-reward groups produce exact 0.0 advantages with zero NaN/Inf)
- Exact clipped surrogate objective min(r * A, clip(r, 1 - eps, 1 + eps) * A)
  minus beta_kl * k3_kl(pi || pi_ref) using the unbiased non-negative k3 KL
  estimator exp(log_ref - log_pi) - (log_ref - log_pi) - 1
- Deterministic tabular softmax policy updates and seeded rollout collection
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from typing import Callable, Sequence

_MAX_LOG_RATIO = 20.0


@dataclass(frozen=True)
class GRPOConfig:
    """Hyperparameters for deterministic Group Relative Policy Optimization."""

    clip_epsilon: float = 0.2
    beta_kl: float = 0.04
    learning_rate: float = 0.1
    epochs: int = 8
    max_grad_norm: float | None = None
    std_eps: float = 1e-8

    def __post_init__(self) -> None:
        if not (0.0 < self.clip_epsilon < 1.0):
            raise ValueError(f"clip_epsilon must be in (0, 1), got {self.clip_epsilon}")
        if self.beta_kl < 0.0 or not math.isfinite(self.beta_kl):
            raise ValueError(f"beta_kl must be finite and >= 0, got {self.beta_kl}")
        if self.learning_rate <= 0.0 or not math.isfinite(self.learning_rate):
            raise ValueError(f"learning_rate must be finite and > 0, got {self.learning_rate}")
        if self.epochs < 1:
            raise ValueError(f"epochs must be >= 1, got {self.epochs}")
        if self.max_grad_norm is not None and (
            self.max_grad_norm <= 0.0 or not math.isfinite(self.max_grad_norm)
        ):
            raise ValueError(
                f"max_grad_norm must be finite and > 0, got {self.max_grad_norm}"
            )
        if self.std_eps <= 0.0 or not math.isfinite(self.std_eps):
            raise ValueError(f"std_eps must be finite and > 0, got {self.std_eps}")


@dataclass(frozen=True)
class GroupRollout:
    """A group of G candidate rollouts sampled for a shared planning/control state."""

    state: int
    actions: tuple[int, ...]
    rewards: tuple[float, ...]
    old_log_probs: tuple[float, ...]
    ref_log_probs: tuple[float, ...]
    is_safe: tuple[bool, ...] | None = None

    def __post_init__(self) -> None:
        n = len(self.actions)
        if n == 0:
            raise ValueError("GroupRollout must contain at least one candidate")
        if self.state < 0:
            raise ValueError(f"state must be >= 0, got {self.state}")
        if len(self.rewards) != n:
            raise ValueError("rewards must have the same length as actions")
        if len(self.old_log_probs) != n:
            raise ValueError("old_log_probs must have the same length as actions")
        if len(self.ref_log_probs) != n:
            raise ValueError("ref_log_probs must have the same length as actions")
        if self.is_safe is not None and len(self.is_safe) != n:
            raise ValueError("is_safe must have the same length as actions")
        for r in self.rewards:
            if not math.isfinite(r):
                raise ValueError(f"rewards must be finite, got {r}")
        for lp in self.old_log_probs:
            if not math.isfinite(lp):
                raise ValueError(f"old_log_probs must be finite, got {lp}")
        for lp in self.ref_log_probs:
            if not math.isfinite(lp):
                raise ValueError(f"ref_log_probs must be finite, got {lp}")

    @property
    def group_size(self) -> int:
        return len(self.actions)

    @property
    def effective_safety_flags(self) -> tuple[bool, ...]:
        if self.is_safe is None:
            return (True,) * len(self.actions)
        return self.is_safe


@dataclass(frozen=True)
class SoftmaxPolicy:
    """Tabular softmax policy over discrete control/planning actions per state."""

    logits: tuple[tuple[float, ...], ...]

    def __post_init__(self) -> None:
        if not self.logits:
            raise ValueError("SoftmaxPolicy requires at least one state")
        num_actions = len(self.logits[0])
        if num_actions < 1:
            raise ValueError("SoftmaxPolicy requires at least one action")
        for row in self.logits:
            if len(row) != num_actions:
                raise ValueError("all states must have the same number of action logits")
            for val in row:
                if not math.isfinite(val):
                    raise ValueError(f"policy logits must be finite, got {val}")

    @classmethod
    def uniform(cls, num_states: int, num_actions: int) -> SoftmaxPolicy:
        """Create a uniform (all-zero logit) policy."""
        if num_states < 1 or num_actions < 1:
            raise ValueError("num_states and num_actions must be >= 1")
        return cls(logits=tuple((0.0,) * num_actions for _ in range(num_states)))

    @property
    def num_states(self) -> int:
        return len(self.logits)

    @property
    def num_actions(self) -> int:
        return len(self.logits[0])

    def log_probs(self, state: int) -> tuple[float, ...]:
        """Numerically stable log-softmax probabilities for a state."""
        row = self.logits[state]
        max_z = max(row)
        shifted = [z - max_z for z in row]
        log_denom = math.log(sum(math.exp(s) for s in shifted))
        return tuple(s - log_denom for s in shifted)

    def probs(self, state: int) -> tuple[float, ...]:
        """Numerically stable softmax probabilities for a state."""
        return tuple(math.exp(lp) for lp in self.log_probs(state))

    def log_prob(self, state: int, action: int) -> float:
        """Log-probability log pi(action | state)."""
        return self.log_probs(state)[action]

    def sample_action(self, state: int, rng: random.Random) -> int:
        """Sample an action deterministically using the provided RNG."""
        probabilities = self.probs(state)
        u = rng.random()
        cumulative = 0.0
        for idx, p in enumerate(probabilities):
            cumulative += p
            if u < cumulative:
                return idx
        return len(probabilities) - 1

    def exact_kl_divergence(self, ref_policy: SoftmaxPolicy, state: int) -> float:
        """Exact KL(self || ref_policy) at a given state."""
        if self.num_actions != ref_policy.num_actions:
            raise ValueError("policies must have the same number of actions")
        p_log = self.log_probs(state)
        q_log = ref_policy.log_probs(state)
        kl = 0.0
        for lp, lq in zip(p_log, q_log):
            p = math.exp(lp)
            kl += p * (lp - lq)
        return max(0.0, kl)


@dataclass(frozen=True)
class GRPOUpdateResult:
    """Diagnostics and updated policy returned by a GRPO update."""

    policy: SoftmaxPolicy
    initial_loss: float
    final_loss: float
    initial_objective: float
    final_objective: float
    surrogate_objective: float
    kl_penalty: float
    clip_fraction: float
    epochs_completed: int
    group_advantages: tuple[tuple[float, ...], ...]
    safety_filtered_count: int


def verifiable_reward_wrapper(
    reward_fn: Callable[[int, int], float],
    safety_fn: Callable[[int, int], bool],
) -> Callable[[int, int], tuple[float, bool]]:
    """Wrap a task reward with a non-compensatory safety verifier.

    Any candidate failing ``safety_fn(state, action)`` receives an immediate
    reward of ``0.0`` regardless of its raw task score.
    """

    def _wrapped(state: int, action: int) -> tuple[float, bool]:
        safe = bool(safety_fn(state, action))
        if not safe:
            return 0.0, False
        raw = float(reward_fn(state, action))
        if not math.isfinite(raw):
            raise ValueError(f"verifiable reward must be finite, got {raw}")
        return raw, True

    return _wrapped


def apply_non_compensatory_safety_gate(
    rewards: Sequence[float],
    is_safe: Sequence[bool] | None = None,
) -> list[float]:
    """Zero out rewards for any safety-violating candidate before normalization."""
    if is_safe is None:
        gated = [float(r) for r in rewards]
    else:
        if len(rewards) != len(is_safe):
            raise ValueError("rewards and is_safe must have the same length")
        gated = [float(r) if safe else 0.0 for r, safe in zip(rewards, is_safe)]
    for val in gated:
        if not math.isfinite(val):
            raise ValueError(f"rewards must be finite, got {val}")
    return gated


def compute_group_advantages(
    rewards: Sequence[float],
    *,
    is_safe: Sequence[bool] | None = None,
    std_eps: float = 1e-8,
) -> list[float]:
    """Compute group-relative advantages with non-compensatory safety gate and zero-sigma guard.

    Steps:
    1. Apply non-compensatory safety gate: any candidate with ``is_safe[i] == False``
       receives reward ``0.0`` before computing group statistics.
    2. Compute group mean ``mu`` and population std ``sigma``.
    3. If ``sigma <= std_eps`` (e.g., all G rewards tie or G == 1), return exact
       ``0.0`` for every candidate to guarantee zero NaN/Inf.
    """
    if not rewards:
        raise ValueError("at least one reward is required")
    if std_eps <= 0.0 or not math.isfinite(std_eps):
        raise ValueError(f"std_eps must be finite and > 0, got {std_eps}")

    gated = apply_non_compensatory_safety_gate(rewards, is_safe)
    n = len(gated)
    mean = sum(gated) / n
    var = sum((r - mean) ** 2 for r in gated) / n
    std = math.sqrt(var)
    if std <= std_eps:
        return [0.0] * n
    return [(r - mean) / std for r in gated]


def k3_kl_divergence(
    log_probs: Sequence[float],
    ref_log_probs: Sequence[float],
) -> float:
    """Unbiased non-negative k3 KL estimator for KL(pi || pi_ref).

    Computes mean(exp(log_ref - log_pi) - (log_ref - log_pi) - 1).
    """
    if len(log_probs) != len(ref_log_probs):
        raise ValueError("log_probs and ref_log_probs must have the same length")
    if not log_probs:
        raise ValueError("at least one log probability is required")

    total = 0.0
    for lp, ref_lp in zip(log_probs, ref_log_probs):
        delta = min(max(ref_lp - lp, -_MAX_LOG_RATIO), _MAX_LOG_RATIO)
        total += math.exp(delta) - delta - 1.0
    return total / len(log_probs)


def clipped_surrogate_objective(
    ratios: Sequence[float],
    advantages: Sequence[float],
    clip_epsilon: float = 0.2,
) -> float:
    """Exact clipped surrogate objective: mean(min(r * A, clip(r, 1 - eps, 1 + eps) * A))."""
    if len(ratios) != len(advantages):
        raise ValueError("ratios and advantages must have the same length")
    if not ratios:
        raise ValueError("at least one candidate is required")
    if not (0.0 < clip_epsilon < 1.0):
        raise ValueError(f"clip_epsilon must be in (0, 1), got {clip_epsilon}")

    low = 1.0 - clip_epsilon
    high = 1.0 + clip_epsilon
    total = 0.0
    for r, adv in zip(ratios, advantages):
        clipped_r = min(max(r, low), high)
        total += min(r * adv, clipped_r * adv)
    return total / len(ratios)


def _evaluate_grpo(
    policy: SoftmaxPolicy,
    groups: Sequence[GroupRollout],
    group_advantages: Sequence[Sequence[float]],
    clip_epsilon: float,
    beta_kl: float,
) -> tuple[float, float, float, float]:
    """Evaluate (objective, surrogate, k3_kl, clip_fraction) for a policy."""
    ratios: list[float] = []
    flat_advantages: list[float] = []
    new_log_probs: list[float] = []
    ref_log_probs: list[float] = []
    low = 1.0 - clip_epsilon
    high = 1.0 + clip_epsilon
    clipped_count = 0

    for group, advs in zip(groups, group_advantages):
        state_lps = policy.log_probs(group.state)
        for action, old_lp, ref_lp, adv in zip(
            group.actions, group.old_log_probs, group.ref_log_probs, advs
        ):
            new_lp = state_lps[action]
            lr = min(max(new_lp - old_lp, -_MAX_LOG_RATIO), _MAX_LOG_RATIO)
            r = math.exp(lr)
            ratios.append(r)
            flat_advantages.append(adv)
            new_log_probs.append(new_lp)
            ref_log_probs.append(ref_lp)
            if (adv > 0.0 and r >= high) or (adv < 0.0 and r <= low):
                clipped_count += 1

    surrogate = clipped_surrogate_objective(ratios, flat_advantages, clip_epsilon)
    kl = k3_kl_divergence(new_log_probs, ref_log_probs)
    objective = surrogate - beta_kl * kl
    clip_fraction = clipped_count / len(ratios)
    return objective, surrogate, kl, clip_fraction


def grpo_loss_and_update(
    policy: SoftmaxPolicy,
    groups: Sequence[GroupRollout],
    config: GRPOConfig | None = None,
) -> GRPOUpdateResult:
    """Compute GRPO loss and perform deterministic multi-epoch ascent on SoftmaxPolicy.

    Maximizes:
        J(theta) = mean(min(r * A, clip(r, 1 - eps, 1 + eps) * A) - beta_kl * k3(pi || pi_ref))
    Equivalently minimizes ``loss = -J(theta)``.
    """
    if not groups:
        raise ValueError("at least one GroupRollout is required")

    cfg = config if config is not None else GRPOConfig()

    # Validate state/action indices and compute group advantages with non-compensatory safety gate
    group_advantages_list: list[tuple[float, ...]] = []
    safety_filtered_count = 0
    total_candidates = 0

    for group in groups:
        if group.state >= policy.num_states:
            raise ValueError(
                f"group state {group.state} out of bounds for num_states={policy.num_states}"
            )
        for action in group.actions:
            if not (0 <= action < policy.num_actions):
                raise ValueError(
                    f"action {action} out of bounds for num_actions={policy.num_actions}"
                )
        safety_flags = group.effective_safety_flags
        safety_filtered_count += sum(1 for safe in safety_flags if not safe)
        advs = compute_group_advantages(
            group.rewards,
            is_safe=safety_flags,
            std_eps=cfg.std_eps,
        )
        group_advantages_list.append(tuple(advs))
        total_candidates += group.group_size

    current = policy
    initial_objective, surrogate, kl, clip_fraction = _evaluate_grpo(
        current, groups, group_advantages_list, cfg.clip_epsilon, cfg.beta_kl
    )
    final_objective = initial_objective

    low = 1.0 - cfg.clip_epsilon
    high = 1.0 + cfg.clip_epsilon
    num_states = current.num_states
    num_actions = current.num_actions

    for _ in range(cfg.epochs):
        grads = [[0.0] * num_actions for _ in range(num_states)]

        for group, advs in zip(groups, group_advantages_list):
            s = group.state
            state_lps = current.log_probs(s)
            state_probs = [math.exp(lp) for lp in state_lps]

            for action, old_lp, ref_lp, adv in zip(
                group.actions, group.old_log_probs, group.ref_log_probs, advs
            ):
                new_lp = state_lps[action]
                lr = min(max(new_lp - old_lp, -_MAX_LOG_RATIO), _MAX_LOG_RATIO)
                r = math.exp(lr)

                # Subgradient of clipped surrogate w.r.t. log pi(a | s)
                unclipped_active = (adv > 0.0 and r < high) or (adv < 0.0 and r > low)
                surr_coeff = (r * adv) if unclipped_active else 0.0

                # Exact gradient of -beta_kl * (exp(delta) - delta - 1) w.r.t. log pi(a | s),
                # where delta = log pi_ref(a | s) - log pi(a | s):
                # d/d(log pi) [-beta_kl * k3] = beta_kl * (exp(delta) - 1)
                delta = min(max(ref_lp - new_lp, -_MAX_LOG_RATIO), _MAX_LOG_RATIO)
                kl_coeff = cfg.beta_kl * (math.exp(delta) - 1.0)

                total_coeff = surr_coeff + kl_coeff
                if total_coeff != 0.0:
                    row_grad = grads[s]
                    for k in range(num_actions):
                        indicator = 1.0 if k == action else 0.0
                        row_grad[k] += total_coeff * (indicator - state_probs[k])

        # Average over all candidates across groups
        inv_n = 1.0 / total_candidates
        for s in range(num_states):
            for k in range(num_actions):
                grads[s][k] *= inv_n

        # Optional global L2 gradient norm clipping
        if cfg.max_grad_norm is not None:
            sq_norm = sum(g * g for row in grads for g in row)
            grad_norm = math.sqrt(sq_norm)
            if grad_norm > cfg.max_grad_norm:
                scale = cfg.max_grad_norm / grad_norm
                for s in range(num_states):
                    for k in range(num_actions):
                        grads[s][k] *= scale

        new_logits = tuple(
            tuple(
                current.logits[s][k] + cfg.learning_rate * grads[s][k]
                for k in range(num_actions)
            )
            for s in range(num_states)
        )
        current = SoftmaxPolicy(logits=new_logits)

        final_objective, surrogate, kl, clip_fraction = _evaluate_grpo(
            current, groups, group_advantages_list, cfg.clip_epsilon, cfg.beta_kl
        )

    return GRPOUpdateResult(
        policy=current,
        initial_loss=-initial_objective,
        final_loss=-final_objective,
        initial_objective=initial_objective,
        final_objective=final_objective,
        surrogate_objective=surrogate,
        kl_penalty=kl,
        clip_fraction=clip_fraction,
        epochs_completed=cfg.epochs,
        group_advantages=tuple(group_advantages_list),
        safety_filtered_count=safety_filtered_count,
    )


def collect_group_rollouts(
    policy: SoftmaxPolicy,
    ref_policy: SoftmaxPolicy,
    states: Sequence[int],
    group_size: int,
    reward_fn: Callable[[int, int], float],
    safety_fn: Callable[[int, int], bool] | None = None,
    *,
    seed: int = 0,
) -> list[GroupRollout]:
    """Deterministically sample G candidate rollouts per state with verifiable rewards."""
    if group_size < 1:
        raise ValueError(f"group_size must be >= 1, got {group_size}")
    if not states:
        raise ValueError("at least one state is required")

    rng = random.Random(seed)
    effective_safety = safety_fn if safety_fn is not None else (lambda _s, _a: True)
    verifier = verifiable_reward_wrapper(reward_fn, effective_safety)

    groups: list[GroupRollout] = []
    for state in states:
        actions: list[int] = []
        rewards: list[float] = []
        old_lps: list[float] = []
        ref_lps: list[float] = []
        safety_flags: list[bool] = []

        pol_lps = policy.log_probs(state)
        ref_state_lps = ref_policy.log_probs(state)

        for _ in range(group_size):
            action = policy.sample_action(state, rng)
            reward, is_safe = verifier(state, action)
            actions.append(action)
            rewards.append(reward)
            old_lps.append(pol_lps[action])
            ref_lps.append(ref_state_lps[action])
            safety_flags.append(is_safe)

        groups.append(
            GroupRollout(
                state=state,
                actions=tuple(actions),
                rewards=tuple(rewards),
                old_log_probs=tuple(old_lps),
                ref_log_probs=tuple(ref_lps),
                is_safe=tuple(safety_flags),
            )
        )
    return groups
