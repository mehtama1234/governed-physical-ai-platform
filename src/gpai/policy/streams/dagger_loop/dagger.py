"""Interactive DAgger (Dataset Aggregation) loop over ControlSafetyFilter interventions.

Implements Ross, Gordon & Bagnell (2011) Dataset Aggregation for the 1D damped
double-integrator positioning plant (`PhysicsSurrogate` + `ControlSafetyFilter`):
- Linear feedback policy: ``u = w0 * (target - x) + w1 * (-v) + w2``
- Mixing schedule: ``beta_k = beta0 ** k`` blending safe expert actions with
  safety-filtered learner actions during rollout collection
- Exact 3x3 normal-equation ridge regression solved via Gauss-Jordan elimination
  with partial pivoting over all aggregated rollout + intervention samples
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import random
from typing import Sequence

from gpai.contracts import ActionProposal, Observation
from gpai.control.safety_filter import ControlSafetyFilter, SafetyBounds
from gpai.control.surrogate import PhysicsSurrogate
from gpai.policy.baseline import CandidatePolicy, ReferenceLQRPolicy


def solve_3x3_gauss_jordan(
    matrix: Sequence[Sequence[float]],
    rhs: Sequence[float],
    *,
    pivot_eps: float = 1e-12,
) -> tuple[float, float, float]:
    """Solve a 3x3 linear system A x = b via Gauss-Jordan elimination with partial pivoting."""
    if len(matrix) != 3 or any(len(row) != 3 for row in matrix) or len(rhs) != 3:
        raise ValueError("solve_3x3_gauss_jordan requires a 3x3 matrix and a 3-element rhs")

    aug = [
        [float(matrix[r][0]), float(matrix[r][1]), float(matrix[r][2]), float(rhs[r])]
        for r in range(3)
    ]
    if any(not math.isfinite(val) for row in aug for val in row):
        raise ValueError("linear system contains non-finite values")

    for col in range(3):
        pivot_row = max(range(col, 3), key=lambda r: abs(aug[r][col]))
        pivot_val = aug[pivot_row][col]
        if abs(pivot_val) < pivot_eps:
            raise ValueError("3x3 normal matrix is singular or ill-conditioned")

        if pivot_row != col:
            aug[col], aug[pivot_row] = aug[pivot_row], aug[col]

        inv_pivot = 1.0 / aug[col][col]
        for j in range(col, 4):
            aug[col][j] *= inv_pivot

        for r in range(3):
            if r == col:
                continue
            factor = aug[r][col]
            if factor != 0.0:
                for j in range(col, 4):
                    aug[r][j] -= factor * aug[col][j]

    return (aug[0][3], aug[1][3], aug[2][3])


@dataclass(frozen=True)
class DAggerSample:
    """Single supervised state-action sample aggregated during a DAgger rollout."""

    pos_err: float
    neg_vel: float
    target_action: float
    learner_action: float
    intervened: bool
    round_index: int
    sample_weight: float = 1.0

    def __post_init__(self) -> None:
        if not all(
            math.isfinite(v)
            for v in (self.pos_err, self.neg_vel, self.target_action, self.learner_action, self.sample_weight)
        ):
            raise ValueError("DAggerSample numeric fields must be finite")
        if self.sample_weight <= 0.0:
            raise ValueError(f"sample_weight must be positive, got {self.sample_weight}")
        if self.round_index < 0:
            raise ValueError(f"round_index must be >= 0, got {self.round_index}")


def fit_ridge_regression_3d(
    samples: Sequence[DAggerSample],
    *,
    ridge_lambda: float = 1e-3,
) -> tuple[float, float, float]:
    """Fit ``u = w0*(target-x) + w1*(-v) + w2`` via exact 3x3 normal-equation ridge regression."""
    if not samples:
        raise ValueError("at least one DAggerSample is required for ridge regression")
    if not math.isfinite(ridge_lambda) or ridge_lambda <= 0.0:
        raise ValueError(f"ridge_lambda must be finite and > 0, got {ridge_lambda}")

    # Accumulate A = X^T W X + lambda * I_3 and b = X^T W y
    a00 = ridge_lambda
    a01 = 0.0
    a02 = 0.0
    a11 = ridge_lambda
    a12 = 0.0
    a22 = ridge_lambda
    b0 = 0.0
    b1 = 0.0
    b2 = 0.0

    for sample in samples:
        w = sample.sample_weight
        f0 = sample.pos_err
        f1 = sample.neg_vel
        y = sample.target_action

        a00 += w * f0 * f0
        a01 += w * f0 * f1
        a02 += w * f0
        a11 += w * f1 * f1
        a12 += w * f1
        a22 += w

        b0 += w * f0 * y
        b1 += w * f1 * y
        b2 += w * y

    matrix = (
        (a00, a01, a02),
        (a01, a11, a12),
        (a02, a12, a22),
    )
    return solve_3x3_gauss_jordan(matrix, (b0, b1, b2))


@dataclass(frozen=True)
class LinearFeedbackPolicy:
    """Linear state-feedback policy: ``u = w0 * (target - x) + w1 * (-v) + w2``."""

    w0: float
    w1: float
    w2: float = 0.0
    version: str = "dagger-learner"
    deadline_budget_ms: float = 50.0

    def __post_init__(self) -> None:
        if not all(math.isfinite(v) for v in (self.w0, self.w1, self.w2, self.deadline_budget_ms)):
            raise ValueError("LinearFeedbackPolicy parameters must be finite")

    @property
    def weights(self) -> tuple[float, float, float]:
        return (self.w0, self.w1, self.w2)

    def act(self, position: float, velocity: float, target_position: float) -> float:
        return self.w0 * (target_position - position) + self.w1 * (-velocity) + self.w2

    def propose(self, obs: Observation, *, proposal_id: str, mode: str = "autonomous") -> ActionProposal:
        pos_err = obs.target_position - obs.position
        accel = self.w0 * pos_err + self.w1 * (-obs.velocity) + self.w2
        return ActionProposal(
            proposal_id=proposal_id,
            policy_version=self.version,
            asset_id=obs.asset_id,
            action=(round(accel, 6),),
            observation_id=obs.observation_id,
            observation_time_ms=obs.timestamp_ms,
            deadline_ms=obs.timestamp_ms + self.deadline_budget_ms,
            mode=mode,
            metadata={"controller": "dagger_linear_feedback", "pos_err": round(pos_err, 6)},
        )

    def to_candidate_policy(self, *, version: str | None = None) -> CandidatePolicy:
        return CandidatePolicy(
            version=version or self.version,
            kp=self.w0,
            kd=self.w1,
            bias=self.w2,
            deadline_budget_ms=self.deadline_budget_ms,
        )


@dataclass(frozen=True)
class DAggerConfig:
    """Hyperparameters and environment settings for the interactive DAgger loop."""

    rounds: int = 3
    episodes_per_round: int = 6
    steps_per_episode: int = 60
    eval_episodes: int = 8
    eval_steps_per_episode: int = 80
    beta0: float = 0.7
    ridge_lambda: float = 1e-3
    intervention_weight: float = 2.0
    dt: float = 0.05
    damping: float = 0.10
    seed: int = 42
    initial_weights: tuple[float, float, float] = (5.5, 0.15, 0.8)
    expert_kp: float = 1.6
    expert_kd: float = 1.8
    asset_id: str = "cell-conveyor-01"

    def __post_init__(self) -> None:
        if self.rounds < 1:
            raise ValueError(f"rounds must be >= 1, got {self.rounds}")
        if self.episodes_per_round < 1:
            raise ValueError(f"episodes_per_round must be >= 1, got {self.episodes_per_round}")
        if self.steps_per_episode < 1:
            raise ValueError(f"steps_per_episode must be >= 1, got {self.steps_per_episode}")
        if self.eval_episodes < 1:
            raise ValueError(f"eval_episodes must be >= 1, got {self.eval_episodes}")
        if self.eval_steps_per_episode < 1:
            raise ValueError(f"eval_steps_per_episode must be >= 1, got {self.eval_steps_per_episode}")
        if not (0.0 <= self.beta0 <= 1.0):
            raise ValueError(f"beta0 must be in [0, 1], got {self.beta0}")
        if not math.isfinite(self.ridge_lambda) or self.ridge_lambda <= 0.0:
            raise ValueError(f"ridge_lambda must be finite and > 0, got {self.ridge_lambda}")
        if not math.isfinite(self.intervention_weight) or self.intervention_weight < 1.0:
            raise ValueError(f"intervention_weight must be >= 1.0, got {self.intervention_weight}")
        if not math.isfinite(self.dt) or self.dt <= 0.0:
            raise ValueError(f"dt must be > 0, got {self.dt}")
        if not math.isfinite(self.damping) or self.damping < 0.0:
            raise ValueError(f"damping must be >= 0, got {self.damping}")
        if len(self.initial_weights) != 3 or not all(math.isfinite(w) for w in self.initial_weights):
            raise ValueError("initial_weights must be a 3-tuple of finite floats")
        if not (math.isfinite(self.expert_kp) and math.isfinite(self.expert_kd)):
            raise ValueError("expert gains must be finite")


@dataclass(frozen=True)
class EvaluationMetrics:
    """Closed-loop evaluation metrics of a policy guarded by ControlSafetyFilter."""

    intervention_rate: float
    tracking_rmse: float
    mean_abs_action_error: float
    total_steps: int
    intervention_count: int


@dataclass(frozen=True)
class DAggerRoundReport:
    """Summary metrics and fitted parameters for a single DAgger round."""

    round_index: int
    beta: float
    weights_before: tuple[float, float, float]
    weights_after: tuple[float, float, float]
    new_samples: int
    dataset_size: int
    rollout_interventions: int
    rollout_intervention_rate: float
    eval_intervention_rate_before: float
    eval_intervention_rate_after: float
    eval_tracking_rmse_before: float
    eval_tracking_rmse_after: float
    eval_mean_abs_action_error_after: float
    train_mse: float


class DAggerTrainer:
    """Interactive DAgger trainer turning safety-filter / expert interventions into policy updates."""

    def __init__(
        self,
        config: DAggerConfig | None = None,
        *,
        safety_filter: ControlSafetyFilter | None = None,
        expert_policy: ReferenceLQRPolicy | None = None,
        bounds: SafetyBounds | None = None,
    ) -> None:
        self.config = config or DAggerConfig()
        self.surrogate = (
            safety_filter.surrogate
            if safety_filter is not None
            else PhysicsSurrogate(dt=self.config.dt, damping=self.config.damping)
        )
        self.safety_filter = safety_filter or ControlSafetyFilter(
            surrogate=self.surrogate,
            bounds=bounds or SafetyBounds(),
        )
        self.expert_policy = expert_policy or ReferenceLQRPolicy(
            kp=self.config.expert_kp,
            kd=self.config.expert_kd,
        )
        self.policy = LinearFeedbackPolicy(
            w0=self.config.initial_weights[0],
            w1=self.config.initial_weights[1],
            w2=self.config.initial_weights[2],
            version="dagger-init",
        )
        self._rng = random.Random(self.config.seed)
        self._dataset: list[DAggerSample] = []
        self._reports: list[DAggerRoundReport] = []

        eval_rng = random.Random(self.config.seed + 10_007)
        self._eval_scenarios: tuple[tuple[float, float, float], ...] = tuple(
            self._sample_safe_scenario(eval_rng) for _ in range(self.config.eval_episodes)
        )

    @property
    def dataset(self) -> tuple[DAggerSample, ...]:
        return tuple(self._dataset)

    @property
    def reports(self) -> tuple[DAggerRoundReport, ...]:
        return tuple(self._reports)

    def beta_for_round(self, round_index: int) -> float:
        if round_index < 0:
            raise ValueError(f"round_index must be >= 0, got {round_index}")
        return float(self.config.beta0 ** round_index)

    def _sample_safe_scenario(self, rng: random.Random) -> tuple[float, float, float]:
        b = self.safety_filter.bounds
        x_lo = b.x_min * 0.75
        x_hi = b.x_max * 0.75
        v_lim = b.v_max * 0.50
        t_lo = b.x_min * 0.65
        t_hi = b.x_max * 0.65

        for _ in range(64):
            x0 = rng.uniform(x_lo, x_hi)
            v0 = rng.uniform(-v_lim, v_lim)
            target = rng.uniform(t_lo, t_hi)
            if abs(target - x0) < 0.25:
                continue
            if self.safety_filter.in_invariant_set(x0, v0):
                return (x0, v0, target)

        return (x_lo * 0.5, 0.0, t_hi * 0.5)

    def _make_observation(
        self,
        *,
        obs_id: str,
        step_index: int,
        position: float,
        velocity: float,
        target_position: float,
    ) -> Observation:
        return Observation(
            observation_id=obs_id,
            asset_id=self.config.asset_id,
            timestamp_ms=step_index * self.surrogate.dt * 1000.0,
            position=position,
            velocity=velocity,
            target_position=target_position,
            metadata={"source": "dagger_trainer"},
        )

    def evaluate(self, policy: LinearFeedbackPolicy | None = None) -> EvaluationMetrics:
        """Evaluate a policy closed-loop under ControlSafetyFilter on deterministic scenarios."""
        pol = policy or self.policy
        total_steps = 0
        interventions = 0
        sq_pos_err_sum = 0.0
        abs_action_err_sum = 0.0

        for ep_idx, (x0, v0, target) in enumerate(self._eval_scenarios):
            x, v = x0, v0
            for step in range(self.config.eval_steps_per_episode):
                obs = self._make_observation(
                    obs_id=f"eval-ep{ep_idx}-s{step}",
                    step_index=step,
                    position=x,
                    velocity=v,
                    target_position=target,
                )
                learner_prop = pol.propose(obs, proposal_id=f"eval-learner-{ep_idx}-{step}")
                learner_filt = self.safety_filter.filter(obs, learner_prop)

                expert_prop = self.expert_policy.propose(obs, proposal_id=f"eval-expert-{ep_idx}-{step}")
                expert_filt = self.safety_filter.filter(obs, expert_prop)

                if learner_filt.intervened:
                    interventions += 1

                pos_err = target - x
                sq_pos_err_sum += pos_err * pos_err
                abs_action_err_sum += abs(learner_prop.action[0] - expert_filt.filtered_action[0])
                total_steps += 1

                u_exec = learner_filt.filtered_action[0]
                x, v = self.surrogate.predict(x, v, u_exec)

        return EvaluationMetrics(
            intervention_rate=interventions / total_steps,
            tracking_rmse=math.sqrt(sq_pos_err_sum / total_steps),
            mean_abs_action_error=abs_action_err_sum / total_steps,
            total_steps=total_steps,
            intervention_count=interventions,
        )

    def run_round(self, round_index: int) -> DAggerRoundReport:
        """Execute one DAgger round: collect mixed rollouts, aggregate, fit ridge regression."""
        weights_before = self.policy.weights
        eval_before = self.evaluate(self.policy)
        beta = self.beta_for_round(round_index)

        round_samples: list[DAggerSample] = []
        rollout_interventions = 0

        for ep_idx in range(self.config.episodes_per_round):
            x, v, target = self._sample_safe_scenario(self._rng)
            for step in range(self.config.steps_per_episode):
                obs = self._make_observation(
                    obs_id=f"r{round_index}-ep{ep_idx}-s{step}",
                    step_index=step,
                    position=x,
                    velocity=v,
                    target_position=target,
                )
                learner_prop = self.policy.propose(obs, proposal_id=f"r{round_index}-l-{ep_idx}-{step}")
                learner_filt = self.safety_filter.filter(obs, learner_prop)

                expert_prop = self.expert_policy.propose(obs, proposal_id=f"r{round_index}-e-{ep_idx}-{step}")
                expert_filt = self.safety_filter.filter(obs, expert_prop)
                u_expert_safe = expert_filt.filtered_action[0]

                if learner_filt.intervened:
                    rollout_interventions += 1

                sample_weight = (
                    self.config.intervention_weight if learner_filt.intervened else 1.0
                )
                round_samples.append(
                    DAggerSample(
                        pos_err=target - x,
                        neg_vel=-v,
                        target_action=u_expert_safe,
                        learner_action=learner_prop.action[0],
                        intervened=learner_filt.intervened,
                        round_index=round_index,
                        sample_weight=sample_weight,
                    )
                )

                # DAgger mixing: execute safe expert with prob beta_k, else safety-filtered learner
                if self._rng.random() < beta:
                    u_exec = u_expert_safe
                else:
                    u_exec = learner_filt.filtered_action[0]

                x, v = self.surrogate.predict(x, v, u_exec)

        self._dataset.extend(round_samples)
        weights_after = fit_ridge_regression_3d(
            self._dataset,
            ridge_lambda=self.config.ridge_lambda,
        )
        self.policy = LinearFeedbackPolicy(
            w0=weights_after[0],
            w1=weights_after[1],
            w2=weights_after[2],
            version=f"dagger-round-{round_index}",
        )

        train_sq_err = sum(
            (
                weights_after[0] * s.pos_err
                + weights_after[1] * s.neg_vel
                + weights_after[2]
                - s.target_action
            )
            ** 2
            for s in self._dataset
        )
        train_mse = train_sq_err / len(self._dataset)
        eval_after = self.evaluate(self.policy)

        report = DAggerRoundReport(
            round_index=round_index,
            beta=beta,
            weights_before=weights_before,
            weights_after=weights_after,
            new_samples=len(round_samples),
            dataset_size=len(self._dataset),
            rollout_interventions=rollout_interventions,
            rollout_intervention_rate=rollout_interventions / len(round_samples),
            eval_intervention_rate_before=eval_before.intervention_rate,
            eval_intervention_rate_after=eval_after.intervention_rate,
            eval_tracking_rmse_before=eval_before.tracking_rmse,
            eval_tracking_rmse_after=eval_after.tracking_rmse,
            eval_mean_abs_action_error_after=eval_after.mean_abs_action_error,
            train_mse=train_mse,
        )
        self._reports.append(report)
        return report

    def train(self, rounds: int | None = None) -> list[DAggerRoundReport]:
        """Run multiple consecutive DAgger rounds and return their per-round reports."""
        num_rounds = self.config.rounds if rounds is None else rounds
        if num_rounds < 1:
            raise ValueError(f"rounds must be >= 1, got {num_rounds}")
        start_round = len(self._reports)
        return [self.run_round(start_round + offset) for offset in range(num_rounds)]
