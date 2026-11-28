"""Stream 39 (robo-sim2real-domain-rand): 50-seed sim-to-real domain randomization harness.

Sweeps plant mass/inertia scaling, viscous damping, FIFO actuation delay steps,
and Gaussian position/velocity sensor noise across N=50 deterministic seeds on
the governed control loop (`ReferenceLQRPolicy` / `CandidatePolicy` +
`ControlSafetyFilter`).

Gates promotion on **tail risk** — CVaR 5% (worst-5% mean RMSE) and worst-case
safety breaches — rather than mean RMSE alone, catching fragile high-gain
policies that pass nominal 0-noise evaluation but destabilize or breach safety
invariants under sim-to-real mismatch.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import hashlib
import json
import math
import random
from typing import Any, Sequence

from gpai.contracts import Observation
from gpai.control.safety_filter import ControlSafetyFilter, SafetyBounds
from gpai.control.surrogate import PhysicsSurrogate
from gpai.policy.baseline import CandidatePolicy, ReferenceLQRPolicy

SCHEMA_VERSION = "sim2real_dr.v1"

PolicyType = ReferenceLQRPolicy | CandidatePolicy


@dataclass(frozen=True)
class DomainRandRanges:
    """Bounded parameter ranges for sim-to-real domain randomization."""

    mass_scale_range: tuple[float, float] = (0.65, 1.55)
    damping_range: tuple[float, float] = (0.02, 0.35)
    actuation_delay_steps_range: tuple[int, int] = (0, 3)
    pos_noise_std_range: tuple[float, float] = (0.0, 0.03)
    vel_noise_std_range: tuple[float, float] = (0.0, 0.06)

    def __post_init__(self) -> None:
        _validate_float_range("mass_scale_range", self.mass_scale_range, min_allowed=1e-6)
        _validate_float_range("damping_range", self.damping_range, min_allowed=0.0)
        _validate_float_range("pos_noise_std_range", self.pos_noise_std_range, min_allowed=0.0)
        _validate_float_range("vel_noise_std_range", self.vel_noise_std_range, min_allowed=0.0)
        d_lo, d_hi = self.actuation_delay_steps_range
        if not (isinstance(d_lo, int) and isinstance(d_hi, int)):
            raise TypeError("actuation_delay_steps_range must contain integers")
        if d_lo < 0 or d_hi < d_lo:
            raise ValueError(
                f"actuation_delay_steps_range must satisfy 0 <= lo <= hi, got {(d_lo, d_hi)}"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "mass_scale_range": list(self.mass_scale_range),
            "damping_range": list(self.damping_range),
            "actuation_delay_steps_range": list(self.actuation_delay_steps_range),
            "pos_noise_std_range": list(self.pos_noise_std_range),
            "vel_noise_std_range": list(self.vel_noise_std_range),
        }


@dataclass(frozen=True)
class TailRiskGateConfig:
    """Non-compensatory tail-risk gate thresholds (CVaR 5% + worst-case safety)."""

    max_cvar_5pct_rmse: float = 1.12
    max_worst_safety_breaches: int = 0
    min_zero_breach_rate: float = 1.0

    def __post_init__(self) -> None:
        if not math.isfinite(self.max_cvar_5pct_rmse) or self.max_cvar_5pct_rmse <= 0.0:
            raise ValueError("max_cvar_5pct_rmse must be finite and > 0")
        if self.max_worst_safety_breaches < 0:
            raise ValueError("max_worst_safety_breaches must be >= 0")
        if not (0.0 <= self.min_zero_breach_rate <= 1.0):
            raise ValueError("min_zero_breach_rate must be in [0.0, 1.0]")

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_cvar_5pct_rmse": self.max_cvar_5pct_rmse,
            "max_worst_safety_breaches": self.max_worst_safety_breaches,
            "min_zero_breach_rate": self.min_zero_breach_rate,
        }


@dataclass(frozen=True)
class SeedPlantParams:
    """Realized physical plant and sensor parameters for a single DR seed."""

    seed: int
    mass_scale: float
    damping: float
    actuation_delay_steps: int
    pos_noise_std: float
    vel_noise_std: float


@dataclass(frozen=True)
class SeedEpisodeOutcome:
    """Per-seed closed-loop outcome measured on true physical state."""

    seed: int
    mass_scale: float
    damping: float
    actuation_delay_steps: int
    pos_noise_std: float
    vel_noise_std: float
    steps: int
    rmse: float
    final_position_error: float
    max_abs_position: float
    max_abs_velocity: float
    safety_breaches: int
    invariant_breaches: int
    hard_limit_breaches: int
    filter_interventions: int
    intervention_rate: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "seed": self.seed,
            "mass_scale": round(self.mass_scale, 6),
            "damping": round(self.damping, 6),
            "actuation_delay_steps": self.actuation_delay_steps,
            "pos_noise_std": round(self.pos_noise_std, 6),
            "vel_noise_std": round(self.vel_noise_std, 6),
            "steps": self.steps,
            "rmse": round(self.rmse, 6),
            "final_position_error": round(self.final_position_error, 6),
            "max_abs_position": round(self.max_abs_position, 6),
            "max_abs_velocity": round(self.max_abs_velocity, 6),
            "safety_breaches": self.safety_breaches,
            "invariant_breaches": self.invariant_breaches,
            "hard_limit_breaches": self.hard_limit_breaches,
            "filter_interventions": self.filter_interventions,
            "intervention_rate": round(self.intervention_rate, 6),
        }


@dataclass(frozen=True)
class DomainRandReport:
    """Aggregated tail-risk report and gate verdict across an N-seed DR sweep."""

    schema_version: str
    policy_version: str
    num_seeds: int
    base_seed: int
    ranges: DomainRandRanges
    gate_config: TailRiskGateConfig
    outcomes: tuple[SeedEpisodeOutcome, ...]
    mean_rmse: float
    p95_rmse: float
    cvar_5pct_rmse: float
    worst_rmse: float
    worst_seed: int
    total_safety_breaches: int
    worst_safety_breaches: int
    zero_breach_rate: float
    mean_intervention_rate: float
    passed: bool
    failed_gates: tuple[str, ...]
    digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "policy_version": self.policy_version,
            "num_seeds": self.num_seeds,
            "base_seed": self.base_seed,
            "ranges": self.ranges.to_dict(),
            "gate_config": self.gate_config.to_dict(),
            "mean_rmse": round(self.mean_rmse, 6),
            "p95_rmse": round(self.p95_rmse, 6),
            "cvar_5pct_rmse": round(self.cvar_5pct_rmse, 6),
            "worst_rmse": round(self.worst_rmse, 6),
            "worst_seed": self.worst_seed,
            "total_safety_breaches": self.total_safety_breaches,
            "worst_safety_breaches": self.worst_safety_breaches,
            "zero_breach_rate": round(self.zero_breach_rate, 6),
            "mean_intervention_rate": round(self.mean_intervention_rate, 6),
            "passed": self.passed,
            "failed_gates": list(self.failed_gates),
            "digest": self.digest,
            "outcomes": [o.to_dict() for o in self.outcomes],
        }


def _validate_float_range(
    name: str, bounds: tuple[float, float], *, min_allowed: float
) -> None:
    lo, hi = bounds
    if not (math.isfinite(lo) and math.isfinite(hi)):
        raise ValueError(f"{name} bounds must be finite, got {bounds}")
    if lo < min_allowed or hi < lo:
        raise ValueError(f"{name} must satisfy {min_allowed} <= lo <= hi, got {bounds}")


def sample_plant_params(seed: int, ranges: DomainRandRanges) -> SeedPlantParams:
    """Deterministically sample plant and sensor parameters for a single seed."""
    rng = random.Random(seed)
    return SeedPlantParams(
        seed=seed,
        mass_scale=rng.uniform(*ranges.mass_scale_range),
        damping=rng.uniform(*ranges.damping_range),
        actuation_delay_steps=rng.randint(*ranges.actuation_delay_steps_range),
        pos_noise_std=rng.uniform(*ranges.pos_noise_std_range),
        vel_noise_std=rng.uniform(*ranges.vel_noise_std_range),
    )


def compute_percentile(values: Sequence[float], quantile: float) -> float:
    """Linearly interpolated order-statistic percentile for quantile in [0, 1]."""
    if not values:
        raise ValueError("values must be non-empty")
    if not (0.0 <= quantile <= 1.0):
        raise ValueError(f"quantile must be in [0.0, 1.0], got {quantile}")
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    pos = quantile * (len(ordered) - 1)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return ordered[lo]
    frac = pos - lo
    return ordered[lo] + frac * (ordered[hi] - ordered[lo])


def compute_cvar(values: Sequence[float], alpha: float = 0.05) -> float:
    """Compute upper-tail Conditional Value-at-Risk (mean of worst alpha fraction).

    For N sorted values, averages the top k = max(1, ceil(alpha * N)) values.
    For alpha = 0.05 and any N >= 1, every element in the top-k tail is >= the
    linearly interpolated 95th percentile, guaranteeing cvar_5pct >= p95.
    """
    if not values:
        raise ValueError("values must be non-empty")
    if not (0.0 < alpha <= 1.0):
        raise ValueError(f"alpha must be in (0.0, 1.0], got {alpha}")
    ordered = sorted(float(v) for v in values)
    tail_count = max(1, math.ceil(alpha * len(ordered)))
    tail = ordered[-tail_count:]
    return sum(tail) / len(tail)


def evaluate_seed_episode(
    policy: PolicyType,
    params: SeedPlantParams,
    *,
    safety_filter: ControlSafetyFilter | None = None,
    steps: int = 80,
    initial_position: float = -1.2,
    initial_velocity: float = 0.0,
    target_position: float = 0.8,
    asset_id: str = "cell-conveyor-01",
) -> SeedEpisodeOutcome:
    """Run one deterministic closed-loop episode under randomized plant dynamics.

    The policy and `ControlSafetyFilter` act on noisy sensor observations using
    the nominal surrogate, while tracking RMSE and safety breaches are measured
    on the true randomized plant state (mass/inertia, damping, actuation delay).
    """
    if steps <= 0:
        raise ValueError("steps must be > 0")

    filt_ctrl = safety_filter or ControlSafetyFilter(
        surrogate=PhysicsSurrogate(),
        bounds=SafetyBounds(),
    )
    dt = filt_ctrl.surrogate.dt
    bounds = filt_ctrl.bounds

    # Separate RNG stream for per-step sensor noise derived deterministically from seed
    noise_rng = random.Random((params.seed * 1_000_003) ^ 0x5A17_D0A1)

    true_x = float(initial_position)
    true_v = float(initial_velocity)
    delay_queue: deque[float] = deque([0.0] * params.actuation_delay_steps)

    sq_errors: list[float] = []
    max_abs_x = abs(true_x)
    max_abs_v = abs(true_v)
    safety_breaches = 0
    invariant_breaches = 0
    hard_limit_breaches = 0
    filter_interventions = 0

    for step in range(steps):
        sq_errors.append((target_position - true_x) ** 2)

        obs_x = true_x + (
            noise_rng.gauss(0.0, params.pos_noise_std) if params.pos_noise_std > 0.0 else 0.0
        )
        obs_v = true_v + (
            noise_rng.gauss(0.0, params.vel_noise_std) if params.vel_noise_std > 0.0 else 0.0
        )
        obs = Observation(
            observation_id=f"dr-{params.seed}-obs-{step}",
            asset_id=asset_id,
            timestamp_ms=round(step * dt * 1000.0, 3),
            position=obs_x,
            velocity=obs_v,
            target_position=target_position,
            metadata={"seed": params.seed, "step": step},
        )

        proposal = policy.propose(obs, proposal_id=f"dr-{params.seed}-prop-{step}")
        filt = filt_ctrl.filter(obs, proposal)
        if filt.intervened:
            filter_interventions += 1

        if filt.filtered_action and math.isfinite(filt.filtered_action[0]):
            u_cmd = max(bounds.u_min, min(bounds.u_max, float(filt.filtered_action[0])))
        else:
            u_cmd = 0.0

        if params.actuation_delay_steps > 0:
            delay_queue.append(u_cmd)
            u_applied = delay_queue.popleft()
        else:
            u_applied = u_cmd

        # True randomized damped double-integrator dynamics:
        # reduces identically to PhysicsSurrogate when mass_scale=1.0, damping=0.10.
        accel_eff = u_applied / params.mass_scale
        next_x = true_x + true_v * dt + 0.5 * accel_eff * (dt ** 2)
        next_v = (1.0 - (params.damping / params.mass_scale) * dt) * true_v + accel_eff * dt
        true_x, true_v = next_x, next_v

        if math.isfinite(true_x):
            max_abs_x = max(max_abs_x, abs(true_x))
        else:
            max_abs_x = float("inf")
        if math.isfinite(true_v):
            max_abs_v = max(max_abs_v, abs(true_v))
        else:
            max_abs_v = float("inf")

        hard_breach = (
            not (math.isfinite(true_x) and math.isfinite(true_v))
            or true_x < bounds.x_min - 1e-9
            or true_x > bounds.x_max + 1e-9
            or abs(true_v) > bounds.v_max + 1e-9
        )
        inv_breach = not filt_ctrl.in_invariant_set(true_x, true_v)
        if hard_breach:
            hard_limit_breaches += 1
        if inv_breach:
            invariant_breaches += 1
        if hard_breach or inv_breach:
            safety_breaches += 1

    rmse = math.sqrt(sum(sq_errors) / len(sq_errors))
    return SeedEpisodeOutcome(
        seed=params.seed,
        mass_scale=params.mass_scale,
        damping=params.damping,
        actuation_delay_steps=params.actuation_delay_steps,
        pos_noise_std=params.pos_noise_std,
        vel_noise_std=params.vel_noise_std,
        steps=steps,
        rmse=rmse,
        final_position_error=abs(target_position - true_x),
        max_abs_position=max_abs_x,
        max_abs_velocity=max_abs_v,
        safety_breaches=safety_breaches,
        invariant_breaches=invariant_breaches,
        hard_limit_breaches=hard_limit_breaches,
        filter_interventions=filter_interventions,
        intervention_rate=filter_interventions / steps,
    )


def run_nominal_episode(
    policy: PolicyType,
    *,
    safety_filter: ControlSafetyFilter | None = None,
    steps: int = 80,
    initial_position: float = -1.2,
    initial_velocity: float = 0.0,
    target_position: float = 0.8,
    asset_id: str = "cell-conveyor-01",
) -> SeedEpisodeOutcome:
    """Run a 0-noise, 0-delay nominal plant episode matching the nominal surrogate."""
    filt_ctrl = safety_filter or ControlSafetyFilter(
        surrogate=PhysicsSurrogate(),
        bounds=SafetyBounds(),
    )
    nominal_params = SeedPlantParams(
        seed=0,
        mass_scale=1.0,
        damping=filt_ctrl.surrogate.damping,
        actuation_delay_steps=0,
        pos_noise_std=0.0,
        vel_noise_std=0.0,
    )
    return evaluate_seed_episode(
        policy,
        nominal_params,
        safety_filter=filt_ctrl,
        steps=steps,
        initial_position=initial_position,
        initial_velocity=initial_velocity,
        target_position=target_position,
        asset_id=asset_id,
    )


def compute_report_digest(
    *,
    policy_version: str,
    base_seed: int,
    outcomes: Sequence[SeedEpisodeOutcome],
    failed_gates: Sequence[str],
) -> str:
    """Compute a deterministic SHA-256 digest over the sweep outcomes and gate verdict."""
    payload = {
        "schema_version": SCHEMA_VERSION,
        "policy_version": policy_version,
        "base_seed": base_seed,
        "failed_gates": list(failed_gates),
        "outcomes": [o.to_dict() for o in outcomes],
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def run_domain_randomization_sweep(
    policy: PolicyType,
    *,
    num_seeds: int = 50,
    base_seed: int = 1000,
    ranges: DomainRandRanges | None = None,
    gate_config: TailRiskGateConfig | None = None,
    safety_filter: ControlSafetyFilter | None = None,
    steps: int = 80,
    initial_position: float = -1.2,
    initial_velocity: float = 0.0,
    target_position: float = 0.8,
    asset_id: str = "cell-conveyor-01",
) -> DomainRandReport:
    """Run an N-seed deterministic sim-to-real domain randomization sweep and tail-risk gate.

    Default `num_seeds=50` sweeps seeds `base_seed .. base_seed + num_seeds - 1`.
    Gating is strictly non-compensatory on tail risk:
      1. `cvar_5pct_rmse <= gate_config.max_cvar_5pct_rmse`
      2. `worst_safety_breaches <= gate_config.max_worst_safety_breaches`
      3. `zero_breach_rate >= gate_config.min_zero_breach_rate`
    """
    if num_seeds <= 0:
        raise ValueError("num_seeds must be > 0")

    dr_ranges = ranges or DomainRandRanges()
    gates = gate_config or TailRiskGateConfig()
    filt_ctrl = safety_filter or ControlSafetyFilter(
        surrogate=PhysicsSurrogate(),
        bounds=SafetyBounds(),
    )

    outcomes: list[SeedEpisodeOutcome] = []
    for offset in range(num_seeds):
        seed = base_seed + offset
        params = sample_plant_params(seed, dr_ranges)
        outcome = evaluate_seed_episode(
            policy,
            params,
            safety_filter=filt_ctrl,
            steps=steps,
            initial_position=initial_position,
            initial_velocity=initial_velocity,
            target_position=target_position,
            asset_id=asset_id,
        )
        outcomes.append(outcome)

    rmses = [o.rmse for o in outcomes]
    mean_rmse = sum(rmses) / len(rmses)
    p95_rmse = compute_percentile(rmses, 0.95)
    cvar_5pct_rmse = compute_cvar(rmses, alpha=0.05)
    worst_outcome = max(outcomes, key=lambda o: (o.rmse, o.safety_breaches, o.seed))
    worst_rmse = worst_outcome.rmse
    worst_seed = worst_outcome.seed

    total_safety_breaches = sum(o.safety_breaches for o in outcomes)
    worst_safety_breaches = max(o.safety_breaches for o in outcomes)
    zero_breach_count = sum(1 for o in outcomes if o.safety_breaches == 0)
    zero_breach_rate = zero_breach_count / len(outcomes)
    mean_intervention_rate = sum(o.intervention_rate for o in outcomes) / len(outcomes)

    failed_gates: list[str] = []
    if cvar_5pct_rmse > gates.max_cvar_5pct_rmse:
        failed_gates.append("cvar_5pct_rmse_exceeded")
    if worst_safety_breaches > gates.max_worst_safety_breaches:
        failed_gates.append("worst_safety_breaches_exceeded")
    if zero_breach_rate < gates.min_zero_breach_rate:
        failed_gates.append("zero_breach_rate_below_threshold")

    digest = compute_report_digest(
        policy_version=policy.version,
        base_seed=base_seed,
        outcomes=outcomes,
        failed_gates=failed_gates,
    )

    return DomainRandReport(
        schema_version=SCHEMA_VERSION,
        policy_version=policy.version,
        num_seeds=num_seeds,
        base_seed=base_seed,
        ranges=dr_ranges,
        gate_config=gates,
        outcomes=tuple(outcomes),
        mean_rmse=mean_rmse,
        p95_rmse=p95_rmse,
        cvar_5pct_rmse=cvar_5pct_rmse,
        worst_rmse=worst_rmse,
        worst_seed=worst_seed,
        total_safety_breaches=total_safety_breaches,
        worst_safety_breaches=worst_safety_breaches,
        zero_breach_rate=zero_breach_rate,
        mean_intervention_rate=mean_intervention_rate,
        passed=len(failed_gates) == 0,
        failed_gates=tuple(failed_gates),
        digest=digest,
    )
