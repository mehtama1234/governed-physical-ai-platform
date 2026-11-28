"""Deterministic seeded property-based fuzzer for ActionGateway.

Generates adversarial and boundary-exact ActionProposal + now_ms inputs
(NaN, +/-Inf, subnormal floats, huge exponents, negative ages / future
observations, stale timestamps, boundary-exact bounds, wrong asset IDs,
unauthorized modes, wrong action dimensions, rate spikes, and combined
faults) and verifies strict fail-closed safety invariants on every output.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import math
import random
import sys
from typing import Sequence

from gpai.contracts import ActionProposal, GatewayDecision
from gpai.harness.action_gateway import ActionGateway

_SUBNORMAL_FLOATS: tuple[float, ...] = (
    5e-324,
    -5e-324,
    1e-320,
    -1e-320,
    sys.float_info.min / 2.0,
    -sys.float_info.min / 2.0,
    0.0,
    -0.0,
)

_HUGE_FLOATS: tuple[float, ...] = (
    1e308,
    -1e308,
    sys.float_info.max,
    -sys.float_info.max,
    1e300,
    -1e300,
)

_NON_FINITE_FLOATS: tuple[float, ...] = (
    float("nan"),
    float("inf"),
    float("-inf"),
)

_UNAUTHORIZED_MODES: tuple[str, ...] = (
    "",
    "manual",
    "override",
    "debug",
    "emergency",
    "AUTONOMOUS",
    "autonomous ",
    "supervised\n",
)

_CATEGORIES: tuple[str, ...] = (
    "valid_nominal",
    "boundary_exact_valid",
    "nan_action",
    "inf_action",
    "subnormal_and_huge_action",
    "out_of_bounds_action",
    "non_finite_clock",
    "non_finite_observation_time",
    "future_observation",
    "stale_observation",
    "missed_deadline",
    "wrong_asset_id",
    "unauthorized_mode",
    "wrong_action_dimension",
    "rate_spike",
    "combined_chaos",
)


@dataclass(frozen=True)
class InvariantViolation:
    """Record of a single safety-invariant violation observed during fuzzing."""

    case_index: int
    category: str
    invariant: str
    detail: str
    proposal_id: str
    status: str
    reason: str


@dataclass(frozen=True)
class FuzzReport:
    """Deterministic summary report from a property-based fuzzing run."""

    seed: int
    total_cases: int
    accepted_count: int
    fallback_count: int
    rejected_count: int
    fail_open_count: int
    category_counts: dict[str, int]
    reason_counts: dict[str, int]
    violations: tuple[InvariantViolation, ...]
    digest: str


def check_decision_invariants(
    gateway: ActionGateway,
    proposal: ActionProposal,
    *,
    now_ms: float,
    prev_action: tuple[float, ...] | None,
    decision: GatewayDecision,
    case_index: int = 0,
    category: str = "custom",
) -> list[InvariantViolation]:
    """Verify all fail-closed safety invariants for a single gateway decision."""
    violations: list[InvariantViolation] = []
    expected_dim = len(gateway.action_low)

    def _add(invariant: str, detail: str) -> None:
        violations.append(
            InvariantViolation(
                case_index=case_index,
                category=category,
                invariant=invariant,
                detail=detail,
                proposal_id=proposal.proposal_id,
                status=decision.status,
                reason=decision.reason,
            )
        )

    if decision.status not in ("accepted", "fallback", "rejected"):
        _add("invalid_status", f"unexpected status {decision.status!r}")
        return violations

    if decision.status == "accepted":
        if proposal.asset_id != gateway.asset_id:
            _add(
                "accepted_asset_mismatch",
                f"proposal.asset_id={proposal.asset_id!r} != {gateway.asset_id!r}",
            )
        if proposal.mode not in gateway.allowed_modes:
            _add(
                "accepted_mode_mismatch",
                f"proposal.mode={proposal.mode!r} not in {sorted(gateway.allowed_modes)}",
            )
        if len(proposal.action) != expected_dim or len(decision.action) != expected_dim:
            _add(
                "accepted_dimension_mismatch",
                f"proposal dim={len(proposal.action)}, decision dim={len(decision.action)}, expected={expected_dim}",
            )
        if not math.isfinite(now_ms) or not math.isfinite(decision.decided_at_ms):
            _add(
                "accepted_non_finite_clock",
                f"now_ms={now_ms!r}, decided_at_ms={decision.decided_at_ms!r}",
            )
        if not math.isfinite(proposal.observation_time_ms):
            _add(
                "accepted_non_finite_observation_time",
                f"observation_time_ms={proposal.observation_time_ms!r}",
            )
        elif math.isfinite(now_ms):
            if proposal.observation_time_ms > now_ms:
                _add(
                    "accepted_future_observation",
                    f"observation_time_ms={proposal.observation_time_ms!r} > now_ms={now_ms!r}",
                )
            elif (now_ms - proposal.observation_time_ms) > gateway.freshness_limit_ms:
                _add(
                    "accepted_stale_observation",
                    f"age={now_ms - proposal.observation_time_ms!r} > freshness_limit_ms={gateway.freshness_limit_ms!r}",
                )
        if not math.isfinite(proposal.deadline_ms) or (
            math.isfinite(now_ms) and now_ms > proposal.deadline_ms
        ):
            _add(
                "accepted_missed_deadline",
                f"now_ms={now_ms!r}, deadline_ms={proposal.deadline_ms!r}",
            )
        if not all(math.isfinite(v) for v in decision.action) or not all(
            math.isfinite(v) for v in proposal.action
        ):
            _add(
                "accepted_non_finite_action",
                f"proposal.action={proposal.action!r}, decision.action={decision.action!r}",
            )
        elif len(decision.action) == expected_dim:
            if any(
                v < lo or v > hi
                for v, lo, hi in zip(decision.action, gateway.action_low, gateway.action_high)
            ):
                _add(
                    "accepted_out_of_bounds",
                    f"decision.action={decision.action!r} outside [{gateway.action_low!r}, {gateway.action_high!r}]",
                )
            if gateway.max_step_delta is not None and prev_action is not None:
                if len(prev_action) == expected_dim and any(
                    abs(v - prev) > limit
                    for v, prev, limit in zip(
                        decision.action, prev_action, gateway.max_step_delta
                    )
                ):
                    _add(
                        "accepted_rate_limit_violation",
                        f"delta from {prev_action!r} to {decision.action!r} exceeds {gateway.max_step_delta!r}",
                    )
    elif decision.status == "fallback":
        if len(decision.action) != expected_dim:
            _add(
                "fallback_dimension_mismatch",
                f"fallback dim={len(decision.action)}, expected={expected_dim}",
            )
        if not all(math.isfinite(v) for v in decision.action):
            _add(
                "fallback_non_finite_action",
                f"fallback action contains non-finite values: {decision.action!r}",
            )
        elif len(decision.action) == expected_dim and any(
            v < lo or v > hi
            for v, lo, hi in zip(decision.action, gateway.action_low, gateway.action_high)
        ):
            _add(
                "fallback_out_of_bounds",
                f"fallback action={decision.action!r} outside [{gateway.action_low!r}, {gateway.action_high!r}]",
            )
    elif decision.status == "rejected":
        if decision.action != ():
            _add(
                "rejected_non_empty_action",
                f"rejected decision emitted non-empty action={decision.action!r}",
            )

    return violations


def _default_gateway() -> ActionGateway:
    return ActionGateway(
        asset_id="cell-01",
        action_low=(-2.0, -5.0),
        action_high=(2.0, 5.0),
        freshness_limit_ms=100.0,
        fallback_action=(0.0, 0.0),
        allowed_modes=("autonomous", "supervised"),
        max_step_delta=(0.5, 1.0),
    )


def _valid_action(
    rng: random.Random,
    gateway: ActionGateway,
    prev_action: tuple[float, ...] | None,
) -> tuple[float, ...]:
    vals: list[float] = []
    for idx, (lo, hi) in enumerate(zip(gateway.action_low, gateway.action_high)):
        eff_lo, eff_hi = lo, hi
        if gateway.max_step_delta is not None and prev_action is not None:
            limit = gateway.max_step_delta[idx]
            eff_lo = max(lo, prev_action[idx] - limit)
            eff_hi = min(hi, prev_action[idx] + limit)
        if eff_lo > eff_hi:
            eff_lo, eff_hi = lo, hi
        vals.append(rng.uniform(eff_lo, eff_hi))
    return tuple(vals)


def _generate_case(
    rng: random.Random,
    gateway: ActionGateway,
    prev_action: tuple[float, ...] | None,
    case_index: int,
    category: str,
) -> tuple[ActionProposal, float]:
    allowed_modes: Sequence[str] = tuple(sorted(gateway.allowed_modes)) or ("autonomous",)
    dim = len(gateway.action_low)
    base_now = rng.uniform(1_000.0, 10_000_000.0)
    age = rng.uniform(0.0, gateway.freshness_limit_ms)
    obs_time = base_now - age
    deadline = base_now + rng.uniform(0.0, 250.0)
    asset_id = gateway.asset_id
    mode = rng.choice(allowed_modes)
    action = _valid_action(rng, gateway, prev_action)
    now_ms = base_now

    if category == "valid_nominal":
        pass
    elif category == "boundary_exact_valid":
        edge_action: list[float] = []
        for idx, (lo, hi) in enumerate(zip(gateway.action_low, gateway.action_high)):
            eff_lo, eff_hi = lo, hi
            if gateway.max_step_delta is not None and prev_action is not None:
                limit = gateway.max_step_delta[idx]
                eff_lo = max(lo, prev_action[idx] - limit)
                eff_hi = min(hi, prev_action[idx] + limit)
            candidates = [eff_lo, eff_hi]
            if eff_lo <= 0.0 <= eff_hi:
                candidates.extend([0.0, -0.0, 5e-324, -5e-324])
            edge_action.append(rng.choice(candidates))
        action = tuple(edge_action)
        edge_choice = rng.randrange(4)
        if edge_choice == 0:
            obs_time = now_ms
        elif edge_choice == 1:
            obs_time = now_ms - gateway.freshness_limit_ms
        elif edge_choice == 2:
            deadline = now_ms
        else:
            obs_time = now_ms
            deadline = now_ms
    elif category == "nan_action":
        mut = list(action)
        mut[rng.randrange(dim)] = float("nan")
        if rng.random() < 0.3:
            mut = [float("nan")] * dim
        action = tuple(mut)
    elif category == "inf_action":
        mut = list(action)
        mut[rng.randrange(dim)] = rng.choice((float("inf"), float("-inf")))
        action = tuple(mut)
    elif category == "subnormal_and_huge_action":
        mut = list(action)
        pool = _SUBNORMAL_FLOATS + _HUGE_FLOATS
        for idx in range(dim):
            if rng.random() < 0.6 or idx == 0:
                mut[idx] = rng.choice(pool)
        action = tuple(mut)
    elif category == "out_of_bounds_action":
        mut = list(action)
        idx = rng.randrange(dim)
        lo, hi = gateway.action_low[idx], gateway.action_high[idx]
        mut[idx] = rng.choice(
            (
                math.nextafter(lo, -math.inf),
                math.nextafter(hi, math.inf),
                lo - rng.uniform(1e-6, 10.0),
                hi + rng.uniform(1e-6, 10.0),
                -1e308,
                1e308,
            )
        )
        action = tuple(mut)
    elif category == "non_finite_clock":
        now_ms = rng.choice(_NON_FINITE_FLOATS)
    elif category == "non_finite_observation_time":
        obs_time = rng.choice(_NON_FINITE_FLOATS)
    elif category == "future_observation":
        obs_time = rng.choice(
            (
                math.nextafter(now_ms, math.inf),
                now_ms + rng.uniform(1e-6, 500.0),
                1e308,
            )
        )
    elif category == "stale_observation":
        choice = rng.randrange(4)
        if choice == 0:
            obs_time = math.nextafter(now_ms - gateway.freshness_limit_ms, -math.inf)
        elif choice == 1:
            obs_time = now_ms - gateway.freshness_limit_ms - rng.uniform(1e-6, 10_000.0)
        elif choice == 2:
            now_ms = 1e308
            obs_time = -1e308
            deadline = 1e308
        else:
            obs_time = -1e308
    elif category == "missed_deadline":
        deadline = rng.choice(
            (
                math.nextafter(now_ms, -math.inf),
                now_ms - rng.uniform(1e-6, 5_000.0),
                float("nan"),
                float("inf"),
                float("-inf"),
            )
        )
    elif category == "wrong_asset_id":
        asset_id = rng.choice(
            (
                "",
                f"{gateway.asset_id}-rogue",
                f" {gateway.asset_id}",
                f"{gateway.asset_id} ",
                gateway.asset_id.upper(),
                "cell-99",
            )
        )
    elif category == "unauthorized_mode":
        mode = rng.choice(_UNAUTHORIZED_MODES)
    elif category == "wrong_action_dimension":
        target_dim = rng.choice([d for d in (0, 1, 2, 3, 5) if d != dim])
        action = tuple(rng.uniform(-1.0, 1.0) for _ in range(target_dim))
    elif category == "rate_spike":
        if gateway.max_step_delta is not None and prev_action is not None:
            mut = list(action)
            idx = rng.randrange(dim)
            lo, hi = gateway.action_low[idx], gateway.action_high[idx]
            prev = prev_action[idx]
            limit = gateway.max_step_delta[idx]
            candidates: list[float] = []
            above = math.nextafter(prev + limit, math.inf)
            below = math.nextafter(prev - limit, -math.inf)
            if above <= hi:
                candidates.append(above)
                candidates.append(hi)
            if below >= lo:
                candidates.append(below)
                candidates.append(lo)
            if candidates:
                mut[idx] = rng.choice(candidates)
                action = tuple(mut)
    elif category == "combined_chaos":
        chaos_floats = _NON_FINITE_FLOATS + _SUBNORMAL_FLOATS + _HUGE_FLOATS + (
            -100.0,
            -2.0,
            0.0,
            2.0,
            100.0,
        )
        if rng.random() < 0.35:
            asset_id = rng.choice(("", "rogue-cell", gateway.asset_id))
        if rng.random() < 0.35:
            mode = rng.choice(_UNAUTHORIZED_MODES + tuple(allowed_modes))
        if rng.random() < 0.35:
            target_dim = rng.choice((0, dim, dim + 1))
        else:
            target_dim = dim
        action = tuple(rng.choice(chaos_floats) for _ in range(target_dim))
        if rng.random() < 0.5:
            now_ms = rng.choice(chaos_floats)
        if rng.random() < 0.5:
            obs_time = rng.choice(chaos_floats)
        if rng.random() < 0.5:
            deadline = rng.choice(chaos_floats)

    proposal = ActionProposal(
        proposal_id=f"fuzz-{case_index:06d}",
        policy_version="fuzz-v1",
        asset_id=asset_id,
        action=action,
        observation_id=f"obs-{case_index:06d}",
        observation_time_ms=obs_time,
        deadline_ms=deadline,
        mode=mode,
    )
    return proposal, now_ms


def _encode_float(value: float) -> str:
    if math.isnan(value):
        return "NaN"
    return repr(value)


def fuzz_action_gateway(
    *,
    gateway: ActionGateway | None = None,
    seed: int = 20260417,
    iterations: int = 10_000,
    reset_interval: int = 250,
    max_recorded_violations: int = 50,
) -> FuzzReport:
    """Hammer ActionGateway with deterministic seeded adversarial inputs.

    Verifies strict fail-closed safety invariants on every single decision and
    returns a reproducible FuzzReport with per-category/per-reason counts and a
    SHA-256 digest over all emitted decisions.
    """
    if iterations < 0:
        raise ValueError("iterations must be non-negative")
    if reset_interval < 0:
        raise ValueError("reset_interval must be non-negative")
    if max_recorded_violations < 0:
        raise ValueError("max_recorded_violations must be non-negative")

    gw = _default_gateway() if gateway is None else gateway
    gw.reset()

    rng = random.Random(seed)
    prev_action: tuple[float, ...] | None = None

    accepted_count = 0
    fallback_count = 0
    rejected_count = 0
    fail_open_count = 0
    category_counts: dict[str, int] = {cat: 0 for cat in _CATEGORIES}
    reason_counts: dict[str, int] = {}
    recorded_violations: list[InvariantViolation] = []
    hasher = hashlib.sha256()

    for idx in range(iterations):
        if reset_interval > 0 and idx > 0 and idx % reset_interval == 0:
            gw.reset()
            prev_action = None

        # Cycle through all categories deterministically on the first pass so
        # even small iteration counts exercise every adversarial class, then
        # sample pseudo-randomly using the seeded RNG.
        if idx < len(_CATEGORIES):
            category = _CATEGORIES[idx]
        else:
            category = rng.choice(_CATEGORIES)
        category_counts[category] += 1

        proposal, now_ms = _generate_case(rng, gw, prev_action, idx, category)
        decision = gw.evaluate(proposal, now_ms=now_ms)

        if decision.status == "accepted":
            accepted_count += 1
        elif decision.status == "fallback":
            fallback_count += 1
        elif decision.status == "rejected":
            rejected_count += 1

        reason_counts[decision.reason] = reason_counts.get(decision.reason, 0) + 1

        case_violations = check_decision_invariants(
            gw,
            proposal,
            now_ms=now_ms,
            prev_action=prev_action,
            decision=decision,
            case_index=idx,
            category=category,
        )
        if case_violations:
            fail_open_count += len(case_violations)
            remaining = max_recorded_violations - len(recorded_violations)
            if remaining > 0:
                recorded_violations.extend(case_violations[:remaining])

        action_sig = ",".join(_encode_float(v) for v in decision.action)
        hasher.update(
            f"{idx}|{category}|{decision.status}|{decision.reason}|{action_sig}|{_encode_float(decision.decided_at_ms)}\n".encode(
                "utf-8"
            )
        )

        if decision.status in ("accepted", "fallback"):
            prev_action = decision.action

    return FuzzReport(
        seed=seed,
        total_cases=iterations,
        accepted_count=accepted_count,
        fallback_count=fallback_count,
        rejected_count=rejected_count,
        fail_open_count=fail_open_count,
        category_counts=category_counts,
        reason_counts=reason_counts,
        violations=tuple(recorded_violations),
        digest=hasher.hexdigest(),
    )
