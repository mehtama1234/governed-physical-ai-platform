"""Bit-exact offline replay determinism engine for governed physical AI policies.

Replays a recorded sequence of Observation + now_ms frames through a candidate
policy, ControlSafetyFilter, and ActionGateway completely without hardware,
emitting a canonical SHA-256 trace digest over every decision and action.
Supports step-exact parity diffing to prove 100% bit-exact determinism across
repeated runs and pinpoint the exact first step of divergence when a policy,
safety filter, or gateway threshold changes.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
from typing import Any, Protocol, Sequence

from gpai.contracts import ActionProposal, Observation
from gpai.control.safety_filter import ControlSafetyFilter
from gpai.harness.action_gateway import ActionGateway


class PolicyProtocol(Protocol):
    """Protocol satisfied by any deterministic policy evaluated in offline replay."""

    def propose(
        self,
        obs: Observation,
        *,
        proposal_id: str,
        mode: str = "autonomous",
    ) -> ActionProposal: ...


@dataclass(frozen=True)
class ReplayFrame:
    """Single recorded input frame (Observation + deterministic clock) for offline replay."""

    step: int
    observation: Observation
    now_ms: float
    mode: str = "autonomous"
    proposal_id: str | None = None

    def __post_init__(self) -> None:
        if self.step < 0:
            raise ValueError("ReplayFrame.step must be non-negative")


@dataclass(frozen=True)
class ReplayStepRecord:
    """Immutable record of all decisions and actions produced at one replay step."""

    step: int
    observation_id: str
    proposal_id: str
    now_ms: float
    policy_version: str
    asset_id: str
    proposed_action: tuple[float, ...]
    filtered_action: tuple[float, ...]
    filter_intervened: bool
    filter_reason: str
    in_safe_invariant_set: bool
    gateway_status: str
    gateway_reason: str
    final_action: tuple[float, ...]
    decided_at_ms: float
    step_sha256: str


@dataclass(frozen=True)
class ReplayRunResult:
    """Aggregate result of an offline deterministic replay run."""

    total_steps: int
    accepted_count: int
    fallback_count: int
    rejected_count: int
    filter_intervention_count: int
    steps: tuple[ReplayStepRecord, ...]
    trace_sha256: str


@dataclass(frozen=True)
class ReplayDiff:
    """Bit-exact parity comparison between two offline replay runs."""

    exact_match: bool
    parity_ratio: float
    baseline_sha256: str
    candidate_sha256: str
    total_steps_baseline: int
    total_steps_candidate: int
    matching_steps: int
    diverging_steps: int
    first_divergence_step: int | None
    changed_fields: tuple[str, ...]


_COMPARED_STEP_FIELDS: tuple[str, ...] = (
    "step",
    "observation_id",
    "proposal_id",
    "now_ms",
    "policy_version",
    "asset_id",
    "proposed_action",
    "filtered_action",
    "filter_intervened",
    "filter_reason",
    "in_safe_invariant_set",
    "gateway_status",
    "gateway_reason",
    "final_action",
    "decided_at_ms",
)


def _canonical_float(value: float) -> float | dict[str, str]:
    """Encode floats canonically for strict JSON (allow_nan=False) hashing."""
    if math.isnan(value):
        return {"__float__": "NaN"}
    if math.isinf(value):
        return {"__float__": "Inf" if value > 0.0 else "-Inf"}
    return float(value)


def _canonical_json(payload: Any) -> bytes:
    """Serialize payload into deterministic canonical UTF-8 JSON bytes."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")


def _values_equal(left: Any, right: Any) -> bool:
    """Bit-exact equality helper that treats NaN == NaN and distinguishes -0.0/0.0."""
    if isinstance(left, float) and isinstance(right, float):
        if math.isnan(left) and math.isnan(right):
            return True
        if left == 0.0 and right == 0.0:
            return math.copysign(1.0, left) == math.copysign(1.0, right)
        return left == right
    if isinstance(left, tuple) and isinstance(right, tuple):
        if len(left) != len(right):
            return False
        return all(_values_equal(a, b) for a, b in zip(left, right))
    return left == right


def run_deterministic_replay(
    frames: Sequence[ReplayFrame],
    *,
    policy: PolicyProtocol,
    safety_filter: ControlSafetyFilter,
    gateway: ActionGateway,
    reset_gateway: bool = True,
) -> ReplayRunResult:
    """Replay recorded Observation + now_ms frames offline without hardware.

    Each frame is passed deterministically through:
        policy.propose -> safety_filter.filter -> gateway.evaluate

    Returns a ReplayRunResult containing per-step decision records and a
    canonical SHA-256 `trace_sha256` covering every decision and action.
    """
    if reset_gateway:
        gateway.reset()

    step_records: list[ReplayStepRecord] = []
    canonical_trace: list[dict[str, Any]] = []

    accepted_count = 0
    fallback_count = 0
    rejected_count = 0
    filter_intervention_count = 0

    for frame in frames:
        proposal_id = (
            frame.proposal_id
            if frame.proposal_id is not None
            else f"replay-prop-{frame.step:06d}"
        )
        raw_proposal = policy.propose(
            frame.observation,
            proposal_id=proposal_id,
            mode=frame.mode,
        )
        filt = safety_filter.filter(frame.observation, raw_proposal)
        if filt.intervened:
            filter_intervention_count += 1

        filtered_proposal = ActionProposal(
            proposal_id=raw_proposal.proposal_id,
            policy_version=raw_proposal.policy_version,
            asset_id=raw_proposal.asset_id,
            action=filt.filtered_action,
            observation_id=raw_proposal.observation_id,
            observation_time_ms=raw_proposal.observation_time_ms,
            deadline_ms=raw_proposal.deadline_ms,
            mode=raw_proposal.mode,
            metadata=raw_proposal.metadata,
        )
        decision = gateway.evaluate(filtered_proposal, now_ms=frame.now_ms)

        if decision.status == "accepted":
            accepted_count += 1
        elif decision.status == "fallback":
            fallback_count += 1
        elif decision.status == "rejected":
            rejected_count += 1

        step_payload: dict[str, Any] = {
            "step": frame.step,
            "observation_id": frame.observation.observation_id,
            "proposal_id": decision.proposal_id,
            "now_ms": _canonical_float(frame.now_ms),
            "policy_version": decision.policy_version,
            "asset_id": decision.asset_id,
            "proposed_action": [_canonical_float(v) for v in filt.proposed_action],
            "filtered_action": [_canonical_float(v) for v in filt.filtered_action],
            "filter_intervened": filt.intervened,
            "filter_reason": filt.reason,
            "in_safe_invariant_set": filt.in_safe_invariant_set,
            "gateway_status": decision.status,
            "gateway_reason": decision.reason,
            "final_action": [_canonical_float(v) for v in decision.action],
            "decided_at_ms": _canonical_float(decision.decided_at_ms),
        }
        step_sha256 = hashlib.sha256(_canonical_json(step_payload)).hexdigest()
        canonical_trace.append(step_payload)

        step_records.append(
            ReplayStepRecord(
                step=frame.step,
                observation_id=frame.observation.observation_id,
                proposal_id=decision.proposal_id,
                now_ms=frame.now_ms,
                policy_version=decision.policy_version,
                asset_id=decision.asset_id,
                proposed_action=filt.proposed_action,
                filtered_action=filt.filtered_action,
                filter_intervened=filt.intervened,
                filter_reason=filt.reason,
                in_safe_invariant_set=filt.in_safe_invariant_set,
                gateway_status=decision.status,
                gateway_reason=decision.reason,
                final_action=decision.action,
                decided_at_ms=decision.decided_at_ms,
                step_sha256=step_sha256,
            )
        )

    trace_sha256 = hashlib.sha256(_canonical_json(canonical_trace)).hexdigest()

    return ReplayRunResult(
        total_steps=len(step_records),
        accepted_count=accepted_count,
        fallback_count=fallback_count,
        rejected_count=rejected_count,
        filter_intervention_count=filter_intervention_count,
        steps=tuple(step_records),
        trace_sha256=trace_sha256,
    )


def verify_replay_parity(
    baseline: ReplayRunResult,
    candidate: ReplayRunResult,
) -> ReplayDiff:
    """Compare two replay runs and pinpoint the exact first step of divergence."""
    len_base = len(baseline.steps)
    len_cand = len(candidate.steps)
    common_len = min(len_base, len_cand)
    total_compared = max(len_base, len_cand)

    matching_steps = 0
    diverging_steps = 0
    first_divergence_step: int | None = None
    changed_fields: tuple[str, ...] = ()

    for idx in range(common_len):
        b_step = baseline.steps[idx]
        c_step = candidate.steps[idx]
        if b_step.step_sha256 == c_step.step_sha256:
            matching_steps += 1
            continue

        diverging_steps += 1
        if first_divergence_step is None:
            first_divergence_step = (
                b_step.step if b_step.step == c_step.step else min(b_step.step, c_step.step)
            )
            diffs = [
                field_name
                for field_name in _COMPARED_STEP_FIELDS
                if not _values_equal(getattr(b_step, field_name), getattr(c_step, field_name))
            ]
            changed_fields = tuple(diffs) if diffs else ("step_sha256",)

    if len_base != len_cand:
        diverging_steps += abs(len_base - len_cand)
        if first_divergence_step is None:
            longer = baseline.steps if len_base > len_cand else candidate.steps
            first_divergence_step = longer[common_len].step
            changed_fields = ("trace_length",)

    parity_ratio = 1.0 if total_compared == 0 else matching_steps / total_compared
    exact_match = (
        diverging_steps == 0
        and baseline.trace_sha256 == candidate.trace_sha256
    )

    return ReplayDiff(
        exact_match=exact_match,
        parity_ratio=parity_ratio,
        baseline_sha256=baseline.trace_sha256,
        candidate_sha256=candidate.trace_sha256,
        total_steps_baseline=len_base,
        total_steps_candidate=len_cand,
        matching_steps=matching_steps,
        diverging_steps=diverging_steps,
        first_divergence_step=first_divergence_step,
        changed_fields=changed_fields,
    )
