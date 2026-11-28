"""Canonical immutable contracts shared across all 5 platform layers."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
import math
from typing import Any, Mapping


class Authority(IntEnum):
    READ = 1
    ANALYZE = 2
    SIMULATE = 3
    PROPOSE = 4
    APPROVE = 5
    EXECUTE = 6


@dataclass(frozen=True)
class Observation:
    """Timestamped physical state observation from a plant or HIL backend."""

    observation_id: str
    asset_id: str
    timestamp_ms: float
    position: float
    velocity: float
    target_position: float
    temperature_c: float = 35.0
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ActionProposal:
    """Bounded control proposal submitted by a policy or agent."""

    proposal_id: str
    policy_version: str
    asset_id: str
    action: tuple[float, ...]
    observation_id: str
    observation_time_ms: float
    deadline_ms: float
    mode: str = "autonomous"
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ControlFilterResult:
    """Output of the physics-informed surrogate + MPC/reachability safety filter."""

    proposed_action: tuple[float, ...]
    filtered_action: tuple[float, ...]
    intervened: bool
    predicted_next_position: float
    predicted_next_velocity: float
    physics_residual: float
    in_safe_invariant_set: bool
    reason: str


@dataclass(frozen=True)
class GatewayDecision:
    """Deterministic fail-closed decision emitted by ActionGateway."""

    proposal_id: str
    status: str  # accepted | fallback | rejected
    action: tuple[float, ...]
    reason: str
    decided_at_ms: float
    policy_version: str
    asset_id: str


@dataclass(frozen=True)
class CommandEnvelope:
    """Identity-bound actuation command sent over a swappable transport."""

    session_id: str
    sequence: int
    observation_id: str
    asset_id: str
    action: tuple[float, ...]
    deadline_ms: float


@dataclass(frozen=True)
class CommandAck:
    """Identity-bound acknowledgement returned by the execution backend."""

    session_id: str
    sequence: int
    observation_id: str
    asset_id: str
    status: str  # applied | rejected | timeout
    action: tuple[float, ...]
    applied_at_ms: float
    transport_rtt_ms: float


@dataclass(frozen=True)
class ClaimBoundary:
    """Explicit epistemic scope separating simulation/HIL from physical authority."""

    unit_and_property_verified: bool
    physics_twin_verified: bool
    hil_loopback_verified: bool
    offline_replay_verified: bool
    physical_execution_authorized: bool = False
    statement: str = (
        "Verified in deterministic physics twin and localhost Modbus TCP HIL loopback; "
        "no physical hardware or safety-PLC actuation authority is claimed."
    )


def make_envelope(
    *,
    session_id: str,
    sequence: int,
    observation_id: str,
    asset_id: str,
    action: tuple[float, ...],
    deadline_ms: float,
) -> CommandEnvelope:
    if not session_id or sequence < 0 or not observation_id or not asset_id:
        raise ValueError("command identity fields must be non-empty and sequence >= 0")
    if not math.isfinite(deadline_ms):
        raise ValueError("deadline_ms must be finite")
    if not action or not all(math.isfinite(v) for v in action):
        raise ValueError("command action values must be finite")
    return CommandEnvelope(
        session_id=session_id,
        sequence=sequence,
        observation_id=observation_id,
        asset_id=asset_id,
        action=tuple(float(v) for v in action),
        deadline_ms=float(deadline_ms),
    )


def verify_acknowledgement(
    command: CommandEnvelope,
    ack: CommandAck,
    *,
    tolerance: float = 1e-3,
) -> None:
    """Verify command/acknowledgement identity, value parity, and deadline compliance."""
    if (ack.session_id, ack.sequence, ack.observation_id, ack.asset_id) != (
        command.session_id,
        command.sequence,
        command.observation_id,
        command.asset_id,
    ):
        raise ValueError("acknowledgement identity mismatch")
    if ack.status != "applied":
        raise ValueError(f"command was not applied: {ack.status}")
    if not math.isfinite(ack.applied_at_ms):
        raise ValueError("applied_at_ms must be finite")
    if ack.applied_at_ms > command.deadline_ms:
        raise ValueError("acknowledgement applied_at_ms exceeded command deadline")
    if len(ack.action) != len(command.action) or any(
        abs(a - b) > tolerance for a, b in zip(ack.action, command.action)
    ):
        raise ValueError("acknowledged action differs from command")
