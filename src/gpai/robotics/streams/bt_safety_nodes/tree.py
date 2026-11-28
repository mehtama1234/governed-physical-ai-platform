"""Stream 38 (robo-bt-safety-nodes): Fail-closed BehaviorTree mission engine.

Binds BehaviorTree mission execution directly to live ``ActionGateway`` verdicts
and fail-closed safety preconditions so any stale sensor, tripped E-stop,
kill-switch activation, or non-accepted gateway decision returns
``NodeStatus.FAILURE`` and triggers ``HoldZeroMotionNode`` via the enclosing
``Fallback`` composite.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import math
from typing import Any, Callable, Iterable, Mapping

from gpai.contracts import ActionProposal, GatewayDecision
from gpai.harness.action_gateway import ActionGateway
from gpai.harness.audit_ledger import AuditLedger
from gpai.harness.lifecycle import KillSwitch

SCHEMA_VERSION = "gpai.bt_safety_nodes.v1"


class NodeStatus(str, Enum):
    """Canonical BehaviorTree tick status."""

    SUCCESS = "SUCCESS"
    FAILURE = "FAILURE"
    RUNNING = "RUNNING"


@dataclass(frozen=True)
class TraceEntry:
    """Immutable audit record of a single BehaviorTree node tick."""

    tick_index: int
    node_name: str
    node_type: str
    status: NodeStatus
    reason: str
    timestamp_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "tick_index": self.tick_index,
            "node_name": self.node_name,
            "node_type": self.node_type,
            "status": self.status.value,
            "reason": self.reason,
            "timestamp_ms": self.timestamp_ms,
        }


def compute_trace_digest(trace: Iterable[TraceEntry]) -> str:
    """Compute a deterministic SHA-256 digest over a sequence of trace entries."""
    payload = [entry.to_dict() for entry in trace]
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


class Blackboard:
    """Shared mission state store with append-only execution trace recording."""

    KEY_NOW_MS = "now_ms"
    KEY_SENSOR_TIMESTAMP_MS = "sensor_timestamp_ms"
    KEY_ESTOP_TRIPPED = "e_stop_tripped"
    KEY_PROPOSAL = "proposal"
    KEY_GATEWAY_DECISION = "gateway_decision"
    KEY_ACTION = "action"
    KEY_SAFE_HOLD_ENGAGED = "safe_hold_engaged"
    KEY_LAST_FAILURE_REASON = "last_failure_reason"

    def __init__(self, initial: Mapping[str, Any] | None = None) -> None:
        self._data: dict[str, Any] = dict(initial) if initial is not None else {}
        self._trace: list[TraceEntry] = []

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        self._data[key] = value

    def delete(self, key: str) -> None:
        self._data.pop(key, None)

    def has(self, key: str) -> bool:
        return key in self._data

    def keys(self) -> tuple[str, ...]:
        return tuple(self._data.keys())

    def snapshot(self) -> dict[str, Any]:
        return dict(self._data)

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __setitem__(self, key: str, value: Any) -> None:
        self._data[key] = value

    def __contains__(self, key: str) -> bool:
        return key in self._data

    @property
    def now_ms(self) -> float | None:
        return self._data.get(self.KEY_NOW_MS)

    @now_ms.setter
    def now_ms(self, value: float | None) -> None:
        self._data[self.KEY_NOW_MS] = value

    @property
    def sensor_timestamp_ms(self) -> float | None:
        return self._data.get(self.KEY_SENSOR_TIMESTAMP_MS)

    @sensor_timestamp_ms.setter
    def sensor_timestamp_ms(self, value: float | None) -> None:
        self._data[self.KEY_SENSOR_TIMESTAMP_MS] = value

    @property
    def e_stop_tripped(self) -> bool:
        return bool(self._data.get(self.KEY_ESTOP_TRIPPED, False))

    @e_stop_tripped.setter
    def e_stop_tripped(self, value: bool) -> None:
        self._data[self.KEY_ESTOP_TRIPPED] = bool(value)

    @property
    def proposal(self) -> ActionProposal | None:
        return self._data.get(self.KEY_PROPOSAL)

    @proposal.setter
    def proposal(self, value: ActionProposal | None) -> None:
        self._data[self.KEY_PROPOSAL] = value

    @property
    def gateway_decision(self) -> GatewayDecision | None:
        return self._data.get(self.KEY_GATEWAY_DECISION)

    @gateway_decision.setter
    def gateway_decision(self, value: GatewayDecision | None) -> None:
        self._data[self.KEY_GATEWAY_DECISION] = value

    @property
    def action(self) -> tuple[float, ...] | None:
        return self._data.get(self.KEY_ACTION)

    @action.setter
    def action(self, value: tuple[float, ...] | None) -> None:
        self._data[self.KEY_ACTION] = value

    @property
    def safe_hold_engaged(self) -> bool:
        return bool(self._data.get(self.KEY_SAFE_HOLD_ENGAGED, False))

    @safe_hold_engaged.setter
    def safe_hold_engaged(self, value: bool) -> None:
        self._data[self.KEY_SAFE_HOLD_ENGAGED] = bool(value)

    @property
    def last_failure_reason(self) -> str | None:
        return self._data.get(self.KEY_LAST_FAILURE_REASON)

    @last_failure_reason.setter
    def last_failure_reason(self, value: str | None) -> None:
        self._data[self.KEY_LAST_FAILURE_REASON] = value

    def record_trace(
        self,
        *,
        node_name: str,
        node_type: str,
        status: NodeStatus,
        reason: str,
        timestamp_ms: float | None = None,
    ) -> TraceEntry:
        raw_ts = self.now_ms if timestamp_ms is None else timestamp_ms
        ts = float(raw_ts) if _is_finite_number(raw_ts) else -1.0
        entry = TraceEntry(
            tick_index=len(self._trace),
            node_name=node_name,
            node_type=node_type,
            status=status,
            reason=reason,
            timestamp_ms=ts,
        )
        self._trace.append(entry)
        return entry

    @property
    def trace(self) -> tuple[TraceEntry, ...]:
        return tuple(self._trace)

    def clear_trace(self) -> None:
        self._trace.clear()

    def trace_digest(self) -> str:
        return compute_trace_digest(self._trace)


class BTNode(ABC):
    """Abstract base class for all BehaviorTree nodes with automatic tracing."""

    def __init__(self, name: str) -> None:
        if not name or not isinstance(name, str):
            raise ValueError("BTNode name must be a non-empty string")
        self.name = name

    def tick(self, blackboard: Blackboard) -> NodeStatus:
        """Execute one tick and append an immutable TraceEntry to the Blackboard."""
        status, reason = self._execute(blackboard)
        blackboard.record_trace(
            node_name=self.name,
            node_type=type(self).__name__,
            status=status,
            reason=reason,
        )
        return status

    @abstractmethod
    def _execute(self, blackboard: Blackboard) -> tuple[NodeStatus, str]:
        """Run node-specific logic and return ``(status, reason)``."""

    def reset(self) -> None:
        """Reset any internal stateful progress (e.g., running child index)."""


class Sequence(BTNode):
    """Composite node: succeeds only if all children succeed in order.

    Defaults to ``memory=False`` (reactive) so leading safety preconditions are
    re-evaluated on every tick even while a downstream child is ``RUNNING``.
    """

    def __init__(
        self,
        name: str,
        children: Iterable[BTNode],
        *,
        memory: bool = False,
    ) -> None:
        super().__init__(name)
        self.children: tuple[BTNode, ...] = tuple(children)
        if not self.children:
            raise ValueError("Sequence requires at least one child node")
        self.memory = bool(memory)
        self._running_index = 0

    def _execute(self, blackboard: Blackboard) -> tuple[NodeStatus, str]:
        start = self._running_index if self.memory else 0
        for idx in range(start, len(self.children)):
            child = self.children[idx]
            status = child.tick(blackboard)
            if status is NodeStatus.FAILURE:
                self._running_index = 0
                return NodeStatus.FAILURE, f"child_failed:{child.name}"
            if status is NodeStatus.RUNNING:
                self._running_index = idx if self.memory else 0
                return NodeStatus.RUNNING, f"child_running:{child.name}"
        self._running_index = 0
        return NodeStatus.SUCCESS, "all_children_succeeded"

    def reset(self) -> None:
        self._running_index = 0
        for child in self.children:
            child.reset()


class Fallback(BTNode):
    """Composite selector node: tries children in order until one succeeds or runs."""

    def __init__(
        self,
        name: str,
        children: Iterable[BTNode],
        *,
        memory: bool = False,
    ) -> None:
        super().__init__(name)
        self.children: tuple[BTNode, ...] = tuple(children)
        if not self.children:
            raise ValueError("Fallback requires at least one child node")
        self.memory = bool(memory)
        self._running_index = 0

    def _execute(self, blackboard: Blackboard) -> tuple[NodeStatus, str]:
        start = self._running_index if self.memory else 0
        for idx in range(start, len(self.children)):
            child = self.children[idx]
            status = child.tick(blackboard)
            if status is NodeStatus.SUCCESS:
                self._running_index = 0
                return NodeStatus.SUCCESS, f"child_succeeded:{child.name}"
            if status is NodeStatus.RUNNING:
                self._running_index = idx if self.memory else 0
                return NodeStatus.RUNNING, f"child_running:{child.name}"
        self._running_index = 0
        return NodeStatus.FAILURE, "all_children_failed"

    def reset(self) -> None:
        self._running_index = 0
        for child in self.children:
            child.reset()


SafetyCheckFn = Callable[[Blackboard], tuple[bool, str]]


class SafetyPreconditionNode(BTNode):
    """Fail-closed precondition leaf guarding E-stop, kill switch, clock, and sensor freshness."""

    def __init__(
        self,
        name: str = "safety_precondition",
        *,
        max_sensor_age_ms: float = 50.0,
        kill_switch: KillSwitch | None = None,
        extra_checks: Iterable[SafetyCheckFn] = (),
    ) -> None:
        super().__init__(name)
        if not _is_finite_number(max_sensor_age_ms) or max_sensor_age_ms < 0.0:
            raise ValueError("max_sensor_age_ms must be finite and non-negative")
        self.max_sensor_age_ms = float(max_sensor_age_ms)
        self.kill_switch = kill_switch
        self.extra_checks: tuple[SafetyCheckFn, ...] = tuple(extra_checks)

    def _execute(self, blackboard: Blackboard) -> tuple[NodeStatus, str]:
        def _fail(reason: str) -> tuple[NodeStatus, str]:
            blackboard.last_failure_reason = reason
            return NodeStatus.FAILURE, reason

        if self.kill_switch is not None and self.kill_switch.tripped:
            return _fail(f"kill_switch_tripped:{self.kill_switch.reason}")

        if blackboard.e_stop_tripped or bool(blackboard.get("e_stop", False)):
            return _fail("e_stop_tripped")

        now_ms = blackboard.now_ms
        if not _is_finite_number(now_ms):
            return _fail("invalid_clock")
        now_val = float(now_ms)

        sensor_ts = blackboard.sensor_timestamp_ms
        if sensor_ts is None and isinstance(blackboard.proposal, ActionProposal):
            sensor_ts = blackboard.proposal.observation_time_ms

        if not _is_finite_number(sensor_ts):
            return _fail("invalid_sensor_timestamp")
        sensor_val = float(sensor_ts)

        if sensor_val > now_val:
            return _fail("future_sensor_timestamp")

        if now_val - sensor_val > self.max_sensor_age_ms:
            return _fail("stale_sensor")

        for check in self.extra_checks:
            try:
                passed, reason = check(blackboard)
            except Exception as exc:  # fail-closed on unexpected check exception
                return _fail(f"precondition_exception:{type(exc).__name__}")
            if not passed:
                return _fail(reason or "extra_precondition_failed")

        return NodeStatus.SUCCESS, "safety_preconditions_met"


class ActionGatewayNode(BTNode):
    """BehaviorTree leaf bound directly to a live ``ActionGateway`` instance.

    Only ``GatewayDecision.status == "accepted"`` returns ``NodeStatus.SUCCESS``
    and writes the accepted action to ``Blackboard.action``. Any ``rejected`` or
    ``fallback`` verdict MUST return ``NodeStatus.FAILURE`` so the parent
    ``Fallback`` cleanly engages ``HoldZeroMotionNode``.
    """

    def __init__(
        self,
        gateway: ActionGateway,
        name: str = "action_gateway",
        *,
        audit_ledger: AuditLedger | None = None,
    ) -> None:
        super().__init__(name)
        if not isinstance(gateway, ActionGateway):
            raise TypeError("gateway must be an ActionGateway instance")
        self.gateway = gateway
        self.audit_ledger = audit_ledger

    def _execute(self, blackboard: Blackboard) -> tuple[NodeStatus, str]:
        def _fail(reason: str) -> tuple[NodeStatus, str]:
            blackboard.action = None
            blackboard.last_failure_reason = reason
            return NodeStatus.FAILURE, reason

        proposal = blackboard.proposal
        if not isinstance(proposal, ActionProposal):
            return _fail("missing_proposal")

        now_ms = blackboard.now_ms
        if now_ms is None or isinstance(now_ms, bool) or not isinstance(now_ms, (int, float)):
            return _fail("missing_clock")

        decision = self.gateway.evaluate(proposal, now_ms=float(now_ms))
        blackboard.gateway_decision = decision

        if self.audit_ledger is not None:
            self.audit_ledger.append(
                "gateway_decision",
                {
                    "proposal_id": decision.proposal_id,
                    "status": decision.status,
                    "action": list(decision.action),
                    "reason": decision.reason,
                    "decided_at_ms": decision.decided_at_ms,
                    "policy_version": decision.policy_version,
                    "asset_id": decision.asset_id,
                },
            )

        if decision.status == "accepted":
            blackboard.action = decision.action
            blackboard.safe_hold_engaged = False
            blackboard.last_failure_reason = None
            return NodeStatus.SUCCESS, "accepted"

        return _fail(f"gateway_{decision.status}:{decision.reason}")


class HoldZeroMotionNode(BTNode):
    """Fail-safe fallback leaf that commands deterministic zero motion."""

    def __init__(self, name: str = "hold_zero_motion", *, action_dim: int = 1) -> None:
        super().__init__(name)
        if not isinstance(action_dim, int) or isinstance(action_dim, bool) or action_dim < 1:
            raise ValueError("action_dim must be a positive integer")
        self.action_dim = action_dim

    def _execute(self, blackboard: Blackboard) -> tuple[NodeStatus, str]:
        blackboard.action = tuple(0.0 for _ in range(self.action_dim))
        blackboard.safe_hold_engaged = True
        return NodeStatus.SUCCESS, "hold_zero_motion"


@dataclass(frozen=True)
class MissionTickResult:
    """Structured snapshot returned after ticking a BehaviorTree mission."""

    status: NodeStatus
    action: tuple[float, ...] | None
    gateway_decision: GatewayDecision | None
    safe_hold_engaged: bool
    last_failure_reason: str | None
    trace: tuple[TraceEntry, ...]
    digest: str


def build_safety_mission_tree(
    gateway: ActionGateway,
    *,
    max_sensor_age_ms: float | None = None,
    kill_switch: KillSwitch | None = None,
    extra_checks: Iterable[SafetyCheckFn] = (),
    audit_ledger: AuditLedger | None = None,
    action_dim: int | None = None,
) -> Fallback:
    """Build the canonical fail-closed mission tree.

    Structure::

        Fallback("governed_mission_fallback")
        ├── Sequence("nominal_mission_sequence")
        │   ├── SafetyPreconditionNode("safety_precondition")
        │   └── ActionGatewayNode("action_gateway")
        └── HoldZeroMotionNode("hold_zero_motion")
    """
    sensor_limit = gateway.freshness_limit_ms if max_sensor_age_ms is None else max_sensor_age_ms
    dim = len(gateway.action_low) if action_dim is None else action_dim
    nominal_sequence = Sequence(
        "nominal_mission_sequence",
        [
            SafetyPreconditionNode(
                "safety_precondition",
                max_sensor_age_ms=sensor_limit,
                kill_switch=kill_switch,
                extra_checks=extra_checks,
            ),
            ActionGatewayNode(
                gateway,
                name="action_gateway",
                audit_ledger=audit_ledger,
            ),
        ],
    )
    return Fallback(
        "governed_mission_fallback",
        [
            nominal_sequence,
            HoldZeroMotionNode("hold_zero_motion", action_dim=dim),
        ],
    )


class BehaviorTreeExecutor:
    """Deterministic single-threaded executor pairing a root BTNode with a Blackboard."""

    def __init__(self, root: BTNode, blackboard: Blackboard | None = None) -> None:
        self.root = root
        self.blackboard = blackboard if blackboard is not None else Blackboard()

    def tick_once(self, *, clear_trace: bool = False) -> MissionTickResult:
        if clear_trace:
            self.blackboard.clear_trace()
        status = self.root.tick(self.blackboard)
        trace = self.blackboard.trace
        return MissionTickResult(
            status=status,
            action=self.blackboard.action,
            gateway_decision=self.blackboard.gateway_decision,
            safe_hold_engaged=self.blackboard.safe_hold_engaged,
            last_failure_reason=self.blackboard.last_failure_reason,
            trace=trace,
            digest=compute_trace_digest(trace),
        )

    def reset(self) -> None:
        self.root.reset()
        self.blackboard.clear_trace()
