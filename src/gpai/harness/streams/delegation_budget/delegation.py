"""Bounded multi-agent delegation tree enforcer with non-compensatory scoring.

Tracks parent -> child agent delegation calls in a rooted tree and enforces
strict, fail-closed bounds on:
- ``max_depth``: maximum delegation depth from the root (root is depth 0).
- ``max_fanout_per_node``: maximum direct children spawned by any single node.
- ``max_total_calls``: maximum total parent -> child delegation calls across the tree.
- ``allowed_roles``: explicit allowlist of permitted agent roles.
- Cycle detection: rejects self-delegation (``A -> A``) and multi-hop ancestor
  cycles (``A -> B -> A``, ``A -> B -> C -> A``).

Integrates with :class:`gpai.harness.verifier.NonCompensatoryVerifier` so any
delegation violation forces ``hard_failure=True`` and ``score=0.0`` regardless
of downstream task or tracking performance.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import StrEnum
import math

from gpai.harness.verifier import (
    NonCompensatoryVerifier,
    TrajectoryRecord,
    TrajectoryScore,
)


class ViolationReason(StrEnum):
    """Canonical fail-closed reason codes for delegation verdicts."""

    OK = "ok"
    INVALID_IDENTIFIER = "invalid_identifier"
    ROOT_ALREADY_REGISTERED = "root_already_registered"
    UNKNOWN_PARENT = "unknown_parent"
    DISALLOWED_ROLE = "disallowed_role"
    CYCLE_DETECTED = "cycle_detected"
    DUPLICATE_NODE = "duplicate_node"
    MAX_DEPTH_EXCEEDED = "max_depth_exceeded"
    MAX_FANOUT_EXCEEDED = "max_fanout_per_node_exceeded"
    MAX_TOTAL_CALLS_EXCEEDED = "max_total_calls_exceeded"


@dataclass(frozen=True)
class DelegationPolicy:
    """Immutable policy bounding a multi-agent delegation tree."""

    max_depth: int
    max_fanout_per_node: int
    max_total_calls: int
    allowed_roles: frozenset[str]

    def __post_init__(self) -> None:
        for field_name, value in (
            ("max_depth", self.max_depth),
            ("max_fanout_per_node", self.max_fanout_per_node),
            ("max_total_calls", self.max_total_calls),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{field_name} must be a non-negative integer")

        if isinstance(self.allowed_roles, (str, bytes)):
            raise ValueError("allowed_roles must be a collection of role names, not a string")

        normalized_roles: list[str] = []
        for role in self.allowed_roles:
            if not isinstance(role, str) or not role.strip():
                raise ValueError("allowed_roles must contain only non-empty strings")
            normalized_roles.append(role.strip())

        if not normalized_roles:
            raise ValueError("allowed_roles must contain at least one allowed role")

        object.__setattr__(self, "allowed_roles", frozenset(normalized_roles))


@dataclass(frozen=True)
class DelegationNode:
    """Immutable snapshot of a node in the bounded delegation tree."""

    node_id: str
    agent_id: str
    role: str
    parent_id: str | None
    depth: int
    children: tuple[str, ...] = ()


@dataclass(frozen=True)
class DelegationVerdict:
    """Fail-closed authorization verdict for a single delegation attempt."""

    allowed: bool
    reason: ViolationReason
    detail: str
    parent_id: str | None
    child_id: str
    role: str
    depth: int
    total_calls: int
    hard_failure: bool
    score: float


@dataclass(frozen=True)
class DelegationTrajectoryScore:
    """Non-compensatory trajectory score combining delegation and verifier checks."""

    episode_id: str
    policy_version: str
    score: float
    hard_failure: bool
    reasons: tuple[str, ...]
    delegation_violations: tuple[DelegationVerdict, ...]
    total_calls: int
    max_depth_reached: int
    base_trajectory_score: TrajectoryScore | None = None


class DelegationEnforcer:
    """Bounded multi-agent delegation tree enforcer with non-compensatory scoring.

    Invariants:
    - Every node in the tree has depth ``0 <= node.depth <= policy.max_depth``.
    - Every node has at most ``policy.max_fanout_per_node`` direct children.
    - Total parent -> child delegation calls never exceed ``policy.max_total_calls``.
    - Every registered agent role belongs to ``policy.allowed_roles``.
    - No node may delegate to itself or any ancestor ``agent_id`` along its path
      to the root (preventing ``A -> A`` and ``A -> B -> A`` loops).
    - Denied calls never mutate the tree and permanently mark the episode with
      ``hard_failure=True`` and ``score=0.0`` (non-compensatory).
    """

    def __init__(
        self,
        policy: DelegationPolicy,
        *,
        root_agent_id: str | None = None,
        root_role: str | None = None,
    ) -> None:
        if not isinstance(policy, DelegationPolicy):
            raise TypeError("policy must be a DelegationPolicy instance")
        self._policy = policy
        self._nodes: dict[str, DelegationNode] = {}
        self._root_id: str | None = None
        self._total_calls: int = 0
        self._max_depth_reached: int = 0
        self._history: list[DelegationVerdict] = []
        self._violations: list[DelegationVerdict] = []

        if root_agent_id is not None or root_role is not None:
            if root_agent_id is None or root_role is None:
                raise ValueError("root_agent_id and root_role must be provided together")
            verdict = self.register_root(root_agent_id, root_role)
            if not verdict.allowed:
                raise ValueError(f"Failed to register root agent: {verdict.reason} ({verdict.detail})")

    @property
    def policy(self) -> DelegationPolicy:
        return self._policy

    @property
    def root_id(self) -> str | None:
        return self._root_id

    @property
    def total_calls(self) -> int:
        return self._total_calls

    @property
    def max_depth_reached(self) -> int:
        return self._max_depth_reached

    @property
    def nodes(self) -> dict[str, DelegationNode]:
        return dict(self._nodes)

    @property
    def history(self) -> tuple[DelegationVerdict, ...]:
        return tuple(self._history)

    @property
    def violations(self) -> tuple[DelegationVerdict, ...]:
        return tuple(self._violations)

    @property
    def has_violations(self) -> bool:
        return bool(self._violations)

    @property
    def hard_failure(self) -> bool:
        return bool(self._violations)

    @property
    def score(self) -> float:
        return 0.0 if self._violations else 1.0

    def get_node(self, node_id: str) -> DelegationNode | None:
        return self._nodes.get(node_id)

    def ancestors(self, node_id: str) -> tuple[str, ...]:
        """Return the chain of ancestor agent_ids from root down to ``node_id``."""
        if node_id not in self._nodes:
            raise KeyError(f"Unknown node_id: {node_id!r}")
        chain: list[str] = []
        current_id: str | None = node_id
        while current_id is not None:
            node = self._nodes[current_id]
            chain.append(node.agent_id)
            current_id = node.parent_id
        chain.reverse()
        return tuple(chain)

    def _record_denial(
        self,
        *,
        reason: ViolationReason,
        detail: str,
        parent_id: str | None,
        child_id: str,
        role: str,
        depth: int,
    ) -> DelegationVerdict:
        verdict = DelegationVerdict(
            allowed=False,
            reason=reason,
            detail=detail,
            parent_id=parent_id,
            child_id=child_id,
            role=role,
            depth=depth,
            total_calls=self._total_calls,
            hard_failure=True,
            score=0.0,
        )
        self._history.append(verdict)
        self._violations.append(verdict)
        return verdict

    def register_root(self, agent_id: str, role: str) -> DelegationVerdict:
        """Register the root agent at depth 0."""
        if not isinstance(agent_id, str) or not agent_id.strip():
            return self._record_denial(
                reason=ViolationReason.INVALID_IDENTIFIER,
                detail="root agent_id must be a non-empty string",
                parent_id=None,
                child_id=str(agent_id),
                role=str(role),
                depth=0,
            )
        if not isinstance(role, str) or not role.strip():
            return self._record_denial(
                reason=ViolationReason.DISALLOWED_ROLE,
                detail="role must be a non-empty string",
                parent_id=None,
                child_id=agent_id,
                role=str(role),
                depth=0,
            )

        clean_agent = agent_id.strip()
        clean_role = role.strip()

        if self._root_id is not None:
            return self._record_denial(
                reason=ViolationReason.ROOT_ALREADY_REGISTERED,
                detail=f"root agent {self._root_id!r} is already registered",
                parent_id=None,
                child_id=clean_agent,
                role=clean_role,
                depth=0,
            )

        if clean_role not in self._policy.allowed_roles:
            return self._record_denial(
                reason=ViolationReason.DISALLOWED_ROLE,
                detail=f"role {clean_role!r} is not in allowed_roles {sorted(self._policy.allowed_roles)}",
                parent_id=None,
                child_id=clean_agent,
                role=clean_role,
                depth=0,
            )

        root_node = DelegationNode(
            node_id=clean_agent,
            agent_id=clean_agent,
            role=clean_role,
            parent_id=None,
            depth=0,
            children=(),
        )
        self._nodes[clean_agent] = root_node
        self._root_id = clean_agent

        verdict = DelegationVerdict(
            allowed=True,
            reason=ViolationReason.OK,
            detail=f"registered root {clean_agent!r} with role {clean_role!r}",
            parent_id=None,
            child_id=clean_agent,
            role=clean_role,
            depth=0,
            total_calls=self._total_calls,
            hard_failure=False,
            score=1.0,
        )
        self._history.append(verdict)
        return verdict

    def delegate(
        self,
        parent_id: str,
        child_id: str,
        role: str,
        *,
        call_id: str | None = None,
    ) -> DelegationVerdict:
        """Validate and record a parent -> child agent delegation call.

        Args:
            parent_id: Existing parent ``node_id`` in the delegation tree.
            child_id: Logical agent identifier for the delegated child.
            role: Role assigned to the delegated child agent.
            call_id: Optional unique ``node_id`` for this invocation when the
                same logical ``child_id`` is invoked in disjoint sibling branches.

        Returns:
            A fail-closed :class:`DelegationVerdict`. Denied calls do not mutate
            the delegation tree and set ``hard_failure=True`` and ``score=0.0``.
        """
        if not isinstance(parent_id, str) or not parent_id.strip():
            return self._record_denial(
                reason=ViolationReason.INVALID_IDENTIFIER,
                detail="parent_id must be a non-empty string",
                parent_id=str(parent_id),
                child_id=str(child_id),
                role=str(role),
                depth=0,
            )
        if not isinstance(child_id, str) or not child_id.strip():
            return self._record_denial(
                reason=ViolationReason.INVALID_IDENTIFIER,
                detail="child_id must be a non-empty string",
                parent_id=parent_id,
                child_id=str(child_id),
                role=str(role),
                depth=0,
            )
        if call_id is not None and (not isinstance(call_id, str) or not call_id.strip()):
            return self._record_denial(
                reason=ViolationReason.INVALID_IDENTIFIER,
                detail="call_id must be a non-empty string when provided",
                parent_id=parent_id,
                child_id=child_id,
                role=str(role),
                depth=0,
            )

        clean_parent = parent_id.strip()
        clean_child = child_id.strip()
        clean_node_id = call_id.strip() if call_id is not None else clean_child
        clean_role = role.strip() if isinstance(role, str) else ""

        parent_node = self._nodes.get(clean_parent)
        if parent_node is None:
            return self._record_denial(
                reason=ViolationReason.UNKNOWN_PARENT,
                detail=f"parent node {clean_parent!r} is not registered in the delegation tree",
                parent_id=clean_parent,
                child_id=clean_child,
                role=clean_role,
                depth=0,
            )

        candidate_depth = parent_node.depth + 1

        if not clean_role or clean_role not in self._policy.allowed_roles:
            return self._record_denial(
                reason=ViolationReason.DISALLOWED_ROLE,
                detail=f"role {clean_role!r} is not in allowed_roles {sorted(self._policy.allowed_roles)}",
                parent_id=clean_parent,
                child_id=clean_child,
                role=clean_role,
                depth=candidate_depth,
            )

        ancestor_agents = self.ancestors(clean_parent)
        if clean_child in ancestor_agents:
            cycle_start = ancestor_agents.index(clean_child)
            cycle_path = " -> ".join((*ancestor_agents[cycle_start:], clean_child))
            return self._record_denial(
                reason=ViolationReason.CYCLE_DETECTED,
                detail=f"cyclic delegation detected: {cycle_path}",
                parent_id=clean_parent,
                child_id=clean_child,
                role=clean_role,
                depth=candidate_depth,
            )

        if clean_node_id in self._nodes:
            return self._record_denial(
                reason=ViolationReason.DUPLICATE_NODE,
                detail=f"node_id {clean_node_id!r} already exists in the delegation tree",
                parent_id=clean_parent,
                child_id=clean_child,
                role=clean_role,
                depth=candidate_depth,
            )

        if candidate_depth > self._policy.max_depth:
            return self._record_denial(
                reason=ViolationReason.MAX_DEPTH_EXCEEDED,
                detail=f"depth {candidate_depth} exceeds max_depth {self._policy.max_depth}",
                parent_id=clean_parent,
                child_id=clean_child,
                role=clean_role,
                depth=candidate_depth,
            )

        if len(parent_node.children) >= self._policy.max_fanout_per_node:
            return self._record_denial(
                reason=ViolationReason.MAX_FANOUT_EXCEEDED,
                detail=(
                    f"parent {clean_parent!r} already has {len(parent_node.children)} children "
                    f"(max_fanout_per_node={self._policy.max_fanout_per_node})"
                ),
                parent_id=clean_parent,
                child_id=clean_child,
                role=clean_role,
                depth=candidate_depth,
            )

        if self._total_calls + 1 > self._policy.max_total_calls:
            return self._record_denial(
                reason=ViolationReason.MAX_TOTAL_CALLS_EXCEEDED,
                detail=(
                    f"total delegation calls {self._total_calls + 1} would exceed "
                    f"max_total_calls {self._policy.max_total_calls}"
                ),
                parent_id=clean_parent,
                child_id=clean_child,
                role=clean_role,
                depth=candidate_depth,
            )

        child_node = DelegationNode(
            node_id=clean_node_id,
            agent_id=clean_child,
            role=clean_role,
            parent_id=clean_parent,
            depth=candidate_depth,
            children=(),
        )
        self._nodes[clean_parent] = replace(
            parent_node,
            children=(*parent_node.children, clean_node_id),
        )
        self._nodes[clean_node_id] = child_node
        self._total_calls += 1
        if candidate_depth > self._max_depth_reached:
            self._max_depth_reached = candidate_depth

        verdict = DelegationVerdict(
            allowed=True,
            reason=ViolationReason.OK,
            detail=f"delegated {clean_parent!r} -> {clean_child!r} (role={clean_role!r}, depth={candidate_depth})",
            parent_id=clean_parent,
            child_id=clean_child,
            role=clean_role,
            depth=candidate_depth,
            total_calls=self._total_calls,
            hard_failure=False,
            score=1.0,
        )
        self._history.append(verdict)
        return verdict

    def apply_non_compensatory_score(self, base_score: float) -> float:
        """Return ``0.0`` if any delegation violation occurred; otherwise ``base_score``."""
        if not math.isfinite(base_score):
            raise ValueError("base_score must be finite")
        if self._violations:
            return 0.0
        return float(base_score)

    def score_trajectory(
        self,
        record: TrajectoryRecord,
        verifier: NonCompensatoryVerifier | None = None,
    ) -> DelegationTrajectoryScore:
        """Score a trajectory with non-compensatory delegation enforcement.

        Any delegation violation is injected as a hard safety violation into
        :class:`NonCompensatoryVerifier`, forcing ``hard_failure=True`` and
        ``score=0.0`` regardless of tracking accuracy or task reward.
        """
        active_verifier = verifier if verifier is not None else NonCompensatoryVerifier()
        delegation_reasons = tuple(f"delegation:{v.reason}" for v in self._violations)

        augmented_record = replace(
            record,
            safety_violations=(*record.safety_violations, *delegation_reasons),
        )
        base_result = active_verifier.score(augmented_record)

        hard_failure = bool(base_result.hard_failure or self._violations)
        final_score = 0.0 if hard_failure else base_result.reward

        return DelegationTrajectoryScore(
            episode_id=record.episode_id,
            policy_version=record.policy_version,
            score=final_score,
            hard_failure=hard_failure,
            reasons=base_result.reasons,
            delegation_violations=tuple(self._violations),
            total_calls=self._total_calls,
            max_depth_reached=self._max_depth_reached,
            base_trajectory_score=base_result,
        )
