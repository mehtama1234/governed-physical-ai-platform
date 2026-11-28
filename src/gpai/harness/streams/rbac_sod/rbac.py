"""Multi-tenant RBAC and 3-way Separation-of-Duties (SoD) approval engine.

Enforces strict role-based access control, tenant isolation, and 3-way
Separation of Duties across the change lifecycle:
    PROPOSER -> APPROVER -> DEPLOYER (all mutually distinct, same tenant)
with read-only AUDITOR inspection scoped to the same tenant.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Iterable


class Role(StrEnum):
    """Supported RBAC roles in the governed change workflow."""

    PROPOSER = "PROPOSER"
    APPROVER = "APPROVER"
    DEPLOYER = "DEPLOYER"
    AUDITOR = "AUDITOR"


class ChangeStatus(StrEnum):
    """Lifecycle status of a governed change request."""

    PROPOSED = "PROPOSED"
    APPROVED = "APPROVED"
    DEPLOYED = "DEPLOYED"
    REJECTED = "REJECTED"


@dataclass(frozen=True)
class Principal:
    """An authenticated actor scoped to a single tenant with assigned roles."""

    principal_id: str
    tenant_id: str
    roles: frozenset[Role]

    def __post_init__(self) -> None:
        if not self.principal_id or not self.principal_id.strip():
            raise ValueError("principal_id must be a non-empty string")
        if not self.tenant_id or not self.tenant_id.strip():
            raise ValueError("tenant_id must be a non-empty string")
        if not isinstance(self.roles, frozenset):
            object.__setattr__(self, "roles", frozenset(self.roles))
        for role in self.roles:
            if not isinstance(role, Role):
                raise TypeError(f"Invalid role: {role!r}; expected Role enum")

    def has_role(self, role: Role) -> bool:
        """Return True if this principal holds the specified role."""
        return role in self.roles


@dataclass(frozen=True)
class AuditEntry:
    """Immutable record of a state transition or inspection event."""

    action: str
    actor_id: str
    tenant_id: str
    status: ChangeStatus
    detail: str = ""


@dataclass
class ChangeRequest:
    """A governed change request subject to 3-way Separation of Duties."""

    request_id: str
    tenant_id: str
    description: str
    proposer_id: str
    approver_id: str | None = None
    deployer_id: str | None = None
    status: ChangeStatus = ChangeStatus.PROPOSED
    audit_log: list[AuditEntry] = field(default_factory=list)

    def distinct_actor_ids(self) -> set[str]:
        """Return the set of non-null actor IDs involved in this request."""
        return {
            actor
            for actor in (self.proposer_id, self.approver_id, self.deployer_id)
            if actor is not None
        }


class SoDPolicyEngine:
    """Multi-tenant RBAC and strict 3-way Separation-of-Duties policy engine.

    Invariants enforced on every operation:
    1. Role permission: the acting principal must hold the required Role.
    2. Tenant isolation: every operation on an existing ChangeRequest must be
       performed by a principal belonging to the exact same tenant.
    3. 3-way Separation of Duties: `proposer_id`, `approver_id`, and
       `deployer_id` must be three mutually distinct principals, even when a
       principal holds multiple roles.
    """

    def __init__(self) -> None:
        self._requests: dict[str, ChangeRequest] = {}

    @staticmethod
    def _require_role(principal: Principal, role: Role, action: str) -> None:
        if not principal.has_role(role):
            raise PermissionError(
                f"Principal {principal.principal_id!r} lacks required role "
                f"{role.value} to {action}"
            )

    @staticmethod
    def _require_same_tenant(
        principal: Principal, request: ChangeRequest, action: str
    ) -> None:
        if principal.tenant_id != request.tenant_id:
            raise PermissionError(
                f"Tenant isolation violation: principal {principal.principal_id!r} "
                f"(tenant={principal.tenant_id!r}) cannot {action} request "
                f"{request.request_id!r} (tenant={request.tenant_id!r})"
            )

    def _get_request(self, request_id: str) -> ChangeRequest:
        try:
            return self._requests[request_id]
        except KeyError as exc:
            raise KeyError(f"Unknown change request: {request_id!r}") from exc

    def propose(
        self,
        principal: Principal,
        request_id: str,
        description: str,
    ) -> ChangeRequest:
        """Create a new ChangeRequest as a PROPOSER within the principal's tenant."""
        self._require_role(principal, Role.PROPOSER, "propose")
        if not request_id or not request_id.strip():
            raise ValueError("request_id must be a non-empty string")
        if request_id in self._requests:
            raise ValueError(f"Change request {request_id!r} already exists")

        request = ChangeRequest(
            request_id=request_id,
            tenant_id=principal.tenant_id,
            description=description,
            proposer_id=principal.principal_id,
            status=ChangeStatus.PROPOSED,
            audit_log=[
                AuditEntry(
                    action="PROPOSE",
                    actor_id=principal.principal_id,
                    tenant_id=principal.tenant_id,
                    status=ChangeStatus.PROPOSED,
                    detail=description,
                )
            ],
        )
        self._requests[request_id] = request
        return request

    def approve(self, principal: Principal, request_id: str) -> ChangeRequest:
        """Approve a PROPOSED ChangeRequest as an APPROVER distinct from proposer."""
        self._require_role(principal, Role.APPROVER, "approve")
        request = self._get_request(request_id)
        self._require_same_tenant(principal, request, "approve")

        if request.status != ChangeStatus.PROPOSED:
            raise PermissionError(
                f"Cannot approve request {request_id!r} in status {request.status.value}"
            )
        if principal.principal_id == request.proposer_id:
            raise PermissionError(
                f"SoD violation: principal {principal.principal_id!r} cannot "
                f"self-approve request {request_id!r}"
            )

        request.approver_id = principal.principal_id
        request.status = ChangeStatus.APPROVED
        request.audit_log.append(
            AuditEntry(
                action="APPROVE",
                actor_id=principal.principal_id,
                tenant_id=principal.tenant_id,
                status=ChangeStatus.APPROVED,
            )
        )
        return request

    def reject(
        self, principal: Principal, request_id: str, reason: str = ""
    ) -> ChangeRequest:
        """Reject a PROPOSED ChangeRequest as an APPROVER distinct from proposer."""
        self._require_role(principal, Role.APPROVER, "reject")
        request = self._get_request(request_id)
        self._require_same_tenant(principal, request, "reject")

        if request.status != ChangeStatus.PROPOSED:
            raise PermissionError(
                f"Cannot reject request {request_id!r} in status {request.status.value}"
            )
        if principal.principal_id == request.proposer_id:
            raise PermissionError(
                f"SoD violation: principal {principal.principal_id!r} cannot "
                f"reject their own request {request_id!r}"
            )

        request.status = ChangeStatus.REJECTED
        request.audit_log.append(
            AuditEntry(
                action="REJECT",
                actor_id=principal.principal_id,
                tenant_id=principal.tenant_id,
                status=ChangeStatus.REJECTED,
                detail=reason,
            )
        )
        return request

    def deploy(self, principal: Principal, request_id: str) -> ChangeRequest:
        """Deploy an APPROVED ChangeRequest as a DEPLOYER distinct from proposer & approver."""
        self._require_role(principal, Role.DEPLOYER, "deploy")
        request = self._get_request(request_id)
        self._require_same_tenant(principal, request, "deploy")

        if request.status != ChangeStatus.APPROVED or request.approver_id is None:
            raise PermissionError(
                f"Cannot deploy request {request_id!r} in status {request.status.value}; "
                "approval is required before deployment"
            )
        if principal.principal_id == request.proposer_id:
            raise PermissionError(
                f"SoD violation: proposer {principal.principal_id!r} cannot "
                f"deploy their own request {request_id!r}"
            )
        if principal.principal_id == request.approver_id:
            raise PermissionError(
                f"SoD violation: approver {principal.principal_id!r} cannot "
                f"deploy request {request_id!r} that they approved"
            )

        # Final 3-way SoD invariant verification
        actors = {request.proposer_id, request.approver_id, principal.principal_id}
        if len(actors) != 3:
            raise PermissionError(
                f"3-way SoD violation on request {request_id!r}: "
                "proposer, approver, and deployer must be mutually distinct"
            )

        request.deployer_id = principal.principal_id
        request.status = ChangeStatus.DEPLOYED
        request.audit_log.append(
            AuditEntry(
                action="DEPLOY",
                actor_id=principal.principal_id,
                tenant_id=principal.tenant_id,
                status=ChangeStatus.DEPLOYED,
            )
        )
        return request

    def audit(self, principal: Principal, request_id: str) -> tuple[AuditEntry, ...]:
        """Return an immutable snapshot of the audit log for a same-tenant AUDITOR."""
        self._require_role(principal, Role.AUDITOR, "audit")
        request = self._get_request(request_id)
        self._require_same_tenant(principal, request, "audit")
        return tuple(request.audit_log)

    def list_tenant_requests(self, principal: Principal) -> tuple[ChangeRequest, ...]:
        """Return all requests belonging strictly to the principal's tenant."""
        self._require_role(principal, Role.AUDITOR, "list_tenant_requests")
        return tuple(
            req
            for req in self._requests.values()
            if req.tenant_id == principal.tenant_id
        )

    @staticmethod
    def verify_3way_sod(
        proposer: Principal, approver: Principal, deployer: Principal
    ) -> None:
        """Stateless verification of roles, tenant alignment, and 3-way SoD."""
        SoDPolicyEngine._require_role(proposer, Role.PROPOSER, "propose")
        SoDPolicyEngine._require_role(approver, Role.APPROVER, "approve")
        SoDPolicyEngine._require_role(deployer, Role.DEPLOYER, "deploy")

        tenants = {proposer.tenant_id, approver.tenant_id, deployer.tenant_id}
        if len(tenants) != 1:
            raise PermissionError(
                "Tenant isolation violation: proposer, approver, and deployer "
                "must belong to the same tenant"
            )

        ids = {proposer.principal_id, approver.principal_id, deployer.principal_id}
        if len(ids) != 3:
            raise PermissionError(
                "3-way SoD violation: proposer, approver, and deployer must be "
                "mutually distinct principals"
            )


def make_principal(
    principal_id: str, tenant_id: str, roles: Iterable[Role]
) -> Principal:
    """Convenience constructor converting any role iterable into a Principal."""
    return Principal(
        principal_id=principal_id,
        tenant_id=tenant_id,
        roles=frozenset(roles),
    )
