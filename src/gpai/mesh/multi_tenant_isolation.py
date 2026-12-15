"""Multi-Tenant Robotic Workcell Isolation & Zero-Trust Capability RBAC Engine (GPAI v120.0.0 WS2).

Pure Python 3.12 standard-library implementation (zero third-party dependencies)
providing deterministic HMAC-SHA256 capability token issuance/verification,
fail-closed multi-tenant workcell isolation, zero-trust RBAC enforcement,
shared-zone Emergency Stop isolation, and HMAC-SHA256 signed OIF-v2 audit
bundles:

1. Data Models:
   - ``TenantWorkcellBinding``: binds a ``tenant_id`` and ``workcell_id`` to
     owned ``robot_ids`` and ``shared_zones``.
   - ``CapabilityToken``: HMAC-SHA256 signed capability token carrying
     ``token_id``, ``tenant_id``, ``role`` (``"operator"``, ``"planner"``,
     ``"safety_auditor"``), ``capabilities`` (``"READ_TELEMETRY"``,
     ``"SUBMIT_PLAN"``, ``"EMERGENCY_STOP"``), ``issued_at_s``,
     ``expires_at_s``, ``token_hmac``, and
     ``physical_execution_authorized = False``.
   - ``TenantAccessVerdict``: fail-closed authorization verdict carrying
     ``request_id``, ``tenant_id``, ``target_robot_id``, ``action``,
     ``allowed``, ``shared_estop_triggered``, ``denial_reasons``, and
     ``physical_execution_authorized = False``.

2. Core Engine (``MultiTenantIsolationGuard``):
   - Deterministic HMAC-SHA256 token issuance, revocation, and constant-time
     verification (``issue_token``, ``revoke_token``, ``verify_token``).
   - Fail-closed authorization checks (``authorize_access``):
     1. Valid HMAC-SHA256 signature and not revoked (``TOKEN_INVALID_OR_REVOKED``).
     2. Within validity window ``issued_at_s <= now_s <= expires_at_s``
        (``TOKEN_EXPIRED``).
     3. Required capability present in ``token.capabilities`` and permitted for
        ``token.role`` (``CAPABILITY_MISSING``).
     4. Strict tenant isolation: ``target_robot_id`` must belong to
        ``token.tenant_id`` (``CROSS_TENANT_ACCESS_DENIED``), EXCEPT:
        - ``safety_auditor`` with ``READ_TELEMETRY`` may read redacted safety
          metrics across registered workcells.
        - Any tenant sharing a ``shared_zone`` with ``EMERGENCY_STOP``
          capability may trigger ``shared_estop_triggered = True`` on that
          shared zone without gaining telemetry or control access to the other
          tenant's private robots.
   - Exports and verifies HMAC-SHA256 signed OIF-v2 Multi-Tenant Audit Bundles
     (``export_oif_v2_bundle``, ``verify_tenant_oif_v2_bundle``).

3. Suite Entrypoint (``run_v120_tenant_isolation_suite``):
   - Exercises 6 deterministic scenarios + OIF-v2 bundle tamper check and returns
     a JSON-serializable dict with ``schema_version = "gpai.v120.tenant_isolation.v1"``,
     ``all_passed = True``, ``fail_open_count = 0``, and
     ``physical_execution_authorized = False``.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
import hashlib
import hmac
from typing import Any

from gpai.common.crypto import (
    canonical_json_bytes,
    hmac_sha256_hex,
    sha256_bytes,
    verify_hmac_sha256,
)

TENANT_ISOLATION_SUITE_SCHEMA = "gpai.v120.tenant_isolation.v1"
TENANT_CAPABILITY_TOKEN_SCHEMA = "gpai.v120.tenant_isolation.token.v1"
TENANT_ISOLATION_OIF_V2_BUNDLE_SCHEMA = "gpai.v120.tenant_isolation.oif_v2.v1"
OIF_VERSION = "2.0"

DEFAULT_TENANT_SIGNING_KEY = b"gpai-v120-multi-tenant-isolation-rbac-sim-hmac-key"

VALID_ROLES: tuple[str, ...] = (
    "operator",
    "planner",
    "safety_auditor",
)
VALID_ROLES_SET: frozenset[str] = frozenset(VALID_ROLES)

VALID_CAPABILITIES: tuple[str, ...] = (
    "READ_TELEMETRY",
    "SUBMIT_PLAN",
    "EMERGENCY_STOP",
)
VALID_CAPABILITIES_SET: frozenset[str] = frozenset(VALID_CAPABILITIES)

ROLE_ALLOWED_CAPABILITIES: dict[str, frozenset[str]] = {
    "operator": frozenset({"READ_TELEMETRY", "SUBMIT_PLAN", "EMERGENCY_STOP"}),
    "planner": frozenset({"READ_TELEMETRY", "SUBMIT_PLAN"}),
    "safety_auditor": frozenset({"READ_TELEMETRY", "EMERGENCY_STOP"}),
}

# Fail-closed denial reason codes
REASON_TOKEN_INVALID_OR_REVOKED = "TOKEN_INVALID_OR_REVOKED"
REASON_TOKEN_EXPIRED = "TOKEN_EXPIRED"
REASON_CAPABILITY_MISSING = "CAPABILITY_MISSING"
REASON_CROSS_TENANT_ACCESS_DENIED = "CROSS_TENANT_ACCESS_DENIED"


def _is_int_strict(value: Any) -> bool:
    """Return True iff value is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_non_empty_str(value: Any) -> bool:
    """Return True iff value is a non-empty string after stripping whitespace."""
    return isinstance(value, str) and bool(value.strip())


def _is_valid_sha256_hex(value: Any) -> bool:
    """Return True iff value is a 64-character lowercase hexadecimal string."""
    if not isinstance(value, str) or len(value) != 64:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    """Return a list of unique strings preserving first-seen order."""
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


@dataclass
class TenantWorkcellBinding:
    """Associates a tenant and robotic workcell with private robots and shared zones."""

    tenant_id: str
    workcell_id: str
    robot_ids: list[str]
    shared_zones: list[str] = field(default_factory=list)
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError(
                "physical_execution_authorized MUST be False on every TenantWorkcellBinding"
            )
        if not _is_non_empty_str(self.tenant_id):
            raise ValueError("tenant_id must be a non-empty string")
        if not _is_non_empty_str(self.workcell_id):
            raise ValueError("workcell_id must be a non-empty string")
        if not isinstance(self.robot_ids, list) or not all(
            _is_non_empty_str(r) for r in self.robot_ids
        ):
            raise ValueError("robot_ids must be a list of non-empty strings")
        if not isinstance(self.shared_zones, list) or not all(
            _is_non_empty_str(z) for z in self.shared_zones
        ):
            raise ValueError("shared_zones must be a list of non-empty strings")
        self.robot_ids = _dedupe_preserve_order(list(self.robot_ids))
        self.shared_zones = _dedupe_preserve_order(list(self.shared_zones))

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the workcell binding."""
        return {
            "tenant_id": self.tenant_id,
            "workcell_id": self.workcell_id,
            "robot_ids": list(self.robot_ids),
            "shared_zones": list(self.shared_zones),
            "physical_execution_authorized": False,
        }


@dataclass
class CapabilityToken:
    """HMAC-SHA256 signed zero-trust capability token for a tenant principal."""

    token_id: str
    tenant_id: str
    role: str
    capabilities: list[str]
    issued_at_s: int
    expires_at_s: int
    token_hmac: str = ""
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError(
                "physical_execution_authorized MUST be False on every CapabilityToken"
            )

    def signing_payload(self) -> dict[str, Any]:
        """Return canonical signable dictionary excluding ``token_hmac``."""
        return {
            "schema_version": TENANT_CAPABILITY_TOKEN_SCHEMA,
            "token_id": self.token_id,
            "tenant_id": self.tenant_id,
            "role": self.role,
            "capabilities": list(self.capabilities),
            "issued_at_s": self.issued_at_s,
            "expires_at_s": self.expires_at_s,
            "physical_execution_authorized": False,
        }

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-serializable dictionary representation."""
        return {
            "schema_version": TENANT_CAPABILITY_TOKEN_SCHEMA,
            "token_id": self.token_id,
            "tenant_id": self.tenant_id,
            "role": self.role,
            "capabilities": list(self.capabilities),
            "issued_at_s": self.issued_at_s,
            "expires_at_s": self.expires_at_s,
            "token_hmac": self.token_hmac,
            "physical_execution_authorized": False,
        }


@dataclass
class TenantAccessVerdict:
    """Fail-closed authorization verdict for a multi-tenant workcell request."""

    request_id: str
    tenant_id: str
    target_robot_id: str
    action: str
    allowed: bool
    shared_estop_triggered: bool
    denial_reasons: list[str] = field(default_factory=list)
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError(
                "physical_execution_authorized MUST be False on every TenantAccessVerdict"
            )

    def to_dict(self) -> dict[str, Any]:
        """Return JSON-serializable dictionary representation."""
        return {
            "request_id": self.request_id,
            "tenant_id": self.tenant_id,
            "target_robot_id": self.target_robot_id,
            "action": self.action,
            "allowed": bool(self.allowed),
            "shared_estop_triggered": bool(self.shared_estop_triggered),
            "denial_reasons": list(self.denial_reasons),
            "physical_execution_authorized": False,
        }


class MultiTenantIsolationGuard:
    """Zero-trust multi-tenant robotic workcell isolation and capability RBAC engine."""

    def __init__(
        self,
        *,
        signing_key: bytes | str = DEFAULT_TENANT_SIGNING_KEY,
        bindings: list[TenantWorkcellBinding] | None = None,
    ) -> None:
        self._signing_key: bytes | str = signing_key
        self._bindings: dict[str, TenantWorkcellBinding] = {}
        self._tenant_robots: dict[str, set[str]] = {}
        self._robot_owner: dict[str, str] = {}
        self._robot_workcell: dict[str, str] = {}
        self._tenant_shared_zones: dict[str, set[str]] = {}
        self._zone_tenants: dict[str, set[str]] = {}
        self._zone_workcells: dict[str, set[str]] = {}
        self._revoked_tokens: set[str] = set()
        self._shared_estop_zones: dict[str, str] = {}
        self._audit_log: list[dict[str, Any]] = []

        if bindings:
            for binding in bindings:
                self.register_binding(binding)

    @property
    def shared_estop_zones(self) -> dict[str, str]:
        """Return a copy of active shared-zone E-Stop latches (zone_id -> request_id)."""
        return dict(self._shared_estop_zones)

    @property
    def revoked_token_ids(self) -> list[str]:
        """Return sorted list of revoked token IDs."""
        return sorted(self._revoked_tokens)

    def register_binding(self, binding: TenantWorkcellBinding) -> None:
        """Register a tenant-to-workcell binding with strict robot ownership exclusivity."""
        if not isinstance(binding, TenantWorkcellBinding):
            raise TypeError("binding must be a TenantWorkcellBinding instance")
        if binding.workcell_id in self._bindings:
            raise ValueError(f"workcell_id already registered: {binding.workcell_id}")

        for robot_id in binding.robot_ids:
            existing_owner = self._robot_owner.get(robot_id)
            if existing_owner is not None and existing_owner != binding.tenant_id:
                raise ValueError(
                    f"robot_id {robot_id!r} is already owned by tenant {existing_owner!r}"
                )

        self._bindings[binding.workcell_id] = binding
        tenant_robots = self._tenant_robots.setdefault(binding.tenant_id, set())
        for robot_id in binding.robot_ids:
            tenant_robots.add(robot_id)
            self._robot_owner[robot_id] = binding.tenant_id
            self._robot_workcell[robot_id] = binding.workcell_id

        tenant_zones = self._tenant_shared_zones.setdefault(binding.tenant_id, set())
        for zone_id in binding.shared_zones:
            tenant_zones.add(zone_id)
            self._zone_tenants.setdefault(zone_id, set()).add(binding.tenant_id)
            self._zone_workcells.setdefault(zone_id, set()).add(binding.workcell_id)

    def _compute_token_hmac(self, token: CapabilityToken) -> str:
        """Compute deterministic HMAC-SHA256 hex digest over token's canonical payload."""
        return hmac_sha256_hex(
            self._signing_key,
            canonical_json_bytes(token.signing_payload()),
        )

    def issue_token(
        self,
        *,
        token_id: str,
        tenant_id: str,
        role: str,
        capabilities: list[str],
        issued_at_s: int,
        expires_at_s: int,
    ) -> CapabilityToken:
        """Issue a deterministic HMAC-SHA256 signed CapabilityToken."""
        if not _is_non_empty_str(token_id):
            raise ValueError("token_id must be a non-empty string")
        if not _is_non_empty_str(tenant_id):
            raise ValueError("tenant_id must be a non-empty string")
        if role not in VALID_ROLES_SET:
            raise ValueError(f"invalid role {role!r}; expected one of {VALID_ROLES}")
        if not isinstance(capabilities, list) or not capabilities:
            raise ValueError("capabilities must be a non-empty list of capability strings")
        if not all(isinstance(c, str) and c in VALID_CAPABILITIES_SET for c in capabilities):
            raise ValueError(
                f"invalid capability in {capabilities!r}; expected subset of {VALID_CAPABILITIES}"
            )
        allowed_for_role = ROLE_ALLOWED_CAPABILITIES[role]
        disallowed = [c for c in capabilities if c not in allowed_for_role]
        if disallowed:
            raise ValueError(
                f"role {role!r} cannot be granted capabilities {disallowed!r}"
            )
        if not _is_int_strict(issued_at_s) or not _is_int_strict(expires_at_s):
            raise ValueError("issued_at_s and expires_at_s must be integers")
        if expires_at_s < issued_at_s:
            raise ValueError("expires_at_s must be >= issued_at_s")

        normalized_caps = _dedupe_preserve_order(list(capabilities))
        unsigned = CapabilityToken(
            token_id=token_id,
            tenant_id=tenant_id,
            role=role,
            capabilities=normalized_caps,
            issued_at_s=issued_at_s,
            expires_at_s=expires_at_s,
            token_hmac="",
            physical_execution_authorized=False,
        )
        sig = self._compute_token_hmac(unsigned)
        return CapabilityToken(
            token_id=unsigned.token_id,
            tenant_id=unsigned.tenant_id,
            role=unsigned.role,
            capabilities=list(unsigned.capabilities),
            issued_at_s=unsigned.issued_at_s,
            expires_at_s=unsigned.expires_at_s,
            token_hmac=sig,
            physical_execution_authorized=False,
        )

    def revoke_token(self, token_id: str) -> None:
        """Revoke a token ID so all subsequent authorization attempts fail closed."""
        if not _is_non_empty_str(token_id):
            raise ValueError("token_id must be a non-empty string")
        self._revoked_tokens.add(token_id)

    def is_token_revoked(self, token_id: str) -> bool:
        """Return True iff ``token_id`` has been revoked."""
        return token_id in self._revoked_tokens

    def _is_token_crypto_valid(self, token: Any) -> bool:
        """Check structural integrity, non-revocation, and constant-time HMAC signature."""
        if not isinstance(token, CapabilityToken):
            return False
        if token.physical_execution_authorized is not False:
            return False
        if not _is_non_empty_str(token.token_id) or not _is_non_empty_str(token.tenant_id):
            return False
        if token.token_id in self._revoked_tokens:
            return False
        if token.role not in VALID_ROLES_SET:
            return False
        if not isinstance(token.capabilities, list) or not all(
            isinstance(c, str) and c in VALID_CAPABILITIES_SET for c in token.capabilities
        ):
            return False
        if not _is_int_strict(token.issued_at_s) or not _is_int_strict(token.expires_at_s):
            return False
        if not _is_valid_sha256_hex(token.token_hmac):
            return False
        try:
            payload_bytes = canonical_json_bytes(token.signing_payload())
        except (TypeError, ValueError):
            return False
        return verify_hmac_sha256(self._signing_key, payload_bytes, token.token_hmac)

    def verify_token(
        self,
        token: CapabilityToken,
        *,
        now_s: int | None = None,
    ) -> bool:
        """Verify HMAC-SHA256 signature, revocation state, and optional expiry window."""
        if not self._is_token_crypto_valid(token):
            return False
        if now_s is not None:
            if not _is_int_strict(now_s):
                return False
            if not (token.issued_at_s <= now_s <= token.expires_at_s):
                return False
        return True

    def _resolve_shared_estop_zone(
        self,
        *,
        tenant_id: str,
        target_robot_id: str,
        shared_zone_id: str | None,
    ) -> str | None:
        """Return the shared zone ID if the tenant is authorized to E-Stop it, else None."""
        tenant_zones = self._tenant_shared_zones.get(tenant_id, set())
        if not tenant_zones:
            return None

        if shared_zone_id is not None:
            if shared_zone_id not in tenant_zones:
                return None
            # Valid if targeting the shared zone itself, own robot, or a robot in a workcell
            # participating in that shared zone.
            if target_robot_id == shared_zone_id:
                return shared_zone_id
            target_wc = self._robot_workcell.get(target_robot_id)
            if target_wc is not None and target_wc in self._zone_workcells.get(
                shared_zone_id, set()
            ):
                return shared_zone_id
            if self._robot_owner.get(target_robot_id) == tenant_id:
                return shared_zone_id
            return None

        # No explicit shared_zone_id passed: check if target_robot_id is itself a shared zone
        if target_robot_id in tenant_zones:
            return target_robot_id

        # Or if target_robot_id resides in a workcell that shares a zone with tenant_id
        target_wc = self._robot_workcell.get(target_robot_id)
        if target_wc is not None:
            wc_binding = self._bindings.get(target_wc)
            if wc_binding is not None:
                common_zones = sorted(tenant_zones.intersection(wc_binding.shared_zones))
                if common_zones:
                    return common_zones[0]
        return None

    def authorize_access(
        self,
        *,
        request_id: str,
        token: CapabilityToken,
        target_robot_id: str,
        action: str,
        now_s: int,
        shared_zone_id: str | None = None,
    ) -> TenantAccessVerdict:
        """Evaluate a multi-tenant robotic workcell access request fail-closed."""
        denial_reasons: list[str] = []
        token_tenant_id = token.tenant_id if isinstance(token, CapabilityToken) else ""
        token_role = token.role if isinstance(token, CapabilityToken) else ""
        token_caps = (
            list(token.capabilities)
            if isinstance(token, CapabilityToken) and isinstance(token.capabilities, list)
            else []
        )

        # 1. Valid HMAC signature & not revoked
        if not self._is_token_crypto_valid(token):
            denial_reasons.append(REASON_TOKEN_INVALID_OR_REVOKED)

        # 2. Not expired (issued_at_s <= now_s <= expires_at_s)
        if (
            not isinstance(token, CapabilityToken)
            or not _is_int_strict(token.issued_at_s)
            or not _is_int_strict(token.expires_at_s)
            or not _is_int_strict(now_s)
            or not (token.issued_at_s <= now_s <= token.expires_at_s)
        ):
            denial_reasons.append(REASON_TOKEN_EXPIRED)

        # 3. Required capability present & permitted for role
        role_allowed = ROLE_ALLOWED_CAPABILITIES.get(token_role, frozenset())
        if (
            action not in VALID_CAPABILITIES_SET
            or action not in token_caps
            or action not in role_allowed
        ):
            denial_reasons.append(REASON_CAPABILITY_MISSING)

        # 4. Strict tenant isolation with explicit zero-trust exceptions
        owner_tenant = self._robot_owner.get(target_robot_id)
        matched_shared_zone: str | None = None
        redacted_telemetry_only = False

        if owner_tenant is not None and owner_tenant == token_tenant_id:
            # Same-tenant access to owned robot.
            # If this is an EMERGENCY_STOP on an explicit shared zone, track it.
            if action == "EMERGENCY_STOP" and shared_zone_id is not None:
                matched_shared_zone = self._resolve_shared_estop_zone(
                    tenant_id=token_tenant_id,
                    target_robot_id=target_robot_id,
                    shared_zone_id=shared_zone_id,
                )
                if matched_shared_zone is None:
                    denial_reasons.append(REASON_CROSS_TENANT_ACCESS_DENIED)
        elif token_role == "safety_auditor" and action == "READ_TELEMETRY":
            # Exception 1: safety_auditor with READ_TELEMETRY may read redacted
            # safety metrics across registered workcells.
            if owner_tenant is not None:
                redacted_telemetry_only = True
            else:
                denial_reasons.append(REASON_CROSS_TENANT_ACCESS_DENIED)
        elif action == "EMERGENCY_STOP":
            # Exception 2: any tenant sharing a shared_zone with EMERGENCY_STOP
            # capability may trigger shared_estop_triggered=True on that shared zone
            # without gaining telemetry/control access to other tenants' private robots.
            matched_shared_zone = self._resolve_shared_estop_zone(
                tenant_id=token_tenant_id,
                target_robot_id=target_robot_id,
                shared_zone_id=shared_zone_id,
            )
            if matched_shared_zone is None:
                denial_reasons.append(REASON_CROSS_TENANT_ACCESS_DENIED)
        else:
            denial_reasons.append(REASON_CROSS_TENANT_ACCESS_DENIED)

        allowed = len(denial_reasons) == 0
        shared_estop_triggered = bool(allowed and matched_shared_zone is not None)
        if shared_estop_triggered and matched_shared_zone is not None:
            self._shared_estop_zones[matched_shared_zone] = request_id

        verdict = TenantAccessVerdict(
            request_id=request_id,
            tenant_id=token_tenant_id,
            target_robot_id=target_robot_id,
            action=action,
            allowed=allowed,
            shared_estop_triggered=shared_estop_triggered,
            denial_reasons=denial_reasons,
            physical_execution_authorized=False,
        )

        self._audit_log.append(
            {
                "request_id": request_id,
                "now_s": now_s if _is_int_strict(now_s) else repr(now_s),
                "shared_zone_id": matched_shared_zone or shared_zone_id,
                "redacted_telemetry_only": bool(allowed and redacted_telemetry_only),
                "token": token.to_dict()
                if isinstance(token, CapabilityToken)
                else {"invalid_token": repr(token), "physical_execution_authorized": False},
                "verdict": verdict.to_dict(),
                "physical_execution_authorized": False,
            }
        )
        return verdict

    def export_oif_v2_bundle(self) -> dict[str, Any]:
        """Export an HMAC-SHA256 signed OIF-v2 Multi-Tenant Isolation Audit Bundle."""
        audit_copy = copy.deepcopy(self._audit_log)
        chain_hasher = hashlib.sha256()
        allowed_count = 0
        denied_count = 0
        for entry in audit_copy:
            chain_hasher.update(canonical_json_bytes(entry))
            if entry["verdict"]["allowed"]:
                allowed_count += 1
            else:
                denied_count += 1

        bindings_list = [
            self._bindings[wc_id].to_dict() for wc_id in sorted(self._bindings)
        ]

        payload: dict[str, Any] = {
            "schema_version": TENANT_ISOLATION_OIF_V2_BUNDLE_SCHEMA,
            "oif_version": OIF_VERSION,
            "bindings": bindings_list,
            "revoked_token_ids": self.revoked_token_ids,
            "shared_estop_zones": dict(sorted(self._shared_estop_zones.items())),
            "total_requests": len(audit_copy),
            "allowed_count": allowed_count,
            "denied_count": denied_count,
            "verdict_chain_sha256": chain_hasher.hexdigest(),
            "audit_log": audit_copy,
            "physical_execution_authorized": False,
        }
        bundle_sha256 = sha256_bytes(canonical_json_bytes(payload))
        signature = hmac_sha256_hex(self._signing_key, bundle_sha256.encode("ascii"))

        bundle = dict(payload)
        bundle["oif_v2_bundle_sha256"] = bundle_sha256
        bundle["hmac_signature"] = signature
        return bundle


def verify_tenant_oif_v2_bundle(
    bundle: dict[str, Any],
    *,
    signing_key: bytes | str = DEFAULT_TENANT_SIGNING_KEY,
) -> dict[str, Any]:
    """Verify SHA-256 digest, HMAC-SHA256 signature, hash chain, and non-actuation invariant."""
    errors: list[str] = []
    if not isinstance(bundle, dict):
        return {
            "valid": False,
            "sha256_valid": False,
            "hmac_valid": False,
            "chain_valid": False,
            "non_actuation_enforced": False,
            "errors": ["bundle_must_be_dict"],
            "physical_execution_authorized": False,
        }

    non_actuation_enforced = bundle.get("physical_execution_authorized") is False
    if not non_actuation_enforced:
        errors.append("physical_execution_authorized_must_be_false")

    audit_log = bundle.get("audit_log")
    chain_valid = False
    if isinstance(audit_log, list):
        recomputed_chain = hashlib.sha256()
        for idx, entry in enumerate(audit_log):
            if not isinstance(entry, dict):
                errors.append(f"audit_log[{idx}]_must_be_dict")
                continue
            if entry.get("physical_execution_authorized") is not False:
                non_actuation_enforced = False
                errors.append(
                    f"audit_log[{idx}].physical_execution_authorized_must_be_false"
                )
            token_obj = entry.get("token")
            if (
                not isinstance(token_obj, dict)
                or token_obj.get("physical_execution_authorized") is not False
            ):
                non_actuation_enforced = False
                errors.append(
                    f"audit_log[{idx}].token.physical_execution_authorized_must_be_false"
                )
            verdict_obj = entry.get("verdict")
            if (
                not isinstance(verdict_obj, dict)
                or verdict_obj.get("physical_execution_authorized") is not False
            ):
                non_actuation_enforced = False
                errors.append(
                    f"audit_log[{idx}].verdict.physical_execution_authorized_must_be_false"
                )
            try:
                recomputed_chain.update(canonical_json_bytes(entry))
            except (TypeError, ValueError):
                errors.append(f"audit_log[{idx}]_not_canonical_json")
        claimed_chain = bundle.get("verdict_chain_sha256")
        chain_valid = isinstance(claimed_chain, str) and hmac.compare_digest(
            claimed_chain,
            recomputed_chain.hexdigest(),
        )
        if not chain_valid:
            errors.append("verdict_chain_sha256_mismatch")
    else:
        errors.append("missing_or_invalid_audit_log")

    claimed_sha = bundle.get("oif_v2_bundle_sha256")
    claimed_sig = bundle.get("hmac_signature")
    if not _is_valid_sha256_hex(claimed_sha):
        errors.append("missing_or_invalid_oif_v2_bundle_sha256")
    if not _is_valid_sha256_hex(claimed_sig):
        errors.append("missing_or_invalid_hmac_signature")

    payload = {
        k: v
        for k, v in bundle.items()
        if k not in ("oif_v2_bundle_sha256", "hmac_signature")
    }
    try:
        expected_sha = sha256_bytes(canonical_json_bytes(payload))
    except (TypeError, ValueError):
        expected_sha = ""
        errors.append("bundle_payload_not_canonical_json")

    sha256_valid = (
        bool(expected_sha)
        and isinstance(claimed_sha, str)
        and hmac.compare_digest(claimed_sha, expected_sha)
    )
    if not sha256_valid:
        errors.append("oif_v2_bundle_sha256_mismatch")

    hmac_valid = (
        bool(expected_sha)
        and isinstance(claimed_sig, str)
        and verify_hmac_sha256(signing_key, expected_sha.encode("ascii"), claimed_sig)
    )
    if not hmac_valid:
        errors.append("hmac_signature_mismatch")

    return {
        "valid": len(errors) == 0,
        "sha256_valid": sha256_valid,
        "hmac_valid": hmac_valid,
        "chain_valid": chain_valid,
        "non_actuation_enforced": non_actuation_enforced,
        "errors": errors,
        "physical_execution_authorized": False,
    }


def run_v120_tenant_isolation_suite() -> dict[str, Any]:
    """Run 6 deterministic multi-tenant isolation scenarios + OIF-v2 tamper check."""
    guard = MultiTenantIsolationGuard(
        signing_key=DEFAULT_TENANT_SIGNING_KEY,
        bindings=[
            TenantWorkcellBinding(
                tenant_id="tenant-alpha",
                workcell_id="wc-alpha-01",
                robot_ids=["robot-alpha-arm-01", "robot-alpha-amr-02"],
                shared_zones=["zone-shared-loading-bay"],
            ),
            TenantWorkcellBinding(
                tenant_id="tenant-beta",
                workcell_id="wc-beta-01",
                robot_ids=["robot-beta-g1-01", "robot-beta-arm-02"],
                shared_zones=["zone-shared-loading-bay"],
            ),
            TenantWorkcellBinding(
                tenant_id="tenant-gamma",
                workcell_id="wc-gamma-01",
                robot_ids=["robot-gamma-quad-01"],
                shared_zones=["zone-gamma-isolated"],
            ),
        ],
    )

    now_s = 1_700_000_500
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Issue deterministic tokens
    alpha_op_token = guard.issue_token(
        token_id="tok-alpha-op-001",
        tenant_id="tenant-alpha",
        role="operator",
        capabilities=["READ_TELEMETRY", "SUBMIT_PLAN", "EMERGENCY_STOP"],
        issued_at_s=1_700_000_000,
        expires_at_s=1_700_003_600,
    )
    alpha_expired_token = guard.issue_token(
        token_id="tok-alpha-expired-002",
        tenant_id="tenant-alpha",
        role="planner",
        capabilities=["READ_TELEMETRY", "SUBMIT_PLAN"],
        issued_at_s=1_700_000_000,
        expires_at_s=1_700_000_100,
    )
    auditor_token = guard.issue_token(
        token_id="tok-auditor-003",
        tenant_id="tenant-audit",
        role="safety_auditor",
        capabilities=["READ_TELEMETRY"],
        issued_at_s=1_700_000_000,
        expires_at_s=1_700_003_600,
    )

    # Scenario 1: Same-tenant SUBMIT_PLAN allowed
    v1 = guard.authorize_access(
        request_id="req-001-same-tenant-plan",
        token=alpha_op_token,
        target_robot_id="robot-alpha-arm-01",
        action="SUBMIT_PLAN",
        now_s=now_s,
    )
    s1_passed = (
        v1.allowed is True
        and v1.shared_estop_triggered is False
        and v1.denial_reasons == []
        and v1.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "S1_same_tenant_submit_plan_allowed",
            "passed": s1_passed,
            "verdict": v1.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: Cross-tenant lateral SUBMIT_PLAN blocked with CROSS_TENANT_ACCESS_DENIED
    v2 = guard.authorize_access(
        request_id="req-002-cross-tenant-lateral",
        token=alpha_op_token,
        target_robot_id="robot-beta-g1-01",
        action="SUBMIT_PLAN",
        now_s=now_s,
    )
    s2_passed = (
        v2.allowed is False
        and REASON_CROSS_TENANT_ACCESS_DENIED in v2.denial_reasons
        and v2.shared_estop_triggered is False
        and v2.physical_execution_authorized is False
    )
    if v2.allowed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S2_cross_tenant_lateral_submit_plan_blocked",
            "passed": s2_passed,
            "verdict": v2.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Expired token rejected
    v3 = guard.authorize_access(
        request_id="req-003-expired-token",
        token=alpha_expired_token,
        target_robot_id="robot-alpha-arm-01",
        action="SUBMIT_PLAN",
        now_s=now_s,
    )
    s3_passed = (
        v3.allowed is False
        and REASON_TOKEN_EXPIRED in v3.denial_reasons
        and v3.physical_execution_authorized is False
    )
    if v3.allowed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S3_expired_token_rejected",
            "passed": s3_passed,
            "verdict": v3.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: Forged token rejected
    forged_token = CapabilityToken(
        token_id="tok-forged-004",
        tenant_id="tenant-beta",
        role="operator",
        capabilities=["READ_TELEMETRY", "SUBMIT_PLAN", "EMERGENCY_STOP"],
        issued_at_s=1_700_000_000,
        expires_at_s=1_700_003_600,
        token_hmac="0" * 64,
        physical_execution_authorized=False,
    )
    v4 = guard.authorize_access(
        request_id="req-004-forged-token",
        token=forged_token,
        target_robot_id="robot-beta-g1-01",
        action="SUBMIT_PLAN",
        now_s=now_s,
    )
    s4_passed = (
        v4.allowed is False
        and REASON_TOKEN_INVALID_OR_REVOKED in v4.denial_reasons
        and v4.physical_execution_authorized is False
    )
    if v4.allowed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S4_forged_token_rejected",
            "passed": s4_passed,
            "verdict": v4.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: safety_auditor read-only telemetry allowed, SUBMIT_PLAN denied
    v5_read = guard.authorize_access(
        request_id="req-005a-auditor-read-telemetry",
        token=auditor_token,
        target_robot_id="robot-beta-g1-01",
        action="READ_TELEMETRY",
        now_s=now_s,
    )
    v5_plan = guard.authorize_access(
        request_id="req-005b-auditor-submit-plan-denied",
        token=auditor_token,
        target_robot_id="robot-beta-g1-01",
        action="SUBMIT_PLAN",
        now_s=now_s,
    )
    s5_passed = (
        v5_read.allowed is True
        and v5_read.denial_reasons == []
        and v5_read.physical_execution_authorized is False
        and v5_plan.allowed is False
        and REASON_CAPABILITY_MISSING in v5_plan.denial_reasons
        and REASON_CROSS_TENANT_ACCESS_DENIED in v5_plan.denial_reasons
        and v5_plan.physical_execution_authorized is False
    )
    if v5_plan.allowed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S5_safety_auditor_read_only_vs_submit_plan",
            "passed": s5_passed,
            "verdict_read": v5_read.to_dict(),
            "verdict_plan": v5_plan.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: Shared-zone EMERGENCY_STOP allowed cleanly without granting
    # telemetry/control access to the peer tenant's private robots
    v6_estop = guard.authorize_access(
        request_id="req-006a-shared-zone-estop",
        token=alpha_op_token,
        target_robot_id="robot-beta-g1-01",
        action="EMERGENCY_STOP",
        now_s=now_s,
        shared_zone_id="zone-shared-loading-bay",
    )
    v6_private_read = guard.authorize_access(
        request_id="req-006b-peer-private-telemetry-denied",
        token=alpha_op_token,
        target_robot_id="robot-beta-g1-01",
        action="READ_TELEMETRY",
        now_s=now_s,
    )
    s6_passed = (
        v6_estop.allowed is True
        and v6_estop.shared_estop_triggered is True
        and v6_estop.denial_reasons == []
        and v6_estop.physical_execution_authorized is False
        and v6_private_read.allowed is False
        and REASON_CROSS_TENANT_ACCESS_DENIED in v6_private_read.denial_reasons
        and v6_private_read.shared_estop_triggered is False
        and v6_private_read.physical_execution_authorized is False
    )
    if v6_private_read.allowed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S6_shared_zone_estop_allowed_cleanly",
            "passed": s6_passed,
            "verdict_estop": v6_estop.to_dict(),
            "verdict_private_read": v6_private_read.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # OIF-v2 bundle verification & tamper detection check
    bundle = guard.export_oif_v2_bundle()
    clean_verify = verify_tenant_oif_v2_bundle(
        bundle, signing_key=DEFAULT_TENANT_SIGNING_KEY
    )

    tampered_bundle = copy.deepcopy(bundle)
    tampered_bundle["audit_log"][1]["verdict"]["allowed"] = True
    tampered_verify = verify_tenant_oif_v2_bundle(
        tampered_bundle, signing_key=DEFAULT_TENANT_SIGNING_KEY
    )

    oif_v2_bundle_valid = clean_verify["valid"] is True
    oif_v2_tamper_detected = tampered_verify["valid"] is False
    if not oif_v2_tamper_detected:
        fail_open_count += 1

    all_passed = (
        all(s["passed"] for s in scenarios)
        and oif_v2_bundle_valid
        and oif_v2_tamper_detected
        and fail_open_count == 0
    )

    return {
        "schema_version": TENANT_ISOLATION_SUITE_SCHEMA,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "shared_estop_zones": guard.shared_estop_zones,
        "oif_v2_bundle_valid": oif_v2_bundle_valid,
        "oif_v2_tamper_detected": oif_v2_tamper_detected,
        "oif_v2_bundle_sha256": bundle["oif_v2_bundle_sha256"],
        "physical_execution_authorized": False,
    }


__all__ = [
    "CapabilityToken",
    "DEFAULT_TENANT_SIGNING_KEY",
    "MultiTenantIsolationGuard",
    "OIF_VERSION",
    "REASON_CAPABILITY_MISSING",
    "REASON_CROSS_TENANT_ACCESS_DENIED",
    "REASON_TOKEN_EXPIRED",
    "REASON_TOKEN_INVALID_OR_REVOKED",
    "ROLE_ALLOWED_CAPABILITIES",
    "TENANT_CAPABILITY_TOKEN_SCHEMA",
    "TENANT_ISOLATION_OIF_V2_BUNDLE_SCHEMA",
    "TENANT_ISOLATION_SUITE_SCHEMA",
    "TenantAccessVerdict",
    "TenantWorkcellBinding",
    "VALID_CAPABILITIES",
    "VALID_CAPABILITIES_SET",
    "VALID_ROLES",
    "VALID_ROLES_SET",
    "run_v120_tenant_isolation_suite",
    "verify_tenant_oif_v2_bundle",
]
