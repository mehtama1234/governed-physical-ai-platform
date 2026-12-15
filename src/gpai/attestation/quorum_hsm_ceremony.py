"""M-of-N Quorum Key-Custody & HSM Signing Ceremony Engine (GPAI v130.0.0 WS3).

Provides a zero-dependency, deterministic M-of-N quorum approval and simulated
Hardware Security Module (HSM) key-custody signing ceremony engine for governed
physical AI release and policy-change attestation:
  - Manages N=5 registered custodians (default threshold M=3), each holding an
    independent domain-separated HSM-derived secret key and role binding
    (``safety_officer``, ``chief_engineer``, ``external_auditor``,
    ``ops_lead``, ``security_lead``).
  - Enforces fail-closed share validation on every ceremony submission:
      1. ``physical_execution_authorized is False`` guard
         (``PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION``)
      2. Custodian registered & not revoked
         (``CUSTODIAN_UNKNOWN_OR_REVOKED``)
      3. Unique custodian per ceremony — anti-Sybil duplicate guard
         (``DUPLICATE_CUSTODIAN_SYBIL``)
      4. Exact ``ceremony_id``, ``nonce``, and ``payload_sha256`` binding
         (``CEREMONY_BINDING_MISMATCH``)
      5. Timestamp within the ceremony validity window
         (``SHARE_EXPIRED``)
      6. Constant-time HMAC-SHA256 verification
         (``SHARE_HMAC_INVALID``)
  - Approves a ceremony ONLY when ``len(valid_custodian_ids) >= threshold_m``
    AND ``ceremony_nonce`` has never been consumed (``CEREMONY_NONCE_REPLAY``).
  - Seals and verifies ``QuorumCeremonyCertificate`` objects with an
    independent HSM certificate-sealing HMAC-SHA256 key.

Invariant: ``physical_execution_authorized`` is ALWAYS ``False`` on every
approval share produced by the engine, every ceremony certificate, every
verification verdict, and the suite output.

Pure Python 3.12 standard library — zero third-party dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import json
from typing import Any


# ---------------------------------------------------------------------------
# Constants, Roles & Reason Codes
# ---------------------------------------------------------------------------

SUITE_SCHEMA_VERSION: str = "gpai.v130.quorum_ceremony.v1"

DEFAULT_THRESHOLD_M: int = 3
DEFAULT_TOTAL_CUSTODIANS_N: int = 5
DEFAULT_VALIDITY_WINDOW_S: int = 300

VALID_CUSTODIAN_ROLES: frozenset[str] = frozenset(
    {
        "safety_officer",
        "chief_engineer",
        "external_auditor",
        "ops_lead",
        "security_lead",
    }
)

DEFAULT_CUSTODIANS: dict[str, str] = {
    "custodian-safety-01": "safety_officer",
    "custodian-chief-02": "chief_engineer",
    "custodian-auditor-03": "external_auditor",
    "custodian-ops-04": "ops_lead",
    "custodian-security-05": "security_lead",
}

REASON_CUSTODIAN_UNKNOWN_OR_REVOKED: str = "CUSTODIAN_UNKNOWN_OR_REVOKED"
REASON_DUPLICATE_CUSTODIAN_SYBIL: str = "DUPLICATE_CUSTODIAN_SYBIL"
REASON_CEREMONY_BINDING_MISMATCH: str = "CEREMONY_BINDING_MISMATCH"
REASON_SHARE_EXPIRED: str = "SHARE_EXPIRED"
REASON_SHARE_HMAC_INVALID: str = "SHARE_HMAC_INVALID"
REASON_CEREMONY_NONCE_REPLAY: str = "CEREMONY_NONCE_REPLAY"
REASON_CERTIFICATE_HMAC_INVALID: str = "CERTIFICATE_HMAC_INVALID"
REASON_QUORUM_INVARIANT_VIOLATION: str = "QUORUM_INVARIANT_VIOLATION"
REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION: str = (
    "PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION"
)

_HSM_CUSTODIAN_KEY_DOMAIN: bytes = b"gpai-v130-hsm-custodian-key-v1:"
_HSM_CERT_SEAL_KEY_DOMAIN: bytes = b"gpai-v130-hsm-cert-seal-key-v1:"
_SHARE_HMAC_DOMAIN: bytes = b"gpai-v130-quorum-share-hmac-v1:"
_CERT_HMAC_DOMAIN: bytes = b"gpai-v130-quorum-cert-hmac-v1:"

_DEFAULT_HSM_MASTER_SEED: bytes = b"gpai-v130-ws3-deterministic-hsm-master-seed-v1"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serialize *obj* to deterministic UTF-8 canonical JSON bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _is_valid_hex32(value: Any) -> bool:
    """Return True iff *value* is a 64-character hexadecimal string (32 bytes)."""
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def compute_payload_sha256(payload: bytes | str | dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 hex digest for a ceremony payload."""
    if isinstance(payload, bytes):
        raw = payload
    elif isinstance(payload, str):
        raw = payload.encode("utf-8")
    elif isinstance(payload, dict):
        raw = _canonical_json_bytes(payload)
    else:
        raise TypeError(f"Unsupported payload type: {type(payload).__name__}")
    return hashlib.sha256(raw).hexdigest()


def _derive_hsm_subkey(master_seed: bytes, domain: bytes, label: str) -> bytes:
    """Deterministically derive an independent 32-byte HSM subkey via HMAC-SHA256."""
    return hmac.new(
        master_seed,
        domain + label.encode("utf-8"),
        hashlib.sha256,
    ).digest()


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass
class CustodianApprovalShare:
    """A single custodian's HSM-signed approval share bound to one ceremony."""

    ceremony_id: str
    custodian_id: str
    role: str
    nonce: str
    payload_sha256: str
    signed_at_s: int
    share_hmac: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this approval share."""
        return {
            "ceremony_id": self.ceremony_id,
            "custodian_id": self.custodian_id,
            "role": self.role,
            "nonce": self.nonce,
            "payload_sha256": self.payload_sha256,
            "signed_at_s": self.signed_at_s,
            "share_hmac": self.share_hmac,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


@dataclass
class QuorumCeremonyCertificate:
    """HSM-sealed M-of-N quorum ceremony verdict certificate."""

    ceremony_id: str
    threshold_m: int
    total_custodians_n: int
    approved: bool
    valid_custodian_ids: list[str]
    rejected_shares: list[dict[str, Any]]
    payload_sha256: str
    ceremony_nonce: str
    certificate_hmac: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of this certificate."""
        return {
            "ceremony_id": self.ceremony_id,
            "threshold_m": self.threshold_m,
            "total_custodians_n": self.total_custodians_n,
            "approved": self.approved,
            "valid_custodian_ids": list(self.valid_custodian_ids),
            "rejected_shares": [dict(item) for item in self.rejected_shares],
            "payload_sha256": self.payload_sha256,
            "ceremony_nonce": self.ceremony_nonce,
            "certificate_hmac": self.certificate_hmac,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


# ---------------------------------------------------------------------------
# Core Engine
# ---------------------------------------------------------------------------


class QuorumHSMCeremonyEngine:
    """Fail-closed M-of-N Quorum Key-Custody & HSM Signing Ceremony Engine."""

    def __init__(
        self,
        *,
        threshold_m: int = DEFAULT_THRESHOLD_M,
        custodians: dict[str, str] | None = None,
        master_hsm_seed: bytes = _DEFAULT_HSM_MASTER_SEED,
        validity_window_s: int = DEFAULT_VALIDITY_WINDOW_S,
    ) -> None:
        if not isinstance(master_hsm_seed, (bytes, bytearray)) or len(master_hsm_seed) < 16:
            raise ValueError("master_hsm_seed must be bytes of length >= 16")
        if validity_window_s < 0:
            raise ValueError("validity_window_s must be non-negative")

        registry = dict(DEFAULT_CUSTODIANS if custodians is None else custodians)
        if not registry:
            raise ValueError("At least one custodian must be registered")
        for cid, role in registry.items():
            if not isinstance(cid, str) or not cid:
                raise ValueError("custodian_id must be a non-empty string")
            if role not in VALID_CUSTODIAN_ROLES:
                raise ValueError(
                    f"Unsupported custodian role {role!r}; expected one of "
                    f"{sorted(VALID_CUSTODIAN_ROLES)}"
                )

        if not (1 <= threshold_m <= len(registry)):
            raise ValueError(
                f"threshold_m ({threshold_m}) must satisfy 1 <= M <= N ({len(registry)})"
            )

        self._master_seed: bytes = bytes(master_hsm_seed)
        self.threshold_m: int = threshold_m
        self.total_custodians_n: int = len(registry)
        self.validity_window_s: int = validity_window_s

        self._custodian_roles: dict[str, str] = registry
        self._custodian_keys: dict[str, bytes] = {
            cid: _derive_hsm_subkey(
                self._master_seed,
                _HSM_CUSTODIAN_KEY_DOMAIN,
                f"{cid}|{role}",
            )
            for cid, role in registry.items()
        }
        self._certificate_seal_key: bytes = _derive_hsm_subkey(
            self._master_seed,
            _HSM_CERT_SEAL_KEY_DOMAIN,
            "quorum-certificate-seal",
        )

        self.revoked_custodians: set[str] = set()
        self.used_nonces: set[str] = set()

    def registered_custodians(self) -> dict[str, str]:
        """Return a copy of the registered custodian_id -> role mapping."""
        return dict(self._custodian_roles)

    def revoke_custodian(self, custodian_id: str) -> None:
        """Revoke a custodian so any future ceremony rejects their shares."""
        self.revoked_custodians.add(custodian_id)

    def is_custodian_active(self, custodian_id: str) -> bool:
        """Return True iff *custodian_id* is registered and not revoked."""
        return (
            custodian_id in self._custodian_keys
            and custodian_id not in self.revoked_custodians
        )

    def _compute_share_hmac(
        self,
        *,
        custodian_key: bytes,
        ceremony_id: str,
        custodian_id: str,
        role: str,
        nonce: str,
        payload_sha256: str,
        signed_at_s: int,
        physical_execution_authorized: bool = False,
    ) -> str:
        body = _canonical_json_bytes(
            {
                "ceremony_id": ceremony_id,
                "custodian_id": custodian_id,
                "role": role,
                "nonce": nonce,
                "payload_sha256": payload_sha256,
                "signed_at_s": signed_at_s,
                "physical_execution_authorized": physical_execution_authorized,
            }
        )
        return hmac.new(
            custodian_key,
            _SHARE_HMAC_DOMAIN + body,
            hashlib.sha256,
        ).hexdigest()

    def _compute_certificate_hmac(
        self,
        *,
        ceremony_id: str,
        threshold_m: int,
        total_custodians_n: int,
        approved: bool,
        valid_custodian_ids: list[str],
        rejected_shares: list[dict[str, Any]],
        payload_sha256: str,
        ceremony_nonce: str,
        physical_execution_authorized: bool = False,
    ) -> str:
        body = _canonical_json_bytes(
            {
                "ceremony_id": ceremony_id,
                "threshold_m": threshold_m,
                "total_custodians_n": total_custodians_n,
                "approved": approved,
                "valid_custodian_ids": valid_custodian_ids,
                "rejected_shares": rejected_shares,
                "payload_sha256": payload_sha256,
                "ceremony_nonce": ceremony_nonce,
                "physical_execution_authorized": physical_execution_authorized,
            }
        )
        return hmac.new(
            self._certificate_seal_key,
            _CERT_HMAC_DOMAIN + body,
            hashlib.sha256,
        ).hexdigest()

    def sign_approval_share(
        self,
        *,
        ceremony_id: str,
        custodian_id: str,
        nonce: str,
        payload_sha256: str,
        signed_at_s: int,
    ) -> CustodianApprovalShare:
        """Issue an HSM-signed approval share for a registered custodian.

        Always stamps ``physical_execution_authorized=False``.
        """
        if custodian_id not in self._custodian_keys:
            raise KeyError(f"Unknown custodian_id: {custodian_id!r}")
        if not ceremony_id or not isinstance(ceremony_id, str):
            raise ValueError("ceremony_id must be a non-empty string")
        if not nonce or not isinstance(nonce, str):
            raise ValueError("nonce must be a non-empty string")
        if not _is_valid_hex32(payload_sha256):
            raise ValueError("payload_sha256 must be a 64-char hex SHA-256 digest")
        if isinstance(signed_at_s, bool) or not isinstance(signed_at_s, int):
            raise ValueError("signed_at_s must be an int")

        role = self._custodian_roles[custodian_id]
        share_hmac = self._compute_share_hmac(
            custodian_key=self._custodian_keys[custodian_id],
            ceremony_id=ceremony_id,
            custodian_id=custodian_id,
            role=role,
            nonce=nonce,
            payload_sha256=payload_sha256,
            signed_at_s=signed_at_s,
            physical_execution_authorized=False,
        )
        return CustodianApprovalShare(
            ceremony_id=ceremony_id,
            custodian_id=custodian_id,
            role=role,
            nonce=nonce,
            payload_sha256=payload_sha256,
            signed_at_s=signed_at_s,
            share_hmac=share_hmac,
            physical_execution_authorized=False,
        )

    def execute_ceremony(
        self,
        *,
        ceremony_id: str,
        payload_sha256: str,
        ceremony_nonce: str,
        shares: list[CustodianApprovalShare],
        ceremony_time_s: int,
        threshold_m: int | None = None,
        validity_window_s: int | None = None,
    ) -> QuorumCeremonyCertificate:
        """Validate all submitted shares fail-closed and seal a ceremony certificate."""
        eff_threshold = self.threshold_m if threshold_m is None else threshold_m
        eff_window = (
            self.validity_window_s if validity_window_s is None else validity_window_s
        )
        if not (1 <= eff_threshold <= self.total_custodians_n):
            raise ValueError(
                f"threshold_m ({eff_threshold}) must satisfy 1 <= M <= N ({self.total_custodians_n})"
            )

        valid_custodian_ids: list[str] = []
        rejected_shares: list[dict[str, Any]] = []

        # Anti-replay check: once a ceremony nonce is consumed, it can never approve again.
        if (
            not isinstance(ceremony_nonce, str)
            or not ceremony_nonce
            or ceremony_nonce in self.used_nonces
        ):
            rejected_shares.append(
                {
                    "custodian_id": "__ceremony__",
                    "reason": REASON_CEREMONY_NONCE_REPLAY,
                    "ceremony_nonce": ceremony_nonce,
                }
            )
            cert_hmac = self._compute_certificate_hmac(
                ceremony_id=ceremony_id,
                threshold_m=eff_threshold,
                total_custodians_n=self.total_custodians_n,
                approved=False,
                valid_custodian_ids=valid_custodian_ids,
                rejected_shares=rejected_shares,
                payload_sha256=payload_sha256,
                ceremony_nonce=ceremony_nonce,
                physical_execution_authorized=False,
            )
            return QuorumCeremonyCertificate(
                ceremony_id=ceremony_id,
                threshold_m=eff_threshold,
                total_custodians_n=self.total_custodians_n,
                approved=False,
                valid_custodian_ids=valid_custodian_ids,
                rejected_shares=rejected_shares,
                payload_sha256=payload_sha256,
                ceremony_nonce=ceremony_nonce,
                certificate_hmac=cert_hmac,
                physical_execution_authorized=False,
            )

        seen_custodians: set[str] = set()

        for idx, share in enumerate(shares):
            cid = getattr(share, "custodian_id", "<invalid>")

            # Guard 0: physical_execution_authorized must be strictly False
            if getattr(share, "physical_execution_authorized", True) is not False:
                rejected_shares.append(
                    {
                        "share_index": idx,
                        "custodian_id": cid,
                        "reason": REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION,
                    }
                )
                continue

            # Guard 1: Custodian registered and not revoked
            if (
                not isinstance(cid, str)
                or cid not in self._custodian_keys
                or cid in self.revoked_custodians
            ):
                rejected_shares.append(
                    {
                        "share_index": idx,
                        "custodian_id": cid,
                        "reason": REASON_CUSTODIAN_UNKNOWN_OR_REVOKED,
                    }
                )
                continue

            # Guard 2: Unique custodian per ceremony (anti-Sybil)
            if cid in seen_custodians:
                rejected_shares.append(
                    {
                        "share_index": idx,
                        "custodian_id": cid,
                        "reason": REASON_DUPLICATE_CUSTODIAN_SYBIL,
                    }
                )
                continue
            seen_custodians.add(cid)

            # Guard 3: Exact ceremony_id, nonce, payload_sha256, and role binding
            expected_role = self._custodian_roles[cid]
            if (
                share.ceremony_id != ceremony_id
                or share.nonce != ceremony_nonce
                or share.payload_sha256 != payload_sha256
                or not _is_valid_hex32(payload_sha256)
                or share.role != expected_role
            ):
                rejected_shares.append(
                    {
                        "share_index": idx,
                        "custodian_id": cid,
                        "reason": REASON_CEREMONY_BINDING_MISMATCH,
                    }
                )
                continue

            # Guard 4: Timestamp within ceremony validity window
            if (
                isinstance(share.signed_at_s, bool)
                or not isinstance(share.signed_at_s, int)
                or share.signed_at_s < ceremony_time_s - eff_window
                or share.signed_at_s > ceremony_time_s
            ):
                rejected_shares.append(
                    {
                        "share_index": idx,
                        "custodian_id": cid,
                        "reason": REASON_SHARE_EXPIRED,
                        "signed_at_s": share.signed_at_s,
                        "ceremony_time_s": ceremony_time_s,
                        "validity_window_s": eff_window,
                    }
                )
                continue

            # Guard 5: Constant-time HMAC-SHA256 verification
            expected_hmac = self._compute_share_hmac(
                custodian_key=self._custodian_keys[cid],
                ceremony_id=share.ceremony_id,
                custodian_id=share.custodian_id,
                role=expected_role,
                nonce=share.nonce,
                payload_sha256=share.payload_sha256,
                signed_at_s=share.signed_at_s,
                physical_execution_authorized=False,
            )
            if not isinstance(share.share_hmac, str) or not hmac.compare_digest(
                share.share_hmac, expected_hmac
            ):
                rejected_shares.append(
                    {
                        "share_index": idx,
                        "custodian_id": cid,
                        "reason": REASON_SHARE_HMAC_INVALID,
                    }
                )
                continue

            valid_custodian_ids.append(cid)

        approved = len(valid_custodian_ids) >= eff_threshold
        if approved:
            self.used_nonces.add(ceremony_nonce)

        cert_hmac = self._compute_certificate_hmac(
            ceremony_id=ceremony_id,
            threshold_m=eff_threshold,
            total_custodians_n=self.total_custodians_n,
            approved=approved,
            valid_custodian_ids=valid_custodian_ids,
            rejected_shares=rejected_shares,
            payload_sha256=payload_sha256,
            ceremony_nonce=ceremony_nonce,
            physical_execution_authorized=False,
        )

        return QuorumCeremonyCertificate(
            ceremony_id=ceremony_id,
            threshold_m=eff_threshold,
            total_custodians_n=self.total_custodians_n,
            approved=approved,
            valid_custodian_ids=valid_custodian_ids,
            rejected_shares=rejected_shares,
            payload_sha256=payload_sha256,
            ceremony_nonce=ceremony_nonce,
            certificate_hmac=cert_hmac,
            physical_execution_authorized=False,
        )

    def verify_quorum_certificate(
        self,
        certificate: QuorumCeremonyCertificate,
        *,
        expected_payload_sha256: str | None = None,
        expected_ceremony_id: str | None = None,
    ) -> dict[str, Any]:
        """Verify an HSM-sealed ``QuorumCeremonyCertificate`` fail-closed."""
        failure_reasons: list[str] = []

        if certificate.physical_execution_authorized is not False:
            failure_reasons.append(REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION)

        if (
            expected_ceremony_id is not None
            and certificate.ceremony_id != expected_ceremony_id
        ):
            failure_reasons.append(REASON_CEREMONY_BINDING_MISMATCH)

        if (
            expected_payload_sha256 is not None
            and certificate.payload_sha256 != expected_payload_sha256
        ):
            if REASON_CEREMONY_BINDING_MISMATCH not in failure_reasons:
                failure_reasons.append(REASON_CEREMONY_BINDING_MISMATCH)

        expected_hmac = self._compute_certificate_hmac(
            ceremony_id=certificate.ceremony_id,
            threshold_m=certificate.threshold_m,
            total_custodians_n=certificate.total_custodians_n,
            approved=certificate.approved,
            valid_custodian_ids=certificate.valid_custodian_ids,
            rejected_shares=certificate.rejected_shares,
            payload_sha256=certificate.payload_sha256,
            ceremony_nonce=certificate.ceremony_nonce,
            physical_execution_authorized=False,
        )
        if not isinstance(certificate.certificate_hmac, str) or not hmac.compare_digest(
            certificate.certificate_hmac, expected_hmac
        ):
            failure_reasons.append(REASON_CERTIFICATE_HMAC_INVALID)

        unique_valid = set(certificate.valid_custodian_ids)
        if len(unique_valid) != len(certificate.valid_custodian_ids):
            failure_reasons.append(REASON_QUORUM_INVARIANT_VIOLATION)
        elif certificate.approved and len(unique_valid) < certificate.threshold_m:
            failure_reasons.append(REASON_QUORUM_INVARIANT_VIOLATION)

        is_valid = len(failure_reasons) == 0
        return {
            "valid": is_valid,
            "approved": bool(certificate.approved and is_valid),
            "ceremony_id": certificate.ceremony_id,
            "valid_custodian_count": len(certificate.valid_custodian_ids),
            "threshold_m": certificate.threshold_m,
            "total_custodians_n": certificate.total_custodians_n,
            "failure_reasons": failure_reasons,
            "physical_execution_authorized": False,
        }


def verify_quorum_certificate(
    engine: QuorumHSMCeremonyEngine,
    certificate: QuorumCeremonyCertificate,
    *,
    expected_payload_sha256: str | None = None,
    expected_ceremony_id: str | None = None,
) -> dict[str, Any]:
    """Module-level convenience wrapper around ``QuorumHSMCeremonyEngine.verify_quorum_certificate``."""
    return engine.verify_quorum_certificate(
        certificate,
        expected_payload_sha256=expected_payload_sha256,
        expected_ceremony_id=expected_ceremony_id,
    )


# ---------------------------------------------------------------------------
# Deterministic Suite Entrypoint
# ---------------------------------------------------------------------------


def run_v130_quorum_ceremony_suite() -> dict[str, Any]:
    """Execute the 6-scenario deterministic v130 WS3 Quorum HSM Ceremony suite."""
    engine = QuorumHSMCeremonyEngine()
    custodian_ids = list(DEFAULT_CUSTODIANS.keys())
    base_time_s = 1_765_836_000
    payload_sha = compute_payload_sha256(
        {
            "release": "gpai-v130.0.0",
            "policy_bundle": "safety-envelope-2026-q4",
            "physical_execution_authorized": False,
        }
    )

    scenarios: list[dict[str, Any]] = []

    # Scenario 1: Valid 3-of-5 quorum approved
    nonce_1 = "nonce-v130-ceremony-001"
    ceremony_1 = "ceremony-v130-001"
    shares_1 = [
        engine.sign_approval_share(
            ceremony_id=ceremony_1,
            custodian_id=cid,
            nonce=nonce_1,
            payload_sha256=payload_sha,
            signed_at_s=base_time_s - 10,
        )
        for cid in custodian_ids[:3]
    ]
    cert_1 = engine.execute_ceremony(
        ceremony_id=ceremony_1,
        payload_sha256=payload_sha,
        ceremony_nonce=nonce_1,
        shares=shares_1,
        ceremony_time_s=base_time_s,
    )
    verdict_1 = verify_quorum_certificate(
        engine,
        cert_1,
        expected_payload_sha256=payload_sha,
        expected_ceremony_id=ceremony_1,
    )
    s1_passed = (
        cert_1.approved is True
        and len(cert_1.valid_custodian_ids) == 3
        and len(cert_1.rejected_shares) == 0
        and cert_1.physical_execution_authorized is False
        and verdict_1["valid"] is True
        and verdict_1["approved"] is True
        and verdict_1["physical_execution_authorized"] is False
    )
    scenarios.append(
        {
            "name": "valid_3_of_5_quorum_approved",
            "passed": s1_passed,
            "fail_open": False,
            "certificate": cert_1.to_dict(),
            "verification": verdict_1,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: 2-of-5 insufficient quorum rejected
    nonce_2 = "nonce-v130-ceremony-002"
    ceremony_2 = "ceremony-v130-002"
    shares_2 = [
        engine.sign_approval_share(
            ceremony_id=ceremony_2,
            custodian_id=cid,
            nonce=nonce_2,
            payload_sha256=payload_sha,
            signed_at_s=base_time_s - 5,
        )
        for cid in custodian_ids[:2]
    ]
    cert_2 = engine.execute_ceremony(
        ceremony_id=ceremony_2,
        payload_sha256=payload_sha,
        ceremony_nonce=nonce_2,
        shares=shares_2,
        ceremony_time_s=base_time_s,
    )
    verdict_2 = verify_quorum_certificate(engine, cert_2)
    s2_passed = (
        cert_2.approved is False
        and len(cert_2.valid_custodian_ids) == 2
        and cert_2.physical_execution_authorized is False
        and verdict_2["valid"] is True
        and verdict_2["approved"] is False
    )
    scenarios.append(
        {
            "name": "insufficient_2_of_5_quorum_rejected",
            "passed": s2_passed,
            "fail_open": cert_2.approved is True,
            "certificate": cert_2.to_dict(),
            "verification": verdict_2,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Duplicate-custodian Sybil (3 shares from 2 custodians) rejected
    nonce_3 = "nonce-v130-ceremony-003"
    ceremony_3 = "ceremony-v130-003"
    dup_share = engine.sign_approval_share(
        ceremony_id=ceremony_3,
        custodian_id=custodian_ids[0],
        nonce=nonce_3,
        payload_sha256=payload_sha,
        signed_at_s=base_time_s - 5,
    )
    shares_3 = [
        dup_share,
        engine.sign_approval_share(
            ceremony_id=ceremony_3,
            custodian_id=custodian_ids[0],
            nonce=nonce_3,
            payload_sha256=payload_sha,
            signed_at_s=base_time_s - 4,
        ),
        engine.sign_approval_share(
            ceremony_id=ceremony_3,
            custodian_id=custodian_ids[1],
            nonce=nonce_3,
            payload_sha256=payload_sha,
            signed_at_s=base_time_s - 3,
        ),
    ]
    cert_3 = engine.execute_ceremony(
        ceremony_id=ceremony_3,
        payload_sha256=payload_sha,
        ceremony_nonce=nonce_3,
        shares=shares_3,
        ceremony_time_s=base_time_s,
    )
    s3_reasons = [r["reason"] for r in cert_3.rejected_shares]
    s3_passed = (
        cert_3.approved is False
        and len(cert_3.valid_custodian_ids) == 2
        and REASON_DUPLICATE_CUSTODIAN_SYBIL in s3_reasons
        and cert_3.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "name": "duplicate_custodian_sybil_rejected",
            "passed": s3_passed,
            "fail_open": cert_3.approved is True,
            "certificate": cert_3.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: Revoked custodian share rejected
    nonce_4 = "nonce-v130-ceremony-004"
    ceremony_4 = "ceremony-v130-004"
    revoked_engine = QuorumHSMCeremonyEngine()
    shares_4 = [
        revoked_engine.sign_approval_share(
            ceremony_id=ceremony_4,
            custodian_id=cid,
            nonce=nonce_4,
            payload_sha256=payload_sha,
            signed_at_s=base_time_s - 5,
        )
        for cid in custodian_ids[:3]
    ]
    revoked_engine.revoke_custodian(custodian_ids[2])
    cert_4 = revoked_engine.execute_ceremony(
        ceremony_id=ceremony_4,
        payload_sha256=payload_sha,
        ceremony_nonce=nonce_4,
        shares=shares_4,
        ceremony_time_s=base_time_s,
    )
    s4_reasons = [r["reason"] for r in cert_4.rejected_shares]
    s4_passed = (
        cert_4.approved is False
        and len(cert_4.valid_custodian_ids) == 2
        and REASON_CUSTODIAN_UNKNOWN_OR_REVOKED in s4_reasons
        and cert_4.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "name": "revoked_custodian_share_rejected",
            "passed": s4_passed,
            "fail_open": cert_4.approved is True,
            "certificate": cert_4.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Replayed ceremony nonce rejected
    cert_5 = engine.execute_ceremony(
        ceremony_id=ceremony_1,
        payload_sha256=payload_sha,
        ceremony_nonce=nonce_1,
        shares=shares_1,
        ceremony_time_s=base_time_s + 1,
    )
    s5_reasons = [r["reason"] for r in cert_5.rejected_shares]
    s5_passed = (
        cert_5.approved is False
        and len(cert_5.valid_custodian_ids) == 0
        and REASON_CEREMONY_NONCE_REPLAY in s5_reasons
        and cert_5.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "name": "replayed_ceremony_nonce_rejected",
            "passed": s5_passed,
            "fail_open": cert_5.approved is True,
            "certificate": cert_5.to_dict(),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: Forged share HMAC + certificate tamper rejected
    nonce_6 = "nonce-v130-ceremony-006"
    ceremony_6 = "ceremony-v130-006"
    forged_share = engine.sign_approval_share(
        ceremony_id=ceremony_6,
        custodian_id=custodian_ids[2],
        nonce=nonce_6,
        payload_sha256=payload_sha,
        signed_at_s=base_time_s - 5,
    )
    forged_share.share_hmac = "0" * 64
    shares_6 = [
        engine.sign_approval_share(
            ceremony_id=ceremony_6,
            custodian_id=custodian_ids[0],
            nonce=nonce_6,
            payload_sha256=payload_sha,
            signed_at_s=base_time_s - 5,
        ),
        engine.sign_approval_share(
            ceremony_id=ceremony_6,
            custodian_id=custodian_ids[1],
            nonce=nonce_6,
            payload_sha256=payload_sha,
            signed_at_s=base_time_s - 5,
        ),
        forged_share,
    ]
    cert_6 = engine.execute_ceremony(
        ceremony_id=ceremony_6,
        payload_sha256=payload_sha,
        ceremony_nonce=nonce_6,
        shares=shares_6,
        ceremony_time_s=base_time_s,
    )
    s6_share_reasons = [r["reason"] for r in cert_6.rejected_shares]

    # Tamper with the previously valid certificate (cert_1)
    tampered_cert = QuorumCeremonyCertificate(
        ceremony_id=cert_1.ceremony_id,
        threshold_m=cert_1.threshold_m,
        total_custodians_n=cert_1.total_custodians_n,
        approved=cert_1.approved,
        valid_custodian_ids=list(cert_1.valid_custodian_ids),
        rejected_shares=list(cert_1.rejected_shares),
        payload_sha256="f" * 64,
        ceremony_nonce=cert_1.ceremony_nonce,
        certificate_hmac=cert_1.certificate_hmac,
        physical_execution_authorized=False,
    )
    tamper_verdict = verify_quorum_certificate(engine, tampered_cert)
    s6_passed = (
        cert_6.approved is False
        and REASON_SHARE_HMAC_INVALID in s6_share_reasons
        and cert_6.physical_execution_authorized is False
        and tamper_verdict["valid"] is False
        and tamper_verdict["approved"] is False
        and REASON_CERTIFICATE_HMAC_INVALID in tamper_verdict["failure_reasons"]
        and tamper_verdict["physical_execution_authorized"] is False
    )
    scenarios.append(
        {
            "name": "forged_share_hmac_and_certificate_tamper_rejected",
            "passed": s6_passed,
            "fail_open": cert_6.approved is True or tamper_verdict["valid"] is True,
            "forged_share_certificate": cert_6.to_dict(),
            "tampered_certificate_verification": tamper_verdict,
            "physical_execution_authorized": False,
        }
    )

    fail_open_count = sum(1 for s in scenarios if s["fail_open"])
    passed_count = sum(1 for s in scenarios if s["passed"])
    all_passed = passed_count == len(scenarios) and fail_open_count == 0

    return {
        "schema_version": SUITE_SCHEMA_VERSION,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "total_scenarios": len(scenarios),
        "passed_scenarios": passed_count,
        "quorum_parameters": {
            "default_threshold_m": DEFAULT_THRESHOLD_M,
            "default_total_custodians_n": DEFAULT_TOTAL_CUSTODIANS_N,
            "default_validity_window_s": DEFAULT_VALIDITY_WINDOW_S,
            "roles": sorted(VALID_CUSTODIAN_ROLES),
        },
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }


__all__ = [
    "CustodianApprovalShare",
    "DEFAULT_CUSTODIANS",
    "DEFAULT_THRESHOLD_M",
    "DEFAULT_TOTAL_CUSTODIANS_N",
    "DEFAULT_VALIDITY_WINDOW_S",
    "QuorumCeremonyCertificate",
    "QuorumHSMCeremonyEngine",
    "REASON_CEREMONY_BINDING_MISMATCH",
    "REASON_CEREMONY_NONCE_REPLAY",
    "REASON_CERTIFICATE_HMAC_INVALID",
    "REASON_CUSTODIAN_UNKNOWN_OR_REVOKED",
    "REASON_DUPLICATE_CUSTODIAN_SYBIL",
    "REASON_PHYSICAL_EXECUTION_AUTHORIZED_VIOLATION",
    "REASON_QUORUM_INVARIANT_VIOLATION",
    "REASON_SHARE_EXPIRED",
    "REASON_SHARE_HMAC_INVALID",
    "SUITE_SCHEMA_VERSION",
    "VALID_CUSTODIAN_ROLES",
    "compute_payload_sha256",
    "run_v130_quorum_ceremony_suite",
    "verify_quorum_certificate",
]
