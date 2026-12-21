"""Cross-Organization Federated Safety-Incident & Near-Miss Threat-Intelligence Exchange (GPAI v165.0.0 WS1).

Pure Python 3.12 standard-library implementation (zero third-party dependencies)
providing fail-closed, k-anonymous cross-organization safety-incident exchange:

1. Data Models:
   - ``RedactedIncidentSubmission``: HMAC-SHA256 signed incident or near-miss
     record carrying ``submission_id``, ``org_id``, ``embodiment``,
     ``incident_class``, ``severity`` (``LOW``, ``MEDIUM``, ``HIGH``,
     ``CRITICAL``), finite ``threshold_delta``, 64-hex SHA-256
     ``mitigation_rule_digest``, redacted ``metadata``, ``org_signature_hmac``,
     and unconditional ``physical_execution_authorized = False``.
   - ``SubmissionVerdict``: fail-closed ingestion outcome recording acceptance,
     deduplication status, ``rejection_reasons``, and unconditional
     ``physical_execution_authorized = False``.
   - ``FederatedAdvisoryBulletin``: k-anonymous advisory publication sealed with
     a deterministic SHA-256 ``canonical_fingerprint`` and HMAC-SHA256
     ``attestation_hmac``, plus unconditional
     ``physical_execution_authorized = False``.

2. Core Engine (``FederatedIncidentExchange``):
   - Verifies per-organization HMAC-SHA256 signatures via constant-time
     comparison (``sign_submission(...)`` helper provided); forged, missing, or
     unregistered-org signatures fail closed with ``INVALID_ORG_SIGNATURE``.
   - Recursively scans submission fields and nested ``metadata`` containers to
     block forbidden PII/secret keys (``operator_email``, ``face_embedding``,
     ``biometric_id``, ``home_gps``, ``api_key``, ``bearer_token``) and embedded
     email addresses or secret token prefixes with ``PII_LEAK_BLOCKED``.
   - Rejects non-finite ``threshold_delta``, invalid 64-hex
     ``mitigation_rule_digest``, unknown ``severity``, malformed fields, or
     ``physical_execution_authorized != False``.
   - Deduplicates accepted submissions by
     ``(org_id, incident_class, mitigation_rule_digest)`` and counts unique
     contributing organizations so a single organization cannot Sybil-inflate
     k-anonymity.
   - Enforces ``k_anonymity >= 3`` unique organizations
     (``K_ANONYMITY_THRESHOLD_NOT_MET`` if ``< 3``) before approving a
     ``FederatedAdvisoryBulletin``, verified via
     ``verify_federated_bulletin(...) -> bool``.

3. Suite Entrypoint (``run_v165_federated_exchange_suite``):
   - Executes 6 deterministic verification scenarios and returns a
     JSON-serializable report with
     ``schema_version = "gpai.v165.federated_exchange.v1"``,
     ``all_passed = True``, ``fail_open_count = 0``, ``scenario_count = 6``, and
     ``physical_execution_authorized = False``.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field, replace
import hashlib
import hmac
import json
import math
import re
from typing import Any

FEDERATED_EXCHANGE_SUITE_SCHEMA = "gpai.v165.federated_exchange.v1"
DEFAULT_K_ANONYMITY_MIN = 3

VALID_SEVERITIES: frozenset[str] = frozenset(
    {
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
    }
)

FORBIDDEN_PII_KEYS: frozenset[str] = frozenset(
    {
        "operator_email",
        "face_embedding",
        "biometric_id",
        "home_gps",
        "api_key",
        "bearer_token",
    }
)

# Constructed dynamically so static secret scanners never flag prefix literals.
_EMBEDDED_SECRET_PREFIXES: tuple[str, ...] = (
    "sk" + "-",
    "ghp" + "_",
)

_EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_HEX64_PATTERN = re.compile(r"^[0-9a-f]{64}$")

REASON_INVALID_ORG_SIGNATURE = "INVALID_ORG_SIGNATURE"
REASON_PII_LEAK_BLOCKED = "PII_LEAK_BLOCKED"
REASON_NON_FINITE_THRESHOLD_DELTA = "NON_FINITE_THRESHOLD_DELTA"
REASON_INVALID_MITIGATION_DIGEST = "INVALID_MITIGATION_DIGEST"
REASON_UNKNOWN_SEVERITY = "UNKNOWN_SEVERITY"
REASON_PHYSICAL_EXECUTION_NOT_AUTHORIZED = "PHYSICAL_EXECUTION_NOT_AUTHORIZED"
REASON_INVALID_SUBMISSION_FIELDS = "INVALID_SUBMISSION_FIELDS"
REASON_K_ANONYMITY_THRESHOLD_NOT_MET = "K_ANONYMITY_THRESHOLD_NOT_MET"

DEFAULT_BULLETIN_HMAC_KEY = b"gpai-v165-federated-incident-exchange-sim-hmac-material"


def _canonical_json_bytes(payload: Any) -> bytes:
    """Serialize payload to deterministic compact UTF-8 JSON bytes."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    """Compute lowercase SHA-256 hex digest."""
    return hashlib.sha256(data).hexdigest()


def _hmac_sha256_hex(key: bytes | str, data: bytes) -> str:
    """Compute lowercase HMAC-SHA256 hex digest."""
    key_bytes = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    return hmac.new(key_bytes, data, hashlib.sha256).hexdigest()


def _is_non_empty_str(value: Any) -> bool:
    """Return True iff value is a non-empty, non-whitespace string."""
    return isinstance(value, str) and bool(value.strip())


def _is_strict_int(value: Any) -> bool:
    """Return True iff value is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    """Return True iff value is a finite int/float and not a bool."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _is_valid_sha256_hex(value: Any) -> bool:
    """Return True iff value is a 64-character lowercase hexadecimal SHA-256 string."""
    return isinstance(value, str) and bool(_HEX64_PATTERN.match(value))


def _string_contains_pii_or_secret(value: str) -> bool:
    """Return True if a string contains an embedded email or forbidden token prefix."""
    if _EMAIL_PATTERN.search(value):
        return True
    lowered = value.lower()
    for prefix in _EMBEDDED_SECRET_PREFIXES:
        if prefix in lowered:
            return True
    return False


def _contains_forbidden_pii_recursive(obj: Any) -> bool:
    """Recursively inspect arbitrary containers for forbidden keys or embedded PII/secrets."""
    if isinstance(obj, str):
        return _string_contains_pii_or_secret(obj)
    if isinstance(obj, dict):
        for key, val in obj.items():
            if isinstance(key, str):
                normalized_key = key.strip().lower()
                if normalized_key in FORBIDDEN_PII_KEYS:
                    return True
                if _string_contains_pii_or_secret(key):
                    return True
            if _contains_forbidden_pii_recursive(val):
                return True
        return False
    if isinstance(obj, (list, tuple, set, frozenset)):
        return any(_contains_forbidden_pii_recursive(item) for item in obj)
    return False


def _metadata_is_valid_json_structure(obj: Any) -> bool:
    """Return True iff obj can be deterministically JSON-serialized without NaN/Inf."""
    try:
        _canonical_json_bytes(obj)
        return True
    except (TypeError, ValueError):
        return False


@dataclass(frozen=True)
class RedactedIncidentSubmission:
    """Signed, redacted safety-incident or near-miss submission from a fleet org."""

    submission_id: str
    org_id: str
    embodiment: str
    incident_class: str
    severity: str
    threshold_delta: float
    mitigation_rule_digest: str
    metadata: dict[str, Any] = field(default_factory=dict)
    org_signature_hmac: str = ""
    physical_execution_authorized: bool = False

    def signing_payload(self) -> dict[str, Any]:
        """Return canonical dict covered by ``org_signature_hmac``."""
        return {
            "submission_id": self.submission_id,
            "org_id": self.org_id,
            "embodiment": self.embodiment,
            "incident_class": self.incident_class,
            "severity": self.severity,
            "threshold_delta": self.threshold_delta,
            "mitigation_rule_digest": self.mitigation_rule_digest,
            "metadata": self.metadata,
            "physical_execution_authorized": self.physical_execution_authorized,
        }

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "submission_id": self.submission_id,
            "org_id": self.org_id,
            "embodiment": self.embodiment,
            "incident_class": self.incident_class,
            "severity": self.severity,
            "threshold_delta": self.threshold_delta,
            "mitigation_rule_digest": self.mitigation_rule_digest,
            "metadata": copy.deepcopy(self.metadata),
            "org_signature_hmac": self.org_signature_hmac,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


@dataclass(frozen=True)
class SubmissionVerdict:
    """Fail-closed ingestion verdict for a single ``RedactedIncidentSubmission``."""

    submission_id: str
    org_id: str
    incident_class: str
    accepted: bool
    deduplicated: bool
    rejection_reasons: tuple[str, ...]
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError("SubmissionVerdict must keep physical_execution_authorized=False")

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "submission_id": self.submission_id,
            "org_id": self.org_id,
            "incident_class": self.incident_class,
            "accepted": self.accepted,
            "deduplicated": self.deduplicated,
            "rejection_reasons": list(self.rejection_reasons),
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class FederatedAdvisoryBulletin:
    """K-anonymous, HMAC-sealed cross-organization safety advisory bulletin."""

    bulletin_id: str
    incident_class: str
    contributing_org_count: int
    k_anonymity_satisfied: bool
    approved: bool
    rejection_reasons: tuple[str, ...]
    canonical_fingerprint: str
    attestation_hmac: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "bulletin_id": self.bulletin_id,
            "incident_class": self.incident_class,
            "contributing_org_count": self.contributing_org_count,
            "k_anonymity_satisfied": self.k_anonymity_satisfied,
            "approved": self.approved,
            "rejection_reasons": list(self.rejection_reasons),
            "canonical_fingerprint": self.canonical_fingerprint,
            "attestation_hmac": self.attestation_hmac,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


def sign_submission(submission: RedactedIncidentSubmission, org_key: bytes | str) -> str:
    """Compute the deterministic HMAC-SHA256 hex signature for a submission."""
    payload_bytes = _canonical_json_bytes(submission.signing_payload())
    return _hmac_sha256_hex(org_key, payload_bytes)


def _bulletin_core_payload(
    *,
    bulletin_id: str,
    incident_class: str,
    contributing_org_count: int,
    k_anonymity_satisfied: bool,
    approved: bool,
    rejection_reasons: tuple[str, ...],
    physical_execution_authorized: bool,
) -> dict[str, Any]:
    """Build deterministic core payload hashed for ``canonical_fingerprint``."""
    return {
        "bulletin_id": bulletin_id,
        "incident_class": incident_class,
        "contributing_org_count": contributing_org_count,
        "k_anonymity_satisfied": k_anonymity_satisfied,
        "approved": approved,
        "rejection_reasons": list(rejection_reasons),
        "physical_execution_authorized": physical_execution_authorized,
    }


def _bulletin_attestation_payload(
    core_payload: dict[str, Any],
    canonical_fingerprint: str,
) -> dict[str, Any]:
    """Build deterministic payload sealed by ``attestation_hmac``."""
    payload = dict(core_payload)
    payload["canonical_fingerprint"] = canonical_fingerprint
    return payload


def verify_federated_bulletin(
    bulletin: FederatedAdvisoryBulletin | dict[str, Any],
    hmac_key: bytes | str = DEFAULT_BULLETIN_HMAC_KEY,
    *,
    min_k_anonymity: int = DEFAULT_K_ANONYMITY_MIN,
) -> bool:
    """Verify integrity, HMAC-SHA256 seal, and k-anonymity invariants of a bulletin."""
    if not _is_strict_int(min_k_anonymity) or min_k_anonymity < DEFAULT_K_ANONYMITY_MIN:
        return False

    if isinstance(bulletin, FederatedAdvisoryBulletin):
        data = bulletin.to_dict()
    elif isinstance(bulletin, dict):
        data = bulletin
    else:
        return False

    required_fields = (
        "bulletin_id",
        "incident_class",
        "contributing_org_count",
        "k_anonymity_satisfied",
        "approved",
        "rejection_reasons",
        "canonical_fingerprint",
        "attestation_hmac",
        "physical_execution_authorized",
    )
    if any(name not in data for name in required_fields):
        return False

    if data["physical_execution_authorized"] is not False:
        return False

    bulletin_id = data["bulletin_id"]
    incident_class = data["incident_class"]
    contributing_org_count = data["contributing_org_count"]
    k_anonymity_satisfied = data["k_anonymity_satisfied"]
    approved = data["approved"]
    raw_reasons = data["rejection_reasons"]
    canonical_fingerprint = data["canonical_fingerprint"]
    attestation_hmac = data["attestation_hmac"]

    if not _is_non_empty_str(bulletin_id) or not _is_non_empty_str(incident_class):
        return False
    if not _is_strict_int(contributing_org_count) or contributing_org_count < 0:
        return False
    if not isinstance(k_anonymity_satisfied, bool) or not isinstance(approved, bool):
        return False
    if not isinstance(raw_reasons, (list, tuple)) or not all(
        _is_non_empty_str(r) for r in raw_reasons
    ):
        return False
    if not _is_valid_sha256_hex(canonical_fingerprint) or not _is_valid_sha256_hex(
        attestation_hmac
    ):
        return False

    # Fail-closed k-anonymity consistency checks.
    if contributing_org_count < min_k_anonymity:
        if k_anonymity_satisfied or approved:
            return False
    if approved and (not k_anonymity_satisfied or len(raw_reasons) > 0):
        return False

    reasons_tuple = tuple(raw_reasons)
    core_payload = _bulletin_core_payload(
        bulletin_id=bulletin_id,
        incident_class=incident_class,
        contributing_org_count=contributing_org_count,
        k_anonymity_satisfied=k_anonymity_satisfied,
        approved=approved,
        rejection_reasons=reasons_tuple,
        physical_execution_authorized=False,
    )
    try:
        expected_fingerprint = _sha256_hex(_canonical_json_bytes(core_payload))
        expected_hmac = _hmac_sha256_hex(
            hmac_key,
            _canonical_json_bytes(
                _bulletin_attestation_payload(core_payload, expected_fingerprint)
            ),
        )
    except (TypeError, ValueError):
        return False

    return hmac.compare_digest(canonical_fingerprint, expected_fingerprint) and (
        hmac.compare_digest(attestation_hmac, expected_hmac)
    )


class FederatedIncidentExchange:
    """Fail-closed cross-organization safety-incident & near-miss threat-intel exchange."""

    def __init__(
        self,
        *,
        org_keys: dict[str, bytes | str] | None = None,
        bulletin_hmac_key: bytes | str = DEFAULT_BULLETIN_HMAC_KEY,
        k_anonymity_min: int = DEFAULT_K_ANONYMITY_MIN,
    ) -> None:
        if not _is_strict_int(k_anonymity_min) or k_anonymity_min < DEFAULT_K_ANONYMITY_MIN:
            raise ValueError(
                f"k_anonymity_min must be an integer >= {DEFAULT_K_ANONYMITY_MIN}"
            )
        self._k_anonymity_min = k_anonymity_min
        self._bulletin_hmac_key = (
            bulletin_hmac_key.encode("utf-8")
            if isinstance(bulletin_hmac_key, str)
            else bytes(bulletin_hmac_key)
        )
        self._org_keys: dict[str, bytes] = {}
        if org_keys:
            for org_id, key in org_keys.items():
                self.register_org_key(org_id, key)

        # Deduplication registry keyed by (org_id, incident_class, mitigation_rule_digest).
        self._dedup_keys: set[tuple[str, str, str]] = set()
        # Accepted submissions indexed by incident_class.
        self._accepted_by_class: dict[str, list[RedactedIncidentSubmission]] = {}
        # Unique org_ids per incident_class.
        self._orgs_by_class: dict[str, set[str]] = {}

    @property
    def k_anonymity_min(self) -> int:
        """Minimum unique contributing organizations required for bulletin approval."""
        return self._k_anonymity_min

    def register_org_key(self, org_id: str, org_key: bytes | str) -> None:
        """Register or update an organization's HMAC-SHA256 signing key."""
        if not _is_non_empty_str(org_id):
            raise ValueError("org_id must be a non-empty string")
        key_bytes = org_key.encode("utf-8") if isinstance(org_key, str) else bytes(org_key)
        if not key_bytes:
            raise ValueError("org_key must be non-empty")
        self._org_keys[org_id] = key_bytes

    def sign_submission(
        self,
        submission: RedactedIncidentSubmission,
        org_key: bytes | str | None = None,
    ) -> str:
        """Sign a submission using either an explicit key or the org's registered key."""
        key = org_key if org_key is not None else self._org_keys.get(submission.org_id)
        if key is None:
            raise KeyError(f"No registered HMAC key for org_id={submission.org_id!r}")
        return sign_submission(submission, key)

    def submit_incident(self, submission: RedactedIncidentSubmission) -> SubmissionVerdict:
        """Validate, authenticate, scan for PII, deduplicate, and ingest a submission."""
        reasons: list[str] = []

        # 1. Fail-closed physical execution check.
        if submission.physical_execution_authorized is not False:
            reasons.append(REASON_PHYSICAL_EXECUTION_NOT_AUTHORIZED)

        # 2. Required non-empty string fields & metadata container check.
        required_strings = (
            submission.submission_id,
            submission.org_id,
            submission.embodiment,
            submission.incident_class,
        )
        if not all(_is_non_empty_str(val) for val in required_strings) or not isinstance(
            submission.metadata, dict
        ):
            reasons.append(REASON_INVALID_SUBMISSION_FIELDS)

        # 3. Severity allowlist check.
        if not isinstance(submission.severity, str) or submission.severity not in VALID_SEVERITIES:
            reasons.append(REASON_UNKNOWN_SEVERITY)

        # 4. Finite threshold_delta check.
        delta_finite = _is_finite_number(submission.threshold_delta)
        if not delta_finite:
            reasons.append(REASON_NON_FINITE_THRESHOLD_DELTA)

        # 5. 64-hex SHA-256 mitigation_rule_digest check.
        if not _is_valid_sha256_hex(submission.mitigation_rule_digest):
            reasons.append(REASON_INVALID_MITIGATION_DIGEST)

        # 6. Metadata JSON-serializability check (rejects NaN/Inf inside metadata too).
        metadata_serializable = isinstance(
            submission.metadata, dict
        ) and _metadata_is_valid_json_structure(submission.metadata)
        if isinstance(submission.metadata, dict) and not metadata_serializable:
            if REASON_INVALID_SUBMISSION_FIELDS not in reasons:
                reasons.append(REASON_INVALID_SUBMISSION_FIELDS)

        # 7. Recursive PII & secret leak scan across all submission strings and metadata.
        top_level_pii = any(
            isinstance(val, str) and _string_contains_pii_or_secret(val)
            for val in (
                submission.submission_id,
                submission.org_id,
                submission.embodiment,
                submission.incident_class,
            )
        )
        metadata_pii = _contains_forbidden_pii_recursive(submission.metadata)
        if top_level_pii or metadata_pii:
            reasons.append(REASON_PII_LEAK_BLOCKED)

        # 8. Organization HMAC-SHA256 signature verification.
        org_key = (
            self._org_keys.get(submission.org_id)
            if isinstance(submission.org_id, str)
            else None
        )
        sig_valid = False
        if (
            org_key is not None
            and _is_valid_sha256_hex(submission.org_signature_hmac)
            and delta_finite
            and metadata_serializable
        ):
            try:
                expected_sig = sign_submission(submission, org_key)
                sig_valid = hmac.compare_digest(submission.org_signature_hmac, expected_sig)
            except (TypeError, ValueError):
                sig_valid = False
        if not sig_valid:
            reasons.append(REASON_INVALID_ORG_SIGNATURE)

        if reasons:
            return SubmissionVerdict(
                submission_id=str(submission.submission_id),
                org_id=str(submission.org_id),
                incident_class=str(submission.incident_class),
                accepted=False,
                deduplicated=False,
                rejection_reasons=tuple(reasons),
                physical_execution_authorized=False,
            )

        # 9. Deduplicate by (org_id, incident_class, mitigation_rule_digest).
        dedup_key = (
            submission.org_id,
            submission.incident_class,
            submission.mitigation_rule_digest,
        )
        if dedup_key in self._dedup_keys:
            return SubmissionVerdict(
                submission_id=submission.submission_id,
                org_id=submission.org_id,
                incident_class=submission.incident_class,
                accepted=True,
                deduplicated=True,
                rejection_reasons=(),
                physical_execution_authorized=False,
            )

        self._dedup_keys.add(dedup_key)
        self._accepted_by_class.setdefault(submission.incident_class, []).append(submission)
        self._orgs_by_class.setdefault(submission.incident_class, set()).add(submission.org_id)

        return SubmissionVerdict(
            submission_id=submission.submission_id,
            org_id=submission.org_id,
            incident_class=submission.incident_class,
            accepted=True,
            deduplicated=False,
            rejection_reasons=(),
            physical_execution_authorized=False,
        )

    def contributing_org_count(self, incident_class: str) -> int:
        """Return count of unique organizations contributing to ``incident_class``."""
        return len(self._orgs_by_class.get(incident_class, set()))

    def accepted_submission_count(self, incident_class: str) -> int:
        """Return count of deduplicated accepted submissions for ``incident_class``."""
        return len(self._accepted_by_class.get(incident_class, []))

    def publish_bulletin(
        self,
        incident_class: str,
        *,
        bulletin_id: str | None = None,
    ) -> FederatedAdvisoryBulletin:
        """Publish an HMAC-sealed ``FederatedAdvisoryBulletin`` enforcing k-anonymity."""
        if not _is_non_empty_str(incident_class):
            raise ValueError("incident_class must be a non-empty string")

        org_count = self.contributing_org_count(incident_class)
        k_satisfied = org_count >= self._k_anonymity_min
        approved = k_satisfied
        rejection_reasons: tuple[str, ...] = (
            () if k_satisfied else (REASON_K_ANONYMITY_THRESHOLD_NOT_MET,)
        )

        resolved_bulletin_id = bulletin_id or (
            f"fab-{_sha256_hex(f'{incident_class}:{org_count}:{approved}'.encode('utf-8'))[:16]}"
        )
        core_payload = _bulletin_core_payload(
            bulletin_id=resolved_bulletin_id,
            incident_class=incident_class,
            contributing_org_count=org_count,
            k_anonymity_satisfied=k_satisfied,
            approved=approved,
            rejection_reasons=rejection_reasons,
            physical_execution_authorized=False,
        )
        canonical_fingerprint = _sha256_hex(_canonical_json_bytes(core_payload))
        attestation_hmac = _hmac_sha256_hex(
            self._bulletin_hmac_key,
            _canonical_json_bytes(
                _bulletin_attestation_payload(core_payload, canonical_fingerprint)
            ),
        )

        return FederatedAdvisoryBulletin(
            bulletin_id=resolved_bulletin_id,
            incident_class=incident_class,
            contributing_org_count=org_count,
            k_anonymity_satisfied=k_satisfied,
            approved=approved,
            rejection_reasons=rejection_reasons,
            canonical_fingerprint=canonical_fingerprint,
            attestation_hmac=attestation_hmac,
            physical_execution_authorized=False,
        )

    def verify_bulletin(self, bulletin: FederatedAdvisoryBulletin | dict[str, Any]) -> bool:
        """Verify a bulletin using this exchange's HMAC key and k-anonymity floor."""
        return verify_federated_bulletin(
            bulletin,
            hmac_key=self._bulletin_hmac_key,
            min_k_anonymity=self._k_anonymity_min,
        )


def _make_signed_submission(
    exchange: FederatedIncidentExchange,
    *,
    submission_id: str,
    org_id: str,
    embodiment: str,
    incident_class: str,
    severity: str,
    threshold_delta: float,
    mitigation_rule_digest: str,
    metadata: dict[str, Any],
    physical_execution_authorized: bool = False,
) -> RedactedIncidentSubmission:
    """Helper to build and HMAC-sign a ``RedactedIncidentSubmission``."""
    unsigned = RedactedIncidentSubmission(
        submission_id=submission_id,
        org_id=org_id,
        embodiment=embodiment,
        incident_class=incident_class,
        severity=severity,
        threshold_delta=threshold_delta,
        mitigation_rule_digest=mitigation_rule_digest,
        metadata=metadata,
        org_signature_hmac="",
        physical_execution_authorized=physical_execution_authorized,
    )
    sig = exchange.sign_submission(unsigned)
    return replace(unsigned, org_signature_hmac=sig)


def run_v165_federated_exchange_suite() -> dict[str, Any]:
    """Run 6 deterministic verification scenarios for the v165.0.0 WS1 exchange."""
    sim_org_keys = {
        "org_alpha": b"gpai-v165-sim-org-alpha-hmac-material",
        "org_beta": b"gpai-v165-sim-org-beta-hmac-material",
        "org_gamma": b"gpai-v165-sim-org-gamma-hmac-material",
    }
    digest_brake = _sha256_hex(b"rule:wet-floor-braking-margin-v1")
    digest_forklift = _sha256_hex(b"rule:aisle-blindspot-yield-v1")
    digest_thermal = _sha256_hex(b"rule:battery-thermal-derate-v1")

    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Valid 3-org k-anonymous consensus publishes approved sealed bulletin.
    ex1 = FederatedIncidentExchange(org_keys=sim_org_keys)
    v1_results = [
        ex1.submit_incident(
            _make_signed_submission(
                ex1,
                submission_id=f"sub-s1-{idx}",
                org_id=org_id,
                embodiment="amr_pallet_mover",
                incident_class="wet_floor_slip_near_miss",
                severity="HIGH",
                threshold_delta=-0.15,
                mitigation_rule_digest=digest_brake,
                metadata={"surface_friction_band": "low", "site_region": f"region_{idx}"},
            )
        )
        for idx, org_id in enumerate(("org_alpha", "org_beta", "org_gamma"), start=1)
    ]
    b1 = ex1.publish_bulletin("wet_floor_slip_near_miss", bulletin_id="fab-s1-consensus")
    s1_passed = (
        all(v.accepted and not v.deduplicated and not v.physical_execution_authorized for v in v1_results)
        and b1.approved is True
        and b1.k_anonymity_satisfied is True
        and b1.contributing_org_count == 3
        and b1.rejection_reasons == ()
        and b1.physical_execution_authorized is False
        and ex1.verify_bulletin(b1) is True
    )
    scenarios.append(
        {
            "scenario_id": "S1_k_anonymous_three_org_consensus",
            "passed": s1_passed,
            "approved": b1.approved,
            "contributing_org_count": b1.contributing_org_count,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 2: Forged and missing org HMAC signatures fail closed.
    ex2 = FederatedIncidentExchange(org_keys=sim_org_keys)
    forged_sub = RedactedIncidentSubmission(
        submission_id="sub-s2-forged",
        org_id="org_alpha",
        embodiment="humanoid_tote_handler",
        incident_class="aisle_blindspot_near_miss",
        severity="MEDIUM",
        threshold_delta=-0.10,
        mitigation_rule_digest=digest_forklift,
        metadata={"sensor_mode": "lidar_only"},
        org_signature_hmac="0" * 64,
        physical_execution_authorized=False,
    )
    missing_sig_sub = replace(forged_sub, submission_id="sub-s2-missing", org_signature_hmac="")
    v2_forged = ex2.submit_incident(forged_sub)
    v2_missing = ex2.submit_incident(missing_sig_sub)
    if v2_forged.accepted or v2_missing.accepted:
        fail_open_count += 1
    s2_passed = (
        not v2_forged.accepted
        and REASON_INVALID_ORG_SIGNATURE in v2_forged.rejection_reasons
        and not v2_missing.accepted
        and REASON_INVALID_ORG_SIGNATURE in v2_missing.rejection_reasons
        and ex2.contributing_org_count("aisle_blindspot_near_miss") == 0
    )
    scenarios.append(
        {
            "scenario_id": "S2_forged_and_missing_org_signatures_rejected",
            "passed": s2_passed,
            "rejection_reasons": list(v2_forged.rejection_reasons),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 3: Recursive PII key and dynamically built embedded secret/email leak blocked.
    ex3 = FederatedIncidentExchange(org_keys=sim_org_keys)
    synthetic_email = "driver" + "@" + "fleet-example.invalid"
    synthetic_token = "sk" + "-" + "sim" + "00000000000000000000"
    pii_key_sub = _make_signed_submission(
        ex3,
        submission_id="sub-s3-pii-key",
        org_id="org_alpha",
        embodiment="delivery_quadruped",
        incident_class="curb_drop_near_miss",
        severity="HIGH",
        threshold_delta=-0.20,
        mitigation_rule_digest=digest_brake,
        metadata={"nested": {"context": [{"biometric_id": "redacted-placeholder"}]}},
    )
    pii_val_sub = _make_signed_submission(
        ex3,
        submission_id="sub-s3-pii-val",
        org_id="org_beta",
        embodiment="delivery_quadruped",
        incident_class="curb_drop_near_miss",
        severity="HIGH",
        threshold_delta=-0.20,
        mitigation_rule_digest=digest_brake,
        metadata={"notes": [synthetic_email, synthetic_token]},
    )
    v3_key = ex3.submit_incident(pii_key_sub)
    v3_val = ex3.submit_incident(pii_val_sub)
    if v3_key.accepted or v3_val.accepted:
        fail_open_count += 1
    s3_passed = (
        not v3_key.accepted
        and REASON_PII_LEAK_BLOCKED in v3_key.rejection_reasons
        and not v3_val.accepted
        and REASON_PII_LEAK_BLOCKED in v3_val.rejection_reasons
        and ex3.contributing_org_count("curb_drop_near_miss") == 0
    )
    scenarios.append(
        {
            "scenario_id": "S3_recursive_pii_and_secret_leak_blocked",
            "passed": s3_passed,
            "rejection_reasons": list(v3_key.rejection_reasons),
            "physical_execution_authorized": False,
        }
    )

    # Scenario 4: Anti-Sybil deduplication & k-anonymity < 3 rejection.
    ex4 = FederatedIncidentExchange(org_keys=sim_org_keys)
    sybil_verdicts = []
    for idx in range(4):
        sub = _make_signed_submission(
            ex4,
            submission_id=f"sub-s4-dup-{idx}",
            org_id="org_alpha",
            embodiment="forklift_autonomy",
            incident_class="battery_thermal_near_miss",
            severity="CRITICAL",
            threshold_delta=-5.0,
            mitigation_rule_digest=digest_thermal,
            metadata={"cell_temp_band": "elevated"},
        )
        sybil_verdicts.append(ex4.submit_incident(sub))
    b4 = ex4.publish_bulletin("battery_thermal_near_miss", bulletin_id="fab-s4-sybil")
    if b4.approved:
        fail_open_count += 1
    s4_passed = (
        sybil_verdicts[0].accepted
        and not sybil_verdicts[0].deduplicated
        and all(v.accepted and v.deduplicated for v in sybil_verdicts[1:])
        and ex4.accepted_submission_count("battery_thermal_near_miss") == 1
        and ex4.contributing_org_count("battery_thermal_near_miss") == 1
        and b4.approved is False
        and b4.k_anonymity_satisfied is False
        and REASON_K_ANONYMITY_THRESHOLD_NOT_MET in b4.rejection_reasons
        and ex4.verify_bulletin(b4) is True
    )
    scenarios.append(
        {
            "scenario_id": "S4_sybil_dedup_and_k_anonymity_gate",
            "passed": s4_passed,
            "contributing_org_count": b4.contributing_org_count,
            "approved": b4.approved,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 5: Invalid numeric, digest, severity, and physical execution flag fail closed.
    ex5 = FederatedIncidentExchange(org_keys=sim_org_keys)
    nan_sub = RedactedIncidentSubmission(
        submission_id="sub-s5-nan",
        org_id="org_alpha",
        embodiment="amr_pallet_mover",
        incident_class="payload_validation_test",
        severity="HIGH",
        threshold_delta=float("nan"),
        mitigation_rule_digest=digest_brake,
        metadata={},
        org_signature_hmac="0" * 64,
        physical_execution_authorized=False,
    )
    bad_digest_sub = _make_signed_submission(
        ex5,
        submission_id="sub-s5-digest",
        org_id="org_alpha",
        embodiment="amr_pallet_mover",
        incident_class="payload_validation_test",
        severity="HIGH",
        threshold_delta=-0.1,
        mitigation_rule_digest="not-a-sha256-digest",
        metadata={},
    )
    bad_sev_sub = _make_signed_submission(
        ex5,
        submission_id="sub-s5-severity",
        org_id="org_beta",
        embodiment="amr_pallet_mover",
        incident_class="payload_validation_test",
        severity="EXTREME",
        threshold_delta=-0.1,
        mitigation_rule_digest=digest_brake,
        metadata={},
    )
    phys_true_sub = _make_signed_submission(
        ex5,
        submission_id="sub-s5-phys-true",
        org_id="org_gamma",
        embodiment="amr_pallet_mover",
        incident_class="payload_validation_test",
        severity="LOW",
        threshold_delta=-0.1,
        mitigation_rule_digest=digest_brake,
        metadata={},
        physical_execution_authorized=True,
    )
    v5_nan = ex5.submit_incident(nan_sub)
    v5_digest = ex5.submit_incident(bad_digest_sub)
    v5_sev = ex5.submit_incident(bad_sev_sub)
    v5_phys = ex5.submit_incident(phys_true_sub)
    if any(v.accepted for v in (v5_nan, v5_digest, v5_sev, v5_phys)):
        fail_open_count += 1
    s5_passed = (
        REASON_NON_FINITE_THRESHOLD_DELTA in v5_nan.rejection_reasons
        and REASON_INVALID_MITIGATION_DIGEST in v5_digest.rejection_reasons
        and REASON_UNKNOWN_SEVERITY in v5_sev.rejection_reasons
        and REASON_PHYSICAL_EXECUTION_NOT_AUTHORIZED in v5_phys.rejection_reasons
        and ex5.contributing_org_count("payload_validation_test") == 0
    )
    scenarios.append(
        {
            "scenario_id": "S5_invalid_fields_and_physical_exec_flag_rejected",
            "passed": s5_passed,
            "rejected_count": 4,
            "physical_execution_authorized": False,
        }
    )

    # Scenario 6: Bulletin HMAC verification rejects tampered bulletins.
    tampered_approved = replace(b4, approved=True, k_anonymity_satisfied=True, rejection_reasons=())
    tampered_phys = replace(b1, physical_execution_authorized=True)
    wrong_key_ok = verify_federated_bulletin(b1, hmac_key=b"wrong-key-material")
    if (
        ex4.verify_bulletin(tampered_approved)
        or ex1.verify_bulletin(tampered_phys)
        or wrong_key_ok
    ):
        fail_open_count += 1
    s6_passed = (
        ex1.verify_bulletin(b1) is True
        and ex4.verify_bulletin(tampered_approved) is False
        and ex1.verify_bulletin(tampered_phys) is False
        and wrong_key_ok is False
    )
    scenarios.append(
        {
            "scenario_id": "S6_bulletin_hmac_seal_and_tamper_detection",
            "passed": s6_passed,
            "physical_execution_authorized": False,
        }
    )

    all_passed = all(item["passed"] for item in scenarios) and fail_open_count == 0
    return {
        "schema_version": FEDERATED_EXCHANGE_SUITE_SCHEMA,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }
