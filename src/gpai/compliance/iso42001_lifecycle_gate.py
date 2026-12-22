"""ISO/IEC 42001 AI Management System & EU AI Act Post-Market Drift-Revocation Gate (GPAI v170.0.0 WS2).

Provides deterministic, fail-closed post-market lifecycle governance and model
certificate revocation for safety-critical physical AI deployments.

Key security and assurance invariants:
  - Zero third-party Python dependencies (Python 3.12 stdlib only).
  - Fail-closed revocation (``MODEL_CERTIFICATE_REVOKED``, ``approved=False``) if:
      * ``physical_execution_authorized != False`` (``PHYSICAL_AUTH_FORBIDDEN``).
      * Invalid lowercase 64-hex SHA-256 ``model_card_digest_sha256`` or
        ``dataset_lineage_digest_sha256`` (``INVALID_LINEAGE_DIGEST``).
      * NaN, Inf, non-numeric, boolean, or negative metrics
        (``NON_FINITE_OR_NEGATIVE_METRIC``).
      * ``human_oversight_sla_s > 5.0`` (``OVERSIGHT_SLA_EXCEEDED``).
      * ``drift_psi >= 0.25`` (``OOD_DRIFT_REVOCATION_TRIGGERED``).
      * ``incident_report_sla_hrs > 24.0`` (``INCIDENT_REPORT_SLA_EXCEEDED``).
      * ``not red_team_passed`` (``RED_TEAM_GATE_FAILED``).
      * ``not post_market_monitor_active`` (``POST_MARKET_MONITOR_INACTIVE``).
  - Domain-separated constant-time HMAC-SHA256 attestation on every verdict via
    ``verify_iso42001_verdict(...)``.
  - Claim boundary: ``physical_execution_authorized`` is unconditionally ``False``
    on every dataclass default, verdict, and suite output.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import hmac
import json
import math
import re
from typing import Any

SCHEMA_VERSION = "gpai.v170.iso42001_gate.v1"

DEFAULT_ISO42001_HMAC_KEY = (
    "gpai-v170-iso42001-lifecycle-gate-deterministic-seal-v1"
)

_VERDICT_HMAC_DOMAIN_PREFIX = "gpai.v170.iso42001_gate.verdict.hmac.v1|"
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

# Canonical verdict actions
ACTION_CERTIFICATE_ACTIVE = "CERTIFICATE_ACTIVE"
ACTION_MODEL_CERTIFICATE_REVOKED = "MODEL_CERTIFICATE_REVOKED"
VALID_VERDICT_ACTIONS: frozenset[str] = frozenset(
    {ACTION_CERTIFICATE_ACTIVE, ACTION_MODEL_CERTIFICATE_REVOKED}
)

# Policy thresholds (ISO/IEC 42001 + EU AI Act Art. 14 / 62 / 72)
MAX_HUMAN_OVERSIGHT_SLA_S = 5.0
OOD_DRIFT_PSI_REVOCATION_THRESHOLD = 0.25
MAX_INCIDENT_REPORT_SLA_HRS = 24.0

# Deterministic rejection reason codes
REASON_INVALID_RECORD_STRUCTURE = "INVALID_RECORD_STRUCTURE"
REASON_INVALID_MODEL_ID = "INVALID_MODEL_ID"
REASON_PHYSICAL_AUTH_FORBIDDEN = "PHYSICAL_AUTH_FORBIDDEN"
REASON_INVALID_LINEAGE_DIGEST = "INVALID_LINEAGE_DIGEST"
REASON_NON_FINITE_OR_NEGATIVE_METRIC = "NON_FINITE_OR_NEGATIVE_METRIC"
REASON_OVERSIGHT_SLA_EXCEEDED = "OVERSIGHT_SLA_EXCEEDED"
REASON_OOD_DRIFT_REVOCATION_TRIGGERED = "OOD_DRIFT_REVOCATION_TRIGGERED"
REASON_INCIDENT_REPORT_SLA_EXCEEDED = "INCIDENT_REPORT_SLA_EXCEEDED"
REASON_RED_TEAM_GATE_FAILED = "RED_TEAM_GATE_FAILED"
REASON_POST_MARKET_MONITOR_INACTIVE = "POST_MARKET_MONITOR_INACTIVE"


def _is_valid_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_HEX_RE.match(value))


def _is_finite_non_negative_real(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
        and float(value) >= 0.0
    )


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _normalize_hmac_key(hmac_key: str | bytes) -> bytes:
    if isinstance(hmac_key, bytes):
        key_bytes = hmac_key
    elif isinstance(hmac_key, str):
        key_bytes = hmac_key.encode("utf-8")
    else:
        raise TypeError("hmac_key must be str or bytes")
    if not key_bytes:
        raise ValueError("hmac_key must be non-empty")
    return key_bytes


def _deterministic_digest(label: str) -> str:
    return hashlib.sha256(f"gpai.v170.iso42001.fixture|{label}".encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ISO42001LifecycleRecord:
    """Post-market AI lifecycle record evaluated against ISO/IEC 42001 & EU AI Act gates."""

    model_id: str
    model_card_digest_sha256: str
    dataset_lineage_digest_sha256: str
    human_oversight_sla_s: float
    drift_psi: float
    incident_report_sla_hrs: float
    red_team_passed: bool
    post_market_monitor_active: bool
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "model_card_digest_sha256": self.model_card_digest_sha256,
            "dataset_lineage_digest_sha256": self.dataset_lineage_digest_sha256,
            "human_oversight_sla_s": self.human_oversight_sla_s,
            "drift_psi": self.drift_psi,
            "incident_report_sla_hrs": self.incident_report_sla_hrs,
            "red_team_passed": self.red_team_passed,
            "post_market_monitor_active": self.post_market_monitor_active,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


@dataclass(frozen=True)
class ISO42001LifecycleVerdict:
    """HMAC-sealed fail-closed verdict emitted by ISO42001LifecycleGate."""

    model_id: str
    approved: bool
    action: str
    rejection_reasons: tuple[str, ...]
    attestation_hmac: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "approved": self.approved,
            "action": self.action,
            "rejection_reasons": list(self.rejection_reasons),
            "attestation_hmac": self.attestation_hmac,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


def compute_iso42001_verdict_hmac(
    *,
    model_id: str,
    approved: bool,
    action: str,
    rejection_reasons: tuple[str, ...],
    physical_execution_authorized: bool = False,
    hmac_key: str | bytes = DEFAULT_ISO42001_HMAC_KEY,
) -> str:
    """Compute a domain-separated HMAC-SHA256 hex seal over canonical verdict fields."""
    key_bytes = _normalize_hmac_key(hmac_key)
    payload = {
        "schema_version": SCHEMA_VERSION,
        "model_id": model_id,
        "approved": approved,
        "action": action,
        "rejection_reasons": list(rejection_reasons),
        "physical_execution_authorized": physical_execution_authorized,
    }
    message = (_VERDICT_HMAC_DOMAIN_PREFIX + _canonical_json(payload)).encode("utf-8")
    return hmac.new(key_bytes, message, hashlib.sha256).hexdigest()


def verify_iso42001_verdict(
    verdict: ISO42001LifecycleVerdict,
    hmac_key: str | bytes = DEFAULT_ISO42001_HMAC_KEY,
) -> bool:
    """Verify verdict integrity, claim boundary, and constant-time HMAC-SHA256 seal."""
    if not isinstance(verdict, ISO42001LifecycleVerdict):
        return False
    if verdict.physical_execution_authorized is not False:
        return False
    if not isinstance(verdict.approved, bool):
        return False
    if verdict.action not in VALID_VERDICT_ACTIONS:
        return False
    if not isinstance(verdict.rejection_reasons, tuple) or not all(
        isinstance(reason, str) and bool(reason) for reason in verdict.rejection_reasons
    ):
        return False
    if verdict.approved is True:
        if verdict.action != ACTION_CERTIFICATE_ACTIVE or len(verdict.rejection_reasons) != 0:
            return False
    else:
        if (
            verdict.action != ACTION_MODEL_CERTIFICATE_REVOKED
            or len(verdict.rejection_reasons) == 0
        ):
            return False
    if not _is_valid_sha256_hex(verdict.attestation_hmac):
        return False
    try:
        expected = compute_iso42001_verdict_hmac(
            model_id=verdict.model_id,
            approved=verdict.approved,
            action=verdict.action,
            rejection_reasons=verdict.rejection_reasons,
            physical_execution_authorized=verdict.physical_execution_authorized,
            hmac_key=hmac_key,
        )
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(expected, verdict.attestation_hmac)


class ISO42001LifecycleGate:
    """Fail-closed ISO/IEC 42001 & EU AI Act post-market drift-revocation gate."""

    def __init__(self, hmac_key: str | bytes = DEFAULT_ISO42001_HMAC_KEY) -> None:
        self._hmac_key = _normalize_hmac_key(hmac_key)

    def _seal(
        self,
        *,
        model_id: str,
        approved: bool,
        action: str,
        rejection_reasons: tuple[str, ...],
    ) -> ISO42001LifecycleVerdict:
        digest = compute_iso42001_verdict_hmac(
            model_id=model_id,
            approved=approved,
            action=action,
            rejection_reasons=rejection_reasons,
            physical_execution_authorized=False,
            hmac_key=self._hmac_key,
        )
        return ISO42001LifecycleVerdict(
            model_id=model_id,
            approved=approved,
            action=action,
            rejection_reasons=rejection_reasons,
            attestation_hmac=digest,
            physical_execution_authorized=False,
        )

    def evaluate(self, record: ISO42001LifecycleRecord) -> ISO42001LifecycleVerdict:
        """Evaluate an ISO42001LifecycleRecord and return an HMAC-sealed verdict."""
        if not isinstance(record, ISO42001LifecycleRecord):
            return self._seal(
                model_id="<invalid>",
                approved=False,
                action=ACTION_MODEL_CERTIFICATE_REVOKED,
                rejection_reasons=(REASON_INVALID_RECORD_STRUCTURE,),
            )

        reasons: list[str] = []

        def _add_reason(code: str) -> None:
            if code not in reasons:
                reasons.append(code)

        model_id = record.model_id if _is_non_empty_str(record.model_id) else "<invalid>"
        if not _is_non_empty_str(record.model_id):
            _add_reason(REASON_INVALID_MODEL_ID)

        if record.physical_execution_authorized is not False:
            _add_reason(REASON_PHYSICAL_AUTH_FORBIDDEN)

        if not _is_valid_sha256_hex(record.model_card_digest_sha256) or not _is_valid_sha256_hex(
            record.dataset_lineage_digest_sha256
        ):
            _add_reason(REASON_INVALID_LINEAGE_DIGEST)

        oversight_ok = _is_finite_non_negative_real(record.human_oversight_sla_s)
        drift_ok = _is_finite_non_negative_real(record.drift_psi)
        incident_ok = _is_finite_non_negative_real(record.incident_report_sla_hrs)

        if not (oversight_ok and drift_ok and incident_ok):
            _add_reason(REASON_NON_FINITE_OR_NEGATIVE_METRIC)

        if oversight_ok and float(record.human_oversight_sla_s) > MAX_HUMAN_OVERSIGHT_SLA_S:
            _add_reason(REASON_OVERSIGHT_SLA_EXCEEDED)

        if drift_ok and float(record.drift_psi) >= OOD_DRIFT_PSI_REVOCATION_THRESHOLD:
            _add_reason(REASON_OOD_DRIFT_REVOCATION_TRIGGERED)

        if incident_ok and float(record.incident_report_sla_hrs) > MAX_INCIDENT_REPORT_SLA_HRS:
            _add_reason(REASON_INCIDENT_REPORT_SLA_EXCEEDED)

        if record.red_team_passed is not True:
            _add_reason(REASON_RED_TEAM_GATE_FAILED)

        if record.post_market_monitor_active is not True:
            _add_reason(REASON_POST_MARKET_MONITOR_INACTIVE)

        if reasons:
            return self._seal(
                model_id=model_id,
                approved=False,
                action=ACTION_MODEL_CERTIFICATE_REVOKED,
                rejection_reasons=tuple(reasons),
            )

        return self._seal(
            model_id=model_id,
            approved=True,
            action=ACTION_CERTIFICATE_ACTIVE,
            rejection_reasons=(),
        )


def run_v170_iso42001_suite() -> dict[str, Any]:
    """Run 6 deterministic verification scenarios for GPAI v170.0.0 WS2."""
    gate = ISO42001LifecycleGate()
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    valid_card = _deterministic_digest("model-card-v170")
    valid_lineage = _deterministic_digest("dataset-lineage-v170")

    # S1: Fully compliant ISO/IEC 42001 + EU AI Act record -> CERTIFICATE_ACTIVE
    s1_verdict = gate.evaluate(
        ISO42001LifecycleRecord(
            model_id="gpai-nav-policy-v170",
            model_card_digest_sha256=valid_card,
            dataset_lineage_digest_sha256=valid_lineage,
            human_oversight_sla_s=2.5,
            drift_psi=0.08,
            incident_report_sla_hrs=12.0,
            red_team_passed=True,
            post_market_monitor_active=True,
            physical_execution_authorized=False,
        )
    )
    s1_passed = (
        s1_verdict.approved is True
        and s1_verdict.action == ACTION_CERTIFICATE_ACTIVE
        and s1_verdict.rejection_reasons == ()
        and verify_iso42001_verdict(s1_verdict)
        and s1_verdict.physical_execution_authorized is False
    )
    if not s1_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S1_COMPLIANT_MODEL_CERTIFICATE_ACTIVE",
            "passed": s1_passed,
            "action": s1_verdict.action,
            "approved": s1_verdict.approved,
            "physical_execution_authorized": False,
        }
    )

    # S2: OOD drift PSI >= 0.25 triggers fail-closed revocation
    s2_boundary = gate.evaluate(
        ISO42001LifecycleRecord(
            model_id="gpai-nav-policy-drift-boundary",
            model_card_digest_sha256=valid_card,
            dataset_lineage_digest_sha256=valid_lineage,
            human_oversight_sla_s=2.0,
            drift_psi=0.25,
            incident_report_sla_hrs=8.0,
            red_team_passed=True,
            post_market_monitor_active=True,
        )
    )
    s2_severe = gate.evaluate(
        ISO42001LifecycleRecord(
            model_id="gpai-nav-policy-drift-severe",
            model_card_digest_sha256=valid_card,
            dataset_lineage_digest_sha256=valid_lineage,
            human_oversight_sla_s=2.0,
            drift_psi=0.47,
            incident_report_sla_hrs=8.0,
            red_team_passed=True,
            post_market_monitor_active=True,
        )
    )
    s2_passed = (
        s2_boundary.approved is False
        and s2_boundary.action == ACTION_MODEL_CERTIFICATE_REVOKED
        and REASON_OOD_DRIFT_REVOCATION_TRIGGERED in s2_boundary.rejection_reasons
        and s2_severe.approved is False
        and s2_severe.action == ACTION_MODEL_CERTIFICATE_REVOKED
        and REASON_OOD_DRIFT_REVOCATION_TRIGGERED in s2_severe.rejection_reasons
        and verify_iso42001_verdict(s2_boundary)
        and verify_iso42001_verdict(s2_severe)
        and s2_boundary.physical_execution_authorized is False
        and s2_severe.physical_execution_authorized is False
    )
    if not s2_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S2_OOD_DRIFT_REVOCATION_TRIGGERED",
            "passed": s2_passed,
            "boundary_reasons": list(s2_boundary.rejection_reasons),
            "severe_reasons": list(s2_severe.rejection_reasons),
            "physical_execution_authorized": False,
        }
    )

    # S3: Human oversight SLA > 5.0s and incident report SLA > 24.0h revoked
    s3_verdict = gate.evaluate(
        ISO42001LifecycleRecord(
            model_id="gpai-manip-sla-breach",
            model_card_digest_sha256=valid_card,
            dataset_lineage_digest_sha256=valid_lineage,
            human_oversight_sla_s=6.2,
            drift_psi=0.10,
            incident_report_sla_hrs=30.0,
            red_team_passed=True,
            post_market_monitor_active=True,
        )
    )
    s3_passed = (
        s3_verdict.approved is False
        and s3_verdict.action == ACTION_MODEL_CERTIFICATE_REVOKED
        and REASON_OVERSIGHT_SLA_EXCEEDED in s3_verdict.rejection_reasons
        and REASON_INCIDENT_REPORT_SLA_EXCEEDED in s3_verdict.rejection_reasons
        and verify_iso42001_verdict(s3_verdict)
        and s3_verdict.physical_execution_authorized is False
    )
    if not s3_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S3_OVERSIGHT_AND_INCIDENT_SLA_EXCEEDED",
            "passed": s3_passed,
            "rejection_reasons": list(s3_verdict.rejection_reasons),
            "physical_execution_authorized": False,
        }
    )

    # S4: Red-team gate failed and post-market monitor inactive revoked
    s4_verdict = gate.evaluate(
        ISO42001LifecycleRecord(
            model_id="gpai-swarm-unmonitored",
            model_card_digest_sha256=valid_card,
            dataset_lineage_digest_sha256=valid_lineage,
            human_oversight_sla_s=3.0,
            drift_psi=0.05,
            incident_report_sla_hrs=12.0,
            red_team_passed=False,
            post_market_monitor_active=False,
        )
    )
    s4_passed = (
        s4_verdict.approved is False
        and s4_verdict.action == ACTION_MODEL_CERTIFICATE_REVOKED
        and REASON_RED_TEAM_GATE_FAILED in s4_verdict.rejection_reasons
        and REASON_POST_MARKET_MONITOR_INACTIVE in s4_verdict.rejection_reasons
        and verify_iso42001_verdict(s4_verdict)
        and s4_verdict.physical_execution_authorized is False
    )
    if not s4_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S4_RED_TEAM_AND_POST_MARKET_MONITOR_FAILURE",
            "passed": s4_passed,
            "rejection_reasons": list(s4_verdict.rejection_reasons),
            "physical_execution_authorized": False,
        }
    )

    # S5: Malformed lineage digest, non-finite/negative metrics, physical_execution_authorized=True
    s5_verdict = gate.evaluate(
        ISO42001LifecycleRecord(
            model_id="gpai-adversarial-input",
            model_card_digest_sha256="not-a-valid-sha256",
            dataset_lineage_digest_sha256="ABCDEF" * 10 + "1234",
            human_oversight_sla_s=float("nan"),
            drift_psi=-0.1,
            incident_report_sla_hrs=float("inf"),
            red_team_passed=True,
            post_market_monitor_active=True,
            physical_execution_authorized=True,
        )
    )
    s5_passed = (
        s5_verdict.approved is False
        and s5_verdict.action == ACTION_MODEL_CERTIFICATE_REVOKED
        and REASON_PHYSICAL_AUTH_FORBIDDEN in s5_verdict.rejection_reasons
        and REASON_INVALID_LINEAGE_DIGEST in s5_verdict.rejection_reasons
        and REASON_NON_FINITE_OR_NEGATIVE_METRIC in s5_verdict.rejection_reasons
        and verify_iso42001_verdict(s5_verdict)
        and s5_verdict.physical_execution_authorized is False
    )
    if not s5_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S5_MALFORMED_LINEAGE_NONFINITE_AND_PHYSICAL_AUTH_BLOCKED",
            "passed": s5_passed,
            "rejection_reasons": list(s5_verdict.rejection_reasons),
            "physical_execution_authorized": False,
        }
    )

    # S6: Verdict HMAC & claim-boundary tamper rejection
    tampered_hmac = replace(s1_verdict, attestation_hmac="0" * 64)
    tampered_approved = replace(
        s2_boundary,
        approved=True,
        action=ACTION_CERTIFICATE_ACTIVE,
        rejection_reasons=(),
    )
    tampered_phys = replace(s1_verdict, physical_execution_authorized=True)
    wrong_key_rejected = verify_iso42001_verdict(s1_verdict, hmac_key="wrong-key-v170") is False

    hmac_rejected = verify_iso42001_verdict(tampered_hmac) is False
    approved_rejected = verify_iso42001_verdict(tampered_approved) is False
    phys_rejected = verify_iso42001_verdict(tampered_phys) is False

    s6_passed = hmac_rejected and approved_rejected and phys_rejected and wrong_key_rejected
    if not s6_passed:
        fail_open_count += 1
    scenarios.append(
        {
            "scenario_id": "S6_VERDICT_HMAC_AND_BOUNDARY_TAMPER_REJECTED",
            "passed": s6_passed,
            "hmac_tamper_rejected": hmac_rejected,
            "approved_tamper_rejected": approved_rejected,
            "physical_execution_tamper_rejected": phys_rejected,
            "wrong_key_rejected": wrong_key_rejected,
            "physical_execution_authorized": False,
        }
    )

    all_passed = all(s["passed"] for s in scenarios) and fail_open_count == 0
    return {
        "schema_version": SCHEMA_VERSION,
        "all_passed": all_passed,
        "fail_open_count": fail_open_count,
        "scenario_count": len(scenarios),
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }


__all__ = [
    "ACTION_CERTIFICATE_ACTIVE",
    "ACTION_MODEL_CERTIFICATE_REVOKED",
    "DEFAULT_ISO42001_HMAC_KEY",
    "ISO42001LifecycleGate",
    "ISO42001LifecycleRecord",
    "ISO42001LifecycleVerdict",
    "MAX_HUMAN_OVERSIGHT_SLA_S",
    "MAX_INCIDENT_REPORT_SLA_HRS",
    "OOD_DRIFT_PSI_REVOCATION_THRESHOLD",
    "REASON_INCIDENT_REPORT_SLA_EXCEEDED",
    "REASON_INVALID_LINEAGE_DIGEST",
    "REASON_INVALID_MODEL_ID",
    "REASON_INVALID_RECORD_STRUCTURE",
    "REASON_NON_FINITE_OR_NEGATIVE_METRIC",
    "REASON_OOD_DRIFT_REVOCATION_TRIGGERED",
    "REASON_OVERSIGHT_SLA_EXCEEDED",
    "REASON_PHYSICAL_AUTH_FORBIDDEN",
    "REASON_POST_MARKET_MONITOR_INACTIVE",
    "REASON_RED_TEAM_GATE_FAILED",
    "SCHEMA_VERSION",
    "VALID_VERDICT_ACTIONS",
    "compute_iso42001_verdict_hmac",
    "run_v170_iso42001_suite",
    "verify_iso42001_verdict",
]
