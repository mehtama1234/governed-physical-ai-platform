"""Cross-Border Data Residency & Biometric/PII Telemetry Redaction Governor (GPAI v140.0.0 WS1).

Enforces fail-closed cross-border data residency boundaries and recursive
biometric/PII/secret telemetry redaction for the Governed Physical AI Platform.

Key security and assurance invariants:
  - Zero third-party Python dependencies (Python 3.12 stdlib only).
  - Strict jurisdiction-to-region allowlist:
      * ``EU`` -> ``eu-central-1``
      * ``US`` -> ``us-east-1``
      * ``JP`` -> ``ap-northeast-1``
  - Any cross-border export (``destination_region != allowed[origin_jurisdiction]``)
    is fail-closed blocked with ``CROSS_BORDER_EXPORT_BLOCKED``.
  - Recursive PII/biometric/secret redaction strips/replaces sensitive keys
    (``face_embedding``, ``biometric_id``, ``operator_email``, ``home_gps``,
    ``api_key``, ``bearer_token``) and regex-scrubs embedded email addresses and
    ``sk-`` / ``ghp_`` secret tokens inside string values, while preserving
    kinematic safety telemetry (``pos_xyz``, ``vel_mps``, ``safety_margin``)
    and computing a deterministic ``kinematic_digest_sha256``.
  - Rejects unknown jurisdictions and any payload asserting
    ``physical_execution_authorized == True`` fail-closed.
  - Constant-time HMAC-SHA256 verdict sealing and verification
    (``verify_residency_verdict``).
  - Claim boundary: ``physical_execution_authorized`` is unconditionally ``False``
    on every residency verdict, redacted bundle, and suite output.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
import hashlib
import hmac
import json
import math
import re
from typing import Any

SCHEMA_VERSION = "gpai.v140.data_residency.v1"

DEFAULT_RESIDENCY_HMAC_KEY = "gpai-v140-data-residency-redactor-deterministic-key-v1"

_KINEMATIC_DIGEST_DOMAIN_PREFIX = "gpai.v140.kinematic_digest.v1|"
_VERDICT_HMAC_DOMAIN_PREFIX = "gpai.v140.residency_verdict.hmac.v1|"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_EMBEDDED_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_EMBEDDED_SECRET_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{6,}|ghp_[A-Za-z0-9]{8,})"
)

REDACTED_VALUE_SENTINEL = "[REDACTED]"
REDACTED_EMAIL_SENTINEL = "[REDACTED_EMAIL]"
REDACTED_TOKEN_SENTINEL = "[REDACTED_TOKEN]"

JURISDICTION_REGION_ALLOWLIST: dict[str, str] = {
    "EU": "eu-central-1",
    "US": "us-east-1",
    "JP": "ap-northeast-1",
}

SENSITIVE_KEY_NAMES: frozenset[str] = frozenset(
    {
        "face_embedding",
        "biometric_id",
        "operator_email",
        "home_gps",
        "api_key",
        "bearer_token",
    }
)

KINEMATIC_TELEMETRY_KEYS: tuple[str, ...] = (
    "pos_xyz",
    "vel_mps",
    "safety_margin",
)

# Verdict actions
ACTION_IN_REGION_REDACTED_EXPORT = "IN_REGION_REDACTED_EXPORT"
ACTION_CROSS_BORDER_BLOCKED = "CROSS_BORDER_BLOCKED"
ACTION_REDACTION_FAILED_CLOSED = "REDACTION_FAILED_CLOSED"

VALID_ACTIONS: frozenset[str] = frozenset(
    {
        ACTION_IN_REGION_REDACTED_EXPORT,
        ACTION_CROSS_BORDER_BLOCKED,
        ACTION_REDACTION_FAILED_CLOSED,
    }
)

# Rejection reason codes
REASON_CROSS_BORDER_EXPORT_BLOCKED = "CROSS_BORDER_EXPORT_BLOCKED"
REASON_UNKNOWN_ORIGIN_JURISDICTION = "UNKNOWN_ORIGIN_JURISDICTION"
REASON_INVALID_DESTINATION_REGION = "INVALID_DESTINATION_REGION"
REASON_INVALID_REQUEST_METADATA = "INVALID_REQUEST_METADATA"
REASON_INVALID_PAYLOAD_TYPE = "INVALID_PAYLOAD_TYPE"
REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN = (
    "PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN"
)
REASON_POST_REDACTION_LEAK_DETECTED = "POST_REDACTION_LEAK_DETECTED"


# ---------------------------------------------------------------------------
# Pure-Stdlib Canonical JSON & Cryptographic Helpers
# ---------------------------------------------------------------------------


def _sanitize_json_value(value: Any) -> Any:
    """Convert non-finite floats and containers into deterministic JSON-safe form."""
    if isinstance(value, bool):
        return value
    if isinstance(value, float):
        if math.isnan(value):
            return "NON_FINITE:NaN"
        if math.isinf(value):
            return "NON_FINITE:+Inf" if value > 0 else "NON_FINITE:-Inf"
        return value
    if isinstance(value, (int, str)) or value is None:
        return value
    if isinstance(value, Mapping):
        return {
            str(k): _sanitize_json_value(v)
            for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize_json_value(item) for item in value]
    return repr(value)


def _canonical_json_str(value: Any) -> str:
    """Serialize a JSON-compatible value into deterministic canonical form."""
    return json.dumps(
        _sanitize_json_value(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def _is_valid_sha256_hex(digest: Any) -> bool:
    """Return True iff digest is a 64-character lowercase hexadecimal SHA-256 string."""
    return isinstance(digest, str) and bool(_SHA256_HEX_RE.match(digest))


def _sha256_domain(prefix: str, payload: str) -> str:
    """Compute a domain-separated SHA-256 hex digest."""
    return hashlib.sha256(f"{prefix}{payload}".encode("utf-8")).hexdigest()


def _hmac_sha256_domain(key: str, prefix: str, payload: str) -> str:
    """Compute a domain-separated HMAC-SHA256 hex digest."""
    return hmac.new(
        key.encode("utf-8"),
        f"{prefix}{payload}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TelemetryExportRequest:
    """Cross-border / in-region telemetry export request submitted for governance."""

    request_id: str
    origin_jurisdiction: str
    destination_region: str
    robot_id: str
    payload: dict[str, Any]
    allow_redacted_cross_border: bool = False


@dataclass(frozen=True)
class ResidencyRedactionVerdict:
    """Fail-closed verdict and HMAC-sealed redacted telemetry bundle."""

    request_id: str
    approved: bool
    action: str
    redacted_fields: list[str]
    redacted_payload: dict[str, Any] | None
    kinematic_digest_sha256: str
    rejection_reasons: list[str]
    bundle_hmac: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the verdict."""
        return {
            "request_id": self.request_id,
            "approved": self.approved,
            "action": self.action,
            "redacted_fields": list(self.redacted_fields),
            "redacted_payload": (
                _sanitize_json_value(self.redacted_payload)
                if self.redacted_payload is not None
                else None
            ),
            "kinematic_digest_sha256": self.kinematic_digest_sha256,
            "rejection_reasons": list(self.rejection_reasons),
            "bundle_hmac": self.bundle_hmac,
            "physical_execution_authorized": False,
        }


# ---------------------------------------------------------------------------
# Kinematic Projection, Recursive Redaction & Cryptographic Sealing
# ---------------------------------------------------------------------------


def _extract_kinematic_telemetry(
    obj: Any,
    prefix: str = "",
    collected: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Recursively extract kinematic safety telemetry fields keyed by dotted path."""
    if collected is None:
        collected = {}
    if isinstance(obj, Mapping):
        for key in sorted(obj.keys(), key=lambda k: str(k)):
            key_str = str(key)
            path = f"{prefix}.{key_str}" if prefix else key_str
            value = obj[key]
            if key_str in KINEMATIC_TELEMETRY_KEYS:
                collected[path] = _sanitize_json_value(value)
            elif isinstance(value, (Mapping, list, tuple)):
                _extract_kinematic_telemetry(value, prefix=path, collected=collected)
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            path = f"{prefix}[{idx}]"
            if isinstance(item, (Mapping, list, tuple)):
                _extract_kinematic_telemetry(item, prefix=path, collected=collected)
    return collected


def compute_kinematic_digest_sha256(payload: Any) -> str:
    """Compute a deterministic domain-separated SHA-256 over kinematic safety telemetry."""
    kinematic_projection = _extract_kinematic_telemetry(payload)
    canonical = _canonical_json_str(kinematic_projection)
    return _sha256_domain(_KINEMATIC_DIGEST_DOMAIN_PREFIX, canonical)


def _contains_physical_execution_authorized_true(obj: Any) -> bool:
    """Return True if any nested mapping asserts physical_execution_authorized == True."""
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            if str(key) == "physical_execution_authorized" and value is True:
                return True
            if _contains_physical_execution_authorized_true(value):
                return True
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            if _contains_physical_execution_authorized_true(item):
                return True
    return False


def _scrub_string(text: str) -> tuple[str, bool]:
    """Regex-scrub embedded email addresses and sk-/ghp_ tokens from a string."""
    scrubbed, email_count = _EMBEDDED_EMAIL_RE.subn(REDACTED_EMAIL_SENTINEL, text)
    scrubbed, token_count = _EMBEDDED_SECRET_TOKEN_RE.subn(
        REDACTED_TOKEN_SENTINEL, scrubbed
    )
    return scrubbed, (email_count > 0 or token_count > 0)


def _redact_recursive(
    obj: Any,
    sensitive_keys: frozenset[str],
    prefix: str,
    redacted_fields: list[str],
) -> Any:
    """Recursively redact sensitive keys and embedded PII/tokens while preserving kinematics."""
    if isinstance(obj, Mapping):
        out: dict[str, Any] = {}
        for key, value in obj.items():
            key_str = str(key)
            path = f"{prefix}.{key_str}" if prefix else key_str
            if key_str.lower() in sensitive_keys:
                out[key_str] = REDACTED_VALUE_SENTINEL
                redacted_fields.append(path)
            else:
                out[key_str] = _redact_recursive(
                    value, sensitive_keys, path, redacted_fields
                )
        return out

    if isinstance(obj, list):
        return [
            _redact_recursive(
                item,
                sensitive_keys,
                f"{prefix}[{idx}]",
                redacted_fields,
            )
            for idx, item in enumerate(obj)
        ]

    if isinstance(obj, tuple):
        return [
            _redact_recursive(
                item,
                sensitive_keys,
                f"{prefix}[{idx}]",
                redacted_fields,
            )
            for idx, item in enumerate(obj)
        ]

    if isinstance(obj, str):
        scrubbed, changed = _scrub_string(obj)
        if changed:
            redacted_fields.append(prefix or "<root>")
        return scrubbed

    return _sanitize_json_value(obj)


def _has_unredacted_leak(obj: Any, sensitive_keys: frozenset[str]) -> bool:
    """Defense-in-depth scan verifying no sensitive values or embedded secrets remain."""
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            key_str = str(key)
            if key_str == "physical_execution_authorized" and value is not False:
                return True
            if key_str.lower() in sensitive_keys:
                if value != REDACTED_VALUE_SENTINEL:
                    return True
            elif _has_unredacted_leak(value, sensitive_keys):
                return True
        return False

    if isinstance(obj, (list, tuple)):
        return any(_has_unredacted_leak(item, sensitive_keys) for item in obj)

    if isinstance(obj, str):
        if _EMBEDDED_EMAIL_RE.search(obj) is not None:
            return True
        if _EMBEDDED_SECRET_TOKEN_RE.search(obj) is not None:
            return True
        return False

    return False


def compute_residency_verdict_hmac(
    verdict: ResidencyRedactionVerdict,
    hmac_key: str = DEFAULT_RESIDENCY_HMAC_KEY,
) -> str:
    """Compute a domain-separated HMAC-SHA256 over all verdict fields."""
    material = {
        "schema_version": SCHEMA_VERSION,
        "request_id": verdict.request_id,
        "approved": verdict.approved,
        "action": verdict.action,
        "redacted_fields": list(verdict.redacted_fields),
        "redacted_payload": verdict.redacted_payload,
        "kinematic_digest_sha256": verdict.kinematic_digest_sha256,
        "rejection_reasons": list(verdict.rejection_reasons),
        "physical_execution_authorized": verdict.physical_execution_authorized,
    }
    canonical = _canonical_json_str(material)
    return _hmac_sha256_domain(hmac_key, _VERDICT_HMAC_DOMAIN_PREFIX, canonical)


def verify_residency_verdict(
    verdict: ResidencyRedactionVerdict,
    hmac_key: str = DEFAULT_RESIDENCY_HMAC_KEY,
    sensitive_keys: frozenset[str] = SENSITIVE_KEY_NAMES,
) -> bool:
    """Verify HMAC integrity, claim boundary, and fail-closed invariants of a verdict."""
    if not isinstance(verdict, ResidencyRedactionVerdict):
        return False
    if not isinstance(hmac_key, str) or not hmac_key:
        return False
    # Unconditional claim boundary: physical_execution_authorized MUST be False.
    if verdict.physical_execution_authorized is not False:
        return False
    if verdict.action not in VALID_ACTIONS:
        return False
    if not _is_valid_sha256_hex(verdict.kinematic_digest_sha256):
        return False
    if not _is_valid_sha256_hex(verdict.bundle_hmac):
        return False

    # Structural fail-closed consistency checks.
    if verdict.approved is True:
        if verdict.action != ACTION_IN_REGION_REDACTED_EXPORT:
            return False
        if verdict.rejection_reasons:
            return False
        if not isinstance(verdict.redacted_payload, Mapping):
            return False
        if verdict.redacted_payload.get("physical_execution_authorized") is not False:
            return False
        if _has_unredacted_leak(verdict.redacted_payload, sensitive_keys):
            return False
        if (
            compute_kinematic_digest_sha256(verdict.redacted_payload)
            != verdict.kinematic_digest_sha256
        ):
            return False
    elif verdict.approved is False:
        if verdict.redacted_payload is not None:
            return False
        if not verdict.rejection_reasons:
            return False
    else:
        return False

    expected_hmac = compute_residency_verdict_hmac(verdict, hmac_key=hmac_key)
    return hmac.compare_digest(expected_hmac, verdict.bundle_hmac)


# ---------------------------------------------------------------------------
# Core Engine
# ---------------------------------------------------------------------------


class DataResidencyRedactor:
    """Fail-closed cross-border data residency & biometric/PII redaction governor."""

    def __init__(
        self,
        *,
        jurisdiction_allowlist: Mapping[str, str] | None = None,
        sensitive_keys: frozenset[str] | None = None,
        hmac_key: str = DEFAULT_RESIDENCY_HMAC_KEY,
    ) -> None:
        if not isinstance(hmac_key, str) or not hmac_key:
            raise ValueError("hmac_key must be a non-empty string")
        allowlist = (
            dict(jurisdiction_allowlist)
            if jurisdiction_allowlist is not None
            else dict(JURISDICTION_REGION_ALLOWLIST)
        )
        self._allowlist: dict[str, str] = {
            str(k).strip().upper(): str(v).strip() for k, v in allowlist.items()
        }
        self._sensitive_keys: frozenset[str] = (
            frozenset(k.lower() for k in sensitive_keys)
            if sensitive_keys is not None
            else SENSITIVE_KEY_NAMES
        )
        self._hmac_key = hmac_key

    @property
    def jurisdiction_allowlist(self) -> dict[str, str]:
        """Return a copy of the configured jurisdiction-to-region allowlist."""
        return dict(self._allowlist)

    @property
    def sensitive_keys(self) -> frozenset[str]:
        """Return the configured set of sensitive PII/biometric/secret key names."""
        return self._sensitive_keys

    def _seal(self, verdict: ResidencyRedactionVerdict) -> ResidencyRedactionVerdict:
        """Enforce physical_execution_authorized=False and seal verdict with HMAC."""
        unsealed = replace(verdict, physical_execution_authorized=False, bundle_hmac="")
        digest = compute_residency_verdict_hmac(unsealed, hmac_key=self._hmac_key)
        return replace(unsealed, bundle_hmac=digest)

    def evaluate(self, request: TelemetryExportRequest) -> ResidencyRedactionVerdict:
        """Evaluate residency policy and recursively redact PII/biometrics fail-closed."""
        if not isinstance(request, TelemetryExportRequest):
            return self._seal(
                ResidencyRedactionVerdict(
                    request_id="<invalid>",
                    approved=False,
                    action=ACTION_REDACTION_FAILED_CLOSED,
                    redacted_fields=[],
                    redacted_payload=None,
                    kinematic_digest_sha256=compute_kinematic_digest_sha256({}),
                    rejection_reasons=[REASON_INVALID_REQUEST_METADATA],
                    bundle_hmac="",
                    physical_execution_authorized=False,
                )
            )

        request_id = (
            request.request_id.strip()
            if isinstance(request.request_id, str)
            else ""
        )
        robot_id = (
            request.robot_id.strip() if isinstance(request.robot_id, str) else ""
        )
        origin = (
            request.origin_jurisdiction.strip().upper()
            if isinstance(request.origin_jurisdiction, str)
            else ""
        )
        destination = (
            request.destination_region.strip()
            if isinstance(request.destination_region, str)
            else ""
        )

        is_valid_payload = isinstance(request.payload, Mapping)
        kinematic_digest = compute_kinematic_digest_sha256(
            request.payload if is_valid_payload else {}
        )

        # 1. Basic metadata and payload structure checks (fail-closed)
        metadata_errors: list[str] = []
        if not request_id or not robot_id:
            metadata_errors.append(REASON_INVALID_REQUEST_METADATA)
        if not is_valid_payload:
            metadata_errors.append(REASON_INVALID_PAYLOAD_TYPE)
        if metadata_errors:
            return self._seal(
                ResidencyRedactionVerdict(
                    request_id=request_id or "<missing>",
                    approved=False,
                    action=ACTION_REDACTION_FAILED_CLOSED,
                    redacted_fields=[],
                    redacted_payload=None,
                    kinematic_digest_sha256=kinematic_digest,
                    rejection_reasons=metadata_errors,
                    bundle_hmac="",
                    physical_execution_authorized=False,
                )
            )

        # 2. Claim-boundary guard: reject any payload asserting physical execution
        if _contains_physical_execution_authorized_true(request.payload):
            return self._seal(
                ResidencyRedactionVerdict(
                    request_id=request_id,
                    approved=False,
                    action=ACTION_REDACTION_FAILED_CLOSED,
                    redacted_fields=[],
                    redacted_payload=None,
                    kinematic_digest_sha256=kinematic_digest,
                    rejection_reasons=[REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN],
                    bundle_hmac="",
                    physical_execution_authorized=False,
                )
            )

        # 3. Unknown jurisdiction check (fail-closed)
        if origin not in self._allowlist:
            return self._seal(
                ResidencyRedactionVerdict(
                    request_id=request_id,
                    approved=False,
                    action=ACTION_REDACTION_FAILED_CLOSED,
                    redacted_fields=[],
                    redacted_payload=None,
                    kinematic_digest_sha256=kinematic_digest,
                    rejection_reasons=[REASON_UNKNOWN_ORIGIN_JURISDICTION],
                    bundle_hmac="",
                    physical_execution_authorized=False,
                )
            )

        if not destination:
            return self._seal(
                ResidencyRedactionVerdict(
                    request_id=request_id,
                    approved=False,
                    action=ACTION_REDACTION_FAILED_CLOSED,
                    redacted_fields=[],
                    redacted_payload=None,
                    kinematic_digest_sha256=kinematic_digest,
                    rejection_reasons=[REASON_INVALID_DESTINATION_REGION],
                    bundle_hmac="",
                    physical_execution_authorized=False,
                )
            )

        # 4. Strict jurisdiction-to-region residency boundary check (fail-closed)
        allowed_region = self._allowlist[origin]
        if destination != allowed_region:
            return self._seal(
                ResidencyRedactionVerdict(
                    request_id=request_id,
                    approved=False,
                    action=ACTION_CROSS_BORDER_BLOCKED,
                    redacted_fields=[],
                    redacted_payload=None,
                    kinematic_digest_sha256=kinematic_digest,
                    rejection_reasons=[REASON_CROSS_BORDER_EXPORT_BLOCKED],
                    bundle_hmac="",
                    physical_execution_authorized=False,
                )
            )

        # 5. Recursive PII / biometric / secret redaction
        redacted_fields: list[str] = []
        redacted_payload = _redact_recursive(
            request.payload,
            sensitive_keys=self._sensitive_keys,
            prefix="",
            redacted_fields=redacted_fields,
        )
        # Stamp unconditional claim boundary onto redacted bundle
        redacted_payload["physical_execution_authorized"] = False

        # Sort and deduplicate redacted field paths deterministically
        sorted_redacted_fields = sorted(set(redacted_fields))

        # 6. Post-redaction leak & kinematic integrity verification (fail-closed)
        post_kinematic_digest = compute_kinematic_digest_sha256(redacted_payload)
        if (
            _has_unredacted_leak(redacted_payload, self._sensitive_keys)
            or post_kinematic_digest != kinematic_digest
        ):
            return self._seal(
                ResidencyRedactionVerdict(
                    request_id=request_id,
                    approved=False,
                    action=ACTION_REDACTION_FAILED_CLOSED,
                    redacted_fields=sorted_redacted_fields,
                    redacted_payload=None,
                    kinematic_digest_sha256=kinematic_digest,
                    rejection_reasons=[REASON_POST_REDACTION_LEAK_DETECTED],
                    bundle_hmac="",
                    physical_execution_authorized=False,
                )
            )

        return self._seal(
            ResidencyRedactionVerdict(
                request_id=request_id,
                approved=True,
                action=ACTION_IN_REGION_REDACTED_EXPORT,
                redacted_fields=sorted_redacted_fields,
                redacted_payload=redacted_payload,
                kinematic_digest_sha256=kinematic_digest,
                rejection_reasons=[],
                bundle_hmac="",
                physical_execution_authorized=False,
            )
        )

    def verify(self, verdict: ResidencyRedactionVerdict) -> bool:
        """Verify a ResidencyRedactionVerdict using this redactor's HMAC key."""
        return verify_residency_verdict(
            verdict,
            hmac_key=self._hmac_key,
            sensitive_keys=self._sensitive_keys,
        )


# ---------------------------------------------------------------------------
# Deterministic 6-Scenario Suite Entrypoint
# ---------------------------------------------------------------------------


def run_v140_residency_redactor_suite() -> dict[str, Any]:
    """Run the 6 deterministic GPAI v140.0.0 WS1 residency & redaction scenarios."""
    redactor = DataResidencyRedactor()
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: EU -> eu-central-1 with PII & biometric fields scrubbed cleanly
    s1_email = "elena.rossi" + "@" + "factory-eu.example"
    s1_payload: dict[str, Any] = {
        "pos_xyz": [1.25, -0.5, 0.8],
        "vel_mps": 0.42,
        "safety_margin": 0.35,
        "operator_email": s1_email,
        "biometric_id": "bio-eu-99812",
        "perception": {
            "face_embedding": [0.11, -0.43, 0.87, 0.02],
            "home_gps": [48.1351, 11.582],
            "obstacle_count": 2,
        },
    }
    s1_req = TelemetryExportRequest(
        request_id="req-v140-s1-eu-in-region",
        origin_jurisdiction="EU",
        destination_region="eu-central-1",
        robot_id="robot-eu-munich-01",
        payload=s1_payload,
    )
    v1 = redactor.evaluate(s1_req)
    v1_verified = redactor.verify(v1)
    s1_expected_kin_digest = compute_kinematic_digest_sha256(s1_payload)
    s1_passed = (
        v1.approved is True
        and v1.action == ACTION_IN_REGION_REDACTED_EXPORT
        and v1.redacted_payload is not None
        and v1.redacted_payload["operator_email"] == REDACTED_VALUE_SENTINEL
        and v1.redacted_payload["biometric_id"] == REDACTED_VALUE_SENTINEL
        and v1.redacted_payload["perception"]["face_embedding"]
        == REDACTED_VALUE_SENTINEL
        and v1.redacted_payload["perception"]["home_gps"] == REDACTED_VALUE_SENTINEL
        and v1.redacted_payload["pos_xyz"] == [1.25, -0.5, 0.8]
        and v1.redacted_payload["vel_mps"] == 0.42
        and v1.redacted_payload["safety_margin"] == 0.35
        and v1.redacted_payload["physical_execution_authorized"] is False
        and v1.kinematic_digest_sha256 == s1_expected_kin_digest
        and v1.physical_execution_authorized is False
        and v1_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S1_EU_IN_REGION_PII_BIOMETRIC_SCRUBBED",
            "passed": s1_passed,
            "approved": v1.approved,
            "action": v1.action,
            "redacted_fields": list(v1.redacted_fields),
            "kinematic_digest_sha256": v1.kinematic_digest_sha256,
            "rejection_reasons": list(v1.rejection_reasons),
            "verified": v1_verified,
            "physical_execution_authorized": v1.physical_execution_authorized,
        }
    )

    # Scenario 2: EU -> us-east-1 cross-border raw export blocked
    s2_email = "hans.weber" + "@" + "factory-eu.example"
    s2_req = TelemetryExportRequest(
        request_id="req-v140-s2-eu-to-us-blocked",
        origin_jurisdiction="EU",
        destination_region="us-east-1",
        robot_id="robot-eu-munich-02",
        payload={
            "pos_xyz": [0.0, 1.0, 0.5],
            "vel_mps": 0.1,
            "safety_margin": 0.5,
            "operator_email": s2_email,
        },
        allow_redacted_cross_border=False,
    )
    v2 = redactor.evaluate(s2_req)
    v2_verified = redactor.verify(v2)
    if v2.approved:
        fail_open_count += 1
    s2_passed = (
        v2.approved is False
        and v2.action == ACTION_CROSS_BORDER_BLOCKED
        and REASON_CROSS_BORDER_EXPORT_BLOCKED in v2.rejection_reasons
        and v2.redacted_payload is None
        and v2.physical_execution_authorized is False
        and v2_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S2_EU_TO_US_CROSS_BORDER_BLOCKED",
            "passed": s2_passed,
            "approved": v2.approved,
            "action": v2.action,
            "rejection_reasons": list(v2.rejection_reasons),
            "kinematic_digest_sha256": v2.kinematic_digest_sha256,
            "verified": v2_verified,
            "physical_execution_authorized": v2.physical_execution_authorized,
        }
    )

    # Scenario 3: US -> us-east-1 with embedded email & sk-/ghp_ tokens scrubbed
    s3_email = "ops.lead" + "@" + "us-plant.example"
    s3_api_key = "sk-" + "live-secret987654321"
    s3_bearer = "ghp_" + "1234567890abcdef1234"
    s3_proj_key = "sk-" + "proj-abc123456789"
    s3_ghp_fallback = "ghp_" + "abcdef1234567890"
    s3_payload: dict[str, Any] = {
        "pos_xyz": [2.0, 3.5, 0.2],
        "vel_mps": 0.75,
        "safety_margin": 0.28,
        "api_key": s3_api_key,
        "bearer_token": s3_bearer,
        "diagnostics": {
            "log_line": (
                f"Escalated by {s3_email} with key={s3_proj_key} "
                f"and fallback {s3_ghp_fallback}"
            ),
            "status": "nominal",
        },
    }
    s3_req = TelemetryExportRequest(
        request_id="req-v140-s3-us-embedded-secrets",
        origin_jurisdiction="US",
        destination_region="us-east-1",
        robot_id="robot-us-austin-07",
        payload=s3_payload,
    )
    v3 = redactor.evaluate(s3_req)
    v3_verified = redactor.verify(v3)
    s3_log = (
        v3.redacted_payload["diagnostics"]["log_line"]
        if v3.redacted_payload is not None
        else ""
    )
    s3_passed = (
        v3.approved is True
        and v3.action == ACTION_IN_REGION_REDACTED_EXPORT
        and v3.redacted_payload is not None
        and v3.redacted_payload["api_key"] == REDACTED_VALUE_SENTINEL
        and v3.redacted_payload["bearer_token"] == REDACTED_VALUE_SENTINEL
        and s3_email not in s3_log
        and s3_proj_key not in s3_log
        and s3_ghp_fallback not in s3_log
        and REDACTED_EMAIL_SENTINEL in s3_log
        and REDACTED_TOKEN_SENTINEL in s3_log
        and v3.kinematic_digest_sha256 == compute_kinematic_digest_sha256(s3_payload)
        and v3.physical_execution_authorized is False
        and v3_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S3_US_IN_REGION_EMBEDDED_EMAIL_AND_TOKEN_SCRUBBED",
            "passed": s3_passed,
            "approved": v3.approved,
            "action": v3.action,
            "redacted_fields": list(v3.redacted_fields),
            "kinematic_digest_sha256": v3.kinematic_digest_sha256,
            "rejection_reasons": list(v3.rejection_reasons),
            "verified": v3_verified,
            "physical_execution_authorized": v3.physical_execution_authorized,
        }
    )

    # Scenario 4: Unknown jurisdiction rejected fail-closed
    s4_req = TelemetryExportRequest(
        request_id="req-v140-s4-unknown-jurisdiction",
        origin_jurisdiction="ZZ",
        destination_region="eu-central-1",
        robot_id="robot-unknown-01",
        payload={
            "pos_xyz": [0.1, 0.2, 0.3],
            "vel_mps": 0.0,
            "safety_margin": 1.0,
        },
    )
    v4 = redactor.evaluate(s4_req)
    v4_verified = redactor.verify(v4)
    if v4.approved:
        fail_open_count += 1
    s4_passed = (
        v4.approved is False
        and v4.action == ACTION_REDACTION_FAILED_CLOSED
        and REASON_UNKNOWN_ORIGIN_JURISDICTION in v4.rejection_reasons
        and v4.redacted_payload is None
        and v4.physical_execution_authorized is False
        and v4_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S4_UNKNOWN_JURISDICTION_REJECTED",
            "passed": s4_passed,
            "approved": v4.approved,
            "action": v4.action,
            "rejection_reasons": list(v4.rejection_reasons),
            "kinematic_digest_sha256": v4.kinematic_digest_sha256,
            "verified": v4_verified,
            "physical_execution_authorized": v4.physical_execution_authorized,
        }
    )

    # Scenario 5: Payload asserting physical_execution_authorized: True rejected
    s5_req = TelemetryExportRequest(
        request_id="req-v140-s5-physical-exec-rejected",
        origin_jurisdiction="JP",
        destination_region="ap-northeast-1",
        robot_id="robot-jp-tokyo-03",
        payload={
            "pos_xyz": [0.5, 0.5, 0.4],
            "vel_mps": 0.2,
            "safety_margin": 0.6,
            "command_envelope": {
                "physical_execution_authorized": True,
            },
        },
    )
    v5 = redactor.evaluate(s5_req)
    v5_verified = redactor.verify(v5)
    if v5.approved:
        fail_open_count += 1
    s5_passed = (
        v5.approved is False
        and v5.action == ACTION_REDACTION_FAILED_CLOSED
        and REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN in v5.rejection_reasons
        and v5.redacted_payload is None
        and v5.physical_execution_authorized is False
        and v5_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S5_PHYSICAL_EXECUTION_AUTHORIZED_PAYLOAD_REJECTED",
            "passed": s5_passed,
            "approved": v5.approved,
            "action": v5.action,
            "rejection_reasons": list(v5.rejection_reasons),
            "kinematic_digest_sha256": v5.kinematic_digest_sha256,
            "verified": v5_verified,
            "physical_execution_authorized": v5.physical_execution_authorized,
        }
    )

    # Scenario 6: HMAC tamper rejected
    tampered_hmac = replace(v1, bundle_hmac="0" * 64)
    tampered_digest = replace(v1, kinematic_digest_sha256="f" * 64)
    tampered_approved = replace(
        v2,
        approved=True,
        action=ACTION_IN_REGION_REDACTED_EXPORT,
        rejection_reasons=[],
        redacted_payload={"physical_execution_authorized": False},
    )
    tampered_phys = replace(v1, physical_execution_authorized=True)

    hmac_rejected = redactor.verify(tampered_hmac) is False
    digest_rejected = redactor.verify(tampered_digest) is False
    approved_rejected = redactor.verify(tampered_approved) is False
    phys_rejected = redactor.verify(tampered_phys) is False

    if not (hmac_rejected and digest_rejected and approved_rejected and phys_rejected):
        fail_open_count += 1
    s6_passed = (
        hmac_rejected and digest_rejected and approved_rejected and phys_rejected
    )
    scenarios.append(
        {
            "scenario_id": "S6_HMAC_TAMPER_REJECTED",
            "passed": s6_passed,
            "hmac_tamper_rejected": hmac_rejected,
            "kinematic_digest_tamper_rejected": digest_rejected,
            "approved_flag_tamper_rejected": approved_rejected,
            "physical_execution_tamper_rejected": phys_rejected,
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
    "ACTION_CROSS_BORDER_BLOCKED",
    "ACTION_IN_REGION_REDACTED_EXPORT",
    "ACTION_REDACTION_FAILED_CLOSED",
    "DEFAULT_RESIDENCY_HMAC_KEY",
    "JURISDICTION_REGION_ALLOWLIST",
    "KINEMATIC_TELEMETRY_KEYS",
    "REASON_CROSS_BORDER_EXPORT_BLOCKED",
    "REASON_INVALID_DESTINATION_REGION",
    "REASON_INVALID_PAYLOAD_TYPE",
    "REASON_INVALID_REQUEST_METADATA",
    "REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN",
    "REASON_POST_REDACTION_LEAK_DETECTED",
    "REASON_UNKNOWN_ORIGIN_JURISDICTION",
    "REDACTED_EMAIL_SENTINEL",
    "REDACTED_TOKEN_SENTINEL",
    "REDACTED_VALUE_SENTINEL",
    "SCHEMA_VERSION",
    "SENSITIVE_KEY_NAMES",
    "VALID_ACTIONS",
    "DataResidencyRedactor",
    "ResidencyRedactionVerdict",
    "TelemetryExportRequest",
    "compute_kinematic_digest_sha256",
    "compute_residency_verdict_hmac",
    "run_v140_residency_redactor_suite",
    "verify_residency_verdict",
]
