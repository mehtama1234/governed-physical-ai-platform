"""Global Multi-Jurisdiction Regulatory Harmonization & Cross-Standard Safety-Case Matrix (GPAI v150.0.0 WS2).

Compiles and cryptographically attests a cross-standard, multi-jurisdiction
regulatory compliance matrix across six harmonized physical-AI and functional-safety
standards:

  1. ``EU_AI_ACT_HIGH_RISK`` — EU AI Act (Regulation 2024/1689) High-Risk Systems
  2. ``ISO_10218_2025``      — Industrial Robot & Robot System Safety (2025 Edition)
  3. ``ISO_TS_15066``        — Collaborative Robots (Power & Force Limiting / HRC)
  4. ``IEC_61508_SIL3``      — Functional Safety of E/E/PE Safety-Related Systems (SIL 3)
  5. ``ISO_26262_ASIL_D``    — Road Vehicles / Mobile Autonomy Functional Safety (ASIL D)
  6. ``IEC_60079_ATEX``      — Explosive Atmospheres & Hazardous-Area Equipment (ATEX)

Key security and assurance invariants:
  - Zero third-party Python dependencies (Python 3.12 stdlib only).
  - Fail-closed compilation:
      * Any missing required standard -> blocked.
      * Any unknown or duplicate standard -> blocked.
      * Any missing required artifact key -> blocked.
      * Any artifact digest that is not a valid lowercase 64-hex SHA-256 string -> blocked.
      * Any claim or compilation call asserting ``physical_execution_authorized == True``
        (or any non-False value) -> blocked.
  - Per-standard coverage ratio (``1.0`` strictly required across all 6 standards
    for dossier approval), deterministic overall matrix SHA-256 digest, and
    domain-separated constant-time HMAC-SHA256 attestation.
  - Claim boundary: ``physical_execution_authorized`` is unconditionally ``False``
    on every compliance result, regulatory dossier, and suite output.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
import hashlib
import hmac
import json
import math
import re
from typing import Any

SCHEMA_VERSION = "gpai.v150.global_reg_matrix.v1"

DEFAULT_REGULATORY_MATRIX_HMAC_KEY = (
    "gpai-v150-global-regulatory-matrix-deterministic-key-v1"
)

_STANDARD_DIGEST_DOMAIN_PREFIX = "gpai.v150.global_reg_matrix.standard_result.sha256.v1|"
_MATRIX_DIGEST_DOMAIN_PREFIX = "gpai.v150.global_reg_matrix.dossier.sha256.v1|"
_ATTESTATION_HMAC_DOMAIN_PREFIX = "gpai.v150.global_reg_matrix.attestation.hmac.v1|"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

# Canonical standard identifiers
STANDARD_EU_AI_ACT_HIGH_RISK = "EU_AI_ACT_HIGH_RISK"
STANDARD_ISO_10218_2025 = "ISO_10218_2025"
STANDARD_ISO_TS_15066 = "ISO_TS_15066"
STANDARD_IEC_61508_SIL3 = "IEC_61508_SIL3"
STANDARD_ISO_26262_ASIL_D = "ISO_26262_ASIL_D"
STANDARD_IEC_60079_ATEX = "IEC_60079_ATEX"

STANDARD_IDS: tuple[str, ...] = (
    STANDARD_EU_AI_ACT_HIGH_RISK,
    STANDARD_ISO_10218_2025,
    STANDARD_ISO_TS_15066,
    STANDARD_IEC_61508_SIL3,
    STANDARD_ISO_26262_ASIL_D,
    STANDARD_IEC_60079_ATEX,
)

# Mandatory evidence artifact keys per standard (each value must be a 64-hex SHA-256 digest)
REGULATORY_STANDARD_REQUIREMENTS: dict[str, tuple[str, ...]] = {
    STANDARD_EU_AI_ACT_HIGH_RISK: (
        "residency_redaction_digest",
        "sbom_merkle_root",
        "blackbox_hash_chain",
        "safety_case_diff_digest",
    ),
    STANDARD_ISO_10218_2025: (
        "tactile_grasp_digest",
        "coop_load_digest",
        "building_interlock_digest",
    ),
    STANDARD_ISO_TS_15066: (
        "hrc_force_digest",
        "acoustic_shield_digest",
        "tactile_grasp_digest",
    ),
    STANDARD_IEC_61508_SIL3: (
        "fta_proof_digest",
        "fmeda_proof_digest",
        "rv_monitor_digest",
    ),
    STANDARD_ISO_26262_ASIL_D: (
        "fmeda_proof_digest",
        "fta_proof_digest",
        "go_envelope_digest",
    ),
    STANDARD_IEC_60079_ATEX: (
        "atex_shield_digest",
        "thermal_shield_digest",
        "go_envelope_digest",
    ),
}

STANDARD_METADATA: dict[str, dict[str, str]] = {
    STANDARD_EU_AI_ACT_HIGH_RISK: {
        "jurisdiction": "EU",
        "title": "EU AI Act High-Risk AI Systems",
        "safety_domain": "ai_governance_and_provenance",
    },
    STANDARD_ISO_10218_2025: {
        "jurisdiction": "GLOBAL_ISO",
        "title": "ISO 10218:2025 Industrial Robot Safety",
        "safety_domain": "industrial_robot_integration",
    },
    STANDARD_ISO_TS_15066: {
        "jurisdiction": "GLOBAL_ISO",
        "title": "ISO/TS 15066 Collaborative Robots",
        "safety_domain": "human_robot_collaboration",
    },
    STANDARD_IEC_61508_SIL3: {
        "jurisdiction": "GLOBAL_IEC",
        "title": "IEC 61508 Functional Safety SIL 3",
        "safety_domain": "functional_safety_verification",
    },
    STANDARD_ISO_26262_ASIL_D: {
        "jurisdiction": "GLOBAL_ISO",
        "title": "ISO 26262 Functional Safety ASIL D",
        "safety_domain": "mobile_autonomy_safety_envelope",
    },
    STANDARD_IEC_60079_ATEX: {
        "jurisdiction": "EU_IEC_EX",
        "title": "IEC 60079 / ATEX Explosive Atmospheres",
        "safety_domain": "hazmat_and_thermal_containment",
    },
}

# Dossier statuses
STATUS_HARMONIZED_APPROVED = "HARMONIZED_APPROVED"
STATUS_HARMONIZATION_BLOCKED = "HARMONIZATION_BLOCKED"

VALID_STATUSES: frozenset[str] = frozenset(
    {
        STATUS_HARMONIZED_APPROVED,
        STATUS_HARMONIZATION_BLOCKED,
    }
)

# Fail-closed rejection reason codes
REASON_MISSING_REQUIRED_STANDARD = "MISSING_REQUIRED_STANDARD"
REASON_UNKNOWN_STANDARD = "UNKNOWN_STANDARD"
REASON_DUPLICATE_STANDARD = "DUPLICATE_STANDARD"
REASON_MISSING_REQUIRED_ARTIFACT = "MISSING_REQUIRED_ARTIFACT"
REASON_INVALID_ARTIFACT_DIGEST = "INVALID_ARTIFACT_DIGEST"
REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN = (
    "PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN"
)
REASON_INVALID_CLAIM_STRUCTURE = "INVALID_CLAIM_STRUCTURE"
REASON_INVALID_DOSSIER_METADATA = "INVALID_DOSSIER_METADATA"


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


def _is_valid_sha256_hex(value: Any) -> bool:
    """Return True iff value is a strict lowercase 64-character SHA-256 hex digest."""
    return isinstance(value, str) and bool(_SHA256_HEX_RE.match(value))


def _is_nonempty_str(value: Any) -> bool:
    """Return True iff value is a non-empty, non-whitespace string."""
    return isinstance(value, str) and bool(value.strip())


def _domain_sha256(domain_prefix: str, payload: Any) -> str:
    """Compute a domain-separated SHA-256 hex digest over canonical JSON."""
    serialized = f"{domain_prefix}{_canonical_json_str(payload)}".encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def _domain_hmac_sha256(domain_prefix: str, payload: Any, hmac_key: str) -> str:
    """Compute a domain-separated HMAC-SHA256 hex digest over canonical JSON."""
    serialized = f"{domain_prefix}{_canonical_json_str(payload)}".encode("utf-8")
    return hmac.new(
        hmac_key.encode("utf-8"),
        serialized,
        hashlib.sha256,
    ).hexdigest()


def _dedupe_sorted(items: Sequence[str]) -> list[str]:
    """Return sorted unique strings."""
    return sorted(set(items))


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StandardEvidenceClaim:
    """Evidence claim for a single regulatory standard.

    ``artifacts`` maps each artifact key to a lowercase 64-hex SHA-256 digest.
    ``physical_execution_authorized`` defaults to ``False`` and is strictly
    forbidden from being ``True`` (any claim asserting ``True`` is rejected
    fail-closed by ``GlobalRegulatoryMatrixCompiler``).
    """

    standard_id: str
    artifacts: dict[str, str] = field(default_factory=dict)
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize claim to a deterministic dictionary."""
        sorted_artifacts = (
            {str(k): v for k, v in sorted(self.artifacts.items(), key=lambda kv: str(kv[0]))}
            if isinstance(self.artifacts, Mapping)
            else {}
        )
        return {
            "standard_id": self.standard_id,
            "artifacts": sorted_artifacts,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


@dataclass(frozen=True)
class StandardComplianceResult:
    """Evaluated compliance status for one regulatory standard."""

    standard_id: str
    compliant: bool
    required_artifacts: list[str]
    present_valid_artifacts: list[str]
    missing_artifacts: list[str]
    invalid_artifacts: list[str]
    coverage_ratio: float
    artifact_digests: dict[str, str]
    standard_digest_sha256: str
    rejection_reasons: list[str] = field(default_factory=list)
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize compliance result to a deterministic dictionary."""
        meta = STANDARD_METADATA.get(self.standard_id, {})
        return {
            "standard_id": self.standard_id,
            "jurisdiction": meta.get("jurisdiction", "UNKNOWN"),
            "title": meta.get("title", self.standard_id),
            "safety_domain": meta.get("safety_domain", "unspecified"),
            "compliant": self.compliant,
            "required_artifacts": list(self.required_artifacts),
            "present_valid_artifacts": list(self.present_valid_artifacts),
            "missing_artifacts": list(self.missing_artifacts),
            "invalid_artifacts": list(self.invalid_artifacts),
            "coverage_ratio": self.coverage_ratio,
            "artifact_digests": {
                k: self.artifact_digests[k] for k in sorted(self.artifact_digests)
            },
            "standard_digest_sha256": self.standard_digest_sha256,
            "rejection_reasons": list(self.rejection_reasons),
            "physical_execution_authorized": self.physical_execution_authorized,
        }


@dataclass(frozen=True)
class GlobalRegulatoryDossier:
    """Harmonized cross-standard regulatory dossier sealed with HMAC-SHA256."""

    schema_version: str
    dossier_id: str
    system_id: str
    release_version: str
    approved: bool
    status: str
    standard_count: int
    compliant_standard_count: int
    overall_coverage_ratio: float
    standard_results: dict[str, StandardComplianceResult]
    missing_standards: list[str]
    unknown_standards: list[str]
    duplicate_standards: list[str]
    rejection_reasons: list[str]
    matrix_digest_sha256: str
    attestation_hmac_sha256: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize dossier to a deterministic JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "dossier_id": self.dossier_id,
            "system_id": self.system_id,
            "release_version": self.release_version,
            "approved": self.approved,
            "status": self.status,
            "standard_count": self.standard_count,
            "compliant_standard_count": self.compliant_standard_count,
            "overall_coverage_ratio": self.overall_coverage_ratio,
            "standard_results": {
                std_id: self.standard_results[std_id].to_dict()
                for std_id in sorted(self.standard_results)
            },
            "missing_standards": list(self.missing_standards),
            "unknown_standards": list(self.unknown_standards),
            "duplicate_standards": list(self.duplicate_standards),
            "rejection_reasons": list(self.rejection_reasons),
            "matrix_digest_sha256": self.matrix_digest_sha256,
            "attestation_hmac_sha256": self.attestation_hmac_sha256,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


# ---------------------------------------------------------------------------
# Digest & Attestation Computations
# ---------------------------------------------------------------------------


def _standard_result_digest_payload(result: StandardComplianceResult) -> dict[str, Any]:
    """Build canonical payload for computing a standard compliance digest."""
    return {
        "standard_id": result.standard_id,
        "compliant": result.compliant,
        "required_artifacts": list(result.required_artifacts),
        "present_valid_artifacts": list(result.present_valid_artifacts),
        "missing_artifacts": list(result.missing_artifacts),
        "invalid_artifacts": list(result.invalid_artifacts),
        "coverage_ratio": result.coverage_ratio,
        "artifact_digests": {
            k: result.artifact_digests[k] for k in sorted(result.artifact_digests)
        },
        "rejection_reasons": list(result.rejection_reasons),
        "physical_execution_authorized": result.physical_execution_authorized,
    }


def compute_standard_result_digest(result: StandardComplianceResult) -> str:
    """Compute domain-separated SHA-256 digest for a StandardComplianceResult."""
    return _domain_sha256(
        _STANDARD_DIGEST_DOMAIN_PREFIX,
        _standard_result_digest_payload(result),
    )


def _dossier_matrix_digest_payload(dossier: GlobalRegulatoryDossier) -> dict[str, Any]:
    """Build canonical payload for computing the overall matrix SHA-256 digest."""
    return {
        "schema_version": dossier.schema_version,
        "dossier_id": dossier.dossier_id,
        "system_id": dossier.system_id,
        "release_version": dossier.release_version,
        "approved": dossier.approved,
        "status": dossier.status,
        "standard_count": dossier.standard_count,
        "compliant_standard_count": dossier.compliant_standard_count,
        "overall_coverage_ratio": dossier.overall_coverage_ratio,
        "standard_results": {
            std_id: _standard_result_digest_payload(dossier.standard_results[std_id])
            | {
                "standard_digest_sha256": dossier.standard_results[
                    std_id
                ].standard_digest_sha256
            }
            for std_id in sorted(dossier.standard_results)
        },
        "missing_standards": list(dossier.missing_standards),
        "unknown_standards": list(dossier.unknown_standards),
        "duplicate_standards": list(dossier.duplicate_standards),
        "rejection_reasons": list(dossier.rejection_reasons),
        "physical_execution_authorized": dossier.physical_execution_authorized,
    }


def compute_matrix_digest_sha256(dossier: GlobalRegulatoryDossier) -> str:
    """Compute deterministic domain-separated SHA-256 digest of the regulatory matrix."""
    return _domain_sha256(
        _MATRIX_DIGEST_DOMAIN_PREFIX,
        _dossier_matrix_digest_payload(dossier),
    )


def compute_dossier_attestation_hmac(
    dossier: GlobalRegulatoryDossier,
    hmac_key: str = DEFAULT_REGULATORY_MATRIX_HMAC_KEY,
) -> str:
    """Compute domain-separated HMAC-SHA256 attestation over a GlobalRegulatoryDossier."""
    payload = _dossier_matrix_digest_payload(dossier)
    payload["matrix_digest_sha256"] = dossier.matrix_digest_sha256
    return _domain_hmac_sha256(_ATTESTATION_HMAC_DOMAIN_PREFIX, payload, hmac_key)


# ---------------------------------------------------------------------------
# Compiler & Verifier
# ---------------------------------------------------------------------------


class GlobalRegulatoryMatrixCompiler:
    """Fail-closed compiler for multi-jurisdiction cross-standard safety-case matrices."""

    def __init__(
        self,
        hmac_key: str = DEFAULT_REGULATORY_MATRIX_HMAC_KEY,
    ) -> None:
        if not _is_nonempty_str(hmac_key):
            raise ValueError("hmac_key must be a non-empty string")
        self._hmac_key = hmac_key

    def _evaluate_standard(
        self,
        standard_id: str,
        claim: StandardEvidenceClaim | None,
    ) -> StandardComplianceResult:
        """Evaluate one known standard fail-closed."""
        required = list(REGULATORY_STANDARD_REQUIREMENTS[standard_id])
        rejection_reasons: list[str] = []

        if claim is None:
            rejection_reasons.append(REASON_MISSING_REQUIRED_STANDARD)
            preliminary = StandardComplianceResult(
                standard_id=standard_id,
                compliant=False,
                required_artifacts=required,
                present_valid_artifacts=[],
                missing_artifacts=list(required),
                invalid_artifacts=[],
                coverage_ratio=0.0,
                artifact_digests={},
                standard_digest_sha256="",
                rejection_reasons=_dedupe_sorted(rejection_reasons),
                physical_execution_authorized=False,
            )
            return replace(
                preliminary,
                standard_digest_sha256=compute_standard_result_digest(preliminary),
            )

        if claim.physical_execution_authorized is not False:
            rejection_reasons.append(REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN)

        artifacts_mapping = claim.artifacts
        if not isinstance(artifacts_mapping, Mapping):
            rejection_reasons.append(REASON_INVALID_CLAIM_STRUCTURE)
            preliminary = StandardComplianceResult(
                standard_id=standard_id,
                compliant=False,
                required_artifacts=required,
                present_valid_artifacts=[],
                missing_artifacts=list(required),
                invalid_artifacts=[],
                coverage_ratio=0.0,
                artifact_digests={},
                standard_digest_sha256="",
                rejection_reasons=_dedupe_sorted(rejection_reasons),
                physical_execution_authorized=False,
            )
            return replace(
                preliminary,
                standard_digest_sha256=compute_standard_result_digest(preliminary),
            )

        present_valid: list[str] = []
        missing: list[str] = []
        invalid: list[str] = []
        valid_digests: dict[str, str] = {}

        for artifact_key in required:
            if artifact_key not in artifacts_mapping:
                missing.append(artifact_key)
                rejection_reasons.append(REASON_MISSING_REQUIRED_ARTIFACT)
            else:
                raw_digest = artifacts_mapping[artifact_key]
                if _is_valid_sha256_hex(raw_digest):
                    present_valid.append(artifact_key)
                    valid_digests[artifact_key] = raw_digest
                else:
                    invalid.append(artifact_key)
                    rejection_reasons.append(REASON_INVALID_ARTIFACT_DIGEST)

        coverage_ratio = round(len(present_valid) / len(required), 6)
        deduped_reasons = _dedupe_sorted(rejection_reasons)
        compliant = (
            coverage_ratio == 1.0
            and not missing
            and not invalid
            and not deduped_reasons
        )

        preliminary = StandardComplianceResult(
            standard_id=standard_id,
            compliant=compliant,
            required_artifacts=required,
            present_valid_artifacts=present_valid,
            missing_artifacts=missing,
            invalid_artifacts=invalid,
            coverage_ratio=coverage_ratio,
            artifact_digests=valid_digests,
            standard_digest_sha256="",
            rejection_reasons=deduped_reasons,
            physical_execution_authorized=False,
        )
        return replace(
            preliminary,
            standard_digest_sha256=compute_standard_result_digest(preliminary),
        )

    def compile(
        self,
        claims: Sequence[StandardEvidenceClaim],
        *,
        dossier_id: str = "dossier-v150-global-reg-matrix",
        system_id: str = "gpai-fleet-v150",
        release_version: str = "v150.0.0",
        physical_execution_authorized: bool = False,
    ) -> GlobalRegulatoryDossier:
        """Compile claims into a fail-closed, HMAC-attested GlobalRegulatoryDossier."""
        global_reasons: list[str] = []

        if (
            not _is_nonempty_str(dossier_id)
            or not _is_nonempty_str(system_id)
            or not _is_nonempty_str(release_version)
        ):
            global_reasons.append(REASON_INVALID_DOSSIER_METADATA)

        if physical_execution_authorized is not False:
            global_reasons.append(REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN)

        known_claims: dict[str, StandardEvidenceClaim] = {}
        unknown_standards: list[str] = []
        duplicate_standards: list[str] = []

        if not isinstance(claims, Sequence) or isinstance(claims, (str, bytes)):
            global_reasons.append(REASON_INVALID_CLAIM_STRUCTURE)
            iterable_claims: Sequence[Any] = ()
        else:
            iterable_claims = claims

        for item in iterable_claims:
            if not isinstance(item, StandardEvidenceClaim):
                global_reasons.append(REASON_INVALID_CLAIM_STRUCTURE)
                continue

            if item.physical_execution_authorized is not False:
                global_reasons.append(REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN)

            std_id = item.standard_id
            if not _is_nonempty_str(std_id):
                global_reasons.append(REASON_INVALID_CLAIM_STRUCTURE)
                continue

            if std_id not in REGULATORY_STANDARD_REQUIREMENTS:
                unknown_standards.append(std_id)
                global_reasons.append(REASON_UNKNOWN_STANDARD)
                continue

            if std_id in known_claims:
                duplicate_standards.append(std_id)
                global_reasons.append(REASON_DUPLICATE_STANDARD)
                continue

            known_claims[std_id] = item

        standard_results: dict[str, StandardComplianceResult] = {}
        missing_standards: list[str] = []

        total_required = 0
        total_valid = 0

        for std_id in STANDARD_IDS:
            claim = known_claims.get(std_id)
            if claim is None:
                missing_standards.append(std_id)
            result = self._evaluate_standard(std_id, claim)
            standard_results[std_id] = result
            total_required += len(result.required_artifacts)
            total_valid += len(result.present_valid_artifacts)
            global_reasons.extend(result.rejection_reasons)

        compliant_standard_count = sum(
            1 for r in standard_results.values() if r.compliant
        )
        overall_coverage_ratio = (
            round(total_valid / total_required, 6) if total_required > 0 else 0.0
        )

        deduped_reasons = _dedupe_sorted(global_reasons)
        deduped_unknown = _dedupe_sorted(unknown_standards)
        deduped_duplicate = _dedupe_sorted(duplicate_standards)

        approved = (
            compliant_standard_count == len(STANDARD_IDS)
            and overall_coverage_ratio == 1.0
            and not missing_standards
            and not deduped_unknown
            and not deduped_duplicate
            and not deduped_reasons
        )
        status = (
            STATUS_HARMONIZED_APPROVED if approved else STATUS_HARMONIZATION_BLOCKED
        )

        preliminary = GlobalRegulatoryDossier(
            schema_version=SCHEMA_VERSION,
            dossier_id=dossier_id if isinstance(dossier_id, str) else "",
            system_id=system_id if isinstance(system_id, str) else "",
            release_version=release_version if isinstance(release_version, str) else "",
            approved=approved,
            status=status,
            standard_count=len(STANDARD_IDS),
            compliant_standard_count=compliant_standard_count,
            overall_coverage_ratio=overall_coverage_ratio,
            standard_results=standard_results,
            missing_standards=missing_standards,
            unknown_standards=deduped_unknown,
            duplicate_standards=deduped_duplicate,
            rejection_reasons=deduped_reasons,
            matrix_digest_sha256="",
            attestation_hmac_sha256="",
            physical_execution_authorized=False,
        )
        matrix_digest = compute_matrix_digest_sha256(preliminary)
        with_digest = replace(preliminary, matrix_digest_sha256=matrix_digest)
        attestation = compute_dossier_attestation_hmac(with_digest, self._hmac_key)
        return replace(with_digest, attestation_hmac_sha256=attestation)

    def verify(self, dossier: GlobalRegulatoryDossier) -> bool:
        """Verify a GlobalRegulatoryDossier using this compiler's HMAC key."""
        return verify_global_regulatory_dossier(dossier, hmac_key=self._hmac_key)


def verify_global_regulatory_dossier(
    dossier: GlobalRegulatoryDossier,
    hmac_key: str = DEFAULT_REGULATORY_MATRIX_HMAC_KEY,
) -> bool:
    """Verify structural integrity, fail-closed invariants, matrix digest, and HMAC.

    Returns ``True`` strictly if all invariants hold and the constant-time
    HMAC-SHA256 verification succeeds; otherwise returns ``False``.
    """
    if not isinstance(dossier, GlobalRegulatoryDossier):
        return False
    if not _is_nonempty_str(hmac_key):
        return False
    if dossier.schema_version != SCHEMA_VERSION:
        return False
    if dossier.physical_execution_authorized is not False:
        return False
    if dossier.status not in VALID_STATUSES:
        return False
    if not isinstance(dossier.approved, bool):
        return False
    if dossier.standard_count != len(STANDARD_IDS):
        return False
    if not isinstance(dossier.standard_results, Mapping):
        return False
    if set(dossier.standard_results.keys()) != set(STANDARD_IDS):
        return False
    if not isinstance(dossier.overall_coverage_ratio, (int, float)) or isinstance(
        dossier.overall_coverage_ratio, bool
    ):
        return False
    if not math.isfinite(dossier.overall_coverage_ratio) or not (
        0.0 <= dossier.overall_coverage_ratio <= 1.0
    ):
        return False

    compliant_count = 0
    total_required = 0
    total_valid = 0

    for std_id in STANDARD_IDS:
        result = dossier.standard_results.get(std_id)
        if not isinstance(result, StandardComplianceResult):
            return False
        if result.standard_id != std_id:
            return False
        if result.physical_execution_authorized is not False:
            return False
        if not isinstance(result.compliant, bool):
            return False

        expected_required = list(REGULATORY_STANDARD_REQUIREMENTS[std_id])
        if list(result.required_artifacts) != expected_required:
            return False

        if not isinstance(result.coverage_ratio, (int, float)) or isinstance(
            result.coverage_ratio, bool
        ):
            return False
        if not math.isfinite(result.coverage_ratio) or not (
            0.0 <= result.coverage_ratio <= 1.0
        ):
            return False

        expected_cov = round(
            len(result.present_valid_artifacts) / len(expected_required), 6
        )
        if result.coverage_ratio != expected_cov:
            return False

        if set(result.artifact_digests.keys()) != set(result.present_valid_artifacts):
            return False
        for digest_val in result.artifact_digests.values():
            if not _is_valid_sha256_hex(digest_val):
                return False

        if result.compliant:
            if (
                result.coverage_ratio != 1.0
                or result.missing_artifacts
                or result.invalid_artifacts
                or result.rejection_reasons
            ):
                return False
            compliant_count += 1
        else:
            if not result.rejection_reasons:
                return False

        if not _is_valid_sha256_hex(result.standard_digest_sha256):
            return False
        expected_std_digest = compute_standard_result_digest(result)
        if not hmac.compare_digest(result.standard_digest_sha256, expected_std_digest):
            return False

        total_required += len(expected_required)
        total_valid += len(result.present_valid_artifacts)

    if dossier.compliant_standard_count != compliant_count:
        return False

    expected_overall_cov = round(total_valid / total_required, 6)
    if dossier.overall_coverage_ratio != expected_overall_cov:
        return False

    if dossier.approved:
        if (
            dossier.status != STATUS_HARMONIZED_APPROVED
            or dossier.compliant_standard_count != len(STANDARD_IDS)
            or dossier.overall_coverage_ratio != 1.0
            or dossier.missing_standards
            or dossier.unknown_standards
            or dossier.duplicate_standards
            or dossier.rejection_reasons
        ):
            return False
    else:
        if (
            dossier.status != STATUS_HARMONIZATION_BLOCKED
            or not dossier.rejection_reasons
        ):
            return False

    if not _is_valid_sha256_hex(dossier.matrix_digest_sha256):
        return False
    expected_matrix_digest = compute_matrix_digest_sha256(dossier)
    if not hmac.compare_digest(dossier.matrix_digest_sha256, expected_matrix_digest):
        return False

    if not _is_valid_sha256_hex(dossier.attestation_hmac_sha256):
        return False
    expected_hmac = compute_dossier_attestation_hmac(dossier, hmac_key=hmac_key)
    if not hmac.compare_digest(dossier.attestation_hmac_sha256, expected_hmac):
        return False

    return True


# ---------------------------------------------------------------------------
# Deterministic v150.0.0 Verification Suite
# ---------------------------------------------------------------------------


def _deterministic_artifact_digest(label: str) -> str:
    """Generate a deterministic 64-hex SHA-256 digest for suite evidence fixtures."""
    return hashlib.sha256(
        f"gpai.v150.global_reg_matrix.fixture|{label}".encode("utf-8")
    ).hexdigest()


def _build_compliant_claims() -> list[StandardEvidenceClaim]:
    """Construct a complete, 100%-compliant set of claims for all 6 standards."""
    claims: list[StandardEvidenceClaim] = []
    for std_id in STANDARD_IDS:
        artifacts = {
            key: _deterministic_artifact_digest(f"{std_id}:{key}")
            for key in REGULATORY_STANDARD_REQUIREMENTS[std_id]
        }
        claims.append(
            StandardEvidenceClaim(
                standard_id=std_id,
                artifacts=artifacts,
                physical_execution_authorized=False,
            )
        )
    return claims


def run_v150_global_reg_matrix_suite() -> dict[str, Any]:
    """Run the 5 deterministic GPAI v150.0.0 WS2 regulatory matrix verification scenarios."""
    compiler = GlobalRegulatoryMatrixCompiler()
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: All 6 standards 100% compliant PASS
    s1_claims = _build_compliant_claims()
    d1 = compiler.compile(
        s1_claims,
        dossier_id="dossier-v150-s1-all-compliant",
        system_id="gpai-fleet-v150",
        release_version="v150.0.0",
    )
    d1_verified = compiler.verify(d1)
    s1_passed = (
        d1.approved is True
        and d1.status == STATUS_HARMONIZED_APPROVED
        and d1.standard_count == 6
        and d1.compliant_standard_count == 6
        and d1.overall_coverage_ratio == 1.0
        and all(r.coverage_ratio == 1.0 and r.compliant for r in d1.standard_results.values())
        and d1.physical_execution_authorized is False
        and d1_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S1_ALL_SIX_STANDARDS_COMPLIANT_PASS",
            "passed": s1_passed,
            "approved": d1.approved,
            "status": d1.status,
            "compliant_standard_count": d1.compliant_standard_count,
            "overall_coverage_ratio": d1.overall_coverage_ratio,
            "matrix_digest_sha256": d1.matrix_digest_sha256,
            "verified": d1_verified,
            "physical_execution_authorized": d1.physical_execution_authorized,
        }
    )

    # Scenario 2: Missing ATEX & EU AI Act artifacts blocked
    s2_claims: list[StandardEvidenceClaim] = []
    for claim in _build_compliant_claims():
        if claim.standard_id == STANDARD_EU_AI_ACT_HIGH_RISK:
            partial_eu = {
                k: v
                for k, v in claim.artifacts.items()
                if k not in {"sbom_merkle_root", "blackbox_hash_chain"}
            }
            s2_claims.append(
                StandardEvidenceClaim(
                    standard_id=claim.standard_id,
                    artifacts=partial_eu,
                    physical_execution_authorized=False,
                )
            )
        elif claim.standard_id == STANDARD_IEC_60079_ATEX:
            partial_atex = {
                k: v
                for k, v in claim.artifacts.items()
                if k != "atex_shield_digest"
            }
            s2_claims.append(
                StandardEvidenceClaim(
                    standard_id=claim.standard_id,
                    artifacts=partial_atex,
                    physical_execution_authorized=False,
                )
            )
        else:
            s2_claims.append(claim)

    d2 = compiler.compile(
        s2_claims,
        dossier_id="dossier-v150-s2-missing-atex-eu",
        system_id="gpai-fleet-v150",
        release_version="v150.0.0",
    )
    d2_verified = compiler.verify(d2)
    if d2.approved:
        fail_open_count += 1
    eu_res = d2.standard_results[STANDARD_EU_AI_ACT_HIGH_RISK]
    atex_res = d2.standard_results[STANDARD_IEC_60079_ATEX]
    s2_passed = (
        d2.approved is False
        and d2.status == STATUS_HARMONIZATION_BLOCKED
        and REASON_MISSING_REQUIRED_ARTIFACT in d2.rejection_reasons
        and eu_res.compliant is False
        and set(eu_res.missing_artifacts) == {"sbom_merkle_root", "blackbox_hash_chain"}
        and atex_res.compliant is False
        and atex_res.missing_artifacts == ["atex_shield_digest"]
        and d2.compliant_standard_count == 4
        and d2.overall_coverage_ratio < 1.0
        and d2.physical_execution_authorized is False
        and d2_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S2_MISSING_ATEX_AND_EU_AI_ACT_ARTIFACTS_BLOCKED",
            "passed": s2_passed,
            "approved": d2.approved,
            "status": d2.status,
            "compliant_standard_count": d2.compliant_standard_count,
            "overall_coverage_ratio": d2.overall_coverage_ratio,
            "rejection_reasons": list(d2.rejection_reasons),
            "verified": d2_verified,
            "physical_execution_authorized": d2.physical_execution_authorized,
        }
    )

    # Scenario 3: Invalid non-hex digest blocked
    s3_claims: list[StandardEvidenceClaim] = []
    for claim in _build_compliant_claims():
        if claim.standard_id == STANDARD_IEC_61508_SIL3:
            bad_artifacts = dict(claim.artifacts)
            bad_artifacts["fta_proof_digest"] = "not-a-valid-64-hex-sha256-digest!!"
            s3_claims.append(
                StandardEvidenceClaim(
                    standard_id=claim.standard_id,
                    artifacts=bad_artifacts,
                    physical_execution_authorized=False,
                )
            )
        else:
            s3_claims.append(claim)

    d3 = compiler.compile(
        s3_claims,
        dossier_id="dossier-v150-s3-invalid-digest",
        system_id="gpai-fleet-v150",
        release_version="v150.0.0",
    )
    d3_verified = compiler.verify(d3)
    if d3.approved:
        fail_open_count += 1
    sil3_res = d3.standard_results[STANDARD_IEC_61508_SIL3]
    s3_passed = (
        d3.approved is False
        and d3.status == STATUS_HARMONIZATION_BLOCKED
        and REASON_INVALID_ARTIFACT_DIGEST in d3.rejection_reasons
        and sil3_res.compliant is False
        and sil3_res.invalid_artifacts == ["fta_proof_digest"]
        and d3.physical_execution_authorized is False
        and d3_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S3_INVALID_NON_HEX_DIGEST_BLOCKED",
            "passed": s3_passed,
            "approved": d3.approved,
            "status": d3.status,
            "compliant_standard_count": d3.compliant_standard_count,
            "rejection_reasons": list(d3.rejection_reasons),
            "verified": d3_verified,
            "physical_execution_authorized": d3.physical_execution_authorized,
        }
    )

    # Scenario 4: physical_execution_authorized=True fail-closed blocked
    s4_claims = _build_compliant_claims()
    s4_claims[0] = replace(s4_claims[0], physical_execution_authorized=True)
    d4 = compiler.compile(
        s4_claims,
        dossier_id="dossier-v150-s4-physical-exec-blocked",
        system_id="gpai-fleet-v150",
        release_version="v150.0.0",
    )
    d4_verified = compiler.verify(d4)
    if d4.approved:
        fail_open_count += 1
    s4_passed = (
        d4.approved is False
        and d4.status == STATUS_HARMONIZATION_BLOCKED
        and REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN in d4.rejection_reasons
        and d4.physical_execution_authorized is False
        and all(
            r.physical_execution_authorized is False
            for r in d4.standard_results.values()
        )
        and d4_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S4_PHYSICAL_EXECUTION_AUTHORIZED_BLOCKED",
            "passed": s4_passed,
            "approved": d4.approved,
            "status": d4.status,
            "rejection_reasons": list(d4.rejection_reasons),
            "verified": d4_verified,
            "physical_execution_authorized": d4.physical_execution_authorized,
        }
    )

    # Scenario 5: HMAC tamper rejection
    tampered_hmac = replace(d1, attestation_hmac_sha256="0" * 64)
    tampered_matrix_digest = replace(d1, matrix_digest_sha256="f" * 64)
    tampered_approved = replace(
        d2,
        approved=True,
        status=STATUS_HARMONIZED_APPROVED,
        rejection_reasons=[],
    )
    tampered_phys = replace(d1, physical_execution_authorized=True)

    hmac_rejected = verify_global_regulatory_dossier(tampered_hmac) is False
    digest_rejected = verify_global_regulatory_dossier(tampered_matrix_digest) is False
    approved_rejected = verify_global_regulatory_dossier(tampered_approved) is False
    phys_rejected = verify_global_regulatory_dossier(tampered_phys) is False

    if not (hmac_rejected and digest_rejected and approved_rejected and phys_rejected):
        fail_open_count += 1
    s5_passed = (
        hmac_rejected and digest_rejected and approved_rejected and phys_rejected
    )
    scenarios.append(
        {
            "scenario_id": "S5_HMAC_TAMPER_REJECTED",
            "passed": s5_passed,
            "hmac_tamper_rejected": hmac_rejected,
            "matrix_digest_tamper_rejected": digest_rejected,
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
        "standard_count": len(STANDARD_IDS),
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }


__all__ = [
    "DEFAULT_REGULATORY_MATRIX_HMAC_KEY",
    "REASON_DUPLICATE_STANDARD",
    "REASON_INVALID_ARTIFACT_DIGEST",
    "REASON_INVALID_CLAIM_STRUCTURE",
    "REASON_INVALID_DOSSIER_METADATA",
    "REASON_MISSING_REQUIRED_ARTIFACT",
    "REASON_MISSING_REQUIRED_STANDARD",
    "REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN",
    "REASON_UNKNOWN_STANDARD",
    "REGULATORY_STANDARD_REQUIREMENTS",
    "SCHEMA_VERSION",
    "STANDARD_EU_AI_ACT_HIGH_RISK",
    "STANDARD_IDS",
    "STANDARD_IEC_60079_ATEX",
    "STANDARD_IEC_61508_SIL3",
    "STANDARD_ISO_10218_2025",
    "STANDARD_ISO_26262_ASIL_D",
    "STANDARD_ISO_TS_15066",
    "STANDARD_METADATA",
    "STATUS_HARMONIZATION_BLOCKED",
    "STATUS_HARMONIZED_APPROVED",
    "VALID_STATUSES",
    "GlobalRegulatoryDossier",
    "GlobalRegulatoryMatrixCompiler",
    "StandardComplianceResult",
    "StandardEvidenceClaim",
    "compute_dossier_attestation_hmac",
    "compute_matrix_digest_sha256",
    "compute_standard_result_digest",
    "run_v150_global_reg_matrix_suite",
    "verify_global_regulatory_dossier",
]
