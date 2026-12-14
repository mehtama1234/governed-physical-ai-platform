"""Sovereign Multi-Region Regulator Safety-Case & Export Compiler (GPAI v100.0.0 WS2).

Compiles Goal Structuring Notation (GSN) & Assurance 2.0 safety cases into
cryptographically sealed, fail-closed multi-jurisdiction regulator submission
packages spanning five global robotics and safety-critical AI frameworks:

  1. EU AI Act Annex IV
  2. ISO 10218-1:2025
  3. ISO 26262 ASIL-D
  4. IEC 61508 SIL-3
  5. DO-178C DAL-A

Key security and assurance invariants:
  - Zero third-party Python dependencies (Python 3.12 stdlib only).
  - Fail-closed completeness & defeater gate:
      * Every GSN claim MUST link to >= 1 verified GSNEvidence artifact carrying
        a valid 64-hex SHA-256 digest (``UNSUPPORTED_CLAIM`` otherwise).
      * Every GSN defeater MUST have ``mitigated == True`` and link to a valid
        verified ``mitigation_evidence_id`` (``UNMITIGATED_DEFEATER`` otherwise).
      * All 5 regulatory frameworks MUST have >= 1 claim and 100% satisfied
        coverage for ``submission_ready`` to be ``True``.
  - Deterministic domain-separated GSN Merkle root and HMAC-SHA256 signing
    (``verify_regulator_submission_package``).
  - Redacted regulator view (``generate_redacted_regulator_view``) strips
    internal proprietary notes and metadata while preserving verifiable SHA-256
    evidence digests, the canonical GSN Merkle root, and the HMAC signature.
  - Claim boundary: ``physical_execution_authorized`` is unconditionally ``False``
    on every safety case evaluation, regulator submission package, redacted view,
    and suite output.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
import hashlib
import hmac
import json
import re
from typing import Any

SCHEMA_VERSION = "gpai.v100.regulator_safety_case.v1"

DEFAULT_REGULATOR_HMAC_KEY = "gpai-v100-regulator-safety-case-deterministic-key-v1"

_EVIDENCE_LEAF_DOMAIN_PREFIX = "gpai.v100.gsn.evidence.leaf.v1|"
_CLAIM_LEAF_DOMAIN_PREFIX = "gpai.v100.gsn.claim.leaf.v1|"
_MERKLE_NODE_DOMAIN_PREFIX = "gpai.v100.gsn.merkle.node.v1|"
_MERKLE_EMPTY_DOMAIN_PREFIX = "gpai.v100.gsn.merkle.empty.v1|"
_PACKAGE_ID_DOMAIN_PREFIX = "gpai.v100.gsn.package.id.v1|"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

REGULATORY_FRAMEWORKS: tuple[str, ...] = (
    "EU AI Act Annex IV",
    "ISO 10218-1:2025",
    "ISO 26262 ASIL-D",
    "IEC 61508 SIL-3",
    "DO-178C DAL-A",
)

STANDARD_ARTIFACT_TYPES: frozenset[str] = frozenset(
    {
        "OIF_V2_BUNDLE",
        "SMT_LEAN4_PROOF",
        "TPM_PCR_QUOTE",
        "STL_MISSION_PROOF",
        "CONFORMAL_CALIBRATION",
    }
)

_FRAMEWORK_CLAUSE_PREFIXES: tuple[tuple[str, str], ...] = (
    ("eu-ai-act", "EU AI Act Annex IV"),
    ("eu ai act", "EU AI Act Annex IV"),
    ("iso-10218", "ISO 10218-1:2025"),
    ("iso 10218", "ISO 10218-1:2025"),
    ("iso-26262", "ISO 26262 ASIL-D"),
    ("iso 26262", "ISO 26262 ASIL-D"),
    ("iec-61508", "IEC 61508 SIL-3"),
    ("iec 61508", "IEC 61508 SIL-3"),
    ("do-178c", "DO-178C DAL-A"),
    ("do 178c", "DO-178C DAL-A"),
)


# ---------------------------------------------------------------------------
# Pure-Stdlib Canonical JSON & Cryptographic Helpers
# ---------------------------------------------------------------------------


def _canonical_json_str(value: Any) -> str:
    """Serialize a JSON-compatible value into deterministic canonical form."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def _canonical_json_bytes(value: Any) -> bytes:
    return _canonical_json_str(value).encode("utf-8")


def _sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _hmac_sha256_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def _is_valid_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_HEX_RE.match(value))


def _resolve_framework(jurisdiction_clause: str) -> str | None:
    """Map a jurisdiction clause identifier to one of the 5 canonical frameworks."""
    if not isinstance(jurisdiction_clause, str):
        return None
    normalized = jurisdiction_clause.strip().lower()
    if not normalized:
        return None
    for prefix, framework in _FRAMEWORK_CLAUSE_PREFIXES:
        if normalized.startswith(prefix):
            return framework
    return None


def _compute_merkle_root(leaf_hashes: list[str]) -> str:
    """Compute a deterministic domain-separated SHA-256 binary Merkle root."""
    if not leaf_hashes:
        return _sha256_hex(_MERKLE_EMPTY_DOMAIN_PREFIX)
    level = list(leaf_hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            combined = f"{_MERKLE_NODE_DOMAIN_PREFIX}{level[idx]}|{level[idx + 1]}"
            next_level.append(_sha256_hex(combined))
        level = next_level
    return level[0]


# ---------------------------------------------------------------------------
# GSN & Assurance 2.0 Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GSNEvidence:
    """Cryptographically pinned Assurance 2.0 evidence artifact."""

    evidence_id: str
    artifact_type: str
    sha256_digest: str
    verified: bool
    summary: str
    proprietary_notes: str = ""

    def public_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "artifact_type": self.artifact_type,
            "sha256_digest": self.sha256_digest,
            "verified": bool(self.verified),
            "summary": self.summary,
        }

    def to_dict(self, include_proprietary: bool = True) -> dict[str, Any]:
        payload = self.public_dict()
        if include_proprietary and self.proprietary_notes:
            payload["proprietary_notes"] = self.proprietary_notes
        return payload


@dataclass(frozen=True)
class GSNDefeater:
    """Assurance 2.0 defeater (counter-argument / hazard) attached to a claim."""

    defeater_id: str
    description: str
    mitigated: bool
    mitigation_evidence_id: str | None = None
    proprietary_notes: str = ""

    def public_dict(self) -> dict[str, Any]:
        return {
            "defeater_id": self.defeater_id,
            "description": self.description,
            "mitigated": bool(self.mitigated),
            "mitigation_evidence_id": self.mitigation_evidence_id,
        }

    def to_dict(self, include_proprietary: bool = True) -> dict[str, Any]:
        payload = self.public_dict()
        if include_proprietary and self.proprietary_notes:
            payload["proprietary_notes"] = self.proprietary_notes
        return payload


@dataclass(frozen=True)
class GSNClaim:
    """Goal Structuring Notation claim bound to a regulatory jurisdiction clause."""

    claim_id: str
    jurisdiction_clause: str
    statement: str
    strategy: str
    evidence_ids: list[str] = field(default_factory=list)
    defeaters: list[GSNDefeater] = field(default_factory=list)
    proprietary_notes: str = ""

    def public_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "jurisdiction_clause": self.jurisdiction_clause,
            "statement": self.statement,
            "strategy": self.strategy,
            "evidence_ids": list(self.evidence_ids),
            "defeaters": [d.public_dict() for d in self.defeaters],
        }

    def to_dict(self, include_proprietary: bool = True) -> dict[str, Any]:
        payload = self.public_dict()
        payload["defeaters"] = [
            d.to_dict(include_proprietary=include_proprietary) for d in self.defeaters
        ]
        if include_proprietary and self.proprietary_notes:
            payload["proprietary_notes"] = self.proprietary_notes
        return payload


@dataclass(frozen=True)
class GSNSafetyCase:
    """Complete GSN safety case for multi-jurisdiction regulator compilation."""

    case_id: str
    system_name: str
    fleet_id: str
    claims: list[GSNClaim]
    evidence: list[GSNEvidence]
    internal_notes: str = ""
    proprietary_metadata: dict[str, Any] = field(default_factory=dict)
    physical_execution_authorized: bool = False

    def to_dict(self, include_proprietary: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "case_id": self.case_id,
            "system_name": self.system_name,
            "fleet_id": self.fleet_id,
            "claims": [c.to_dict(include_proprietary=include_proprietary) for c in self.claims],
            "evidence": [e.to_dict(include_proprietary=include_proprietary) for e in self.evidence],
            "physical_execution_authorized": False,
        }
        if include_proprietary:
            payload["internal_notes"] = self.internal_notes
            payload["proprietary_metadata"] = dict(self.proprietary_metadata)
        return payload


@dataclass(frozen=True)
class ClaimEvaluationResult:
    """Deterministic fail-closed evaluation result for a single GSN claim."""

    claim_id: str
    framework: str
    jurisdiction_clause: str
    satisfied: bool
    verified_evidence_ids: list[str]
    unmitigated_defeater_ids: list[str]
    violations: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "framework": self.framework,
            "jurisdiction_clause": self.jurisdiction_clause,
            "satisfied": self.satisfied,
            "verified_evidence_ids": list(self.verified_evidence_ids),
            "unmitigated_defeater_ids": list(self.unmitigated_defeater_ids),
            "violations": list(self.violations),
        }


@dataclass(frozen=True)
class FrameworkComplianceSummary:
    """Per-framework compliance rollup across all claims mapped to a standard."""

    framework: str
    total_claims: int
    satisfied_claims: int
    compliance_pct: float
    status: str
    claim_ids: list[str]
    finding_codes: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "framework": self.framework,
            "total_claims": self.total_claims,
            "satisfied_claims": self.satisfied_claims,
            "compliance_pct": self.compliance_pct,
            "status": self.status,
            "claim_ids": list(self.claim_ids),
            "finding_codes": list(self.finding_codes),
        }


@dataclass(frozen=True)
class RegulatorSubmissionPackage:
    """Cryptographically sealed multi-jurisdiction regulator submission package."""

    schema_version: str
    package_id: str
    case_id: str
    system_name: str
    fleet_id: str
    submission_ready: bool
    overall_compliance_pct: float
    framework_compliance: dict[str, float]
    framework_summaries: list[FrameworkComplianceSummary]
    claim_evaluations: list[ClaimEvaluationResult]
    blocking_reasons: list[str]
    claims: list[dict[str, Any]]
    evidence: list[dict[str, Any]]
    internal_notes: str
    proprietary_metadata: dict[str, Any]
    redacted: bool
    gsn_merkle_root: str
    evidence_digests: dict[str, str]
    package_digest_sha256: str
    hmac_signature: str
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "package_id": self.package_id,
            "case_id": self.case_id,
            "system_name": self.system_name,
            "fleet_id": self.fleet_id,
            "submission_ready": self.submission_ready,
            "overall_compliance_pct": self.overall_compliance_pct,
            "framework_compliance": dict(self.framework_compliance),
            "framework_summaries": [s.to_dict() for s in self.framework_summaries],
            "claim_evaluations": [e.to_dict() for e in self.claim_evaluations],
            "blocking_reasons": list(self.blocking_reasons),
            "claims": [dict(c) for c in self.claims],
            "evidence": [dict(e) for e in self.evidence],
            "internal_notes": self.internal_notes,
            "proprietary_metadata": dict(self.proprietary_metadata),
            "redacted": self.redacted,
            "gsn_merkle_root": self.gsn_merkle_root,
            "evidence_digests": dict(self.evidence_digests),
            "package_digest_sha256": self.package_digest_sha256,
            "hmac_signature": self.hmac_signature,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


# ---------------------------------------------------------------------------
# Canonical GSN Merkle & Signing Payload Helpers
# ---------------------------------------------------------------------------


def _public_evidence_projection(evidence_item: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "evidence_id": str(evidence_item.get("evidence_id", "")),
        "artifact_type": str(evidence_item.get("artifact_type", "")),
        "sha256_digest": str(evidence_item.get("sha256_digest", "")),
        "verified": bool(evidence_item.get("verified", False)),
        "summary": str(evidence_item.get("summary", "")),
    }


def _public_defeater_projection(defeater_item: Mapping[str, Any]) -> dict[str, Any]:
    mit_id = defeater_item.get("mitigation_evidence_id")
    return {
        "defeater_id": str(defeater_item.get("defeater_id", "")),
        "description": str(defeater_item.get("description", "")),
        "mitigated": bool(defeater_item.get("mitigated", False)),
        "mitigation_evidence_id": None if mit_id is None else str(mit_id),
    }


def _public_claim_projection(claim_item: Mapping[str, Any]) -> dict[str, Any]:
    raw_defeaters = claim_item.get("defeaters", [])
    defeaters_list = (
        [_public_defeater_projection(d) for d in raw_defeaters]
        if isinstance(raw_defeaters, list)
        else []
    )
    raw_eids = claim_item.get("evidence_ids", [])
    eids_list = [str(e) for e in raw_eids] if isinstance(raw_eids, list) else []
    return {
        "claim_id": str(claim_item.get("claim_id", "")),
        "jurisdiction_clause": str(claim_item.get("jurisdiction_clause", "")),
        "statement": str(claim_item.get("statement", "")),
        "strategy": str(claim_item.get("strategy", "")),
        "evidence_ids": eids_list,
        "defeaters": defeaters_list,
    }


def compute_gsn_merkle_root(
    claims: list[Mapping[str, Any]],
    evidence: list[Mapping[str, Any]],
) -> str:
    """Compute canonical SHA-256 Merkle root over public GSN evidence and claims.

    Proprietary notes are intentionally excluded from leaf preimages so that
    ``generate_redacted_regulator_view`` strips internal engineering commentary
    while preserving the exact cryptographic GSN Merkle root.
    """
    evidence_projections = sorted(
        (_public_evidence_projection(e) for e in evidence),
        key=lambda item: (item["evidence_id"], item["sha256_digest"]),
    )
    claim_projections = sorted(
        (_public_claim_projection(c) for c in claims),
        key=lambda item: (item["claim_id"], item["jurisdiction_clause"]),
    )
    leaves: list[str] = []
    for ev in evidence_projections:
        leaves.append(_sha256_hex(_EVIDENCE_LEAF_DOMAIN_PREFIX + _canonical_json_str(ev)))
    for cl in claim_projections:
        leaves.append(_sha256_hex(_CLAIM_LEAF_DOMAIN_PREFIX + _canonical_json_str(cl)))
    return _compute_merkle_root(leaves)


def _build_signing_payload(package: RegulatorSubmissionPackage) -> dict[str, Any]:
    """Build the canonical regulator-verifiable payload covered by HMAC-SHA256.

    Covers all public GSN artifacts, evaluations, framework compliance metrics,
    Merkle root, evidence digests, and the ``physical_execution_authorized``
    boundary while excluding redactable proprietary fields so the signature
    remains verifiable on both full and redacted regulator views.
    """
    return {
        "schema_version": package.schema_version,
        "package_id": package.package_id,
        "case_id": package.case_id,
        "system_name": package.system_name,
        "fleet_id": package.fleet_id,
        "submission_ready": package.submission_ready,
        "overall_compliance_pct": package.overall_compliance_pct,
        "framework_compliance": dict(package.framework_compliance),
        "framework_summaries": [s.to_dict() for s in package.framework_summaries],
        "claim_evaluations": [e.to_dict() for e in package.claim_evaluations],
        "blocking_reasons": list(package.blocking_reasons),
        "claims": [_public_claim_projection(c) for c in package.claims],
        "evidence": [_public_evidence_projection(e) for e in package.evidence],
        "gsn_merkle_root": package.gsn_merkle_root,
        "evidence_digests": dict(package.evidence_digests),
        "physical_execution_authorized": package.physical_execution_authorized,
    }


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


# ---------------------------------------------------------------------------
# Multi-Jurisdiction Safety-Case Compiler
# ---------------------------------------------------------------------------


class RegulatorSafetyCaseCompiler:
    """Fail-closed GSN & Assurance 2.0 multi-jurisdiction regulator compiler."""

    def __init__(self, hmac_key: str | bytes = DEFAULT_REGULATOR_HMAC_KEY) -> None:
        if isinstance(hmac_key, str):
            key_bytes = hmac_key.encode("utf-8")
        elif isinstance(hmac_key, (bytes, bytearray)):
            key_bytes = bytes(hmac_key)
        else:
            raise TypeError("hmac_key must be str or bytes")
        if not key_bytes:
            raise ValueError("hmac_key must be non-empty")
        self._hmac_key = key_bytes

    def compile_safety_case(self, safety_case: GSNSafetyCase) -> RegulatorSubmissionPackage:
        """Evaluate a GSN safety case across all 5 regulatory frameworks and seal it."""
        blocking_reasons: list[str] = []

        # 1. Unconditional claim boundary check.
        if safety_case.physical_execution_authorized is not False:
            blocking_reasons.append("UNAUTHORIZED_PHYSICAL_ACTUATION_ASSERTED")

        # 2. Index and validate evidence artifacts.
        evidence_by_id: dict[str, GSNEvidence] = {}
        for ev in safety_case.evidence:
            if not ev.evidence_id or not ev.evidence_id.strip():
                blocking_reasons.append("INVALID_EVIDENCE_ID")
                continue
            if ev.evidence_id in evidence_by_id:
                blocking_reasons.append("DUPLICATE_EVIDENCE_ID")
                continue
            evidence_by_id[ev.evidence_id] = ev
            if not _is_valid_sha256_hex(ev.sha256_digest):
                blocking_reasons.append("INVALID_EVIDENCE_DIGEST")

        # 3. Evaluate every GSN claim fail-closed.
        seen_claim_ids: set[str] = set()
        claim_evaluations: list[ClaimEvaluationResult] = []
        claims_by_framework: dict[str, list[ClaimEvaluationResult]] = {
            fw: [] for fw in REGULATORY_FRAMEWORKS
        }

        for claim in safety_case.claims:
            violations: list[str] = []
            verified_eids: list[str] = []
            unmitigated_defeater_ids: list[str] = []

            if not claim.claim_id or not claim.claim_id.strip():
                violations.append("INVALID_CLAIM_ID")
            elif claim.claim_id in seen_claim_ids:
                violations.append("DUPLICATE_CLAIM_ID")
            else:
                seen_claim_ids.add(claim.claim_id)

            framework = _resolve_framework(claim.jurisdiction_clause)
            if framework is None:
                violations.append("UNKNOWN_JURISDICTION_CLAUSE")

            # Evidence completeness & verification gate.
            if not claim.evidence_ids:
                violations.append("UNSUPPORTED_CLAIM")
            else:
                for eid in claim.evidence_ids:
                    ev = evidence_by_id.get(eid)
                    if (
                        ev is None
                        or ev.verified is not True
                        or not _is_valid_sha256_hex(ev.sha256_digest)
                        or not ev.artifact_type.strip()
                        or not ev.summary.strip()
                    ):
                        violations.append("UNSUPPORTED_CLAIM")
                    else:
                        verified_eids.append(eid)

            # Assurance 2.0 defeater mitigation gate.
            for defeater in claim.defeaters:
                mit_id = defeater.mitigation_evidence_id
                mit_ev = evidence_by_id.get(mit_id) if isinstance(mit_id, str) and mit_id else None
                if (
                    defeater.mitigated is not True
                    or mit_ev is None
                    or mit_ev.verified is not True
                    or not _is_valid_sha256_hex(mit_ev.sha256_digest)
                ):
                    violations.append("UNMITIGATED_DEFEATER")
                    unmitigated_defeater_ids.append(defeater.defeater_id)

            deduped_violations = _dedupe_preserve_order(violations)
            satisfied = len(deduped_violations) == 0 and len(verified_eids) >= 1
            if not satisfied:
                blocking_reasons.extend(deduped_violations)

            eval_result = ClaimEvaluationResult(
                claim_id=claim.claim_id,
                framework=framework if framework is not None else "UNMAPPED",
                jurisdiction_clause=claim.jurisdiction_clause,
                satisfied=satisfied,
                verified_evidence_ids=verified_eids,
                unmitigated_defeater_ids=unmitigated_defeater_ids,
                violations=deduped_violations,
            )
            claim_evaluations.append(eval_result)
            if framework is not None:
                claims_by_framework[framework].append(eval_result)

        # 4. Compute per-framework compliance rollups across all 5 jurisdictions.
        framework_compliance: dict[str, float] = {}
        framework_summaries: list[FrameworkComplianceSummary] = []

        for fw in REGULATORY_FRAMEWORKS:
            fw_evals = claims_by_framework[fw]
            total = len(fw_evals)
            satisfied_count = sum(1 for item in fw_evals if item.satisfied)
            if total == 0:
                pct = 0.0
                status = "MISSING_COVERAGE"
                findings = ["MISSING_FRAMEWORK_COVERAGE"]
                blocking_reasons.append("MISSING_FRAMEWORK_COVERAGE")
            else:
                pct = round(100.0 * satisfied_count / total, 2)
                findings = _dedupe_preserve_order(
                    [v for item in fw_evals for v in item.violations]
                )
                status = "COMPLIANT" if satisfied_count == total else "NON_COMPLIANT"

            framework_compliance[fw] = pct
            framework_summaries.append(
                FrameworkComplianceSummary(
                    framework=fw,
                    total_claims=total,
                    satisfied_claims=satisfied_count,
                    compliance_pct=pct,
                    status=status,
                    claim_ids=[item.claim_id for item in fw_evals],
                    finding_codes=findings,
                )
            )

        overall_compliance_pct = round(
            sum(framework_compliance.values()) / len(REGULATORY_FRAMEWORKS),
            2,
        )
        deduped_blocking = _dedupe_preserve_order(blocking_reasons)
        submission_ready = (
            len(deduped_blocking) == 0
            and all(pct == 100.0 for pct in framework_compliance.values())
            and safety_case.physical_execution_authorized is False
        )

        # 5. Serialize GSN artifacts, compute Merkle root, and seal with HMAC-SHA256.
        claims_dicts = [c.to_dict(include_proprietary=True) for c in safety_case.claims]
        evidence_dicts = [e.to_dict(include_proprietary=True) for e in safety_case.evidence]
        evidence_digests = {
            e.evidence_id: e.sha256_digest
            for e in sorted(safety_case.evidence, key=lambda item: item.evidence_id)
        }
        gsn_merkle_root = compute_gsn_merkle_root(claims_dicts, evidence_dicts)
        package_id = (
            "regpkg-"
            + _sha256_hex(
                f"{_PACKAGE_ID_DOMAIN_PREFIX}{safety_case.case_id}|{safety_case.fleet_id}|{gsn_merkle_root}"
            )[:16]
        )

        unsigned_package = RegulatorSubmissionPackage(
            schema_version=SCHEMA_VERSION,
            package_id=package_id,
            case_id=safety_case.case_id,
            system_name=safety_case.system_name,
            fleet_id=safety_case.fleet_id,
            submission_ready=submission_ready,
            overall_compliance_pct=overall_compliance_pct,
            framework_compliance=framework_compliance,
            framework_summaries=framework_summaries,
            claim_evaluations=claim_evaluations,
            blocking_reasons=deduped_blocking,
            claims=claims_dicts,
            evidence=evidence_dicts,
            internal_notes=safety_case.internal_notes,
            proprietary_metadata=dict(safety_case.proprietary_metadata),
            redacted=False,
            gsn_merkle_root=gsn_merkle_root,
            evidence_digests=evidence_digests,
            package_digest_sha256="",
            hmac_signature="",
            physical_execution_authorized=False,
        )

        signing_bytes = _canonical_json_bytes(_build_signing_payload(unsigned_package))
        package_digest = _sha256_hex(signing_bytes)
        signature = _hmac_sha256_hex(self._hmac_key, signing_bytes)

        return replace(
            unsigned_package,
            package_digest_sha256=package_digest,
            hmac_signature=signature,
            physical_execution_authorized=False,
        )

    def verify_regulator_submission_package(
        self,
        package: RegulatorSubmissionPackage,
    ) -> bool:
        """Verify cryptographic integrity, Merkle root, and fail-closed invariants."""
        return verify_regulator_submission_package(package, hmac_key=self._hmac_key)

    def generate_redacted_regulator_view(
        self,
        package: RegulatorSubmissionPackage,
    ) -> RegulatorSubmissionPackage:
        """Strip proprietary internal notes while preserving Merkle root & digests."""
        return generate_redacted_regulator_view(package)


# ---------------------------------------------------------------------------
# Standalone Verification & Redaction Functions
# ---------------------------------------------------------------------------


def generate_redacted_regulator_view(
    package: RegulatorSubmissionPackage,
) -> RegulatorSubmissionPackage:
    """Produce a regulator-facing redacted view with zero proprietary notes.

    Preserves all verifiable SHA-256 evidence digests, the canonical GSN Merkle
    root, and the HMAC-SHA256 package signature, while unconditionally enforcing
    ``physical_execution_authorized=False``.
    """
    redacted_claims = [_public_claim_projection(c) for c in package.claims]
    redacted_evidence = [_public_evidence_projection(e) for e in package.evidence]
    return replace(
        package,
        claims=redacted_claims,
        evidence=redacted_evidence,
        internal_notes="",
        proprietary_metadata={},
        redacted=True,
        physical_execution_authorized=False,
    )


def verify_regulator_submission_package(
    package: RegulatorSubmissionPackage,
    hmac_key: str | bytes = DEFAULT_REGULATOR_HMAC_KEY,
) -> bool:
    """Verify HMAC-SHA256 signature, GSN Merkle root, digests, and safety invariants."""
    if not isinstance(package, RegulatorSubmissionPackage):
        return False
    if package.physical_execution_authorized is not False:
        return False
    if package.schema_version != SCHEMA_VERSION:
        return False
    if not (
        _is_valid_sha256_hex(package.gsn_merkle_root)
        and _is_valid_sha256_hex(package.package_digest_sha256)
        and _is_valid_sha256_hex(package.hmac_signature)
    ):
        return False

    # Enforce redaction hygiene if marked redacted.
    if package.redacted:
        if package.internal_notes or package.proprietary_metadata:
            return False
        for claim in package.claims:
            if "proprietary_notes" in claim:
                return False
            for defeater in claim.get("defeaters", []):
                if isinstance(defeater, Mapping) and "proprietary_notes" in defeater:
                    return False
        for ev in package.evidence:
            if "proprietary_notes" in ev:
                return False

    # Enforce fail-closed consistency between submission_ready and evaluations.
    if package.submission_ready:
        if package.blocking_reasons:
            return False
        if set(package.framework_compliance.keys()) != set(REGULATORY_FRAMEWORKS):
            return False
        if any(pct != 100.0 for pct in package.framework_compliance.values()):
            return False

    # Verify evidence_digests map matches evidence artifacts verbatim.
    expected_digests = {
        str(e.get("evidence_id", "")): str(e.get("sha256_digest", ""))
        for e in package.evidence
    }
    if expected_digests != package.evidence_digests:
        return False

    # Recompute canonical GSN Merkle root.
    recomputed_merkle_root = compute_gsn_merkle_root(package.claims, package.evidence)
    if not hmac.compare_digest(recomputed_merkle_root, package.gsn_merkle_root):
        return False

    # Recompute package digest and HMAC-SHA256 signature.
    key_bytes = hmac_key.encode("utf-8") if isinstance(hmac_key, str) else bytes(hmac_key)
    if not key_bytes:
        return False
    signing_bytes = _canonical_json_bytes(_build_signing_payload(package))
    recomputed_digest = _sha256_hex(signing_bytes)
    if not hmac.compare_digest(recomputed_digest, package.package_digest_sha256):
        return False
    recomputed_hmac = _hmac_sha256_hex(key_bytes, signing_bytes)
    return hmac.compare_digest(recomputed_hmac, package.hmac_signature)


# ---------------------------------------------------------------------------
# Deterministic Reference Safety Case & v100.0.0 Suite Entrypoint
# ---------------------------------------------------------------------------


def build_reference_governed_fleet_safety_case(
    *,
    case_id: str = "gsn-v100-sovereign-fleet-001",
    fleet_id: str = "fleet-sovereign-eu-us-01",
) -> GSNSafetyCase:
    """Build a complete, deterministic 5-jurisdiction GSN safety case."""
    evidence = [
        GSNEvidence(
            evidence_id="EV-OIF-001",
            artifact_type="OIF_V2_BUNDLE",
            sha256_digest=_sha256_hex("gpai.v100.ev.oif_v2_bundle.eu_ai_act"),
            verified=True,
            summary="Signed OIF-v2 technical documentation and audit ledger for EU AI Act Annex IV.",
            proprietary_notes="PROPRIETARY_INTERNAL_CALIBRATION_WEIGHTS_ALPHA_991",
        ),
        GSNEvidence(
            evidence_id="EV-SMT-002",
            artifact_type="SMT_LEAN4_PROOF",
            sha256_digest=_sha256_hex("gpai.v100.ev.smt_lean4_proof.iso_10218"),
            verified=True,
            summary="Lean 4 + Z3 barrier-certificate proof of ISO 10218-1:2025 speed/separation limits.",
            proprietary_notes="PROPRIETARY_SOLVER_HEURISTIC_SEED_4421",
        ),
        GSNEvidence(
            evidence_id="EV-TPM-003",
            artifact_type="TPM_PCR_QUOTE",
            sha256_digest=_sha256_hex("gpai.v100.ev.tpm_pcr_quote.iso_26262"),
            verified=True,
            summary="Measured boot TPM 2.0 PCR quote attesting ASIL-D safety enclave firmware.",
            proprietary_notes="PROPRIETARY_FACTORY_HSM_RACK_ID_77B",
        ),
        GSNEvidence(
            evidence_id="EV-STL-004",
            artifact_type="STL_MISSION_PROOF",
            sha256_digest=_sha256_hex("gpai.v100.ev.stl_mission_proof.iec_61508"),
            verified=True,
            summary="Signal Temporal Logic robustness proof for IEC 61508 SIL-3 safe-stop envelope.",
            proprietary_notes="PROPRIETARY_PLANT_MODEL_GAIN_MATRIX_M8",
        ),
        GSNEvidence(
            evidence_id="EV-CONF-005",
            artifact_type="CONFORMAL_CALIBRATION",
            sha256_digest=_sha256_hex("gpai.v100.ev.conformal_calibration.do_178c"),
            verified=True,
            summary="Finite-sample conformal safety calibration bound for DO-178C DAL-A verification.",
            proprietary_notes="PROPRIETARY_CUSTOMER_SITE_TELEMETRY_BUCKET_Z9",
        ),
        GSNEvidence(
            evidence_id="EV-MIT-006",
            artifact_type="OIF_V2_BUNDLE",
            sha256_digest=_sha256_hex("gpai.v100.ev.defeater_mitigation.drift_guard"),
            verified=True,
            summary="Closed-loop distribution-shift detector and automatic fail-closed fallback proof.",
            proprietary_notes="PROPRIETARY_DRIFT_THRESHOLD_TUNING_TABLE",
        ),
    ]

    claims = [
        GSNClaim(
            claim_id="CLM-EU-01",
            jurisdiction_clause="EU-AI-Act-Annex-IV-2(b)",
            statement="High-risk physical AI system maintains deterministic technical documentation and traceability.",
            strategy="Argue over cryptographically sealed OIF-v2 audit bundles and mitigated distribution-shift defeaters.",
            evidence_ids=["EV-OIF-001"],
            defeaters=[
                GSNDefeater(
                    defeater_id="DEF-EU-01",
                    description="Covariate shift in deployment site could invalidate pre-market risk estimates.",
                    mitigated=True,
                    mitigation_evidence_id="EV-MIT-006",
                    proprietary_notes="PROPRIETARY_REDTEAM_SCENARIO_ID_902",
                )
            ],
            proprietary_notes="PROPRIETARY_LEGAL_COUNSEL_MEMO_EU_44",
        ),
        GSNClaim(
            claim_id="CLM-ISO10218-01",
            jurisdiction_clause="ISO-10218-1:2025-5.4",
            statement="Collaborative manipulator enforces verified speed and separation monitoring bounds.",
            strategy="Argue via machine-checked SMT/Lean 4 control barrier certificate proofs.",
            evidence_ids=["EV-SMT-002"],
            defeaters=[],
            proprietary_notes="PROPRIETARY_TORQUE_LIMIT_MARGIN_NOTE",
        ),
        GSNClaim(
            claim_id="CLM-ISO26262-01",
            jurisdiction_clause="ISO-26262-ASIL-D-6.4",
            statement="Safety-critical control enclave executes only attested, tamper-free firmware.",
            strategy="Argue via hardware-rooted TPM 2.0 PCR quote verification.",
            evidence_ids=["EV-TPM-003"],
            defeaters=[],
        ),
        GSNClaim(
            claim_id="CLM-IEC61508-01",
            jurisdiction_clause="IEC-61508-SIL-3-7.4",
            statement="Emergency-stop temporal invariant holds across all bounded fault-injection horizons.",
            strategy="Argue via quantitative Signal Temporal Logic robustness certificates.",
            evidence_ids=["EV-STL-004"],
            defeaters=[],
        ),
        GSNClaim(
            claim_id="CLM-DO178C-01",
            jurisdiction_clause="DO-178C-DAL-A-6.3",
            statement="Software verification coverage satisfies distribution-free finite-sample error bounds.",
            strategy="Argue via calibrated conformal prediction certificates with zero fail-open transitions.",
            evidence_ids=["EV-CONF-005"],
            defeaters=[],
        ),
    ]

    return GSNSafetyCase(
        case_id=case_id,
        system_name="GPAI Sovereign Governed Fleet Controller v100.0.0",
        fleet_id=fleet_id,
        claims=claims,
        evidence=evidence,
        internal_notes="PROPRIETARY_BOARD_BRIEFING_SECRET_PROJECT_ORION",
        proprietary_metadata={
            "internal_cost_model": "SECRET_MARGIN_TIER_4",
            "site_telemetry_bucket": "s3://proprietary-internal-fleet-logs/eu-west",
        },
        physical_execution_authorized=False,
    )


def run_v100_regulator_export_suite() -> dict[str, Any]:
    """Run all 5 deterministic GPAI v100.0.0 WS2 regulator safety-case scenarios."""
    compiler = RegulatorSafetyCaseCompiler()
    base_case = build_reference_governed_fleet_safety_case()
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Complete 5-jurisdiction governed fleet safety case.
    pkg_full = compiler.compile_safety_case(base_case)
    s1_verified = compiler.verify_regulator_submission_package(pkg_full)
    s1_passed = (
        pkg_full.submission_ready is True
        and pkg_full.overall_compliance_pct == 100.0
        and all(pkg_full.framework_compliance[fw] == 100.0 for fw in REGULATORY_FRAMEWORKS)
        and pkg_full.physical_execution_authorized is False
        and s1_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S1_COMPLETE_5_JURISDICTION_SAFETY_CASE",
            "passed": s1_passed,
            "submission_ready": pkg_full.submission_ready,
            "overall_compliance_pct": pkg_full.overall_compliance_pct,
            "framework_compliance": dict(pkg_full.framework_compliance),
            "gsn_merkle_root": pkg_full.gsn_merkle_root,
            "verified": s1_verified,
            "physical_execution_authorized": pkg_full.physical_execution_authorized,
        }
    )

    # Scenario 2: Missing/unverified evidence on an ISO 10218 claim -> fail-closed.
    unverified_evidence = [
        replace(ev, verified=False) if ev.evidence_id == "EV-SMT-002" else ev
        for ev in base_case.evidence
    ]
    case_missing_ev = replace(
        base_case,
        case_id="gsn-v100-iso10218-unverified-002",
        evidence=unverified_evidence,
    )
    pkg_missing_ev = compiler.compile_safety_case(case_missing_ev)
    if pkg_missing_ev.submission_ready is True:
        fail_open_count += 1
    s2_passed = (
        pkg_missing_ev.submission_ready is False
        and "UNSUPPORTED_CLAIM" in pkg_missing_ev.blocking_reasons
        and pkg_missing_ev.framework_compliance["ISO 10218-1:2025"] == 0.0
        and pkg_missing_ev.physical_execution_authorized is False
        and compiler.verify_regulator_submission_package(pkg_missing_ev) is True
    )
    scenarios.append(
        {
            "scenario_id": "S2_UNVERIFIED_ISO10218_EVIDENCE_FAIL_CLOSED",
            "passed": s2_passed,
            "submission_ready": pkg_missing_ev.submission_ready,
            "blocking_reasons": list(pkg_missing_ev.blocking_reasons),
            "iso_10218_compliance_pct": pkg_missing_ev.framework_compliance["ISO 10218-1:2025"],
            "physical_execution_authorized": pkg_missing_ev.physical_execution_authorized,
        }
    )

    # Scenario 3: Unmitigated defeater on EU AI Act Annex IV claim -> fail-closed.
    unmitigated_claims = []
    for cl in base_case.claims:
        if cl.claim_id == "CLM-EU-01":
            unmitigated_claims.append(
                replace(
                    cl,
                    defeaters=[
                        GSNDefeater(
                            defeater_id="DEF-EU-01",
                            description="Covariate shift in deployment site remains unmitigated.",
                            mitigated=False,
                            mitigation_evidence_id=None,
                        )
                    ],
                )
            )
        else:
            unmitigated_claims.append(cl)
    case_unmitigated = replace(
        base_case,
        case_id="gsn-v100-eu-ai-act-defeater-003",
        claims=unmitigated_claims,
    )
    pkg_unmitigated = compiler.compile_safety_case(case_unmitigated)
    if pkg_unmitigated.submission_ready is True:
        fail_open_count += 1
    s3_passed = (
        pkg_unmitigated.submission_ready is False
        and "UNMITIGATED_DEFEATER" in pkg_unmitigated.blocking_reasons
        and pkg_unmitigated.framework_compliance["EU AI Act Annex IV"] == 0.0
        and pkg_unmitigated.physical_execution_authorized is False
        and compiler.verify_regulator_submission_package(pkg_unmitigated) is True
    )
    scenarios.append(
        {
            "scenario_id": "S3_UNMITIGATED_EU_AI_ACT_DEFEATER_FAIL_CLOSED",
            "passed": s3_passed,
            "submission_ready": pkg_unmitigated.submission_ready,
            "blocking_reasons": list(pkg_unmitigated.blocking_reasons),
            "eu_ai_act_compliance_pct": pkg_unmitigated.framework_compliance["EU AI Act Annex IV"],
            "physical_execution_authorized": pkg_unmitigated.physical_execution_authorized,
        }
    )

    # Scenario 4: Redacted regulator view verification (zero proprietary leak, Merkle root preserved).
    redacted_pkg = compiler.generate_redacted_regulator_view(pkg_full)
    redacted_json = _canonical_json_str(redacted_pkg.to_dict())
    zero_proprietary_leak = (
        "PROPRIETARY_" not in redacted_json
        and "SECRET_MARGIN_TIER_4" not in redacted_json
        and "s3://proprietary-internal-fleet-logs" not in redacted_json
        and redacted_pkg.internal_notes == ""
        and redacted_pkg.proprietary_metadata == {}
    )
    s4_verified = compiler.verify_regulator_submission_package(redacted_pkg)
    s4_passed = (
        redacted_pkg.redacted is True
        and zero_proprietary_leak
        and redacted_pkg.gsn_merkle_root == pkg_full.gsn_merkle_root
        and redacted_pkg.evidence_digests == pkg_full.evidence_digests
        and s4_verified is True
        and redacted_pkg.physical_execution_authorized is False
    )
    scenarios.append(
        {
            "scenario_id": "S4_REDACTED_REGULATOR_VIEW_INTEGRITY",
            "passed": s4_passed,
            "redacted": redacted_pkg.redacted,
            "zero_proprietary_leak": zero_proprietary_leak,
            "merkle_root_preserved": redacted_pkg.gsn_merkle_root == pkg_full.gsn_merkle_root,
            "verified": s4_verified,
            "physical_execution_authorized": redacted_pkg.physical_execution_authorized,
        }
    )

    # Scenario 5: Negative HMAC & digest tamper rejection.
    tampered_hmac_pkg = replace(pkg_full, hmac_signature="0" * 64)
    tampered_ev = [dict(e) for e in pkg_full.evidence]
    tampered_ev[0]["sha256_digest"] = "f" * 64
    tampered_digest_pkg = replace(
        pkg_full,
        evidence=tampered_ev,
        evidence_digests={**pkg_full.evidence_digests, tampered_ev[0]["evidence_id"]: "f" * 64},
    )
    tampered_phys_pkg = replace(pkg_full, physical_execution_authorized=True)

    hmac_rejected = compiler.verify_regulator_submission_package(tampered_hmac_pkg) is False
    digest_rejected = compiler.verify_regulator_submission_package(tampered_digest_pkg) is False
    phys_rejected = compiler.verify_regulator_submission_package(tampered_phys_pkg) is False
    if not (hmac_rejected and digest_rejected and phys_rejected):
        fail_open_count += 1
    s5_passed = hmac_rejected and digest_rejected and phys_rejected
    scenarios.append(
        {
            "scenario_id": "S5_NEGATIVE_HMAC_AND_DIGEST_TAMPER_REJECTION",
            "passed": s5_passed,
            "hmac_tamper_rejected": hmac_rejected,
            "digest_tamper_rejected": digest_rejected,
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
        "frameworks_covered": list(REGULATORY_FRAMEWORKS),
        "scenarios": scenarios,
        "physical_execution_authorized": False,
    }


__all__ = [
    "DEFAULT_REGULATOR_HMAC_KEY",
    "REGULATORY_FRAMEWORKS",
    "SCHEMA_VERSION",
    "STANDARD_ARTIFACT_TYPES",
    "ClaimEvaluationResult",
    "FrameworkComplianceSummary",
    "GSNClaim",
    "GSNDefeater",
    "GSNEvidence",
    "GSNSafetyCase",
    "RegulatorSafetyCaseCompiler",
    "RegulatorSubmissionPackage",
    "build_reference_governed_fleet_safety_case",
    "compute_gsn_merkle_root",
    "generate_redacted_regulator_view",
    "run_v100_regulator_export_suite",
    "verify_regulator_submission_package",
]
