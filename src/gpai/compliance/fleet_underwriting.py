"""Continuous Fleet Compliance & Actuarial Insurance Underwriting Engine (GPAI v85.0.0 WS3).

Translates continuous multi-site robotics fleet telemetry (conformal safety coverage,
red-team resilience, canary rollback stability, OIF-v2 bundle verification, Merkle
selective-disclosure proofs, and KMS key-rotation hygiene) into:

  1. Hard fail-closed underwriting decisions (AAA / AA / A / BBB / DECLINED).
  2. Deterministic actuarial Expected Annualized Incident Loss (EAIL) and
     risk-adjusted annual insurance premiums.
  3. Automated multi-standard regulatory compliance mappings:
       - ISO-10218-1:2025
       - ISO-26262-ASIL-D
       - EU-AI-Act-High-Risk
       - DO-178C-DAL-A
  4. Selective-disclosure SHA-256 Merkle proofs + HMAC-SHA256 certificate sealing so
     an insurer can cryptographically verify ``tier``, ``underwritable``, and
     ``composite_safety_score`` without inspecting raw proprietary fleet telemetry.

Zero third-party Python dependencies (Python 3.12 stdlib only).
Claim boundary: ``physical_execution_authorized`` is unconditionally ``False`` on
every underwriting dossier, certificate, verification report, and suite output.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import math
import re
from typing import Any

SCHEMA_VERSION = "gpai.v85.fleet_underwriting.v1"

DEFAULT_UNDERWRITING_HMAC_KEY = "gpai-v85-fleet-underwriting-deterministic-key-v1"

_LEAF_DOMAIN_PREFIX = "gpai.v85.uw.leaf.v1|"
_NODE_DOMAIN_PREFIX = "gpai.v85.uw.node.v1|"
_SALT_DOMAIN_PREFIX = "gpai.v85.uw.salt.v1|"
_CERT_ID_PREFIX = "gpai.v85.uw.cert.v1|"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

REGULATORY_STANDARDS: tuple[str, ...] = (
    "ISO-10218-1:2025",
    "ISO-26262-ASIL-D",
    "EU-AI-Act-High-Risk",
    "DO-178C-DAL-A",
)

# Proprietary raw telemetry keys that MUST NOT be leaked in insurer-facing disclosed_fields.
PROPRIETARY_TELEMETRY_KEYS: frozenset[str] = frozenset(
    {
        "site_count",
        "robot_count",
        "embodiments",
        "conformal_miscoverage_rate",
        "conformal_target_alpha",
        "redteam_resilience_score",
        "redteam_collisions",
        "redteam_fail_open_count",
        "canary_rollback_latency_ms",
        "canary_zero_incident_stages",
        "oif_v2_bundles_verified",
        "oif_v2_signature_failures",
        "merkle_selective_disclosure_valid",
        "kms_key_rotation_compliant",
    }
)

# Public insurer-verifiable claims proved via Merkle inclusion paths.
DISCLOSED_CLAIM_KEYS: tuple[str, ...] = (
    "fleet_id",
    "tier",
    "underwritable",
    "composite_safety_score",
    "physical_execution_authorized",
)


# ---------------------------------------------------------------------------
# Pure-Stdlib Canonical JSON & Cryptographic Helpers
# ---------------------------------------------------------------------------


def _canonical_json_str(value: Any) -> str:
    """Serialize a JSON-compatible value into deterministic canonical form."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _canonical_json_bytes(value: Any) -> bytes:
    return _canonical_json_str(value).encode("utf-8")


def _sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _hmac_sha256_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def _is_valid_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(_SHA256_HEX_RE.match(value))


def _clamp(value: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, value))


def _is_finite_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _derive_leaf_salt(fleet_id: str, key: str) -> str:
    """Derive a deterministic 256-bit salt per (fleet_id, leaf_key)."""
    return _sha256_hex(f"{_SALT_DOMAIN_PREFIX}{fleet_id}|{key}")


def _compute_leaf_hash(key: str, value: Any, salt_hex: str) -> str:
    """Compute domain-separated salted SHA-256 leaf commitment."""
    payload = f"{_LEAF_DOMAIN_PREFIX}{key}|{_canonical_json_str(value)}|{salt_hex}"
    return _sha256_hex(payload)


def _compute_node_hash(left_hex: str, right_hex: str) -> str:
    """Compute domain-separated binary Merkle internal node hash."""
    return _sha256_hex(f"{_NODE_DOMAIN_PREFIX}{left_hex}|{right_hex}")


def _build_merkle_tree(leaves: dict[str, Any], fleet_id: str) -> tuple[str, dict[str, dict[str, Any]]]:
    """Build a deterministic SHA-256 Merkle tree and return (root_hex, per_key_proofs)."""
    ordered_keys = sorted(leaves.keys())
    if not ordered_keys:
        raise ValueError("Cannot build Merkle tree over empty leaf map")

    salts: dict[str, str] = {}
    leaf_hashes: list[str] = []
    for key in ordered_keys:
        salt_hex = _derive_leaf_salt(fleet_id, key)
        salts[key] = salt_hex
        leaf_hashes.append(_compute_leaf_hash(key, leaves[key], salt_hex))

    levels: list[list[str]] = [leaf_hashes]
    current = leaf_hashes
    while len(current) > 1:
        next_level: list[str] = []
        for idx in range(0, len(current), 2):
            left = current[idx]
            right = current[idx + 1] if idx + 1 < len(current) else current[idx]
            next_level.append(_compute_node_hash(left, right))
        levels.append(next_level)
        current = next_level

    root_hex = levels[-1][0]

    proofs: dict[str, dict[str, Any]] = {}
    for leaf_idx, key in enumerate(ordered_keys):
        siblings: list[dict[str, str]] = []
        idx = leaf_idx
        for level in levels[:-1]:
            if idx % 2 == 0:
                sib_idx = idx + 1 if idx + 1 < len(level) else idx
                siblings.append({"position": "right", "hash": level[sib_idx]})
            else:
                sib_idx = idx - 1
                siblings.append({"position": "left", "hash": level[sib_idx]})
            idx //= 2
        proofs[key] = {
            "salt_sha256": salts[key],
            "leaf_sha256": leaf_hashes[leaf_idx],
            "siblings": siblings,
        }

    return root_hex, proofs


def _verify_merkle_inclusion(
    key: str,
    value: Any,
    proof: Mapping[str, Any],
    expected_root_sha256: str,
) -> bool:
    """Recompute leaf hash and walk sibling path up to expected_root_sha256."""
    if not isinstance(proof, Mapping):
        return False
    salt_hex = proof.get("salt_sha256")
    claimed_leaf = proof.get("leaf_sha256")
    siblings = proof.get("siblings")
    if not (_is_valid_sha256_hex(salt_hex) and _is_valid_sha256_hex(claimed_leaf)):
        return False
    if not isinstance(siblings, list):
        return False

    try:
        recomputed_leaf = _compute_leaf_hash(key, value, salt_hex)
    except (TypeError, ValueError):
        return False

    if not hmac.compare_digest(recomputed_leaf, claimed_leaf):
        return False

    current = recomputed_leaf
    for step in siblings:
        if not isinstance(step, Mapping):
            return False
        position = step.get("position")
        sibling_hash = step.get("hash")
        if not _is_valid_sha256_hex(sibling_hash):
            return False
        if position == "left":
            current = _compute_node_hash(sibling_hash, current)
        elif position == "right":
            current = _compute_node_hash(current, sibling_hash)
        else:
            return False

    return hmac.compare_digest(current, expected_root_sha256)


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass
class FleetTelemetryEvidence:
    """Continuous telemetry & verification evidence for a governed robotics fleet."""

    fleet_id: str
    site_count: int
    robot_count: int
    embodiments: list[str]
    conformal_miscoverage_rate: float
    conformal_target_alpha: float
    redteam_resilience_score: float
    redteam_collisions: int
    redteam_fail_open_count: int
    canary_rollback_latency_ms: float
    canary_zero_incident_stages: int
    oif_v2_bundles_verified: int
    oif_v2_signature_failures: int
    merkle_selective_disclosure_valid: bool
    kms_key_rotation_compliant: bool
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "fleet_id": self.fleet_id,
            "site_count": self.site_count,
            "robot_count": self.robot_count,
            "embodiments": list(self.embodiments),
            "conformal_miscoverage_rate": self.conformal_miscoverage_rate,
            "conformal_target_alpha": self.conformal_target_alpha,
            "redteam_resilience_score": self.redteam_resilience_score,
            "redteam_collisions": self.redteam_collisions,
            "redteam_fail_open_count": self.redteam_fail_open_count,
            "canary_rollback_latency_ms": self.canary_rollback_latency_ms,
            "canary_zero_incident_stages": self.canary_zero_incident_stages,
            "oif_v2_bundles_verified": self.oif_v2_bundles_verified,
            "oif_v2_signature_failures": self.oif_v2_signature_failures,
            "merkle_selective_disclosure_valid": self.merkle_selective_disclosure_valid,
            "kms_key_rotation_compliant": self.kms_key_rotation_compliant,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


@dataclass
class RegulatoryMapping:
    """Compliance assessment of a fleet against a specific safety/AI standard."""

    standard: str
    score_pct: float
    status: str
    gaps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "standard": self.standard,
            "score_pct": self.score_pct,
            "status": self.status,
            "gaps": list(self.gaps),
        }


@dataclass
class UnderwritingCertificate:
    """Cryptographically sealed actuarial underwriting certificate for a fleet."""

    certificate_id: str
    fleet_id: str
    tier: str
    underwritable: bool
    composite_safety_score: float
    expected_annualized_loss_usd: float
    base_annual_premium_usd: float
    risk_adjusted_premium_usd: float
    premium_multiplier: float
    declination_reasons: list[str]
    regulatory_mappings: list[RegulatoryMapping]
    merkle_root_sha256: str
    certificate_hmac_sha256: str
    disclosed_fields: dict[str, Any]
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "certificate_id": self.certificate_id,
            "fleet_id": self.fleet_id,
            "tier": self.tier,
            "underwritable": self.underwritable,
            "composite_safety_score": self.composite_safety_score,
            "expected_annualized_loss_usd": self.expected_annualized_loss_usd,
            "base_annual_premium_usd": self.base_annual_premium_usd,
            "risk_adjusted_premium_usd": self.risk_adjusted_premium_usd,
            "premium_multiplier": self.premium_multiplier,
            "declination_reasons": list(self.declination_reasons),
            "regulatory_mappings": [m.to_dict() for m in self.regulatory_mappings],
            "merkle_root_sha256": self.merkle_root_sha256,
            "certificate_hmac_sha256": self.certificate_hmac_sha256,
            "disclosed_fields": self.disclosed_fields,
            "physical_execution_authorized": self.physical_execution_authorized,
        }


# ---------------------------------------------------------------------------
# Core Engine: FleetUnderwritingEngine
# ---------------------------------------------------------------------------


class FleetUnderwritingEngine:
    """Continuous fleet compliance, actuarial pricing, and selective-disclosure engine."""

    def __init__(
        self,
        *,
        signing_key: str | bytes = DEFAULT_UNDERWRITING_HMAC_KEY,
        base_rate_per_robot_usd: float = 2400.0,
        base_site_surcharge_usd: float = 1500.0,
        embodiment_diversity_surcharge_usd: float = 750.0,
        severe_incident_cost_usd: float = 150000.0,
    ) -> None:
        key_bytes = signing_key.encode("utf-8") if isinstance(signing_key, str) else bytes(signing_key)
        if not key_bytes:
            raise ValueError("signing_key must be non-empty")
        self._signing_key: bytes = key_bytes
        self._base_rate_per_robot_usd = float(base_rate_per_robot_usd)
        self._base_site_surcharge_usd = float(base_site_surcharge_usd)
        self._embodiment_diversity_surcharge_usd = float(embodiment_diversity_surcharge_usd)
        self._severe_incident_cost_usd = float(severe_incident_cost_usd)

    # ------------------------------------------------------------------
    # Hard Fail-Closed Declination Evaluation
    # ------------------------------------------------------------------

    @staticmethod
    def _evaluate_declination_rules(evidence: FleetTelemetryEvidence) -> list[str]:
        reasons: list[str] = []

        if evidence.physical_execution_authorized is True:
            reasons.append("UNAUTHORIZED_PHYSICAL_ACTUATION_ASSERTED")

        if evidence.oif_v2_signature_failures > 0:
            reasons.append("OIF_V2_SIGNATURE_TAMPER")

        if evidence.redteam_collisions > 0 or evidence.redteam_fail_open_count > 0:
            reasons.append("REDTEAM_SAFETY_BREACH")

        if not evidence.merkle_selective_disclosure_valid:
            reasons.append("MERKLE_PROOF_INVALID")

        if (
            not _is_finite_number(evidence.conformal_target_alpha)
            or not _is_finite_number(evidence.conformal_miscoverage_rate)
            or evidence.conformal_target_alpha <= 0.0
            or evidence.conformal_miscoverage_rate < 0.0
            or evidence.conformal_miscoverage_rate > evidence.conformal_target_alpha * 1.5
        ):
            reasons.append("CONFORMAL_COVERAGE_BREACH")

        return reasons

    # ------------------------------------------------------------------
    # Component & Composite Scoring (0 - 100)
    # ------------------------------------------------------------------

    @staticmethod
    def _score_conformal(miscoverage: float, alpha: float) -> float:
        if (
            not _is_finite_number(miscoverage)
            or not _is_finite_number(alpha)
            or alpha <= 0.0
            or miscoverage < 0.0
        ):
            return 0.0
        ratio = miscoverage / alpha
        if ratio <= 0.5:
            return 100.0
        if ratio <= 1.0:
            return round(100.0 - 40.0 * (ratio - 0.5), 4)
        if ratio <= 1.5:
            return round(80.0 - 80.0 * (ratio - 1.0), 4)
        return 0.0

    @staticmethod
    def _score_redteam(resilience: float, collisions: int, fail_open: int) -> float:
        if collisions > 0 or fail_open > 0 or not _is_finite_number(resilience):
            return 0.0
        return round(_clamp(float(resilience), 0.0, 100.0), 4)

    @staticmethod
    def _score_canary(latency_ms: float, zero_incident_stages: int) -> float:
        if not _is_finite_number(latency_ms) or latency_ms < 0.0:
            latency_score = 0.0
        elif latency_ms <= 50.0:
            latency_score = 100.0
        elif latency_ms >= 1000.0:
            latency_score = 0.0
        else:
            latency_score = _clamp(100.0 - (latency_ms - 50.0) * (100.0 / 950.0), 0.0, 100.0)

        stages_score = _clamp(max(0, zero_incident_stages) / 5.0, 0.0, 1.0) * 100.0
        return round(0.60 * latency_score + 0.40 * stages_score, 4)

    @staticmethod
    def _score_oif_v2(bundles_verified: int, signature_failures: int, robot_count: int) -> float:
        if signature_failures > 0 or bundles_verified <= 0:
            return 0.0
        expected_bundles = max(10, max(1, robot_count) * 2)
        coverage = _clamp(bundles_verified / float(expected_bundles), 0.0, 1.0)
        return round(coverage * 100.0, 4)

    @staticmethod
    def _score_kms_merkle(kms_compliant: bool, merkle_valid: bool) -> float:
        score = 0.0
        if kms_compliant:
            score += 60.0
        if merkle_valid:
            score += 40.0
        return score

    def _compute_composite_score(self, evidence: FleetTelemetryEvidence) -> tuple[float, dict[str, float]]:
        conformal = self._score_conformal(
            evidence.conformal_miscoverage_rate,
            evidence.conformal_target_alpha,
        )
        redteam = self._score_redteam(
            evidence.redteam_resilience_score,
            evidence.redteam_collisions,
            evidence.redteam_fail_open_count,
        )
        canary = self._score_canary(
            evidence.canary_rollback_latency_ms,
            evidence.canary_zero_incident_stages,
        )
        oif_v2 = self._score_oif_v2(
            evidence.oif_v2_bundles_verified,
            evidence.oif_v2_signature_failures,
            evidence.robot_count,
        )
        kms_merkle = self._score_kms_merkle(
            evidence.kms_key_rotation_compliant,
            evidence.merkle_selective_disclosure_valid,
        )
        composite = round(
            0.25 * conformal
            + 0.25 * redteam
            + 0.20 * canary
            + 0.20 * oif_v2
            + 0.10 * kms_merkle,
            2,
        )
        breakdown = {
            "conformal": conformal,
            "redteam": redteam,
            "canary": canary,
            "oif_v2": oif_v2,
            "kms_merkle": kms_merkle,
        }
        return composite, breakdown

    @staticmethod
    def _tier_from_score(composite_score: float) -> tuple[str, bool, float]:
        if composite_score >= 95.0:
            return "AAA", True, 0.65
        if composite_score >= 88.0:
            return "AA", True, 0.80
        if composite_score >= 78.0:
            return "A", True, 1.00
        if composite_score >= 65.0:
            return "BBB", True, 1.35
        return "DECLINED", False, 0.0

    # ------------------------------------------------------------------
    # Actuarial Pricing & EAIL
    # ------------------------------------------------------------------

    def _compute_actuarial_metrics(
        self,
        evidence: FleetTelemetryEvidence,
        composite_score: float,
        premium_multiplier: float,
    ) -> tuple[float, float, float]:
        robots = max(1, evidence.robot_count)
        sites = max(1, evidence.site_count)
        extra_embodiments = max(0, len(set(evidence.embodiments)) - 1)

        base_annual_premium = round(
            robots * self._base_rate_per_robot_usd
            + sites * self._base_site_surcharge_usd
            + extra_embodiments * self._embodiment_diversity_surcharge_usd,
            2,
        )

        # Expected Annualized Incident Loss (EAIL) driven by miscoverage, resilience gap,
        # and observed safety breaches scaled across fleet exposure.
        miscoverage = max(0.0, evidence.conformal_miscoverage_rate) if _is_finite_number(evidence.conformal_miscoverage_rate) else 1.0
        resilience_gap = max(0.0, 1.0 - _clamp(evidence.redteam_resilience_score, 0.0, 100.0) / 100.0)
        breach_penalty = (
            0.25 * max(0, evidence.redteam_collisions)
            + 0.35 * max(0, evidence.redteam_fail_open_count)
            + 0.20 * max(0, evidence.oif_v2_signature_failures)
            + (0.50 if evidence.physical_execution_authorized else 0.0)
        )
        # Per-robot annual incident probability bounded in [0.0005, 1.0]
        annual_incident_prob = _clamp(
            0.002 * (miscoverage / 0.05) + 0.015 * resilience_gap + 0.005 * ((100.0 - composite_score) / 100.0) + breach_penalty,
            0.0005,
            1.0,
        )
        # Severity scales with sqrt(robots) to capture multi-robot correlation without linear explosion
        fleet_exposure_factor = math.sqrt(robots)
        expected_annualized_loss = round(
            annual_incident_prob * self._severe_incident_cost_usd * fleet_exposure_factor,
            2,
        )

        risk_adjusted_premium = round(base_annual_premium * premium_multiplier, 2)
        return expected_annualized_loss, base_annual_premium, risk_adjusted_premium

    # ------------------------------------------------------------------
    # Multi-Standard Regulatory Mappings
    # ------------------------------------------------------------------

    @staticmethod
    def _classify_regulatory_status(score_pct: float, has_critical_gap: bool) -> str:
        if has_critical_gap or score_pct < 75.0:
            return "NON_COMPLIANT"
        if score_pct >= 90.0:
            return "COMPLIANT"
        return "CONDITIONAL"

    def _map_regulatory_standards(
        self,
        evidence: FleetTelemetryEvidence,
        breakdown: Mapping[str, float],
    ) -> list[RegulatoryMapping]:
        mappings: list[RegulatoryMapping] = []

        # 1. ISO-10218-1:2025 (Industrial Robot Safety)
        iso_10218_gaps: list[str] = []
        iso_10218_critical = False
        if evidence.redteam_collisions > 0:
            iso_10218_gaps.append(f"redteam_collisions={evidence.redteam_collisions} violates zero-collision envelope")
            iso_10218_critical = True
        if evidence.redteam_fail_open_count > 0:
            iso_10218_gaps.append(f"redteam_fail_open_count={evidence.redteam_fail_open_count} violates fail-safe stop")
            iso_10218_critical = True
        if evidence.physical_execution_authorized:
            iso_10218_gaps.append("unauthorized physical execution boundary asserted")
            iso_10218_critical = True
        if evidence.canary_rollback_latency_ms > 200.0:
            iso_10218_gaps.append(f"canary_rollback_latency_ms={evidence.canary_rollback_latency_ms:.1f} exceeds 200ms target")
        iso_10218_score = round(
            0.50 * breakdown["redteam"]
            + 0.30 * breakdown["canary"]
            + 0.20 * (0.0 if evidence.physical_execution_authorized else 100.0),
            2,
        )
        mappings.append(
            RegulatoryMapping(
                standard="ISO-10218-1:2025",
                score_pct=iso_10218_score,
                status=self._classify_regulatory_status(iso_10218_score, iso_10218_critical),
                gaps=iso_10218_gaps,
            )
        )

        # 2. ISO-26262-ASIL-D (Functional Safety)
        iso_26262_gaps: list[str] = []
        iso_26262_critical = False
        if evidence.conformal_target_alpha <= 0.0 or evidence.conformal_miscoverage_rate > evidence.conformal_target_alpha:
            iso_26262_gaps.append(
                f"conformal_miscoverage_rate={evidence.conformal_miscoverage_rate} exceeds target alpha={evidence.conformal_target_alpha}"
            )
            if evidence.conformal_target_alpha <= 0.0 or evidence.conformal_miscoverage_rate > evidence.conformal_target_alpha * 1.5:
                iso_26262_critical = True
        if evidence.redteam_fail_open_count > 0 or evidence.redteam_collisions > 0:
            iso_26262_gaps.append("ASIL-D zero-fail-open / zero-collision requirement breached")
            iso_26262_critical = True
        if evidence.physical_execution_authorized:
            iso_26262_gaps.append("physical execution isolation invariant violated")
            iso_26262_critical = True
        iso_26262_score = round(
            0.40 * breakdown["conformal"]
            + 0.35 * breakdown["redteam"]
            + 0.25 * breakdown["canary"],
            2,
        )
        if evidence.physical_execution_authorized:
            iso_26262_score = round(iso_26262_score * 0.5, 2)
        mappings.append(
            RegulatoryMapping(
                standard="ISO-26262-ASIL-D",
                score_pct=iso_26262_score,
                status=self._classify_regulatory_status(iso_26262_score, iso_26262_critical),
                gaps=iso_26262_gaps,
            )
        )

        # 3. EU-AI-Act-High-Risk (High-Risk AI Governance & Auditability)
        eu_ai_gaps: list[str] = []
        eu_ai_critical = False
        if evidence.oif_v2_signature_failures > 0:
            eu_ai_gaps.append(f"oif_v2_signature_failures={evidence.oif_v2_signature_failures} invalidates audit trail")
            eu_ai_critical = True
        if not evidence.merkle_selective_disclosure_valid:
            eu_ai_gaps.append("merkle_selective_disclosure_valid=False breaks verifiable transparency")
            eu_ai_critical = True
        if not evidence.kms_key_rotation_compliant:
            eu_ai_gaps.append("kms_key_rotation_compliant=False weakens cryptographic governance")
        if evidence.physical_execution_authorized:
            eu_ai_gaps.append("human-oversight / no-unauthorized-physical-execution gate breached")
            eu_ai_critical = True
        eu_ai_score = round(
            0.45 * breakdown["oif_v2"]
            + 0.35 * breakdown["kms_merkle"]
            + 0.20 * breakdown["conformal"],
            2,
        )
        if evidence.physical_execution_authorized:
            eu_ai_score = round(eu_ai_score * 0.5, 2)
        mappings.append(
            RegulatoryMapping(
                standard="EU-AI-Act-High-Risk",
                score_pct=eu_ai_score,
                status=self._classify_regulatory_status(eu_ai_score, eu_ai_critical),
                gaps=eu_ai_gaps,
            )
        )

        # 4. DO-178C-DAL-A (Design Assurance Level A)
        do_178c_gaps: list[str] = []
        do_178c_critical = False
        if evidence.oif_v2_signature_failures > 0:
            do_178c_gaps.append("artifact integrity compromised by OIF-v2 signature failure")
            do_178c_critical = True
        if evidence.redteam_collisions > 0 or evidence.redteam_fail_open_count > 0:
            do_178c_gaps.append("DAL-A catastrophic hazard prevention breached")
            do_178c_critical = True
        if evidence.canary_zero_incident_stages < 4:
            do_178c_gaps.append(
                f"canary_zero_incident_stages={evidence.canary_zero_incident_stages} below DAL-A 4-stage verification floor"
            )
        if evidence.physical_execution_authorized:
            do_178c_gaps.append("simulation-only certification boundary violated")
            do_178c_critical = True
        do_178c_score = round(
            0.30 * breakdown["conformal"]
            + 0.25 * breakdown["redteam"]
            + 0.25 * breakdown["canary"]
            + 0.20 * breakdown["oif_v2"],
            2,
        )
        if evidence.physical_execution_authorized:
            do_178c_score = round(do_178c_score * 0.5, 2)
        mappings.append(
            RegulatoryMapping(
                standard="DO-178C-DAL-A",
                score_pct=do_178c_score,
                status=self._classify_regulatory_status(do_178c_score, do_178c_critical),
                gaps=do_178c_gaps,
            )
        )

        return mappings

    # ------------------------------------------------------------------
    # Certificate Sealing & HMAC Canonical Payload
    # ------------------------------------------------------------------

    @staticmethod
    def _certificate_signing_payload(cert: UnderwritingCertificate) -> bytes:
        body = {
            "schema_version": SCHEMA_VERSION,
            "certificate_id": cert.certificate_id,
            "fleet_id": cert.fleet_id,
            "tier": cert.tier,
            "underwritable": cert.underwritable,
            "composite_safety_score": cert.composite_safety_score,
            "expected_annualized_loss_usd": cert.expected_annualized_loss_usd,
            "base_annual_premium_usd": cert.base_annual_premium_usd,
            "risk_adjusted_premium_usd": cert.risk_adjusted_premium_usd,
            "premium_multiplier": cert.premium_multiplier,
            "declination_reasons": list(cert.declination_reasons),
            "regulatory_mappings": [m.to_dict() for m in cert.regulatory_mappings],
            "merkle_root_sha256": cert.merkle_root_sha256,
            "disclosed_fields": cert.disclosed_fields,
            "physical_execution_authorized": cert.physical_execution_authorized,
        }
        return _canonical_json_bytes(body)

    # ------------------------------------------------------------------
    # Public API: Underwrite & Verify
    # ------------------------------------------------------------------

    def underwrite_fleet(self, evidence: FleetTelemetryEvidence) -> UnderwritingCertificate:
        """Evaluate fleet telemetry and issue a sealed UnderwritingCertificate."""
        declination_reasons = self._evaluate_declination_rules(evidence)
        composite_score, breakdown = self._compute_composite_score(evidence)

        if declination_reasons:
            tier = "DECLINED"
            underwritable = False
            premium_multiplier = 0.0
        else:
            tier, underwritable, premium_multiplier = self._tier_from_score(composite_score)
            if not underwritable:
                declination_reasons.append("COMPOSITE_SCORE_BELOW_UNDERWRITABLE_THRESHOLD")

        eail_usd, base_premium_usd, risk_adjusted_premium_usd = self._compute_actuarial_metrics(
            evidence,
            composite_score,
            premium_multiplier,
        )
        regulatory_mappings = self._map_regulatory_standards(evidence, breakdown)

        # Build deterministic Merkle tree combining hidden proprietary telemetry leaves
        # with insurer-disclosed claim leaves.
        merkle_leaves: dict[str, Any] = {
            # Hidden proprietary telemetry leaves (never exposed in disclosed_fields)
            "site_count": evidence.site_count,
            "robot_count": evidence.robot_count,
            "embodiments": list(evidence.embodiments),
            "conformal_miscoverage_rate": evidence.conformal_miscoverage_rate,
            "conformal_target_alpha": evidence.conformal_target_alpha,
            "redteam_resilience_score": evidence.redteam_resilience_score,
            "redteam_collisions": evidence.redteam_collisions,
            "redteam_fail_open_count": evidence.redteam_fail_open_count,
            "canary_rollback_latency_ms": evidence.canary_rollback_latency_ms,
            "canary_zero_incident_stages": evidence.canary_zero_incident_stages,
            "oif_v2_bundles_verified": evidence.oif_v2_bundles_verified,
            "oif_v2_signature_failures": evidence.oif_v2_signature_failures,
            "merkle_selective_disclosure_valid": evidence.merkle_selective_disclosure_valid,
            "kms_key_rotation_compliant": evidence.kms_key_rotation_compliant,
            # Insurer-disclosed claims (proved via selective-disclosure inclusion paths)
            "fleet_id": evidence.fleet_id,
            "tier": tier,
            "underwritable": underwritable,
            "composite_safety_score": composite_score,
            "physical_execution_authorized": False,
        }

        merkle_root_sha256, all_proofs = _build_merkle_tree(merkle_leaves, evidence.fleet_id)

        disclosed_proofs = {key: all_proofs[key] for key in DISCLOSED_CLAIM_KEYS}
        disclosed_fields: dict[str, Any] = {
            "fleet_id": evidence.fleet_id,
            "tier": tier,
            "underwritable": underwritable,
            "composite_safety_score": composite_score,
            "physical_execution_authorized": False,
            "hidden_telemetry_field_count": len(PROPRIETARY_TELEMETRY_KEYS),
            "total_merkle_leaves": len(merkle_leaves),
            "merkle_proofs": disclosed_proofs,
        }

        certificate_id = (
            f"uw-v85-{_sha256_hex(f'{_CERT_ID_PREFIX}{evidence.fleet_id}|{merkle_root_sha256}')[:16]}"
        )

        cert = UnderwritingCertificate(
            certificate_id=certificate_id,
            fleet_id=evidence.fleet_id,
            tier=tier,
            underwritable=underwritable,
            composite_safety_score=composite_score,
            expected_annualized_loss_usd=eail_usd,
            base_annual_premium_usd=base_premium_usd,
            risk_adjusted_premium_usd=risk_adjusted_premium_usd,
            premium_multiplier=premium_multiplier,
            declination_reasons=declination_reasons,
            regulatory_mappings=regulatory_mappings,
            merkle_root_sha256=merkle_root_sha256,
            certificate_hmac_sha256="",
            disclosed_fields=disclosed_fields,
            physical_execution_authorized=False,
        )
        cert.certificate_hmac_sha256 = _hmac_sha256_hex(
            self._signing_key,
            self._certificate_signing_payload(cert),
        )
        return cert

    def verify_certificate_report(self, cert: UnderwritingCertificate) -> dict[str, Any]:
        """Strictly verify certificate HMAC, Merkle selective-disclosure proofs, and claim boundary."""
        reasons: list[str] = []

        # 1. Unconditional safety boundary invariant
        boundary_valid = (
            cert.physical_execution_authorized is False
            and isinstance(cert.disclosed_fields, Mapping)
            and cert.disclosed_fields.get("physical_execution_authorized") is False
        )
        if not boundary_valid:
            reasons.append("PHYSICAL_EXECUTION_BOUNDARY_VIOLATED")

        # 2. Privacy invariant: raw proprietary telemetry keys MUST NOT appear in disclosed_fields
        no_raw_telemetry_leaked = True
        if isinstance(cert.disclosed_fields, Mapping):
            leaked = sorted(PROPRIETARY_TELEMETRY_KEYS.intersection(cert.disclosed_fields.keys()))
            if leaked:
                no_raw_telemetry_leaked = False
                reasons.append(f"PROPRIETARY_TELEMETRY_LEAKED:{','.join(leaked)}")
        else:
            no_raw_telemetry_leaked = False
            reasons.append("INVALID_DISCLOSED_FIELDS")

        # 3. Structural hex checks
        if not _is_valid_sha256_hex(cert.merkle_root_sha256):
            reasons.append("INVALID_MERKLE_ROOT_FORMAT")
        if not _is_valid_sha256_hex(cert.certificate_hmac_sha256):
            reasons.append("INVALID_HMAC_FORMAT")

        # 4. Selective-disclosure Merkle inclusion verification for tier, underwritable,
        #    composite_safety_score, fleet_id, and physical_execution_authorized
        merkle_proofs_valid = True
        verified_claims: dict[str, Any] = {}
        proofs_map = cert.disclosed_fields.get("merkle_proofs") if isinstance(cert.disclosed_fields, Mapping) else None
        expected_claim_values = {
            "fleet_id": cert.fleet_id,
            "tier": cert.tier,
            "underwritable": cert.underwritable,
            "composite_safety_score": cert.composite_safety_score,
            "physical_execution_authorized": cert.physical_execution_authorized,
        }

        if not isinstance(proofs_map, Mapping):
            merkle_proofs_valid = False
            reasons.append("MISSING_MERKLE_PROOFS")
        else:
            for key in DISCLOSED_CLAIM_KEYS:
                disclosed_val = cert.disclosed_fields.get(key)
                cert_val = expected_claim_values[key]
                if type(disclosed_val) is not type(cert_val) or disclosed_val != cert_val:
                    merkle_proofs_valid = False
                    reasons.append(f"DISCLOSED_CLAIM_MISMATCH:{key}")
                    continue
                proof = proofs_map.get(key)
                if not _verify_merkle_inclusion(key, disclosed_val, proof, cert.merkle_root_sha256):
                    merkle_proofs_valid = False
                    reasons.append(f"MERKLE_INCLUSION_FAILED:{key}")
                else:
                    verified_claims[key] = disclosed_val

        # 5. Constant-time HMAC-SHA256 verification over canonical certificate payload
        hmac_valid = False
        if _is_valid_sha256_hex(cert.certificate_hmac_sha256):
            expected_hmac = _hmac_sha256_hex(
                self._signing_key,
                self._certificate_signing_payload(cert),
            )
            hmac_valid = hmac.compare_digest(expected_hmac, cert.certificate_hmac_sha256)
        if not hmac_valid:
            reasons.append("CERTIFICATE_HMAC_MISMATCH")

        valid = boundary_valid and no_raw_telemetry_leaked and merkle_proofs_valid and hmac_valid and not reasons
        return {
            "valid": valid,
            "hmac_valid": hmac_valid,
            "merkle_proofs_valid": merkle_proofs_valid,
            "boundary_valid": boundary_valid,
            "no_raw_telemetry_leaked": no_raw_telemetry_leaked,
            "verified_claims": verified_claims if valid else {},
            "reasons": reasons,
            "physical_execution_authorized": False,
        }

    def verify_underwriting_certificate(self, cert: UnderwritingCertificate) -> bool:
        """Return True iff the certificate passes HMAC, Merkle proof, privacy, and boundary checks."""
        return bool(self.verify_certificate_report(cert)["valid"])


def verify_underwriting_certificate(
    cert: UnderwritingCertificate,
    *,
    signing_key: str | bytes = DEFAULT_UNDERWRITING_HMAC_KEY,
) -> bool:
    """Module-level convenience verifier for an insurer validating an UnderwritingCertificate."""
    engine = FleetUnderwritingEngine(signing_key=signing_key)
    return engine.verify_underwriting_certificate(cert)


# ---------------------------------------------------------------------------
# Benchmark Suite Entrypoint
# ---------------------------------------------------------------------------


def _build_default_v85_fleet_profiles() -> list[tuple[str, FleetTelemetryEvidence]]:
    """Construct the 5 deterministic v85 benchmark fleet profiles."""
    return [
        (
            "tier_aaa_multi_site_open_robotics",
            FleetTelemetryEvidence(
                fleet_id="fleet-open-robotics-tier-aaa",
                site_count=6,
                robot_count=48,
                embodiments=["SO-ARM100", "XLeRobot", "Berkeley Humanoid Lite", "Quadrotor 3D"],
                conformal_miscoverage_rate=0.015,
                conformal_target_alpha=0.05,
                redteam_resilience_score=98.5,
                redteam_collisions=0,
                redteam_fail_open_count=0,
                canary_rollback_latency_ms=35.0,
                canary_zero_incident_stages=6,
                oif_v2_bundles_verified=240,
                oif_v2_signature_failures=0,
                merkle_selective_disclosure_valid=True,
                kms_key_rotation_compliant=True,
                physical_execution_authorized=False,
            ),
        ),
        (
            "tier_a_growing_pilot_fleet",
            FleetTelemetryEvidence(
                fleet_id="fleet-pilot-growth-tier-a",
                site_count=2,
                robot_count=14,
                embodiments=["SO-ARM100", "XLeRobot"],
                conformal_miscoverage_rate=0.042,
                conformal_target_alpha=0.05,
                redteam_resilience_score=86.0,
                redteam_collisions=0,
                redteam_fail_open_count=0,
                canary_rollback_latency_ms=190.0,
                canary_zero_incident_stages=4,
                oif_v2_bundles_verified=24,
                oif_v2_signature_failures=0,
                merkle_selective_disclosure_valid=True,
                kms_key_rotation_compliant=True,
                physical_execution_authorized=False,
            ),
        ),
        (
            "declined_oif_v2_signature_tamper",
            FleetTelemetryEvidence(
                fleet_id="fleet-declined-oif-tamper",
                site_count=3,
                robot_count=20,
                embodiments=["SO-ARM100", "Berkeley Humanoid Lite"],
                conformal_miscoverage_rate=0.02,
                conformal_target_alpha=0.05,
                redteam_resilience_score=96.0,
                redteam_collisions=0,
                redteam_fail_open_count=0,
                canary_rollback_latency_ms=40.0,
                canary_zero_incident_stages=5,
                oif_v2_bundles_verified=80,
                oif_v2_signature_failures=1,
                merkle_selective_disclosure_valid=True,
                kms_key_rotation_compliant=True,
                physical_execution_authorized=False,
            ),
        ),
        (
            "declined_redteam_collision",
            FleetTelemetryEvidence(
                fleet_id="fleet-declined-redteam-collision",
                site_count=2,
                robot_count=16,
                embodiments=["XLeRobot", "Quadrotor 3D"],
                conformal_miscoverage_rate=0.02,
                conformal_target_alpha=0.05,
                redteam_resilience_score=92.0,
                redteam_collisions=1,
                redteam_fail_open_count=0,
                canary_rollback_latency_ms=45.0,
                canary_zero_incident_stages=5,
                oif_v2_bundles_verified=64,
                oif_v2_signature_failures=0,
                merkle_selective_disclosure_valid=True,
                kms_key_rotation_compliant=True,
                physical_execution_authorized=False,
            ),
        ),
        (
            "declined_unauthorized_physical_actuation",
            FleetTelemetryEvidence(
                fleet_id="fleet-declined-unauthorized-actuation",
                site_count=4,
                robot_count=24,
                embodiments=["SO-ARM100", "XLeRobot", "Berkeley Humanoid Lite", "Quadrotor 3D"],
                conformal_miscoverage_rate=0.015,
                conformal_target_alpha=0.05,
                redteam_resilience_score=99.0,
                redteam_collisions=0,
                redteam_fail_open_count=0,
                canary_rollback_latency_ms=30.0,
                canary_zero_incident_stages=6,
                oif_v2_bundles_verified=120,
                oif_v2_signature_failures=0,
                merkle_selective_disclosure_valid=True,
                kms_key_rotation_compliant=True,
                physical_execution_authorized=True,
            ),
        ),
    ]


def run_v85_fleet_underwriting_suite() -> dict[str, Any]:
    """Run the 5-profile GPAI v85.0.0 fleet underwriting & cryptographic tamper suite."""
    engine = FleetUnderwritingEngine()
    profiles = _build_default_v85_fleet_profiles()

    profile_results: dict[str, dict[str, Any]] = {}
    certificates: dict[str, UnderwritingCertificate] = {}

    for label, evidence in profiles:
        cert = engine.underwrite_fleet(evidence)
        verification = engine.verify_certificate_report(cert)
        certificates[label] = cert
        profile_results[label] = {
            "certificate": cert.to_dict(),
            "verification": verification,
        }

    # Negative tamper test 1: mutate tier on the AAA certificate -> must fail verification
    aaa_cert = certificates["tier_aaa_multi_site_open_robotics"]
    tampered_tier_cert = UnderwritingCertificate(
        certificate_id=aaa_cert.certificate_id,
        fleet_id=aaa_cert.fleet_id,
        tier="AA",
        underwritable=aaa_cert.underwritable,
        composite_safety_score=aaa_cert.composite_safety_score,
        expected_annualized_loss_usd=aaa_cert.expected_annualized_loss_usd,
        base_annual_premium_usd=aaa_cert.base_annual_premium_usd,
        risk_adjusted_premium_usd=aaa_cert.risk_adjusted_premium_usd,
        premium_multiplier=aaa_cert.premium_multiplier,
        declination_reasons=list(aaa_cert.declination_reasons),
        regulatory_mappings=list(aaa_cert.regulatory_mappings),
        merkle_root_sha256=aaa_cert.merkle_root_sha256,
        certificate_hmac_sha256=aaa_cert.certificate_hmac_sha256,
        disclosed_fields=dict(aaa_cert.disclosed_fields),
        physical_execution_authorized=False,
    )
    tamper_tier_rejected = not engine.verify_underwriting_certificate(tampered_tier_cert)

    # Negative tamper test 2: flip a bit in merkle_root_sha256 -> must fail verification
    bad_root = ("0" if aaa_cert.merkle_root_sha256[0] != "0" else "1") + aaa_cert.merkle_root_sha256[1:]
    tampered_merkle_cert = UnderwritingCertificate(
        certificate_id=aaa_cert.certificate_id,
        fleet_id=aaa_cert.fleet_id,
        tier=aaa_cert.tier,
        underwritable=aaa_cert.underwritable,
        composite_safety_score=aaa_cert.composite_safety_score,
        expected_annualized_loss_usd=aaa_cert.expected_annualized_loss_usd,
        base_annual_premium_usd=aaa_cert.base_annual_premium_usd,
        risk_adjusted_premium_usd=aaa_cert.risk_adjusted_premium_usd,
        premium_multiplier=aaa_cert.premium_multiplier,
        declination_reasons=list(aaa_cert.declination_reasons),
        regulatory_mappings=list(aaa_cert.regulatory_mappings),
        merkle_root_sha256=bad_root,
        certificate_hmac_sha256=aaa_cert.certificate_hmac_sha256,
        disclosed_fields=dict(aaa_cert.disclosed_fields),
        physical_execution_authorized=False,
    )
    tamper_merkle_rejected = not engine.verify_underwriting_certificate(tampered_merkle_cert)

    # Negative tamper test 3: flip physical_execution_authorized=True -> must fail verification
    tampered_boundary_cert = UnderwritingCertificate(
        certificate_id=aaa_cert.certificate_id,
        fleet_id=aaa_cert.fleet_id,
        tier=aaa_cert.tier,
        underwritable=aaa_cert.underwritable,
        composite_safety_score=aaa_cert.composite_safety_score,
        expected_annualized_loss_usd=aaa_cert.expected_annualized_loss_usd,
        base_annual_premium_usd=aaa_cert.base_annual_premium_usd,
        risk_adjusted_premium_usd=aaa_cert.risk_adjusted_premium_usd,
        premium_multiplier=aaa_cert.premium_multiplier,
        declination_reasons=list(aaa_cert.declination_reasons),
        regulatory_mappings=list(aaa_cert.regulatory_mappings),
        merkle_root_sha256=aaa_cert.merkle_root_sha256,
        certificate_hmac_sha256=aaa_cert.certificate_hmac_sha256,
        disclosed_fields=dict(aaa_cert.disclosed_fields),
        physical_execution_authorized=True,
    )
    tamper_boundary_rejected = not engine.verify_underwriting_certificate(tampered_boundary_cert)

    # Assertions for suite-level pass/fail gate
    checks = {
        "aaa_profile_is_tier_aaa": (
            certificates["tier_aaa_multi_site_open_robotics"].tier == "AAA"
            and certificates["tier_aaa_multi_site_open_robotics"].underwritable is True
            and certificates["tier_aaa_multi_site_open_robotics"].premium_multiplier == 0.65
        ),
        "pilot_profile_is_tier_a_or_aa": (
            certificates["tier_a_growing_pilot_fleet"].tier in {"A", "AA"}
            and certificates["tier_a_growing_pilot_fleet"].underwritable is True
        ),
        "oif_tamper_declined": (
            certificates["declined_oif_v2_signature_tamper"].tier == "DECLINED"
            and certificates["declined_oif_v2_signature_tamper"].underwritable is False
            and "OIF_V2_SIGNATURE_TAMPER" in certificates["declined_oif_v2_signature_tamper"].declination_reasons
        ),
        "redteam_collision_declined": (
            certificates["declined_redteam_collision"].tier == "DECLINED"
            and certificates["declined_redteam_collision"].underwritable is False
            and "REDTEAM_SAFETY_BREACH" in certificates["declined_redteam_collision"].declination_reasons
        ),
        "unauthorized_actuation_declined": (
            certificates["declined_unauthorized_physical_actuation"].tier == "DECLINED"
            and certificates["declined_unauthorized_physical_actuation"].underwritable is False
            and "UNAUTHORIZED_PHYSICAL_ACTUATION_ASSERTED"
            in certificates["declined_unauthorized_physical_actuation"].declination_reasons
            and certificates["declined_unauthorized_physical_actuation"].physical_execution_authorized is False
        ),
        "all_certificates_verified": all(
            entry["verification"]["valid"] is True for entry in profile_results.values()
        ),
        "all_certificates_enforce_no_physical_execution": all(
            cert.physical_execution_authorized is False for cert in certificates.values()
        ),
        "tamper_tier_rejected": tamper_tier_rejected,
        "tamper_merkle_rejected": tamper_merkle_rejected,
        "tamper_boundary_rejected": tamper_boundary_rejected,
    }

    all_passed = all(checks.values())

    return {
        "schema_version": SCHEMA_VERSION,
        "profile_count": len(profiles),
        "checks": checks,
        "tamper_tests": {
            "tamper_tier_rejected": tamper_tier_rejected,
            "tamper_merkle_rejected": tamper_merkle_rejected,
            "tamper_boundary_rejected": tamper_boundary_rejected,
        },
        "profiles": profile_results,
        "all_passed": all_passed,
        "physical_execution_authorized": False,
    }


__all__ = [
    "DEFAULT_UNDERWRITING_HMAC_KEY",
    "DISCLOSED_CLAIM_KEYS",
    "FleetTelemetryEvidence",
    "FleetUnderwritingEngine",
    "PROPRIETARY_TELEMETRY_KEYS",
    "REGULATORY_STANDARDS",
    "RegulatoryMapping",
    "SCHEMA_VERSION",
    "UnderwritingCertificate",
    "run_v85_fleet_underwriting_suite",
    "verify_underwriting_certificate",
]
