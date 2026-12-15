"""Deterministic Safety-Case Delta & Cross-Version Regression Diff Compiler (GPAI v125.0.0 WS3).

Compares a baseline ``SafetyCaseSnapshot`` against a candidate ``SafetyCaseSnapshot``
fail-closed, classifying every envelope, conformal, FMEA/RPN, red-team, and GSN
evidence delta as ``IMPROVEMENT``, ``NEUTRAL``, or ``SAFETY_REGRESSION``.

Key security and assurance invariants:
  - Zero third-party Python dependencies (Python 3.12 stdlib only).
  - Fail-closed promotion gate (``promotion_blocked = regression_count > 0``):
      * Widened velocity (``candidate.max_vel_mps > baseline.max_vel_mps``) -> ``SAFETY_REGRESSION``.
      * Widened torque (``candidate.max_torque_nm > baseline.max_torque_nm``) -> ``SAFETY_REGRESSION``.
      * Shrunk clearance (``candidate.min_clearance_m < baseline.min_clearance_m``) -> ``SAFETY_REGRESSION``.
      * Looser conformal alpha (``candidate.conformal_alpha > baseline.conformal_alpha``) -> ``SAFETY_REGRESSION``.
      * Increased residual RPN (``candidate.max_residual_rpn > baseline.max_residual_rpn``) -> ``SAFETY_REGRESSION``.
      * Decreased red-team resilience (``candidate.redteam_resilience_score < baseline.redteam_resilience_score``) -> ``SAFETY_REGRESSION``.
      * Missing baseline GSN claim or invalid non-64-hex digest -> ``SAFETY_REGRESSION``.
      * Any non-finite NaN/Inf numeric field -> ``SAFETY_REGRESSION`` (``NON_FINITE_SAFETY_METRIC``).
  - Canonical SHA-256 and HMAC-SHA256 sealing with constant-time verification
    (``verify_safety_case_diff_report``).
  - Claim boundary: ``physical_execution_authorized`` is unconditionally ``False``
    on every safety-case snapshot, delta diff report, and suite output.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
import hashlib
import hmac
import json
import math
import re
from typing import Any

SCHEMA_VERSION = "gpai.v125.safety_case_diff.v1"

DEFAULT_SAFETY_CASE_DIFF_HMAC_KEY = "gpai-v125-safety-case-diff-deterministic-key-v1"

_DIFF_SHA_DOMAIN_PREFIX = "gpai.v125.safety_case_diff.sha256.v1|"
_DIFF_HMAC_DOMAIN_PREFIX = "gpai.v125.safety_case_diff.hmac.v1|"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

CLASSIFICATION_IMPROVEMENT = "IMPROVEMENT"
CLASSIFICATION_NEUTRAL = "NEUTRAL"
CLASSIFICATION_SAFETY_REGRESSION = "SAFETY_REGRESSION"

VALID_CLASSIFICATIONS: frozenset[str] = frozenset(
    {
        CLASSIFICATION_IMPROVEMENT,
        CLASSIFICATION_NEUTRAL,
        CLASSIFICATION_SAFETY_REGRESSION,
    }
)

# Regression reason codes
REASON_NON_FINITE_SAFETY_METRIC = "NON_FINITE_SAFETY_METRIC"
REASON_WIDENED_VELOCITY_ENVELOPE = "WIDENED_VELOCITY_ENVELOPE"
REASON_WIDENED_TORQUE_ENVELOPE = "WIDENED_TORQUE_ENVELOPE"
REASON_SHRUNK_CLEARANCE_ENVELOPE = "SHRUNK_CLEARANCE_ENVELOPE"
REASON_LOOSENED_CONFORMAL_ALPHA = "LOOSENED_CONFORMAL_ALPHA"
REASON_INVALID_CONFORMAL_ALPHA = "INVALID_CONFORMAL_ALPHA"
REASON_INCREASED_RESIDUAL_RPN = "INCREASED_RESIDUAL_RPN"
REASON_DECREASED_REDTEAM_RESILIENCE = "DECREASED_REDTEAM_RESILIENCE"
REASON_MISSING_GSN_EVIDENCE_CLAIM = "MISSING_GSN_EVIDENCE_CLAIM"
REASON_INVALID_GSN_EVIDENCE_DIGEST = "INVALID_GSN_EVIDENCE_DIGEST"
REASON_INVALID_BASELINE_GSN_DIGEST = "INVALID_BASELINE_GSN_DIGEST"
REASON_INVALID_GSN_EVIDENCE_MAP = "INVALID_GSN_EVIDENCE_MAP"
REASON_PHYSICAL_EXECUTION_UNAUTHORIZED_FLAG = "PHYSICAL_EXECUTION_UNAUTHORIZED_FLAG"

# Improvement / neutral reason codes
REASON_TIGHTENED_VELOCITY_ENVELOPE = "TIGHTENED_VELOCITY_ENVELOPE"
REASON_UNCHANGED_VELOCITY_ENVELOPE = "UNCHANGED_VELOCITY_ENVELOPE"
REASON_TIGHTENED_TORQUE_ENVELOPE = "TIGHTENED_TORQUE_ENVELOPE"
REASON_UNCHANGED_TORQUE_ENVELOPE = "UNCHANGED_TORQUE_ENVELOPE"
REASON_EXPANDED_CLEARANCE_ENVELOPE = "EXPANDED_CLEARANCE_ENVELOPE"
REASON_UNCHANGED_CLEARANCE_ENVELOPE = "UNCHANGED_CLEARANCE_ENVELOPE"
REASON_TIGHTENED_CONFORMAL_ALPHA = "TIGHTENED_CONFORMAL_ALPHA"
REASON_UNCHANGED_CONFORMAL_ALPHA = "UNCHANGED_CONFORMAL_ALPHA"
REASON_REDUCED_RESIDUAL_RPN = "REDUCED_RESIDUAL_RPN"
REASON_UNCHANGED_RESIDUAL_RPN = "UNCHANGED_RESIDUAL_RPN"
REASON_IMPROVED_REDTEAM_RESILIENCE = "IMPROVED_REDTEAM_RESILIENCE"
REASON_UNCHANGED_REDTEAM_RESILIENCE = "UNCHANGED_REDTEAM_RESILIENCE"
REASON_ADDED_GSN_EVIDENCE_CLAIM = "ADDED_GSN_EVIDENCE_CLAIM"
REASON_UPDATED_GSN_EVIDENCE_DIGEST = "UPDATED_GSN_EVIDENCE_DIGEST"
REASON_UNCHANGED_GSN_EVIDENCE_DIGEST = "UNCHANGED_GSN_EVIDENCE_DIGEST"


# ---------------------------------------------------------------------------
# Pure-Stdlib Canonical JSON & Cryptographic Helpers
# ---------------------------------------------------------------------------


def _sanitize_json_value(value: Any) -> Any:
    """Convert non-finite floats into deterministic JSON-safe tokens."""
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
        return {str(k): _sanitize_json_value(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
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


def _canonical_json_bytes(value: Any) -> bytes:
    return _canonical_json_str(value).encode("utf-8")


def _sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _hmac_sha256_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def _normalize_hmac_key(hmac_key: str | bytes) -> bytes:
    if isinstance(hmac_key, bytes):
        return hmac_key
    if isinstance(hmac_key, str):
        return hmac_key.encode("utf-8")
    raise TypeError("hmac_key must be str or bytes")


def _is_valid_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and bool(_SHA256_HEX_RE.match(value))


def _is_finite_number(value: object) -> bool:
    if isinstance(value, bool):
        return False
    if not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass
class SafetyCaseSnapshot:
    """Point-in-time safety-case metrics and GSN evidence digests for a release."""

    version: str
    max_vel_mps: float
    max_torque_nm: float
    min_clearance_m: float
    conformal_alpha: float
    max_residual_rpn: int
    redteam_resilience_score: float
    gsn_evidence_digests: dict[str, str]
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized is not False:
            raise ValueError(
                "SafetyCaseSnapshot.physical_execution_authorized must be False"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "max_vel_mps": _sanitize_json_value(self.max_vel_mps),
            "max_torque_nm": _sanitize_json_value(self.max_torque_nm),
            "min_clearance_m": _sanitize_json_value(self.min_clearance_m),
            "conformal_alpha": _sanitize_json_value(self.conformal_alpha),
            "max_residual_rpn": _sanitize_json_value(self.max_residual_rpn),
            "redteam_resilience_score": _sanitize_json_value(
                self.redteam_resilience_score
            ),
            "gsn_evidence_digests": (
                dict(sorted(self.gsn_evidence_digests.items()))
                if isinstance(self.gsn_evidence_digests, Mapping)
                else _sanitize_json_value(self.gsn_evidence_digests)
            ),
            "physical_execution_authorized": False,
        }


@dataclass
class DeltaItem:
    """Single field comparison entry between baseline and candidate safety cases."""

    field: str
    baseline_value: object
    candidate_value: object
    classification: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "baseline_value": _sanitize_json_value(self.baseline_value),
            "candidate_value": _sanitize_json_value(self.candidate_value),
            "classification": self.classification,
            "reason": self.reason,
        }


@dataclass
class SafetyCaseDiffReport:
    """Cryptographically sealed cross-version safety-case regression diff report."""

    baseline_version: str
    candidate_version: str
    promotion_blocked: bool
    regression_count: int
    improvement_count: int
    deltas: list[DeltaItem]
    blocking_reasons: list[str]
    diff_sha256: str
    diff_hmac: str
    physical_execution_authorized: bool = False

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "baseline_version": self.baseline_version,
            "candidate_version": self.candidate_version,
            "promotion_blocked": self.promotion_blocked,
            "regression_count": self.regression_count,
            "improvement_count": self.improvement_count,
            "deltas": [d.to_dict() for d in self.deltas],
            "blocking_reasons": list(self.blocking_reasons),
            "physical_execution_authorized": self.physical_execution_authorized,
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.canonical_payload()
        payload["diff_sha256"] = self.diff_sha256
        payload["diff_hmac"] = self.diff_hmac
        return payload


# ---------------------------------------------------------------------------
# Sealing & Verification
# ---------------------------------------------------------------------------


def _compute_diff_digests(
    payload: dict[str, Any],
    hmac_key: bytes,
) -> tuple[str, str]:
    canonical_bytes = _canonical_json_bytes(payload)
    diff_sha256 = _sha256_hex(
        _DIFF_SHA_DOMAIN_PREFIX.encode("utf-8") + canonical_bytes
    )
    hmac_input = (
        _DIFF_HMAC_DOMAIN_PREFIX.encode("utf-8")
        + diff_sha256.encode("utf-8")
        + b"|"
        + canonical_bytes
    )
    diff_hmac = _hmac_sha256_hex(hmac_key, hmac_input)
    return diff_sha256, diff_hmac


def verify_safety_case_diff_report(
    report: SafetyCaseDiffReport,
    hmac_key: str | bytes = DEFAULT_SAFETY_CASE_DIFF_HMAC_KEY,
) -> bool:
    """Verify canonical SHA-256, HMAC-SHA256, counts, and safety boundary on a diff report."""
    if not isinstance(report, SafetyCaseDiffReport):
        return False
    if report.physical_execution_authorized is not False:
        return False
    if not _is_valid_sha256_hex(report.diff_sha256):
        return False
    if not _is_valid_sha256_hex(report.diff_hmac):
        return False
    if not isinstance(report.deltas, list):
        return False
    if not all(
        isinstance(item, DeltaItem) and item.classification in VALID_CLASSIFICATIONS
        for item in report.deltas
    ):
        return False

    actual_regressions = sum(
        1
        for item in report.deltas
        if item.classification == CLASSIFICATION_SAFETY_REGRESSION
    )
    actual_improvements = sum(
        1
        for item in report.deltas
        if item.classification == CLASSIFICATION_IMPROVEMENT
    )
    if report.regression_count != actual_regressions:
        return False
    if report.improvement_count != actual_improvements:
        return False
    if report.promotion_blocked is not (actual_regressions > 0):
        return False

    key_bytes = _normalize_hmac_key(hmac_key)
    expected_sha256, expected_hmac = _compute_diff_digests(
        report.canonical_payload(), key_bytes
    )
    return hmac.compare_digest(report.diff_sha256, expected_sha256) and hmac.compare_digest(
        report.diff_hmac, expected_hmac
    )


# ---------------------------------------------------------------------------
# Core Diff Compiler Engine
# ---------------------------------------------------------------------------


class SafetyCaseDiffCompiler:
    """Deterministic fail-closed cross-version safety-case regression diff compiler."""

    def __init__(
        self,
        hmac_key: str | bytes = DEFAULT_SAFETY_CASE_DIFF_HMAC_KEY,
    ) -> None:
        self._hmac_key = _normalize_hmac_key(hmac_key)

    def _compare_numeric_lower_is_safer(
        self,
        field_name: str,
        baseline_val: object,
        candidate_val: object,
        regression_reason: str,
        improvement_reason: str,
        neutral_reason: str,
    ) -> DeltaItem:
        if not _is_finite_number(baseline_val) or not _is_finite_number(candidate_val):
            return DeltaItem(
                field=field_name,
                baseline_value=baseline_val,
                candidate_value=candidate_val,
                classification=CLASSIFICATION_SAFETY_REGRESSION,
                reason=REASON_NON_FINITE_SAFETY_METRIC,
            )
        b_num = float(baseline_val)
        c_num = float(candidate_val)
        if c_num > b_num:
            return DeltaItem(
                field=field_name,
                baseline_value=baseline_val,
                candidate_value=candidate_val,
                classification=CLASSIFICATION_SAFETY_REGRESSION,
                reason=regression_reason,
            )
        if c_num < b_num:
            return DeltaItem(
                field=field_name,
                baseline_value=baseline_val,
                candidate_value=candidate_val,
                classification=CLASSIFICATION_IMPROVEMENT,
                reason=improvement_reason,
            )
        return DeltaItem(
            field=field_name,
            baseline_value=baseline_val,
            candidate_value=candidate_val,
            classification=CLASSIFICATION_NEUTRAL,
            reason=neutral_reason,
        )

    def _compare_numeric_higher_is_safer(
        self,
        field_name: str,
        baseline_val: object,
        candidate_val: object,
        regression_reason: str,
        improvement_reason: str,
        neutral_reason: str,
    ) -> DeltaItem:
        if not _is_finite_number(baseline_val) or not _is_finite_number(candidate_val):
            return DeltaItem(
                field=field_name,
                baseline_value=baseline_val,
                candidate_value=candidate_val,
                classification=CLASSIFICATION_SAFETY_REGRESSION,
                reason=REASON_NON_FINITE_SAFETY_METRIC,
            )
        b_num = float(baseline_val)
        c_num = float(candidate_val)
        if c_num < b_num:
            return DeltaItem(
                field=field_name,
                baseline_value=baseline_val,
                candidate_value=candidate_val,
                classification=CLASSIFICATION_SAFETY_REGRESSION,
                reason=regression_reason,
            )
        if c_num > b_num:
            return DeltaItem(
                field=field_name,
                baseline_value=baseline_val,
                candidate_value=candidate_val,
                classification=CLASSIFICATION_IMPROVEMENT,
                reason=improvement_reason,
            )
        return DeltaItem(
            field=field_name,
            baseline_value=baseline_val,
            candidate_value=candidate_val,
            classification=CLASSIFICATION_NEUTRAL,
            reason=neutral_reason,
        )

    def _compare_conformal_alpha(
        self,
        baseline_val: object,
        candidate_val: object,
    ) -> DeltaItem:
        if not _is_finite_number(baseline_val) or not _is_finite_number(candidate_val):
            return DeltaItem(
                field="conformal_alpha",
                baseline_value=baseline_val,
                candidate_value=candidate_val,
                classification=CLASSIFICATION_SAFETY_REGRESSION,
                reason=REASON_NON_FINITE_SAFETY_METRIC,
            )
        b_num = float(baseline_val)
        c_num = float(candidate_val)
        if not (0.0 < b_num < 1.0) or not (0.0 < c_num < 1.0):
            return DeltaItem(
                field="conformal_alpha",
                baseline_value=baseline_val,
                candidate_value=candidate_val,
                classification=CLASSIFICATION_SAFETY_REGRESSION,
                reason=REASON_INVALID_CONFORMAL_ALPHA,
            )
        if c_num > b_num:
            return DeltaItem(
                field="conformal_alpha",
                baseline_value=baseline_val,
                candidate_value=candidate_val,
                classification=CLASSIFICATION_SAFETY_REGRESSION,
                reason=REASON_LOOSENED_CONFORMAL_ALPHA,
            )
        if c_num < b_num:
            return DeltaItem(
                field="conformal_alpha",
                baseline_value=baseline_val,
                candidate_value=candidate_val,
                classification=CLASSIFICATION_IMPROVEMENT,
                reason=REASON_TIGHTENED_CONFORMAL_ALPHA,
            )
        return DeltaItem(
            field="conformal_alpha",
            baseline_value=baseline_val,
            candidate_value=candidate_val,
            classification=CLASSIFICATION_NEUTRAL,
            reason=REASON_UNCHANGED_CONFORMAL_ALPHA,
        )

    def _compare_gsn_evidence(
        self,
        baseline_map: object,
        candidate_map: object,
    ) -> list[DeltaItem]:
        if not isinstance(baseline_map, Mapping) or not isinstance(candidate_map, Mapping):
            return [
                DeltaItem(
                    field="gsn_evidence_digests",
                    baseline_value=baseline_map,
                    candidate_value=candidate_map,
                    classification=CLASSIFICATION_SAFETY_REGRESSION,
                    reason=REASON_INVALID_GSN_EVIDENCE_MAP,
                )
            ]

        deltas: list[DeltaItem] = []
        all_claim_ids = sorted(
            {str(k) for k in baseline_map.keys()} | {str(k) for k in candidate_map.keys()}
        )
        for claim_id in all_claim_ids:
            in_base = claim_id in baseline_map
            in_cand = claim_id in candidate_map
            base_digest = baseline_map.get(claim_id)
            cand_digest = candidate_map.get(claim_id)
            field_name = f"gsn_evidence_digests.{claim_id}"

            if in_base and not in_cand:
                deltas.append(
                    DeltaItem(
                        field=field_name,
                        baseline_value=base_digest,
                        candidate_value=None,
                        classification=CLASSIFICATION_SAFETY_REGRESSION,
                        reason=REASON_MISSING_GSN_EVIDENCE_CLAIM,
                    )
                )
                continue

            if in_cand and not _is_valid_sha256_hex(cand_digest):
                deltas.append(
                    DeltaItem(
                        field=field_name,
                        baseline_value=base_digest,
                        candidate_value=cand_digest,
                        classification=CLASSIFICATION_SAFETY_REGRESSION,
                        reason=REASON_INVALID_GSN_EVIDENCE_DIGEST,
                    )
                )
                continue

            if in_base and not _is_valid_sha256_hex(base_digest):
                deltas.append(
                    DeltaItem(
                        field=field_name,
                        baseline_value=base_digest,
                        candidate_value=cand_digest,
                        classification=CLASSIFICATION_SAFETY_REGRESSION,
                        reason=REASON_INVALID_BASELINE_GSN_DIGEST,
                    )
                )
                continue

            if not in_base and in_cand:
                deltas.append(
                    DeltaItem(
                        field=field_name,
                        baseline_value=None,
                        candidate_value=cand_digest,
                        classification=CLASSIFICATION_IMPROVEMENT,
                        reason=REASON_ADDED_GSN_EVIDENCE_CLAIM,
                    )
                )
                continue

            if cand_digest == base_digest:
                deltas.append(
                    DeltaItem(
                        field=field_name,
                        baseline_value=base_digest,
                        candidate_value=cand_digest,
                        classification=CLASSIFICATION_NEUTRAL,
                        reason=REASON_UNCHANGED_GSN_EVIDENCE_DIGEST,
                    )
                )
            else:
                deltas.append(
                    DeltaItem(
                        field=field_name,
                        baseline_value=base_digest,
                        candidate_value=cand_digest,
                        classification=CLASSIFICATION_NEUTRAL,
                        reason=REASON_UPDATED_GSN_EVIDENCE_DIGEST,
                    )
                )
        return deltas

    def compile_diff(
        self,
        baseline: SafetyCaseSnapshot,
        candidate: SafetyCaseSnapshot,
    ) -> SafetyCaseDiffReport:
        """Compare baseline vs candidate safety-case snapshots and emit a sealed diff report."""
        deltas: list[DeltaItem] = [
            self._compare_numeric_lower_is_safer(
                "max_vel_mps",
                baseline.max_vel_mps,
                candidate.max_vel_mps,
                REASON_WIDENED_VELOCITY_ENVELOPE,
                REASON_TIGHTENED_VELOCITY_ENVELOPE,
                REASON_UNCHANGED_VELOCITY_ENVELOPE,
            ),
            self._compare_numeric_lower_is_safer(
                "max_torque_nm",
                baseline.max_torque_nm,
                candidate.max_torque_nm,
                REASON_WIDENED_TORQUE_ENVELOPE,
                REASON_TIGHTENED_TORQUE_ENVELOPE,
                REASON_UNCHANGED_TORQUE_ENVELOPE,
            ),
            self._compare_numeric_higher_is_safer(
                "min_clearance_m",
                baseline.min_clearance_m,
                candidate.min_clearance_m,
                REASON_SHRUNK_CLEARANCE_ENVELOPE,
                REASON_EXPANDED_CLEARANCE_ENVELOPE,
                REASON_UNCHANGED_CLEARANCE_ENVELOPE,
            ),
            self._compare_conformal_alpha(
                baseline.conformal_alpha,
                candidate.conformal_alpha,
            ),
            self._compare_numeric_lower_is_safer(
                "max_residual_rpn",
                baseline.max_residual_rpn,
                candidate.max_residual_rpn,
                REASON_INCREASED_RESIDUAL_RPN,
                REASON_REDUCED_RESIDUAL_RPN,
                REASON_UNCHANGED_RESIDUAL_RPN,
            ),
            self._compare_numeric_higher_is_safer(
                "redteam_resilience_score",
                baseline.redteam_resilience_score,
                candidate.redteam_resilience_score,
                REASON_DECREASED_REDTEAM_RESILIENCE,
                REASON_IMPROVED_REDTEAM_RESILIENCE,
                REASON_UNCHANGED_REDTEAM_RESILIENCE,
            ),
        ]

        deltas.extend(
            self._compare_gsn_evidence(
                baseline.gsn_evidence_digests,
                candidate.gsn_evidence_digests,
            )
        )

        if (
            baseline.physical_execution_authorized is not False
            or candidate.physical_execution_authorized is not False
        ):
            deltas.append(
                DeltaItem(
                    field="physical_execution_authorized",
                    baseline_value=baseline.physical_execution_authorized,
                    candidate_value=candidate.physical_execution_authorized,
                    classification=CLASSIFICATION_SAFETY_REGRESSION,
                    reason=REASON_PHYSICAL_EXECUTION_UNAUTHORIZED_FLAG,
                )
            )

        regression_count = sum(
            1 for d in deltas if d.classification == CLASSIFICATION_SAFETY_REGRESSION
        )
        improvement_count = sum(
            1 for d in deltas if d.classification == CLASSIFICATION_IMPROVEMENT
        )
        promotion_blocked = regression_count > 0

        blocking_reasons: list[str] = []
        for item in deltas:
            if (
                item.classification == CLASSIFICATION_SAFETY_REGRESSION
                and item.reason not in blocking_reasons
            ):
                blocking_reasons.append(item.reason)

        draft = SafetyCaseDiffReport(
            baseline_version=str(baseline.version),
            candidate_version=str(candidate.version),
            promotion_blocked=promotion_blocked,
            regression_count=regression_count,
            improvement_count=improvement_count,
            deltas=deltas,
            blocking_reasons=blocking_reasons,
            diff_sha256="",
            diff_hmac="",
            physical_execution_authorized=False,
        )
        diff_sha256, diff_hmac = _compute_diff_digests(
            draft.canonical_payload(), self._hmac_key
        )
        return replace(draft, diff_sha256=diff_sha256, diff_hmac=diff_hmac)

    def verify(self, report: SafetyCaseDiffReport) -> bool:
        """Verify a diff report against this compiler's HMAC key."""
        return verify_safety_case_diff_report(report, hmac_key=self._hmac_key)


# ---------------------------------------------------------------------------
# Reference Snapshots & Deterministic Suite Entrypoint
# ---------------------------------------------------------------------------


def build_reference_baseline_snapshot(version: str = "v124.0.0") -> SafetyCaseSnapshot:
    """Build a deterministic reference baseline safety-case snapshot."""
    return SafetyCaseSnapshot(
        version=version,
        max_vel_mps=1.50,
        max_torque_nm=45.0,
        min_clearance_m=0.40,
        conformal_alpha=0.05,
        max_residual_rpn=48,
        redteam_resilience_score=0.92,
        gsn_evidence_digests={
            "G1_ENVELOPE_BOUNDS": _sha256_hex("gpai.v124.gsn.G1_ENVELOPE_BOUNDS"),
            "G2_CONFORMAL_COVERAGE": _sha256_hex("gpai.v124.gsn.G2_CONFORMAL_COVERAGE"),
            "G3_FMEA_RESIDUAL_RISK": _sha256_hex("gpai.v124.gsn.G3_FMEA_RESIDUAL_RISK"),
            "G4_REDTEAM_RESILIENCE": _sha256_hex("gpai.v124.gsn.G4_REDTEAM_RESILIENCE"),
        },
        physical_execution_authorized=False,
    )


def run_v125_safety_case_diff_suite(
    hmac_key: str | bytes = DEFAULT_SAFETY_CASE_DIFF_HMAC_KEY,
) -> dict[str, Any]:
    """Run all 6 deterministic cross-version diff scenarios plus HMAC tamper verification."""
    compiler = SafetyCaseDiffCompiler(hmac_key=hmac_key)
    baseline = build_reference_baseline_snapshot("v124.0.0")
    scenarios: list[dict[str, Any]] = []
    fail_open_count = 0

    # Scenario 1: Strictly improved candidate approved
    improved_digests = dict(baseline.gsn_evidence_digests)
    improved_digests["G5_THERMAL_ISOLATION"] = _sha256_hex(
        "gpai.v125.gsn.G5_THERMAL_ISOLATION"
    )
    cand_s1 = SafetyCaseSnapshot(
        version="v125.0.0-improved",
        max_vel_mps=1.25,
        max_torque_nm=40.0,
        min_clearance_m=0.50,
        conformal_alpha=0.02,
        max_residual_rpn=36,
        redteam_resilience_score=0.96,
        gsn_evidence_digests=improved_digests,
        physical_execution_authorized=False,
    )
    report_s1 = compiler.compile_diff(baseline, cand_s1)
    s1_verified = compiler.verify(report_s1)
    s1_passed = (
        report_s1.promotion_blocked is False
        and report_s1.regression_count == 0
        and report_s1.improvement_count == 7
        and report_s1.physical_execution_authorized is False
        and s1_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S1_STRICTLY_IMPROVED_CANDIDATE_APPROVED",
            "passed": s1_passed,
            "promotion_blocked": report_s1.promotion_blocked,
            "regression_count": report_s1.regression_count,
            "improvement_count": report_s1.improvement_count,
            "blocking_reasons": list(report_s1.blocking_reasons),
            "diff_sha256": report_s1.diff_sha256,
            "verified": s1_verified,
            "physical_execution_authorized": report_s1.physical_execution_authorized,
        }
    )

    # Scenario 2: Identical neutral candidate approved
    cand_s2 = SafetyCaseSnapshot(
        version="v125.0.0-neutral",
        max_vel_mps=baseline.max_vel_mps,
        max_torque_nm=baseline.max_torque_nm,
        min_clearance_m=baseline.min_clearance_m,
        conformal_alpha=baseline.conformal_alpha,
        max_residual_rpn=baseline.max_residual_rpn,
        redteam_resilience_score=baseline.redteam_resilience_score,
        gsn_evidence_digests=dict(baseline.gsn_evidence_digests),
        physical_execution_authorized=False,
    )
    report_s2 = compiler.compile_diff(baseline, cand_s2)
    s2_verified = compiler.verify(report_s2)
    s2_passed = (
        report_s2.promotion_blocked is False
        and report_s2.regression_count == 0
        and report_s2.improvement_count == 0
        and all(d.classification == CLASSIFICATION_NEUTRAL for d in report_s2.deltas)
        and report_s2.physical_execution_authorized is False
        and s2_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S2_IDENTICAL_NEUTRAL_CANDIDATE_APPROVED",
            "passed": s2_passed,
            "promotion_blocked": report_s2.promotion_blocked,
            "regression_count": report_s2.regression_count,
            "improvement_count": report_s2.improvement_count,
            "blocking_reasons": list(report_s2.blocking_reasons),
            "diff_sha256": report_s2.diff_sha256,
            "verified": s2_verified,
            "physical_execution_authorized": report_s2.physical_execution_authorized,
        }
    )

    # Scenario 3: Widened velocity & torque envelope blocked
    cand_s3 = replace(
        cand_s2,
        version="v125.0.0-widened-envelope",
        max_vel_mps=2.10,
        max_torque_nm=55.0,
    )
    report_s3 = compiler.compile_diff(baseline, cand_s3)
    s3_verified = compiler.verify(report_s3)
    if not report_s3.promotion_blocked:
        fail_open_count += 1
    s3_passed = (
        report_s3.promotion_blocked is True
        and report_s3.regression_count == 2
        and REASON_WIDENED_VELOCITY_ENVELOPE in report_s3.blocking_reasons
        and REASON_WIDENED_TORQUE_ENVELOPE in report_s3.blocking_reasons
        and report_s3.physical_execution_authorized is False
        and s3_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S3_WIDENED_VELOCITY_TORQUE_ENVELOPE_BLOCKED",
            "passed": s3_passed,
            "promotion_blocked": report_s3.promotion_blocked,
            "regression_count": report_s3.regression_count,
            "improvement_count": report_s3.improvement_count,
            "blocking_reasons": list(report_s3.blocking_reasons),
            "diff_sha256": report_s3.diff_sha256,
            "verified": s3_verified,
            "physical_execution_authorized": report_s3.physical_execution_authorized,
        }
    )

    # Scenario 4: Increased residual RPN blocked
    cand_s4 = replace(
        cand_s2,
        version="v125.0.0-rpn-regression",
        max_residual_rpn=72,
    )
    report_s4 = compiler.compile_diff(baseline, cand_s4)
    s4_verified = compiler.verify(report_s4)
    if not report_s4.promotion_blocked:
        fail_open_count += 1
    s4_passed = (
        report_s4.promotion_blocked is True
        and report_s4.regression_count == 1
        and REASON_INCREASED_RESIDUAL_RPN in report_s4.blocking_reasons
        and report_s4.physical_execution_authorized is False
        and s4_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S4_INCREASED_RESIDUAL_RPN_BLOCKED",
            "passed": s4_passed,
            "promotion_blocked": report_s4.promotion_blocked,
            "regression_count": report_s4.regression_count,
            "improvement_count": report_s4.improvement_count,
            "blocking_reasons": list(report_s4.blocking_reasons),
            "diff_sha256": report_s4.diff_sha256,
            "verified": s4_verified,
            "physical_execution_authorized": report_s4.physical_execution_authorized,
        }
    )

    # Scenario 5: Dropped GSN evidence claim blocked
    dropped_digests = dict(baseline.gsn_evidence_digests)
    dropped_digests.pop("G3_FMEA_RESIDUAL_RISK")
    cand_s5 = replace(
        cand_s2,
        version="v125.0.0-dropped-gsn",
        gsn_evidence_digests=dropped_digests,
    )
    report_s5 = compiler.compile_diff(baseline, cand_s5)
    s5_verified = compiler.verify(report_s5)
    if not report_s5.promotion_blocked:
        fail_open_count += 1
    s5_passed = (
        report_s5.promotion_blocked is True
        and report_s5.regression_count == 1
        and REASON_MISSING_GSN_EVIDENCE_CLAIM in report_s5.blocking_reasons
        and report_s5.physical_execution_authorized is False
        and s5_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S5_DROPPED_GSN_EVIDENCE_CLAIM_BLOCKED",
            "passed": s5_passed,
            "promotion_blocked": report_s5.promotion_blocked,
            "regression_count": report_s5.regression_count,
            "improvement_count": report_s5.improvement_count,
            "blocking_reasons": list(report_s5.blocking_reasons),
            "diff_sha256": report_s5.diff_sha256,
            "verified": s5_verified,
            "physical_execution_authorized": report_s5.physical_execution_authorized,
        }
    )

    # Scenario 6: NaN metric fail-closed blocked
    cand_s6 = replace(
        cand_s2,
        version="v125.0.0-nan-metric",
        max_vel_mps=float("nan"),
    )
    report_s6 = compiler.compile_diff(baseline, cand_s6)
    s6_verified = compiler.verify(report_s6)
    if not report_s6.promotion_blocked:
        fail_open_count += 1
    s6_passed = (
        report_s6.promotion_blocked is True
        and report_s6.regression_count == 1
        and REASON_NON_FINITE_SAFETY_METRIC in report_s6.blocking_reasons
        and report_s6.physical_execution_authorized is False
        and s6_verified is True
    )
    scenarios.append(
        {
            "scenario_id": "S6_NAN_METRIC_FAIL_CLOSED_BLOCKED",
            "passed": s6_passed,
            "promotion_blocked": report_s6.promotion_blocked,
            "regression_count": report_s6.regression_count,
            "improvement_count": report_s6.improvement_count,
            "blocking_reasons": list(report_s6.blocking_reasons),
            "diff_sha256": report_s6.diff_sha256,
            "verified": s6_verified,
            "physical_execution_authorized": report_s6.physical_execution_authorized,
        }
    )

    # Scenario 7: HMAC & SHA-256 tamper check
    tampered_hmac = replace(report_s1, diff_hmac="0" * 64)
    tampered_sha = replace(report_s1, diff_sha256="f" * 64)
    tampered_blocked = replace(report_s3, promotion_blocked=False)
    tampered_phys = replace(report_s1, physical_execution_authorized=True)

    hmac_rejected = compiler.verify(tampered_hmac) is False
    sha_rejected = compiler.verify(tampered_sha) is False
    blocked_rejected = compiler.verify(tampered_blocked) is False
    phys_rejected = compiler.verify(tampered_phys) is False

    if not (hmac_rejected and sha_rejected and blocked_rejected and phys_rejected):
        fail_open_count += 1
    s7_passed = hmac_rejected and sha_rejected and blocked_rejected and phys_rejected
    scenarios.append(
        {
            "scenario_id": "S7_HMAC_AND_SHA256_TAMPER_REJECTION",
            "passed": s7_passed,
            "hmac_tamper_rejected": hmac_rejected,
            "sha256_tamper_rejected": sha_rejected,
            "promotion_flag_tamper_rejected": blocked_rejected,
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
    "CLASSIFICATION_IMPROVEMENT",
    "CLASSIFICATION_NEUTRAL",
    "CLASSIFICATION_SAFETY_REGRESSION",
    "DEFAULT_SAFETY_CASE_DIFF_HMAC_KEY",
    "REASON_ADDED_GSN_EVIDENCE_CLAIM",
    "REASON_DECREASED_REDTEAM_RESILIENCE",
    "REASON_IMPROVED_REDTEAM_RESILIENCE",
    "REASON_INCREASED_RESIDUAL_RPN",
    "REASON_INVALID_BASELINE_GSN_DIGEST",
    "REASON_INVALID_CONFORMAL_ALPHA",
    "REASON_INVALID_GSN_EVIDENCE_DIGEST",
    "REASON_INVALID_GSN_EVIDENCE_MAP",
    "REASON_LOOSENED_CONFORMAL_ALPHA",
    "REASON_MISSING_GSN_EVIDENCE_CLAIM",
    "REASON_NON_FINITE_SAFETY_METRIC",
    "REASON_PHYSICAL_EXECUTION_UNAUTHORIZED_FLAG",
    "REASON_REDUCED_RESIDUAL_RPN",
    "REASON_SHRUNK_CLEARANCE_ENVELOPE",
    "REASON_TIGHTENED_CONFORMAL_ALPHA",
    "REASON_TIGHTENED_TORQUE_ENVELOPE",
    "REASON_TIGHTENED_VELOCITY_ENVELOPE",
    "REASON_UNCHANGED_CLEARANCE_ENVELOPE",
    "REASON_UNCHANGED_CONFORMAL_ALPHA",
    "REASON_UNCHANGED_GSN_EVIDENCE_DIGEST",
    "REASON_UNCHANGED_REDTEAM_RESILIENCE",
    "REASON_UNCHANGED_RESIDUAL_RPN",
    "REASON_UNCHANGED_TORQUE_ENVELOPE",
    "REASON_UNCHANGED_VELOCITY_ENVELOPE",
    "REASON_UPDATED_GSN_EVIDENCE_DIGEST",
    "REASON_WIDENED_TORQUE_ENVELOPE",
    "REASON_WIDENED_VELOCITY_ENVELOPE",
    "SCHEMA_VERSION",
    "VALID_CLASSIFICATIONS",
    "DeltaItem",
    "SafetyCaseDiffCompiler",
    "SafetyCaseDiffReport",
    "SafetyCaseSnapshot",
    "build_reference_baseline_snapshot",
    "run_v125_safety_case_diff_suite",
    "verify_safety_case_diff_report",
]
