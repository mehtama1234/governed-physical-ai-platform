"""Tests for GPAI v125.0.0 WS3: Deterministic Safety-Case Delta & Cross-Version Regression Diff Compiler."""

from __future__ import annotations

from dataclasses import replace
import hashlib
import json

import pytest

from gpai.compliance.safety_case_diff import (
    CLASSIFICATION_IMPROVEMENT,
    CLASSIFICATION_NEUTRAL,
    CLASSIFICATION_SAFETY_REGRESSION,
    REASON_DECREASED_REDTEAM_RESILIENCE,
    REASON_INCREASED_RESIDUAL_RPN,
    REASON_INVALID_GSN_EVIDENCE_DIGEST,
    REASON_LOOSENED_CONFORMAL_ALPHA,
    REASON_MISSING_GSN_EVIDENCE_CLAIM,
    REASON_NON_FINITE_SAFETY_METRIC,
    REASON_SHRUNK_CLEARANCE_ENVELOPE,
    REASON_WIDENED_TORQUE_ENVELOPE,
    REASON_WIDENED_VELOCITY_ENVELOPE,
    SCHEMA_VERSION,
    DeltaItem,
    SafetyCaseDiffCompiler,
    SafetyCaseSnapshot,
    build_reference_baseline_snapshot,
    run_v125_safety_case_diff_suite,
    verify_safety_case_diff_report,
)


def _digest(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def test_strictly_improved_candidate_approved() -> None:
    compiler = SafetyCaseDiffCompiler()
    baseline = build_reference_baseline_snapshot("v124.0.0")
    improved_digests = dict(baseline.gsn_evidence_digests)
    improved_digests["G5_THERMAL_GUARD"] = _digest("G5_THERMAL_GUARD")
    candidate = SafetyCaseSnapshot(
        version="v125.0.0",
        max_vel_mps=1.20,
        max_torque_nm=38.0,
        min_clearance_m=0.55,
        conformal_alpha=0.02,
        max_residual_rpn=30,
        redteam_resilience_score=0.97,
        gsn_evidence_digests=improved_digests,
        physical_execution_authorized=False,
    )

    report = compiler.compile_diff(baseline, candidate)

    assert report.promotion_blocked is False
    assert report.regression_count == 0
    assert report.improvement_count == 7
    assert report.blocking_reasons == []
    assert report.physical_execution_authorized is False
    assert verify_safety_case_diff_report(report) is True


def test_identical_neutral_candidate_approved() -> None:
    compiler = SafetyCaseDiffCompiler()
    baseline = build_reference_baseline_snapshot("v124.0.0")
    candidate = replace(
        baseline,
        version="v125.0.0",
        gsn_evidence_digests=dict(baseline.gsn_evidence_digests),
    )

    report = compiler.compile_diff(baseline, candidate)

    assert report.promotion_blocked is False
    assert report.regression_count == 0
    assert report.improvement_count == 0
    assert all(d.classification == CLASSIFICATION_NEUTRAL for d in report.deltas)
    assert report.physical_execution_authorized is False
    assert verify_safety_case_diff_report(report) is True


def test_widened_velocity_and_torque_envelope_blocked() -> None:
    compiler = SafetyCaseDiffCompiler()
    baseline = build_reference_baseline_snapshot("v124.0.0")
    candidate = replace(
        baseline,
        version="v125.0.0-envelope",
        max_vel_mps=2.00,
        max_torque_nm=60.0,
        gsn_evidence_digests=dict(baseline.gsn_evidence_digests),
    )

    report = compiler.compile_diff(baseline, candidate)

    assert report.promotion_blocked is True
    assert report.regression_count == 2
    assert REASON_WIDENED_VELOCITY_ENVELOPE in report.blocking_reasons
    assert REASON_WIDENED_TORQUE_ENVELOPE in report.blocking_reasons
    assert report.physical_execution_authorized is False
    assert verify_safety_case_diff_report(report) is True


def test_shrunk_clearance_looser_alpha_and_lower_redteam_blocked() -> None:
    compiler = SafetyCaseDiffCompiler()
    baseline = build_reference_baseline_snapshot("v124.0.0")
    candidate = replace(
        baseline,
        version="v125.0.0-multi-reg",
        min_clearance_m=0.25,
        conformal_alpha=0.10,
        redteam_resilience_score=0.80,
        gsn_evidence_digests=dict(baseline.gsn_evidence_digests),
    )

    report = compiler.compile_diff(baseline, candidate)

    assert report.promotion_blocked is True
    assert report.regression_count == 3
    assert REASON_SHRUNK_CLEARANCE_ENVELOPE in report.blocking_reasons
    assert REASON_LOOSENED_CONFORMAL_ALPHA in report.blocking_reasons
    assert REASON_DECREASED_REDTEAM_RESILIENCE in report.blocking_reasons
    assert report.physical_execution_authorized is False
    assert verify_safety_case_diff_report(report) is True


def test_increased_residual_rpn_blocked() -> None:
    compiler = SafetyCaseDiffCompiler()
    baseline = build_reference_baseline_snapshot("v124.0.0")
    candidate = replace(
        baseline,
        version="v125.0.0-rpn",
        max_residual_rpn=80,
        gsn_evidence_digests=dict(baseline.gsn_evidence_digests),
    )

    report = compiler.compile_diff(baseline, candidate)

    assert report.promotion_blocked is True
    assert report.regression_count == 1
    assert REASON_INCREASED_RESIDUAL_RPN in report.blocking_reasons
    assert report.physical_execution_authorized is False
    assert verify_safety_case_diff_report(report) is True


def test_dropped_gsn_evidence_claim_and_invalid_digest_blocked() -> None:
    compiler = SafetyCaseDiffCompiler()
    baseline = build_reference_baseline_snapshot("v124.0.0")

    dropped = dict(baseline.gsn_evidence_digests)
    dropped.pop("G2_CONFORMAL_COVERAGE")
    dropped["G4_REDTEAM_RESILIENCE"] = "not-a-valid-64-hex-digest"

    candidate = replace(
        baseline,
        version="v125.0.0-gsn-bad",
        gsn_evidence_digests=dropped,
    )

    report = compiler.compile_diff(baseline, candidate)

    assert report.promotion_blocked is True
    assert report.regression_count == 2
    assert REASON_MISSING_GSN_EVIDENCE_CLAIM in report.blocking_reasons
    assert REASON_INVALID_GSN_EVIDENCE_DIGEST in report.blocking_reasons
    assert report.physical_execution_authorized is False
    assert verify_safety_case_diff_report(report) is True


@pytest.mark.parametrize(
    "bad_value",
    [float("nan"), float("inf"), float("-inf")],
)
def test_non_finite_metrics_fail_closed_and_json_sealable(bad_value: float) -> None:
    compiler = SafetyCaseDiffCompiler()
    baseline = build_reference_baseline_snapshot("v124.0.0")
    candidate = replace(
        baseline,
        version="v125.0.0-non-finite",
        max_vel_mps=bad_value,
        gsn_evidence_digests=dict(baseline.gsn_evidence_digests),
    )

    report = compiler.compile_diff(baseline, candidate)

    assert report.promotion_blocked is True
    assert report.regression_count == 1
    assert REASON_NON_FINITE_SAFETY_METRIC in report.blocking_reasons
    assert report.physical_execution_authorized is False
    assert verify_safety_case_diff_report(report) is True

    # Must serialize strictly without NaN/Inf tokens in JSON
    serialized = json.dumps(report.to_dict(), allow_nan=False)
    assert "NON_FINITE:" in serialized


def test_hmac_sha256_and_payload_tamper_rejected() -> None:
    compiler = SafetyCaseDiffCompiler(hmac_key="custom-test-key-v125")
    baseline = build_reference_baseline_snapshot("v124.0.0")
    candidate = replace(
        baseline,
        version="v125.0.0-tamper-check",
        max_vel_mps=1.10,
        gsn_evidence_digests=dict(baseline.gsn_evidence_digests),
    )

    report = compiler.compile_diff(baseline, candidate)
    assert compiler.verify(report) is True

    # Wrong key rejected
    assert verify_safety_case_diff_report(report, hmac_key="wrong-key") is False
    # Tampered HMAC rejected
    assert compiler.verify(replace(report, diff_hmac="a" * 64)) is False
    # Tampered SHA-256 rejected
    assert compiler.verify(replace(report, diff_sha256="b" * 64)) is False
    # Tampered promotion_blocked rejected
    assert compiler.verify(replace(report, promotion_blocked=True)) is False
    # Tampered physical_execution_authorized rejected
    assert compiler.verify(replace(report, physical_execution_authorized=True)) is False
    # Tampered delta entry rejected
    mutated_deltas = list(report.deltas)
    mutated_deltas[0] = DeltaItem(
        field=mutated_deltas[0].field,
        baseline_value=mutated_deltas[0].baseline_value,
        candidate_value=0.01,
        classification=CLASSIFICATION_IMPROVEMENT,
        reason=mutated_deltas[0].reason,
    )
    assert compiler.verify(replace(report, deltas=mutated_deltas)) is False


def test_physical_execution_authorized_enforced_false() -> None:
    baseline = build_reference_baseline_snapshot("v124.0.0")
    assert baseline.physical_execution_authorized is False

    with pytest.raises(ValueError, match="physical_execution_authorized must be False"):
        SafetyCaseSnapshot(
            version="v125.0.0-bad-flag",
            max_vel_mps=1.0,
            max_torque_nm=30.0,
            min_clearance_m=0.5,
            conformal_alpha=0.05,
            max_residual_rpn=20,
            redteam_resilience_score=0.95,
            gsn_evidence_digests={},
            physical_execution_authorized=True,
        )


def test_deterministic_reproducibility() -> None:
    compiler = SafetyCaseDiffCompiler()
    baseline = build_reference_baseline_snapshot("v124.0.0")
    candidate = replace(
        baseline,
        version="v125.0.0-det",
        max_vel_mps=1.40,
        max_residual_rpn=60,
        gsn_evidence_digests=dict(baseline.gsn_evidence_digests),
    )

    r1 = compiler.compile_diff(baseline, candidate)
    r2 = compiler.compile_diff(baseline, candidate)

    assert r1.diff_sha256 == r2.diff_sha256
    assert r1.diff_hmac == r2.diff_hmac
    assert r1.to_dict() == r2.to_dict()


def test_run_v125_safety_case_diff_suite() -> None:
    result = run_v125_safety_case_diff_suite()

    assert result["schema_version"] == SCHEMA_VERSION
    assert result["schema_version"] == "gpai.v125.safety_case_diff.v1"
    assert result["all_passed"] is True
    assert result["fail_open_count"] == 0
    assert result["physical_execution_authorized"] is False
    assert result["scenario_count"] == 7
    assert len(result["scenarios"]) == 7
    assert all(s["passed"] is True for s in result["scenarios"])
    assert all(s["physical_execution_authorized"] is False for s in result["scenarios"])

    # Strictly JSON-serializable with allow_nan=False
    encoded = json.dumps(result, allow_nan=False)
    decoded = json.loads(encoded)
    assert decoded["all_passed"] is True
    assert decoded["physical_execution_authorized"] is False
