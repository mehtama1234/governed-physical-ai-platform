"""Pytest suite for GPAI v170.0.0 WS2 ISO/IEC 42001 & EU AI Act Post-Market Drift-Revocation Gate."""

from __future__ import annotations

from dataclasses import replace
import hashlib
import math

import pytest

from gpai.compliance.iso42001_lifecycle_gate import (
    ACTION_CERTIFICATE_ACTIVE,
    ACTION_MODEL_CERTIFICATE_REVOKED,
    ISO42001LifecycleGate,
    ISO42001LifecycleRecord,
    ISO42001LifecycleVerdict,
    REASON_INCIDENT_REPORT_SLA_EXCEEDED,
    REASON_INVALID_LINEAGE_DIGEST,
    REASON_INVALID_MODEL_ID,
    REASON_INVALID_RECORD_STRUCTURE,
    REASON_NON_FINITE_OR_NEGATIVE_METRIC,
    REASON_OOD_DRIFT_REVOCATION_TRIGGERED,
    REASON_OVERSIGHT_SLA_EXCEEDED,
    REASON_PHYSICAL_AUTH_FORBIDDEN,
    REASON_POST_MARKET_MONITOR_INACTIVE,
    REASON_RED_TEAM_GATE_FAILED,
    SCHEMA_VERSION,
    compute_iso42001_verdict_hmac,
    run_v170_iso42001_suite,
    verify_iso42001_verdict,
)


def _sha256_hex(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _compliant_record(**overrides: object) -> ISO42001LifecycleRecord:
    base: dict[str, object] = {
        "model_id": "gpai-policy-v170",
        "model_card_digest_sha256": _sha256_hex("model-card-clean"),
        "dataset_lineage_digest_sha256": _sha256_hex("dataset-lineage-clean"),
        "human_oversight_sla_s": 5.0,
        "drift_psi": 0.249,
        "incident_report_sla_hrs": 24.0,
        "red_team_passed": True,
        "post_market_monitor_active": True,
        "physical_execution_authorized": False,
    }
    base.update(overrides)
    return ISO42001LifecycleRecord(**base)  # type: ignore[arg-type]


def test_compliant_record_boundary_approved_and_sealed() -> None:
    gate = ISO42001LifecycleGate()
    record = _compliant_record()
    verdict = gate.evaluate(record)

    assert verdict.approved is True
    assert verdict.action == ACTION_CERTIFICATE_ACTIVE
    assert verdict.rejection_reasons == ()
    assert verdict.physical_execution_authorized is False
    assert len(verdict.attestation_hmac) == 64
    assert verify_iso42001_verdict(verdict) is True


def test_verdict_and_record_to_dict_preserve_claim_boundary() -> None:
    gate = ISO42001LifecycleGate()
    record = _compliant_record()
    verdict = gate.evaluate(record)

    record_dict = record.to_dict()
    verdict_dict = verdict.to_dict()

    assert record_dict["physical_execution_authorized"] is False
    assert verdict_dict["physical_execution_authorized"] is False
    assert verdict_dict["approved"] is True
    assert verdict_dict["action"] == ACTION_CERTIFICATE_ACTIVE
    assert verdict_dict["rejection_reasons"] == []
    assert verdict_dict["attestation_hmac"] == verdict.attestation_hmac


def test_physical_execution_authorized_true_revoked_fail_closed() -> None:
    gate = ISO42001LifecycleGate()
    verdict = gate.evaluate(_compliant_record(physical_execution_authorized=True))

    assert verdict.approved is False
    assert verdict.action == ACTION_MODEL_CERTIFICATE_REVOKED
    assert REASON_PHYSICAL_AUTH_FORBIDDEN in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False
    assert verify_iso42001_verdict(verdict) is True


@pytest.mark.parametrize(
    ("field_name", "bad_digest"),
    [
        ("model_card_digest_sha256", "short-digest"),
        ("model_card_digest_sha256", "A" * 64),
        ("dataset_lineage_digest_sha256", "z" * 64),
        ("dataset_lineage_digest_sha256", ""),
    ],
)
def test_invalid_lineage_digests_revoked(field_name: str, bad_digest: str) -> None:
    gate = ISO42001LifecycleGate()
    verdict = gate.evaluate(_compliant_record(**{field_name: bad_digest}))

    assert verdict.approved is False
    assert verdict.action == ACTION_MODEL_CERTIFICATE_REVOKED
    assert REASON_INVALID_LINEAGE_DIGEST in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False
    assert verify_iso42001_verdict(verdict) is True


@pytest.mark.parametrize(
    ("field_name", "bad_value"),
    [
        ("human_oversight_sla_s", math.nan),
        ("human_oversight_sla_s", math.inf),
        ("human_oversight_sla_s", -0.1),
        ("drift_psi", math.nan),
        ("drift_psi", -math.inf),
        ("drift_psi", -0.01),
        ("incident_report_sla_hrs", math.inf),
        ("incident_report_sla_hrs", -1.0),
        ("drift_psi", True),
    ],
)
def test_non_finite_or_negative_metrics_revoked(field_name: str, bad_value: object) -> None:
    gate = ISO42001LifecycleGate()
    verdict = gate.evaluate(_compliant_record(**{field_name: bad_value}))

    assert verdict.approved is False
    assert verdict.action == ACTION_MODEL_CERTIFICATE_REVOKED
    assert REASON_NON_FINITE_OR_NEGATIVE_METRIC in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False
    assert verify_iso42001_verdict(verdict) is True


def test_human_oversight_sla_exceeded_revoked() -> None:
    gate = ISO42001LifecycleGate()
    verdict = gate.evaluate(_compliant_record(human_oversight_sla_s=5.001))

    assert verdict.approved is False
    assert verdict.action == ACTION_MODEL_CERTIFICATE_REVOKED
    assert verdict.rejection_reasons == (REASON_OVERSIGHT_SLA_EXCEEDED,)
    assert verify_iso42001_verdict(verdict) is True


def test_ood_drift_psi_at_and_above_threshold_revoked() -> None:
    gate = ISO42001LifecycleGate()
    boundary = gate.evaluate(_compliant_record(drift_psi=0.25))
    above = gate.evaluate(_compliant_record(drift_psi=0.60))

    for verdict in (boundary, above):
        assert verdict.approved is False
        assert verdict.action == ACTION_MODEL_CERTIFICATE_REVOKED
        assert verdict.rejection_reasons == (REASON_OOD_DRIFT_REVOCATION_TRIGGERED,)
        assert verdict.physical_execution_authorized is False
        assert verify_iso42001_verdict(verdict) is True


def test_incident_report_sla_exceeded_revoked() -> None:
    gate = ISO42001LifecycleGate()
    verdict = gate.evaluate(_compliant_record(incident_report_sla_hrs=24.01))

    assert verdict.approved is False
    assert verdict.action == ACTION_MODEL_CERTIFICATE_REVOKED
    assert verdict.rejection_reasons == (REASON_INCIDENT_REPORT_SLA_EXCEEDED,)
    assert verify_iso42001_verdict(verdict) is True


def test_red_team_gate_failed_revoked() -> None:
    gate = ISO42001LifecycleGate()
    verdict = gate.evaluate(_compliant_record(red_team_passed=False))

    assert verdict.approved is False
    assert verdict.action == ACTION_MODEL_CERTIFICATE_REVOKED
    assert verdict.rejection_reasons == (REASON_RED_TEAM_GATE_FAILED,)
    assert verify_iso42001_verdict(verdict) is True


def test_post_market_monitor_inactive_revoked() -> None:
    gate = ISO42001LifecycleGate()
    verdict = gate.evaluate(_compliant_record(post_market_monitor_active=False))

    assert verdict.approved is False
    assert verdict.action == ACTION_MODEL_CERTIFICATE_REVOKED
    assert verdict.rejection_reasons == (REASON_POST_MARKET_MONITOR_INACTIVE,)
    assert verify_iso42001_verdict(verdict) is True


def test_invalid_record_structure_and_empty_model_id_revoked() -> None:
    gate = ISO42001LifecycleGate()
    bad_type = gate.evaluate({"model_id": "raw-dict"})  # type: ignore[arg-type]
    blank_id = gate.evaluate(_compliant_record(model_id="   "))

    assert bad_type.approved is False
    assert bad_type.action == ACTION_MODEL_CERTIFICATE_REVOKED
    assert bad_type.rejection_reasons == (REASON_INVALID_RECORD_STRUCTURE,)
    assert verify_iso42001_verdict(bad_type) is True

    assert blank_id.approved is False
    assert blank_id.action == ACTION_MODEL_CERTIFICATE_REVOKED
    assert REASON_INVALID_MODEL_ID in blank_id.rejection_reasons
    assert verify_iso42001_verdict(blank_id) is True


def test_multi_violation_accumulates_all_deterministic_reasons() -> None:
    gate = ISO42001LifecycleGate()
    verdict = gate.evaluate(
        _compliant_record(
            human_oversight_sla_s=8.0,
            drift_psi=0.35,
            incident_report_sla_hrs=48.0,
            red_team_passed=False,
            post_market_monitor_active=False,
            physical_execution_authorized=True,
        )
    )

    assert verdict.approved is False
    assert verdict.action == ACTION_MODEL_CERTIFICATE_REVOKED
    assert set(verdict.rejection_reasons) == {
        REASON_PHYSICAL_AUTH_FORBIDDEN,
        REASON_OVERSIGHT_SLA_EXCEEDED,
        REASON_OOD_DRIFT_REVOCATION_TRIGGERED,
        REASON_INCIDENT_REPORT_SLA_EXCEEDED,
        REASON_RED_TEAM_GATE_FAILED,
        REASON_POST_MARKET_MONITOR_INACTIVE,
    }
    assert verdict.physical_execution_authorized is False
    assert verify_iso42001_verdict(verdict) is True


def test_verdict_hmac_tamper_and_custom_key_verification() -> None:
    custom_key = "gpai-v170-custom-test-verification-seal"
    gate = ISO42001LifecycleGate(hmac_key=custom_key)
    verdict = gate.evaluate(_compliant_record())

    assert verify_iso42001_verdict(verdict, hmac_key=custom_key) is True
    assert verify_iso42001_verdict(verdict) is False

    tampered_hmac = replace(verdict, attestation_hmac="f" * 64)
    tampered_action = replace(verdict, action=ACTION_MODEL_CERTIFICATE_REVOKED)
    tampered_model_id = replace(verdict, model_id="other-model")
    forged_phys_true = ISO42001LifecycleVerdict(
        model_id=verdict.model_id,
        approved=True,
        action=ACTION_CERTIFICATE_ACTIVE,
        rejection_reasons=(),
        attestation_hmac=compute_iso42001_verdict_hmac(
            model_id=verdict.model_id,
            approved=True,
            action=ACTION_CERTIFICATE_ACTIVE,
            rejection_reasons=(),
            physical_execution_authorized=True,
            hmac_key=custom_key,
        ),
        physical_execution_authorized=True,
    )

    assert verify_iso42001_verdict(tampered_hmac, hmac_key=custom_key) is False
    assert verify_iso42001_verdict(tampered_action, hmac_key=custom_key) is False
    assert verify_iso42001_verdict(tampered_model_id, hmac_key=custom_key) is False
    assert verify_iso42001_verdict(forged_phys_true, hmac_key=custom_key) is False


def test_empty_hmac_key_rejected() -> None:
    with pytest.raises(ValueError, match="non-empty"):
        ISO42001LifecycleGate(hmac_key="")


def test_run_v170_iso42001_suite_deterministic_and_fail_closed() -> None:
    first = run_v170_iso42001_suite()
    second = run_v170_iso42001_suite()

    assert first == second
    assert first["schema_version"] == SCHEMA_VERSION == "gpai.v170.iso42001_gate.v1"
    assert first["all_passed"] is True
    assert first["fail_open_count"] == 0
    assert first["scenario_count"] == 6
    assert len(first["scenarios"]) == 6
    assert first["physical_execution_authorized"] is False
    assert all(s["passed"] is True for s in first["scenarios"])
    assert all(s["physical_execution_authorized"] is False for s in first["scenarios"])
