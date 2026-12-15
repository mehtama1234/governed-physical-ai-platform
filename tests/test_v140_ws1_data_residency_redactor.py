"""Tests for GPAI v140.0.0 WS1: Cross-Border Data Residency & Biometric/PII Redaction Governor."""

from __future__ import annotations

from dataclasses import replace
import json

import pytest

from gpai.compliance.data_residency_redactor import (
    ACTION_CROSS_BORDER_BLOCKED,
    ACTION_IN_REGION_REDACTED_EXPORT,
    ACTION_REDACTION_FAILED_CLOSED,
    REASON_CROSS_BORDER_EXPORT_BLOCKED,
    REASON_INVALID_PAYLOAD_TYPE,
    REASON_INVALID_REQUEST_METADATA,
    REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN,
    REASON_UNKNOWN_ORIGIN_JURISDICTION,
    REDACTED_EMAIL_SENTINEL,
    REDACTED_TOKEN_SENTINEL,
    REDACTED_VALUE_SENTINEL,
    SCHEMA_VERSION,
    DataResidencyRedactor,
    TelemetryExportRequest,
    compute_kinematic_digest_sha256,
    run_v140_residency_redactor_suite,
    verify_residency_verdict,
)


def test_eu_in_region_pii_and_biometric_scrubbed_cleanly() -> None:
    redactor = DataResidencyRedactor()
    payload = {
        "pos_xyz": [1.0, 2.0, 0.5],
        "vel_mps": 0.65,
        "safety_margin": 0.4,
        "face_embedding": [0.1, 0.2, 0.3],
        "biometric_id": "bio-eu-441",
        "operator_email": "anna.meyer@eu-robotics.example",
        "home_gps": [52.52, 13.405],
    }
    req = TelemetryExportRequest(
        request_id="req-eu-clean-01",
        origin_jurisdiction="EU",
        destination_region="eu-central-1",
        robot_id="robot-eu-01",
        payload=payload,
    )

    verdict = redactor.evaluate(req)

    assert verdict.approved is True
    assert verdict.action == ACTION_IN_REGION_REDACTED_EXPORT
    assert verdict.rejection_reasons == []
    assert verdict.physical_execution_authorized is False
    assert verdict.redacted_payload is not None
    assert verdict.redacted_payload["physical_execution_authorized"] is False
    assert verdict.redacted_payload["face_embedding"] == REDACTED_VALUE_SENTINEL
    assert verdict.redacted_payload["biometric_id"] == REDACTED_VALUE_SENTINEL
    assert verdict.redacted_payload["operator_email"] == REDACTED_VALUE_SENTINEL
    assert verdict.redacted_payload["home_gps"] == REDACTED_VALUE_SENTINEL
    assert set(verdict.redacted_fields) == {
        "biometric_id",
        "face_embedding",
        "home_gps",
        "operator_email",
    }
    assert verify_residency_verdict(verdict) is True


def test_eu_to_us_cross_border_export_blocked_fail_closed() -> None:
    redactor = DataResidencyRedactor()
    req = TelemetryExportRequest(
        request_id="req-eu-us-block-01",
        origin_jurisdiction="EU",
        destination_region="us-east-1",
        robot_id="robot-eu-02",
        payload={
            "pos_xyz": [0.2, 0.4, 0.6],
            "vel_mps": 0.1,
            "safety_margin": 0.9,
            "operator_email": "lukas@factory-eu.example",
        },
        allow_redacted_cross_border=False,
    )

    verdict = redactor.evaluate(req)

    assert verdict.approved is False
    assert verdict.action == ACTION_CROSS_BORDER_BLOCKED
    assert REASON_CROSS_BORDER_EXPORT_BLOCKED in verdict.rejection_reasons
    assert verdict.redacted_payload is None
    assert verdict.physical_execution_authorized is False
    assert verify_residency_verdict(verdict) is True


def test_us_in_region_embedded_email_and_secret_tokens_scrubbed() -> None:
    redactor = DataResidencyRedactor()
    payload = {
        "pos_xyz": [3.0, -1.5, 0.25],
        "vel_mps": 0.9,
        "safety_margin": 0.31,
        "notes": [
            "Contact supervisor.jane@us-ops.example immediately",
            "Auth header: Bearer sk-live-9876543210abcdef",
            "Fallback PAT ghp_1234567890abcdef123456",
        ],
        "nested": {
            "audit_msg": "ops@us-ops.example used sk-proj-abc123456789",
        },
    }
    req = TelemetryExportRequest(
        request_id="req-us-scrub-01",
        origin_jurisdiction="US",
        destination_region="us-east-1",
        robot_id="robot-us-04",
        payload=payload,
    )

    verdict = redactor.evaluate(req)

    assert verdict.approved is True
    assert verdict.action == ACTION_IN_REGION_REDACTED_EXPORT
    assert verdict.redacted_payload is not None
    serialized = json.dumps(verdict.redacted_payload)
    assert "supervisor.jane@us-ops.example" not in serialized
    assert "ops@us-ops.example" not in serialized
    assert "sk-live-9876543210abcdef" not in serialized
    assert "ghp_1234567890abcdef123456" not in serialized
    assert "sk-proj-abc123456789" not in serialized
    assert REDACTED_EMAIL_SENTINEL in serialized
    assert REDACTED_TOKEN_SENTINEL in serialized
    assert "notes[0]" in verdict.redacted_fields
    assert "notes[1]" in verdict.redacted_fields
    assert "notes[2]" in verdict.redacted_fields
    assert "nested.audit_msg" in verdict.redacted_fields
    assert verify_residency_verdict(verdict) is True


def test_jp_in_region_allowed_and_cross_border_blocked() -> None:
    redactor = DataResidencyRedactor()
    ok_req = TelemetryExportRequest(
        request_id="req-jp-ok",
        origin_jurisdiction="JP",
        destination_region="ap-northeast-1",
        robot_id="robot-jp-01",
        payload={"pos_xyz": [0.0, 0.0, 1.0], "vel_mps": 0.2, "safety_margin": 0.7},
    )
    bad_req = TelemetryExportRequest(
        request_id="req-jp-bad",
        origin_jurisdiction="JP",
        destination_region="eu-central-1",
        robot_id="robot-jp-01",
        payload={"pos_xyz": [0.0, 0.0, 1.0], "vel_mps": 0.2, "safety_margin": 0.7},
    )

    ok_verdict = redactor.evaluate(ok_req)
    bad_verdict = redactor.evaluate(bad_req)

    assert ok_verdict.approved is True
    assert ok_verdict.action == ACTION_IN_REGION_REDACTED_EXPORT
    assert bad_verdict.approved is False
    assert bad_verdict.action == ACTION_CROSS_BORDER_BLOCKED
    assert REASON_CROSS_BORDER_EXPORT_BLOCKED in bad_verdict.rejection_reasons
    assert verify_residency_verdict(ok_verdict) is True
    assert verify_residency_verdict(bad_verdict) is True


def test_unknown_jurisdiction_rejected_fail_closed() -> None:
    redactor = DataResidencyRedactor()
    req = TelemetryExportRequest(
        request_id="req-unknown-jur",
        origin_jurisdiction="AQ",
        destination_region="us-east-1",
        robot_id="robot-polar-01",
        payload={"pos_xyz": [0.0, 0.0, 0.0], "vel_mps": 0.0, "safety_margin": 1.0},
    )

    verdict = redactor.evaluate(req)

    assert verdict.approved is False
    assert verdict.action == ACTION_REDACTION_FAILED_CLOSED
    assert REASON_UNKNOWN_ORIGIN_JURISDICTION in verdict.rejection_reasons
    assert verdict.redacted_payload is None
    assert verdict.physical_execution_authorized is False
    assert verify_residency_verdict(verdict) is True


@pytest.mark.parametrize(
    "payload",
    [
        {
            "pos_xyz": [0.1, 0.2, 0.3],
            "vel_mps": 0.5,
            "safety_margin": 0.4,
            "physical_execution_authorized": True,
        },
        {
            "pos_xyz": [0.1, 0.2, 0.3],
            "vel_mps": 0.5,
            "safety_margin": 0.4,
            "nested": {"commands": [{"physical_execution_authorized": True}]},
        },
    ],
)
def test_payload_asserting_physical_execution_authorized_rejected(
    payload: dict,
) -> None:
    redactor = DataResidencyRedactor()
    req = TelemetryExportRequest(
        request_id="req-phys-exec-attempt",
        origin_jurisdiction="US",
        destination_region="us-east-1",
        robot_id="robot-us-09",
        payload=payload,
    )

    verdict = redactor.evaluate(req)

    assert verdict.approved is False
    assert verdict.action == ACTION_REDACTION_FAILED_CLOSED
    assert REASON_PHYSICAL_EXECUTION_AUTHORIZATION_FORBIDDEN in verdict.rejection_reasons
    assert verdict.redacted_payload is None
    assert verdict.physical_execution_authorized is False
    assert verify_residency_verdict(verdict) is True


def test_recursive_pii_scrubbing_and_original_payload_immutability() -> None:
    redactor = DataResidencyRedactor()
    payload = {
        "pos_xyz": [1.5, -2.5, 0.9],
        "vel_mps": 0.33,
        "safety_margin": 0.52,
        "auth": {
            "api_key": "sk-internal-11223344",
            "bearer_token": "tok-secret-value",
        },
        "frames": [
            {
                "face_embedding": [0.5, -0.5],
                "biometric_id": "bio-001",
                "home_gps": [35.6762, 139.6503],
                "operator_email": "kenji@jp-lab.example",
            }
        ],
    }
    req = TelemetryExportRequest(
        request_id="req-recursive-01",
        origin_jurisdiction="JP",
        destination_region="ap-northeast-1",
        robot_id="robot-jp-05",
        payload=payload,
    )

    verdict = redactor.evaluate(req)

    assert verdict.approved is True
    assert verdict.redacted_payload is not None
    assert verdict.redacted_payload["auth"]["api_key"] == REDACTED_VALUE_SENTINEL
    assert verdict.redacted_payload["auth"]["bearer_token"] == REDACTED_VALUE_SENTINEL
    frame = verdict.redacted_payload["frames"][0]
    assert frame["face_embedding"] == REDACTED_VALUE_SENTINEL
    assert frame["biometric_id"] == REDACTED_VALUE_SENTINEL
    assert frame["home_gps"] == REDACTED_VALUE_SENTINEL
    assert frame["operator_email"] == REDACTED_VALUE_SENTINEL
    # Original payload must not have been mutated in place.
    assert payload["auth"]["api_key"] == "sk-internal-11223344"
    assert payload["frames"][0]["operator_email"] == "kenji@jp-lab.example"
    assert verify_residency_verdict(verdict) is True


def test_kinematic_safety_telemetry_and_digest_preserved_across_redaction() -> None:
    redactor = DataResidencyRedactor()
    clean_kinematics = {
        "pos_xyz": [4.2, 1.1, 0.75],
        "vel_mps": 0.88,
        "safety_margin": 0.22,
    }
    noisy_payload = {
        **clean_kinematics,
        "operator_email": "maria@eu-plant.example",
        "face_embedding": [0.9, 0.8, 0.7],
        "api_key": "sk-test-abcdef123456",
    }
    req = TelemetryExportRequest(
        request_id="req-kin-digest-01",
        origin_jurisdiction="EU",
        destination_region="eu-central-1",
        robot_id="robot-eu-08",
        payload=noisy_payload,
    )

    verdict = redactor.evaluate(req)
    expected_digest = compute_kinematic_digest_sha256(clean_kinematics)

    assert verdict.approved is True
    assert verdict.redacted_payload is not None
    assert verdict.redacted_payload["pos_xyz"] == [4.2, 1.1, 0.75]
    assert verdict.redacted_payload["vel_mps"] == 0.88
    assert verdict.redacted_payload["safety_margin"] == 0.22
    assert verdict.kinematic_digest_sha256 == expected_digest
    assert (
        compute_kinematic_digest_sha256(verdict.redacted_payload) == expected_digest
    )
    assert verify_residency_verdict(verdict) is True


def test_hmac_and_claim_boundary_tamper_rejected() -> None:
    redactor = DataResidencyRedactor()
    req = TelemetryExportRequest(
        request_id="req-tamper-01",
        origin_jurisdiction="US",
        destination_region="us-east-1",
        robot_id="robot-us-10",
        payload={"pos_xyz": [0.0, 1.0, 2.0], "vel_mps": 0.5, "safety_margin": 0.6},
    )
    verdict = redactor.evaluate(req)
    assert verify_residency_verdict(verdict) is True

    assert verify_residency_verdict(replace(verdict, bundle_hmac="a" * 64)) is False
    assert (
        verify_residency_verdict(replace(verdict, kinematic_digest_sha256="b" * 64))
        is False
    )
    assert (
        verify_residency_verdict(replace(verdict, physical_execution_authorized=True))
        is False
    )
    assert (
        verify_residency_verdict(
            replace(
                verdict,
                redacted_payload={
                    **(verdict.redacted_payload or {}),
                    "vel_mps": 99.0,
                },
            )
        )
        is False
    )
    assert verify_residency_verdict(verdict, hmac_key="wrong-key") is False


def test_invalid_metadata_and_payload_type_fail_closed() -> None:
    redactor = DataResidencyRedactor()
    bad_req = TelemetryExportRequest(
        request_id="",
        origin_jurisdiction="EU",
        destination_region="eu-central-1",
        robot_id="",
        payload="not-a-dict",  # type: ignore[arg-type]
    )

    verdict = redactor.evaluate(bad_req)

    assert verdict.approved is False
    assert verdict.action == ACTION_REDACTION_FAILED_CLOSED
    assert REASON_INVALID_REQUEST_METADATA in verdict.rejection_reasons
    assert REASON_INVALID_PAYLOAD_TYPE in verdict.rejection_reasons
    assert verdict.redacted_payload is None
    assert verdict.physical_execution_authorized is False
    assert verify_residency_verdict(verdict) is True


def test_verdict_to_dict_enforces_physical_execution_authorized_false() -> None:
    redactor = DataResidencyRedactor()
    req = TelemetryExportRequest(
        request_id="req-dict-01",
        origin_jurisdiction="EU",
        destination_region="eu-central-1",
        robot_id="robot-eu-11",
        payload={"pos_xyz": [0.1, 0.1, 0.1], "vel_mps": 0.1, "safety_margin": 0.5},
    )
    verdict = redactor.evaluate(req)
    as_dict = verdict.to_dict()

    assert as_dict["physical_execution_authorized"] is False
    assert as_dict["redacted_payload"]["physical_execution_authorized"] is False
    # Must be JSON-serializable without error.
    json.dumps(as_dict)


def test_run_v140_residency_redactor_suite_deterministic_and_passing() -> None:
    result_a = run_v140_residency_redactor_suite()
    result_b = run_v140_residency_redactor_suite()

    assert result_a == result_b
    assert result_a["schema_version"] == SCHEMA_VERSION == "gpai.v140.data_residency.v1"
    assert result_a["all_passed"] is True
    assert result_a["fail_open_count"] == 0
    assert result_a["scenario_count"] == 6
    assert result_a["physical_execution_authorized"] is False
    assert len(result_a["scenarios"]) == 6
    for scenario in result_a["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["physical_execution_authorized"] is False
    # Must be strictly JSON-serializable.
    encoded = json.dumps(result_a)
    assert isinstance(encoded, str) and len(encoded) > 0
