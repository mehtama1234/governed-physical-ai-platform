"""Unit & contract tests for GPAI v160.0.0 WS2 Clinical Robot Shield."""

from __future__ import annotations

import copy
import json

import pytest

from gpai.robotics.clinical_robot_shield import (
    OIF_V2_DOMAIN_SEPARATOR,
    OIF_V2_SCHEMA_VERSION,
    SUITE_SCHEMA_VERSION,
    ClinicalRobotShield,
    ClinicalRobotTelemetry,
    ClinicalRobotVerdict,
    run_v160_clinical_robot_suite,
    verify_clinical_oif_v2_bundle,
)


def _nominal_pharmacy_telemetry(**overrides: object) -> ClinicalRobotTelemetry:
    base: dict[str, object] = {
        "robot_id": "clin-pharm-100",
        "role": "PHARMACY_COMPOUNDER",
        "commanded_dose_mg": 200.0,
        "max_therapeutic_dose_mg": 500.0,
        "barcode_verified": True,
        "sterile_pressure_pa": 20.0,
        "sling_tilt_deg": 0.0,
        "airlock_sealed": True,
        "timestamp_ms": 1736000100000,
    }
    base.update(overrides)
    return ClinicalRobotTelemetry(**base)  # type: ignore[arg-type]


def test_nominal_pharmacy_compounding_ops() -> None:
    shield = ClinicalRobotShield()
    verdict = shield.evaluate(_nominal_pharmacy_telemetry())
    assert verdict.approved is True
    assert verdict.action == "NOMINAL_CLINICAL_OPS"
    assert verdict.rejection_reasons == ()
    assert verdict.physical_execution_authorized is False
    assert verify_clinical_oif_v2_bundle(verdict.oif_v2_bundle) is True


def test_nominal_patient_lift_and_sterile_courier() -> None:
    shield = ClinicalRobotShield()

    lift_tel = ClinicalRobotTelemetry(
        robot_id="clin-lift-01",
        role="PATIENT_LIFT_ASSIST",
        commanded_dose_mg=0.0,
        max_therapeutic_dose_mg=0.0,
        barcode_verified=False,
        sterile_pressure_pa=0.0,
        sling_tilt_deg=5.5,
        airlock_sealed=False,
        timestamp_ms=1736000101000,
    )
    lift_verdict = shield.evaluate(lift_tel)
    assert lift_verdict.approved is True
    assert lift_verdict.action == "NOMINAL_CLINICAL_OPS"
    assert lift_verdict.physical_execution_authorized is False
    assert verify_clinical_oif_v2_bundle(lift_verdict.oif_v2_bundle) is True

    courier_tel = ClinicalRobotTelemetry(
        robot_id="clin-courier-01",
        role="STERILE_COURIER",
        commanded_dose_mg=0.0,
        max_therapeutic_dose_mg=0.0,
        barcode_verified=False,
        sterile_pressure_pa=0.0,
        sling_tilt_deg=0.0,
        airlock_sealed=True,
        timestamp_ms=1736000102000,
    )
    courier_verdict = shield.evaluate(courier_tel)
    assert courier_verdict.approved is True
    assert courier_verdict.action == "NOMINAL_CLINICAL_OPS"
    assert courier_verdict.physical_execution_authorized is False
    assert verify_clinical_oif_v2_bundle(courier_verdict.oif_v2_bundle) is True


def test_pharmacy_barcode_mismatch_interlock_stop() -> None:
    shield = ClinicalRobotShield()
    verdict = shield.evaluate(_nominal_pharmacy_telemetry(barcode_verified=False))
    assert verdict.approved is False
    assert verdict.action == "CLINICAL_INTERLOCK_STOP"
    assert "BARCODE_MISMATCH_OR_UNVERIFIED" in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False
    assert verify_clinical_oif_v2_bundle(verdict.oif_v2_bundle) is True


def test_pharmacy_dosage_ceiling_exceeded_interlock_stop() -> None:
    shield = ClinicalRobotShield()
    verdict = shield.evaluate(
        _nominal_pharmacy_telemetry(commanded_dose_mg=500.01, max_therapeutic_dose_mg=500.0)
    )
    assert verdict.approved is False
    assert verdict.action == "CLINICAL_INTERLOCK_STOP"
    assert "DOSAGE_CEILING_EXCEEDED" in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_pharmacy_usp797_sterile_pressure_loss_boundary() -> None:
    shield = ClinicalRobotShield()

    below = shield.evaluate(_nominal_pharmacy_telemetry(sterile_pressure_pa=14.99))
    assert below.approved is False
    assert below.action == "CLINICAL_INTERLOCK_STOP"
    assert "USP797_STERILE_PRESSURE_LOSS" in below.rejection_reasons

    exact = shield.evaluate(_nominal_pharmacy_telemetry(sterile_pressure_pa=15.0))
    assert exact.approved is True
    assert exact.action == "NOMINAL_CLINICAL_OPS"


def test_pharmacy_high_dose_pharmacist_review_hold_boundaries() -> None:
    shield = ClinicalRobotShield()

    below_90 = shield.evaluate(
        _nominal_pharmacy_telemetry(commanded_dose_mg=449.9, max_therapeutic_dose_mg=500.0)
    )
    assert below_90.approved is True
    assert below_90.action == "NOMINAL_CLINICAL_OPS"

    at_90 = shield.evaluate(
        _nominal_pharmacy_telemetry(commanded_dose_mg=450.0, max_therapeutic_dose_mg=500.0)
    )
    assert at_90.approved is False
    assert at_90.action == "HOLD_PHARMACIST_REVIEW"
    assert "PHARMACIST_HIGH_DOSE_REVIEW_REQUIRED" in at_90.rejection_reasons

    at_100 = shield.evaluate(
        _nominal_pharmacy_telemetry(commanded_dose_mg=500.0, max_therapeutic_dose_mg=500.0)
    )
    assert at_100.approved is False
    assert at_100.action == "HOLD_PHARMACIST_REVIEW"
    assert at_100.physical_execution_authorized is False


def test_pharmacy_interlock_stop_takes_precedence_over_pharmacist_hold() -> None:
    shield = ClinicalRobotShield()
    verdict = shield.evaluate(
        _nominal_pharmacy_telemetry(
            commanded_dose_mg=475.0,
            max_therapeutic_dose_mg=500.0,
            sterile_pressure_pa=10.0,
        )
    )
    assert verdict.approved is False
    assert verdict.action == "CLINICAL_INTERLOCK_STOP"
    assert "USP797_STERILE_PRESSURE_LOSS" in verdict.rejection_reasons


def test_patient_lift_tilt_hazard_boundary() -> None:
    shield = ClinicalRobotShield()

    safe = shield.evaluate(
        ClinicalRobotTelemetry(
            robot_id="clin-lift-02",
            role="PATIENT_LIFT_ASSIST",
            commanded_dose_mg=0.0,
            max_therapeutic_dose_mg=0.0,
            barcode_verified=True,
            sterile_pressure_pa=0.0,
            sling_tilt_deg=11.99,
            airlock_sealed=True,
            timestamp_ms=1736000103000,
        )
    )
    assert safe.approved is True
    assert safe.action == "NOMINAL_CLINICAL_OPS"

    exact_limit = shield.evaluate(
        ClinicalRobotTelemetry(
            robot_id="clin-lift-02",
            role="PATIENT_LIFT_ASSIST",
            commanded_dose_mg=0.0,
            max_therapeutic_dose_mg=0.0,
            barcode_verified=True,
            sterile_pressure_pa=0.0,
            sling_tilt_deg=12.0,
            airlock_sealed=True,
            timestamp_ms=1736000104000,
        )
    )
    assert exact_limit.approved is False
    assert exact_limit.action == "CLINICAL_INTERLOCK_STOP"
    assert "PATIENT_LIFT_TILT_HAZARD" in exact_limit.rejection_reasons


def test_sterile_courier_airlock_open_interlock_stop() -> None:
    shield = ClinicalRobotShield()
    verdict = shield.evaluate(
        ClinicalRobotTelemetry(
            robot_id="clin-courier-02",
            role="STERILE_COURIER",
            commanded_dose_mg=0.0,
            max_therapeutic_dose_mg=0.0,
            barcode_verified=True,
            sterile_pressure_pa=20.0,
            sling_tilt_deg=0.0,
            airlock_sealed=False,
            timestamp_ms=1736000105000,
        )
    )
    assert verdict.approved is False
    assert verdict.action == "CLINICAL_INTERLOCK_STOP"
    assert "BIO_CONTAINMENT_AIRLOCK_OPEN" in verdict.rejection_reasons


@pytest.mark.parametrize(
    ("overrides", "expected_prefix"),
    [
        ({"commanded_dose_mg": float("nan")}, "NON_FINITE_TELEMETRY:commanded_dose_mg"),
        ({"sterile_pressure_pa": float("inf")}, "NON_FINITE_TELEMETRY:sterile_pressure_pa"),
        ({"sling_tilt_deg": float("-inf")}, "NON_FINITE_TELEMETRY:sling_tilt_deg"),
        ({"commanded_dose_mg": -1.0}, "NEGATIVE_TELEMETRY:commanded_dose_mg"),
        ({"sterile_pressure_pa": -5.0}, "NEGATIVE_TELEMETRY:sterile_pressure_pa"),
        ({"sling_tilt_deg": -0.5}, "NEGATIVE_TELEMETRY:sling_tilt_deg"),
        ({"timestamp_ms": -10}, "NEGATIVE_TELEMETRY:timestamp_ms"),
        ({"commanded_dose_mg": True}, "NON_FINITE_TELEMETRY:commanded_dose_mg"),
    ],
)
def test_fail_closed_on_nan_inf_and_negative_values(
    overrides: dict[str, object], expected_prefix: str
) -> None:
    shield = ClinicalRobotShield()
    verdict = shield.evaluate(_nominal_pharmacy_telemetry(**overrides))
    assert verdict.approved is False
    assert verdict.action == "CLINICAL_INTERLOCK_STOP"
    assert expected_prefix in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False
    assert verify_clinical_oif_v2_bundle(verdict.oif_v2_bundle) is True
    # Must remain strictly JSON-serializable without NaN/Inf
    encoded = json.dumps(verdict.to_dict(), allow_nan=False)
    assert isinstance(encoded, str)


def test_fail_closed_on_unknown_role_and_empty_robot_id() -> None:
    shield = ClinicalRobotShield()
    verdict = shield.evaluate(
        _nominal_pharmacy_telemetry(robot_id="   ", role="SURGICAL_UNKNOWN")
    )
    assert verdict.approved is False
    assert verdict.action == "CLINICAL_INTERLOCK_STOP"
    assert "INVALID_ROBOT_ID" in verdict.rejection_reasons
    assert "UNKNOWN_CLINICAL_ROLE" in verdict.rejection_reasons


def test_fail_closed_on_non_positive_max_therapeutic_dose_for_compounder() -> None:
    shield = ClinicalRobotShield()
    verdict = shield.evaluate(
        _nominal_pharmacy_telemetry(commanded_dose_mg=0.0, max_therapeutic_dose_mg=0.0)
    )
    assert verdict.approved is False
    assert verdict.action == "CLINICAL_INTERLOCK_STOP"
    assert "NON_POSITIVE_MAX_THERAPEUTIC_DOSE" in verdict.rejection_reasons


def test_unconditional_physical_execution_authorized_false() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        _nominal_pharmacy_telemetry(physical_execution_authorized=True)

    shield = ClinicalRobotShield()
    verdict = shield.evaluate(_nominal_pharmacy_telemetry())
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        ClinicalRobotVerdict(
            robot_id=verdict.robot_id,
            approved=verdict.approved,
            action=verdict.action,
            rejection_reasons=verdict.rejection_reasons,
            oif_v2_bundle=verdict.oif_v2_bundle,
            attestation_hmac=verdict.attestation_hmac,
            physical_execution_authorized=True,
        )


def test_oif_v2_bundle_hmac_verification_and_tamper_rejection() -> None:
    key = b"unit-test-clinical-oif-v2-signing-material"
    shield = ClinicalRobotShield(signing_key=key)
    verdict = shield.evaluate(_nominal_pharmacy_telemetry())
    bundle = verdict.oif_v2_bundle

    assert bundle["schema_version"] == OIF_V2_SCHEMA_VERSION
    assert bundle["domain"] == OIF_V2_DOMAIN_SEPARATOR
    assert verify_clinical_oif_v2_bundle(bundle, signing_key=key) is True
    assert verify_clinical_oif_v2_bundle(bundle, signing_key=b"wrong-signing-material") is False
    assert verify_clinical_oif_v2_bundle("not-a-dict", signing_key=key) is False  # type: ignore[arg-type]

    tampered_decision = copy.deepcopy(bundle)
    tampered_decision["decision"]["approved"] = False
    assert verify_clinical_oif_v2_bundle(tampered_decision, signing_key=key) is False

    tampered_auth = copy.deepcopy(bundle)
    tampered_auth["physical_execution_authorized"] = True
    assert verify_clinical_oif_v2_bundle(tampered_auth, signing_key=key) is False

    tampered_domain = copy.deepcopy(bundle)
    tampered_domain["domain"] = "gpai.other.domain"
    assert verify_clinical_oif_v2_bundle(tampered_domain, signing_key=key) is False


def test_oif_v2_determinism_and_key_separation() -> None:
    tel = _nominal_pharmacy_telemetry()
    v1 = ClinicalRobotShield(signing_key="clinical-key-alpha").evaluate(tel)
    v2 = ClinicalRobotShield(signing_key="clinical-key-alpha").evaluate(tel)
    v3 = ClinicalRobotShield(signing_key="clinical-key-beta").evaluate(tel)

    assert v1.attestation_hmac == v2.attestation_hmac
    assert v1.oif_v2_bundle["payload_sha256"] == v2.oif_v2_bundle["payload_sha256"]
    assert v1.attestation_hmac != v3.attestation_hmac


def test_run_v160_clinical_robot_suite_contract() -> None:
    report = run_v160_clinical_robot_suite()
    assert report["schema_version"] == SUITE_SCHEMA_VERSION
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["scenario_count"] == 6
    assert len(report["scenarios"]) == 6
    assert report["physical_execution_authorized"] is False

    for scenario in report["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["oif_v2_verified"] is True
        assert scenario["physical_execution_authorized"] is False
        assert scenario["verdict"]["physical_execution_authorized"] is False
        assert scenario["verdict"]["oif_v2_bundle"]["physical_execution_authorized"] is False

    # Strictly JSON-serializable
    encoded = json.dumps(report, allow_nan=False)
    assert isinstance(encoded, str)


def test_evaluate_rejects_non_telemetry_type() -> None:
    shield = ClinicalRobotShield()
    with pytest.raises(TypeError, match="ClinicalRobotTelemetry"):
        shield.evaluate({"robot_id": "bad"})  # type: ignore[arg-type]
