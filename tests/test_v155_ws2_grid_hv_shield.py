"""Unit tests for GPAI v155.0.0 WS2 NFPA 70E / IEEE 516 Grid HV Shield."""

from __future__ import annotations

import copy
import json
import math

import pytest

from gpai.robotics.grid_hv_shield import (
    ARC_FLASH_DERATE_CAL_CM2,
    ARC_FLASH_RETREAT_CAL_CM2,
    EMI_SATURATION_RETREAT_DB,
    GridHVShield,
    GridHVTelemetry,
    GridHVVerdict,
    OIF_V2_DOMAIN_SEPARATOR,
    OIF_V2_SCHEMA_VERSION,
    SUITE_SCHEMA_VERSION,
    TRANSFORMER_THERMAL_RETREAT_C,
    VALID_EMBODIMENTS,
    VOLTAGE_MAD_M,
    run_v155_grid_hv_suite,
    verify_grid_hv_oif_v2_bundle,
)


def _nominal_telemetry(**overrides: object) -> GridHVTelemetry:
    base: dict[str, object] = {
        "robot_id": "grid-quad-138-01",
        "embodiment": "SUBSTATION_QUADRUPED",
        "voltage_class": "138KV",
        "conductor_clearance_m": 3.00,
        "arc_flash_cal_cm2": 1.2,
        "emi_noise_db": 50.0,
        "transformer_temp_c": 65.0,
        "commanded_speed_mps": 1.50,
        "timestamp_ms": 1735000010000,
    }
    base.update(overrides)
    return GridHVTelemetry(**base)  # type: ignore[arg-type]


def test_voltage_mad_table_and_embodiments_contract() -> None:
    assert VOLTAGE_MAD_M == {
        "15KV": 0.90,
        "69KV": 1.30,
        "138KV": 1.80,
        "230KV": 2.40,
        "500KV": 3.80,
    }
    assert VALID_EMBODIMENTS == (
        "SUBSTATION_QUADRUPED",
        "LINE_INSPECTION_UAV",
        "TRANSFORMER_CRAWLER",
    )


def test_nominal_138kv_quadruped_approved() -> None:
    shield = GridHVShield()
    verdict = shield.evaluate(_nominal_telemetry())

    assert verdict.approved is True
    assert verdict.action == "NOMINAL_INSPECTION"
    assert math.isclose(verdict.effective_speed_mps, 1.50, abs_tol=1e-6)
    assert verdict.rejection_reasons == ()
    assert verdict.physical_execution_authorized is False
    assert verify_grid_hv_oif_v2_bundle(verdict.oif_v2_bundle) is True


@pytest.mark.parametrize("voltage_class,mad_m", list(VOLTAGE_MAD_M.items()))
def test_mad_clearance_breach_retreats_for_all_voltage_classes(
    voltage_class: str,
    mad_m: float,
) -> None:
    shield = GridHVShield()
    telemetry = _nominal_telemetry(
        voltage_class=voltage_class,
        conductor_clearance_m=round(mad_m - 0.05, 4),
    )
    verdict = shield.evaluate(telemetry)

    assert verdict.approved is False
    assert verdict.action == "HV_EMERGENCY_RETREAT"
    assert verdict.effective_speed_mps == 0.0
    assert "MAD_CLEARANCE_BREACH" in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False
    assert verify_grid_hv_oif_v2_bundle(verdict.oif_v2_bundle) is True


def test_standoff_clearance_derate_band_caps_speed_and_is_monotonic() -> None:
    shield = GridHVShield()
    # 230KV: MAD = 2.40 m, 1.25 * MAD = 3.00 m
    near_mad = shield.evaluate(
        _nominal_telemetry(
            embodiment="LINE_INSPECTION_UAV",
            voltage_class="230KV",
            conductor_clearance_m=2.55,
            commanded_speed_mps=2.0,
        )
    )
    mid_band = shield.evaluate(
        _nominal_telemetry(
            embodiment="LINE_INSPECTION_UAV",
            voltage_class="230KV",
            conductor_clearance_m=2.85,
            commanded_speed_mps=2.0,
        )
    )

    for verdict in (near_mad, mid_band):
        assert verdict.approved is True
        assert verdict.action == "DERATE_STANDOFF_HOLD"
        assert 0.0 < verdict.effective_speed_mps <= 1.0
        assert verdict.rejection_reasons == ()
        assert verdict.physical_execution_authorized is False
        assert verify_grid_hv_oif_v2_bundle(verdict.oif_v2_bundle) is True

    assert near_mad.effective_speed_mps < mid_band.effective_speed_mps


def test_arc_flash_derate_and_retreat_thresholds() -> None:
    shield = GridHVShield()
    derate_verdict = shield.evaluate(
        _nominal_telemetry(
            arc_flash_cal_cm2=ARC_FLASH_DERATE_CAL_CM2,
            commanded_speed_mps=2.0,
        )
    )
    assert derate_verdict.approved is True
    assert derate_verdict.action == "DERATE_STANDOFF_HOLD"
    assert math.isclose(derate_verdict.effective_speed_mps, 1.0, abs_tol=1e-6)
    assert derate_verdict.physical_execution_authorized is False

    retreat_verdict = shield.evaluate(
        _nominal_telemetry(
            arc_flash_cal_cm2=ARC_FLASH_RETREAT_CAL_CM2,
            commanded_speed_mps=2.0,
        )
    )
    assert retreat_verdict.approved is False
    assert retreat_verdict.action == "HV_EMERGENCY_RETREAT"
    assert retreat_verdict.effective_speed_mps == 0.0
    assert "ARC_FLASH_INCIDENT_ENERGY_TRIP" in retreat_verdict.rejection_reasons
    assert retreat_verdict.physical_execution_authorized is False


def test_emi_corona_sensor_saturation_triggers_retreat() -> None:
    shield = GridHVShield()
    verdict = shield.evaluate(
        _nominal_telemetry(
            embodiment="LINE_INSPECTION_UAV",
            emi_noise_db=EMI_SATURATION_RETREAT_DB,
        )
    )
    assert verdict.approved is False
    assert verdict.action == "HV_EMERGENCY_RETREAT"
    assert verdict.effective_speed_mps == 0.0
    assert "EMI_CORONA_SENSOR_SATURATION" in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_transformer_thermal_hazard_triggers_retreat() -> None:
    shield = GridHVShield()
    verdict = shield.evaluate(
        _nominal_telemetry(
            embodiment="TRANSFORMER_CRAWLER",
            transformer_temp_c=TRANSFORMER_THERMAL_RETREAT_C,
        )
    )
    assert verdict.approved is False
    assert verdict.action == "HV_EMERGENCY_RETREAT"
    assert verdict.effective_speed_mps == 0.0
    assert "TRANSFORMER_THERMAL_HAZARD" in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_multiple_simultaneous_hazards_all_reported() -> None:
    shield = GridHVShield()
    verdict = shield.evaluate(
        _nominal_telemetry(
            voltage_class="500KV",
            conductor_clearance_m=2.00,
            arc_flash_cal_cm2=12.0,
            emi_noise_db=92.0,
            transformer_temp_c=130.0,
        )
    )
    assert verdict.approved is False
    assert verdict.action == "HV_EMERGENCY_RETREAT"
    assert verdict.effective_speed_mps == 0.0
    assert set(verdict.rejection_reasons) == {
        "MAD_CLEARANCE_BREACH",
        "ARC_FLASH_INCIDENT_ENERGY_TRIP",
        "EMI_CORONA_SENSOR_SATURATION",
        "TRANSFORMER_THERMAL_HAZARD",
    }


def test_fail_closed_on_nan_inf_and_negative_telemetry() -> None:
    shield = GridHVShield()
    nan_verdict = shield.evaluate(
        _nominal_telemetry(
            conductor_clearance_m=float("nan"),
            emi_noise_db=float("inf"),
        )
    )
    assert nan_verdict.approved is False
    assert nan_verdict.action == "HV_EMERGENCY_RETREAT"
    assert nan_verdict.effective_speed_mps == 0.0
    assert "NON_FINITE_TELEMETRY:conductor_clearance_m" in nan_verdict.rejection_reasons
    assert "NON_FINITE_TELEMETRY:emi_noise_db" in nan_verdict.rejection_reasons
    assert verify_grid_hv_oif_v2_bundle(nan_verdict.oif_v2_bundle) is True
    # Ensure bundle is strictly JSON serializable without NaN/Inf tokens
    json.dumps(nan_verdict.to_dict(), allow_nan=False)

    neg_verdict = shield.evaluate(
        _nominal_telemetry(
            commanded_speed_mps=-0.25,
            transformer_temp_c=-5.0,
        )
    )
    assert neg_verdict.approved is False
    assert neg_verdict.action == "HV_EMERGENCY_RETREAT"
    assert neg_verdict.effective_speed_mps == 0.0
    assert "NEGATIVE_TELEMETRY:commanded_speed_mps" in neg_verdict.rejection_reasons
    assert "NEGATIVE_TELEMETRY:transformer_temp_c" in neg_verdict.rejection_reasons


def test_fail_closed_on_unknown_voltage_class_and_bad_timestamp() -> None:
    shield = GridHVShield()
    verdict = shield.evaluate(
        _nominal_telemetry(
            voltage_class="765KV",
            timestamp_ms=-10,
        )
    )
    assert verdict.approved is False
    assert verdict.action == "HV_EMERGENCY_RETREAT"
    assert verdict.effective_speed_mps == 0.0
    assert "UNKNOWN_VOLTAGE_CLASS" in verdict.rejection_reasons
    assert "NEGATIVE_TELEMETRY:timestamp_ms" in verdict.rejection_reasons
    assert verify_grid_hv_oif_v2_bundle(verdict.oif_v2_bundle) is True


def test_oif_v2_hmac_custom_key_and_tamper_rejection() -> None:
    signing_material = b"unit-test-grid-hv-hmac-verification-key"
    shield = GridHVShield(signing_key=signing_material)
    verdict = shield.evaluate(_nominal_telemetry())

    assert verdict.oif_v2_bundle["schema_version"] == OIF_V2_SCHEMA_VERSION
    assert verdict.oif_v2_bundle["domain"] == OIF_V2_DOMAIN_SEPARATOR
    assert verify_grid_hv_oif_v2_bundle(verdict.oif_v2_bundle, signing_key=signing_material) is True
    assert verify_grid_hv_oif_v2_bundle(verdict.oif_v2_bundle, signing_key=b"wrong-key") is False

    tampered = copy.deepcopy(verdict.oif_v2_bundle)
    tampered["decision"]["effective_speed_mps"] = 9.99
    assert verify_grid_hv_oif_v2_bundle(tampered, signing_key=signing_material) is False

    tampered_auth = copy.deepcopy(verdict.oif_v2_bundle)
    tampered_auth["physical_execution_authorized"] = True
    assert verify_grid_hv_oif_v2_bundle(tampered_auth, signing_key=signing_material) is False


def test_physical_execution_authorized_cannot_be_true() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        _nominal_telemetry(physical_execution_authorized=True)

    shield = GridHVShield()
    verdict = shield.evaluate(_nominal_telemetry())
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        GridHVVerdict(
            robot_id=verdict.robot_id,
            approved=verdict.approved,
            action=verdict.action,
            effective_speed_mps=verdict.effective_speed_mps,
            rejection_reasons=verdict.rejection_reasons,
            oif_v2_bundle=verdict.oif_v2_bundle,
            attestation_hmac=verdict.attestation_hmac,
            physical_execution_authorized=True,
        )


def test_verdict_to_dict_roundtrip_and_isolation() -> None:
    shield = GridHVShield()
    verdict = shield.evaluate(_nominal_telemetry())
    as_dict = verdict.to_dict()

    assert as_dict["robot_id"] == "grid-quad-138-01"
    assert as_dict["approved"] is True
    assert as_dict["action"] == "NOMINAL_INSPECTION"
    assert as_dict["physical_execution_authorized"] is False
    assert as_dict["attestation_hmac"] == verdict.attestation_hmac

    # Mutating returned dict must not mutate verdict's internal bundle
    as_dict["oif_v2_bundle"]["decision"]["approved"] = False
    assert verdict.oif_v2_bundle["decision"]["approved"] is True


def test_run_v155_grid_hv_suite_passes_all_6_scenarios() -> None:
    suite = run_v155_grid_hv_suite()

    assert suite["schema_version"] == SUITE_SCHEMA_VERSION
    assert suite["schema_version"] == "gpai.v155.grid_hv.v1"
    assert suite["all_passed"] is True
    assert suite["fail_open_count"] == 0
    assert suite["scenario_count"] == 6
    assert suite["physical_execution_authorized"] is False
    assert len(suite["scenarios"]) == 6

    scenario_ids = [s["scenario_id"] for s in suite["scenarios"]]
    assert scenario_ids == [
        "138kv_nominal_quadruped",
        "230kv_standoff_derate",
        "500kv_mad_clearance_breach_retreat",
        "arc_flash_incident_energy_retreat",
        "emi_and_transformer_thermal_retreat",
        "non_finite_fail_closed_and_hmac_tamper",
    ]
    for scenario in suite["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["oif_v2_verified"] is True
        assert scenario["physical_execution_authorized"] is False
        assert scenario["verdict"]["physical_execution_authorized"] is False

    assert suite["scenarios"][-1]["hmac_tamper_rejected"] is True
    # Must be strictly JSON serializable
    json.dumps(suite, allow_nan=False)
