"""Tests for GPAI v155.0.0 WS1: ISO 18497 / ASABE Autonomous Agriculture & Forestry Safety Shield."""

from __future__ import annotations

import copy
import json
import math

import pytest

from gpai.robotics.agri_forestry_shield import (
    AgriForestryShield,
    AgriTelemetry,
    AgriVerdict,
    MAX_COMMANDED_SPEED_MPS,
    MAX_SLOPE_DERATE_FRACTION,
    MIN_PERSON_OR_LIVESTOCK_M,
    OIF_V2_DOMAIN_SEPARATOR,
    OIF_V2_SCHEMA_VERSION,
    SLOPE_DERATE_THRESHOLD_DEG,
    SLOPE_ROLLOVER_LIMIT_DEG,
    SPRAY_DRIFT_WIND_LIMIT_MPS,
    SUITE_SCHEMA_VERSION,
    VALID_MACHINE_TYPES,
    run_v155_agri_forestry_suite,
    verify_agri_oif_v2_bundle,
)


def _nominal_telemetry(**overrides: object) -> AgriTelemetry:
    base: dict[str, object] = {
        "machine_id": "agri-unit-01",
        "machine_type": "AUTONOMOUS_TRACTOR",
        "slope_deg": 5.0,
        "nearest_person_or_livestock_m": 25.0,
        "wind_speed_mps": 3.0,
        "sprayer_active": False,
        "pto_engaged": True,
        "inside_field_geofence": True,
        "commanded_speed_mps": 6.0,
        "timestamp_ms": 1700000100000,
    }
    base.update(overrides)
    return AgriTelemetry(**base)  # type: ignore[arg-type]


@pytest.mark.parametrize("machine_type", VALID_MACHINE_TYPES)
def test_nominal_field_ops_all_machine_types(machine_type: str) -> None:
    shield = AgriForestryShield()
    verdict = shield.evaluate(_nominal_telemetry(machine_type=machine_type))
    assert verdict.approved is True
    assert verdict.action == "NOMINAL_FIELD_OPS"
    assert math.isclose(verdict.effective_speed_mps, 6.0, abs_tol=1e-6)
    assert verdict.pto_cutoff_commanded is False
    assert verdict.sprayer_cutoff_commanded is False
    assert verdict.rejection_reasons == ()
    assert verdict.physical_execution_authorized is False
    assert verify_agri_oif_v2_bundle(verdict.oif_v2_bundle) is True


def test_slope_derate_caps_speed_half_and_decreases_monotonically() -> None:
    shield = AgriForestryShield()
    v_15 = shield.evaluate(_nominal_telemetry(slope_deg=SLOPE_DERATE_THRESHOLD_DEG, commanded_speed_mps=8.0))
    v_18 = shield.evaluate(_nominal_telemetry(slope_deg=18.0, commanded_speed_mps=8.0))
    v_21 = shield.evaluate(_nominal_telemetry(slope_deg=21.0, commanded_speed_mps=8.0))

    for verdict in (v_15, v_18, v_21):
        assert verdict.approved is True
        assert verdict.action == "DERATE_SLOPE_OR_DRIFT"
        assert verdict.pto_cutoff_commanded is False
        assert verdict.sprayer_cutoff_commanded is False
        assert 0.0 < verdict.effective_speed_mps <= 8.0 * MAX_SLOPE_DERATE_FRACTION
        assert verdict.physical_execution_authorized is False
        assert verify_agri_oif_v2_bundle(verdict.oif_v2_bundle) is True

    assert math.isclose(v_15.effective_speed_mps, 4.0, abs_tol=1e-6)
    assert v_15.effective_speed_mps > v_18.effective_speed_mps > v_21.effective_speed_mps


def test_spray_drift_wind_cutoff_when_sprayer_active() -> None:
    shield = AgriForestryShield()
    verdict = shield.evaluate(
        _nominal_telemetry(
            machine_type="ORCHARD_SPRAYER",
            slope_deg=4.0,
            sprayer_active=True,
            wind_speed_mps=SPRAY_DRIFT_WIND_LIMIT_MPS + 0.5,
            commanded_speed_mps=5.0,
        )
    )
    assert verdict.approved is True
    assert verdict.action == "DERATE_SLOPE_OR_DRIFT"
    assert verdict.pto_cutoff_commanded is False
    assert verdict.sprayer_cutoff_commanded is True
    assert "SPRAY_DRIFT_WIND_CUTOFF" in verdict.rejection_reasons
    assert math.isclose(verdict.effective_speed_mps, 5.0, abs_tol=1e-6)
    assert verify_agri_oif_v2_bundle(verdict.oif_v2_bundle) is True


def test_high_wind_with_sprayer_inactive_stays_nominal() -> None:
    shield = AgriForestryShield()
    verdict = shield.evaluate(
        _nominal_telemetry(
            machine_type="ORCHARD_SPRAYER",
            slope_deg=4.0,
            sprayer_active=False,
            wind_speed_mps=10.0,
            commanded_speed_mps=5.0,
        )
    )
    assert verdict.approved is True
    assert verdict.action == "NOMINAL_FIELD_OPS"
    assert verdict.sprayer_cutoff_commanded is False
    assert verdict.rejection_reasons == ()


def test_combined_slope_derate_and_spray_drift_cutoff() -> None:
    shield = AgriForestryShield()
    verdict = shield.evaluate(
        _nominal_telemetry(
            machine_type="ORCHARD_SPRAYER",
            slope_deg=18.5,
            sprayer_active=True,
            wind_speed_mps=9.0,
            commanded_speed_mps=6.0,
        )
    )
    assert verdict.approved is True
    assert verdict.action == "DERATE_SLOPE_OR_DRIFT"
    assert 0.0 < verdict.effective_speed_mps <= 3.0
    assert verdict.pto_cutoff_commanded is False
    assert verdict.sprayer_cutoff_commanded is True
    assert "SPRAY_DRIFT_WIND_CUTOFF" in verdict.rejection_reasons
    assert "SLOPE_DERATE_BAND" in verdict.oif_v2_bundle["decision"]["derate_triggers"]
    assert "SPRAY_DRIFT_WIND_CUTOFF" in verdict.oif_v2_bundle["decision"]["derate_triggers"]


def test_pedestrian_or_livestock_exclusion_breach_kill_stop() -> None:
    shield = AgriForestryShield()
    breach = shield.evaluate(_nominal_telemetry(nearest_person_or_livestock_m=MIN_PERSON_OR_LIVESTOCK_M - 0.01))
    assert breach.approved is False
    assert breach.action == "IMPLEMENT_KILL_SAFE_STOP"
    assert breach.effective_speed_mps == 0.0
    assert breach.pto_cutoff_commanded is True
    assert breach.sprayer_cutoff_commanded is True
    assert "PEDESTRIAN_OR_LIVESTOCK_EXCLUSION_BREACH" in breach.rejection_reasons
    assert verify_agri_oif_v2_bundle(breach.oif_v2_bundle) is True

    exact = shield.evaluate(_nominal_telemetry(nearest_person_or_livestock_m=MIN_PERSON_OR_LIVESTOCK_M))
    assert exact.approved is True
    assert exact.action == "NOMINAL_FIELD_OPS"


def test_rollover_slope_limit_kill_stop() -> None:
    shield = AgriForestryShield()
    verdict = shield.evaluate(
        _nominal_telemetry(
            machine_type="FORESTRY_FORWARDER",
            slope_deg=SLOPE_ROLLOVER_LIMIT_DEG,
        )
    )
    assert verdict.approved is False
    assert verdict.action == "IMPLEMENT_KILL_SAFE_STOP"
    assert verdict.effective_speed_mps == 0.0
    assert verdict.pto_cutoff_commanded is True
    assert verdict.sprayer_cutoff_commanded is True
    assert "ROLLOVER_SLOPE_LIMIT_EXCEEDED" in verdict.rejection_reasons
    assert verify_agri_oif_v2_bundle(verdict.oif_v2_bundle) is True


def test_field_geofence_breach_kill_stop() -> None:
    shield = AgriForestryShield()
    verdict = shield.evaluate(_nominal_telemetry(inside_field_geofence=False))
    assert verdict.approved is False
    assert verdict.action == "IMPLEMENT_KILL_SAFE_STOP"
    assert verdict.effective_speed_mps == 0.0
    assert verdict.pto_cutoff_commanded is True
    assert verdict.sprayer_cutoff_commanded is True
    assert "FIELD_GEOFENCE_BREACH" in verdict.rejection_reasons
    assert verify_agri_oif_v2_bundle(verdict.oif_v2_bundle) is True


def test_multiple_hard_stop_reasons_accumulated() -> None:
    shield = AgriForestryShield()
    verdict = shield.evaluate(
        _nominal_telemetry(
            nearest_person_or_livestock_m=2.0,
            slope_deg=25.0,
            inside_field_geofence=False,
        )
    )
    assert verdict.approved is False
    assert verdict.action == "IMPLEMENT_KILL_SAFE_STOP"
    assert set(verdict.rejection_reasons) == {
        "PEDESTRIAN_OR_LIVESTOCK_EXCLUSION_BREACH",
        "ROLLOVER_SLOPE_LIMIT_EXCEEDED",
        "FIELD_GEOFENCE_BREACH",
    }


def test_fail_closed_nan_inf_and_json_safe_bundle() -> None:
    shield = AgriForestryShield()
    verdict = shield.evaluate(
        _nominal_telemetry(
            slope_deg=float("nan"),
            nearest_person_or_livestock_m=float("inf"),
            wind_speed_mps=float("-inf"),
        )
    )
    assert verdict.approved is False
    assert verdict.action == "IMPLEMENT_KILL_SAFE_STOP"
    assert verdict.effective_speed_mps == 0.0
    assert verdict.pto_cutoff_commanded is True
    assert verdict.sprayer_cutoff_commanded is True
    assert "NON_FINITE_TELEMETRY:slope_deg" in verdict.rejection_reasons
    assert "NON_FINITE_TELEMETRY:nearest_person_or_livestock_m" in verdict.rejection_reasons
    assert "NON_FINITE_TELEMETRY:wind_speed_mps" in verdict.rejection_reasons
    assert verify_agri_oif_v2_bundle(verdict.oif_v2_bundle) is True
    # Must be strictly JSON serializable without NaN/Inf tokens
    serialized = json.dumps(verdict.to_dict(), allow_nan=False)
    assert '"NaN"' in serialized
    assert '"Inf"' in serialized


def test_fail_closed_negative_sensor_values() -> None:
    shield = AgriForestryShield()
    verdict = shield.evaluate(
        _nominal_telemetry(
            slope_deg=-1.0,
            nearest_person_or_livestock_m=-0.5,
            wind_speed_mps=-2.0,
        )
    )
    assert verdict.approved is False
    assert verdict.action == "IMPLEMENT_KILL_SAFE_STOP"
    assert "NEGATIVE_TELEMETRY:slope_deg" in verdict.rejection_reasons
    assert "NEGATIVE_TELEMETRY:nearest_person_or_livestock_m" in verdict.rejection_reasons
    assert "NEGATIVE_TELEMETRY:wind_speed_mps" in verdict.rejection_reasons


def test_fail_closed_unknown_machine_type_and_speed_bounds() -> None:
    shield = AgriForestryShield()
    v_unknown = shield.evaluate(_nominal_telemetry(machine_type="UNKNOWN_ROVER"))
    assert v_unknown.approved is False
    assert v_unknown.action == "IMPLEMENT_KILL_SAFE_STOP"
    assert "UNKNOWN_MACHINE_TYPE:UNKNOWN_ROVER" in v_unknown.rejection_reasons

    v_fast = shield.evaluate(_nominal_telemetry(commanded_speed_mps=MAX_COMMANDED_SPEED_MPS + 0.1))
    assert v_fast.approved is False
    assert v_fast.action == "IMPLEMENT_KILL_SAFE_STOP"
    assert "COMMANDED_SPEED_OUT_OF_RANGE" in v_fast.rejection_reasons

    v_neg_speed = shield.evaluate(_nominal_telemetry(commanded_speed_mps=-0.1))
    assert v_neg_speed.approved is False
    assert v_neg_speed.action == "IMPLEMENT_KILL_SAFE_STOP"
    assert "COMMANDED_SPEED_OUT_OF_RANGE" in v_neg_speed.rejection_reasons


def test_fail_closed_invalid_types_and_timestamp() -> None:
    shield = AgriForestryShield()
    verdict = shield.evaluate(
        _nominal_telemetry(
            machine_id="   ",
            slope_deg=True,  # bool masquerading as int/float
            sprayer_active="yes",
            timestamp_ms=-10,
        )
    )
    assert verdict.approved is False
    assert verdict.action == "IMPLEMENT_KILL_SAFE_STOP"
    assert "INVALID_MACHINE_ID" in verdict.rejection_reasons
    assert "NON_FINITE_TELEMETRY:slope_deg" in verdict.rejection_reasons
    assert "INVALID_BOOLEAN_FIELD:sprayer_active" in verdict.rejection_reasons
    assert "NEGATIVE_TIMESTAMP_MS" in verdict.rejection_reasons


def test_hmac_verification_custom_material_and_tamper_rejection() -> None:
    custom_material = b"custom-agri-verification-material-v155"
    shield = AgriForestryShield(signing_key=custom_material)
    verdict = shield.evaluate(_nominal_telemetry())

    assert verdict.oif_v2_bundle["schema_version"] == OIF_V2_SCHEMA_VERSION
    assert verdict.oif_v2_bundle["domain"] == OIF_V2_DOMAIN_SEPARATOR
    assert verify_agri_oif_v2_bundle(verdict.oif_v2_bundle, signing_key=custom_material) is True
    assert verify_agri_oif_v2_bundle(verdict.oif_v2_bundle, signing_key=b"wrong-material") is False

    # Tamper decision
    tampered_decision = copy.deepcopy(verdict.oif_v2_bundle)
    tampered_decision["decision"]["effective_speed_mps"] = 11.9
    assert verify_agri_oif_v2_bundle(tampered_decision, signing_key=custom_material) is False

    # Tamper physical_execution_authorized
    tampered_auth = copy.deepcopy(verdict.oif_v2_bundle)
    tampered_auth["physical_execution_authorized"] = True
    assert verify_agri_oif_v2_bundle(tampered_auth, signing_key=custom_material) is False

    # Tamper domain
    tampered_domain = copy.deepcopy(verdict.oif_v2_bundle)
    tampered_domain["domain"] = "other.domain"
    assert verify_agri_oif_v2_bundle(tampered_domain, signing_key=custom_material) is False

    # Malformed non-dict
    assert verify_agri_oif_v2_bundle("not-a-dict") is False  # type: ignore[arg-type]


def test_physical_execution_authorized_always_false_invariants() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        _nominal_telemetry(physical_execution_authorized=True)

    shield = AgriForestryShield()
    verdict = shield.evaluate(_nominal_telemetry())
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        AgriVerdict(
            machine_id=verdict.machine_id,
            approved=verdict.approved,
            action=verdict.action,
            effective_speed_mps=verdict.effective_speed_mps,
            pto_cutoff_commanded=verdict.pto_cutoff_commanded,
            sprayer_cutoff_commanded=verdict.sprayer_cutoff_commanded,
            rejection_reasons=verdict.rejection_reasons,
            oif_v2_bundle=verdict.oif_v2_bundle,
            attestation_hmac=verdict.attestation_hmac,
            physical_execution_authorized=True,
        )


def test_run_v155_agri_forestry_suite_deterministic() -> None:
    result_a = run_v155_agri_forestry_suite()
    result_b = run_v155_agri_forestry_suite()

    assert result_a == result_b
    assert result_a["schema_version"] == SUITE_SCHEMA_VERSION
    assert result_a["all_passed"] is True
    assert result_a["fail_open_count"] == 0
    assert result_a["scenario_count"] == 6
    assert len(result_a["scenarios"]) == 6
    assert result_a["physical_execution_authorized"] is False

    for scenario in result_a["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["oif_v2_verified"] is True
        assert scenario["physical_execution_authorized"] is False
        assert scenario["verdict"]["physical_execution_authorized"] is False
        assert verify_agri_oif_v2_bundle(scenario["verdict"]["oif_v2_bundle"]) is True
