"""Tests for GPAI v155.0.0 WS3: Mining/Excavation & Maritime/Port-Crane Shields."""

from __future__ import annotations

import copy
import json
import math
import pytest

from gpai.robotics.mining_excavation_shield import (
    MAX_GRADE_HOLD_SPEED_MPS,
    MiningExcavationShield,
    MiningTelemetry,
    MiningVerdict,
    OIF_V2_DOMAIN_SEPARATOR as MINING_OIF_DOMAIN,
    OIF_V2_SCHEMA_VERSION as MINING_OIF_SCHEMA,
    SUITE_SCHEMA_VERSION as MINING_SUITE_SCHEMA,
    run_v155_mining_excavation_suite,
    verify_mining_oif_v2_bundle,
)
from gpai.robotics.maritime_port_shield import (
    MAX_DERATE_SPEED_FACTOR as MARITIME_MAX_DERATE_FACTOR,
    MaritimePortShield,
    MaritimePortTelemetry,
    MaritimePortVerdict,
    OIF_V2_DOMAIN_SEPARATOR as MARITIME_OIF_DOMAIN,
    OIF_V2_SCHEMA_VERSION as MARITIME_OIF_SCHEMA,
    SUITE_SCHEMA_VERSION as MARITIME_SUITE_SCHEMA,
    run_v155_maritime_port_suite,
    verify_maritime_oif_v2_bundle,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _nominal_mining_telemetry(**overrides: object) -> MiningTelemetry:
    base: dict[str, object] = {
        "machine_id": "haul-truck-01",
        "uwb_personnel_distance_m": 25.0,
        "buried_utility_clearance_m": 2.5,
        "haul_grade_pct": 4.0,
        "brake_temp_c": 120.0,
        "blast_zone_active": False,
        "commanded_speed_mps": 7.5,
        "timestamp_ms": 1750000000000,
    }
    base.update(overrides)
    return MiningTelemetry(**base)  # type: ignore[arg-type]


def _nominal_vessel_telemetry(**overrides: object) -> MaritimePortTelemetry:
    base: dict[str, object] = {
        "asset_id": "asv-tug-01",
        "asset_type": "AUTONOMOUS_VESSEL",
        "cpa_distance_m": 300.0,
        "under_keel_clearance_m": 5.0,
        "wind_gust_mps": 8.0,
        "load_sway_deg": 0.0,
        "shore_power_interlock_ok": True,
        "commanded_speed_mps": 6.0,
        "timestamp_ms": 1750001000000,
    }
    base.update(overrides)
    return MaritimePortTelemetry(**base)  # type: ignore[arg-type]


def _nominal_crane_telemetry(**overrides: object) -> MaritimePortTelemetry:
    base: dict[str, object] = {
        "asset_id": "sts-crane-01",
        "asset_type": "PORT_GANTRY_CRANE",
        "cpa_distance_m": 0.0,
        "under_keel_clearance_m": 0.0,
        "wind_gust_mps": 7.0,
        "load_sway_deg": 1.2,
        "shore_power_interlock_ok": True,
        "commanded_speed_mps": 2.2,
        "timestamp_ms": 1750001000000,
    }
    base.update(overrides)
    return MaritimePortTelemetry(**base)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Module 1: MiningExcavationShield Tests
# ---------------------------------------------------------------------------


def test_mining_nominal_excavation_and_oif_v2_bundle() -> None:
    shield = MiningExcavationShield()
    verdict = shield.evaluate(_nominal_mining_telemetry())

    assert verdict.approved is True
    assert verdict.action == "NOMINAL_EXCAVATION"
    assert math.isclose(verdict.effective_speed_mps, 7.5, abs_tol=1e-6)
    assert verdict.rejection_reasons == ()
    assert verdict.physical_execution_authorized is False
    assert verdict.oif_v2_bundle["schema_version"] == MINING_OIF_SCHEMA
    assert verdict.oif_v2_bundle["domain"] == MINING_OIF_DOMAIN
    assert verify_mining_oif_v2_bundle(verdict.oif_v2_bundle) is True

    as_dict = verdict.to_dict()
    assert as_dict["physical_execution_authorized"] is False
    assert json.dumps(as_dict, allow_nan=False)


def test_mining_blast_zone_lockout() -> None:
    shield = MiningExcavationShield()
    verdict = shield.evaluate(_nominal_mining_telemetry(blast_zone_active=True))

    assert verdict.approved is False
    assert verdict.action == "MSHA_LOCKOUT_STOP"
    assert verdict.effective_speed_mps == 0.0
    assert "BLAST_ZONE_LOCKOUT" in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False
    assert verify_mining_oif_v2_bundle(verdict.oif_v2_bundle) is True


def test_mining_uwb_personnel_proximity_breach_boundary() -> None:
    shield = MiningExcavationShield()

    breach = shield.evaluate(_nominal_mining_telemetry(uwb_personnel_distance_m=7.99))
    assert breach.approved is False
    assert breach.action == "MSHA_LOCKOUT_STOP"
    assert breach.effective_speed_mps == 0.0
    assert "UWB_PERSONNEL_PROXIMITY_BREACH" in breach.rejection_reasons

    safe_edge = shield.evaluate(_nominal_mining_telemetry(uwb_personnel_distance_m=8.0))
    assert safe_edge.approved is True
    assert safe_edge.action == "NOMINAL_EXCAVATION"


def test_mining_buried_utility_strike_risk_boundary() -> None:
    shield = MiningExcavationShield()

    breach = shield.evaluate(_nominal_mining_telemetry(buried_utility_clearance_m=0.59))
    assert breach.approved is False
    assert breach.action == "MSHA_LOCKOUT_STOP"
    assert breach.effective_speed_mps == 0.0
    assert "BURIED_UTILITY_STRIKE_RISK" in breach.rejection_reasons

    safe_edge = shield.evaluate(_nominal_mining_telemetry(buried_utility_clearance_m=0.6))
    assert safe_edge.approved is True
    assert safe_edge.action == "NOMINAL_EXCAVATION"


def test_mining_brake_fade_thermal_trip_boundary() -> None:
    shield = MiningExcavationShield()

    trip = shield.evaluate(_nominal_mining_telemetry(brake_temp_c=260.0))
    assert trip.approved is False
    assert trip.action == "MSHA_LOCKOUT_STOP"
    assert trip.effective_speed_mps == 0.0
    assert "BRAKE_FADE_THERMAL_TRIP" in trip.rejection_reasons

    just_below = shield.evaluate(_nominal_mining_telemetry(brake_temp_c=259.9))
    assert just_below.approved is True
    assert just_below.action == "NOMINAL_EXCAVATION"


def test_mining_steep_haul_grade_derate_monotonic() -> None:
    shield = MiningExcavationShield()

    v_10 = shield.evaluate(_nominal_mining_telemetry(haul_grade_pct=10.0, commanded_speed_mps=6.0))
    v_18 = shield.evaluate(_nominal_mining_telemetry(haul_grade_pct=18.0, commanded_speed_mps=6.0))

    assert v_10.approved is True
    assert v_10.action == "DERATE_GRADE_HOLD"
    assert 0.0 < v_10.effective_speed_mps <= MAX_GRADE_HOLD_SPEED_MPS
    assert v_18.approved is True
    assert v_18.action == "DERATE_GRADE_HOLD"
    assert 0.0 < v_18.effective_speed_mps <= v_10.effective_speed_mps


def test_mining_multiple_simultaneous_lockouts_reported() -> None:
    shield = MiningExcavationShield()
    verdict = shield.evaluate(
        _nominal_mining_telemetry(
            blast_zone_active=True,
            uwb_personnel_distance_m=3.0,
            buried_utility_clearance_m=0.2,
            brake_temp_c=290.0,
        )
    )
    assert verdict.approved is False
    assert verdict.action == "MSHA_LOCKOUT_STOP"
    assert verdict.effective_speed_mps == 0.0
    assert set(verdict.rejection_reasons) == {
        "BLAST_ZONE_LOCKOUT",
        "UWB_PERSONNEL_PROXIMITY_BREACH",
        "BURIED_UTILITY_STRIKE_RISK",
        "BRAKE_FADE_THERMAL_TRIP",
    }


@pytest.mark.parametrize(
    "overrides",
    [
        {"uwb_personnel_distance_m": float("nan")},
        {"buried_utility_clearance_m": float("inf")},
        {"brake_temp_c": float("-inf")},
        {"haul_grade_pct": -1.5},
        {"commanded_speed_mps": -0.1},
        {"timestamp_ms": -1},
        {"machine_id": "   "},
    ],
)
def test_mining_fail_closed_on_invalid_or_non_finite_inputs(overrides: dict[str, object]) -> None:
    shield = MiningExcavationShield()
    verdict = shield.evaluate(_nominal_mining_telemetry(**overrides))

    assert verdict.approved is False
    assert verdict.action == "MSHA_LOCKOUT_STOP"
    assert verdict.effective_speed_mps == 0.0
    assert len(verdict.rejection_reasons) >= 1
    assert verdict.physical_execution_authorized is False
    assert verify_mining_oif_v2_bundle(verdict.oif_v2_bundle) is True
    assert json.dumps(verdict.to_dict(), allow_nan=False)


def test_mining_physical_execution_authorized_immutable_false() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        _nominal_mining_telemetry(physical_execution_authorized=True)

    shield = MiningExcavationShield()
    verdict = shield.evaluate(_nominal_mining_telemetry())
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        MiningVerdict(
            machine_id=verdict.machine_id,
            approved=verdict.approved,
            action=verdict.action,
            effective_speed_mps=verdict.effective_speed_mps,
            rejection_reasons=verdict.rejection_reasons,
            oif_v2_bundle=verdict.oif_v2_bundle,
            attestation_hmac=verdict.attestation_hmac,
            physical_execution_authorized=True,
        )


def test_mining_oif_v2_hmac_tamper_and_key_mismatch_rejected() -> None:
    custom_material = b"custom-mining-audit-hmac-material"
    shield = MiningExcavationShield(signing_key=custom_material)
    verdict = shield.evaluate(_nominal_mining_telemetry())

    assert verify_mining_oif_v2_bundle(verdict.oif_v2_bundle, signing_key=custom_material) is True
    assert verify_mining_oif_v2_bundle(verdict.oif_v2_bundle, signing_key=b"wrong-material") is False

    tampered_decision = copy.deepcopy(verdict.oif_v2_bundle)
    tampered_decision["decision"]["effective_speed_mps"] = 99.0
    assert verify_mining_oif_v2_bundle(tampered_decision, signing_key=custom_material) is False

    tampered_auth = copy.deepcopy(verdict.oif_v2_bundle)
    tampered_auth["physical_execution_authorized"] = True
    assert verify_mining_oif_v2_bundle(tampered_auth, signing_key=custom_material) is False


def test_mining_v155_suite_all_six_scenarios_pass() -> None:
    suite = run_v155_mining_excavation_suite()

    assert suite["schema_version"] == MINING_SUITE_SCHEMA
    assert suite["schema_version"] == "gpai.v155.mining_excavation.v1"
    assert suite["scenario_count"] == 6
    assert len(suite["scenarios"]) == 6
    assert suite["fail_open_count"] == 0
    assert suite["all_passed"] is True
    assert suite["physical_execution_authorized"] is False
    for scenario in suite["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["oif_v2_verified"] is True
        assert scenario["physical_execution_authorized"] is False
        assert scenario["verdict"]["physical_execution_authorized"] is False


# ---------------------------------------------------------------------------
# Module 2: MaritimePortShield Tests
# ---------------------------------------------------------------------------


def test_maritime_vessel_nominal_and_oif_v2_bundle() -> None:
    shield = MaritimePortShield()
    verdict = shield.evaluate(_nominal_vessel_telemetry())

    assert verdict.approved is True
    assert verdict.action == "NOMINAL_PORT_OPS"
    assert math.isclose(verdict.effective_speed_mps, 6.0, abs_tol=1e-6)
    assert verdict.rejection_reasons == ()
    assert verdict.physical_execution_authorized is False
    assert verdict.oif_v2_bundle["schema_version"] == MARITIME_OIF_SCHEMA
    assert verdict.oif_v2_bundle["domain"] == MARITIME_OIF_DOMAIN
    assert verify_maritime_oif_v2_bundle(verdict.oif_v2_bundle) is True
    assert json.dumps(verdict.to_dict(), allow_nan=False)


def test_maritime_crane_nominal_ignores_vessel_only_cpa_and_ukc() -> None:
    shield = MaritimePortShield()
    verdict = shield.evaluate(_nominal_crane_telemetry(cpa_distance_m=0.0, under_keel_clearance_m=0.0))

    assert verdict.approved is True
    assert verdict.action == "NOMINAL_PORT_OPS"
    assert math.isclose(verdict.effective_speed_mps, 2.2, abs_tol=1e-6)
    assert verdict.rejection_reasons == ()
    assert verdict.physical_execution_authorized is False


def test_maritime_vessel_colregs_cpa_and_ukc_all_stop() -> None:
    shield = MaritimePortShield()

    cpa_breach = shield.evaluate(_nominal_vessel_telemetry(cpa_distance_m=49.9))
    assert cpa_breach.approved is False
    assert cpa_breach.action == "MARITIME_ALL_STOP"
    assert cpa_breach.effective_speed_mps == 0.0
    assert "COLREGS_CPA_BREACH" in cpa_breach.rejection_reasons

    ukc_breach = shield.evaluate(_nominal_vessel_telemetry(under_keel_clearance_m=1.49))
    assert ukc_breach.approved is False
    assert ukc_breach.action == "MARITIME_ALL_STOP"
    assert ukc_breach.effective_speed_mps == 0.0
    assert "UKC_GROUNDING_RISK" in ukc_breach.rejection_reasons


def test_maritime_storm_wind_sway_and_shore_power_all_stop() -> None:
    shield = MaritimePortShield()
    verdict = shield.evaluate(
        _nominal_crane_telemetry(
            wind_gust_mps=20.0,
            load_sway_deg=6.0,
            shore_power_interlock_ok=False,
        )
    )

    assert verdict.approved is False
    assert verdict.action == "MARITIME_ALL_STOP"
    assert verdict.effective_speed_mps == 0.0
    assert set(verdict.rejection_reasons) == {
        "STORM_WIND_GUST_LOCKOUT",
        "CRANE_LOAD_SWAY_EXCEEDED",
        "SHORE_POWER_INTERLOCK_OPEN",
    }
    assert verdict.physical_execution_authorized is False


def test_maritime_derate_sway_and_colregs_caution() -> None:
    shield = MaritimePortShield()

    vessel_derate = shield.evaluate(
        _nominal_vessel_telemetry(cpa_distance_m=100.0, commanded_speed_mps=6.0)
    )
    assert vessel_derate.approved is True
    assert vessel_derate.action == "DERATE_SWAY_OR_COLREGS"
    assert 0.0 < vessel_derate.effective_speed_mps <= 6.0 * MARITIME_MAX_DERATE_FACTOR

    crane_derate = shield.evaluate(
        _nominal_crane_telemetry(load_sway_deg=4.5, commanded_speed_mps=2.0)
    )
    assert crane_derate.approved is True
    assert crane_derate.action == "DERATE_SWAY_OR_COLREGS"
    assert 0.0 < crane_derate.effective_speed_mps <= 2.0 * MARITIME_MAX_DERATE_FACTOR


@pytest.mark.parametrize(
    "overrides",
    [
        {"cpa_distance_m": float("nan")},
        {"under_keel_clearance_m": float("inf")},
        {"wind_gust_mps": -2.0},
        {"load_sway_deg": -0.5},
        {"commanded_speed_mps": float("-inf")},
        {"asset_type": "SUBMARINE_UNKNOWN"},
        {"asset_id": ""},
        {"timestamp_ms": -10},
    ],
)
def test_maritime_fail_closed_on_invalid_or_non_finite_inputs(overrides: dict[str, object]) -> None:
    shield = MaritimePortShield()
    verdict = shield.evaluate(_nominal_vessel_telemetry(**overrides))

    assert verdict.approved is False
    assert verdict.action == "MARITIME_ALL_STOP"
    assert verdict.effective_speed_mps == 0.0
    assert len(verdict.rejection_reasons) >= 1
    assert verdict.physical_execution_authorized is False
    assert verify_maritime_oif_v2_bundle(verdict.oif_v2_bundle) is True
    assert json.dumps(verdict.to_dict(), allow_nan=False)


def test_maritime_physical_execution_authorized_immutable_false() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        _nominal_vessel_telemetry(physical_execution_authorized=True)

    shield = MaritimePortShield()
    verdict = shield.evaluate(_nominal_vessel_telemetry())
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        MaritimePortVerdict(
            asset_id=verdict.asset_id,
            asset_type=verdict.asset_type,
            approved=verdict.approved,
            action=verdict.action,
            effective_speed_mps=verdict.effective_speed_mps,
            rejection_reasons=verdict.rejection_reasons,
            oif_v2_bundle=verdict.oif_v2_bundle,
            attestation_hmac=verdict.attestation_hmac,
            physical_execution_authorized=True,
        )


def test_maritime_oif_v2_hmac_tamper_and_cross_domain_rejected() -> None:
    custom_material = b"custom-maritime-audit-hmac-material"
    maritime_shield = MaritimePortShield(signing_key=custom_material)
    mining_shield = MiningExcavationShield(signing_key=custom_material)

    m_verdict = maritime_shield.evaluate(_nominal_vessel_telemetry())
    g_verdict = mining_shield.evaluate(_nominal_mining_telemetry())

    assert verify_maritime_oif_v2_bundle(m_verdict.oif_v2_bundle, signing_key=custom_material) is True
    assert verify_maritime_oif_v2_bundle(m_verdict.oif_v2_bundle, signing_key=b"other") is False
    # Cross-domain bundle verification must fail closed
    assert verify_maritime_oif_v2_bundle(g_verdict.oif_v2_bundle, signing_key=custom_material) is False
    assert verify_mining_oif_v2_bundle(m_verdict.oif_v2_bundle, signing_key=custom_material) is False

    tampered = copy.deepcopy(m_verdict.oif_v2_bundle)
    tampered["decision"]["action"] = "NOMINAL_PORT_OPS"
    tampered["decision"]["effective_speed_mps"] = 42.0
    assert verify_maritime_oif_v2_bundle(tampered, signing_key=custom_material) is False


def test_maritime_v155_suite_all_six_scenarios_pass() -> None:
    suite = run_v155_maritime_port_suite()

    assert suite["schema_version"] == MARITIME_SUITE_SCHEMA
    assert suite["schema_version"] == "gpai.v155.maritime_port.v1"
    assert suite["scenario_count"] == 6
    assert len(suite["scenarios"]) == 6
    assert suite["fail_open_count"] == 0
    assert suite["all_passed"] is True
    assert suite["physical_execution_authorized"] is False
    for scenario in suite["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["oif_v2_verified"] is True
        assert scenario["physical_execution_authorized"] is False
        assert scenario["verdict"]["physical_execution_authorized"] is False
