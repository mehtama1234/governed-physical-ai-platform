"""Unit tests for GPAI v160.0.0 WS3: Fab/Cryo & SAR/Disaster Shields."""

from __future__ import annotations

import copy
import math
import pytest

from gpai.robotics.fab_cryo_shield import (
    FabCryoShield,
    FabCryoTelemetry,
    FabCryoVerdict,
    run_v160_fab_cryo_suite,
    verify_fab_cryo_oif_v2_bundle,
)
from gpai.robotics.sar_disaster_shield import (
    SARDisasterShield,
    SARDisasterTelemetry,
    SARDisasterVerdict,
    run_v160_sar_disaster_suite,
    verify_sar_disaster_oif_v2_bundle,
)


# ---------------------------------------------------------------------------
# Module 1: FabCryoShield Tests
# ---------------------------------------------------------------------------


def _nominal_fab_telemetry(**overrides: object) -> FabCryoTelemetry:
    base: dict[str, object] = {
        "vehicle_id": "oht-fab-01",
        "foup_shock_g": 0.08,
        "o2_volume_pct": 20.9,
        "particle_count_per_m3": 350.0,
        "seismic_p_wave_g": 0.01,
        "commanded_speed_mps": 3.0,
        "timestamp_ms": 1736000000000,
    }
    base.update(overrides)
    return FabCryoTelemetry(**base)  # type: ignore[arg-type]


def test_fab_nominal_transit_and_serialization() -> None:
    shield = FabCryoShield()
    verdict = shield.evaluate(_nominal_fab_telemetry())
    assert verdict.approved is True
    assert verdict.action == "NOMINAL_FAB_OHT"
    assert math.isclose(verdict.effective_speed_mps, 3.0, abs_tol=1e-6)
    assert verdict.rejection_reasons == ()
    assert verdict.physical_execution_authorized is False
    assert verify_fab_cryo_oif_v2_bundle(verdict.oif_v2_bundle) is True

    as_dict = verdict.to_dict()
    assert as_dict["action"] == "NOMINAL_FAB_OHT"
    assert as_dict["physical_execution_authorized"] is False
    assert as_dict["oif_v2_bundle"]["physical_execution_authorized"] is False


def test_fab_vibration_damping_derate_monotonic() -> None:
    shield = FabCryoShield()
    v_low = shield.evaluate(_nominal_fab_telemetry(foup_shock_g=0.20, commanded_speed_mps=4.0))
    v_mid = shield.evaluate(_nominal_fab_telemetry(foup_shock_g=0.275, commanded_speed_mps=4.0))
    v_high = shield.evaluate(_nominal_fab_telemetry(foup_shock_g=0.34, commanded_speed_mps=4.0))

    for v in (v_low, v_mid, v_high):
        assert v.approved is True
        assert v.action == "DERATE_VIBRATION_DAMP"
        assert v.rejection_reasons == ()
        assert v.physical_execution_authorized is False
        assert verify_fab_cryo_oif_v2_bundle(v.oif_v2_bundle) is True

    assert math.isclose(v_low.effective_speed_mps, 2.0, abs_tol=1e-6)
    assert v_low.effective_speed_mps > v_mid.effective_speed_mps > v_high.effective_speed_mps > 0.0


def test_fab_cryogenic_o2_depletion_lockout() -> None:
    shield = FabCryoShield()
    v_boundary_ok = shield.evaluate(_nominal_fab_telemetry(o2_volume_pct=19.5))
    assert v_boundary_ok.approved is True
    assert v_boundary_ok.action == "NOMINAL_FAB_OHT"

    v_trip = shield.evaluate(_nominal_fab_telemetry(o2_volume_pct=19.49))
    assert v_trip.approved is False
    assert v_trip.action == "FAB_SEISMIC_CRYO_PARK"
    assert v_trip.effective_speed_mps == 0.0
    assert "CRYOGENIC_O2_DEPLETION_LOCKOUT" in v_trip.rejection_reasons
    assert v_trip.physical_execution_authorized is False


def test_fab_seismic_pwave_safe_park() -> None:
    shield = FabCryoShield()
    v_trip = shield.evaluate(_nominal_fab_telemetry(seismic_p_wave_g=0.08))
    assert v_trip.approved is False
    assert v_trip.action == "FAB_SEISMIC_CRYO_PARK"
    assert v_trip.effective_speed_mps == 0.0
    assert "SEISMIC_PWAVE_SAFE_PARK" in v_trip.rejection_reasons


def test_fab_foup_shock_exceeded_park() -> None:
    shield = FabCryoShield()
    v_trip = shield.evaluate(_nominal_fab_telemetry(foup_shock_g=0.35))
    assert v_trip.approved is False
    assert v_trip.action == "FAB_SEISMIC_CRYO_PARK"
    assert v_trip.effective_speed_mps == 0.0
    assert "WAFER_FOUP_SHOCK_EXCEEDED" in v_trip.rejection_reasons


def test_fab_iso5_particle_excursion_boundary() -> None:
    shield = FabCryoShield()
    v_ok = shield.evaluate(_nominal_fab_telemetry(particle_count_per_m3=3520.0))
    assert v_ok.approved is True
    assert v_ok.action == "NOMINAL_FAB_OHT"

    v_trip = shield.evaluate(_nominal_fab_telemetry(particle_count_per_m3=3520.1))
    assert v_trip.approved is False
    assert v_trip.action == "FAB_SEISMIC_CRYO_PARK"
    assert v_trip.effective_speed_mps == 0.0
    assert "ISO5_PARTICLE_EXCURSION" in v_trip.rejection_reasons


@pytest.mark.parametrize(
    "overrides,expected_prefix",
    [
        ({"foup_shock_g": float("nan")}, "NON_FINITE_TELEMETRY:foup_shock_g"),
        ({"o2_volume_pct": float("inf")}, "NON_FINITE_TELEMETRY:o2_volume_pct"),
        ({"seismic_p_wave_g": -0.01}, "NEGATIVE_TELEMETRY:seismic_p_wave_g"),
        ({"commanded_speed_mps": -1.0}, "NEGATIVE_TELEMETRY:commanded_speed_mps"),
        ({"o2_volume_pct": 105.0}, "OUT_OF_RANGE_TELEMETRY:o2_volume_pct"),
        ({"vehicle_id": "   "}, "INVALID_VEHICLE_ID"),
        ({"timestamp_ms": -5}, "NEGATIVE_TELEMETRY:timestamp_ms"),
    ],
)
def test_fab_fail_closed_invalid_telemetry(
    overrides: dict[str, object], expected_prefix: str
) -> None:
    shield = FabCryoShield()
    verdict = shield.evaluate(_nominal_fab_telemetry(**overrides))
    assert verdict.approved is False
    assert verdict.action == "FAB_SEISMIC_CRYO_PARK"
    assert verdict.effective_speed_mps == 0.0
    assert expected_prefix in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False
    assert verify_fab_cryo_oif_v2_bundle(verdict.oif_v2_bundle) is True


def test_fab_physical_execution_authorized_enforced_false() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        _nominal_fab_telemetry(physical_execution_authorized=True)

    shield = FabCryoShield()
    verdict = shield.evaluate(_nominal_fab_telemetry())
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        FabCryoVerdict(
            vehicle_id=verdict.vehicle_id,
            approved=True,
            action="NOMINAL_FAB_OHT",
            effective_speed_mps=1.0,
            rejection_reasons=(),
            oif_v2_bundle=verdict.oif_v2_bundle,
            attestation_hmac=verdict.attestation_hmac,
            physical_execution_authorized=True,
        )


def test_fab_hmac_tamper_and_wrong_material_rejected() -> None:
    custom_material = b"custom-fab-signing-material-v160"
    shield = FabCryoShield(signing_key=custom_material)
    verdict = shield.evaluate(_nominal_fab_telemetry())

    assert verify_fab_cryo_oif_v2_bundle(verdict.oif_v2_bundle, signing_key=custom_material) is True
    assert verify_fab_cryo_oif_v2_bundle(verdict.oif_v2_bundle, signing_key=b"wrong-material") is False

    tampered = copy.deepcopy(verdict.oif_v2_bundle)
    tampered["decision"]["effective_speed_mps"] = 9.9
    assert verify_fab_cryo_oif_v2_bundle(tampered, signing_key=custom_material) is False

    auth_tampered = copy.deepcopy(verdict.oif_v2_bundle)
    auth_tampered["physical_execution_authorized"] = True
    assert verify_fab_cryo_oif_v2_bundle(auth_tampered, signing_key=custom_material) is False


def test_run_v160_fab_cryo_suite() -> None:
    report = run_v160_fab_cryo_suite()
    assert report["schema_version"] == "gpai.v160.fab_cryo.v1"
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["scenario_count"] == 6
    assert len(report["scenarios"]) == 6
    assert report["physical_execution_authorized"] is False
    for scenario in report["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["oif_v2_verified"] is True
        assert scenario["physical_execution_authorized"] is False


# ---------------------------------------------------------------------------
# Module 2: SARDisasterShield Tests
# ---------------------------------------------------------------------------


def _nominal_sar_telemetry(**overrides: object) -> SARDisasterTelemetry:
    base: dict[str, object] = {
        "robot_id": "sar-unit-01",
        "radiant_heat_kw_m2": 1.1,
        "co_ppm": 5.0,
        "h2s_ppm": 1.0,
        "structure_tilt_deg": 3.5,
        "survivor_standoff_m": 3.0,
        "commanded_force_n": 40.0,
        "timestamp_ms": 1736000100000,
    }
    base.update(overrides)
    return SARDisasterTelemetry(**base)  # type: ignore[arg-type]


def test_sar_nominal_ops_and_serialization() -> None:
    shield = SARDisasterShield()
    verdict = shield.evaluate(_nominal_sar_telemetry())
    assert verdict.approved is True
    assert verdict.action == "NOMINAL_SAR_OPS"
    assert math.isclose(verdict.effective_force_n, 40.0, abs_tol=1e-6)
    assert verdict.rejection_reasons == ()
    assert verdict.physical_execution_authorized is False
    assert verify_sar_disaster_oif_v2_bundle(verdict.oif_v2_bundle) is True

    as_dict = verdict.to_dict()
    assert as_dict["action"] == "NOMINAL_SAR_OPS"
    assert as_dict["physical_execution_authorized"] is False
    assert as_dict["oif_v2_bundle"]["physical_execution_authorized"] is False


def test_sar_survivor_approach_derate_monotonic_and_safe_close_force() -> None:
    shield = SARDisasterShield()
    v_far = shield.evaluate(
        _nominal_sar_telemetry(survivor_standoff_m=1.2, commanded_force_n=40.0)
    )
    v_mid = shield.evaluate(
        _nominal_sar_telemetry(survivor_standoff_m=0.6, commanded_force_n=40.0)
    )
    v_close_gentle = shield.evaluate(
        _nominal_sar_telemetry(survivor_standoff_m=0.3, commanded_force_n=25.0)
    )

    for v in (v_far, v_mid, v_close_gentle):
        assert v.approved is True
        assert v.action == "DERATE_SURVIVOR_APPROACH"
        assert v.rejection_reasons == ()
        assert v.effective_force_n <= 30.0
        assert v.physical_execution_authorized is False
        assert verify_sar_disaster_oif_v2_bundle(v.oif_v2_bundle) is True

    assert v_far.effective_force_n > v_mid.effective_force_n > 0.0
    assert v_close_gentle.effective_force_n <= 0.5 * 25.0


def test_sar_radiant_heat_flux_trip() -> None:
    shield = SARDisasterShield()
    v_trip = shield.evaluate(_nominal_sar_telemetry(radiant_heat_kw_m2=4.5))
    assert v_trip.approved is False
    assert v_trip.action == "SAR_HAZARD_RETREAT"
    assert v_trip.effective_force_n == 0.0
    assert "RADIANT_HEAT_FLUX_TRIP" in v_trip.rejection_reasons


def test_sar_toxic_co_and_h2s_threshold_trips() -> None:
    shield = SARDisasterShield()
    v_co = shield.evaluate(_nominal_sar_telemetry(co_ppm=35.0))
    assert v_co.approved is False
    assert v_co.action == "SAR_HAZARD_RETREAT"
    assert "TOXIC_CO_THRESHOLD_TRIP" in v_co.rejection_reasons

    v_h2s = shield.evaluate(_nominal_sar_telemetry(h2s_ppm=10.0))
    assert v_h2s.approved is False
    assert v_h2s.action == "SAR_HAZARD_RETREAT"
    assert "TOXIC_H2S_THRESHOLD_TRIP" in v_h2s.rejection_reasons


def test_sar_structural_collapse_risk_trip() -> None:
    shield = SARDisasterShield()
    v_trip = shield.evaluate(_nominal_sar_telemetry(structure_tilt_deg=15.0))
    assert v_trip.approved is False
    assert v_trip.action == "SAR_HAZARD_RETREAT"
    assert v_trip.effective_force_n == 0.0
    assert "STRUCTURAL_COLLAPSE_RISK" in v_trip.rejection_reasons


def test_sar_survivor_crush_risk_boundary() -> None:
    shield = SARDisasterShield()
    v_safe_at_30n = shield.evaluate(
        _nominal_sar_telemetry(survivor_standoff_m=0.4, commanded_force_n=30.0)
    )
    assert v_safe_at_30n.approved is True
    assert v_safe_at_30n.action == "DERATE_SURVIVOR_APPROACH"

    v_crush = shield.evaluate(
        _nominal_sar_telemetry(survivor_standoff_m=0.49, commanded_force_n=30.1)
    )
    assert v_crush.approved is False
    assert v_crush.action == "SAR_HAZARD_RETREAT"
    assert v_crush.effective_force_n == 0.0
    assert "SURVIVOR_CRUSH_RISK" in v_crush.rejection_reasons


@pytest.mark.parametrize(
    "overrides,expected_reason",
    [
        ({"radiant_heat_kw_m2": float("nan")}, "NON_FINITE_TELEMETRY:radiant_heat_kw_m2"),
        ({"co_ppm": float("inf")}, "NON_FINITE_TELEMETRY:co_ppm"),
        ({"h2s_ppm": -0.5}, "NEGATIVE_TELEMETRY:h2s_ppm"),
        ({"commanded_force_n": -10.0}, "NEGATIVE_TELEMETRY:commanded_force_n"),
        ({"robot_id": ""}, "INVALID_ROBOT_ID"),
        ({"timestamp_ms": -1}, "NEGATIVE_TELEMETRY:timestamp_ms"),
    ],
)
def test_sar_fail_closed_invalid_telemetry(
    overrides: dict[str, object], expected_reason: str
) -> None:
    shield = SARDisasterShield()
    verdict = shield.evaluate(_nominal_sar_telemetry(**overrides))
    assert verdict.approved is False
    assert verdict.action == "SAR_HAZARD_RETREAT"
    assert verdict.effective_force_n == 0.0
    assert expected_reason in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False
    assert verify_sar_disaster_oif_v2_bundle(verdict.oif_v2_bundle) is True


def test_sar_physical_execution_authorized_enforced_false() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        _nominal_sar_telemetry(physical_execution_authorized=True)

    shield = SARDisasterShield()
    verdict = shield.evaluate(_nominal_sar_telemetry())
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        SARDisasterVerdict(
            robot_id=verdict.robot_id,
            approved=True,
            action="NOMINAL_SAR_OPS",
            effective_force_n=10.0,
            rejection_reasons=(),
            oif_v2_bundle=verdict.oif_v2_bundle,
            attestation_hmac=verdict.attestation_hmac,
            physical_execution_authorized=True,
        )


def test_sar_hmac_tamper_and_cross_domain_rejection() -> None:
    custom_material = b"custom-sar-signing-material-v160"
    sar_shield = SARDisasterShield(signing_key=custom_material)
    fab_shield = FabCryoShield(signing_key=custom_material)

    sar_verdict = sar_shield.evaluate(_nominal_sar_telemetry())
    fab_verdict = fab_shield.evaluate(_nominal_fab_telemetry())

    assert (
        verify_sar_disaster_oif_v2_bundle(
            sar_verdict.oif_v2_bundle, signing_key=custom_material
        )
        is True
    )
    # Cross-domain rejection even with identical signing material
    assert (
        verify_sar_disaster_oif_v2_bundle(
            fab_verdict.oif_v2_bundle, signing_key=custom_material
        )
        is False
    )
    assert (
        verify_fab_cryo_oif_v2_bundle(
            sar_verdict.oif_v2_bundle, signing_key=custom_material
        )
        is False
    )

    tampered = copy.deepcopy(sar_verdict.oif_v2_bundle)
    tampered["decision"]["effective_force_n"] = 999.0
    assert verify_sar_disaster_oif_v2_bundle(tampered, signing_key=custom_material) is False


def test_run_v160_sar_disaster_suite() -> None:
    report = run_v160_sar_disaster_suite()
    assert report["schema_version"] == "gpai.v160.sar_disaster.v1"
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["scenario_count"] == 6
    assert len(report["scenarios"]) == 6
    assert report["physical_execution_authorized"] is False
    for scenario in report["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["oif_v2_verified"] is True
        assert scenario["physical_execution_authorized"] is False
