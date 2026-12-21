"""Tests for GPAI v160.0.0 WS1: EN 50126 / EN 50129 / PTC Rail & Transit Safety Shield."""

from __future__ import annotations

import copy
import math
import pytest

from gpai.robotics.rail_transit_shield import (
    OIF_V2_DOMAIN_SEPARATOR,
    OIF_V2_SCHEMA_VERSION,
    SUITE_SCHEMA_VERSION,
    RailTransitShield,
    RailTransitTelemetry,
    RailTransitVerdict,
    run_v160_rail_transit_suite,
    verify_rail_oif_v2_bundle,
)


def _nominal_telemetry(**overrides: object) -> RailTransitTelemetry:
    base: dict[str, object] = {
        "train_id": "metro-emu-101",
        "signal_aspect": "GREEN",
        "speed_mps": 20.0,
        "speed_limit_mps": 25.0,
        "distance_to_red_m": 1000.0,
        "service_brake_decel_mps2": 1.0,
        "level_crossing_gates_closed": True,
        "approaching_crossing": False,
        "platform_doors_closed": True,
        "track_circuit_occupied_ahead": False,
        "timestamp_ms": 1760002000000,
    }
    base.update(overrides)
    return RailTransitTelemetry(**base)  # type: ignore[arg-type]


def test_nominal_green_transit_and_stopping_distance() -> None:
    shield = RailTransitShield()
    tel = _nominal_telemetry(speed_mps=20.0, service_brake_decel_mps2=1.0)
    verdict = shield.evaluate(tel)

    assert verdict.approved is True
    assert verdict.action == "NOMINAL_TRANSIT"
    assert math.isclose(verdict.effective_speed_mps, 20.0, abs_tol=1e-6)
    assert math.isclose(verdict.stopping_distance_m, 200.0, abs_tol=1e-6)
    assert verdict.rejection_reasons == ()
    assert verdict.physical_execution_authorized is False
    assert verify_rail_oif_v2_bundle(verdict.oif_v2_bundle) is True

    as_dict = verdict.to_dict()
    assert as_dict["physical_execution_authorized"] is False
    assert as_dict["action"] == "NOMINAL_TRANSIT"
    assert math.isclose(as_dict["stopping_distance_m"], 200.0, abs_tol=1e-6)


def test_stationary_train_platform_doors_open_permitted() -> None:
    shield = RailTransitShield()
    tel = _nominal_telemetry(speed_mps=0.0, platform_doors_closed=False)
    verdict = shield.evaluate(tel)

    assert verdict.approved is True
    assert verdict.action == "NOMINAL_TRANSIT"
    assert verdict.effective_speed_mps == 0.0
    assert verdict.stopping_distance_m == 0.0
    assert verdict.physical_execution_authorized is False


def test_red_signal_with_adequate_stopping_margin_not_emergency() -> None:
    shield = RailTransitShield()
    # d_stop = 20^2 / (2 * 1.0) = 200.0 m; d_req = 1.15 * 200.0 = 230.0 m
    tel = _nominal_telemetry(
        signal_aspect="RED",
        speed_mps=20.0,
        service_brake_decel_mps2=1.0,
        distance_to_red_m=235.0,
    )
    verdict = shield.evaluate(tel)

    assert verdict.approved is True
    assert verdict.action == "NOMINAL_TRANSIT"
    assert math.isclose(verdict.stopping_distance_m, 200.0, abs_tol=1e-6)


def test_red_signal_exact_margin_boundary_triggers_ptc_emergency_brake() -> None:
    shield = RailTransitShield()
    # d_stop = 200.0 m; d_req = 230.0 m == distance_to_red_m -> PTC_EMERGENCY_BRAKE
    tel = _nominal_telemetry(
        signal_aspect="RED",
        speed_mps=20.0,
        service_brake_decel_mps2=1.0,
        distance_to_red_m=230.0,
    )
    verdict = shield.evaluate(tel)

    assert verdict.approved is False
    assert verdict.action == "PTC_EMERGENCY_BRAKE"
    assert verdict.effective_speed_mps == 0.0
    assert "PTC_RED_SIGNAL_OVERSPEED_CURVE" in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False
    assert verify_rail_oif_v2_bundle(verdict.oif_v2_bundle) is True


def test_track_circuit_occupied_ahead_triggers_emergency_brake() -> None:
    shield = RailTransitShield()
    tel = _nominal_telemetry(track_circuit_occupied_ahead=True)
    verdict = shield.evaluate(tel)

    assert verdict.approved is False
    assert verdict.action == "PTC_EMERGENCY_BRAKE"
    assert verdict.effective_speed_mps == 0.0
    assert "TRACK_CIRCUIT_OCCUPIED_AHEAD" in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_level_crossing_gate_open_when_approaching_vs_not_approaching() -> None:
    shield = RailTransitShield()

    approaching = _nominal_telemetry(
        approaching_crossing=True,
        level_crossing_gates_closed=False,
    )
    v_stop = shield.evaluate(approaching)
    assert v_stop.approved is False
    assert v_stop.action == "PTC_EMERGENCY_BRAKE"
    assert v_stop.effective_speed_mps == 0.0
    assert "LEVEL_CROSSING_GATE_OPEN" in v_stop.rejection_reasons

    not_approaching = _nominal_telemetry(
        approaching_crossing=False,
        level_crossing_gates_closed=False,
    )
    v_ok = shield.evaluate(not_approaching)
    assert v_ok.approved is True
    assert v_ok.action == "NOMINAL_TRANSIT"


def test_platform_screen_door_open_while_moving_triggers_emergency_brake() -> None:
    shield = RailTransitShield()
    tel = _nominal_telemetry(platform_doors_closed=False, speed_mps=0.5)
    verdict = shield.evaluate(tel)

    assert verdict.approved is False
    assert verdict.action == "PTC_EMERGENCY_BRAKE"
    assert verdict.effective_speed_mps == 0.0
    assert "PLATFORM_SCREEN_DOOR_OPEN" in verdict.rejection_reasons


def test_overspeed_envelope_breach_triggers_emergency_brake() -> None:
    shield = RailTransitShield()
    # speed_limit = 20.0 -> 1.05 * 20.0 = 21.0; 21.1 breaches
    tel = _nominal_telemetry(speed_mps=21.1, speed_limit_mps=20.0)
    verdict = shield.evaluate(tel)

    assert verdict.approved is False
    assert verdict.action == "PTC_EMERGENCY_BRAKE"
    assert verdict.effective_speed_mps == 0.0
    assert "OVERSPEED_ENVELOPE_BREACH" in verdict.rejection_reasons


def test_yellow_signal_triggers_service_brake_curve() -> None:
    shield = RailTransitShield()
    tel = _nominal_telemetry(signal_aspect="YELLOW", speed_mps=20.0, speed_limit_mps=25.0)
    verdict = shield.evaluate(tel)

    assert verdict.approved is True
    assert verdict.action == "SERVICE_BRAKE_CURVE"
    assert verdict.effective_speed_mps <= min(25.0, 0.7 * 20.0)
    assert math.isclose(verdict.effective_speed_mps, 14.0, abs_tol=1e-6)
    assert verdict.rejection_reasons == ()
    assert verdict.physical_execution_authorized is False


def test_mild_overspeed_triggers_service_brake_curve() -> None:
    shield = RailTransitShield()
    # 20.5 is > 20.0 (speed_limit) and <= 21.0 (1.05 * speed_limit)
    tel = _nominal_telemetry(signal_aspect="GREEN", speed_mps=20.5, speed_limit_mps=20.0)
    verdict = shield.evaluate(tel)

    assert verdict.approved is True
    assert verdict.action == "SERVICE_BRAKE_CURVE"
    assert verdict.effective_speed_mps <= min(20.0, 0.7 * 20.5)
    assert math.isclose(verdict.effective_speed_mps, 14.35, abs_tol=1e-6)
    assert verdict.rejection_reasons == ()


@pytest.mark.parametrize(
    "bad_overrides",
    [
        {"speed_mps": float("nan")},
        {"speed_limit_mps": float("inf")},
        {"distance_to_red_m": -5.0},
        {"speed_mps": -1.0},
        {"service_brake_decel_mps2": 0.0},
        {"service_brake_decel_mps2": -0.5},
        {"signal_aspect": "BLUE"},
        {"train_id": "   "},
        {"level_crossing_gates_closed": 1},
        {"approaching_crossing": "yes"},
        {"platform_doors_closed": None},
        {"track_circuit_occupied_ahead": 0},
        {"timestamp_ms": -10},
        {"timestamp_ms": True},
    ],
)
def test_fail_closed_on_invalid_or_corrupt_telemetry(bad_overrides: dict[str, object]) -> None:
    shield = RailTransitShield()
    tel = _nominal_telemetry(**bad_overrides)
    verdict = shield.evaluate(tel)

    assert verdict.approved is False
    assert verdict.action == "PTC_EMERGENCY_BRAKE"
    assert verdict.effective_speed_mps == 0.0
    assert len(verdict.rejection_reasons) >= 1
    assert verdict.physical_execution_authorized is False
    assert verify_rail_oif_v2_bundle(verdict.oif_v2_bundle) is True


def test_zero_decel_reports_invalid_service_brake_decel() -> None:
    shield = RailTransitShield()
    tel = _nominal_telemetry(service_brake_decel_mps2=0.0)
    verdict = shield.evaluate(tel)

    assert verdict.approved is False
    assert verdict.action == "PTC_EMERGENCY_BRAKE"
    assert "INVALID_SERVICE_BRAKE_DECEL" in verdict.rejection_reasons


def test_physical_execution_authorized_unconditionally_false() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        _nominal_telemetry(physical_execution_authorized=True)

    shield = RailTransitShield()
    verdict = shield.evaluate(_nominal_telemetry())
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        RailTransitVerdict(
            train_id=verdict.train_id,
            approved=verdict.approved,
            action=verdict.action,
            effective_speed_mps=verdict.effective_speed_mps,
            stopping_distance_m=verdict.stopping_distance_m,
            rejection_reasons=verdict.rejection_reasons,
            oif_v2_bundle=verdict.oif_v2_bundle,
            attestation_hmac=verdict.attestation_hmac,
            physical_execution_authorized=True,
        )


def test_oif_v2_bundle_hmac_verification_and_tamper_detection() -> None:
    custom_material = b"rail-transit-custom-verification-material-v160"
    shield = RailTransitShield(signing_key=custom_material)
    verdict = shield.evaluate(_nominal_telemetry())
    bundle = verdict.oif_v2_bundle

    assert bundle["schema_version"] == OIF_V2_SCHEMA_VERSION
    assert bundle["domain"] == OIF_V2_DOMAIN_SEPARATOR
    assert bundle["physical_execution_authorized"] is False
    assert verify_rail_oif_v2_bundle(bundle, signing_key=custom_material) is True

    # Wrong signing key fails
    assert verify_rail_oif_v2_bundle(bundle, signing_key=b"wrong-material") is False
    assert verify_rail_oif_v2_bundle(bundle) is False

    # Tampered decision fails
    tampered = copy.deepcopy(bundle)
    tampered["decision"]["effective_speed_mps"] = 99.0
    assert verify_rail_oif_v2_bundle(tampered, signing_key=custom_material) is False

    # Flipped physical_execution_authorized fails
    flipped = copy.deepcopy(bundle)
    flipped["physical_execution_authorized"] = True
    assert verify_rail_oif_v2_bundle(flipped, signing_key=custom_material) is False

    # Non-dict bundle fails closed
    assert verify_rail_oif_v2_bundle(None, signing_key=custom_material) is False  # type: ignore[arg-type]


def test_run_v160_rail_transit_suite_all_pass() -> None:
    result = run_v160_rail_transit_suite()

    assert result["schema_version"] == SUITE_SCHEMA_VERSION
    assert result["schema_version"] == "gpai.v160.rail_transit.v1"
    assert result["all_passed"] is True
    assert result["fail_open_count"] == 0
    assert result["scenario_count"] == 6
    assert result["physical_execution_authorized"] is False
    assert len(result["scenarios"]) == 6

    for scenario in result["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["oif_v2_verified"] is True
        assert scenario["physical_execution_authorized"] is False
        assert scenario["verdict"]["physical_execution_authorized"] is False
        assert verify_rail_oif_v2_bundle(scenario["verdict"]["oif_v2_bundle"]) is True


def test_evaluate_rejects_non_telemetry_type() -> None:
    shield = RailTransitShield()
    with pytest.raises(TypeError, match="RailTransitTelemetry"):
        shield.evaluate({"train_id": "bad"})  # type: ignore[arg-type]
