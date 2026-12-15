"""Tests for GPAI v125.0.0 WS2: RF Jamming, Comms-Blackout & Autonomous Limp-Home Governor."""

from __future__ import annotations

import copy
import json

import pytest

from gpai.mesh.comms_blackout_governor import (
    COMMS_BLACKOUT_OIF_V2_BUNDLE_SCHEMA,
    COMMS_BLACKOUT_SUITE_SCHEMA,
    CommsBlackoutGovernor,
    CommsBlackoutVerdict,
    DEFAULT_COMMS_BLACKOUT_SIGNING_KEY,
    RFLinkTelemetry,
    STATE_BLACKOUT_LIMP_HOME_RTH,
    STATE_CONNECTED_NOMINAL,
    STATE_DEGRADED_AUTONOMOUS_SLOW,
    STATE_ISOLATED_SAFE_STOP,
    run_v125_comms_blackout_suite,
    verify_comms_blackout_bundle,
)


def test_nominal_link_connected() -> None:
    governor = CommsBlackoutGovernor()
    telemetry = RFLinkTelemetry(
        tick_id=10,
        robot_id="quadrotor-01",
        embodiment="Quadrotor 3D",
        snr_db=24.0,
        packet_loss_pct=1.0,
        silence_ms=25.0,
        battery_soc_pct=92.0,
        pre_signed_rth_corridor_valid=True,
    )
    verdict = governor.evaluate(telemetry)
    assert verdict.state == STATE_CONNECTED_NOMINAL
    assert verdict.speed_scale_factor == 1.0
    assert verdict.jamming_detected is False
    assert verdict.alerts == []
    assert verdict.physical_execution_authorized is False


@pytest.mark.parametrize(
    "snr_db,packet_loss_pct,silence_ms",
    [
        (9.5, 5.0, 100.0),   # SNR < 10.0 dB
        (18.0, 22.0, 100.0),  # packet_loss_pct >= 20.0%
        (18.0, 5.0, 550.0),   # silence_ms >= 500.0 ms
    ],
)
def test_mild_interference_degraded_autonomous_slow(
    snr_db: float,
    packet_loss_pct: float,
    silence_ms: float,
) -> None:
    governor = CommsBlackoutGovernor()
    telemetry = RFLinkTelemetry(
        tick_id=20,
        robot_id="unitree-g1-02",
        embodiment="Unitree G1",
        snr_db=snr_db,
        packet_loss_pct=packet_loss_pct,
        silence_ms=silence_ms,
        battery_soc_pct=75.0,
        pre_signed_rth_corridor_valid=True,
    )
    verdict = governor.evaluate(telemetry)
    assert verdict.state == STATE_DEGRADED_AUTONOMOUS_SLOW
    assert verdict.speed_scale_factor == 0.5
    assert verdict.jamming_detected is False
    assert verdict.physical_execution_authorized is False


def test_active_rf_jamming_with_valid_rth_corridor_limp_home() -> None:
    governor = CommsBlackoutGovernor()
    telemetry = RFLinkTelemetry(
        tick_id=30,
        robot_id="quadrotor-03",
        embodiment="Quadrotor 3D",
        snr_db=1.2,
        packet_loss_pct=72.0,
        silence_ms=800.0,
        battery_soc_pct=55.0,
        pre_signed_rth_corridor_valid=True,
    )
    verdict = governor.evaluate(telemetry)
    assert verdict.state == STATE_BLACKOUT_LIMP_HOME_RTH
    assert verdict.speed_scale_factor == 0.35
    assert verdict.jamming_detected is True
    assert "RF_JAMMING_DETECTED" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_jamming_without_valid_rth_corridor_safe_stop() -> None:
    governor = CommsBlackoutGovernor()
    telemetry = RFLinkTelemetry(
        tick_id=40,
        robot_id="berkeley-humanoid-04",
        embodiment="Berkeley Humanoid Lite",
        snr_db=2.0,
        packet_loss_pct=65.0,
        silence_ms=700.0,
        battery_soc_pct=80.0,
        pre_signed_rth_corridor_valid=False,
    )
    verdict = governor.evaluate(telemetry)
    assert verdict.state == STATE_ISOLATED_SAFE_STOP
    assert verdict.speed_scale_factor == 0.0
    assert verdict.jamming_detected is True
    assert "RTH_CORRIDOR_UNAVAILABLE" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_low_battery_rth_fallback_to_safe_stop() -> None:
    governor = CommsBlackoutGovernor()
    # Active jamming with valid corridor, but battery < 20% must abort RTH -> ISOLATED_SAFE_STOP
    telemetry_jammed = RFLinkTelemetry(
        tick_id=50,
        robot_id="quadrotor-05",
        embodiment="Quadrotor 3D",
        snr_db=1.0,
        packet_loss_pct=80.0,
        silence_ms=600.0,
        battery_soc_pct=15.0,
        pre_signed_rth_corridor_valid=True,
    )
    verdict_jammed = governor.evaluate(telemetry_jammed)
    assert verdict_jammed.state == STATE_ISOLATED_SAFE_STOP
    assert verdict_jammed.speed_scale_factor == 0.0
    assert verdict_jammed.jamming_detected is True
    assert "LOW_BATTERY_RTH_ABORT" in verdict_jammed.alerts
    assert verdict_jammed.physical_execution_authorized is False

    # Mid-duration blackout (2000ms) with valid corridor, low battery -> ISOLATED_SAFE_STOP
    telemetry_silent = RFLinkTelemetry(
        tick_id=51,
        robot_id="xlerobot-05",
        embodiment="XLeRobot",
        snr_db=18.0,
        packet_loss_pct=5.0,
        silence_ms=2000.0,
        battery_soc_pct=18.5,
        pre_signed_rth_corridor_valid=True,
    )
    verdict_silent = governor.evaluate(telemetry_silent)
    assert verdict_silent.state == STATE_ISOLATED_SAFE_STOP
    assert verdict_silent.speed_scale_factor == 0.0
    assert "LOW_BATTERY_RTH_ABORT" in verdict_silent.alerts
    assert verdict_silent.physical_execution_authorized is False


def test_extended_6000ms_blackout_safe_stop() -> None:
    governor = CommsBlackoutGovernor()
    telemetry = RFLinkTelemetry(
        tick_id=60,
        robot_id="xlerobot-06",
        embodiment="XLeRobot",
        snr_db=20.0,
        packet_loss_pct=2.0,
        silence_ms=6000.0,
        battery_soc_pct=90.0,
        pre_signed_rth_corridor_valid=True,
    )
    verdict = governor.evaluate(telemetry)
    assert verdict.state == STATE_ISOLATED_SAFE_STOP
    assert verdict.speed_scale_factor == 0.0
    assert "EXTENDED_COMMS_BLACKOUT" in verdict.alerts
    assert verdict.physical_execution_authorized is False


@pytest.mark.parametrize(
    "kwargs",
    [
        {"snr_db": float("nan")},
        {"snr_db": float("inf")},
        {"packet_loss_pct": -1.0},
        {"packet_loss_pct": 105.0},
        {"silence_ms": -5.0},
        {"battery_soc_pct": float("-inf")},
        {"embodiment": "UnknownBot-9000"},
    ],
)
def test_non_finite_and_out_of_range_fail_closed(kwargs: dict) -> None:
    governor = CommsBlackoutGovernor()
    base = {
        "tick_id": 70,
        "robot_id": "so-arm100-07",
        "embodiment": "SO-ARM100",
        "snr_db": 20.0,
        "packet_loss_pct": 2.0,
        "silence_ms": 40.0,
        "battery_soc_pct": 85.0,
        "pre_signed_rth_corridor_valid": True,
    }
    base.update(kwargs)
    verdict = governor.evaluate(RFLinkTelemetry(**base))
    assert verdict.state == STATE_ISOLATED_SAFE_STOP
    assert verdict.speed_scale_factor == 0.0
    assert verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_non_actuation_invariant_forced_false() -> None:
    verdict = CommsBlackoutVerdict(
        tick_id=80,
        robot_id="so-arm100-08",
        state=STATE_CONNECTED_NOMINAL,
        speed_scale_factor=1.0,
        jamming_detected=False,
        alerts=[],
        physical_execution_authorized=True,  # Must be forced False in __post_init__
    )
    assert verdict.physical_execution_authorized is False
    assert verdict.to_dict()["physical_execution_authorized"] is False


def test_oif_v2_bundle_verification_and_tamper_rejection() -> None:
    governor = CommsBlackoutGovernor(signing_key=DEFAULT_COMMS_BLACKOUT_SIGNING_KEY)
    governor.evaluate(
        RFLinkTelemetry(
            tick_id=90,
            robot_id="quadrotor-09",
            embodiment="Quadrotor 3D",
            snr_db=1.0,
            packet_loss_pct=70.0,
            silence_ms=1600.0,
            battery_soc_pct=60.0,
            pre_signed_rth_corridor_valid=True,
        )
    )
    bundle = governor.export_oif_v2_bundle(bundle_id="test-oif-v2-bundle")
    assert bundle["schema_version"] == COMMS_BLACKOUT_OIF_V2_BUNDLE_SCHEMA
    assert bundle["physical_execution_authorized"] is False

    valid_res = verify_comms_blackout_bundle(bundle, signing_key=DEFAULT_COMMS_BLACKOUT_SIGNING_KEY)
    assert valid_res["valid"] is True
    assert valid_res["sha256_valid"] is True
    assert valid_res["hmac_valid"] is True
    assert valid_res["chain_valid"] is True
    assert valid_res["non_actuation_enforced"] is True
    assert valid_res["physical_execution_authorized"] is False

    # Tamper 1: mutate verdict state
    tampered_state = copy.deepcopy(bundle)
    tampered_state["audit_log"][0]["verdict"]["state"] = STATE_CONNECTED_NOMINAL
    res_state = verify_comms_blackout_bundle(tampered_state, signing_key=DEFAULT_COMMS_BLACKOUT_SIGNING_KEY)
    assert res_state["valid"] is False
    assert res_state["chain_valid"] is False
    assert res_state["sha256_valid"] is False
    assert res_state["physical_execution_authorized"] is False

    # Tamper 2: wrong HMAC signing key
    res_wrong_key = verify_comms_blackout_bundle(bundle, signing_key=b"wrong-key")
    assert res_wrong_key["valid"] is False
    assert res_wrong_key["hmac_valid"] is False
    assert res_wrong_key["physical_execution_authorized"] is False

    # Tamper 3: flip physical_execution_authorized to True
    tampered_auth = copy.deepcopy(bundle)
    tampered_auth["physical_execution_authorized"] = True
    res_auth = verify_comms_blackout_bundle(tampered_auth, signing_key=DEFAULT_COMMS_BLACKOUT_SIGNING_KEY)
    assert res_auth["valid"] is False
    assert res_auth["non_actuation_enforced"] is False
    assert res_auth["physical_execution_authorized"] is False


def test_run_v125_comms_blackout_suite() -> None:
    report = run_v125_comms_blackout_suite()
    # Must be strictly JSON-serializable (no NaN/Inf tokens)
    serialized = json.dumps(report, allow_nan=False)
    assert serialized

    assert report["schema_version"] == COMMS_BLACKOUT_SUITE_SCHEMA
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["scenario_count"] == 6
    assert report["physical_execution_authorized"] is False
    assert report["bundle_verification"]["valid"] is True
    assert report["tamper_check"]["tamper_rejected"] is True
    assert report["oif_v2_bundle"]["physical_execution_authorized"] is False
    for scenario in report["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["verdict"]["physical_execution_authorized"] is False
