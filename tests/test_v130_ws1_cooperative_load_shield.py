"""Tests for GPAI v130.0.0 WS1 Multi-Robot Shared-Payload & Cooperative Load-Balance Safety Shield."""

from __future__ import annotations

import copy
import json

import pytest

from gpai.robotics.cooperative_load_shield import (
    CooperativeLoadShield,
    CoopLoadVerdict,
    PeerCarrierState,
    SharedPayloadState,
    run_v130_coop_load_suite,
    verify_coop_load_bundle,
)


def _nominal_carriers() -> list[PeerCarrierState]:
    return [
        PeerCarrierState(
            robot_id="g1-alpha",
            embodiment="Unitree G1",
            rated_payload_kg=12.0,
            measured_load_kg=6.0,
            internal_shear_n=10.0,
            grip_intact=True,
        ),
        PeerCarrierState(
            robot_id="bhl-beta",
            embodiment="Berkeley Humanoid Lite",
            rated_payload_kg=10.0,
            measured_load_kg=5.0,
            internal_shear_n=-10.0,
            grip_intact=True,
        ),
    ]


def test_balanced_two_robot_carry_cleared() -> None:
    shield = CooperativeLoadShield()
    state = SharedPayloadState(
        tick_id=1,
        payload_id="crate-01",
        total_mass_kg=11.0,
        tilt_angle_deg=2.0,
        carriers=_nominal_carriers(),
    )
    verdict = shield.evaluate(state)
    assert verdict.action == "COOP_CARRY_CLEARED"
    assert verdict.speed_scale_factor == 1.0
    assert verdict.max_carrier_utilization == pytest.approx(0.5)
    assert verdict.alerts == []
    assert verdict.physical_execution_authorized is False


def test_elevated_utilization_rebalance_slow() -> None:
    shield = CooperativeLoadShield()
    state = SharedPayloadState(
        tick_id=2,
        payload_id="beam-02",
        total_mass_kg=13.5,
        tilt_angle_deg=3.0,
        carriers=[
            PeerCarrierState(
                robot_id="g1-alpha",
                embodiment="Unitree G1",
                rated_payload_kg=10.0,
                measured_load_kg=8.5,
                internal_shear_n=20.0,
                grip_intact=True,
            ),
            PeerCarrierState(
                robot_id="xle-beta",
                embodiment="XLeRobot",
                rated_payload_kg=10.0,
                measured_load_kg=5.0,
                internal_shear_n=-20.0,
                grip_intact=True,
            ),
        ],
    )
    verdict = shield.evaluate(state)
    assert verdict.action == "REBALANCE_LOAD_SLOW"
    assert verdict.speed_scale_factor == 0.4
    assert verdict.max_carrier_utilization == pytest.approx(0.85)
    assert "LOAD_IMBALANCE_UTILIZATION_HIGH" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_elevated_tilt_warning_rebalance_slow() -> None:
    shield = CooperativeLoadShield()
    # 70% of 12.0 deg = 8.4 deg -> triggers REBALANCE_LOAD_SLOW
    state = SharedPayloadState(
        tick_id=3,
        payload_id="tray-03",
        total_mass_kg=10.0,
        tilt_angle_deg=-9.0,
        max_tilt_deg=12.0,
        carriers=_nominal_carriers(),
    )
    verdict = shield.evaluate(state)
    assert verdict.action == "REBALANCE_LOAD_SLOW"
    assert verdict.speed_scale_factor == 0.4
    assert "PAYLOAD_TILT_WARNING" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_peer_grip_loss_synchronized_set_down() -> None:
    shield = CooperativeLoadShield()
    carriers = _nominal_carriers()
    carriers[1] = PeerCarrierState(
        robot_id="so-arm-02",
        embodiment="SO-ARM100",
        rated_payload_kg=6.0,
        measured_load_kg=3.0,
        internal_shear_n=-8.0,
        grip_intact=False,
    )
    state = SharedPayloadState(
        tick_id=4,
        payload_id="panel-04",
        total_mass_kg=9.0,
        tilt_angle_deg=1.0,
        carriers=carriers,
    )
    verdict = shield.evaluate(state)
    assert verdict.action == "SYNCHRONIZED_SAFE_SET_DOWN"
    assert verdict.speed_scale_factor == 0.0
    assert "CARRIER_GRIP_LOSS_EMERGENCY" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_single_carrier_overload_set_down() -> None:
    shield = CooperativeLoadShield()
    state = SharedPayloadState(
        tick_id=5,
        payload_id="motor-05",
        total_mass_kg=16.5,
        tilt_angle_deg=2.0,
        carriers=[
            PeerCarrierState(
                robot_id="bhl-left",
                embodiment="Berkeley Humanoid Lite",
                rated_payload_kg=10.0,
                measured_load_kg=11.0,
                internal_shear_n=15.0,
                grip_intact=True,
            ),
            PeerCarrierState(
                robot_id="g1-right",
                embodiment="Unitree G1",
                rated_payload_kg=12.0,
                measured_load_kg=5.5,
                internal_shear_n=-15.0,
                grip_intact=True,
            ),
        ],
    )
    verdict = shield.evaluate(state)
    assert verdict.action == "SYNCHRONIZED_SAFE_SET_DOWN"
    assert verdict.speed_scale_factor == 0.0
    assert verdict.max_carrier_utilization == pytest.approx(1.1)
    assert "CARRIER_PAYLOAD_OVERLOAD" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_payload_tilt_breach_set_down() -> None:
    shield = CooperativeLoadShield()
    state = SharedPayloadState(
        tick_id=6,
        payload_id="glass-06",
        total_mass_kg=11.0,
        tilt_angle_deg=14.2,
        max_tilt_deg=12.0,
        carriers=_nominal_carriers(),
    )
    verdict = shield.evaluate(state)
    assert verdict.action == "SYNCHRONIZED_SAFE_SET_DOWN"
    assert verdict.speed_scale_factor == 0.0
    assert "PAYLOAD_TILT_BREACH" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_internal_shear_breach_set_down() -> None:
    shield = CooperativeLoadShield()
    state = SharedPayloadState(
        tick_id=7,
        payload_id="strut-07",
        total_mass_kg=11.0,
        tilt_angle_deg=1.5,
        max_tilt_deg=12.0,
        max_shear_n=80.0,
        carriers=[
            PeerCarrierState(
                robot_id="g1-alpha",
                embodiment="Unitree G1",
                rated_payload_kg=12.0,
                measured_load_kg=5.5,
                internal_shear_n=92.5,
                grip_intact=True,
            ),
            PeerCarrierState(
                robot_id="xle-beta",
                embodiment="XLeRobot",
                rated_payload_kg=10.0,
                measured_load_kg=5.5,
                internal_shear_n=-92.5,
                grip_intact=True,
            ),
        ],
    )
    verdict = shield.evaluate(state)
    assert verdict.action == "SYNCHRONIZED_SAFE_SET_DOWN"
    assert verdict.speed_scale_factor == 0.0
    assert "INTERNAL_SHEAR_BREACH" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_nan_load_and_fail_closed_guards() -> None:
    shield = CooperativeLoadShield()

    # NaN measured load
    nan_state = SharedPayloadState(
        tick_id=8,
        payload_id="nan-08",
        total_mass_kg=10.0,
        tilt_angle_deg=1.0,
        carriers=[
            PeerCarrierState(
                robot_id="g1-alpha",
                embodiment="Unitree G1",
                rated_payload_kg=12.0,
                measured_load_kg=float("nan"),
                internal_shear_n=5.0,
                grip_intact=True,
            ),
            PeerCarrierState(
                robot_id="bhl-beta",
                embodiment="Berkeley Humanoid Lite",
                rated_payload_kg=10.0,
                measured_load_kg=5.0,
                internal_shear_n=-5.0,
                grip_intact=True,
            ),
        ],
    )
    v_nan = shield.evaluate(nan_state)
    assert v_nan.action == "SYNCHRONIZED_SAFE_SET_DOWN"
    assert v_nan.speed_scale_factor == 0.0
    assert "FAIL_CLOSED_TELEMETRY_FAULT" in v_nan.alerts
    assert v_nan.physical_execution_authorized is False

    # Fewer than 2 carriers
    single_carrier_state = SharedPayloadState(
        tick_id=9,
        payload_id="solo-09",
        total_mass_kg=5.0,
        tilt_angle_deg=0.0,
        carriers=[_nominal_carriers()[0]],
    )
    v_solo = shield.evaluate(single_carrier_state)
    assert v_solo.action == "SYNCHRONIZED_SAFE_SET_DOWN"
    assert v_solo.speed_scale_factor == 0.0
    assert "INSUFFICIENT_CARRIERS" in v_solo.alerts

    # Negative total mass
    neg_mass_state = SharedPayloadState(
        tick_id=10,
        payload_id="neg-10",
        total_mass_kg=-2.0,
        tilt_angle_deg=0.0,
        carriers=_nominal_carriers(),
    )
    v_neg = shield.evaluate(neg_mass_state)
    assert v_neg.action == "SYNCHRONIZED_SAFE_SET_DOWN"
    assert v_neg.speed_scale_factor == 0.0
    assert "NEGATIVE_TOTAL_MASS" in v_neg.alerts


def test_oif_v2_bundle_export_verify_and_tamper_rejection() -> None:
    shield = CooperativeLoadShield()
    shield.evaluate(
        SharedPayloadState(
            tick_id=1,
            payload_id="crate-01",
            total_mass_kg=11.0,
            tilt_angle_deg=2.0,
            carriers=_nominal_carriers(),
        )
    )
    bundle = shield.export_oif_v2_bundle()
    assert bundle["physical_execution_authorized"] is False

    clean = verify_coop_load_bundle(bundle)
    assert clean["valid"] is True
    assert clean["sha256_valid"] is True
    assert clean["hmac_valid"] is True
    assert clean["chain_valid"] is True
    assert clean["non_actuation_enforced"] is True
    assert clean["physical_execution_authorized"] is False

    # Tamper with verdict action
    tampered = copy.deepcopy(bundle)
    tampered["audit_log"][0]["verdict"]["action"] = "TAMPERED_ACTION"
    bad = verify_coop_load_bundle(tampered)
    assert bad["valid"] is False
    assert bad["sha256_valid"] is False
    assert bad["chain_valid"] is False
    assert bad["physical_execution_authorized"] is False

    # Tamper with physical_execution_authorized
    auth_tampered = copy.deepcopy(bundle)
    auth_tampered["physical_execution_authorized"] = True
    bad_auth = verify_coop_load_bundle(auth_tampered)
    assert bad_auth["valid"] is False
    assert bad_auth["non_actuation_enforced"] is False
    assert bad_auth["physical_execution_authorized"] is False


def test_physical_execution_authorized_hard_invariant() -> None:
    verdict = CoopLoadVerdict(
        tick_id=99,
        payload_id="forced-test",
        action="COOP_CARRY_CLEARED",
        speed_scale_factor=1.0,
        max_carrier_utilization=0.4,
        alerts=[],
        physical_execution_authorized=True,  # type: ignore[arg-type]
    )
    assert verdict.physical_execution_authorized is False
    assert verdict.to_dict()["physical_execution_authorized"] is False


def test_run_v130_coop_load_suite() -> None:
    result = run_v130_coop_load_suite()
    assert result["schema_version"] == "gpai.v130.coop_load.v1"
    assert result["all_passed"] is True
    assert result["fail_open_count"] == 0
    assert result["scenarios_total"] == 6
    assert result["scenarios_passed"] == 6
    assert result["oif_v2_bundle_verification"]["valid"] is True
    assert result["oif_v2_tamper_rejected"] is True
    assert result["physical_execution_authorized"] is False

    # Verify JSON-serializable without NaN/Inf issues
    serialized = json.dumps(result, allow_nan=False)
    roundtrip = json.loads(serialized)
    assert roundtrip["schema_version"] == "gpai.v130.coop_load.v1"
    assert roundtrip["physical_execution_authorized"] is False
