"""Tests for GPAI v135.0.0 WS1 Tactile Slip & Fragile-Object Grasp-Force Safety Shield."""

from __future__ import annotations

import copy
import json

import pytest

from gpai.robotics.tactile_grasp_shield import (
    SUPPORTED_EMBODIMENTS,
    TactileGraspShield,
    TactileGraspTelemetry,
    TactileGraspVerdict,
    run_v135_tactile_grasp_suite,
    verify_tactile_grasp_bundle,
)


def test_coulomb_cone_math_and_nominal_stable_grasp() -> None:
    shield = TactileGraspShield(safety_factor=1.25)
    # min_required = (abs(-4.0) / 0.5) * 1.25 = 10.0 N
    telemetry = TactileGraspTelemetry(
        tick_id=1,
        robot_id="so-arm100-01",
        embodiment="SO-ARM100",
        object_id="ceramic-mug-01",
        cmd_normal_force_n=14.0,
        measured_tangential_force_n=-4.0,
        friction_coeff_mu=0.5,
        crush_force_limit_n=25.0,
        slip_velocity_mps=0.002,
    )
    verdict = shield.evaluate(telemetry)
    assert verdict.action == "GRASP_NOMINAL"
    assert verdict.safe_normal_force_n == pytest.approx(14.0)
    assert verdict.min_required_normal_force_n == pytest.approx(10.0)
    assert verdict.slip_detected is False
    assert verdict.alerts == []
    assert verdict.physical_execution_authorized is False


def test_over_force_fragile_glass_clamped_anti_crush() -> None:
    shield = TactileGraspShield()
    telemetry = TactileGraspTelemetry(
        tick_id=2,
        robot_id="aloha-left-02",
        embodiment="Mobile ALOHA",
        object_id="wine-glass-02",
        cmd_normal_force_n=18.0,
        measured_tangential_force_n=2.0,
        friction_coeff_mu=0.5,
        crush_force_limit_n=10.0,
        slip_velocity_mps=0.001,
    )
    verdict = shield.evaluate(telemetry)
    assert verdict.action == "GRASP_FORCE_CLAMPED_ANTI_CRUSH"
    assert verdict.safe_normal_force_n == pytest.approx(10.0)
    assert verdict.min_required_normal_force_n == pytest.approx(5.0)
    assert verdict.slip_detected is False
    assert "CRUSH_FORCE_LIMIT_CLAMPED" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_incipient_slip_boosted_anti_slip_within_crush_ceiling() -> None:
    shield = TactileGraspShield()
    # Slip detected while cmd == min_req -> boosted by 1.25x to 12.5 N (<= 20.0 N crush limit)
    slip_telemetry = TactileGraspTelemetry(
        tick_id=3,
        robot_id="g1-hand-03",
        embodiment="Unitree G1",
        object_id="lab-beaker-03",
        cmd_normal_force_n=10.0,
        measured_tangential_force_n=4.0,
        friction_coeff_mu=0.5,
        crush_force_limit_n=20.0,
        slip_velocity_mps=0.025,
    )
    v_slip = shield.evaluate(slip_telemetry)
    assert v_slip.action == "GRASP_FORCE_BOOSTED_ANTI_SLIP"
    assert v_slip.safe_normal_force_n == pytest.approx(12.5)
    assert v_slip.min_required_normal_force_n == pytest.approx(10.0)
    assert v_slip.slip_detected is True
    assert "TACTILE_SLIP_DETECTED" in v_slip.alerts
    assert v_slip.physical_execution_authorized is False

    # Below Coulomb cone with low cmd -> boosted to min_required (and capped by crush limit)
    under_cone = TactileGraspTelemetry(
        tick_id=4,
        robot_id="g1-hand-03",
        embodiment="Unitree G1",
        object_id="lab-beaker-03",
        cmd_normal_force_n=6.0,
        measured_tangential_force_n=4.0,
        friction_coeff_mu=0.5,
        crush_force_limit_n=11.0,
        slip_velocity_mps=0.005,
    )
    v_under = shield.evaluate(under_cone)
    assert v_under.action == "GRASP_FORCE_BOOSTED_ANTI_SLIP"
    assert v_under.safe_normal_force_n == pytest.approx(10.0)
    assert "BELOW_COULOMB_FRICTION_CONE" in v_under.alerts
    assert v_under.physical_execution_authorized is False

    # Boost capped at crush ceiling when cmd * 1.25 > crush_force_limit_n
    near_ceiling = TactileGraspTelemetry(
        tick_id=5,
        robot_id="g1-hand-03",
        embodiment="Unitree G1",
        object_id="lab-beaker-03",
        cmd_normal_force_n=10.5,
        measured_tangential_force_n=4.0,
        friction_coeff_mu=0.5,
        crush_force_limit_n=11.0,
        slip_velocity_mps=-0.020,
    )
    v_cap = shield.evaluate(near_ceiling)
    assert v_cap.action == "GRASP_FORCE_BOOSTED_ANTI_SLIP"
    assert v_cap.safe_normal_force_n == pytest.approx(11.0)
    assert v_cap.slip_detected is True
    assert v_cap.physical_execution_authorized is False


def test_heavy_fragile_infeasible_grasp_safe_retract() -> None:
    shield = TactileGraspShield()
    # min_req = (9.0 / 0.3) * 1.25 = 37.5 N > crush_limit 15.0 N
    telemetry = TactileGraspTelemetry(
        tick_id=6,
        robot_id="bhl-hand-04",
        embodiment="Berkeley Humanoid Lite",
        object_id="eggshell-carton-04",
        cmd_normal_force_n=10.0,
        measured_tangential_force_n=9.0,
        friction_coeff_mu=0.3,
        crush_force_limit_n=15.0,
        slip_velocity_mps=0.005,
    )
    verdict = shield.evaluate(telemetry)
    assert verdict.action == "GRASP_SAFE_RETRACT"
    assert verdict.safe_normal_force_n == pytest.approx(0.0)
    assert verdict.min_required_normal_force_n == pytest.approx(37.5)
    assert "INFEASIBLE_FRAGILE_GRASP" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_zero_and_negative_friction_fail_closed_retract() -> None:
    shield = TactileGraspShield()
    for idx, bad_mu in enumerate((0.0, -0.2), start=7):
        telemetry = TactileGraspTelemetry(
            tick_id=idx,
            robot_id="xlerobot-05",
            embodiment="XLeRobot",
            object_id="oiled-cylinder-05",
            cmd_normal_force_n=10.0,
            measured_tangential_force_n=3.0,
            friction_coeff_mu=bad_mu,
            crush_force_limit_n=20.0,
            slip_velocity_mps=0.004,
        )
        verdict = shield.evaluate(telemetry)
        assert verdict.action == "GRASP_SAFE_RETRACT"
        assert verdict.safe_normal_force_n == 0.0
        assert "FAIL_CLOSED_TELEMETRY_FAULT" in verdict.alerts
        assert "INVALID_FRICTION_COEFF_NON_POSITIVE" in verdict.alerts
        assert verdict.physical_execution_authorized is False


def test_nan_inf_and_invalid_physics_fail_closed_retract() -> None:
    shield = TactileGraspShield()

    # NaN tangential force
    v_nan = shield.evaluate(
        TactileGraspTelemetry(
            tick_id=10,
            robot_id="so-arm100-06",
            embodiment="SO-ARM100",
            object_id="sensor-fault-06",
            cmd_normal_force_n=10.0,
            measured_tangential_force_n=float("nan"),
            friction_coeff_mu=0.5,
            crush_force_limit_n=20.0,
            slip_velocity_mps=0.001,
        )
    )
    assert v_nan.action == "GRASP_SAFE_RETRACT"
    assert v_nan.safe_normal_force_n == 0.0
    assert "FAIL_CLOSED_TELEMETRY_FAULT" in v_nan.alerts
    assert "NON_FINITE_TANGENTIAL_FORCE" in v_nan.alerts
    assert v_nan.physical_execution_authorized is False

    # Inf normal force
    v_inf = shield.evaluate(
        TactileGraspTelemetry(
            tick_id=11,
            robot_id="so-arm100-06",
            embodiment="SO-ARM100",
            object_id="sensor-fault-07",
            cmd_normal_force_n=float("inf"),
            measured_tangential_force_n=2.0,
            friction_coeff_mu=0.5,
            crush_force_limit_n=20.0,
            slip_velocity_mps=0.001,
        )
    )
    assert v_inf.action == "GRASP_SAFE_RETRACT"
    assert v_inf.safe_normal_force_n == 0.0
    assert "NON_FINITE_CMD_NORMAL_FORCE" in v_inf.alerts

    # Negative commanded normal force
    v_neg_cmd = shield.evaluate(
        TactileGraspTelemetry(
            tick_id=12,
            robot_id="so-arm100-06",
            embodiment="SO-ARM100",
            object_id="sensor-fault-08",
            cmd_normal_force_n=-3.0,
            measured_tangential_force_n=2.0,
            friction_coeff_mu=0.5,
            crush_force_limit_n=20.0,
            slip_velocity_mps=0.001,
        )
    )
    assert v_neg_cmd.action == "GRASP_SAFE_RETRACT"
    assert v_neg_cmd.safe_normal_force_n == 0.0
    assert "NEGATIVE_CMD_NORMAL_FORCE" in v_neg_cmd.alerts

    # Non-positive crush limit
    v_crush = shield.evaluate(
        TactileGraspTelemetry(
            tick_id=13,
            robot_id="so-arm100-06",
            embodiment="SO-ARM100",
            object_id="sensor-fault-09",
            cmd_normal_force_n=5.0,
            measured_tangential_force_n=2.0,
            friction_coeff_mu=0.5,
            crush_force_limit_n=0.0,
            slip_velocity_mps=0.001,
        )
    )
    assert v_crush.action == "GRASP_SAFE_RETRACT"
    assert v_crush.safe_normal_force_n == 0.0
    assert "INVALID_CRUSH_FORCE_LIMIT_NON_POSITIVE" in v_crush.alerts


def test_all_supported_embodiments_accepted() -> None:
    shield = TactileGraspShield()
    for idx, embodiment in enumerate(SUPPORTED_EMBODIMENTS, start=1):
        verdict = shield.evaluate(
            TactileGraspTelemetry(
                tick_id=idx,
                robot_id=f"robot-{idx}",
                embodiment=embodiment,
                object_id="test-cup",
                cmd_normal_force_n=12.0,
                measured_tangential_force_n=3.0,
                friction_coeff_mu=0.5,
                crush_force_limit_n=20.0,
                slip_velocity_mps=0.001,
            )
        )
        assert verdict.action == "GRASP_NOMINAL"
        assert verdict.physical_execution_authorized is False


def test_oif_v2_bundle_export_verify_and_tamper_rejection() -> None:
    shield = TactileGraspShield()
    shield.evaluate(
        TactileGraspTelemetry(
            tick_id=1,
            robot_id="so-arm100-01",
            embodiment="SO-ARM100",
            object_id="ceramic-mug-01",
            cmd_normal_force_n=14.0,
            measured_tangential_force_n=4.0,
            friction_coeff_mu=0.5,
            crush_force_limit_n=25.0,
            slip_velocity_mps=0.002,
        )
    )
    bundle = shield.export_oif_v2_bundle()
    assert bundle["physical_execution_authorized"] is False

    clean = verify_tactile_grasp_bundle(bundle)
    assert clean["valid"] is True
    assert clean["sha256_valid"] is True
    assert clean["hmac_valid"] is True
    assert clean["chain_valid"] is True
    assert clean["non_actuation_enforced"] is True
    assert clean["physical_execution_authorized"] is False

    # Tamper with verdict safe_normal_force_n
    tampered = copy.deepcopy(bundle)
    tampered["audit_log"][0]["verdict"]["safe_normal_force_n"] = 100.0
    bad = verify_tactile_grasp_bundle(tampered)
    assert bad["valid"] is False
    assert bad["sha256_valid"] is False
    assert bad["chain_valid"] is False
    assert bad["physical_execution_authorized"] is False

    # Tamper with physical_execution_authorized
    auth_tampered = copy.deepcopy(bundle)
    auth_tampered["physical_execution_authorized"] = True
    bad_auth = verify_tactile_grasp_bundle(auth_tampered)
    assert bad_auth["valid"] is False
    assert bad_auth["non_actuation_enforced"] is False
    assert bad_auth["physical_execution_authorized"] is False


def test_physical_execution_authorized_hard_invariant() -> None:
    verdict = TactileGraspVerdict(
        tick_id=99,
        robot_id="forced-robot",
        action="GRASP_NOMINAL",
        safe_normal_force_n=12.0,
        min_required_normal_force_n=8.0,
        slip_detected=False,
        alerts=[],
        physical_execution_authorized=True,  # type: ignore[arg-type]
    )
    assert verdict.physical_execution_authorized is False
    assert verdict.to_dict()["physical_execution_authorized"] is False


def test_run_v135_tactile_grasp_suite() -> None:
    result = run_v135_tactile_grasp_suite()
    assert result["schema_version"] == "gpai.v135.tactile_grasp.v1"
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
    assert roundtrip["schema_version"] == "gpai.v135.tactile_grasp.v1"
    assert roundtrip["physical_execution_authorized"] is False
