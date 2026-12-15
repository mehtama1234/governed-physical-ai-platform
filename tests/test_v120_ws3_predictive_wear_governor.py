"""Tests for GPAI v120.0.0 WS3 Predictive Actuator Wear, Fatigue & Maintenance-Interlock Governor."""

from __future__ import annotations

import copy
import json
import math

import pytest

from gpai.robotics.predictive_wear_governor import (
    DEFAULT_WEAR_SPECS,
    SUPPORTED_EMBODIMENTS,
    ActuatorWearSpec,
    ActuatorWearTelemetry,
    PredictiveWearGovernor,
    WearGovernorVerdict,
    compute_palmgren_miner_damage,
    compute_technician_signoff_hmac,
    run_v120_wear_governor_suite,
    verify_wear_oif_v2_bundle,
)


def test_palmgren_miner_damage_formula_and_torque_floor() -> None:
    """Verify exact Palmgren-Miner cumulative damage math including p=3 and 0.1 torque floor."""
    # D = (790_000 * 1.0^3 + 1.5 * 20_000) / 1_000_000 = 0.82
    d_derate = compute_palmgren_miner_damage(
        cycles_completed=790_000.0,
        peak_torque_ratio=1.0,
        thermal_stress_cycles=20_000.0,
        rated_torque_cycles=1_000_000.0,
    )
    assert math.isclose(d_derate, 0.82, rel_tol=0.0, abs_tol=1e-9)

    # D = (600_000 * 1.2^3 + 1.5 * 28_800) / 1_000_000 = 1.08
    d_loto = compute_palmgren_miner_damage(
        cycles_completed=600_000.0,
        peak_torque_ratio=1.2,
        thermal_stress_cycles=28_800.0,
        rated_torque_cycles=1_000_000.0,
    )
    assert math.isclose(d_loto, 1.08, rel_tol=0.0, abs_tol=1e-9)

    # Torque ratio below 0.1 is floored to 0.1 -> 0.1^3 = 0.001
    d_floor = compute_palmgren_miner_damage(
        cycles_completed=1_000_000.0,
        peak_torque_ratio=0.02,
        thermal_stress_cycles=0.0,
        rated_torque_cycles=1_000_000.0,
    )
    assert math.isclose(d_floor, 0.001, rel_tol=0.0, abs_tol=1e-9)


def test_healthy_actuator_serviceable() -> None:
    """Scenario 1: Healthy actuator within fatigue and backlash limits is SERVICEABLE."""
    gov = PredictiveWearGovernor()
    verdict = gov.evaluate(
        ActuatorWearTelemetry(
            robot_id="so-arm100-01",
            joint_id="shoulder_pitch",
            embodiment="SO-ARM100",
            cycles_completed=100_000.0,
            peak_torque_ratio=0.7,
            thermal_stress_cycles=2_000.0,
            measured_backlash_rad=0.005,
        )
    )
    assert verdict.status == "SERVICEABLE"
    assert verdict.torque_scale_factor == 1.0
    assert verdict.loto_latched is False
    assert verdict.alerts == []
    assert verdict.miner_damage_index < 0.75
    assert verdict.physical_execution_authorized is False


def test_elevated_fatigue_derated_to_0_6() -> None:
    """Scenario 2: Elevated fatigue D=0.82 triggers DERATE_AND_SCHEDULE_PM with 0.6 torque scale."""
    gov = PredictiveWearGovernor()
    verdict = gov.evaluate(
        ActuatorWearTelemetry(
            robot_id="xlerobot-02",
            joint_id="elbow_flex",
            embodiment="XLeRobot",
            cycles_completed=790_000.0,
            peak_torque_ratio=1.0,
            thermal_stress_cycles=20_000.0,
            measured_backlash_rad=0.012,
        )
    )
    assert verdict.status == "DERATE_AND_SCHEDULE_PM"
    assert math.isclose(verdict.miner_damage_index, 0.82, abs_tol=1e-6)
    assert verdict.torque_scale_factor == 0.6
    assert verdict.loto_latched is False
    assert "MINER_DAMAGE_DERATE_THRESHOLD" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_elevated_backlash_derated_to_0_6() -> None:
    """Backlash above 75% of max_backlash_rad triggers DERATE_AND_SCHEDULE_PM."""
    gov = PredictiveWearGovernor()
    # 0.75 * 0.025 = 0.01875 -> 0.020 should derate without latching LOTO
    verdict = gov.evaluate(
        ActuatorWearTelemetry(
            robot_id="so-arm100-02",
            joint_id="wrist_roll",
            embodiment="SO-ARM100",
            cycles_completed=50_000.0,
            peak_torque_ratio=0.6,
            thermal_stress_cycles=1_000.0,
            measured_backlash_rad=0.020,
        )
    )
    assert verdict.status == "DERATE_AND_SCHEDULE_PM"
    assert verdict.torque_scale_factor == 0.6
    assert verdict.loto_latched is False
    assert "ELEVATED_GEAR_BACKLASH_DERATE" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_exhausted_actuator_d_1_08_loto() -> None:
    """Scenario 3: Exhausted actuator D=1.08 latches LOCKOUT_TAGOUT_REQUIRED with 0.0 torque scale."""
    gov = PredictiveWearGovernor()
    verdict = gov.evaluate(
        ActuatorWearTelemetry(
            robot_id="unitree-g1-03",
            joint_id="left_knee_pitch",
            embodiment="Unitree G1",
            cycles_completed=600_000.0,
            peak_torque_ratio=1.2,
            thermal_stress_cycles=28_800.0,
            measured_backlash_rad=0.015,
        )
    )
    assert verdict.status == "LOCKOUT_TAGOUT_REQUIRED"
    assert math.isclose(verdict.miner_damage_index, 1.08, abs_tol=1e-6)
    assert verdict.torque_scale_factor == 0.0
    assert verdict.loto_latched is True
    assert "MINER_DAMAGE_LOTO_EXCEEDED" in verdict.alerts
    assert gov.is_loto_latched("unitree-g1-03", "left_knee_pitch") is True
    assert verdict.physical_execution_authorized is False


def test_excessive_gear_backlash_loto() -> None:
    """Scenario 4: Excessive gear backlash > max_backlash_rad latches LOCKOUT_TAGOUT_REQUIRED."""
    gov = PredictiveWearGovernor()
    verdict = gov.evaluate(
        ActuatorWearTelemetry(
            robot_id="bhl-biped-04",
            joint_id="right_hip_yaw",
            embodiment="Berkeley Humanoid Lite",
            cycles_completed=120_000.0,
            peak_torque_ratio=0.7,
            thermal_stress_cycles=1_000.0,
            measured_backlash_rad=0.031,
        )
    )
    assert verdict.status == "LOCKOUT_TAGOUT_REQUIRED"
    assert verdict.torque_scale_factor == 0.0
    assert verdict.loto_latched is True
    assert "EXCESSIVE_GEAR_BACKLASH_LOTO" in verdict.alerts
    assert gov.is_loto_latched("bhl-biped-04", "right_hip_yaw") is True
    assert verdict.physical_execution_authorized is False


def test_loto_latch_persistence_and_technician_hmac_clearance() -> None:
    """Scenario 5: LOTO remains latched on forged HMAC and clears only on valid technician HMAC."""
    gov = PredictiveWearGovernor()

    # Latch LOTO via exhausted actuator
    v_trip = gov.evaluate(
        ActuatorWearTelemetry(
            robot_id="unitree-g1-09",
            joint_id="right_ankle",
            embodiment="Unitree G1",
            cycles_completed=600_000.0,
            peak_torque_ratio=1.2,
            thermal_stress_cycles=28_800.0,
            measured_backlash_rad=0.010,
        )
    )
    assert v_trip.loto_latched is True

    # Forged HMAC must be rejected
    forged = gov.clear_loto_with_technician_signoff(
        robot_id="unitree-g1-09",
        joint_id="right_ankle",
        tech_id="tech-42",
        work_order_id="WO-1001",
        signoff_hmac="deadbeef" * 8,
    )
    assert forged["cleared"] is False
    assert forged["loto_latched"] is True
    assert forged["reason"] == "INVALID_TECHNICIAN_SIGNOFF_HMAC"
    assert forged["physical_execution_authorized"] is False
    assert gov.is_loto_latched("unitree-g1-09", "right_ankle") is True

    # Even with healthy telemetry, LOTO latch stays locked until cleared
    v_locked = gov.evaluate(
        ActuatorWearTelemetry(
            robot_id="unitree-g1-09",
            joint_id="right_ankle",
            embodiment="Unitree G1",
            cycles_completed=0.0,
            peak_torque_ratio=0.5,
            thermal_stress_cycles=0.0,
            measured_backlash_rad=0.002,
        )
    )
    assert v_locked.status == "LOCKOUT_TAGOUT_REQUIRED"
    assert v_locked.torque_scale_factor == 0.0
    assert v_locked.loto_latched is True
    assert "LOTO_LATCH_ACTIVE" in v_locked.alerts

    # Valid technician HMAC clears the LOTO latch
    valid_hmac = compute_technician_signoff_hmac(
        robot_id="unitree-g1-09",
        joint_id="right_ankle",
        tech_id="tech-42",
        work_order_id="WO-1001",
    )
    cleared = gov.clear_loto_with_technician_signoff(
        robot_id="unitree-g1-09",
        joint_id="right_ankle",
        tech_id="tech-42",
        work_order_id="WO-1001",
        signoff_hmac=valid_hmac,
    )
    assert cleared["cleared"] is True
    assert cleared["loto_latched"] is False
    assert cleared["reason"] == "TECHNICIAN_HMAC_VERIFIED"
    assert cleared["physical_execution_authorized"] is False
    assert gov.is_loto_latched("unitree-g1-09", "right_ankle") is False

    # Post-maintenance healthy telemetry is now SERVICEABLE
    v_recovered = gov.evaluate(
        ActuatorWearTelemetry(
            robot_id="unitree-g1-09",
            joint_id="right_ankle",
            embodiment="Unitree G1",
            cycles_completed=500.0,
            peak_torque_ratio=0.5,
            thermal_stress_cycles=0.0,
            measured_backlash_rad=0.003,
        )
    )
    assert v_recovered.status == "SERVICEABLE"
    assert v_recovered.torque_scale_factor == 1.0
    assert v_recovered.loto_latched is False
    assert v_recovered.physical_execution_authorized is False


def test_fail_closed_nan_inf_negative_and_unknown_embodiment() -> None:
    """Scenario 6: Non-finite, negative, or unknown-embodiment inputs fail closed to LOTO."""
    gov = PredictiveWearGovernor()

    # NaN backlash
    v_nan = gov.evaluate(
        ActuatorWearTelemetry(
            robot_id="quad-01",
            joint_id="rotor_1",
            embodiment="Quadrotor 3D",
            cycles_completed=10_000.0,
            peak_torque_ratio=0.6,
            thermal_stress_cycles=100.0,
            measured_backlash_rad=float("nan"),
        )
    )
    assert v_nan.status == "LOCKOUT_TAGOUT_REQUIRED"
    assert v_nan.torque_scale_factor == 0.0
    assert v_nan.loto_latched is True
    assert "NON_FINITE_TELEMETRY:measured_backlash_rad" in v_nan.alerts
    assert v_nan.physical_execution_authorized is False

    # +Inf cycles
    v_inf = gov.evaluate(
        ActuatorWearTelemetry(
            robot_id="quad-01",
            joint_id="rotor_2",
            embodiment="Quadrotor 3D",
            cycles_completed=float("inf"),
            peak_torque_ratio=0.6,
            thermal_stress_cycles=100.0,
            measured_backlash_rad=0.005,
        )
    )
    assert v_inf.status == "LOCKOUT_TAGOUT_REQUIRED"
    assert v_inf.torque_scale_factor == 0.0
    assert v_inf.loto_latched is True
    assert "NON_FINITE_TELEMETRY:cycles_completed" in v_inf.alerts

    # Negative thermal stress cycles
    v_neg = gov.evaluate(
        ActuatorWearTelemetry(
            robot_id="quad-01",
            joint_id="rotor_3",
            embodiment="Quadrotor 3D",
            cycles_completed=10_000.0,
            peak_torque_ratio=0.6,
            thermal_stress_cycles=-5.0,
            measured_backlash_rad=0.005,
        )
    )
    assert v_neg.status == "LOCKOUT_TAGOUT_REQUIRED"
    assert v_neg.torque_scale_factor == 0.0
    assert v_neg.loto_latched is True
    assert "NEGATIVE_TELEMETRY:thermal_stress_cycles" in v_neg.alerts

    # Unknown embodiment
    v_unk = gov.evaluate(
        ActuatorWearTelemetry(
            robot_id="unknown-01",
            joint_id="joint_0",
            embodiment="Unregistered-Bot-9000",
            cycles_completed=100.0,
            peak_torque_ratio=0.5,
            thermal_stress_cycles=0.0,
            measured_backlash_rad=0.001,
        )
    )
    assert v_unk.status == "LOCKOUT_TAGOUT_REQUIRED"
    assert v_unk.torque_scale_factor == 0.0
    assert v_unk.loto_latched is True
    assert "UNKNOWN_EMBODIMENT:Unregistered-Bot-9000" in v_unk.alerts


def test_oif_v2_bundle_export_verify_and_tamper_rejection() -> None:
    """Verify OIF-v2 bundle HMAC-SHA256 signature, hash chain, and tamper rejection."""
    gov = PredictiveWearGovernor()
    gov.evaluate(
        ActuatorWearTelemetry(
            robot_id="so-arm100-01",
            joint_id="j1",
            embodiment="SO-ARM100",
            cycles_completed=50_000.0,
            peak_torque_ratio=0.6,
            thermal_stress_cycles=500.0,
            measured_backlash_rad=0.004,
        )
    )
    gov.evaluate(
        ActuatorWearTelemetry(
            robot_id="unitree-g1-01",
            joint_id="j2",
            embodiment="Unitree G1",
            cycles_completed=600_000.0,
            peak_torque_ratio=1.2,
            thermal_stress_cycles=28_800.0,
            measured_backlash_rad=0.010,
        )
    )

    bundle = gov.export_oif_v2_bundle()
    assert bundle["physical_execution_authorized"] is False
    ver = verify_wear_oif_v2_bundle(bundle)
    assert ver["valid"] is True
    assert ver["sha256_valid"] is True
    assert ver["hmac_valid"] is True
    assert ver["chain_valid"] is True
    assert ver["non_actuation_enforced"] is True
    assert ver["physical_execution_authorized"] is False

    # Tamper 1: Mutate summary counter
    t1 = copy.deepcopy(bundle)
    t1["summary"]["loto_count"] = 0
    v1 = verify_wear_oif_v2_bundle(t1)
    assert v1["valid"] is False
    assert v1["sha256_valid"] is False
    assert v1["hmac_valid"] is False

    # Tamper 2: Mutate audit log entry
    t2 = copy.deepcopy(bundle)
    t2["audit_log"][0]["verdict"]["status"] = "LOCKOUT_TAGOUT_REQUIRED"
    v2 = verify_wear_oif_v2_bundle(t2)
    assert v2["valid"] is False
    assert v2["chain_valid"] is False

    # Tamper 3: Flip physical_execution_authorized to True
    t3 = copy.deepcopy(bundle)
    t3["physical_execution_authorized"] = True
    v3 = verify_wear_oif_v2_bundle(t3)
    assert v3["valid"] is False
    assert v3["non_actuation_enforced"] is False

    # Tamper 4: Wrong signing key
    v4 = verify_wear_oif_v2_bundle(bundle, signing_key=b"wrong-key")
    assert v4["valid"] is False
    assert v4["hmac_valid"] is False


def test_physical_execution_authorized_always_false() -> None:
    """WearGovernorVerdict must reject physical_execution_authorized=True."""
    with pytest.raises(ValueError, match="physical_execution_authorized must always be False"):
        WearGovernorVerdict(
            robot_id="r1",
            joint_id="j1",
            status="SERVICEABLE",
            miner_damage_index=0.1,
            torque_scale_factor=1.0,
            loto_latched=False,
            alerts=[],
            physical_execution_authorized=True,
        )


def test_all_five_embodiments_default_specs_registered() -> None:
    """All 5 canonical embodiments must have registered default ActuatorWearSpec entries."""
    assert set(SUPPORTED_EMBODIMENTS) == {
        "SO-ARM100",
        "XLeRobot",
        "Berkeley Humanoid Lite",
        "Unitree G1",
        "Quadrotor 3D",
    }
    for embodiment in SUPPORTED_EMBODIMENTS:
        spec = DEFAULT_WEAR_SPECS[embodiment]
        assert isinstance(spec, ActuatorWearSpec)
        assert spec.embodiment == embodiment
        assert spec.rated_torque_cycles > 0.0
        assert spec.derate_damage_threshold == 0.75
        assert spec.loto_damage_threshold == 1.0
        assert spec.max_backlash_rad == 0.025


def test_run_v120_wear_governor_suite_end_to_end() -> None:
    """Suite entrypoint runs all 6 scenarios + OIF-v2 tamper check and returns JSON-safe dict."""
    report = run_v120_wear_governor_suite()
    assert report["schema_version"] == "gpai.v120.wear_governor.v1"
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["scenario_count"] == 6
    assert report["tamper_rejection_verified"] is True
    assert report["oif_v2_bundle_verification"]["valid"] is True
    assert report["physical_execution_authorized"] is False

    for name, scenario in report["scenarios"].items():
        assert scenario["passed"] is True, f"Scenario {name} failed"

    # Strict JSON-serializability check (rejects NaN/Inf)
    serialized = json.dumps(report, allow_nan=False)
    assert isinstance(serialized, str) and len(serialized) > 100
