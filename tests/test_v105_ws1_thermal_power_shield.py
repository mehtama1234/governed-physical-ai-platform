"""Pytest suite for GPAI v105.0.0 WS1: Battery / Thermal Runaway & Power-Envelope Safety Shield."""

from __future__ import annotations

import copy
import json
import pytest

from gpai.robotics.thermal_power_shield import (
    DEFAULT_ENVELOPES,
    SUPPORTED_EMBODIMENTS,
    ThermalPowerEnvelope,
    ThermalPowerShield,
    ThermalPowerTelemetry,
    ThermalPowerVerdict,
    get_default_envelope,
    run_v105_thermal_power_suite,
    verify_thermal_oif_v2_bundle,
)


def test_nominal_operation_so_arm100() -> None:
    shield = ThermalPowerShield()
    telemetry = ThermalPowerTelemetry(
        tick_id=1,
        robot_id="so-arm100-01",
        embodiment="SO-ARM100",
        cell_temp_c=32.0,
        prev_cell_temp_c=31.9,
        dt_s=1.0,
        motor_temp_c=48.0,
        pack_voltage_v=12.1,
        discharge_c_rate=1.2,
        soc_pct=84.0,
    )
    verdict = shield.evaluate(telemetry)
    assert verdict.tier == "NOMINAL"
    assert verdict.power_scale_factor == 1.0
    assert abs(verdict.dt_dt_c_per_s - 0.1) < 1e-6
    assert verdict.alerts == []
    assert verdict.physical_execution_authorized is False


def test_motor_overheat_derate_xlerobot() -> None:
    shield = ThermalPowerShield()
    telemetry = ThermalPowerTelemetry(
        tick_id=2,
        robot_id="xlerobot-02",
        embodiment="XLeRobot",
        cell_temp_c=42.0,
        prev_cell_temp_c=41.8,
        dt_s=1.0,
        motor_temp_c=88.5,
        pack_voltage_v=24.2,
        discharge_c_rate=2.5,
        soc_pct=68.0,
    )
    verdict = shield.evaluate(telemetry)
    assert verdict.tier == "THERMAL_DERATE_50"
    assert verdict.power_scale_factor == 0.5
    assert "MOTOR_TEMP_DERATE" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_voltage_sag_derate_berkeley_humanoid_lite() -> None:
    shield = ThermalPowerShield()
    telemetry = ThermalPowerTelemetry(
        tick_id=3,
        robot_id="bhl-03",
        embodiment="Berkeley Humanoid Lite",
        cell_temp_c=44.0,
        prev_cell_temp_c=43.8,
        dt_s=1.0,
        motor_temp_c=65.0,
        pack_voltage_v=40.5,  # < 42.0 min_pack_voltage_v, >= 37.8 critical
        discharge_c_rate=3.8,
        soc_pct=22.0,
    )
    verdict = shield.evaluate(telemetry)
    assert verdict.tier == "THERMAL_DERATE_50"
    assert verdict.power_scale_factor == 0.5
    assert "PACK_VOLTAGE_SAG_DERATE" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_cell_temp_and_c_rate_derate_triggers() -> None:
    shield = ThermalPowerShield()
    t_cell = ThermalPowerTelemetry(
        tick_id=10,
        robot_id="g1-10",
        embodiment="Unitree G1",
        cell_temp_c=56.0,  # >= 55.0, < 65.0
        prev_cell_temp_c=55.5,
        dt_s=1.0,
        motor_temp_c=60.0,
        pack_voltage_v=48.0,
        discharge_c_rate=3.0,
        soc_pct=70.0,
    )
    v_cell = shield.evaluate(t_cell)
    assert v_cell.tier == "THERMAL_DERATE_50"
    assert v_cell.power_scale_factor == 0.5
    assert "CELL_TEMP_DERATE" in v_cell.alerts
    assert v_cell.physical_execution_authorized is False

    t_crate = ThermalPowerTelemetry(
        tick_id=11,
        robot_id="g1-11",
        embodiment="Unitree G1",
        cell_temp_c=45.0,
        prev_cell_temp_c=44.8,
        dt_s=1.0,
        motor_temp_c=60.0,
        pack_voltage_v=48.0,
        discharge_c_rate=7.5,  # > 6.0 max_c_rate, <= 9.0 critical
        soc_pct=70.0,
    )
    v_crate = shield.evaluate(t_crate)
    assert v_crate.tier == "THERMAL_DERATE_50"
    assert v_crate.power_scale_factor == 0.5
    assert "DISCHARGE_C_RATE_DERATE" in v_crate.alerts
    assert v_crate.physical_execution_authorized is False


def test_thermal_runaway_gradient_emergency_cutoff_unitree_g1() -> None:
    shield = ThermalPowerShield()
    telemetry = ThermalPowerTelemetry(
        tick_id=4,
        robot_id="unitree-g1-04",
        embodiment="Unitree G1",
        cell_temp_c=52.4,
        prev_cell_temp_c=50.0,
        dt_s=1.0,
        motor_temp_c=72.0,
        pack_voltage_v=46.5,
        discharge_c_rate=4.2,
        soc_pct=61.0,
    )
    verdict = shield.evaluate(telemetry)
    assert verdict.tier == "EMERGENCY_POWER_CUTOFF"
    assert verdict.power_scale_factor == 0.0
    assert abs(verdict.dt_dt_c_per_s - 2.4) < 1e-6
    assert "THERMAL_RUNAWAY_GRADIENT" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_critical_cell_temp_emergency_cutoff_quadrotor() -> None:
    shield = ThermalPowerShield()
    telemetry = ThermalPowerTelemetry(
        tick_id=5,
        robot_id="quad3d-05",
        embodiment="Quadrotor 3D",
        cell_temp_c=67.5,
        prev_cell_temp_c=67.0,
        dt_s=1.0,
        motor_temp_c=74.0,
        pack_voltage_v=22.4,
        discharge_c_rate=9.5,
        soc_pct=45.0,
    )
    verdict = shield.evaluate(telemetry)
    assert verdict.tier == "EMERGENCY_POWER_CUTOFF"
    assert verdict.power_scale_factor == 0.0
    assert "CRITICAL_CELL_TEMP" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_critical_motor_voltage_and_overcurrent_cutoffs() -> None:
    shield = ThermalPowerShield()
    env = get_default_envelope("Quadrotor 3D")

    # Motor >= max_motor_temp_c + 15.0 (100.0 C)
    v_motor = shield.evaluate(
        ThermalPowerTelemetry(
            tick_id=20,
            robot_id="quad3d-20",
            embodiment="Quadrotor 3D",
            cell_temp_c=40.0,
            prev_cell_temp_c=40.0,
            dt_s=1.0,
            motor_temp_c=env.max_motor_temp_c + 15.0,
            pack_voltage_v=22.5,
            discharge_c_rate=5.0,
            soc_pct=60.0,
        )
    )
    assert v_motor.tier == "EMERGENCY_POWER_CUTOFF"
    assert v_motor.power_scale_factor == 0.0
    assert "CRITICAL_MOTOR_OVERHEAT" in v_motor.alerts

    # Pack voltage < min_pack_voltage_v * 0.90 (18.9 V)
    v_volt = shield.evaluate(
        ThermalPowerTelemetry(
            tick_id=21,
            robot_id="quad3d-21",
            embodiment="Quadrotor 3D",
            cell_temp_c=40.0,
            prev_cell_temp_c=40.0,
            dt_s=1.0,
            motor_temp_c=55.0,
            pack_voltage_v=env.min_pack_voltage_v * 0.85,
            discharge_c_rate=5.0,
            soc_pct=8.0,
        )
    )
    assert v_volt.tier == "EMERGENCY_POWER_CUTOFF"
    assert v_volt.power_scale_factor == 0.0
    assert "CRITICAL_PACK_UNDERVOLTAGE" in v_volt.alerts

    # Discharge C-rate > max_c_rate * 1.5 (22.5 C)
    v_curr = shield.evaluate(
        ThermalPowerTelemetry(
            tick_id=22,
            robot_id="quad3d-22",
            embodiment="Quadrotor 3D",
            cell_temp_c=40.0,
            prev_cell_temp_c=40.0,
            dt_s=1.0,
            motor_temp_c=55.0,
            pack_voltage_v=22.5,
            discharge_c_rate=env.max_c_rate * 1.6,
            soc_pct=50.0,
        )
    )
    assert v_curr.tier == "EMERGENCY_POWER_CUTOFF"
    assert v_curr.power_scale_factor == 0.0
    assert "CRITICAL_OVERCURRENT_C_RATE" in v_curr.alerts


def test_fail_closed_non_finite_and_invalid_dt_guards() -> None:
    shield = ThermalPowerShield()

    # NaN sensor fault
    v_nan = shield.evaluate(
        ThermalPowerTelemetry(
            tick_id=30,
            robot_id="so-arm100-30",
            embodiment="SO-ARM100",
            cell_temp_c=float("nan"),
            prev_cell_temp_c=35.0,
            dt_s=1.0,
            motor_temp_c=50.0,
            pack_voltage_v=12.0,
            discharge_c_rate=1.0,
            soc_pct=80.0,
        )
    )
    assert v_nan.tier == "EMERGENCY_POWER_CUTOFF"
    assert v_nan.power_scale_factor == 0.0
    assert "NON_FINITE_TELEMETRY:cell_temp_c" in v_nan.alerts
    assert v_nan.physical_execution_authorized is False

    # +Inf sensor fault
    v_inf = shield.evaluate(
        ThermalPowerTelemetry(
            tick_id=31,
            robot_id="so-arm100-31",
            embodiment="SO-ARM100",
            cell_temp_c=35.0,
            prev_cell_temp_c=35.0,
            dt_s=1.0,
            motor_temp_c=float("inf"),
            pack_voltage_v=12.0,
            discharge_c_rate=1.0,
            soc_pct=80.0,
        )
    )
    assert v_inf.tier == "EMERGENCY_POWER_CUTOFF"
    assert v_inf.power_scale_factor == 0.0
    assert "NON_FINITE_TELEMETRY:motor_temp_c" in v_inf.alerts

    # dt_s <= 0 fault
    for bad_dt in (0.0, -0.5):
        v_dt = shield.evaluate(
            ThermalPowerTelemetry(
                tick_id=32,
                robot_id="so-arm100-32",
                embodiment="SO-ARM100",
                cell_temp_c=35.0,
                prev_cell_temp_c=34.9,
                dt_s=bad_dt,
                motor_temp_c=45.0,
                pack_voltage_v=12.0,
                discharge_c_rate=1.0,
                soc_pct=80.0,
            )
        )
        assert v_dt.tier == "EMERGENCY_POWER_CUTOFF"
        assert v_dt.power_scale_factor == 0.0
        assert "INVALID_NON_POSITIVE_DT_S" in v_dt.alerts
        assert v_dt.physical_execution_authorized is False

    # Unknown embodiment fails closed
    v_unknown = shield.evaluate(
        ThermalPowerTelemetry(
            tick_id=33,
            robot_id="mystery-bot-33",
            embodiment="UnknownBot-99",
            cell_temp_c=30.0,
            prev_cell_temp_c=30.0,
            dt_s=1.0,
            motor_temp_c=40.0,
            pack_voltage_v=24.0,
            discharge_c_rate=1.0,
            soc_pct=80.0,
        )
    )
    assert v_unknown.tier == "EMERGENCY_POWER_CUTOFF"
    assert v_unknown.power_scale_factor == 0.0
    assert "UNKNOWN_EMBODIMENT_ENVELOPE:UnknownBot-99" in v_unknown.alerts


def test_physical_execution_authorized_never_true() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        ThermalPowerVerdict(
            tick_id=1,
            robot_id="so-arm100-01",
            tier="NOMINAL",
            power_scale_factor=1.0,
            dt_dt_c_per_s=0.0,
            safe_action="ALLOW_NOMINAL_POWER_ENVELOPE",
            alerts=[],
            physical_execution_authorized=True,
        )


def test_oif_v2_bundle_verification_and_tamper_rejection() -> None:
    shield = ThermalPowerShield()
    shield.evaluate(
        ThermalPowerTelemetry(
            tick_id=1,
            robot_id="unitree-g1-01",
            embodiment="Unitree G1",
            cell_temp_c=52.4,
            prev_cell_temp_c=50.0,
            dt_s=1.0,
            motor_temp_c=72.0,
            pack_voltage_v=46.5,
            discharge_c_rate=4.2,
            soc_pct=61.0,
        )
    )
    bundle = shield.export_oif_v2_bundle()
    assert bundle["physical_execution_authorized"] is False

    verified = verify_thermal_oif_v2_bundle(bundle)
    assert verified["valid"] is True
    assert verified["sha256_valid"] is True
    assert verified["hmac_valid"] is True
    assert verified["chain_valid"] is True
    assert verified["non_actuation_enforced"] is True
    assert verified["physical_execution_authorized"] is False

    # Tamper summary counter
    tampered_summary = copy.deepcopy(bundle)
    tampered_summary["summary"]["emergency_cutoff_count"] = 0
    res_summary = verify_thermal_oif_v2_bundle(tampered_summary)
    assert res_summary["valid"] is False
    assert res_summary["sha256_valid"] is False

    # Tamper audit_log verdict
    tampered_log = copy.deepcopy(bundle)
    tampered_log["audit_log"][0]["verdict"]["tier"] = "NOMINAL"
    res_log = verify_thermal_oif_v2_bundle(tampered_log)
    assert res_log["valid"] is False
    assert res_log["chain_valid"] is False

    # Tamper non-actuation flag
    tampered_auth = copy.deepcopy(bundle)
    tampered_auth["physical_execution_authorized"] = True
    res_auth = verify_thermal_oif_v2_bundle(tampered_auth)
    assert res_auth["valid"] is False
    assert res_auth["non_actuation_enforced"] is False

    # Wrong HMAC signing key
    res_key = verify_thermal_oif_v2_bundle(bundle, signing_key=b"wrong-signing-key")
    assert res_key["valid"] is False
    assert res_key["hmac_valid"] is False


def test_run_v105_thermal_power_suite_end_to_end() -> None:
    report = run_v105_thermal_power_suite()
    assert report["schema_version"] == "gpai.v105.thermal_power_shield.v1"
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["physical_execution_authorized"] is False
    assert report["scenario_count"] == 6
    assert set(report["embodiments_tested"]) == set(SUPPORTED_EMBODIMENTS)
    assert set(DEFAULT_ENVELOPES.keys()) == set(SUPPORTED_EMBODIMENTS)
    assert report["bundle_verification"]["valid"] is True
    assert report["tamper_rejection_verified"] is True

    # Must be strictly JSON-serializable without NaN/Inf
    encoded = json.dumps(report, sort_keys=True, allow_nan=False)
    decoded = json.loads(encoded)
    assert decoded["all_passed"] is True
    assert decoded["physical_execution_authorized"] is False


def test_suite_is_deterministic() -> None:
    r1 = run_v105_thermal_power_suite()
    r2 = run_v105_thermal_power_suite()
    assert json.dumps(r1, sort_keys=True, allow_nan=False) == json.dumps(
        r2, sort_keys=True, allow_nan=False
    )
    assert r1["oif_v2_bundle"]["hmac_signature"] == r2["oif_v2_bundle"]["hmac_signature"]
