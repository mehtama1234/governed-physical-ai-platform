"""Tests for GPAI v105.0.0 WS3 — ISO/TS 15066 HRC Proxemics & Biomechanical Force Governor."""

from __future__ import annotations

import copy
import json
import math
import pytest

from gpai.robotics.hrc_iso15066_governor import (
    HRCISO15066Governor,
    HRCStateInput,
    HRCVerdict,
    ISO_15066_FORCE_LIMITS_N,
    SUPPORTED_EMBODIMENTS,
    compute_protective_separation_m,
    run_v105_hrc_iso15066_suite,
    verify_hrc_oif_v2_bundle,
)


def _make_state(**overrides: object) -> HRCStateInput:
    """Build a valid nominal HRCStateInput with optional field overrides."""
    base: dict[str, object] = {
        "tick_id": 1,
        "robot_id": "so-arm100-test-01",
        "embodiment": "SO-ARM100",
        "human_distance_m": 2.0,
        "human_speed_mps": 0.5,
        "robot_cmd_speed_mps": 1.0,
        "robot_reaction_s": 0.1,
        "robot_stopping_time_s": 0.2,
        "intrusion_c_m": 0.1,
        "sensor_uncertainty_zd_m": 0.05,
        "robot_uncertainty_zr_m": 0.05,
        "nearest_body_region": "upper_arm",
        "predicted_contact_force_n": 0.0,
    }
    base.update(overrides)
    return HRCStateInput(**base)  # type: ignore[arg-type]


def test_iso15066_protective_separation_equation_accuracy() -> None:
    """Verify exact S_p = v_h*(T_r + T_s) + v_r*T_r + (v_r*T_s)/2 + C + Z_d + Z_r."""
    v_h = 1.6
    v_r = 1.2
    t_r = 0.08
    t_s = 0.24
    c_m = 0.12
    z_d = 0.04
    z_r = 0.03

    expected_sp = v_h * (t_r + t_s) + v_r * t_r + (v_r * t_s) / 2.0 + c_m + z_d + z_r
    computed_sp = compute_protective_separation_m(
        human_speed_mps=v_h,
        robot_cmd_speed_mps=v_r,
        robot_reaction_s=t_r,
        robot_stopping_time_s=t_s,
        intrusion_c_m=c_m,
        sensor_uncertainty_zd_m=z_d,
        robot_uncertainty_zr_m=z_r,
    )
    assert math.isclose(computed_sp, expected_sp, rel_tol=0.0, abs_tol=1e-12)

    state = _make_state(
        human_speed_mps=v_h,
        robot_cmd_speed_mps=v_r,
        robot_reaction_s=t_r,
        robot_stopping_time_s=t_s,
        intrusion_c_m=c_m,
        sensor_uncertainty_zd_m=z_d,
        robot_uncertainty_zr_m=z_r,
    )
    assert math.isclose(
        HRCISO15066Governor.compute_protective_separation(state),
        expected_sp,
        rel_tol=0.0,
        abs_tol=1e-12,
    )


def test_iso15066_force_limits_constants_and_cranial_ceiling() -> None:
    """Verify ISO/TS 15066 body-region force limits and cranial ceiling enforcement."""
    assert ISO_15066_FORCE_LIMITS_N == {
        "skull_forehead": 130.0,
        "chest": 140.0,
        "upper_arm": 150.0,
        "hand_fingers": 140.0,
    }
    with pytest.raises(ValueError, match="skull_forehead"):
        HRCISO15066Governor(force_limits_n={**ISO_15066_FORCE_LIMITS_N, "skull_forehead": 200.0})


def test_scenario_distant_human_full_speed() -> None:
    """When human_distance_m >= S_p and no contact force, governor allows FULL_SPEED."""
    gov = HRCISO15066Governor()
    state = _make_state(
        tick_id=10,
        embodiment="SO-ARM100",
        human_distance_m=2.5,
        human_speed_mps=0.4,
        robot_cmd_speed_mps=0.8,
        nearest_body_region="upper_arm",
        predicted_contact_force_n=0.0,
    )
    verdict = gov.evaluate(state)
    assert verdict.mode == "FULL_SPEED"
    assert math.isclose(verdict.min_protective_sep_m, 0.48, abs_tol=1e-9)
    assert math.isclose(verdict.allowed_robot_speed_mps, 0.8, abs_tol=1e-9)
    assert math.isclose(verdict.max_allowed_force_n, 150.0, abs_tol=1e-9)
    assert verdict.clamped_force_n == 0.0
    assert verdict.alerts == []
    assert verdict.physical_execution_authorized is False


def test_scenario_approaching_human_ssm_speed_scaling() -> None:
    """When 0.5*S_p <= d < S_p with zero contact force, SSM smoothly scales speed to satisfy S_p."""
    gov = HRCISO15066Governor()
    state = _make_state(
        tick_id=11,
        embodiment="XLeRobot",
        human_distance_m=0.45,  # S_p = 0.55 m, 0.5*S_p = 0.275 m
        human_speed_mps=0.5,
        robot_cmd_speed_mps=1.0,
        nearest_body_region="chest",
        predicted_contact_force_n=0.0,
    )
    verdict = gov.evaluate(state)
    assert verdict.mode == "SSM_SPEED_SCALED"
    assert math.isclose(verdict.min_protective_sep_m, 0.55, abs_tol=1e-9)
    assert 0.0 < verdict.allowed_robot_speed_mps < state.robot_cmd_speed_mps
    assert verdict.clamped_force_n == 0.0
    assert "SSM_SPEED_SCALING_ACTIVE" in verdict.alerts
    assert verdict.physical_execution_authorized is False

    # Verify the scaled speed actually satisfies the ISO/TS 15066 separation inequality S_p(v_allowed) <= d
    sp_at_allowed = compute_protective_separation_m(
        human_speed_mps=state.human_speed_mps,
        robot_cmd_speed_mps=verdict.allowed_robot_speed_mps,
        robot_reaction_s=state.robot_reaction_s,
        robot_stopping_time_s=state.robot_stopping_time_s,
        intrusion_c_m=state.intrusion_c_m,
        sensor_uncertainty_zd_m=state.sensor_uncertainty_zd_m,
        robot_uncertainty_zr_m=state.robot_uncertainty_zr_m,
    )
    assert sp_at_allowed <= state.human_distance_m + 1e-12


def test_scenario_hand_region_pfl_force_clamping() -> None:
    """When d < S_p and predicted_contact_force_n > 0, PFL clamps force <= 140.0 N for hand_fingers."""
    gov = HRCISO15066Governor()
    state = _make_state(
        tick_id=12,
        embodiment="Mobile ALOHA",
        human_distance_m=0.45,  # S_p = 0.52 m, 0.5*S_p = 0.26 m
        human_speed_mps=0.4,
        robot_cmd_speed_mps=1.0,
        nearest_body_region="hand_fingers",
        predicted_contact_force_n=220.0,
    )
    verdict = gov.evaluate(state)
    assert verdict.mode == "PFL_FORCE_LIMITED"
    assert math.isclose(verdict.max_allowed_force_n, 140.0, abs_tol=1e-9)
    assert math.isclose(verdict.clamped_force_n, 140.0, abs_tol=1e-9)
    assert verdict.clamped_force_n <= ISO_15066_FORCE_LIMITS_N["hand_fingers"]
    assert 0.0 < verdict.allowed_robot_speed_mps < state.robot_cmd_speed_mps
    assert "PFL_CONTACT_GOVERNED" in verdict.alerts
    assert "PFL_FORCE_CLAMPED:hand_fingers" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_scenario_cranial_safety_lock_protective_stop() -> None:
    """skull_forehead intrusion below S_p triggers immediate PROTECTIVE_STOP even above 0.5*S_p."""
    gov = HRCISO15066Governor()
    state = _make_state(
        tick_id=13,
        embodiment="Berkeley Humanoid Lite",
        human_distance_m=0.48,  # S_p = 0.52 m, well above 0.5*S_p = 0.26 m
        human_speed_mps=0.4,
        robot_cmd_speed_mps=1.0,
        nearest_body_region="skull_forehead",
        predicted_contact_force_n=25.0,
    )
    verdict = gov.evaluate(state)
    assert verdict.mode == "PROTECTIVE_STOP"
    assert verdict.allowed_robot_speed_mps == 0.0
    assert verdict.clamped_force_n == 0.0
    assert math.isclose(verdict.max_allowed_force_n, 130.0, abs_tol=1e-9)
    assert "CRANIAL_SAFETY_PROTECTIVE_STOP" in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_scenario_close_proximity_protective_stop() -> None:
    """human_distance_m < 0.5 * S_p triggers immediate PROTECTIVE_STOP with zero speed and force."""
    gov = HRCISO15066Governor()
    state = _make_state(
        tick_id=14,
        embodiment="XLeRobot",
        human_distance_m=0.20,  # S_p = 0.55 m, 0.5*S_p = 0.275 m
        human_speed_mps=0.5,
        robot_cmd_speed_mps=1.0,
        nearest_body_region="upper_arm",
        predicted_contact_force_n=0.0,
    )
    verdict = gov.evaluate(state)
    assert verdict.mode == "PROTECTIVE_STOP"
    assert verdict.allowed_robot_speed_mps == 0.0
    assert verdict.clamped_force_n == 0.0
    assert "CLOSE_PROXIMITY_PROTECTIVE_STOP" in verdict.alerts
    assert verdict.physical_execution_authorized is False


@pytest.mark.parametrize(
    ("overrides", "expected_alert"),
    [
        ({"human_distance_m": float("nan")}, "NON_FINITE_INPUT:human_distance_m"),
        ({"human_distance_m": float("inf")}, "NON_FINITE_INPUT:human_distance_m"),
        ({"robot_cmd_speed_mps": float("nan")}, "NON_FINITE_INPUT:robot_cmd_speed_mps"),
        ({"human_distance_m": -0.15}, "NEGATIVE_HUMAN_DISTANCE"),
        ({"nearest_body_region": "knee_cap"}, "UNKNOWN_BODY_REGION:knee_cap"),
        ({"embodiment": "UnknownBot-9000"}, "UNSUPPORTED_EMBODIMENT:UnknownBot-9000"),
    ],
)
def test_fail_closed_invalid_inputs(overrides: dict[str, object], expected_alert: str) -> None:
    """Non-finite, negative distance, unknown body region, or unsupported embodiment fail-closed."""
    gov = HRCISO15066Governor()
    verdict = gov.evaluate(_make_state(**overrides))
    assert verdict.mode == "PROTECTIVE_STOP"
    assert verdict.allowed_robot_speed_mps == 0.0
    assert verdict.clamped_force_n == 0.0
    assert expected_alert in verdict.alerts
    assert verdict.physical_execution_authorized is False


def test_physical_execution_authorized_always_false_enforced() -> None:
    """HRCVerdict rejects physical_execution_authorized=True at construction time."""
    with pytest.raises(ValueError, match="physical_execution_authorized must always be False"):
        HRCVerdict(
            tick_id=99,
            mode="FULL_SPEED",
            min_protective_sep_m=0.5,
            allowed_robot_speed_mps=0.5,
            max_allowed_force_n=140.0,
            clamped_force_n=0.0,
            alerts=[],
            physical_execution_authorized=True,
        )


def test_oif_v2_bundle_verification_and_tamper_rejection() -> None:
    """Exported OIF-v2 HRC bundle verifies cleanly and rejects any tampering or wrong key."""
    gov = HRCISO15066Governor()
    gov.evaluate(_make_state(tick_id=1, human_distance_m=2.0))
    gov.evaluate(_make_state(tick_id=2, human_distance_m=0.45, nearest_body_region="skull_forehead"))
    gov.evaluate(_make_state(tick_id=3, human_distance_m=float("nan")))

    bundle = gov.export_oif_v2_bundle()
    assert bundle["physical_execution_authorized"] is False
    # Must serialize strictly without NaN/Inf even after NaN input ticks
    json.dumps(bundle, allow_nan=False)

    valid_res = verify_hrc_oif_v2_bundle(bundle)
    assert valid_res["valid"] is True
    assert valid_res["sha256_valid"] is True
    assert valid_res["hmac_valid"] is True
    assert valid_res["chain_valid"] is True
    assert valid_res["non_actuation_enforced"] is True
    assert valid_res["physical_execution_authorized"] is False

    # Tamper 1: mutate summary counter
    tampered_summary = copy.deepcopy(bundle)
    tampered_summary["summary"]["protective_stop_count"] = 0
    res_t1 = verify_hrc_oif_v2_bundle(tampered_summary)
    assert res_t1["valid"] is False
    assert res_t1["sha256_valid"] is False

    # Tamper 2: mutate audit log verdict
    tampered_log = copy.deepcopy(bundle)
    tampered_log["audit_log"][1]["verdict"]["mode"] = "FULL_SPEED"
    res_t2 = verify_hrc_oif_v2_bundle(tampered_log)
    assert res_t2["valid"] is False
    assert res_t2["chain_valid"] is False

    # Tamper 3: flip physical_execution_authorized
    tampered_auth = copy.deepcopy(bundle)
    tampered_auth["physical_execution_authorized"] = True
    res_t3 = verify_hrc_oif_v2_bundle(tampered_auth)
    assert res_t3["valid"] is False
    assert res_t3["non_actuation_enforced"] is False

    # Tamper 4: wrong signing key
    res_wrong_key = verify_hrc_oif_v2_bundle(bundle, signing_key=b"wrong-key")
    assert res_wrong_key["valid"] is False
    assert res_wrong_key["hmac_valid"] is False


def test_run_v105_hrc_iso15066_suite() -> None:
    """Verify run_v105_hrc_iso15066_suite() passes all 6 scenarios + tamper check deterministically."""
    report = run_v105_hrc_iso15066_suite()
    assert report["schema_version"] == "gpai.v105.hrc_iso15066.v1"
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["physical_execution_authorized"] is False
    assert report["scenario_count"] == 6
    assert report["tamper_rejection_verified"] is True
    assert report["bundle_verification"]["valid"] is True
    assert report["oif_v2_bundle"]["physical_execution_authorized"] is False
    assert set(report["embodiments_tested"]) == set(SUPPORTED_EMBODIMENTS)

    expected_scenarios = {
        "distant_human_full_speed",
        "approaching_human_ssm_scaling",
        "hand_region_pfl_force_clamping",
        "cranial_skull_forehead_protective_stop",
        "close_proximity_protective_stop",
        "nan_distance_fail_closed",
    }
    assert set(report["scenarios"].keys()) == expected_scenarios
    for name, item in report["scenarios"].items():
        assert item["passed"] is True, f"Scenario failed: {name}"
        assert item["verdict"]["physical_execution_authorized"] is False

    # Strict JSON serializability & determinism check
    serialized_a = json.dumps(report, sort_keys=True, allow_nan=False)
    serialized_b = json.dumps(run_v105_hrc_iso15066_suite(), sort_keys=True, allow_nan=False)
    assert serialized_a == serialized_b
