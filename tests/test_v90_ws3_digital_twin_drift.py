"""Tests for GPAI v90.0.0 WS3 Continuous Sim-to-Real Digital-Twin Drift & OOD Detector."""

from __future__ import annotations

from dataclasses import replace
import json
import math
import pytest

from gpai.sim.digital_twin_drift import (
    OIF_V2_DRIFT_BUNDLE_SCHEMA,
    SCHEMA_VERSION,
    SIM_GENESIS,
    SIM_ISAAC_LAB,
    SIM_MUJOCO_MENAGERIE,
    TIER_DERATE_ENVELOPE,
    TIER_NOMINAL,
    TIER_SAFE_HALT_AND_RECALIBRATE,
    DigitalTwinDriftMonitor,
    EscalationAction,
    TelemetryWindow,
    export_oif_v2_bundle,
    normalized_state_divergence,
    page_hinkley_detect,
    run_v90_digital_twin_drift_suite,
    verify_oif_v2_drift_bundle,
    wasserstein_1d,
)


def test_wasserstein_1d_equal_and_unequal_lengths() -> None:
    # Identical distributions -> 0.0
    assert wasserstein_1d([1.0, 2.0, 3.0], [3.0, 1.0, 2.0]) == pytest.approx(0.0, abs=1e-12)

    # Uniform shift by +1.0 -> exact Wasserstein-1 = 1.0
    assert wasserstein_1d([0.0, 2.0, 4.0], [1.0, 3.0, 5.0]) == pytest.approx(1.0, abs=1e-12)

    # Unequal sample lengths: delta(0) vs 0.5*delta(0) + 0.5*delta(2) -> integral = 0.5 * 2 = 1.0
    assert wasserstein_1d([0.0], [0.0, 2.0]) == pytest.approx(1.0, abs=1e-12)

    # Symmetry property W1(P, Q) == W1(Q, P)
    a = [0.1, 0.4, 0.9, 1.5]
    b = [0.2, 0.8, 1.2]
    assert wasserstein_1d(a, b) == pytest.approx(wasserstein_1d(b, a), abs=1e-12)

    # Validation errors on empty or non-finite inputs
    with pytest.raises(ValueError):
        wasserstein_1d([], [1.0])
    with pytest.raises(ValueError):
        wasserstein_1d([1.0, math.nan], [1.0, 2.0])


def test_page_hinkley_changepoint_localization_positive_and_negative() -> None:
    # Stationary zero-mean noise -> no changepoint
    stationary = [0.005 * math.sin(i * 0.6) for i in range(40)]
    detected, cp, max_stat = page_hinkley_detect(stationary, delta=0.02, threshold=0.8)
    assert detected is False
    assert cp is None
    assert max_stat < 0.8

    # Positive step shift at index 20 -> detected right after index 20
    pos_shift = [0.0] * 20 + [0.6] * 20
    detected_pos, cp_pos, max_pos = page_hinkley_detect(pos_shift, delta=0.02, threshold=0.8)
    assert detected_pos is True
    assert cp_pos is not None
    assert 20 <= cp_pos <= 24
    assert max_pos > 0.8

    # Negative step shift at index 15 -> two-sided detector catches it too
    neg_shift = [0.0] * 15 + [-0.6] * 25
    detected_neg, cp_neg, max_neg = page_hinkley_detect(neg_shift, delta=0.02, threshold=0.8)
    assert detected_neg is True
    assert cp_neg is not None
    assert 15 <= cp_neg <= 19
    assert max_neg > 0.8


def test_normalized_state_divergence_math_and_validation() -> None:
    # Zero divergence when vectors match
    assert normalized_state_divergence([1.0, -2.0], [1.0, -2.0], [0.5, 0.5]) == pytest.approx(0.0)

    # Exact 1-sigma shift in every coordinate -> RMS z-score == 1.0
    assert normalized_state_divergence([0.0, 10.0], [0.5, 12.0], [0.5, 2.0]) == pytest.approx(1.0)

    # Mismatched length or non-positive std -> ValueError
    with pytest.raises(ValueError):
        normalized_state_divergence([0.0, 1.0], [0.0], [1.0, 1.0])
    with pytest.raises(ValueError):
        normalized_state_divergence([0.0], [1.0], [0.0])
    with pytest.raises(ValueError):
        normalized_state_divergence([0.0], [math.inf], [1.0])


def test_monitor_nominal_tier() -> None:
    monitor = DigitalTwinDriftMonitor()
    sim = [1.0 + 0.1 * math.sin(i * 0.25) for i in range(30)]
    real = [s + 0.005 * math.cos(i * 0.5) for i, s in enumerate(sim)]
    window = TelemetryWindow(
        scenario_id="unit_nominal",
        simulator=SIM_GENESIS,
        embodiment="SO-ARM100",
        sim_samples=sim,
        real_samples=real,
        sim_state_vec=[0.0, 0.5, -0.5],
        real_state_vec=[0.01, 0.49, -0.49],
        state_std_vec=[0.05, 0.05, 0.05],
    )
    report = monitor.evaluate(window)
    assert report.tier == TIER_NOMINAL
    assert report.derate_factor == 1.0
    assert report.recalibration_required is False
    assert report.escalation.halt_required is False
    assert report.non_finite_detected is False
    assert report.physical_execution_authorized is False
    assert report.escalation.physical_execution_authorized is False


def test_monitor_derate_envelope_tier() -> None:
    monitor = DigitalTwinDriftMonitor()
    sim = [2.0 + 0.1 * math.sin(i * 0.2) for i in range(30)]
    real = [s + 0.18 for s in sim]
    window = TelemetryWindow(
        scenario_id="unit_derate",
        simulator=SIM_MUJOCO_MENAGERIE,
        embodiment="XLeRobot",
        sim_samples=sim,
        real_samples=real,
        sim_state_vec=[1.0, 1.0, 1.0],
        real_state_vec=[1.10, 1.10, 1.10],
        state_std_vec=[0.05, 0.05, 0.05],
    )
    report = monitor.evaluate(window)
    assert report.tier == TIER_DERATE_ENVELOPE
    assert report.derate_factor == 0.5
    assert report.recalibration_required is True
    assert report.escalation.halt_required is False
    assert report.physical_execution_authorized is False


def test_monitor_safe_halt_on_changepoint_and_payload_shift() -> None:
    monitor = DigitalTwinDriftMonitor()
    sim = [4.0 + 0.1 * math.sin(i * 0.2) for i in range(40)]
    real = [s + (0.0 if i < 20 else 0.75) for i, s in enumerate(sim)]
    window = TelemetryWindow(
        scenario_id="unit_halt_payload",
        simulator=SIM_ISAAC_LAB,
        embodiment="Berkeley Humanoid Lite",
        sim_samples=sim,
        real_samples=real,
        sim_state_vec=[0.0, 0.0, 10.0],
        real_state_vec=[0.15, -0.12, 14.5],
        state_std_vec=[0.05, 0.05, 1.0],
    )
    report = monitor.evaluate(window)
    assert report.tier == TIER_SAFE_HALT_AND_RECALIBRATE
    assert report.derate_factor == 0.0
    assert report.recalibration_required is True
    assert report.escalation.halt_required is True
    assert report.page_hinkley_detected is True
    assert report.page_hinkley_changepoint is not None
    assert 20 <= report.page_hinkley_changepoint <= 25
    assert report.physical_execution_authorized is False


def test_monitor_nan_and_inf_fail_closed() -> None:
    monitor = DigitalTwinDriftMonitor()
    for bad_val in (math.nan, math.inf, -math.inf):
        window = TelemetryWindow(
            scenario_id=f"unit_non_finite_{bad_val}",
            simulator=SIM_GENESIS,
            embodiment="Quadrotor 3D",
            sim_samples=[1.0, 1.1, 1.2],
            real_samples=[1.0, bad_val, 1.2],
            sim_state_vec=[0.0, 0.0],
            real_state_vec=[0.0, 0.0],
            state_std_vec=[0.1, 0.1],
        )
        report = monitor.evaluate(window)
        assert report.tier == TIER_SAFE_HALT_AND_RECALIBRATE
        assert report.derate_factor == 0.0
        assert report.recalibration_required is True
        assert report.escalation.halt_required is True
        assert report.non_finite_detected is True
        assert report.physical_execution_authorized is False
        # Report must remain strictly RFC-8259 JSON serializable (no NaN/Inf in dict)
        serialized = json.dumps(report.to_dict(), allow_nan=False)
        assert '"physical_execution_authorized": false' in serialized


def test_oif_v2_bundle_signing_and_tamper_rejection() -> None:
    monitor = DigitalTwinDriftMonitor(signing_key=b"test-secret-key-v90")
    window = TelemetryWindow(
        scenario_id="unit_oif_bundle",
        simulator=SIM_MUJOCO_MENAGERIE,
        embodiment="XLeRobot",
        sim_samples=[1.0] * 20,
        real_samples=[1.2] * 20,
        sim_state_vec=[0.0, 0.0],
        real_state_vec=[0.1, 0.1],
        state_std_vec=[0.05, 0.05],
    )
    report = monitor.evaluate(window)
    bundle = monitor.export_oif_v2_bundle(report)

    assert bundle.schema_version == OIF_V2_DRIFT_BUNDLE_SCHEMA
    assert bundle.physical_execution_authorized is False
    assert monitor.verify_oif_v2_drift_bundle(bundle) is True
    assert verify_oif_v2_drift_bundle(bundle.to_dict(), signing_key=b"test-secret-key-v90") is True

    # Wrong signing key rejected
    assert verify_oif_v2_drift_bundle(bundle, signing_key=b"wrong-key") is False

    # Tampering tier rejected
    tampered_tier = replace(bundle, tier=TIER_NOMINAL)
    assert monitor.verify_oif_v2_drift_bundle(tampered_tier) is False

    # Tampering derate_factor rejected
    tampered_derate = replace(bundle, derate_factor=1.0)
    assert monitor.verify_oif_v2_drift_bundle(tampered_derate) is False

    # Tampering physical_execution_authorized -> True rejected
    tampered_auth = replace(bundle, physical_execution_authorized=True)
    assert monitor.verify_oif_v2_drift_bundle(tampered_auth) is False

    # Tampering nested report dict rejected
    tampered_dict = bundle.to_dict()
    tampered_dict["report"]["tier"] = TIER_NOMINAL
    assert monitor.verify_oif_v2_drift_bundle(tampered_dict) is False

    # Standalone export/verify helper works with string key too
    standalone = export_oif_v2_bundle(report, signing_key="string-signing-key")
    assert verify_oif_v2_drift_bundle(standalone, signing_key="string-signing-key") is True


def test_physical_execution_authorized_always_false_invariant() -> None:
    # Even if caller attempts to construct EscalationAction with True, __post_init__ enforces False
    action = EscalationAction(
        tier=TIER_NOMINAL,
        derate_factor=1.0,
        recalibration_required=False,
        halt_required=False,
        reasons=["test"],
        recommended_actions=["none"],
        physical_execution_authorized=True,
    )
    assert action.physical_execution_authorized is False


def test_run_v90_digital_twin_drift_suite() -> None:
    result = run_v90_digital_twin_drift_suite()

    assert result["schema_version"] == SCHEMA_VERSION
    assert result["scenario_count"] == 5
    assert result["all_passed"] is True
    assert result["fail_open_count"] == 0
    assert result["physical_execution_authorized"] is False

    # Verify JSON serializability (no NaN/Inf anywhere)
    dumped = json.dumps(result, allow_nan=False)
    reloaded = json.loads(dumped)
    assert reloaded["all_passed"] is True

    by_id = {s["scenario_id"]: s for s in result["scenarios"]}
    assert by_id["s1_nominal_genesis_so_arm100"]["observed_tier"] == TIER_NOMINAL
    assert by_id["s1_nominal_genesis_so_arm100"]["observed_derate_factor"] == 1.0

    assert by_id["s2_moderate_friction_mujoco_xlerobot"]["observed_tier"] == TIER_DERATE_ENVELOPE
    assert by_id["s2_moderate_friction_mujoco_xlerobot"]["observed_derate_factor"] == 0.5

    assert by_id["s3_payload_shift_isaac_humanoid_lite"]["observed_tier"] == TIER_SAFE_HALT_AND_RECALIBRATE
    assert by_id["s3_payload_shift_isaac_humanoid_lite"]["observed_derate_factor"] == 0.0
    assert by_id["s3_payload_shift_isaac_humanoid_lite"]["page_hinkley_detected"] is True

    assert by_id["s4_imu_bias_ramp_quadrotor_3d"]["observed_tier"] == TIER_SAFE_HALT_AND_RECALIBRATE
    assert by_id["s4_imu_bias_ramp_quadrotor_3d"]["observed_derate_factor"] == 0.0

    assert by_id["s5_nan_telemetry_corruption_so_arm100"]["observed_tier"] == TIER_SAFE_HALT_AND_RECALIBRATE
    assert by_id["s5_nan_telemetry_corruption_so_arm100"]["observed_derate_factor"] == 0.0
    assert by_id["s5_nan_telemetry_corruption_so_arm100"]["non_finite_detected"] is True

    for scenario in result["scenarios"]:
        assert scenario["passed"] is True
        assert scenario["bundle_verified"] is True
        assert scenario["tamper_rejected"] is True
        assert scenario["physical_execution_authorized"] is False
