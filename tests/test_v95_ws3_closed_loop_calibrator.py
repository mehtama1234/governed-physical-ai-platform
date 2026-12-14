"""Tests for GPAI v95.0.0 WS3: Closed-Loop Sim-to-Real Auto-Calibrator & Safe Envelope Tightener."""

from __future__ import annotations

import json
import math

import pytest

from gpai.sim.closed_loop_calibrator import (
    CalibrationProposal,
    ClosedLoopSimCalibrator,
    OIFv2CalibrationProofBundle,
    OperatorSignature,
    PhysicsParamBounds,
    PhysicsParams,
    REASON_CONFORMAL_COVERAGE_NOT_VERIFIED,
    REASON_DUPLICATE_OPERATOR_SIGNER,
    REASON_ENVELOPE_LOOSENING_BLOCKED,
    REASON_INSUFFICIENT_CALIBRATION_SAMPLES,
    REASON_INVALID_OPERATOR_SIGNATURE,
    REASON_NON_FINITE_TELEMETRY,
    SCHEMA_VERSION,
    SIM_GENESIS,
    SIM_ISAAC_LAB,
    SIM_MUJOCO_MENAGERIE,
    SafetyEnvelopeBounds,
    TrajectorySample,
    bounded_coordinate_descent_sysid,
    compute_rmse,
    export_calibration_oif_v2_bundle,
    is_monotonic_tightening,
    predict_force,
    run_v95_closed_loop_calibrator_suite,
    sign_operator_approval,
    split_conformal_quantile,
    verify_calibration_oif_v2_bundle,
)


def _make_trajectory(
    true_params: PhysicsParams,
    n: int = 44,
    noise_amp: float = 0.04,
    phase: float = 0.2,
) -> list[TrajectorySample]:
    samples: list[TrajectorySample] = []
    for i in range(n):
        t = 0.14 * i + phase
        accel = 1.9 * math.sin(1.2 * t) + 0.6 * math.cos(2.1 * t)
        vel = 0.85 * math.cos(0.9 * t) + 0.3 * math.sin(1.8 * t)
        slew = 40.0 * math.sin(1.6 * t + 0.3) - 22.0 * math.cos(2.7 * t)
        probe = TrajectorySample(accel, vel, slew, 0.0)
        y = predict_force(probe, true_params) + noise_amp * math.sin(3.3 * i + phase)
        samples.append(TrajectorySample(accel, vel, slew, y))
    return samples


def test_sysid_reduces_rmse_and_recovers_physics_params() -> None:
    """Bounded coordinate-descent system ID recovers drifted physics params and cuts RMSE > 50%."""
    old_params = PhysicsParams(mass_kg=10.0, friction_coeff=0.15, actuator_lag_ms=10.0)
    true_params = PhysicsParams(mass_kg=14.8, friction_coeff=0.31, actuator_lag_ms=34.0)
    samples = _make_trajectory(true_params, n=48, noise_amp=0.05)

    pre_rmse = compute_rmse(samples, old_params)
    identified = bounded_coordinate_descent_sysid(
        samples,
        old_params,
        bounds=PhysicsParamBounds(),
    )
    post_rmse = compute_rmse(samples, identified)

    assert post_rmse < pre_rmse * 0.10
    assert abs(identified.mass_kg - true_params.mass_kg) < 0.05
    assert abs(identified.friction_coeff - true_params.friction_coeff) < 0.02
    assert abs(identified.actuator_lag_ms - true_params.actuator_lag_ms) < 2.0


def test_split_conformal_quantile_exact_and_fail_closed() -> None:
    """Split-conformal quantile computes exact ceil((n+1)(1-alpha)) rank and rejects bad inputs."""
    # 20 residuals: abs values 1..20 -> ceil(21 * 0.95) = ceil(19.95) = 20 -> 20.0
    residuals_20 = [float(i) * (-1.0 if i % 2 else 1.0) for i in range(1, 21)]
    assert split_conformal_quantile(residuals_20, alpha=0.05) == pytest.approx(20.0)

    # 40 residuals: abs values 1..40 -> ceil(41 * 0.95) = ceil(38.95) = 39 -> 39.0
    residuals_40 = [float(i) for i in range(1, 41)]
    assert split_conformal_quantile(residuals_40, alpha=0.05) == pytest.approx(39.0)

    # Fewer than 10 samples -> ValueError
    with pytest.raises(ValueError, match="Insufficient calibration samples"):
        split_conformal_quantile([0.1] * 9, alpha=0.05)

    # Non-finite residual -> ValueError
    with pytest.raises(ValueError, match="finite"):
        split_conformal_quantile([0.1] * 10 + [float("nan")], alpha=0.05)


def test_monotonic_tightening_passes_and_never_authorizes_physical_exec() -> None:
    """Auto-calibration monotonically tightens envelope and enforces physical_execution_authorized=False."""
    calibrator = ClosedLoopSimCalibrator()
    old_params = PhysicsParams(mass_kg=12.0, friction_coeff=0.18, actuator_lag_ms=10.0)
    true_params = PhysicsParams(mass_kg=16.0, friction_coeff=0.32, actuator_lag_ms=28.0)
    old_env = SafetyEnvelopeBounds(max_vel_mps=1.5, max_torque_nm=40.0, min_clearance_m=0.25)
    traj = _make_trajectory(true_params, n=44, noise_amp=0.04)

    proposal = calibrator.calibrate(
        proposal_id="test-monotonic-01",
        embodiment="XLeRobot",
        sim_backend=SIM_MUJOCO_MENAGERIE,
        old_params=old_params,
        old_envelope=old_env,
        trajectory_samples=traj,
    )

    assert proposal.approved is True
    assert proposal.monotonic_tightening_verified is True
    assert proposal.rejection_reasons == []
    assert proposal.physical_execution_authorized is False
    assert is_monotonic_tightening(old_env, proposal.proposed_envelope) is True
    assert proposal.proposed_envelope.max_vel_mps < old_env.max_vel_mps
    assert proposal.proposed_envelope.max_torque_nm < old_env.max_torque_nm
    assert proposal.proposed_envelope.min_clearance_m > old_env.min_clearance_m
    assert proposal.post_calibration_rmse < proposal.pre_calibration_rmse * 0.5


def test_unauthorized_envelope_loosening_blocked() -> None:
    """Any attempt to loosen safety bounds without dual-operator approval is fail-closed rejected."""
    calibrator = ClosedLoopSimCalibrator()
    old_params = PhysicsParams(mass_kg=3.0, friction_coeff=0.14, actuator_lag_ms=10.0)
    old_env = SafetyEnvelopeBounds(max_vel_mps=1.2, max_torque_nm=15.0, min_clearance_m=0.20)
    loosened_env = SafetyEnvelopeBounds(max_vel_mps=1.9, max_torque_nm=15.0, min_clearance_m=0.20)
    traj = _make_trajectory(old_params, n=40, noise_amp=0.02)

    proposal = calibrator.calibrate(
        proposal_id="test-loosen-no-auth",
        embodiment="SO-ARM100",
        sim_backend=SIM_GENESIS,
        old_params=old_params,
        old_envelope=old_env,
        trajectory_samples=traj,
        requested_envelope=loosened_env,
    )

    assert proposal.approved is False
    assert proposal.monotonic_tightening_verified is False
    assert proposal.dual_operator_approved is False
    assert REASON_ENVELOPE_LOOSENING_BLOCKED in proposal.rejection_reasons
    assert proposal.physical_execution_authorized is False


def test_duplicate_operator_loosening_blocked() -> None:
    """Duplicate signer (single operator signing twice) cannot authorize envelope loosening."""
    calibrator = ClosedLoopSimCalibrator()
    old_params = PhysicsParams(mass_kg=3.0, friction_coeff=0.14, actuator_lag_ms=10.0)
    old_env = SafetyEnvelopeBounds(max_vel_mps=1.2, max_torque_nm=15.0, min_clearance_m=0.20)
    loosened_env = SafetyEnvelopeBounds(max_vel_mps=1.5, max_torque_nm=18.0, min_clearance_m=0.15)
    traj = _make_trajectory(old_params, n=40, noise_amp=0.02)

    sig_alice = sign_operator_approval(
        operator_id="operator-alice",
        proposal_id="test-dup-op",
        embodiment="SO-ARM100",
        sim_backend=SIM_GENESIS,
        old_envelope=old_env,
        proposed_envelope=loosened_env,
    )

    proposal = calibrator.calibrate(
        proposal_id="test-dup-op",
        embodiment="SO-ARM100",
        sim_backend=SIM_GENESIS,
        old_params=old_params,
        old_envelope=old_env,
        trajectory_samples=traj,
        requested_envelope=loosened_env,
        dual_operator_signatures=[sig_alice, sig_alice],
    )

    assert proposal.approved is False
    assert proposal.dual_operator_approved is False
    assert REASON_ENVELOPE_LOOSENING_BLOCKED in proposal.rejection_reasons
    assert REASON_DUPLICATE_OPERATOR_SIGNER in proposal.rejection_reasons
    assert proposal.physical_execution_authorized is False


def test_valid_dual_operator_loosening_with_conformal_verification_and_tamper_rejection() -> None:
    """Two distinct valid operator HMACs + conformal coverage pass; forged HMAC or high q_alpha fails."""
    calibrator = ClosedLoopSimCalibrator(max_q_alpha_for_loosening=0.50)
    old_params = PhysicsParams(mass_kg=5.0, friction_coeff=0.20, actuator_lag_ms=15.0)
    true_params = PhysicsParams(mass_kg=5.5, friction_coeff=0.22, actuator_lag_ms=14.0)
    old_env = SafetyEnvelopeBounds(max_vel_mps=1.0, max_torque_nm=20.0, min_clearance_m=0.25)
    loosened_env = SafetyEnvelopeBounds(max_vel_mps=1.25, max_torque_nm=22.0, min_clearance_m=0.22)
    traj = _make_trajectory(true_params, n=44, noise_amp=0.03)

    sig_a = sign_operator_approval(
        operator_id="op-alice",
        proposal_id="test-dual-ok",
        embodiment="Berkeley Humanoid Lite",
        sim_backend=SIM_ISAAC_LAB,
        old_envelope=old_env,
        proposed_envelope=loosened_env,
    )
    sig_b = sign_operator_approval(
        operator_id="op-bob",
        proposal_id="test-dual-ok",
        embodiment="Berkeley Humanoid Lite",
        sim_backend=SIM_ISAAC_LAB,
        old_envelope=old_env,
        proposed_envelope=loosened_env,
    )

    approved_prop = calibrator.calibrate(
        proposal_id="test-dual-ok",
        embodiment="Berkeley Humanoid Lite",
        sim_backend=SIM_ISAAC_LAB,
        old_params=old_params,
        old_envelope=old_env,
        trajectory_samples=traj,
        requested_envelope=loosened_env,
        dual_operator_signatures=[sig_a, sig_b],
    )
    assert approved_prop.approved is True
    assert approved_prop.dual_operator_approved is True
    assert approved_prop.monotonic_tightening_verified is False
    assert approved_prop.physical_execution_authorized is False

    # Forged signature for op-bob -> blocked
    forged_b = OperatorSignature(operator_id="op-bob", hmac_sha256="0" * 64)
    forged_prop = calibrator.calibrate(
        proposal_id="test-dual-ok",
        embodiment="Berkeley Humanoid Lite",
        sim_backend=SIM_ISAAC_LAB,
        old_params=old_params,
        old_envelope=old_env,
        trajectory_samples=traj,
        requested_envelope=loosened_env,
        dual_operator_signatures=[sig_a, forged_b],
    )
    assert forged_prop.approved is False
    assert REASON_ENVELOPE_LOOSENING_BLOCKED in forged_prop.rejection_reasons
    assert REASON_INVALID_OPERATOR_SIGNATURE in forged_prop.rejection_reasons

    # High residual noise violating conformal coverage bound -> blocked even with valid dual signoff
    noisy_traj = _make_trajectory(true_params, n=44, noise_amp=2.0)
    noisy_prop = calibrator.calibrate(
        proposal_id="test-dual-ok",
        embodiment="Berkeley Humanoid Lite",
        sim_backend=SIM_ISAAC_LAB,
        old_params=old_params,
        old_envelope=old_env,
        trajectory_samples=noisy_traj,
        requested_envelope=loosened_env,
        dual_operator_signatures=[sig_a, sig_b],
    )
    assert noisy_prop.approved is False
    assert REASON_ENVELOPE_LOOSENING_BLOCKED in noisy_prop.rejection_reasons
    assert REASON_CONFORMAL_COVERAGE_NOT_VERIFIED in noisy_prop.rejection_reasons


def test_nan_and_low_sample_telemetry_fail_closed() -> None:
    """Non-finite residuals or < 10 calibration samples are fail-closed rejected."""
    calibrator = ClosedLoopSimCalibrator()
    old_params = PhysicsParams(mass_kg=4.0, friction_coeff=0.15, actuator_lag_ms=10.0)
    old_env = SafetyEnvelopeBounds(max_vel_mps=1.2, max_torque_nm=18.0, min_clearance_m=0.20)

    # Case A: NaN in telemetry
    nan_traj = _make_trajectory(old_params, n=30, noise_amp=0.02)
    nan_traj[5] = TrajectorySample(1.0, float("nan"), 5.0, 2.0)
    prop_nan = calibrator.calibrate(
        proposal_id="test-nan",
        embodiment="SO-ARM100",
        sim_backend=SIM_GENESIS,
        old_params=old_params,
        old_envelope=old_env,
        trajectory_samples=nan_traj,
    )
    assert prop_nan.approved is False
    assert REASON_NON_FINITE_TELEMETRY in prop_nan.rejection_reasons
    assert prop_nan.physical_execution_authorized is False

    # Case B: Insufficient held-out calibration samples (< 10)
    short_id = _make_trajectory(old_params, n=12, noise_amp=0.02)
    short_cal = _make_trajectory(old_params, n=9, noise_amp=0.02, phase=1.0)
    prop_short = calibrator.calibrate(
        proposal_id="test-short",
        embodiment="SO-ARM100",
        sim_backend=SIM_GENESIS,
        old_params=old_params,
        old_envelope=old_env,
        trajectory_samples=short_id,
        calibration_samples=short_cal,
    )
    assert prop_short.approved is False
    assert REASON_INSUFFICIENT_CALIBRATION_SAMPLES in prop_short.rejection_reasons
    assert prop_short.physical_execution_authorized is False


def test_oif_v2_bundle_verification_and_tamper_rejection() -> None:
    """OIF-v2 calibration proof bundle verifies cleanly and rejects payload, key, and exec-flag tampers."""
    calibrator = ClosedLoopSimCalibrator()
    old_params = PhysicsParams(mass_kg=10.0, friction_coeff=0.2, actuator_lag_ms=12.0)
    true_params = PhysicsParams(mass_kg=13.0, friction_coeff=0.28, actuator_lag_ms=18.0)
    old_env = SafetyEnvelopeBounds(max_vel_mps=1.5, max_torque_nm=35.0, min_clearance_m=0.25)
    traj = _make_trajectory(true_params, n=40, noise_amp=0.03)

    prop = calibrator.calibrate(
        proposal_id="test-bundle-01",
        embodiment="XLeRobot",
        sim_backend=SIM_MUJOCO_MENAGERIE,
        old_params=old_params,
        old_envelope=old_env,
        trajectory_samples=traj,
    )
    bundle = export_calibration_oif_v2_bundle(prop)

    assert bundle.physical_execution_authorized is False
    assert verify_calibration_oif_v2_bundle(bundle) is True
    assert calibrator.verify_oif_v2_bundle(bundle) is True

    # Wrong signing key -> rejected
    assert verify_calibration_oif_v2_bundle(bundle, signing_key=b"wrong-key") is False

    # Tampered conformal quantile -> rejected
    tampered_q = bundle.to_dict()
    tampered_q["proposal"] = dict(tampered_q["proposal"])
    tampered_q["proposal"]["conformal_q_alpha"] = 0.0
    assert verify_calibration_oif_v2_bundle(tampered_q) is False

    # Tampered physical_execution_authorized -> rejected
    tampered_exec = bundle.to_dict()
    tampered_exec["physical_execution_authorized"] = True
    assert verify_calibration_oif_v2_bundle(tampered_exec) is False


def test_physical_execution_authorized_true_rejected_at_construction() -> None:
    """Dataclass guards strictly forbid physical_execution_authorized=True."""
    params = PhysicsParams(mass_kg=5.0, friction_coeff=0.1, actuator_lag_ms=10.0)
    env = SafetyEnvelopeBounds(max_vel_mps=1.0, max_torque_nm=10.0, min_clearance_m=0.2)

    with pytest.raises(ValueError, match="physical_execution_authorized"):
        CalibrationProposal(
            proposal_id="bad-prop",
            embodiment="SO-ARM100",
            sim_backend=SIM_GENESIS,
            old_params=params,
            identified_params=params,
            pre_calibration_rmse=0.1,
            post_calibration_rmse=0.05,
            conformal_q_alpha=0.08,
            old_envelope=env,
            proposed_envelope=env,
            monotonic_tightening_verified=True,
            dual_operator_approved=False,
            approved=True,
            rejection_reasons=[],
            physical_execution_authorized=True,
        )

    with pytest.raises(ValueError, match="physical_execution_authorized"):
        OIFv2CalibrationProofBundle(
            schema_version="gpai.oif_v2.closed_loop_calibration_bundle.v1",
            bundle_id="bad-bundle",
            proposal_id="bad-prop",
            embodiment="SO-ARM100",
            sim_backend=SIM_GENESIS,
            approved=True,
            monotonic_tightening_verified=True,
            dual_operator_approved=False,
            physical_execution_authorized=True,
            proposal={},
            key_id="k",
            payload_sha256="a" * 64,
            hmac_sha256="b" * 64,
        )


def test_run_v95_closed_loop_calibrator_suite() -> None:
    """Benchmark suite runs all 5 scenarios deterministically and returns valid JSON-serializable report."""
    report = run_v95_closed_loop_calibrator_suite()

    assert report["schema_version"] == SCHEMA_VERSION
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["physical_execution_authorized"] is False
    assert report["scenarios_total"] == 5
    assert report["scenarios_passed"] == 5
    assert report["oif_v2_verification"]["passed"] is True
    assert report["oif_v2_verification"]["valid_bundle_verified"] is True
    assert report["oif_v2_verification"]["tampered_bundle_rejected"] is True
    assert report["oif_v2_verification"]["exec_flag_tamper_rejected"] is True
    assert report["oif_v2_verification"]["physical_execution_authorized"] is False

    # Verify strict JSON serializability (no NaN/Inf)
    encoded = json.dumps(report, allow_nan=False)
    decoded = json.loads(encoded)
    assert decoded["all_passed"] is True
    assert decoded["fail_open_count"] == 0
    assert decoded["physical_execution_authorized"] is False
