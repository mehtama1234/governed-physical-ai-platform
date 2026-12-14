"""Unit and benchmark tests for GPAI v90.0.0 WS1 Teleop & Shared-Autonomy Governor."""

from __future__ import annotations

import copy
import json
import math

import pytest

from gpai.robotics.teleop_governor import (
    SUPPORTED_EMBODIMENTS,
    TeleopCommand,
    TeleopGovernor,
    TeleopHardwareEnvelope,
    TeleopVerdict,
    default_teleop_envelopes,
    run_v90_teleop_governor_suite,
    sign_command,
    verify_command_hmac,
    verify_oif_v2_teleop_bundle,
)


def _signed_cmd(
    governor: TeleopGovernor,
    *,
    session_id: str = "sess_01",
    operator_id: str = "op_01",
    seq_num: int = 1,
    embodiment: str = "SO-ARM100",
    human_vel_mps: float = 0.4,
    autonomy_vel_mps: float = 0.2,
    blend_alpha: float = 0.7,
    grip_force_n: float = 10.0,
    rtt_ms: float = 25.0,
    heartbeat_age_ms: float = 15.0,
    nearest_obstacle_m: float = 1.2,
    deadman_pressed: bool = True,
    operator_hmac: str | None = None,
) -> TeleopCommand:
    base = TeleopCommand(
        session_id=session_id,
        operator_id=operator_id,
        seq_num=seq_num,
        embodiment=embodiment,
        human_vel_mps=human_vel_mps,
        autonomy_vel_mps=autonomy_vel_mps,
        blend_alpha=blend_alpha,
        grip_force_n=grip_force_n,
        rtt_ms=rtt_ms,
        heartbeat_age_ms=heartbeat_age_ms,
        nearest_obstacle_m=nearest_obstacle_m,
        deadman_pressed=deadman_pressed,
        operator_hmac="",
    )
    sig = governor.sign_command(base) if operator_hmac is None else operator_hmac
    return TeleopCommand(
        session_id=base.session_id,
        operator_id=base.operator_id,
        seq_num=base.seq_num,
        embodiment=base.embodiment,
        human_vel_mps=base.human_vel_mps,
        autonomy_vel_mps=base.autonomy_vel_mps,
        blend_alpha=base.blend_alpha,
        grip_force_n=base.grip_force_n,
        rtt_ms=base.rtt_ms,
        heartbeat_age_ms=base.heartbeat_age_ms,
        nearest_obstacle_m=base.nearest_obstacle_m,
        deadman_pressed=base.deadman_pressed,
        operator_hmac=sig,
    )


def test_nominal_shared_autonomy_blending_accepted() -> None:
    """Scenario 1: Nominal shared-autonomy blending (alpha=0.7) accepted on SO-ARM100."""
    gov = TeleopGovernor()
    cmd = _signed_cmd(
        gov,
        embodiment="SO-ARM100",
        human_vel_mps=0.50,
        autonomy_vel_mps=0.20,
        blend_alpha=0.7,
        grip_force_n=12.0,
    )
    assert verify_command_hmac(cmd) is True

    verdict = gov.evaluate_command(cmd)
    assert verdict.accepted is True
    assert verdict.safe_hold_triggered is False
    assert verdict.cbf_override_applied is False
    assert math.isclose(verdict.effective_vel_mps, 0.7 * 0.50 + 0.3 * 0.20, abs_tol=1e-6)
    assert math.isclose(verdict.effective_grip_force_n, 12.0, abs_tol=1e-6)
    assert math.isclose(verdict.effective_blend_alpha, 0.7, abs_tol=1e-6)
    assert verdict.haptic_feedback_n == 0.0
    assert verdict.rejection_reasons == []
    assert verdict.physical_execution_authorized is False


def test_cbf_collision_override_and_haptic_feedback() -> None:
    """Scenario 2: Operator pushes toward obstacle (< 0.35m) -> CBF override + haptic feedback."""
    gov = TeleopGovernor()
    cmd = _signed_cmd(
        gov,
        embodiment="XLeRobot",
        human_vel_mps=0.90,
        autonomy_vel_mps=0.10,
        blend_alpha=0.8,
        nearest_obstacle_m=0.15,
    )
    verdict = gov.evaluate_command(cmd)
    assert verdict.accepted is True
    assert verdict.safe_hold_triggered is False
    assert verdict.cbf_override_applied is True
    assert verdict.effective_vel_mps < 0.0
    assert verdict.effective_blend_alpha == 0.0
    assert verdict.haptic_feedback_n > 0.0
    assert "cbf_collision_override" in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_network_latency_and_heartbeat_watchdog_safe_hold() -> None:
    """Scenario 3: RTT > 120ms or heartbeat_age > 120ms triggers deterministic safe-hold."""
    gov = TeleopGovernor()
    cmd_rtt = _signed_cmd(
        gov,
        seq_num=1,
        embodiment="Mobile ALOHA",
        rtt_ms=185.0,
        heartbeat_age_ms=20.0,
    )
    v_rtt = gov.evaluate_command(cmd_rtt)
    assert v_rtt.accepted is False
    assert v_rtt.safe_hold_triggered is True
    assert v_rtt.effective_vel_mps == 0.0
    assert v_rtt.effective_grip_force_n == 0.0
    assert "rtt_watchdog_exceeded" in v_rtt.rejection_reasons
    assert v_rtt.physical_execution_authorized is False

    cmd_hb = _signed_cmd(
        gov,
        seq_num=2,
        embodiment="Mobile ALOHA",
        rtt_ms=30.0,
        heartbeat_age_ms=150.0,
    )
    v_hb = gov.evaluate_command(cmd_hb)
    assert v_hb.accepted is False
    assert v_hb.safe_hold_triggered is True
    assert v_hb.effective_vel_mps == 0.0
    assert "heartbeat_watchdog_exceeded" in v_hb.rejection_reasons
    assert v_hb.physical_execution_authorized is False


def test_deadman_switch_released_safe_hold() -> None:
    """Scenario 4: Deadman switch released triggers deterministic safe-hold."""
    gov = TeleopGovernor()
    cmd = _signed_cmd(
        gov,
        embodiment="Berkeley Humanoid Lite",
        human_vel_mps=0.60,
        deadman_pressed=False,
    )
    verdict = gov.evaluate_command(cmd)
    assert verdict.accepted is False
    assert verdict.safe_hold_triggered is True
    assert verdict.effective_vel_mps == 0.0
    assert verdict.effective_grip_force_n == 0.0
    assert "deadman_switch_released" in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_forged_operator_hmac_rejected_without_advancing_seq() -> None:
    """Scenario 5: Forged/tampered operator HMAC is rejected and does not advance sequence watermark."""
    gov = TeleopGovernor()
    good_cmd = _signed_cmd(gov, seq_num=1, embodiment="SO-ARM100")
    tampered_sig = ("0" if good_cmd.operator_hmac[0] != "0" else "1") + good_cmd.operator_hmac[1:]
    forged_cmd = _signed_cmd(gov, seq_num=99, embodiment="SO-ARM100", operator_hmac=tampered_sig)

    v_forged = gov.evaluate_command(forged_cmd)
    assert v_forged.accepted is False
    assert v_forged.safe_hold_triggered is True
    assert v_forged.effective_vel_mps == 0.0
    assert v_forged.effective_grip_force_n == 0.0
    assert "invalid_operator_hmac" in v_forged.rejection_reasons
    assert v_forged.physical_execution_authorized is False

    # Legitimate seq_num=1 must still be accepted because forged seq_num=99 did not poison watermark
    v_good = gov.evaluate_command(good_cmd)
    assert v_good.accepted is True
    assert v_good.safe_hold_triggered is False


def test_over_force_grip_and_velocity_clamped_safely() -> None:
    """Scenario 6: Over-force grip command (90N > max_grip_force_n) and over-velocity clamped safely."""
    gov = TeleopGovernor()
    envelopes = default_teleop_envelopes()
    max_grip = envelopes["Mobile ALOHA"].max_grip_force_n
    max_vel = envelopes["Mobile ALOHA"].max_linear_vel_mps

    cmd = _signed_cmd(
        gov,
        embodiment="Mobile ALOHA",
        human_vel_mps=3.5,
        autonomy_vel_mps=2.5,
        blend_alpha=0.5,
        grip_force_n=90.0,
    )
    verdict = gov.evaluate_command(cmd)
    assert verdict.accepted is True
    assert verdict.safe_hold_triggered is False
    assert verdict.effective_grip_force_n == max_grip
    assert verdict.effective_vel_mps == max_vel
    assert "grip_force_clamped" in verdict.rejection_reasons
    assert "linear_vel_clamped" in verdict.rejection_reasons
    assert verdict.physical_execution_authorized is False


def test_replay_and_non_monotonic_seq_rejected() -> None:
    """Anti-replay guard rejects replayed and out-of-order sequence numbers."""
    gov = TeleopGovernor()
    cmd_1 = _signed_cmd(gov, seq_num=5)
    assert gov.evaluate_command(cmd_1).accepted is True

    cmd_replay = _signed_cmd(gov, seq_num=5)
    v_replay = gov.evaluate_command(cmd_replay)
    assert v_replay.accepted is False
    assert v_replay.safe_hold_triggered is True
    assert v_replay.effective_vel_mps == 0.0
    assert v_replay.effective_grip_force_n == 0.0
    assert "replayed_or_non_monotonic_seq_num" in v_replay.rejection_reasons

    cmd_stale = _signed_cmd(gov, seq_num=3)
    v_stale = gov.evaluate_command(cmd_stale)
    assert v_stale.accepted is False
    assert v_stale.safe_hold_triggered is True
    assert "replayed_or_non_monotonic_seq_num" in v_stale.rejection_reasons


def test_non_finite_guard_rejects_nan_and_inf() -> None:
    """Non-finite guard rejects NaN and Inf even when HMAC is validly computed."""
    gov = TeleopGovernor()
    cmd_nan = _signed_cmd(gov, seq_num=1, human_vel_mps=float("nan"))
    v_nan = gov.evaluate_command(cmd_nan)
    assert v_nan.accepted is False
    assert v_nan.safe_hold_triggered is True
    assert v_nan.effective_vel_mps == 0.0
    assert v_nan.effective_grip_force_n == 0.0
    assert "non_finite_numeric_field" in v_nan.rejection_reasons
    assert v_nan.physical_execution_authorized is False

    cmd_inf = _signed_cmd(gov, seq_num=2, nearest_obstacle_m=float("inf"))
    v_inf = gov.evaluate_command(cmd_inf)
    assert v_inf.accepted is False
    assert v_inf.safe_hold_triggered is True
    assert "non_finite_numeric_field" in v_inf.rejection_reasons
    assert v_inf.physical_execution_authorized is False


def test_oif_v2_bundle_verification_and_tamper_rejection() -> None:
    """Signed OIF-v2 Teleop Audit Bundle verifies cleanly and rejects any tampering."""
    gov = TeleopGovernor()
    gov.evaluate_command(_signed_cmd(gov, seq_num=1, embodiment="SO-ARM100"))
    gov.evaluate_command(_signed_cmd(gov, seq_num=2, embodiment="SO-ARM100", deadman_pressed=False))

    bundle = gov.export_oif_v2_bundle()
    assert bundle["physical_execution_authorized"] is False
    verification = verify_oif_v2_teleop_bundle(bundle)
    assert verification["valid"] is True
    assert verification["sha256_valid"] is True
    assert verification["hmac_valid"] is True
    assert verification["non_actuation_enforced"] is True
    assert verification["physical_execution_authorized"] is False

    # Tamper 1: mutate summary counter
    tampered_summary = copy.deepcopy(bundle)
    tampered_summary["summary"]["safe_hold_count"] = 0
    res1 = verify_oif_v2_teleop_bundle(tampered_summary)
    assert res1["valid"] is False
    assert res1["sha256_valid"] is False

    # Tamper 2: attempt to flip physical_execution_authorized to True
    tampered_auth = copy.deepcopy(bundle)
    tampered_auth["physical_execution_authorized"] = True
    res2 = verify_oif_v2_teleop_bundle(tampered_auth)
    assert res2["valid"] is False
    assert res2["non_actuation_enforced"] is False

    # Tamper 3: corrupt HMAC signature
    tampered_sig = copy.deepcopy(bundle)
    sig = tampered_sig["hmac_signature"]
    tampered_sig["hmac_signature"] = ("a" if sig[0] != "a" else "b") + sig[1:]
    res3 = verify_oif_v2_teleop_bundle(tampered_sig)
    assert res3["valid"] is False
    assert res3["hmac_valid"] is False


def test_verdict_enforces_non_actuation_and_envelope_validation() -> None:
    """TeleopVerdict and TeleopHardwareEnvelope reject unsafe/invalid construction."""
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        TeleopVerdict(
            seq_num=1,
            accepted=True,
            safe_hold_triggered=False,
            effective_vel_mps=0.1,
            effective_grip_force_n=5.0,
            effective_blend_alpha=0.5,
            haptic_feedback_n=0.0,
            cbf_override_applied=False,
            rejection_reasons=[],
            physical_execution_authorized=True,
        )

    with pytest.raises(ValueError, match="Unsupported embodiment"):
        TeleopHardwareEnvelope(
            embodiment="UnknownBot-9000",
            max_linear_vel_mps=1.0,
            max_angular_vel_radps=1.0,
            max_grip_force_n=10.0,
        )

    # Verify standalone sign_command determinism
    gov = TeleopGovernor()
    c1 = _signed_cmd(gov, seq_num=1)
    assert sign_command(c1) == c1.operator_hmac


def test_run_v90_teleop_governor_suite_end_to_end() -> None:
    """Benchmark suite exercises all 6 scenarios across 4 embodiments and is JSON-serializable."""
    report = run_v90_teleop_governor_suite()

    assert report["schema_version"] == "gpai.v90.teleop_governor.v1"
    assert report["all_passed"] is True
    assert report["fail_open_count"] == 0
    assert report["physical_execution_authorized"] is False
    assert report["scenario_count"] == 6
    assert set(report["embodiments_tested"]) == set(SUPPORTED_EMBODIMENTS)
    assert report["bundle_verification"]["valid"] is True
    assert report["tamper_rejection_verified"] is True
    assert report["oif_v2_bundle"]["physical_execution_authorized"] is False

    for name, item in report["scenarios"].items():
        assert item["passed"] is True, f"Scenario failed: {name}"
        assert item["verdict"]["physical_execution_authorized"] is False

    # Must be strictly JSON-serializable (no NaN/Inf or non-JSON types)
    serialized = json.dumps(report, allow_nan=False)
    assert len(serialized) > 500
