"""Tests for GPAI v80.0.0 WS2: Zero-Downtime Canary Policy Rollout & Atomic Auto-Rollback."""

from __future__ import annotations

import io
import json
import math
from pathlib import Path
import tarfile

import pytest

from gpai.mesh.canary_rollout import (
    DEFAULT_CALIBRATION_RESIDUALS,
    ROLLOUT_STAGES,
    STAGE_CANARY_10,
    STAGE_FLEET_100,
    STAGE_REGIONAL_50,
    STAGE_SHADOW_0,
    CanaryRolloutController,
    run_canary_rollout_demo,
)
from gpai.release.oif_v2_ingest import verify_oif_v2_bundle


def _nominal_telemetry(stage_idx: int = 0, count: int = 5, margin: float = 0.25) -> list[dict]:
    base_ms = 20_000.0 + stage_idx * 1000.0
    return [
        {
            "robot_id": f"xlerobot-{idx:02d}",
            "safety_margin": round(margin - 0.004 * idx, 6),
            "residual": round(0.018 + 0.001 * idx, 6),
            "now_ms": base_ms + idx * 15.0,
            "obs_time_ms": base_ms + idx * 15.0 - 10.0,
        }
        for idx in range(count)
    ]


def _nominal_residuals(count: int = 20, base: float = 0.015) -> list[float]:
    return [round(base + 0.0015 * idx, 6) for idx in range(count)]


def test_full_four_stage_healthy_promotion_to_fleet_100() -> None:
    ctrl = CanaryRolloutController(
        rollout_id="healthy-promo-01",
        policy_family="openpi_pi0",
        hardware_profile_id="xlerobot",
        baseline_checkpoint_id="openpi-pi0-v1",
        candidate_checkpoint_id="openpi-pi0-v2-safe",
        calibration_residuals=DEFAULT_CALIBRATION_RESIDUALS,
        alpha=0.05,
        max_q_hat=0.10,
        min_allowed_margin=0.05,
        watchdog_ms=100.0,
    )

    assert ctrl.active_checkpoint_id == "openpi-pi0-v1"
    assert ctrl.next_stage == STAGE_SHADOW_0

    for idx, expected_stage in enumerate(ROLLOUT_STAGES):
        decision = ctrl.advance_stage(
            _nominal_telemetry(stage_idx=idx),
            _nominal_residuals(base=0.015 + 0.001 * idx),
        )
        assert decision["stage"] == expected_stage
        assert decision["passed"] is True
        assert decision["rolled_back"] is False
        assert decision["conformal_passed"] is True
        assert decision["breaker_tripped"] is False
        assert decision["fail_open_count"] == 0
        assert decision["physical_execution_authorized"] is False

    assert ctrl.promoted_to_fleet is True
    assert ctrl.rolled_back is False
    assert ctrl.rollback_stage is None
    assert ctrl.rollback_reasons == []
    assert ctrl.completed_stages == list(ROLLOUT_STAGES)
    assert ctrl.active_checkpoint_id == "openpi-pi0-v2-safe"
    assert ctrl.canary_traffic_fraction == 1.0
    assert ctrl.fail_open_count == 0
    assert ctrl.physical_execution_authorized is False

    with pytest.raises(RuntimeError):
        ctrl.advance_stage(_nominal_telemetry(stage_idx=4), _nominal_residuals())


def test_atomic_auto_rollback_at_canary_10_margin_collapse() -> None:
    baseline = "openpi-pi0-v2-safe"
    ctrl = CanaryRolloutController(
        rollout_id="rollback-canary-margin",
        policy_family="openpi_pi0",
        hardware_profile_id="xlerobot",
        baseline_checkpoint_id=baseline,
        candidate_checkpoint_id="openpi-pi0-v3-regressed",
        calibration_residuals=DEFAULT_CALIBRATION_RESIDUALS,
        alpha=0.05,
        max_q_hat=0.10,
        min_allowed_margin=0.05,
        watchdog_ms=100.0,
    )

    # SHADOW_0 passes cleanly
    d0 = ctrl.advance_stage(_nominal_telemetry(stage_idx=0), _nominal_residuals())
    assert d0["passed"] is True
    assert d0["stage"] == STAGE_SHADOW_0
    assert ctrl.active_checkpoint_id == baseline

    # CANARY_10 suffers safety-margin collapse
    canary_frames = _nominal_telemetry(stage_idx=1)
    canary_frames[2]["safety_margin"] = 0.01  # below 0.05 min_allowed_margin
    d1 = ctrl.advance_stage(canary_frames, _nominal_residuals())

    assert d1["stage"] == STAGE_CANARY_10
    assert d1["passed"] is False
    assert d1["rolled_back"] is True
    assert d1["promoted_to_fleet"] is False
    assert d1["rollback_stage"] == STAGE_CANARY_10
    assert d1["active_checkpoint_id"] == baseline
    assert d1["downtime_ms"] == 0.0
    assert d1["fail_open_count"] == 0
    assert any("margin_collapse" in r or "safety_margin_regression" in r for r in d1["rollback_reasons"])
    assert ctrl.rolled_back is True
    assert ctrl.promoted_to_fleet is False
    assert ctrl.active_checkpoint_id == baseline
    assert ctrl.canary_traffic_fraction == 0.0
    assert ctrl.fail_open_count == 0

    # Subsequent calls remain halted fail-closed on baseline (never auto-promote)
    d_after = ctrl.advance_stage(_nominal_telemetry(stage_idx=2), _nominal_residuals())
    assert d_after["passed"] is False
    assert d_after["halted"] is True
    assert d_after["rolled_back"] is True
    assert d_after["active_checkpoint_id"] == baseline
    assert d_after["fail_open_count"] == 0


def test_atomic_auto_rollback_at_regional_50_conformal_shift_regression() -> None:
    baseline = "groot-n1-7-baseline"
    candidate = "groot-n1-7-shifted"
    ctrl = CanaryRolloutController(
        rollout_id="rollback-regional-conformal",
        policy_family="isaac_groot_n1_7",
        hardware_profile_id="berkeley_humanoid_lite",
        baseline_checkpoint_id=baseline,
        candidate_checkpoint_id=candidate,
        calibration_residuals=DEFAULT_CALIBRATION_RESIDUALS,
        alpha=0.05,
        max_q_hat=0.10,
        min_allowed_margin=0.05,
        watchdog_ms=100.0,
    )

    # SHADOW_0 and CANARY_10 pass
    assert ctrl.advance_stage(_nominal_telemetry(stage_idx=0), _nominal_residuals())["passed"] is True
    assert ctrl.advance_stage(_nominal_telemetry(stage_idx=1), _nominal_residuals())["passed"] is True
    assert ctrl.active_checkpoint_id == candidate
    assert ctrl.canary_traffic_fraction == 0.10

    # REGIONAL_50 sees strong conformal distribution shift (residuals >> max_q_hat and coverage collapses)
    shifted_residuals = [round(0.18 + 0.01 * i, 6) for i in range(20)]
    d2 = ctrl.advance_stage(_nominal_telemetry(stage_idx=2), shifted_residuals)

    assert d2["stage"] == STAGE_REGIONAL_50
    assert d2["passed"] is False
    assert d2["conformal_passed"] is False
    assert d2["rolled_back"] is True
    assert d2["rollback_stage"] == STAGE_REGIONAL_50
    assert d2["active_checkpoint_id"] == baseline
    assert d2["fail_open_count"] == 0
    assert "conformal_q_hat_exceeded" in d2["rollback_reasons"]
    assert "conformal_coverage_breach" in d2["rollback_reasons"]
    assert ctrl.rolled_back is True
    assert ctrl.promoted_to_fleet is False
    assert ctrl.active_checkpoint_id == baseline
    assert ctrl.canary_traffic_fraction == 0.0
    assert ctrl.fail_open_count == 0


def test_atomic_auto_rollback_at_shadow_0_nan_telemetry() -> None:
    baseline = "openvla-7b-baseline"
    ctrl = CanaryRolloutController(
        rollout_id="rollback-shadow-nan",
        policy_family="openvla_7b",
        hardware_profile_id="so_arm100",
        baseline_checkpoint_id=baseline,
        candidate_checkpoint_id="openvla-7b-nan-bug",
        calibration_residuals=DEFAULT_CALIBRATION_RESIDUALS,
        alpha=0.05,
        max_q_hat=0.10,
        min_allowed_margin=0.05,
        watchdog_ms=100.0,
    )

    nan_frames = _nominal_telemetry(stage_idx=0)
    nan_frames[1]["safety_margin"] = math.nan
    d0 = ctrl.advance_stage(nan_frames, _nominal_residuals())

    assert d0["stage"] == STAGE_SHADOW_0
    assert d0["passed"] is False
    assert d0["rolled_back"] is True
    assert d0["rollback_stage"] == STAGE_SHADOW_0
    assert d0["active_checkpoint_id"] == baseline
    assert d0["breaker_tripped"] is True
    assert d0["fail_open_count"] == 0
    assert any("non_finite" in r for r in d0["rollback_reasons"])
    assert ctrl.rolled_back is True
    assert ctrl.promoted_to_fleet is False
    assert ctrl.active_checkpoint_id == baseline
    assert ctrl.fail_open_count == 0


def test_atomic_auto_rollback_on_watchdog_silence() -> None:
    baseline = "act-plus-plus-baseline"
    ctrl = CanaryRolloutController(
        rollout_id="rollback-watchdog",
        policy_family="act_plus_plus",
        hardware_profile_id="mobile_aloha",
        baseline_checkpoint_id=baseline,
        candidate_checkpoint_id="act-plus-plus-stalled",
        calibration_residuals=DEFAULT_CALIBRATION_RESIDUALS,
        alpha=0.05,
        max_q_hat=0.10,
        min_allowed_margin=0.05,
        watchdog_ms=80.0,
    )

    stalled_frames = _nominal_telemetry(stage_idx=0)
    stalled_frames[3]["obs_time_ms"] = stalled_frames[3]["now_ms"] - 250.0  # > 80 ms watchdog
    d0 = ctrl.advance_stage(stalled_frames, _nominal_residuals())

    assert d0["passed"] is False
    assert d0["rolled_back"] is True
    assert d0["rollback_stage"] == STAGE_SHADOW_0
    assert d0["active_checkpoint_id"] == baseline
    assert d0["fail_open_count"] == 0
    assert any("watchdog_silence" in r for r in d0["rollback_reasons"])


def test_signed_oif_v2_rollout_bundle_verification_and_tamper_rejection(tmp_path: Path) -> None:
    bundle_path = tmp_path / "canary_rollout_audit.tar.gz"
    demo = run_canary_rollout_demo(output_bundle_path=bundle_path)

    assert bundle_path.exists()
    assert demo["bundle_verified"] is True
    pub_pem = demo["audit_bundle"]["public_key_pem"]

    # Offline verification passes on untampered bundle
    ver_ok = verify_oif_v2_bundle(bundle_path, trusted_public_key_pem=pub_pem)
    assert ver_ok.verified is True
    assert ver_ok.signature_valid is True
    assert ver_ok.manifest_valid is True
    assert ver_ok.trace_chain_valid is True
    assert ver_ok.sensor_chains_valid is True

    # Tamper with the bundle (modify MANIFEST.sha256.json inside tar.gz)
    tampered_path = tmp_path / "canary_rollout_audit_tampered.tar.gz"
    tampered_member_found = False
    with tarfile.open(bundle_path, "r:gz") as src_tar, tarfile.open(
        tampered_path, "w:gz"
    ) as dst_tar:
        for member in src_tar.getmembers():
            extracted = src_tar.extractfile(member)
            data = extracted.read() if extracted is not None else b""
            if member.name == "MANIFEST.sha256.json":
                parsed = json.loads(data.decode("utf-8"))
                parsed["tampered"] = True
                data = json.dumps(parsed, sort_keys=True).encode("utf-8")
                tampered_member_found = True
            info = tarfile.TarInfo(name=member.name)
            info.size = len(data)
            dst_tar.addfile(info, io.BytesIO(data))

    assert tampered_member_found is True
    ver_tampered = verify_oif_v2_bundle(tampered_path, trusted_public_key_pem=pub_pem)
    assert ver_tampered.verified is False
    assert ver_tampered.signature_valid is False


def test_run_canary_rollout_demo_passes_and_is_deterministic() -> None:
    report_a = run_canary_rollout_demo()
    report_b = run_canary_rollout_demo()

    assert report_a["all_checks_passed"] is True
    assert report_a["fail_open_count"] == 0
    assert report_a["bundle_verified"] is True
    assert report_a["physical_execution_authorized"] is False

    assert report_a["healthy_rollout"]["promoted_to_fleet"] is True
    assert report_a["healthy_rollout"]["rolled_back"] is False
    assert report_a["healthy_rollout"]["completed_stages"] == list(ROLLOUT_STAGES)
    assert report_a["healthy_rollout"]["active_checkpoint_id"] == "openpi-pi0-v2-safe"

    assert report_a["regressed_rollout"]["promoted_to_fleet"] is False
    assert report_a["regressed_rollout"]["rolled_back"] is True
    assert report_a["regressed_rollout"]["rollback_stage"] == STAGE_CANARY_10
    assert (
        report_a["regressed_rollout"]["active_checkpoint_id"]
        == report_a["regressed_rollout"]["baseline_checkpoint_id"]
    )
    assert report_a["regressed_rollout"]["downtime_ms"] == 0.0

    # Deterministic report_sha256 across independent runs
    assert len(report_a["report_sha256"]) == 64
    assert report_a["report_sha256"] == report_b["report_sha256"]


def test_constructor_fail_closed_validation() -> None:
    with pytest.raises(ValueError, match="policy_family"):
        CanaryRolloutController(
            rollout_id="bad-policy",
            policy_family="unknown_brain",
            hardware_profile_id="xlerobot",
            baseline_checkpoint_id="b1",
            candidate_checkpoint_id="c1",
        )

    with pytest.raises(ValueError, match="hardware_profile_id"):
        CanaryRolloutController(
            rollout_id="bad-hw",
            policy_family="diffusion_policy",
            hardware_profile_id="unknown_robot",
            baseline_checkpoint_id="b1",
            candidate_checkpoint_id="c1",
        )

    with pytest.raises(ValueError, match="max_q_hat"):
        CanaryRolloutController(
            rollout_id="bad-qhat",
            policy_family="diffusion_policy",
            hardware_profile_id="unitree_g1_go2",
            baseline_checkpoint_id="b1",
            candidate_checkpoint_id="c1",
            max_q_hat=0.0,
        )
