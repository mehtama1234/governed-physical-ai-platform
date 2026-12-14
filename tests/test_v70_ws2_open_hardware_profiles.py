"""Tests for GPAI v70.0.0 WS2: Open-Hardware Envelope Registry & UMI Handheld-Gripper Ingestor."""

from __future__ import annotations

from pathlib import Path
import pytest

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.release.oif_v2_ingest import verify_oif_v2_bundle
from gpai.robotics.open_hardware_profiles import (
    OPEN_HARDWARE_REGISTRY,
    OpenHardwareProfile,
    UMIGripperFrame,
    build_synthetic_umi_demo_frames,
    compute_envelope_sha256,
    ingest_umi_demo_to_oif_v2,
    plan_governed_robot_stack,
    run_open_hardware_registry_demo,
    validate_open_hardware_profile,
)

EXPECTED_PROFILES = (
    "so_arm100",
    "xlerobot",
    "mobile_aloha",
    "berkeley_humanoid_lite",
    "unitree_g1_go2",
)


def test_all_five_open_hardware_profiles_registered_and_deterministic() -> None:
    assert len(OPEN_HARDWARE_REGISTRY) == 5
    for pid in EXPECTED_PROFILES:
        assert pid in OPEN_HARDWARE_REGISTRY
        profile = OPEN_HARDWARE_REGISTRY[pid]
        assert isinstance(profile, OpenHardwareProfile)
        assert profile.profile_id == pid
        assert profile.approx_bom_usd > 0.0
        assert profile.dof > 0
        assert profile.mass_kg > 0.0
        assert len(profile.recommended_simulators) >= 1
        assert len(profile.recommended_brains) >= 1
        assert isinstance(profile.envelope_params, dict) and len(profile.envelope_params) >= 1
        assert profile.physical_execution_authorized is False
        assert len(profile.envelope_sha256) == 64

        recomputed = compute_envelope_sha256(
            profile_id=profile.profile_id,
            primary_shield_embodiment=profile.primary_shield_embodiment,
            secondary_shield_embodiments=profile.secondary_shield_embodiments,
            dof=profile.dof,
            mass_kg=profile.mass_kg,
            envelope_params=profile.envelope_params,
        )
        assert profile.envelope_sha256 == recomputed


@pytest.mark.parametrize("profile_id", EXPECTED_PROFILES)
def test_open_hardware_profile_executes_against_mapped_shields(profile_id: str) -> None:
    res = validate_open_hardware_profile(profile_id)
    assert res["verified"] is True
    assert res["digest_valid"] is True
    assert res["physical_execution_authorized"] is False
    assert len(res["shield_checks"]) >= 1
    for chk in res["shield_checks"]:
        assert chk["verified"] is True
        assert chk["nominal_accepted"] is True
        assert chk["unsafe_intervened"] is True
        assert chk["estop_fail_closed"] is True

    if profile_id in ("xlerobot", "mobile_aloha"):
        assert set(res["shield_embodiments"]) == {"bicycle_2d", "arm_6dof"}
    elif profile_id == "so_arm100":
        assert res["shield_embodiments"] == ["arm_6dof"]
    else:
        assert res["shield_embodiments"] == ["humanoid_zmp"]


def test_plan_governed_robot_stack_budget_and_domain_selection() -> None:
    plan_300 = plan_governed_robot_stack(budget_usd=300.0, task_domain="manipulation")
    assert plan_300["selected_profile_id"] == "so_arm100"
    assert plan_300["primary_shield_embodiment"] == "arm_6dof"
    assert plan_300["physical_execution_authorized"] is False
    assert len(plan_300["plan_sha256"]) == 64

    plan_700 = plan_governed_robot_stack(budget_usd=700.0, task_domain="manipulation")
    assert plan_700["selected_profile_id"] == "xlerobot"
    assert set(plan_700["shield_embodiments"]) == {"bicycle_2d", "arm_6dof"}
    assert plan_700["physical_execution_authorized"] is False

    # Determinism check
    assert plan_700["plan_sha256"] == plan_governed_robot_stack(budget_usd=700.0, task_domain="manipulation")["plan_sha256"]

    # Locomotion domain selects humanoid/quadruped platforms
    plan_6000 = plan_governed_robot_stack(budget_usd=6000.0, task_domain="locomotion")
    assert plan_6000["selected_profile_id"] == "berkeley_humanoid_lite"
    assert plan_6000["primary_shield_embodiment"] == "humanoid_zmp"

    plan_20k = plan_governed_robot_stack(budget_usd=20000.0, task_domain="locomotion")
    assert plan_20k["selected_profile_id"] == "unitree_g1_go2"

    plan_35k = plan_governed_robot_stack(budget_usd=35000.0, task_domain="manipulation")
    assert plan_35k["selected_profile_id"] == "mobile_aloha"


@pytest.mark.parametrize(
    "bad_budget",
    [0.0, -50.0, 100.0, 229.99, float("nan"), float("inf"), float("-inf"), True],
)
def test_plan_governed_robot_stack_rejects_invalid_or_too_low_budgets(bad_budget: object) -> None:
    with pytest.raises(ValueError):
        plan_governed_robot_stack(budget_usd=bad_budget)  # type: ignore[arg-type]


def test_ingest_umi_demo_to_oif_v2_signed_and_verified(tmp_path: Path) -> None:
    frames = build_synthetic_umi_demo_frames(num_frames=10, dt_s=0.05)
    priv_key, pub_key = generate_ed25519_keypair(tmp_path / "keys")
    pub_pem = pub_key.read_text(encoding="utf-8")
    out_bundle = tmp_path / "umi_demo.oif_v2.tar.gz"

    res = ingest_umi_demo_to_oif_v2(
        frames,
        out_bundle,
        profile_id="so_arm100",
        private_key_path=priv_key,
        trusted_public_key_pem=pub_pem,
    )
    assert out_bundle.is_file()
    assert res["signed"] is True
    assert res["verified"] is True
    assert res["signature_valid"] is True
    assert res["oif_version"] == "v2"
    assert res["frame_count"] == 10
    assert res["physical_execution_authorized"] is False

    # Independent offline verification with the trusted public key
    ver = verify_oif_v2_bundle(out_bundle, trusted_public_key_pem=pub_pem)
    assert ver.verified is True
    assert ver.signature_valid is True
    assert ver.sensor_count == 1

    # Also accepts raw dict frames with x/y/z & roll/pitch/yaw
    dict_frames = [
        {"timestamp_s": 0.0, "x": 0.2, "y": 0.0, "z": 0.2, "roll": 0.0, "pitch": 0.0, "yaw": 0.0, "gripper_width_m": 0.06},
        {"timestamp_s": 0.05, "x": 0.21, "y": 0.0, "z": 0.2, "roll": 0.0, "pitch": 0.02, "yaw": 0.0, "gripper_width_m": 0.05},
    ]
    res_dict = ingest_umi_demo_to_oif_v2(dict_frames, tmp_path / "umi_dict.oif_v2.tar.gz", profile_id="xlerobot")
    assert res_dict["verified"] is True
    assert res_dict["signature_valid"] is True


def test_ingest_umi_demo_fail_closed_on_nan_non_monotonic_and_teleport(tmp_path: Path) -> None:
    # 1. NaN position
    nan_frames = [
        UMIGripperFrame(0.0, (0.2, 0.0, 0.2), (0.0, 0.0, 0.0), 0.05),
        UMIGripperFrame(0.05, (float("nan"), 0.0, 0.2), (0.0, 0.0, 0.0), 0.05),
    ]
    with pytest.raises(ValueError, match="umi_non_finite_frame"):
        ingest_umi_demo_to_oif_v2(nan_frames, tmp_path / "nan.tar.gz")

    # 2. Non-monotonic timestamps (duplicate or backwards)
    non_mono_frames = [
        UMIGripperFrame(0.10, (0.2, 0.0, 0.2), (0.0, 0.0, 0.0), 0.05),
        UMIGripperFrame(0.10, (0.21, 0.0, 0.2), (0.0, 0.0, 0.0), 0.05),
    ]
    with pytest.raises(ValueError, match="umi_non_monotonic_timestamp"):
        ingest_umi_demo_to_oif_v2(non_mono_frames, tmp_path / "nonmono.tar.gz")

    backwards_frames = [
        UMIGripperFrame(0.20, (0.2, 0.0, 0.2), (0.0, 0.0, 0.0), 0.05),
        UMIGripperFrame(0.15, (0.21, 0.0, 0.2), (0.0, 0.0, 0.0), 0.05),
    ]
    with pytest.raises(ValueError, match="umi_non_monotonic_timestamp"):
        ingest_umi_demo_to_oif_v2(backwards_frames, tmp_path / "backwards.tar.gz")

    # 3. Teleport jump (2.0 m in 50 ms)
    teleport_frames = [
        UMIGripperFrame(0.0, (0.2, 0.0, 0.2), (0.0, 0.0, 0.0), 0.05),
        UMIGripperFrame(0.05, (2.2, 0.0, 0.2), (0.0, 0.0, 0.0), 0.05),
    ]
    with pytest.raises(ValueError, match="umi_teleport_jump_detected"):
        ingest_umi_demo_to_oif_v2(teleport_frames, tmp_path / "teleport.tar.gz")

    # 4. Out-of-bounds gripper width
    bad_gripper_frames = [
        UMIGripperFrame(0.0, (0.2, 0.0, 0.2), (0.0, 0.0, 0.0), -0.01),
        UMIGripperFrame(0.05, (0.21, 0.0, 0.2), (0.0, 0.0, 0.0), 0.05),
    ]
    with pytest.raises(ValueError, match="umi_gripper_width_out_of_bounds"):
        ingest_umi_demo_to_oif_v2(bad_gripper_frames, tmp_path / "gripper.tar.gz")

    # 5. Insufficient frames
    with pytest.raises(ValueError, match="umi_demo_insufficient_frames"):
        ingest_umi_demo_to_oif_v2([UMIGripperFrame(0.0, (0.2, 0.0, 0.2), (0.0, 0.0, 0.0), 0.05)], tmp_path / "one.tar.gz")


def test_run_open_hardware_registry_demo_end_to_end(tmp_path: Path) -> None:
    out_bundle = tmp_path / "demo_umi.oif_v2.tar.gz"
    report = run_open_hardware_registry_demo(output_bundle_path=out_bundle)

    assert report["profile_count"] == 5
    assert report["all_profiles_verified"] is True
    assert report["umi_bundle_verified"] is True
    assert report["physical_execution_authorized"] is False
    assert report["under_700_plan"]["selected_profile_id"] == "xlerobot"
    assert len(report["report_sha256"]) == 64
    assert out_bundle.is_file()

    # Default temporary bundle mode also succeeds and yields identical report_sha256
    report_default = run_open_hardware_registry_demo()
    assert report_default["all_profiles_verified"] is True
    assert report_default["umi_bundle_verified"] is True
    assert report_default["physical_execution_authorized"] is False
    assert report_default["report_sha256"] == report["report_sha256"]
