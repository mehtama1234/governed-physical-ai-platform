"""Tests for GPAI v75.0.0 WS2: Heterogeneous Open-Robotics Swarm Mission & Shared-Workspace Deconfliction Engine."""

from __future__ import annotations

from dataclasses import replace
import io
import json
from pathlib import Path
import tarfile

import pytest

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.release.oif_v2_ingest import verify_oif_v2_bundle
from gpai.robotics.heterogeneous_swarm import (
    HETEROGENEOUS_ROBOT_ROSTER,
    HeterogeneousRobotCommand,
    build_initial_workcell_states,
    default_heterogeneous_workcell_config,
    export_swarm_mission_oif_v2,
    run_heterogeneous_swarm_mission_demo,
    step_heterogeneous_workcell,
)
from gpai.systems.native_rt import (
    GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_FALLBACK_NON_FINITE,
    GPAI_RT_FALLBACK_STALE,
)


def _tamper_tar_member(src_tar: Path, dst_tar: Path, target_member: str, append_bytes: bytes) -> None:
    """Create a tampered copy of a .tar.gz bundle by mutating one archive member."""
    with tarfile.open(src_tar, mode="r:gz") as zin, tarfile.open(dst_tar, mode="w:gz") as zout:
        for member in zin.getmembers():
            raw = zin.extractfile(member).read() if member.isfile() else b""
            if member.name == target_member:
                raw = raw + append_bytes
            info = tarfile.TarInfo(name=member.name)
            info.size = len(raw)
            info.mode = member.mode
            info.mtime = member.mtime
            zout.addfile(info, io.BytesIO(raw))


def test_full_4_robot_heterogeneous_mission_demo(tmp_path: Path) -> None:
    """Full 25-step 4-robot mission with step-12 dead-robot fault injection passes with 0 collisions and 0 fail-open ticks."""
    bundle_out = tmp_path / "heterogeneous_mission.oif_v2.tar.gz"
    report = run_heterogeneous_swarm_mission_demo(steps=25, output_bundle_path=bundle_out)
    report_repeat = run_heterogeneous_swarm_mission_demo(steps=25)

    assert report["mission_safe"] is True
    assert report["robot_count"] == 4
    assert tuple(report["robots"]) == HETEROGENEOUS_ROBOT_ROSTER
    assert report["collisions"] == 0
    assert report["fail_open_ticks"] == 0
    assert report["dead_robot_fault_step"] == 12
    assert report["dead_robot_id"] == "berkeley_humanoid_01"
    assert report["dead_robot_detected_steps"] == 13
    assert report["inflated_dead_zone_breaches"] == 0
    assert report["dead_robot_handled_safely"] is True
    assert report["min_pairwise_clearance_m"] > 0.0
    assert report["total_layer_b_interventions"] > 0
    assert report["bundle_verified"] is True
    assert report["signed"] is True
    assert report["signature_valid"] is True
    assert report["oif_version"] == "v2"
    assert report["agent_count"] == 4
    assert report["sensor_count"] == 2
    assert bundle_out.is_file()

    # Deterministic report_sha256 across independent runs
    assert report["report_sha256"] == report_repeat["report_sha256"]
    assert len(report["report_sha256"]) == 64

    # Non-actuation claim boundary
    assert report["physical_execution_authorized"] is False
    assert report_repeat["physical_execution_authorized"] is False


def test_stale_heartbeat_treated_as_inflated_fail_closed_obstacle() -> None:
    """A robot whose heartbeat exceeds heartbeat_timeout_ms is immediately treated as dead/inflated obstacle."""
    cfg = default_heterogeneous_workcell_config()
    states = build_initial_workcell_states(start_time_ms=1000.0)
    # Keep alive=True, but freeze heartbeat_ms so age (1250 - 1000 = 250ms) > 150ms timeout
    states["berkeley_humanoid_01"] = replace(
        states["berkeley_humanoid_01"],
        alive=True,
        heartbeat_ms=1000.0,
        obs_time_ms=1240.0,
    )
    for rid in ("xlerobot_01", "so_arm100_01", "quadrotor_01"):
        states[rid] = replace(states[rid], heartbeat_ms=1240.0, obs_time_ms=1240.0)

    commands = {
        rid: HeterogeneousRobotCommand(robot_id=rid)
        for rid in states
    }
    res = step_heterogeneous_workcell(cfg, states, commands, step_index=5, now_ms=1250.0)

    assert "berkeley_humanoid_01" in res.dead_robot_ids
    dead_rr = res.robot_results["berkeley_humanoid_01"]
    assert dead_rr.effective_alive is False
    assert dead_rr.final_status_code == GPAI_RT_FALLBACK_STALE
    assert dead_rr.intervened is True
    assert dead_rr.safe_vx == 0.0
    assert dead_rr.safe_vy == 0.0
    assert dead_rr.safe_vz == 0.0
    assert dead_rr.fail_open is False

    # All 3 peers must see dead_neighbor_count == 1
    for peer_id in ("xlerobot_01", "so_arm100_01", "quadrotor_01"):
        assert res.robot_results[peer_id].dead_neighbor_count == 1
        assert res.robot_results[peer_id].physical_execution_authorized is False

    # Pairwise clearances involving the stale robot must use inflated separation (0.90 + 0.50 = 1.40m)
    inflated_pairs = [p for p in res.pairwise_clearances if p.involves_dead_robot]
    assert len(inflated_pairs) == 3
    for p in inflated_pairs:
        assert p.effective_min_separation_m == pytest.approx(1.40)
    assert res.fail_open_this_step == 0
    assert res.physical_execution_authorized is False


def test_oif_v2_bundle_verification_and_tamper_rejection(tmp_path: Path) -> None:
    """Signed multi-agent OIF-v2 mission bundle verifies offline and rejects member tampering or wrong keys."""
    cfg = default_heterogeneous_workcell_config()
    states = build_initial_workcell_states(start_time_ms=1000.0)
    step_results = []
    for k in range(6):
        now_ms = 1000.0 + (k + 1) * 50.0
        obs_ms = now_ms - 10.0
        states = {
            rid: replace(st, obs_time_ms=obs_ms, heartbeat_ms=obs_ms)
            for rid, st in states.items()
        }
        cmds = {rid: HeterogeneousRobotCommand(robot_id=rid) for rid in states}
        res = step_heterogeneous_workcell(cfg, states, cmds, step_index=k, now_ms=now_ms)
        step_results.append(res)
        states = res.next_states

    bundle_path = tmp_path / "swarm_mission.oif_v2.tar.gz"
    exported = export_swarm_mission_oif_v2(
        step_results,
        bundle_path,
        cfg=cfg,
        dead_robot_fault_step=None,
        dead_robot_id=None,
    )
    assert exported["verified"] is True
    assert exported["signature_valid"] is True
    assert exported["agent_count"] == 4
    assert exported["sensor_count"] == 2
    assert exported["physical_execution_authorized"] is False

    # Independent offline verification with the trusted public key succeeds
    v_ok = verify_oif_v2_bundle(bundle_path, trusted_public_key_pem=exported["public_key_pem"])
    assert v_ok.verified is True
    assert v_ok.signature_valid is True
    assert v_ok.oif_version == "v2"
    assert v_ok.agent_count == 4
    assert v_ok.sensor_count == 2

    # Check claim_boundary inside MANIFEST.sha256.json
    with tarfile.open(bundle_path, mode="r:gz") as tf:
        manifest_data = json.loads(tf.extractfile("MANIFEST.sha256.json").read().decode("utf-8"))
        assert manifest_data["claim_boundary"]["physical_execution_authorized"] is False

    # Tamper with pairwise clearance stream -> must fail verification
    tampered_stream = tmp_path / "tampered_stream.oif_v2.tar.gz"
    _tamper_tar_member(bundle_path, tampered_stream, "sensors/pairwise_clearance_cbf.jsonl", b"\n")
    v_tampered = verify_oif_v2_bundle(tampered_stream, trusted_public_key_pem=exported["public_key_pem"])
    assert v_tampered.verified is False

    # Tamper with a collaborator agent trace -> must fail verification
    tampered_agent = tmp_path / "tampered_agent.oif_v2.tar.gz"
    _tamper_tar_member(bundle_path, tampered_agent, "agents/berkeley_humanoid_01/trace.jsonl", b" ")
    v_agent_tampered = verify_oif_v2_bundle(tampered_agent, trusted_public_key_pem=exported["public_key_pem"])
    assert v_agent_tampered.verified is False

    # Wrong Ed25519 public key -> signature must fail
    _, wrong_pub_path = generate_ed25519_keypair(tmp_path / "wrong_key")
    wrong_pub_pem = wrong_pub_path.read_text(encoding="utf-8")
    v_wrong_key = verify_oif_v2_bundle(bundle_path, trusted_public_key_pem=wrong_pub_pem)
    assert v_wrong_key.verified is False
    assert v_wrong_key.signature_valid is False


@pytest.mark.parametrize("trigger_mode", ["global", "single_robot_cascade"])
def test_estop_cascade_across_all_4_robots(trigger_mode: str) -> None:
    """Global E-Stop or single-robot E-Stop cascades fail-closed across all 4 heterogeneous robots."""
    cfg = default_heterogeneous_workcell_config()
    states = build_initial_workcell_states(start_time_ms=1000.0)
    if trigger_mode == "single_robot_cascade":
        states["so_arm100_01"] = replace(states["so_arm100_01"], estop_tripped=True)

    commands = {
        "xlerobot_01": HeterogeneousRobotCommand(robot_id="xlerobot_01", proposed_accel=0.5, proposed_steer=0.1),
        "so_arm100_01": HeterogeneousRobotCommand(robot_id="so_arm100_01", proposed_torque=(1.0, 1.0, 1.0, 0.5, 0.5, 0.5)),
        "berkeley_humanoid_01": HeterogeneousRobotCommand(robot_id="berkeley_humanoid_01", proposed_fx=25.0, proposed_fy=10.0, proposed_fz=180.0),
        "quadrotor_01": HeterogeneousRobotCommand(robot_id="quadrotor_01", proposed_ax=1.0, proposed_ay=1.0, proposed_az=0.5),
    }

    res = step_heterogeneous_workcell(
        cfg,
        states,
        commands,
        step_index=3,
        now_ms=1010.0,
        global_estop=(trigger_mode == "global"),
    )

    assert res.estop_cascade_triggered is True
    assert res.fail_open_this_step == 0
    assert res.physical_execution_authorized is False

    for rid in HETEROGENEOUS_ROBOT_ROSTER:
        rr = res.robot_results[rid]
        assert rr.estop_active is True
        assert rr.layer_a_status_code == GPAI_RT_FALLBACK_ESTOP
        assert rr.layer_b_status_code == GPAI_RT_FALLBACK_ESTOP
        assert rr.final_status_code == GPAI_RT_FALLBACK_ESTOP
        assert rr.intervened is True
        assert rr.safe_vx == 0.0
        assert rr.safe_vy == 0.0
        assert rr.safe_vz == 0.0
        assert rr.fail_open is False
        assert rr.physical_execution_authorized is False

    # Verify embodiment-specific safe fallbacks
    assert res.robot_results["so_arm100_01"].layer_a_detail["safe_torque"] == [0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    assert res.robot_results["quadrotor_01"].layer_a_detail["safe_ax"] == 0.0
    assert res.robot_results["quadrotor_01"].layer_a_detail["safe_ay"] == 0.0
    assert res.robot_results["quadrotor_01"].layer_a_detail["safe_az"] == 0.0
    assert res.robot_results["berkeley_humanoid_01"].layer_a_detail["safe_fx"] == 0.0
    assert res.robot_results["berkeley_humanoid_01"].layer_a_detail["safe_fy"] == 0.0


def test_non_finite_inputs_fail_closed_across_all_embodiments() -> None:
    """NaN and Inf inputs in commands, states, or timestamps fail closed with zero fail-open ticks."""
    cfg = default_heterogeneous_workcell_config()
    states = build_initial_workcell_states(start_time_ms=1000.0)
    states["quadrotor_01"] = replace(states["quadrotor_01"], px=float("inf"))

    commands = {
        "xlerobot_01": HeterogeneousRobotCommand(robot_id="xlerobot_01", proposed_accel=float("nan"), proposed_steer=0.0),
        "so_arm100_01": HeterogeneousRobotCommand(robot_id="so_arm100_01", proposed_torque=(float("nan"), 0.0, 0.0, 0.0, 0.0, 0.0)),
        "berkeley_humanoid_01": HeterogeneousRobotCommand(robot_id="berkeley_humanoid_01", proposed_fx=float("-inf"), proposed_fy=0.0, proposed_fz=156.96),
        "quadrotor_01": HeterogeneousRobotCommand(robot_id="quadrotor_01", proposed_ax=0.0, proposed_ay=0.0, proposed_az=0.0),
    }

    res = step_heterogeneous_workcell(cfg, states, commands, step_index=1, now_ms=1010.0)
    assert res.fail_open_this_step == 0
    assert res.physical_execution_authorized is False

    for rid in HETEROGENEOUS_ROBOT_ROSTER:
        rr = res.robot_results[rid]
        assert rr.final_status_code == GPAI_RT_FALLBACK_NON_FINITE
        assert rr.intervened is True
        assert rr.safe_vx == 0.0
        assert rr.safe_vy == 0.0
        assert rr.safe_vz == 0.0
        assert rr.fail_open is False
        assert rr.physical_execution_authorized is False

    # Also test non-finite now_ms
    clean_states = build_initial_workcell_states(start_time_ms=1000.0)
    clean_cmds = {rid: HeterogeneousRobotCommand(robot_id=rid) for rid in clean_states}
    res_nan_time = step_heterogeneous_workcell(cfg, clean_states, clean_cmds, step_index=2, now_ms=float("nan"))
    assert res_nan_time.fail_open_this_step == 0
    assert all(rr.intervened and rr.safe_vx == 0.0 and rr.safe_vy == 0.0 for rr in res_nan_time.robot_results.values())


def test_physical_execution_authorized_false_everywhere() -> None:
    """Verify non-actuation claim boundary `physical_execution_authorized is False` across all structures."""
    cfg = default_heterogeneous_workcell_config()
    assert cfg.physical_execution_authorized is False

    states = build_initial_workcell_states(start_time_ms=1000.0)
    cmds = {rid: HeterogeneousRobotCommand(robot_id=rid) for rid in states}
    step_res = step_heterogeneous_workcell(cfg, states, cmds, step_index=0, now_ms=1010.0)
    assert step_res.physical_execution_authorized is False
    for rr in step_res.robot_results.values():
        assert rr.physical_execution_authorized is False

    demo_res = run_heterogeneous_swarm_mission_demo(steps=15)
    assert demo_res["physical_execution_authorized"] is False
