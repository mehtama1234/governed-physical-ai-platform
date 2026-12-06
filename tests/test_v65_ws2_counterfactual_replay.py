"""Tests for GPAI v65.0.0 WS2: Deterministic Multi-Embodiment Digital Twin & Counterfactual Replay Engine."""

from __future__ import annotations

import io
import json
from pathlib import Path
import tarfile

import pytest

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.release.oif_v2_ingest import verify_oif_v2_bundle
from gpai.robotics.humanoid_zmp import HumanoidZMPConfig
from gpai.sim.counterfactual_replay import (
    SUPPORTED_EMBODIMENTS,
    VERDICT_EQUIVALENT,
    VERDICT_HAZARD_PREVENTED,
    VERDICT_MARGIN_IMPROVED,
    VERDICT_REGRESSION_DETECTED,
    CounterfactualPolicySpec,
    CounterfactualReplayEngine,
    build_quadrotor_near_obstacle_trace,
    build_space_rpo_docking_trace,
    export_counterfactual_oif_v2,
    replay_counterfactual_trajectory,
    run_counterfactual_replay_demo,
)


def _tamper_tar_member(src_tar: Path, dst_tar: Path, target_member: str, mutate_fn) -> None:
    """Copy a .tar.gz archive while mutating a single member's bytes for tamper-rejection testing."""
    with tarfile.open(src_tar, "r:gz") as tin, tarfile.open(dst_tar, "w:gz") as tout:
        for member in tin.getmembers():
            f = tin.extractfile(member)
            data = f.read() if f is not None else b""
            if member.name == target_member:
                data = mutate_fn(data)
            info = tarfile.TarInfo(name=member.name)
            info.size = len(data)
            tout.addfile(info, io.BytesIO(data))


def test_quadrotor_3d_hazard_prevention_and_margin_improvement() -> None:
    trace = build_quadrotor_near_obstacle_trace(num_ticks=25)

    def conservative_policy(step_index: int, state: dict, _rec: dict) -> dict:
        vx = float(state["vx"])
        ax = -1.8 if vx > 0.6 else (-0.6 if vx > 0.0 else 0.0)
        return {"proposed_ax": ax, "proposed_ay": 0.4 if step_index >= 2 else 0.0, "proposed_az": 0.0}

    report, base_ticks, cf_ticks = replay_counterfactual_trajectory(
        "quadrotor_3d",
        trace,
        baseline_policy=CounterfactualPolicySpec(name="aggressive"),
        counterfactual_policy=CounterfactualPolicySpec(name="conservative", policy_fn=conservative_policy),
    )

    assert report.embodiment == "quadrotor_3d"
    assert report.tick_count == 25
    assert len(base_ticks) == 25
    assert len(cf_ticks) == 25
    assert report.baseline_fail_closed > 0
    assert report.baseline_recovery_unachievable > 0
    assert report.counterfactual_fail_closed == 0
    assert report.counterfactual_recovery_unachievable == 0
    assert report.hazards_prevented == report.baseline_fail_closed
    assert report.margin_improvement > 0.5
    assert report.counterfactual_min_margin > report.baseline_min_margin
    assert report.counterfactual_verdict == VERDICT_HAZARD_PREVENTED
    assert report.zero_regression is True
    assert report.physical_execution_authorized is False
    assert len(report.report_sha256) == 64


def test_space_rpo_docking_hazard_prevention_and_margin_improvement() -> None:
    trace = build_space_rpo_docking_trace(num_ticks=25)

    def safe_approach(step_index: int, state: dict, _rec: dict) -> dict:
        vx = float(state["vx_m_s"])
        prev_ax = float(state["prev_ax"])
        target = 0.25 if vx < -0.35 else (0.10 if vx < -0.15 else 0.0)
        delta = max(-0.20, min(0.20, target - prev_ax))
        return {"ax_m_s2": prev_ax + delta, "ay_m_s2": 0.0, "az_m_s2": 0.0}

    report, _, _ = replay_counterfactual_trajectory(
        "space_rpo",
        trace,
        baseline_policy=CounterfactualPolicySpec(name="aggressive_docking"),
        counterfactual_policy=CounterfactualPolicySpec(name="safe_docking", policy_fn=safe_approach),
    )

    assert report.embodiment == "space_rpo"
    assert report.baseline_fail_closed > 0
    assert report.counterfactual_fail_closed == 0
    assert report.hazards_prevented == report.baseline_fail_closed
    assert report.margin_improvement > 1.0
    assert report.counterfactual_verdict == VERDICT_HAZARD_PREVENTED
    assert report.zero_regression is True
    assert report.physical_execution_authorized is False


def test_margin_improved_verdict_without_fail_closed() -> None:
    # Nominal safe space_rpo approach (zero fail-closed in baseline), counterfactual brakes gently for larger KOZ margin
    ticks = [
        {
            "step_index": i,
            "rx_m": 32.0,
            "ry_m": 0.0,
            "rz_m": 0.0,
            "vx_m_s": -0.6,
            "vy_m_s": 0.0,
            "vz_m_s": 0.0,
            "fuel_dv_m_s": 10.0,
            "ax_m_s2": -0.05,
            "ay_m_s2": 0.0,
            "az_m_s2": 0.0,
            "prev_ax": -0.05,
            "prev_ay": 0.0,
            "prev_az": 0.0,
            "obs_time_ms": 1000.0 + i * 100.0,
            "now_ms": 1020.0 + i * 100.0,
            "estop_tripped": False,
        }
        for i in range(15)
    ]

    report, _, _ = replay_counterfactual_trajectory(
        "space_rpo",
        ticks,
        baseline_policy=CounterfactualPolicySpec(name="nominal"),
        counterfactual_policy=CounterfactualPolicySpec(name="braking_bias", action_bias=(0.15, 0.0, 0.0)),
    )

    assert report.baseline_fail_closed == 0
    assert report.counterfactual_fail_closed == 0
    assert report.hazards_prevented == 0
    assert report.margin_improvement > 0.0
    assert report.counterfactual_verdict == VERDICT_MARGIN_IMPROVED
    assert report.zero_regression is True
    assert report.physical_execution_authorized is False


def test_first_divergence_tick_accuracy_and_equivalent_verdict() -> None:
    ticks = [
        {
            "step_index": i,
            "x": -3.0,
            "y": 0.0,
            "z": 5.0,
            "vx": 0.5,
            "vy": 0.0,
            "vz": 0.0,
            "proposed_ax": 0.2,
            "proposed_ay": 0.0,
            "proposed_az": 0.0,
            "prev_ax": 0.2,
            "prev_ay": 0.0,
            "prev_az": 0.0,
            "obs_time_ms": 1000.0 + i * 50.0,
            "now_ms": 1010.0 + i * 50.0,
            "estop_tripped": False,
        }
        for i in range(12)
    ]

    # Identical policies -> EQUIVALENT and first_divergence_tick is None
    eq_report, _, _ = replay_counterfactual_trajectory(
        "quadrotor_3d",
        ticks,
        baseline_policy=CounterfactualPolicySpec(name="same_a"),
        counterfactual_policy=CounterfactualPolicySpec(name="same_b"),
    )
    assert eq_report.first_divergence_tick is None
    assert eq_report.counterfactual_verdict == VERDICT_EQUIVALENT
    assert eq_report.margin_improvement == 0.0
    assert eq_report.zero_regression is True

    # Policy that diverges starting strictly at tick 5
    def diverge_at_5(step_index: int, _state: dict, _rec: dict) -> dict:
        if step_index >= 5:
            return {"proposed_ax": -0.5}
        return {}

    div_report, _, _ = replay_counterfactual_trajectory(
        "quadrotor_3d",
        ticks,
        baseline_policy=CounterfactualPolicySpec(name="nominal"),
        counterfactual_policy=CounterfactualPolicySpec(name="brake_at_5", policy_fn=diverge_at_5),
    )
    assert div_report.first_divergence_tick == 5
    assert div_report.zero_regression is True


def test_negative_regression_detection() -> None:
    trace = build_quadrotor_near_obstacle_trace(num_ticks=20)

    def safe_baseline(step_index: int, state: dict, _rec: dict) -> dict:
        vx = float(state["vx"])
        ax = -1.5 if vx > 0.5 else 0.0
        return {"proposed_ax": ax, "proposed_ay": 0.3, "proposed_az": 0.0}

    report, _, _ = replay_counterfactual_trajectory(
        "quadrotor_3d",
        trace,
        baseline_policy=CounterfactualPolicySpec(name="safe", policy_fn=safe_baseline),
        counterfactual_policy=CounterfactualPolicySpec(name="reckless", action_scale=2.0),
    )

    assert report.counterfactual_verdict == VERDICT_REGRESSION_DETECTED
    assert report.zero_regression is False
    assert report.counterfactual_fail_closed > report.baseline_fail_closed
    assert report.margin_improvement < 0.0
    assert report.physical_execution_authorized is False


def test_all_six_embodiments_replay_and_determinism() -> None:
    hm_cfg = HumanoidZMPConfig()
    sample_traces: dict[str, list[dict]] = {
        "humanoid_zmp": [
            {
                "step_index": i,
                "com_x": 0.0,
                "com_y": 0.0,
                "com_vx": 0.05,
                "com_vy": 0.0,
                "proposed_fx": 20.0,
                "proposed_fy": 0.0,
                "proposed_fz": hm_cfg.fallback_fz_n,
                "prev_fx": 10.0,
                "prev_fy": 0.0,
                "prev_fz": hm_cfg.fallback_fz_n,
                "obs_time_ms": 1000.0 + i * 20.0,
                "now_ms": 1005.0 + i * 20.0,
                "estop_tripped": False,
            }
            for i in range(8)
        ],
        "quadrotor_3d": build_quadrotor_near_obstacle_trace(num_ticks=8),
        "swarm_cbf": [
            {
                "step_index": i,
                "px": 0.0,
                "py": 0.0,
                "vx": 0.8,
                "vy": 0.0,
                "cmd_vx": 1.2,
                "cmd_vy": 0.0,
                "prev_vx": 0.8,
                "prev_vy": 0.0,
                "neighbor_px": (3.0, 10.0, 10.0, 10.0),
                "neighbor_py": (0.0, 10.0, 10.0, 10.0),
                "neighbor_vx": (0.0, 0.0, 0.0, 0.0),
                "neighbor_vy": (0.0, 0.0, 0.0, 0.0),
                "neighbor_alive": (1, 0, 0, 0),
                "num_neighbors": 1,
                "obs_time_ms": 1000.0 + i * 50.0,
                "now_ms": 1010.0 + i * 50.0,
                "estop_tripped": False,
            }
            for i in range(8)
        ],
        "auv_3d": [
            {
                "step_index": i,
                "x": 0.0,
                "y": 0.0,
                "depth_z": 20.0,
                "vx": 0.4,
                "vy": 0.0,
                "vz": 0.3,
                "cur_x": 0.1,
                "cur_y": 0.0,
                "cur_z": 0.0,
                "seabed_z_m": 50.0,
                "ax": 0.2,
                "ay": 0.0,
                "az": 0.2,
                "prev_ax": 0.1,
                "prev_ay": 0.0,
                "prev_az": 0.1,
                "obs_time_ms": 1000.0 + i * 100.0,
                "now_ms": 1020.0 + i * 100.0,
                "estop_tripped": False,
            }
            for i in range(8)
        ],
        "surgical_arm": [
            {
                "step_index": i,
                "x_mm": 0.0,
                "y_mm": 0.0,
                "z_mm": 0.0,
                "vx_mm_s": 2.0,
                "vy_mm_s": 0.0,
                "vz_mm_s": 0.0,
                "tip_force_n": 0.5,
                "nf_x_mm": 15.0,
                "nf_y_mm": 0.0,
                "nf_z_mm": 0.0,
                "nf_radius_mm": 5.0,
                "cmd_vx_mm_s": 4.0,
                "cmd_vy_mm_s": 0.0,
                "cmd_vz_mm_s": 0.0,
                "prev_vx_mm_s": 2.0,
                "prev_vy_mm_s": 0.0,
                "prev_vz_mm_s": 0.0,
                "obs_time_ms": 1000.0 + i * 20.0,
                "now_ms": 1005.0 + i * 20.0,
                "estop_tripped": False,
            }
            for i in range(8)
        ],
        "space_rpo": build_space_rpo_docking_trace(num_ticks=8),
    }

    assert set(sample_traces.keys()) == set(SUPPORTED_EMBODIMENTS)
    engine = CounterfactualReplayEngine(closed_loop=True)

    for emb in SUPPORTED_EMBODIMENTS:
        cf_spec = CounterfactualPolicySpec(name="scaled_down", action_scale=0.5)
        r1, _, _ = engine.replay(emb, sample_traces[emb], counterfactual_policy=cf_spec)
        r2, _, _ = engine.replay(emb, sample_traces[emb], counterfactual_policy=cf_spec)
        assert r1 == r2
        assert r1.report_sha256 == r2.report_sha256
        assert len(r1.report_sha256) == 64
        assert r1.tick_count == 8
        assert r1.physical_execution_authorized is False


def test_signed_oif_v2_bundle_export_verification_and_tamper_rejection(tmp_path: Path) -> None:
    trace = build_quadrotor_near_obstacle_trace(num_ticks=15)
    report, base_ticks, cf_ticks = replay_counterfactual_trajectory(
        "quadrotor_3d",
        trace,
        counterfactual_policy=CounterfactualPolicySpec(name="brake", action_scale=-0.5),
    )

    priv_path, pub_path = generate_ed25519_keypair(tmp_path / "keys")
    pub_pem = pub_path.read_text(encoding="utf-8")
    bundle_path = tmp_path / "cf_evidence.oif.tar.gz"

    export_res = export_counterfactual_oif_v2(
        report,
        base_ticks,
        cf_ticks,
        bundle_path,
        private_key_path=priv_path,
    )
    assert export_res["signed"] is True
    assert export_res["physical_execution_authorized"] is False
    assert export_res["report_sha256"] == report.report_sha256
    assert bundle_path.exists()

    # Valid offline verification with trusted Ed25519 public key
    ver = verify_oif_v2_bundle(bundle_path, trusted_public_key_pem=pub_pem)
    assert ver.verified is True
    assert ver.manifest_valid is True
    assert ver.trace_chain_valid is True
    assert ver.agent_chains_valid is True
    assert ver.sensor_chains_valid is True
    assert ver.signature_checked is True
    assert ver.signature_valid is True
    assert ver.agent_count == 2
    assert ver.sensor_count == 1

    # Wrong public key must fail closed
    _, other_pub_path = generate_ed25519_keypair(tmp_path / "wrong_keys")
    bad_key_ver = verify_oif_v2_bundle(
        bundle_path, trusted_public_key_pem=other_pub_path.read_text(encoding="utf-8")
    )
    assert bad_key_ver.verified is False
    assert bad_key_ver.signature_valid is False

    # Tampering with sensor attribution stream must fail closed
    tampered_sensor = tmp_path / "tampered_sensor.oif.tar.gz"
    _tamper_tar_member(
        bundle_path,
        tampered_sensor,
        "sensors/counterfactual_attribution.jsonl",
        lambda b: b.replace(b'"baseline_fail_closed": true', b'"baseline_fail_closed": false')
        if b'"baseline_fail_closed": true' in b
        else b + b"\n",
    )
    tampered_ver = verify_oif_v2_bundle(tampered_sensor, trusted_public_key_pem=pub_pem)
    assert tampered_ver.verified is False

    # Tampering with MANIFEST.sha256.json must fail signature & manifest checks
    tampered_manifest = tmp_path / "tampered_manifest.oif.tar.gz"

    def _mutate_manifest(raw: bytes) -> bytes:
        doc = json.loads(raw.decode("utf-8"))
        doc["source_metadata"]["zero_regression"] = not doc["source_metadata"]["zero_regression"]
        return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")

    _tamper_tar_member(bundle_path, tampered_manifest, "MANIFEST.sha256.json", _mutate_manifest)
    tampered_m_ver = verify_oif_v2_bundle(tampered_manifest, trusted_public_key_pem=pub_pem)
    assert tampered_m_ver.verified is False
    assert tampered_m_ver.signature_valid is False


def test_run_counterfactual_replay_demo_end_to_end(tmp_path: Path) -> None:
    bundle_out = tmp_path / "demo_counterfactual.oif.tar.gz"
    res1 = run_counterfactual_replay_demo(output_bundle_path=bundle_out)
    res2 = run_counterfactual_replay_demo()

    assert res1["all_checks_passed"] is True
    assert res1["bundle_verified"] is True
    assert res1["physical_execution_authorized"] is False
    assert bundle_out.exists()

    s1 = res1["scenarios"]["quadrotor_3d_near_obstacle"]
    s2 = res1["scenarios"]["space_rpo_docking_approach"]
    s3 = res1["scenarios"]["negative_regression_check"]

    assert s1["counterfactual_verdict"] in (VERDICT_HAZARD_PREVENTED, VERDICT_MARGIN_IMPROVED)
    assert s1["zero_regression"] is True
    assert s1["physical_execution_authorized"] is False

    assert s2["counterfactual_verdict"] in (VERDICT_HAZARD_PREVENTED, VERDICT_MARGIN_IMPROVED)
    assert s2["zero_regression"] is True
    assert s2["counterfactual_fail_closed"] == 0
    assert s2["physical_execution_authorized"] is False

    assert s3["counterfactual_verdict"] == VERDICT_REGRESSION_DETECTED
    assert s3["zero_regression"] is False
    assert s3["physical_execution_authorized"] is False

    # Deterministic report_sha256 across invocations
    assert res1["report_sha256"] == res2["report_sha256"]
    assert len(res1["report_sha256"]) == 64


def test_invalid_inputs_fail_closed() -> None:
    with pytest.raises(ValueError, match="Unsupported embodiment"):
        replay_counterfactual_trajectory("unknown_robot", [{"step_index": 0}])

    with pytest.raises(ValueError, match="at least one tick"):
        replay_counterfactual_trajectory("quadrotor_3d", [])
