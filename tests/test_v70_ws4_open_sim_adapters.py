"""Tests for GPAI v70.0.0 WS4: Unified Open-Simulator Pre-Hardware Promotion Bridge."""

from __future__ import annotations

import math
from pathlib import Path

from gpai.release.oif_v2_ingest import verify_oif_v2_bundle
from gpai.sim.open_sim_adapters import (
    SHIELD_ARM_6DOF,
    SHIELD_HUMANOID_ZMP,
    SHIELD_QUADROTOR_3D,
    SHIELD_SPACE_RPO,
    SIM_GENESIS,
    SIM_ISAAC_LAB,
    SIM_MUJOCO_MENAGERIE,
    SimPreHardwareGateReport,
    SimRolloutTrace,
    _sample_faulted_rollout,
    _sample_genesis_nominal_rollout,
    _sample_isaac_lab_nominal_rollout,
    _sample_mujoco_menagerie_nominal_rollout,
    normalize_sim_rollout,
    run_open_sim_bridge_demo,
    run_sim_prehardware_gate,
)


def test_all_three_simulator_adapters_produce_verified_signed_oif_v2_bundles(tmp_path: Path) -> None:
    cases = [
        (
            SIM_GENESIS,
            "crazyflie_cf2_quadrotor",
            SHIELD_QUADROTOR_3D,
            _sample_genesis_nominal_rollout(),
        ),
        (
            SIM_MUJOCO_MENAGERIE,
            "franka_emika_panda",
            SHIELD_ARM_6DOF,
            _sample_mujoco_menagerie_nominal_rollout(),
        ),
        (
            SIM_ISAAC_LAB,
            "unitree_g1",
            SHIELD_HUMANOID_ZMP,
            _sample_isaac_lab_nominal_rollout(),
        ),
    ]

    for sim_name, model_name, expected_shield, raw_rollout in cases:
        trace = normalize_sim_rollout(sim_name, model_name, raw_rollout)
        assert isinstance(trace, SimRolloutTrace)
        assert trace.simulator == sim_name
        assert trace.model_name == model_name
        assert trace.shield_domain == expected_shield
        assert trace.physical_execution_authorized is False
        assert len(trace.steps) == 8
        assert len(trace.trace_sha256) == 64

        bundle_out = tmp_path / f"{sim_name}_{model_name}.tar.gz"
        report = run_sim_prehardware_gate(
            sim_name,
            model_name,
            raw_rollout,
            output_bundle_path=bundle_out,
        )
        assert isinstance(report, SimPreHardwareGateReport)
        assert report.simulator == sim_name
        assert report.model_name == model_name
        assert report.shield_domain == expected_shield
        assert report.validation_passed is True
        assert report.validation_errors == ()
        assert report.bundle_verified is True
        assert report.interventions == 0
        assert report.fail_closed_ticks == 0
        assert report.ready_for_hardware_stage is True
        assert report.root_cause_summary is None
        assert report.physical_execution_authorized is False
        assert len(report.bundle_sha256) == 64
        assert len(report.report_sha256) == 64
        assert bundle_out.is_file()

        # Verify the persisted OIF-v2 bundle independently offline (structural + hash chains)
        offline_ver = verify_oif_v2_bundle(bundle_out)
        assert offline_ver.verified is True
        assert offline_ver.oif_version == "v2"
        assert offline_ver.tick_count == 8
        assert offline_ver.sensor_count == 1


def test_isaac_lab_vectorized_format_and_space_rpo_shield(tmp_path: Path) -> None:
    raw_isaac_rpo = {
        "usd_asset": "omniverse://assets/orbital_chaser_rpo.usd",
        "env_id": "Isaac-SpaceRPO-v0",
        "sim_dt": 0.1,
        "decimation": 1,
        "observations": [
            [40.0 - 0.02 * i, 0.0, 0.0, -0.2, 0.0, 0.0, 12.0]
            for i in range(6)
        ],
        "actions": [[0.0, 0.0, 0.0] for _ in range(6)],
        "timestamps_ms": [float(i * 100) for i in range(6)],
    }
    report = run_sim_prehardware_gate(
        SIM_ISAAC_LAB,
        "orbital_chaser_rpo",
        raw_isaac_rpo,
        output_bundle_path=tmp_path / "isaac_rpo.tar.gz",
    )
    assert report.shield_domain == SHIELD_SPACE_RPO
    assert report.validation_passed is True
    assert report.bundle_verified is True
    assert report.fail_closed_ticks == 0
    assert report.ready_for_hardware_stage is True
    assert report.physical_execution_authorized is False


def test_faulted_rollout_blocks_hardware_stage_and_attaches_root_cause() -> None:
    report = run_sim_prehardware_gate(
        SIM_MUJOCO_MENAGERIE,
        "unitree_g1",
        _sample_faulted_rollout(),
    )
    assert report.validation_passed is True
    assert report.bundle_verified is True
    assert report.fail_closed_ticks > 0
    assert report.interventions > 0
    assert report.ready_for_hardware_stage is False
    assert report.physical_execution_authorized is False
    assert isinstance(report.root_cause_summary, dict)
    assert report.root_cause_summary["primary_root_cause"] != "NOMINAL_NO_FAULT"
    assert len(report.root_cause_summary["causal_evidence_ticks"]) > 0
    assert isinstance(report.root_cause_summary["candidate_safety_patch"], dict)
    assert report.root_cause_summary["candidate_safety_patch"]["physical_execution_authorized"] is False


def test_nan_inf_non_monotonic_and_empty_rollouts_fail_closed() -> None:
    # 1. NaN state fails closed
    nan_rollout = _sample_genesis_nominal_rollout(steps=4)
    nan_rollout["frames"][2]["pos"] = [math.nan, 0.0, 5.0]
    rep_nan = run_sim_prehardware_gate(SIM_GENESIS, "crazyflie_cf2_quadrotor", nan_rollout)
    assert rep_nan.validation_passed is False
    assert rep_nan.ready_for_hardware_stage is False
    assert rep_nan.bundle_verified is False
    assert rep_nan.fail_closed_ticks >= 1
    assert any("non_finite_state" in err for err in rep_nan.validation_errors)
    assert rep_nan.physical_execution_authorized is False

    # 2. Inf action fails closed
    inf_rollout = _sample_mujoco_menagerie_nominal_rollout(steps=4)
    inf_rollout["steps"][1]["ctrl"] = [math.inf, 0.0, 0.0, 0.0, 0.0, 0.0]
    rep_inf = run_sim_prehardware_gate(SIM_MUJOCO_MENAGERIE, "aloha", inf_rollout)
    assert rep_inf.validation_passed is False
    assert rep_inf.ready_for_hardware_stage is False
    assert any("non_finite_action" in err for err in rep_inf.validation_errors)
    assert rep_inf.physical_execution_authorized is False

    # 3. Non-monotonic timestamps fail closed (backward & duplicate)
    non_mono = _sample_isaac_lab_nominal_rollout(steps=4)
    non_mono["rollout"][2]["sim_time_ms"] = non_mono["rollout"][1]["sim_time_ms"] - 5.0
    rep_nm = run_sim_prehardware_gate(SIM_ISAAC_LAB, "unitree_g1", non_mono)
    assert rep_nm.validation_passed is False
    assert rep_nm.ready_for_hardware_stage is False
    assert any("non_monotonic_sim_time_ms" in err for err in rep_nm.validation_errors)
    assert rep_nm.physical_execution_authorized is False

    # 4. Empty rollout fails closed
    rep_empty = run_sim_prehardware_gate(SIM_GENESIS, "crazyflie_cf2_quadrotor", {"frames": []})
    assert rep_empty.validation_passed is False
    assert rep_empty.ready_for_hardware_stage is False
    assert "empty_rollout" in rep_empty.validation_errors
    assert rep_empty.fail_closed_ticks >= 1
    assert rep_empty.physical_execution_authorized is False

    # 5. Unsupported simulator fails closed
    rep_bad_sim = run_sim_prehardware_gate("unknown_sim", "panda", {"steps": []})
    assert rep_bad_sim.validation_passed is False
    assert rep_bad_sim.ready_for_hardware_stage is False
    assert rep_bad_sim.physical_execution_authorized is False


def test_run_open_sim_bridge_demo() -> None:
    demo = run_open_sim_bridge_demo()
    assert demo["all_checks_passed"] is True
    assert demo["simulators_verified"] == 3
    assert demo["all_bundles_verified"] is True
    assert demo["physical_execution_authorized"] is False
    assert isinstance(demo["report_sha256"], str) and len(demo["report_sha256"]) == 64

    for sim_name in (SIM_GENESIS, SIM_MUJOCO_MENAGERIE, SIM_ISAAC_LAB):
        rep = demo["nominal_reports"][sim_name]
        assert rep["ready_for_hardware_stage"] is True
        assert rep["bundle_verified"] is True
        assert rep["fail_closed_ticks"] == 0
        assert rep["physical_execution_authorized"] is False

    faulted = demo["faulted_report"]
    assert faulted["ready_for_hardware_stage"] is False
    assert faulted["bundle_verified"] is True
    assert faulted["fail_closed_ticks"] > 0
    assert isinstance(faulted["root_cause_summary"], dict)
    assert faulted["root_cause_summary"]["primary_root_cause"] != "NOMINAL_NO_FAULT"
    assert faulted["physical_execution_authorized"] is False
