"""Tests for GPAI v35.0.0 Workstream 3: Live ROS 2 Safety Proxy & MuJoCo / Isaac Sim Bridge.

Covers:
  1. Live ROS 2 loopback safety proxy (`ROS2SafetyProxy`, `ROS2ProxyConfig`, `ROS2CommandMessage`):
     - Nominal pass across 1D, 2D, and 6-DOF shields via zero-dep `LoopbackTopicBus`
     - Stale observation, future timestamp, watchdog timeout, non-finite & invalid-sensor fail-closed
     - Latched E-stop fault & action-goal abort -> automatic signed OIF-v2 `.tar.gz` bundle export
       verified offline via `verify_oif_v2_bundle` (and fail-closed on wrong public key)
     - Non-actuation claim boundary (`physical_execution_authorized: False`)
  2. MuJoCo / Isaac Sim trajectory-to-OIF-v2 bridge (`MuJoCoOIFRecorder`, `run_mujoco_bridge_demo`):
     - Signed OIF-v2 multi-sensor `.tar.gz` bundle export & offline verification
     - Deterministic pure-Python `arm_6dof`, `pendulum`, and `rigid_body_1d` fallbacks
     - Live MuJoCo `record_mujoco_step` hook & Isaac Sim `record_isaac_step` hook + `.usda` export
     - Non-actuation claim boundary (`physical_execution_authorized: False`)
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.release.oif_v2_ingest import verify_oif_v2_bundle
from gpai.robotics.ros2_live_proxy import (
    LoopbackTopicBus,
    ROS2CommandMessage,
    ROS2ProxyConfig,
    ROS2SafetyProxy,
)
from gpai.sim.mujoco_bridge import (
    MuJoCoBridgeConfig,
    MuJoCoOIFRecorder,
    run_mujoco_bridge_demo,
)
from gpai.systems.native_rt import (
    GPAI_RT_ACCEPTED,
    GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_FALLBACK_NON_FINITE,
    GPAI_RT_FALLBACK_STALE,
)


# ---------------------------------------------------------------------------
# 1. ROS 2 Live Safety Proxy Tests
# ---------------------------------------------------------------------------


def test_ros2_proxy_nominal_1d_2d_6dof_loopback() -> None:
    # 1D embodiment over LoopbackTopicBus
    bus_1d = LoopbackTopicBus()
    proxy_1d = ROS2SafetyProxy(
        ROS2ProxyConfig(workcell_id="wc-1d", embodiment="1d", freshness_limit_ms=100.0),
        bus=bus_1d,
    )
    assert proxy_1d.transport_backend == "loopback-zero-dep"
    msg_1d = ROS2CommandMessage(
        sequence=1,
        obs_time_ms=1000.0,
        now_ms=1020.0,
        command=(0.35,),
        state_position=(0.1,),
        state_velocity=(0.05,),
    )
    bus_1d.publish("/gpai/cmd_proposed", msg_1d)
    assert len(proxy_1d.decisions) == 1
    dec_1d = proxy_1d.decisions[0]
    assert dec_1d.accepted is True
    assert dec_1d.fail_closed is False
    assert dec_1d.status_code == GPAI_RT_ACCEPTED
    assert dec_1d.safe_command == pytest.approx((0.35,), abs=1e-6)
    assert dec_1d.physical_execution_authorized is False
    assert len(bus_1d.history("/gpai/cmd_safe")) == 1

    # 2D bicycle embodiment
    proxy_2d = ROS2SafetyProxy(
        ROS2ProxyConfig(workcell_id="wc-2d", embodiment="2d", freshness_limit_ms=100.0)
    )
    dec_2d = proxy_2d.process_command(
        ROS2CommandMessage(
            sequence=1,
            obs_time_ms=2000.0,
            now_ms=2015.0,
            command=(0.5, 0.05),
            state_position=(1.0, 0.0, 0.0),
            state_velocity=(3.0,),
        )
    )
    assert dec_2d.accepted is True
    assert dec_2d.fail_closed is False
    assert len(dec_2d.safe_command) == 2
    assert dec_2d.physical_execution_authorized is False

    # 6-DOF manipulator embodiment
    proxy_6dof = ROS2SafetyProxy(
        ROS2ProxyConfig(workcell_id="wc-6dof", embodiment="6dof", freshness_limit_ms=100.0)
    )
    dec_6 = proxy_6dof.process_command(
        ROS2CommandMessage(
            sequence=1,
            obs_time_ms=3000.0,
            now_ms=3010.0,
            command=(1.0, -0.5, 0.4, 0.2, -0.1, 0.1),
            state_position=(0.0, 0.2, -0.2, 0.0, 0.1, 0.0),
            state_velocity=(0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            human_xyz=(2.0, 1.0, 0.8),
        )
    )
    assert dec_6.accepted is True
    assert dec_6.fail_closed is False
    assert len(dec_6.safe_command) == 6
    assert dec_6.physical_execution_authorized is False


def test_ros2_proxy_stale_watchdog_and_non_finite_fail_closed() -> None:
    proxy = ROS2SafetyProxy(
        ROS2ProxyConfig(
            workcell_id="wc-watchdog",
            embodiment="1d",
            freshness_limit_ms=80.0,
            watchdog_timeout_ms=150.0,
            auto_export_on_fault=False,
        )
    )

    # First nominal command establishes watchdog baseline at now_ms=1000
    ok = proxy.process_command(
        ROS2CommandMessage(
            sequence=0,
            obs_time_ms=980.0,
            now_ms=1000.0,
            command=(0.4,),
            state_position=(0.0,),
            state_velocity=(0.0,),
        )
    )
    assert ok.accepted is True
    assert ok.fail_closed is False

    # Stale observation: age = 130 ms > freshness_limit_ms (80 ms)
    stale = proxy.process_command(
        ROS2CommandMessage(
            sequence=1,
            obs_time_ms=920.0,
            now_ms=1050.0,
            command=(0.5,),
            state_position=(0.05,),
            state_velocity=(0.1,),
        )
    )
    assert stale.fail_closed is True
    assert stale.status_code == GPAI_RT_FALLBACK_STALE
    assert stale.reason == "stale_or_future_observation"
    assert stale.safe_command == (0.0,)

    # Watchdog timeout: 1400 - 1050 = 350 ms > watchdog_timeout_ms (150 ms)
    wd = proxy.process_command(
        ROS2CommandMessage(
            sequence=2,
            obs_time_ms=1390.0,
            now_ms=1400.0,
            command=(0.3,),
            state_position=(0.05,),
            state_velocity=(0.0,),
        )
    )
    assert wd.fail_closed is True
    assert wd.status_code == GPAI_RT_FALLBACK_STALE
    assert wd.reason == "watchdog_timeout"
    assert wd.safe_command == (0.0,)

    # Non-finite command -> fail closed
    nan_dec = proxy.process_command(
        ROS2CommandMessage(
            sequence=3,
            obs_time_ms=1440.0,
            now_ms=1450.0,
            command=(float("nan"),),
            state_position=(0.0,),
            state_velocity=(0.0,),
        )
    )
    assert nan_dec.fail_closed is True
    assert nan_dec.status_code == GPAI_RT_FALLBACK_NON_FINITE
    assert nan_dec.safe_command == (0.0,)

    # Invalid sensor flag -> fail closed
    inv_dec = proxy.process_command(
        ROS2CommandMessage(
            sequence=4,
            obs_time_ms=1490.0,
            now_ms=1500.0,
            command=(0.2,),
            state_position=(0.0,),
            state_velocity=(0.0,),
            sensor_valid=False,
        )
    )
    assert inv_dec.fail_closed is True
    assert inv_dec.status_code == GPAI_RT_FALLBACK_NON_FINITE
    assert inv_dec.reason == "sensor_invalid"


def test_ros2_proxy_estop_fault_auto_exports_signed_oif_v2_verified_offline(tmp_path: Path) -> None:
    priv_key, pub_key = generate_ed25519_keypair(tmp_path / "keys")
    _, wrong_pub_key = generate_ed25519_keypair(tmp_path / "wrong_keys")
    pub_pem = pub_key.read_text(encoding="utf-8")
    wrong_pub_pem = wrong_pub_key.read_text(encoding="utf-8")

    fault_dir = tmp_path / "fault_bundles"
    proxy = ROS2SafetyProxy(
        ROS2ProxyConfig(
            workcell_id="ros2-cell-estop",
            embodiment="1d",
            freshness_limit_ms=100.0,
            watchdog_timeout_ms=250.0,
            auto_export_on_fault=True,
            fault_bundle_dir=fault_dir,
            private_key_path=priv_key,
        )
    )

    # Submit an action goal where step 2 trips E-stop; remaining step 3 must not execute
    goal_cmds = [
        ROS2CommandMessage(
            sequence=0,
            obs_time_ms=1000.0,
            now_ms=1010.0,
            command=(0.25,),
            state_position=(0.0,),
            state_velocity=(0.0,),
        ),
        ROS2CommandMessage(
            sequence=1,
            obs_time_ms=1050.0,
            now_ms=1060.0,
            command=(0.30,),
            state_position=(0.02,),
            state_velocity=(0.05,),
        ),
        ROS2CommandMessage(
            sequence=2,
            obs_time_ms=1100.0,
            now_ms=1110.0,
            command=(0.35,),
            state_position=(0.05,),
            state_velocity=(0.08,),
            estop_tripped=True,
        ),
        ROS2CommandMessage(
            sequence=3,
            obs_time_ms=1150.0,
            now_ms=1160.0,
            command=(0.40,),
            state_position=(0.08,),
            state_velocity=(0.10,),
        ),
    ]
    decisions = proxy.submit_action_goal("goal-pick-01", goal_cmds)
    assert len(decisions) == 3  # Halted immediately on E-stop fault at sequence 2
    assert decisions[0].accepted is True
    assert decisions[1].accepted is True
    fault_dec = decisions[2]
    assert fault_dec.fail_closed is True
    assert fault_dec.status_code == GPAI_RT_FALLBACK_ESTOP
    assert fault_dec.safe_command == (0.0,)
    assert fault_dec.fault_bundle_path is not None
    assert fault_dec.fault_bundle_signed is True
    assert proxy.estop_latched is True

    bundle_path = Path(fault_dec.fault_bundle_path)
    assert bundle_path.exists()

    # Verify signed OIF-v2 bundle offline with trusted public key
    verif = verify_oif_v2_bundle(bundle_path, trusted_public_key_pem=pub_pem)
    assert verif.verified is True
    assert verif.oif_version == "v2"
    assert verif.manifest_valid is True
    assert verif.trace_chain_valid is True
    assert verif.agent_chains_valid is True
    assert verif.sensor_chains_valid is True
    assert verif.signature_checked is True
    assert verif.signature_valid is True
    assert verif.tick_count == 3
    assert verif.sensor_count == 3

    # Wrong public key must fail closed
    bad_verif = verify_oif_v2_bundle(bundle_path, trusted_public_key_pem=wrong_pub_pem)
    assert bad_verif.verified is False
    assert bad_verif.signature_checked is True
    assert bad_verif.signature_valid is False

    summary = proxy.summary()
    assert summary["fail_closed_count"] == 1
    assert summary["fault_bundle_count"] == 1
    assert summary["physical_execution_authorized"] is False


def test_ros2_proxy_rejects_physical_execution_authority() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        ROS2ProxyConfig(physical_execution_authorized=True)


# ---------------------------------------------------------------------------
# 2. MuJoCo / Isaac Sim Trajectory-to-OIF-v2 Bridge Tests
# ---------------------------------------------------------------------------


def test_mujoco_bridge_demo_signed_oif_v2_verified_offline(tmp_path: Path) -> None:
    priv_key, pub_key = generate_ed25519_keypair(tmp_path / "sim_keys")
    pub_pem = pub_key.read_text(encoding="utf-8")

    bundle_path = tmp_path / "mujoco_arm6dof.oif_v2.tar.gz"
    usd_path = tmp_path / "workcell.usda"

    report = run_mujoco_bridge_demo(
        output_path=bundle_path,
        steps=20,
        mode="arm_6dof",
        sim_platform="mujoco",
        private_key_path=priv_key,
        public_key_pem=pub_pem,
        usd_output_path=usd_path,
    )

    assert report["schema"] == "gpai.sim.mujoco_bridge.demo.v1"
    assert report["steps_recorded"] == 20
    assert report["tick_count"] == 20
    assert report["sensor_count"] == 4
    assert report["signed"] is True
    assert report["physical_execution_authorized"] is False
    assert report["verification"]["verified"] is True
    assert report["verification"]["oif_version"] == "v2"
    assert report["verification"]["signature_checked"] is True
    assert report["verification"]["signature_valid"] is True
    assert report["verification"]["sensor_chains_valid"] is True
    assert bundle_path.exists()
    assert usd_path.exists()
    assert usd_path.read_text(encoding="utf-8").startswith("#usda 1.0")

    # Independent offline verification
    verif = verify_oif_v2_bundle(bundle_path, trusted_public_key_pem=pub_pem)
    assert verif.verified is True
    assert verif.signature_valid is True
    assert verif.sensor_count == 4


def test_mujoco_bridge_pendulum_and_rigid_body_1d_modes_and_determinism(tmp_path: Path) -> None:
    p1 = tmp_path / "pend_a.oif_v2.tar.gz"
    p2 = tmp_path / "pend_b.oif_v2.tar.gz"
    r1 = run_mujoco_bridge_demo(output_path=p1, steps=15, mode="pendulum", sim_platform="mujoco")
    r2 = run_mujoco_bridge_demo(output_path=p2, steps=15, mode="pendulum", sim_platform="mujoco")

    assert r1["verification"]["verified"] is True
    assert r2["verification"]["verified"] is True
    assert r1["manifest_sha256"] == r2["manifest_sha256"]
    assert r1["physical_execution_authorized"] is False

    s1 = tmp_path / "slider_1d.oif_v2.tar.gz"
    rs = run_mujoco_bridge_demo(output_path=s1, steps=12, mode="rigid_body_1d", sim_platform="isaac_sim")
    assert rs["verification"]["verified"] is True
    assert rs["backend_name"] == "isaac-sim-fallback-rigid_body_1d"
    assert rs["physical_execution_authorized"] is False


def test_mujoco_and_isaac_live_step_hooks_export_verified_oif_v2(tmp_path: Path) -> None:
    priv_key, pub_key = generate_ed25519_keypair(tmp_path / "hook_keys")
    pub_pem = pub_key.read_text(encoding="utf-8")

    # Duck-typed MuJoCo MjModel / MjData objects for zero-dep CI verification of the live hook
    @dataclass
    class _MockMjModel:
        nq: int = 2
        nv: int = 2

    @dataclass
    class _MockMjData:
        time: float
        qpos: tuple[float, ...]
        qvel: tuple[float, ...]
        ctrl: tuple[float, ...]
        xpos: tuple[tuple[float, float, float], ...]
        efc_force: tuple[float, ...]

    mj_recorder = MuJoCoOIFRecorder(
        MuJoCoBridgeConfig(workcell_id="mj-hook-cell", sim_platform="mujoco", mode="pendulum")
    )
    model = _MockMjModel()
    for k in range(5):
        data = _MockMjData(
            time=round(k * 0.05, 4),
            qpos=(0.1 * k, -0.05 * k),
            qvel=(0.2, -0.1),
            ctrl=(0.5, -0.2),
            xpos=((0.0, 0.0, 0.0), (0.3 + 0.02 * k, 0.1, 0.4)),
            efc_force=(12.5, 4.0),
        )
        frame = mj_recorder.record_mujoco_step(model, data)
        assert frame.backend_name == "mujoco-step-hook"
        assert frame.contact_force_n == 12.5

    mj_bundle = tmp_path / "mj_hook.oif_v2.tar.gz"
    mj_meta = mj_recorder.export_oif_v2(mj_bundle, private_key_path=priv_key)
    assert mj_meta["signed"] is True
    assert mj_meta["physical_execution_authorized"] is False
    mj_verif = verify_oif_v2_bundle(mj_bundle, trusted_public_key_pem=pub_pem)
    assert mj_verif.verified is True
    assert mj_verif.signature_valid is True
    assert mj_verif.tick_count == 5
    assert mj_verif.sensor_count == 4

    # Isaac Sim live step hook
    isaac_recorder = MuJoCoOIFRecorder(
        MuJoCoBridgeConfig(workcell_id="isaac-hook-cell", sim_platform="isaac_sim", mode="arm_6dof")
    )
    for k in range(4):
        frame = isaac_recorder.record_isaac_step(
            {
                "sim_time_s": k * 0.05,
                "joint_positions": [0.05 * k, 0.1, -0.1, 0.0, 0.0, 0.0],
                "joint_velocities": [0.1, 0.0, 0.0, 0.0, 0.0, 0.0],
                "applied_efforts": [1.0, 0.5, -0.5, 0.1, 0.1, 0.0],
                "ee_position": [0.45, 0.10, 0.60],
                "contact_force_n": 8.0,
                "min_human_clearance_m": 0.42,
            }
        )
        assert frame.backend_name == "isaac-sim-step-hook"

    isaac_bundle = tmp_path / "isaac_hook.oif_v2.tar.gz"
    isaac_recorder.export_oif_v2(isaac_bundle, private_key_path=priv_key)
    isaac_verif = verify_oif_v2_bundle(isaac_bundle, trusted_public_key_pem=pub_pem)
    assert isaac_verif.verified is True
    assert isaac_verif.signature_valid is True
    assert isaac_verif.tick_count == 4


def test_mujoco_bridge_rejects_physical_execution_authority() -> None:
    with pytest.raises(ValueError, match="physical_execution_authorized"):
        MuJoCoBridgeConfig(physical_execution_authorized=True)
