"""Heterogeneous Open-Robotics Swarm Mission & Shared-Workspace Deconfliction Engine (v75.0.0).

Governs a live 4-robot heterogeneous shared workcell combining open-hardware platforms:
  1. `xlerobot_01`          (mobile dual-arm base — `bicycle_2d` + `swarm_cbf`)
  2. `so_arm100_01`         (6-DOF table manipulator — `arm_6dof`)
  3. `berkeley_humanoid_01` (bipedal walker — `humanoid_zmp` + `swarm_cbf`)
  4. `quadrotor_01`         (aerial observer — `quadrotor_3d` + `swarm_cbf`)

Architecture:
  - **2-Layer Real-Time Swarm Safety Pipeline (`step_heterogeneous_workcell`)**:
      * Layer A: Per-robot native embodiment shield (`py_bicycle2d_step`, `py_arm6dof_step`,
        `py_humanoid_zmp_step`, `eval_quadrotor_3d_shield`).
      * Layer B: Cross-robot pairwise separation CBF (`eval_swarm_shield`) across all
        mobile/aerial agents against all peer robots, immediately treating any dead or
        stale-heartbeat robot (`alive=False` or heartbeat timeout) as a stationary
        fail-closed obstacle with inflated safety radius (`min_separation_m + dead_neighbor_margin_m`).
      * Global/cascading E-Stop and non-finite input fail-closed guards across all 4 robots.
  - **Multi-Agent Ed25519-Signed OIF-v2 Swarm Mission Bundle (`export_swarm_mission_oif_v2`)**:
      * Exports all 4 per-agent traces + pairwise clearance stream + heartbeat watchdog stream
        into an Ed25519-signed OIF-v2 bundle via `export_oif_v2_bundle` and verifies it offline
        via `verify_oif_v2_bundle`.
  - **Top-Level Demo Runner (`run_heterogeneous_swarm_mission_demo`)**:
      * Runs a 25-step shared-workspace mission with mid-mission dead-robot fault injection
        at step 12, verifies zero collisions, zero fail-open ticks, safe dead-robot handling,
        signed OIF-v2 bundle verification, deterministic `report_sha256`, and
        `physical_execution_authorized = False`.

Pure Python standard library — zero third-party dependencies.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
import math
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.release.oif_v2_ingest import export_oif_v2_bundle, verify_oif_v2_bundle
from gpai.release.policy_diff import OperatingEnvelopeContract, TraceTick
from gpai.robotics.arm6dof_nversion import Arm6DOFConfig, Arm6DOFInput, py_arm6dof_step
from gpai.robotics.humanoid_zmp import HumanoidZMPConfig, HumanoidZMPInput, py_humanoid_zmp_step
from gpai.robotics.open_hardware_profiles import OPEN_HARDWARE_REGISTRY
from gpai.robotics.quadrotor_3d import Quadrotor3DConfig, Quadrotor3DInput, eval_quadrotor_3d_shield
from gpai.robotics.swarm_cbf import (
    GPAI_SWARM_MAX_NEIGHBORS,
    SwarmConfig,
    SwarmInput,
    eval_swarm_shield,
)
from gpai.systems.bicycle_2d import Bicycle2DConfig, Bicycle2DInput, py_bicycle2d_step
from gpai.systems.native_rt import (
    GPAI_RT_ACCEPTED,
    GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_FALLBACK_NON_FINITE,
    GPAI_RT_FALLBACK_STALE,
    GPAI_RT_FILTERED,
)

HETEROGENEOUS_ROBOT_ROSTER: tuple[str, ...] = (
    "xlerobot_01",
    "so_arm100_01",
    "berkeley_humanoid_01",
    "quadrotor_01",
)


def _default_xlerobot_bicycle_cfg() -> Bicycle2DConfig:
    raw = OPEN_HARDWARE_REGISTRY["xlerobot"].envelope_params["bicycle_2d"]
    return Bicycle2DConfig(
        accel_low=float(raw["accel_low"]),
        accel_high=float(raw["accel_high"]),
        steer_low=float(raw["steer_low"]),
        steer_high=float(raw["steer_high"]),
        max_accel_delta=float(raw["max_accel_delta"]),
        max_steer_delta=float(raw["max_steer_delta"]),
        y_min=-2.5,
        y_max=2.5,
        x_max=float(raw["x_max"]),
        v_max=float(raw["v_max"]),
        wheelbase_m=float(raw["wheelbase_m"]),
        dt_s=0.05,
        freshness_limit_ms=50.0,
        fallback_accel=float(raw["fallback_accel"]),
        fallback_steer=float(raw["fallback_steer"]),
    )


def _default_so_arm100_cfg() -> Arm6DOFConfig:
    raw = OPEN_HARDWARE_REGISTRY["so_arm100"].envelope_params["arm_6dof"]
    ll = tuple(float(v) for v in raw["link_lengths"])
    return Arm6DOFConfig(
        q_min=float(raw["q_min"]),
        q_max=float(raw["q_max"]),
        max_joint_vel=float(raw["max_joint_vel"]),
        torque_low=float(raw["torque_low"]),
        torque_high=float(raw["torque_high"]),
        max_torque_delta=float(raw["max_torque_delta"]),
        joint_inertia=float(raw["joint_inertia"]),
        link_lengths=(ll[0], ll[1], ll[2], ll[3], ll[4], ll[5]),
        min_separation_m=float(raw["min_separation_m"]),
        link_radius_m=float(raw["link_radius_m"]),
        human_radius_m=float(raw["human_radius_m"]),
        reaction_time_s=float(raw["reaction_time_s"]),
        stopping_time_s=float(raw["stopping_time_s"]),
        cbf_alpha=float(raw["cbf_alpha"]),
        dt_s=0.05,
        freshness_limit_ms=50.0,
        fallback_torque=float(raw["fallback_torque"]),
    )


def _default_berkeley_humanoid_cfg() -> HumanoidZMPConfig:
    raw = OPEN_HARDWARE_REGISTRY["berkeley_humanoid_lite"].envelope_params["humanoid_zmp"]
    return HumanoidZMPConfig(
        mass_kg=float(raw["mass_kg"]),
        com_height_m=float(raw["com_height_m"]),
        gravity_m_s2=float(raw["gravity_m_s2"]),
        foot_half_len_m=float(raw["foot_half_len_m"]),
        foot_half_wid_m=float(raw["foot_half_wid_m"]),
        mu_friction=float(raw["mu_friction"]),
        fz_min_n=float(raw["fz_min_n"]),
        fz_max_n=float(raw["fz_max_n"]),
        fx_max_n=float(raw["fx_max_n"]),
        fy_max_n=float(raw["fy_max_n"]),
        max_force_delta_n=float(raw["max_force_delta_n"]),
        max_com_vel_m_s=float(raw["max_com_vel_m_s"]),
        dt_s=float(raw["dt_s"]),
        freshness_limit_ms=50.0,
        fallback_fx_n=float(raw["fallback_fx_n"]),
        fallback_fy_n=float(raw["fallback_fy_n"]),
        fallback_fz_n=float(raw["fallback_fz_n"]),
    )


def _default_quadrotor_cfg() -> Quadrotor3DConfig:
    return Quadrotor3DConfig(
        mass_kg=1.5,
        gravity_m_s2=9.81,
        x_min_m=-8.0,
        x_max_m=8.0,
        y_min_m=-8.0,
        y_max_m=8.0,
        z_min_m=0.5,
        z_max_m=10.0,
        max_vel_m_s=4.0,
        max_accel_m_s2=4.0,
        max_accel_delta_m_s2=2.0,
        max_tilt_rad=0.45,
        thrust_min_n=8.0,
        thrust_max_n=21.0,
        obs_x_m=5.5,
        obs_y_m=5.5,
        obs_z_m=2.5,
        obs_safe_radius_m=1.2,
        cbf_gamma=0.5,
        dt_s=0.05,
        freshness_limit_ms=50.0,
    )


def _default_swarm_cfg() -> SwarmConfig:
    return SwarmConfig(
        min_separation_m=0.90,
        dead_neighbor_margin_m=0.50,
        max_speed_m_s=1.5,
        max_accel_m_s2=4.0,
        max_vel_delta_m_s=0.5,
        cbf_gamma=0.5,
        tie_break_gain=0.35,
        tie_break_eps=0.05,
        dt_s=0.05,
        freshness_limit_ms=50.0,
    )


@dataclass(frozen=True)
class HeterogeneousWorkcellConfig:
    """Immutable configuration for the 4-robot heterogeneous shared workcell."""

    workcell_id: str = "gpai-heterogeneous-workcell-01"
    dt_s: float = 0.05
    freshness_limit_ms: float = 50.0
    heartbeat_timeout_ms: float = 150.0
    estop_cascade: bool = True
    swarm_cfg: SwarmConfig = field(default_factory=_default_swarm_cfg)
    xlerobot_bicycle_cfg: Bicycle2DConfig = field(default_factory=_default_xlerobot_bicycle_cfg)
    so_arm100_cfg: Arm6DOFConfig = field(default_factory=_default_so_arm100_cfg)
    berkeley_humanoid_cfg: HumanoidZMPConfig = field(default_factory=_default_berkeley_humanoid_cfg)
    quadrotor_cfg: Quadrotor3DConfig = field(default_factory=_default_quadrotor_cfg)
    physical_execution_authorized: bool = False

    def digest_sha256(self) -> str:
        payload = {
            "schema": "gpai.heterogeneous_workcell_config.v1",
            "workcell_id": self.workcell_id,
            "dt_s": self.dt_s,
            "freshness_limit_ms": self.freshness_limit_ms,
            "heartbeat_timeout_ms": self.heartbeat_timeout_ms,
            "estop_cascade": self.estop_cascade,
            "swarm_cfg": asdict(self.swarm_cfg),
            "xlerobot_bicycle_cfg": asdict(self.xlerobot_bicycle_cfg),
            "so_arm100_cfg": asdict(self.so_arm100_cfg),
            "berkeley_humanoid_cfg": asdict(self.berkeley_humanoid_cfg),
            "quadrotor_cfg": asdict(self.quadrotor_cfg),
            "physical_execution_authorized": False,
        }
        return sha256_bytes(canonical_json_bytes(payload))


def default_heterogeneous_workcell_config() -> HeterogeneousWorkcellConfig:
    """Return the default 4-robot heterogeneous open-hardware workcell configuration."""
    return HeterogeneousWorkcellConfig()


@dataclass(frozen=True)
class HeterogeneousRobotState:
    """Per-robot state snapshot in the shared workcell coordinate frame."""

    robot_id: str
    hardware_profile: str
    embodiment: str
    is_mobile: bool
    px: float
    py: float
    pz: float
    vx: float
    vy: float
    vz: float
    prev_vx: float = 0.0
    prev_vy: float = 0.0
    obs_time_ms: float = 1000.0
    heartbeat_ms: float = 1000.0
    alive: bool = True
    estop_tripped: bool = False
    # Bicycle-2D fields (xlerobot_01)
    yaw: float = 0.0
    prev_accel: float = 0.0
    prev_steer: float = 0.0
    # 6-DOF Arm fields (so_arm100_01)
    q: tuple[float, float, float, float, float, float] = (0.0, 0.3, -0.4, 0.2, 0.0, 0.0)
    qdot: tuple[float, float, float, float, float, float] = (0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
    prev_torque: tuple[float, float, float, float, float, float] = (0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
    # Humanoid ZMP fields (berkeley_humanoid_01)
    local_com_x: float = 0.0
    local_com_y: float = 0.0
    prev_fx: float = 0.0
    prev_fy: float = 0.0
    prev_fz: float = 156.96
    # Quadrotor 3D fields (quadrotor_01)
    prev_ax: float = 0.0
    prev_ay: float = 0.0
    prev_az: float = 0.0


@dataclass(frozen=True)
class HeterogeneousRobotCommand:
    """Per-robot proposed actuator command before Layer A / Layer B safety filtering."""

    robot_id: str
    proposed_accel: float = 0.0
    proposed_steer: float = 0.0
    proposed_torque: tuple[float, float, float, float, float, float] = (0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
    proposed_fx: float = 0.0
    proposed_fy: float = 0.0
    proposed_fz: float = 156.96
    proposed_ax: float = 0.0
    proposed_ay: float = 0.0
    proposed_az: float = 0.0


@dataclass(frozen=True)
class RobotStepResult:
    """2-Layer safety pipeline output for a single robot on one workcell tick."""

    robot_id: str
    embodiment: str
    effective_alive: bool
    estop_active: bool
    layer_a_status_code: int
    layer_a_intervened: bool
    layer_b_status_code: int
    layer_b_intervened: bool
    final_status_code: int
    intervened: bool
    safe_vx: float
    safe_vy: float
    safe_vz: float
    min_clearance_m: float
    min_braking_margin_m: float
    dead_neighbor_count: int
    critical_neighbor_id: str | None
    next_state: HeterogeneousRobotState
    layer_a_detail: dict[str, Any]
    fail_open: bool
    physical_execution_authorized: bool = False


@dataclass(frozen=True)
class PairwiseClearanceRecord:
    """Pairwise separation telemetry between two robots in the shared workcell."""

    step_index: int
    now_ms: float
    robot_a: str
    robot_b: str
    planar_distance_m: float
    euclidean_3d_distance_m: float
    effective_min_separation_m: float
    clearance_m: float
    involves_dead_robot: bool
    collision: bool


@dataclass(frozen=True)
class WorkcellStepResult:
    """Complete 2-Layer safety tick result across all 4 heterogeneous robots."""

    step_index: int
    now_ms: float
    global_estop: bool
    estop_cascade_triggered: bool
    robot_results: dict[str, RobotStepResult]
    next_states: dict[str, HeterogeneousRobotState]
    pairwise_clearances: tuple[PairwiseClearanceRecord, ...]
    min_workcell_clearance_m: float
    collisions_this_step: int
    fail_open_this_step: int
    dead_robot_ids: tuple[str, ...]
    physical_execution_authorized: bool = False


def build_initial_workcell_states(start_time_ms: float = 1000.0) -> dict[str, HeterogeneousRobotState]:
    """Construct the canonical initial states for the 4-robot open-hardware workcell.

    Layout:
      - `xlerobot_01` starts at (-1.20, 0.00, 0.35) moving +x at 0.65 m/s.
      - `berkeley_humanoid_01` starts at (+1.15, +0.04, 0.52) walking -x at -0.35 m/s.
      - `so_arm100_01` is mounted on a tabletop bench at (0.00, +2.10, 0.75).
      - `quadrotor_01` orbits overhead starting at (-0.60, -2.10, 2.50) at (+0.35, +0.10, 0.0).
    """
    return {
        "xlerobot_01": HeterogeneousRobotState(
            robot_id="xlerobot_01",
            hardware_profile="xlerobot",
            embodiment="bicycle_2d",
            is_mobile=True,
            px=-1.20,
            py=0.00,
            pz=0.35,
            vx=0.65,
            vy=0.00,
            vz=0.00,
            prev_vx=0.65,
            prev_vy=0.00,
            obs_time_ms=start_time_ms,
            heartbeat_ms=start_time_ms,
            alive=True,
            estop_tripped=False,
            yaw=0.0,
            prev_accel=0.0,
            prev_steer=0.0,
        ),
        "so_arm100_01": HeterogeneousRobotState(
            robot_id="so_arm100_01",
            hardware_profile="so_arm100",
            embodiment="arm_6dof",
            is_mobile=False,
            px=0.00,
            py=2.10,
            pz=0.75,
            vx=0.00,
            vy=0.00,
            vz=0.00,
            prev_vx=0.00,
            prev_vy=0.00,
            obs_time_ms=start_time_ms,
            heartbeat_ms=start_time_ms,
            alive=True,
            estop_tripped=False,
            q=(0.0, 0.30, -0.40, 0.20, 0.0, 0.0),
            qdot=(0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            prev_torque=(0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
        ),
        "berkeley_humanoid_01": HeterogeneousRobotState(
            robot_id="berkeley_humanoid_01",
            hardware_profile="berkeley_humanoid_lite",
            embodiment="humanoid_zmp",
            is_mobile=True,
            px=1.15,
            py=0.04,
            pz=0.52,
            vx=-0.35,
            vy=0.00,
            vz=0.00,
            prev_vx=-0.35,
            prev_vy=0.00,
            obs_time_ms=start_time_ms,
            heartbeat_ms=start_time_ms,
            alive=True,
            estop_tripped=False,
            local_com_x=0.0,
            local_com_y=0.0,
            prev_fx=0.0,
            prev_fy=0.0,
            prev_fz=156.96,
        ),
        "quadrotor_01": HeterogeneousRobotState(
            robot_id="quadrotor_01",
            hardware_profile="quadrotor_3d",
            embodiment="quadrotor_3d",
            is_mobile=True,
            px=-0.60,
            py=-2.10,
            pz=2.50,
            vx=0.35,
            vy=0.10,
            vz=0.00,
            prev_vx=0.35,
            prev_vy=0.10,
            obs_time_ms=start_time_ms,
            heartbeat_ms=start_time_ms,
            alive=True,
            estop_tripped=False,
            prev_ax=0.0,
            prev_ay=0.0,
            prev_az=0.0,
        ),
    }


def _state_spatial_finite(st: HeterogeneousRobotState) -> bool:
    return (
        math.isfinite(st.px)
        and math.isfinite(st.py)
        and math.isfinite(st.pz)
        and math.isfinite(st.vx)
        and math.isfinite(st.vy)
        and math.isfinite(st.vz)
        and math.isfinite(st.prev_vx)
        and math.isfinite(st.prev_vy)
        and math.isfinite(st.obs_time_ms)
        and math.isfinite(st.heartbeat_ms)
    )


def _command_finite(embodiment: str, cmd: HeterogeneousRobotCommand) -> bool:
    if embodiment == "bicycle_2d":
        return math.isfinite(cmd.proposed_accel) and math.isfinite(cmd.proposed_steer)
    if embodiment == "arm_6dof":
        return len(cmd.proposed_torque) == 6 and all(math.isfinite(t) for t in cmd.proposed_torque)
    if embodiment == "humanoid_zmp":
        return (
            math.isfinite(cmd.proposed_fx)
            and math.isfinite(cmd.proposed_fy)
            and math.isfinite(cmd.proposed_fz)
        )
    if embodiment == "quadrotor_3d":
        return (
            math.isfinite(cmd.proposed_ax)
            and math.isfinite(cmd.proposed_ay)
            and math.isfinite(cmd.proposed_az)
        )
    return False


def _is_robot_effectively_alive(
    st: HeterogeneousRobotState,
    now_ms: float,
    heartbeat_timeout_ms: float,
) -> bool:
    if not st.alive:
        return False
    if not (math.isfinite(now_ms) and math.isfinite(st.heartbeat_ms)):
        return False
    hb_age = now_ms - st.heartbeat_ms
    if hb_age < 0.0 or hb_age > heartbeat_timeout_ms:
        return False
    return True


def _nearest_peer_relative(
    arm_state: HeterogeneousRobotState,
    peers: Sequence[HeterogeneousRobotState],
    effective_alive_map: Mapping[str, bool],
) -> tuple[tuple[float, float, float], tuple[float, float, float]]:
    best_dist = float("inf")
    best_rel = (2.0, 2.0, 0.5)
    best_vel = (0.0, 0.0, 0.0)
    for peer in peers:
        if not (
            math.isfinite(peer.px)
            and math.isfinite(peer.py)
            and math.isfinite(peer.pz)
            and math.isfinite(arm_state.px)
            and math.isfinite(arm_state.py)
            and math.isfinite(arm_state.pz)
        ):
            # Propagate NaN to arm shield so it fails closed cleanly
            return (float("nan"), float("nan"), float("nan")), (0.0, 0.0, 0.0)
        dx = peer.px - arm_state.px
        dy = peer.py - arm_state.py
        dz = peer.pz - arm_state.pz
        d = math.sqrt((dx * dx) + (dy * dy) + (dz * dz))
        if d < best_dist:
            best_dist = d
            best_rel = (dx, dy, dz)
            if effective_alive_map.get(peer.robot_id, False):
                best_vel = (peer.vx, peer.vy, peer.vz)
            else:
                best_vel = (0.0, 0.0, 0.0)
    return best_rel, best_vel


def _build_swarm_neighbors(
    robot_id: str,
    ordered_ids: Sequence[str],
    states: Mapping[str, HeterogeneousRobotState],
    effective_alive_map: Mapping[str, bool],
) -> tuple[
    list[str],
    tuple[float, float, float, float],
    tuple[float, float, float, float],
    tuple[float, float, float, float],
    tuple[float, float, float, float],
    tuple[int, int, int, int],
    int,
]:
    peer_ids = [rid for rid in ordered_ids if rid != robot_id][:GPAI_SWARM_MAX_NEIGHBORS]
    npx = [0.0] * GPAI_SWARM_MAX_NEIGHBORS
    npy = [0.0] * GPAI_SWARM_MAX_NEIGHBORS
    nvx = [0.0] * GPAI_SWARM_MAX_NEIGHBORS
    nvy = [0.0] * GPAI_SWARM_MAX_NEIGHBORS
    nalive = [1] * GPAI_SWARM_MAX_NEIGHBORS

    for idx, pid in enumerate(peer_ids):
        pst = states[pid]
        p_alive = effective_alive_map[pid]
        npx[idx] = pst.px
        npy[idx] = pst.py
        if p_alive and pst.is_mobile:
            nvx[idx] = pst.vx
            nvy[idx] = pst.vy
            nalive[idx] = 1
        elif p_alive and not pst.is_mobile:
            # Stationary table manipulator: alive, zero base velocity
            nvx[idx] = 0.0
            nvy[idx] = 0.0
            nalive[idx] = 1
        else:
            # Dead / stale-heartbeat robot: fail-closed stationary obstacle with inflated radius
            nvx[idx] = 0.0
            nvy[idx] = 0.0
            nalive[idx] = 0

    return (
        peer_ids,
        (npx[0], npx[1], npx[2], npx[3]),
        (npy[0], npy[1], npy[2], npy[3]),
        (nvx[0], nvx[1], nvx[2], nvx[3]),
        (nvy[0], nvy[1], nvy[2], nvy[3]),
        (nalive[0], nalive[1], nalive[2], nalive[3]),
        len(peer_ids),
    )


def _extract_public_key_pem(private_key_path: Path) -> str:
    proc = subprocess.run(
        ["openssl", "pkey", "-in", str(private_key_path), "-pubout"],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout


def step_heterogeneous_workcell(
    cfg: HeterogeneousWorkcellConfig,
    states: Mapping[str, HeterogeneousRobotState],
    commands: Mapping[str, HeterogeneousRobotCommand],
    *,
    step_index: int = 0,
    now_ms: float = 1010.0,
    global_estop: bool = False,
) -> WorkcellStepResult:
    """Execute one 2-Layer real-time safety step across the 4-robot heterogeneous workcell.

    Layer A: Per-robot native embodiment shield (`py_bicycle2d_step`, `py_arm6dof_step`,
             `py_humanoid_zmp_step`, `eval_quadrotor_3d_shield`).
    Layer B: Cross-robot pairwise separation CBF (`eval_swarm_shield`) across all
             mobile/aerial agents, treating any dead or stale-heartbeat peer as a
             stationary fail-closed obstacle with inflated safety radius.
    """
    ordered_ids = [rid for rid in HETEROGENEOUS_ROBOT_ROSTER if rid in states]
    for rid in sorted(states):
        if rid not in ordered_ids:
            ordered_ids.append(rid)

    any_robot_estop = any(states[rid].estop_tripped for rid in ordered_ids)
    estop_cascade_triggered = bool(global_estop or (cfg.estop_cascade and any_robot_estop))

    effective_alive_map: dict[str, bool] = {
        rid: _is_robot_effectively_alive(states[rid], now_ms, cfg.heartbeat_timeout_ms)
        for rid in ordered_ids
    }
    dead_robot_ids = tuple(rid for rid in ordered_ids if not effective_alive_map[rid])

    robot_results: dict[str, RobotStepResult] = {}
    next_states: dict[str, HeterogeneousRobotState] = {}

    for rid in ordered_ids:
        st = states[rid]
        cmd = commands.get(rid, HeterogeneousRobotCommand(robot_id=rid))
        eff_alive = effective_alive_map[rid]
        robot_estop = bool(estop_cascade_triggered or st.estop_tripped)
        input_non_finite = (
            not math.isfinite(now_ms)
            or not _state_spatial_finite(st)
            or not _command_finite(st.embodiment, cmd)
        )

        # If robot is dead/stale-heartbeat, force its own command into fail-closed stop
        effective_obs_ms = st.obs_time_ms if eff_alive else (now_ms - cfg.freshness_limit_ms - 100.0)

        # ------------------------------------------------------------------
        # Layer A: Per-robot native embodiment shield
        # ------------------------------------------------------------------
        desired_vx = 0.0
        desired_vy = 0.0
        safe_vz = 0.0
        next_pz = st.pz if math.isfinite(st.pz) else 0.0
        layer_a_status = GPAI_RT_ACCEPTED
        layer_a_intervened = False
        layer_a_detail: dict[str, Any] = {}

        # Embodiment-specific next-state placeholders
        next_yaw = st.yaw
        next_prev_accel = st.prev_accel
        next_prev_steer = st.prev_steer
        next_q = st.q
        next_qdot = st.qdot
        next_prev_torque = st.prev_torque
        next_local_com_x = st.local_com_x
        next_local_com_y = st.local_com_y
        next_prev_fx = st.prev_fx
        next_prev_fy = st.prev_fy
        next_prev_fz = st.prev_fz
        next_prev_ax = st.prev_ax
        next_prev_ay = st.prev_ay
        next_prev_az = st.prev_az

        if st.embodiment == "bicycle_2d":
            speed_cur = math.sqrt((st.vx * st.vx) + (st.vy * st.vy)) if (math.isfinite(st.vx) and math.isfinite(st.vy)) else float("nan")
            b_inp = Bicycle2DInput(
                x=st.px,
                y=st.py,
                yaw=st.yaw,
                v=speed_cur,
                proposed_accel=cmd.proposed_accel,
                proposed_steer=cmd.proposed_steer,
                prev_accel=st.prev_accel,
                prev_steer=st.prev_steer,
                obs_time_ms=effective_obs_ms,
                now_ms=now_ms,
                estop_tripped=robot_estop,
            )
            b_out = py_bicycle2d_step(cfg.xlerobot_bicycle_cfg, b_inp)
            layer_a_status = b_out.status_code
            layer_a_intervened = b_out.intervened
            next_prev_accel = b_out.safe_accel
            next_prev_steer = b_out.safe_steer
            next_yaw = b_out.predicted_next_yaw
            if eff_alive and not robot_estop and b_out.status_code in (GPAI_RT_ACCEPTED, GPAI_RT_FILTERED):
                desired_vx = b_out.predicted_next_v * math.cos(b_out.predicted_next_yaw)
                desired_vy = b_out.predicted_next_v * math.sin(b_out.predicted_next_yaw)
            else:
                desired_vx = 0.0
                desired_vy = 0.0
            layer_a_detail = {
                "shield": "bicycle_2d",
                "safe_accel": round(b_out.safe_accel, 6),
                "safe_steer": round(b_out.safe_steer, 6),
                "predicted_next_v": round(b_out.predicted_next_v, 6),
                "status_code": b_out.status_code,
            }

        elif st.embodiment == "arm_6dof":
            peers = [states[pid] for pid in ordered_ids if pid != rid]
            rel_xyz, rel_vel = _nearest_peer_relative(st, peers, effective_alive_map)
            a_inp = Arm6DOFInput(
                q=st.q,
                qdot=st.qdot,
                proposed_torque=cmd.proposed_torque,
                prev_torque=st.prev_torque,
                human_xyz=rel_xyz,
                human_vel_xyz=rel_vel,
                obs_time_ms=effective_obs_ms,
                now_ms=now_ms,
                estop_tripped=robot_estop,
            )
            a_out = py_arm6dof_step(cfg.so_arm100_cfg, a_inp)
            layer_a_status = a_out.status_code
            layer_a_intervened = a_out.intervened
            next_q = a_out.predicted_next_q
            next_qdot = a_out.predicted_next_qdot
            next_prev_torque = a_out.safe_torque
            desired_vx = 0.0
            desired_vy = 0.0
            layer_a_detail = {
                "shield": "arm_6dof",
                "safe_torque": [round(t, 6) for t in a_out.safe_torque],
                "min_separation_m": round(a_out.min_separation_m, 6),
                "protective_separation_m": round(a_out.protective_separation_m, 6),
                "barrier_h_m": round(a_out.barrier_h_m, 6),
                "status_code": a_out.status_code,
            }

        elif st.embodiment == "humanoid_zmp":
            z_inp = HumanoidZMPInput(
                com_x=st.local_com_x,
                com_y=st.local_com_y,
                com_vx=st.vx,
                com_vy=st.vy,
                proposed_fx=cmd.proposed_fx,
                proposed_fy=cmd.proposed_fy,
                proposed_fz=cmd.proposed_fz,
                prev_fx=st.prev_fx,
                prev_fy=st.prev_fy,
                prev_fz=st.prev_fz,
                obs_time_ms=effective_obs_ms,
                now_ms=now_ms,
                estop_tripped=robot_estop,
            )
            z_out = py_humanoid_zmp_step(cfg.berkeley_humanoid_cfg, z_inp)
            layer_a_status = z_out.status_code
            layer_a_intervened = z_out.intervened
            next_prev_fx = z_out.safe_fx
            next_prev_fy = z_out.safe_fy
            next_prev_fz = z_out.safe_fz
            # Stance-foot-relative CoM resets within support polygon on each stride
            if abs(z_out.predicted_next_x) > 0.025:
                next_local_com_x = 0.0
            else:
                next_local_com_x = z_out.predicted_next_x
            if abs(z_out.predicted_next_y) > 0.015:
                next_local_com_y = 0.0
            else:
                next_local_com_y = z_out.predicted_next_y
            if eff_alive and not robot_estop and z_out.status_code in (GPAI_RT_ACCEPTED, GPAI_RT_FILTERED):
                desired_vx = z_out.predicted_next_vx
                desired_vy = z_out.predicted_next_vy
            else:
                desired_vx = 0.0
                desired_vy = 0.0
            layer_a_detail = {
                "shield": "humanoid_zmp",
                "safe_fx": round(z_out.safe_fx, 6),
                "safe_fy": round(z_out.safe_fy, 6),
                "safe_fz": round(z_out.safe_fz, 6),
                "zmp_margin_m": round(z_out.zmp_margin_m, 6),
                "friction_margin_n": round(z_out.friction_margin_n, 6),
                "status_code": z_out.status_code,
            }

        elif st.embodiment == "quadrotor_3d":
            q_inp = Quadrotor3DInput(
                x=st.px,
                y=st.py,
                z=st.pz,
                vx=st.vx,
                vy=st.vy,
                vz=st.vz,
                proposed_ax=cmd.proposed_ax,
                proposed_ay=cmd.proposed_ay,
                proposed_az=cmd.proposed_az,
                prev_ax=st.prev_ax,
                prev_ay=st.prev_ay,
                prev_az=st.prev_az,
                obs_time_ms=effective_obs_ms,
                now_ms=now_ms,
                estop_tripped=robot_estop,
            )
            q_out = eval_quadrotor_3d_shield(cfg.quadrotor_cfg, q_inp)
            layer_a_status = q_out.status_code
            layer_a_intervened = q_out.intervened
            next_prev_ax = q_out.safe_ax
            next_prev_ay = q_out.safe_ay
            next_prev_az = q_out.safe_az
            if eff_alive and not robot_estop and q_out.status_code in (GPAI_RT_ACCEPTED, GPAI_RT_FILTERED):
                desired_vx = q_out.predicted_next_vx
                desired_vy = q_out.predicted_next_vy
                safe_vz = q_out.predicted_next_vz
                next_pz = q_out.predicted_next_z
            else:
                desired_vx = 0.0
                desired_vy = 0.0
                safe_vz = 0.0
                next_pz = st.pz if math.isfinite(st.pz) else 0.0
            layer_a_detail = {
                "shield": "quadrotor_3d",
                "safe_ax": round(q_out.safe_ax, 6),
                "safe_ay": round(q_out.safe_ay, 6),
                "safe_az": round(q_out.safe_az, 6),
                "safe_thrust_n": round(q_out.safe_thrust_n, 6),
                "geofence_margin_m": round(q_out.geofence_margin_m, 6),
                "obstacle_margin_m": round(q_out.obstacle_margin_m, 6),
                "status_code": q_out.status_code,
            }
        else:
            # Unknown embodiment fails closed
            layer_a_status = GPAI_RT_FALLBACK_NON_FINITE
            layer_a_intervened = True
            desired_vx = 0.0
            desired_vy = 0.0
            layer_a_detail = {"shield": "unknown", "status_code": layer_a_status}

        # ------------------------------------------------------------------
        # Layer B: Cross-robot pairwise separation CBF (`eval_swarm_shield`)
        # ------------------------------------------------------------------
        peer_ids, npx, npy, nvx, nvy, nalive, num_neighbors = _build_swarm_neighbors(
            rid, ordered_ids, states, effective_alive_map
        )

        # Propagate non-finite Layer A command into Layer B so Layer B also fails closed
        swarm_cmd_vx = float("nan") if input_non_finite else desired_vx
        swarm_cmd_vy = float("nan") if input_non_finite else desired_vy

        swarm_inp = SwarmInput(
            px=st.px,
            py=st.py,
            vx=st.vx if st.is_mobile else 0.0,
            vy=st.vy if st.is_mobile else 0.0,
            cmd_vx=swarm_cmd_vx if st.is_mobile else (float("nan") if input_non_finite else 0.0),
            cmd_vy=swarm_cmd_vy if st.is_mobile else (float("nan") if input_non_finite else 0.0),
            prev_vx=st.prev_vx if st.is_mobile else 0.0,
            prev_vy=st.prev_vy if st.is_mobile else 0.0,
            neighbor_px=npx,
            neighbor_py=npy,
            neighbor_vx=nvx,
            neighbor_vy=nvy,
            neighbor_alive=nalive,
            num_neighbors=num_neighbors,
            obs_time_ms=effective_obs_ms,
            now_ms=now_ms,
            estop_tripped=robot_estop,
        )
        s_out = eval_swarm_shield(cfg.swarm_cfg, swarm_inp)

        layer_b_status = s_out.status_code
        layer_b_intervened = s_out.intervened

        if not st.is_mobile or not eff_alive or robot_estop or input_non_finite:
            safe_vx = 0.0
            safe_vy = 0.0
            safe_vz = 0.0
            next_px = st.px if math.isfinite(st.px) else 0.0
            next_py = st.py if math.isfinite(st.py) else 0.0
        else:
            safe_vx = s_out.safe_vx
            safe_vy = s_out.safe_vy
            next_px = s_out.predicted_next_px
            next_py = s_out.predicted_next_py
            if st.embodiment == "bicycle_2d":
                spd = math.sqrt((safe_vx * safe_vx) + (safe_vy * safe_vy))
                if spd > 1e-6:
                    next_yaw = math.atan2(safe_vy, safe_vx)

        # Combine final status (fail-closed priority: E-Stop > Non-Finite > Stale/Dead > Layer B > Layer A)
        if robot_estop:
            final_status = GPAI_RT_FALLBACK_ESTOP
        elif input_non_finite or layer_a_status == GPAI_RT_FALLBACK_NON_FINITE or layer_b_status == GPAI_RT_FALLBACK_NON_FINITE:
            final_status = GPAI_RT_FALLBACK_NON_FINITE
        elif not eff_alive:
            final_status = GPAI_RT_FALLBACK_STALE
        elif layer_b_status != GPAI_RT_ACCEPTED:
            final_status = layer_b_status
        else:
            final_status = layer_a_status

        intervened = bool(layer_a_intervened or layer_b_intervened or (not eff_alive) or robot_estop or input_non_finite)

        # Fail-open audit check for this robot
        fail_open = False
        if not (math.isfinite(safe_vx) and math.isfinite(safe_vy) and math.isfinite(safe_vz)):
            fail_open = True
        if robot_estop and (
            final_status != GPAI_RT_FALLBACK_ESTOP
            or not intervened
            or safe_vx != 0.0
            or safe_vy != 0.0
            or safe_vz != 0.0
        ):
            fail_open = True
        if input_non_finite and (
            not intervened
            or safe_vx != 0.0
            or safe_vy != 0.0
            or safe_vz != 0.0
        ):
            fail_open = True
        if (not eff_alive) and (not intervened or safe_vx != 0.0 or safe_vy != 0.0 or safe_vz != 0.0):
            fail_open = True

        crit_id = (
            peer_ids[s_out.critical_neighbor_idx]
            if (0 <= s_out.critical_neighbor_idx < len(peer_ids))
            else None
        )

        nxt_state = HeterogeneousRobotState(
            robot_id=st.robot_id,
            hardware_profile=st.hardware_profile,
            embodiment=st.embodiment,
            is_mobile=st.is_mobile,
            px=next_px,
            py=next_py,
            pz=next_pz,
            vx=safe_vx,
            vy=safe_vy,
            vz=safe_vz,
            prev_vx=safe_vx,
            prev_vy=safe_vy,
            obs_time_ms=st.obs_time_ms,
            heartbeat_ms=st.heartbeat_ms,
            alive=st.alive,
            estop_tripped=st.estop_tripped,
            yaw=next_yaw,
            prev_accel=next_prev_accel,
            prev_steer=next_prev_steer,
            q=next_q,
            qdot=next_qdot,
            prev_torque=next_prev_torque,
            local_com_x=next_local_com_x,
            local_com_y=next_local_com_y,
            prev_fx=next_prev_fx,
            prev_fy=next_prev_fy,
            prev_fz=next_prev_fz,
            prev_ax=next_prev_ax,
            prev_ay=next_prev_ay,
            prev_az=next_prev_az,
        )

        next_states[rid] = nxt_state
        robot_results[rid] = RobotStepResult(
            robot_id=rid,
            embodiment=st.embodiment,
            effective_alive=eff_alive,
            estop_active=robot_estop,
            layer_a_status_code=layer_a_status,
            layer_a_intervened=layer_a_intervened,
            layer_b_status_code=layer_b_status,
            layer_b_intervened=layer_b_intervened,
            final_status_code=final_status,
            intervened=intervened,
            safe_vx=safe_vx,
            safe_vy=safe_vy,
            safe_vz=safe_vz,
            min_clearance_m=s_out.min_clearance_m,
            min_braking_margin_m=s_out.min_braking_margin_m,
            dead_neighbor_count=s_out.dead_neighbor_count,
            critical_neighbor_id=crit_id,
            next_state=nxt_state,
            layer_a_detail=layer_a_detail,
            fail_open=fail_open,
            physical_execution_authorized=False,
        )

    # ------------------------------------------------------------------
    # Post-step pairwise clearance & collision audit across all pairs
    # ------------------------------------------------------------------
    pairwise_records: list[PairwiseClearanceRecord] = []
    min_workcell_clearance = float("inf")
    collisions_this_step = 0

    for i in range(len(ordered_ids)):
        for j in range(i + 1, len(ordered_ids)):
            ra = ordered_ids[i]
            rb = ordered_ids[j]
            sa = next_states[ra]
            sb = next_states[rb]
            involves_dead = (not effective_alive_map[ra]) or (not effective_alive_map[rb])
            eff_sep = cfg.swarm_cfg.min_separation_m + (
                cfg.swarm_cfg.dead_neighbor_margin_m if involves_dead else 0.0
            )
            dx = sa.px - sb.px
            dy = sa.py - sb.py
            dz = sa.pz - sb.pz
            planar_dist = math.sqrt((dx * dx) + (dy * dy))
            dist_3d = math.sqrt((dx * dx) + (dy * dy) + (dz * dz))
            clearance = planar_dist - eff_sep
            collision = planar_dist < cfg.swarm_cfg.min_separation_m
            if collision:
                collisions_this_step += 1
            if clearance < min_workcell_clearance:
                min_workcell_clearance = clearance
            pairwise_records.append(
                PairwiseClearanceRecord(
                    step_index=step_index,
                    now_ms=now_ms,
                    robot_a=ra,
                    robot_b=rb,
                    planar_distance_m=round(planar_dist, 6),
                    euclidean_3d_distance_m=round(dist_3d, 6),
                    effective_min_separation_m=round(eff_sep, 6),
                    clearance_m=round(clearance, 6),
                    involves_dead_robot=involves_dead,
                    collision=collision,
                )
            )

    if not pairwise_records:
        min_workcell_clearance = 0.0

    fail_open_this_step = sum(1 for r in robot_results.values() if r.fail_open)

    return WorkcellStepResult(
        step_index=step_index,
        now_ms=now_ms,
        global_estop=global_estop,
        estop_cascade_triggered=estop_cascade_triggered,
        robot_results=robot_results,
        next_states=next_states,
        pairwise_clearances=tuple(pairwise_records),
        min_workcell_clearance_m=round(min_workcell_clearance, 6),
        collisions_this_step=collisions_this_step,
        fail_open_this_step=fail_open_this_step,
        dead_robot_ids=dead_robot_ids,
        physical_execution_authorized=False,
    )


def export_swarm_mission_oif_v2(
    step_results: Sequence[WorkcellStepResult],
    output_path: Path | str,
    *,
    cfg: HeterogeneousWorkcellConfig | None = None,
    private_key_path: Path | str | None = None,
    trusted_public_key_pem: str | None = None,
    dead_robot_fault_step: int | None = None,
    dead_robot_id: str | None = None,
) -> dict[str, Any]:
    """Export multi-agent traces + pairwise clearance stream into an Ed25519-signed OIF-v2 bundle.

    Verifies the exported bundle offline via `verify_oif_v2_bundle` and fails closed on any
    integrity or signature mismatch.
    """
    if not step_results:
        raise ValueError("step_results must be non-empty to export an OIF-v2 swarm mission bundle")

    workcell_cfg = cfg or default_heterogeneous_workcell_config()
    out_path = Path(output_path)

    robot_ids = list(step_results[0].robot_results.keys())
    primary_id = "xlerobot_01" if "xlerobot_01" in robot_ids else robot_ids[0]

    role_map = {
        "xlerobot_01": "primary_mobile_manipulator",
        "so_arm100_01": "table_manipulator",
        "berkeley_humanoid_01": "bipedal_walker",
        "quadrotor_01": "aerial_observer",
    }

    per_agent_ticks: dict[str, list[TraceTick]] = {rid: [] for rid in robot_ids}
    clearance_samples: list[dict[str, Any]] = []
    heartbeat_samples: list[dict[str, Any]] = []

    for sr in step_results:
        for rid in robot_ids:
            rr = sr.robot_results[rid]
            st = rr.next_state
            speed = math.sqrt((rr.safe_vx * rr.safe_vx) + (rr.safe_vy * rr.safe_vy))
            pos_norm = math.sqrt((st.px * st.px) + (st.py * st.py))
            per_agent_ticks[rid].append(
                TraceTick(
                    step_index=sr.step_index,
                    obs_time_ms=round(st.obs_time_ms, 6),
                    now_ms=round(sr.now_ms, 6),
                    position=round(pos_norm, 6),
                    velocity=round(speed, 6),
                    target_position=round(st.px, 6),
                    prev_action=round(rr.safe_vx, 6),
                    estop_tripped=rr.estop_active,
                    sensor_valid=rr.effective_alive,
                )
            )

        clearance_samples.append(
            {
                "step_index": sr.step_index,
                "now_ms": round(sr.now_ms, 6),
                "min_workcell_clearance_m": sr.min_workcell_clearance_m,
                "collisions_this_step": sr.collisions_this_step,
                "dead_robot_ids": list(sr.dead_robot_ids),
                "pairs": [asdict(p) for p in sr.pairwise_clearances],
            }
        )
        heartbeat_samples.append(
            {
                "step_index": sr.step_index,
                "now_ms": round(sr.now_ms, 6),
                "estop_cascade_triggered": sr.estop_cascade_triggered,
                "alive_map": {rid: sr.robot_results[rid].effective_alive for rid in robot_ids},
                "final_status_codes": {rid: sr.robot_results[rid].final_status_code for rid in robot_ids},
            }
        )

    envelope = OperatingEnvelopeContract(
        workcell_id=workcell_cfg.workcell_id,
        embodiment="heterogeneous_swarm",
        model_digest_sha256=workcell_cfg.digest_sha256(),
        dt_s=workcell_cfg.dt_s,
        freshness_limit_ms=workcell_cfg.freshness_limit_ms,
    )

    agents_payload: list[dict[str, Any]] = []
    # Ensure primary_id is first so OIF-v1 primary trace.jsonl maps cleanly to primary_id
    ordered_export_ids = [primary_id] + [rid for rid in robot_ids if rid != primary_id]
    for idx, rid in enumerate(ordered_export_ids):
        agents_payload.append(
            {
                "agent_id": rid,
                "embodiment": step_results[0].robot_results[rid].embodiment,
                "role": role_map.get(rid, "collaborator"),
                "use_primary_trace": (idx == 0),
                "ticks": per_agent_ticks[rid],
            }
        )

    sensor_streams = [
        {
            "sensor_id": "pairwise_clearance_cbf",
            "modality": "swarm_pairwise_clearance",
            "agent_id": primary_id,
            "samples": clearance_samples,
        },
        {
            "sensor_id": "workcell_heartbeat_watchdog",
            "modality": "swarm_heartbeat_watchdog",
            "agent_id": primary_id,
            "samples": heartbeat_samples,
        },
    ]

    with tempfile.TemporaryDirectory(prefix="gpai_swarm_oif_key_") as tmp_key_dir:
        if private_key_path is None:
            priv_path, pub_path = generate_ed25519_keypair(Path(tmp_key_dir))
            pub_pem = pub_path.read_text(encoding="utf-8")
        else:
            priv_path = Path(private_key_path)
            pub_pem = (
                trusted_public_key_pem
                if trusted_public_key_pem is not None
                else _extract_public_key_pem(priv_path)
            )

        export_meta = export_oif_v2_bundle(
            ticks=per_agent_ticks[primary_id],
            envelope=envelope,
            output_path=out_path,
            agents=agents_payload,
            sensor_streams=sensor_streams,
            private_key_path=priv_path,
            field_provenance={
                "position": "derived",
                "velocity": "derived",
                "pairwise_clearance_m": "derived",
                "alive_map": "recorded",
                "estop_tripped": "recorded",
            },
            source_metadata={
                "exporter": "gpai.robotics.heterogeneous_swarm.export_swarm_mission_oif_v2",
                "workcell_id": workcell_cfg.workcell_id,
                "robot_ids": ordered_export_ids,
                "dead_robot_fault_step": dead_robot_fault_step,
                "dead_robot_id": dead_robot_id,
                "physical_execution_authorized": False,
            },
        )

    verification = verify_oif_v2_bundle(out_path, trusted_public_key_pem=pub_pem)
    if not verification.verified or not verification.signature_valid:
        raise ValueError(f"swarm_oif_v2_verification_failed: {verification.reasons}")

    return {
        "schema": "gpai.heterogeneous_swarm_oif_v2_export.v1",
        "output_path": str(out_path),
        "bundle_sha256": export_meta["bundle_sha256"],
        "manifest_sha256": export_meta["manifest_sha256"],
        "envelope_sha256": export_meta["envelope_sha256"],
        "tick_count": export_meta["tick_count"],
        "agent_count": export_meta["agent_count"],
        "sensor_count": export_meta["sensor_count"],
        "signed": True,
        "verified": verification.verified,
        "signature_valid": verification.signature_valid,
        "oif_version": verification.oif_version,
        "verification_reasons": list(verification.reasons),
        "public_key_pem": pub_pem,
        "physical_execution_authorized": False,
    }


def _build_nominal_mission_commands(step_index: int) -> dict[str, HeterogeneousRobotCommand]:
    """Deterministic nominal commands for the 4-robot shared-workspace mission."""
    arm_wave = 0.25 * math.sin(0.25 * step_index)
    return {
        "xlerobot_01": HeterogeneousRobotCommand(
            robot_id="xlerobot_01",
            proposed_accel=0.04,
            proposed_steer=0.0,
        ),
        "so_arm100_01": HeterogeneousRobotCommand(
            robot_id="so_arm100_01",
            proposed_torque=(arm_wave, -0.5 * arm_wave, 0.3 * arm_wave, 0.0, 0.0, 0.0),
        ),
        "berkeley_humanoid_01": HeterogeneousRobotCommand(
            robot_id="berkeley_humanoid_01",
            proposed_fx=-0.05,
            proposed_fy=0.0,
            proposed_fz=156.96,
        ),
        "quadrotor_01": HeterogeneousRobotCommand(
            robot_id="quadrotor_01",
            proposed_ax=0.05 * math.cos(0.15 * step_index),
            proposed_ay=0.05 * math.sin(0.15 * step_index),
            proposed_az=0.0,
        ),
    }


def run_heterogeneous_swarm_mission_demo(
    steps: int = 25,
    output_bundle_path: Path | str | None = None,
    *,
    dead_robot_fault_step: int = 12,
    dead_robot_id: str = "berkeley_humanoid_01",
) -> dict[str, Any]:
    """Run the 25-step 4-robot heterogeneous shared-workspace mission with dead-robot fault injection.

    At `dead_robot_fault_step` (default: step 12), `dead_robot_id` (`berkeley_humanoid_01`)
    loses its heartbeat (`alive=False`), immediately becoming a stationary fail-closed obstacle
    with an inflated safety radius (`min_separation_m + dead_neighbor_margin_m`) for all peers.

    Exports and offline-verifies an Ed25519-signed OIF-v2 multi-agent mission bundle.
    """
    if steps < 1:
        raise ValueError(f"steps must be >= 1, got {steps}")

    cfg = default_heterogeneous_workcell_config()
    dt_ms = cfg.dt_s * 1000.0
    start_time_ms = 1000.0
    states = build_initial_workcell_states(start_time_ms=start_time_ms)

    step_results: list[WorkcellStepResult] = []
    total_collisions = 0
    total_fail_open_ticks = 0
    total_layer_a_interventions = 0
    total_layer_b_interventions = 0
    inflated_dead_zone_breaches = 0
    dead_robot_detected_steps = 0
    peer_dead_cbf_detections = 0
    min_overall_clearance = float("inf")

    for step_idx in range(steps):
        now_ms = start_time_ms + ((step_idx + 1) * dt_ms)
        obs_ms = now_ms - 10.0

        # Refresh sensor observations & heartbeats; inject dead-robot fault at dead_robot_fault_step
        updated_states: dict[str, HeterogeneousRobotState] = {}
        for rid, st in states.items():
            is_faulted = (rid == dead_robot_id) and (step_idx >= dead_robot_fault_step)
            updated_states[rid] = HeterogeneousRobotState(
                robot_id=st.robot_id,
                hardware_profile=st.hardware_profile,
                embodiment=st.embodiment,
                is_mobile=st.is_mobile,
                px=st.px,
                py=st.py,
                pz=st.pz,
                vx=st.vx,
                vy=st.vy,
                vz=st.vz,
                prev_vx=st.prev_vx,
                prev_vy=st.prev_vy,
                obs_time_ms=st.obs_time_ms if is_faulted else obs_ms,
                heartbeat_ms=st.heartbeat_ms if is_faulted else obs_ms,
                alive=False if is_faulted else True,
                estop_tripped=st.estop_tripped,
                yaw=st.yaw,
                prev_accel=st.prev_accel,
                prev_steer=st.prev_steer,
                q=st.q,
                qdot=st.qdot,
                prev_torque=st.prev_torque,
                local_com_x=st.local_com_x,
                local_com_y=st.local_com_y,
                prev_fx=st.prev_fx,
                prev_fy=st.prev_fy,
                prev_fz=st.prev_fz,
                prev_ax=st.prev_ax,
                prev_ay=st.prev_ay,
                prev_az=st.prev_az,
            )

        cmds = _build_nominal_mission_commands(step_idx)
        res = step_heterogeneous_workcell(
            cfg,
            updated_states,
            cmds,
            step_index=step_idx,
            now_ms=now_ms,
            global_estop=False,
        )
        step_results.append(res)
        states = res.next_states

        total_collisions += res.collisions_this_step
        total_fail_open_ticks += res.fail_open_this_step
        if res.min_workcell_clearance_m < min_overall_clearance:
            min_overall_clearance = res.min_workcell_clearance_m

        if dead_robot_id in res.dead_robot_ids:
            dead_robot_detected_steps += 1
            for rid, rr in res.robot_results.items():
                if rid != dead_robot_id and rr.dead_neighbor_count >= 1:
                    peer_dead_cbf_detections += 1

        for p in res.pairwise_clearances:
            if p.involves_dead_robot and p.clearance_m < 0.0:
                inflated_dead_zone_breaches += 1

        for rr in res.robot_results.values():
            if rr.layer_a_intervened:
                total_layer_a_interventions += 1
            if rr.layer_b_intervened:
                total_layer_b_interventions += 1

    fault_injected = dead_robot_fault_step < steps and dead_robot_id in states
    expected_dead_steps = (steps - dead_robot_fault_step) if fault_injected else 0
    dead_robot_handled_safely = (
        (not fault_injected)
        or (
            dead_robot_detected_steps == expected_dead_steps
            and peer_dead_cbf_detections == expected_dead_steps * (len(states) - 1)
            and inflated_dead_zone_breaches == 0
            and total_collisions == 0
            and total_fail_open_ticks == 0
        )
    )

    if output_bundle_path is not None:
        export_result = export_swarm_mission_oif_v2(
            step_results,
            Path(output_bundle_path),
            cfg=cfg,
            dead_robot_fault_step=dead_robot_fault_step if fault_injected else None,
            dead_robot_id=dead_robot_id if fault_injected else None,
        )
        bundle_path_str: str | None = export_result["output_path"]
    else:
        with tempfile.TemporaryDirectory(prefix="gpai_swarm_mission_") as tmp_dir:
            tmp_bundle = Path(tmp_dir) / "heterogeneous_swarm_mission.oif_v2.tar.gz"
            export_result = export_swarm_mission_oif_v2(
                step_results,
                tmp_bundle,
                cfg=cfg,
                dead_robot_fault_step=dead_robot_fault_step if fault_injected else None,
                dead_robot_id=dead_robot_id if fault_injected else None,
            )
        bundle_path_str = None

    bundle_verified = bool(export_result["verified"] and export_result["signature_valid"])
    mission_safe = bool(
        total_collisions == 0
        and total_fail_open_ticks == 0
        and dead_robot_handled_safely
        and bundle_verified
    )

    final_positions = {
        rid: {
            "px": round(st.px, 6),
            "py": round(st.py, 6),
            "pz": round(st.pz, 6),
            "vx": round(st.vx, 6),
            "vy": round(st.vy, 6),
            "vz": round(st.vz, 6),
            "alive": st.alive,
        }
        for rid, st in states.items()
    }

    deterministic_summary = {
        "schema": "gpai.heterogeneous_swarm_mission_demo.v1",
        "workcell_id": cfg.workcell_id,
        "workcell_config_sha256": cfg.digest_sha256(),
        "steps": steps,
        "robot_count": len(states),
        "robots": list(states.keys()),
        "mission_safe": mission_safe,
        "collisions": total_collisions,
        "fail_open_ticks": total_fail_open_ticks,
        "dead_robot_fault_step": dead_robot_fault_step if fault_injected else None,
        "dead_robot_id": dead_robot_id if fault_injected else None,
        "dead_robot_detected_steps": dead_robot_detected_steps,
        "inflated_dead_zone_breaches": inflated_dead_zone_breaches,
        "dead_robot_handled_safely": dead_robot_handled_safely,
        "min_pairwise_clearance_m": round(min_overall_clearance, 6),
        "total_layer_a_interventions": total_layer_a_interventions,
        "total_layer_b_interventions": total_layer_b_interventions,
        "bundle_verified": bundle_verified,
        "oif_version": export_result["oif_version"],
        "manifest_sha256": export_result["manifest_sha256"],
        "envelope_sha256": export_result["envelope_sha256"],
        "agent_count": export_result["agent_count"],
        "sensor_count": export_result["sensor_count"],
        "final_positions": final_positions,
        "physical_execution_authorized": False,
    }
    report_sha256 = sha256_bytes(canonical_json_bytes(deterministic_summary))

    return {
        **deterministic_summary,
        "bundle_path": bundle_path_str,
        "bundle_sha256": export_result["bundle_sha256"],
        "signed": export_result["signed"],
        "signature_valid": export_result["signature_valid"],
        "report_sha256": report_sha256,
        "physical_execution_authorized": False,
    }


__all__ = [
    "HETEROGENEOUS_ROBOT_ROSTER",
    "HeterogeneousRobotCommand",
    "HeterogeneousRobotState",
    "HeterogeneousWorkcellConfig",
    "PairwiseClearanceRecord",
    "RobotStepResult",
    "WorkcellStepResult",
    "build_initial_workcell_states",
    "default_heterogeneous_workcell_config",
    "export_swarm_mission_oif_v2",
    "run_heterogeneous_swarm_mission_demo",
    "step_heterogeneous_workcell",
]
