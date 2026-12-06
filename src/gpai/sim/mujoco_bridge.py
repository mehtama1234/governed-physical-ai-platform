"""MuJoCo & Isaac Sim Trajectory-to-OIF-v2 Live Bridge Recorder (GPAI v35.0.0, WS3).

Zero third-party Python runtime dependencies (stdlib only + optional `mujoco` hook
when installed, and optional `openssl` CLI for Ed25519 OIF-v2 bundle signatures).

Provides:
  - `MuJoCoBridgeConfig`: immutable bridge configuration enforcing
    `physical_execution_authorized=False`.
  - `SimBridgeFrame`: canonical per-step simulation frame captured from MuJoCo,
    Isaac Sim, or the deterministic pure-Python physics fallback.
  - `MuJoCoOIFRecorder`: live trajectory recorder supporting:
      1. Live MuJoCo step hooks (`record_mujoco_step(mj_model, mj_data, ...)`),
      2. Live Isaac Sim step hooks (`record_isaac_step(state_dict)`),
      3. Deterministic pure-Python fallbacks for zero-dep CI:
         - `arm_6dof` (URDF 6-DOF rigid-body arm + ISO/TS 15066 CBF),
         - `pendulum` (rigid-body damped pendulum),
         - `rigid_body_1d` (1D rigid-body slider with end-stop contact),
      4. Signed multi-sensor OIF-v2 `.tar.gz` bundle export (`export_oif_v2`)
         verifiable offline via `gpai.release.oif_v2_ingest.verify_oif_v2_bundle`.
  - `run_mujoco_bridge_demo`: end-to-end deterministic demo that runs an episode,
    exports a signed OIF-v2 multi-sensor bundle, and verifies it offline.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import importlib.util
import math
from pathlib import Path
from typing import Any

from gpai.control.manipulator_cbf import (
    HumanOperatorState,
    ManipulatorCBFFilter,
    ManipulatorSSMConfig,
)
from gpai.release.oif_v2_ingest import export_oif_v2_bundle, verify_oif_v2_bundle
from gpai.release.policy_diff import OperatingEnvelopeContract, TraceTick
from gpai.sim.physics3d import (
    Deterministic3DPhysicsEngine,
    Sim3DState,
    export_openusd_stage,
)
from gpai.sim.urdf_loader import default_industrial_6dof_urdf

HAS_MUJOCO = importlib.util.find_spec("mujoco") is not None

_VALID_MODES = frozenset({"arm_6dof", "pendulum", "rigid_body_1d"})
_VALID_PLATFORMS = frozenset({"mujoco", "isaac_sim"})


@dataclass(frozen=True)
class MuJoCoBridgeConfig:
    """Immutable configuration for `MuJoCoOIFRecorder`."""

    workcell_id: str = "mujoco-workcell-01"
    sim_platform: str = "mujoco"  # "mujoco" | "isaac_sim"
    mode: str = "arm_6dof"  # "arm_6dof" | "pendulum" | "rigid_body_1d"
    dt_s: float = 0.05
    freshness_limit_ms: float = 100.0
    max_safe_contact_force_n: float = 50.0
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError(
                "Claim boundary violation: physical_execution_authorized must remain False"
            )
        if self.mode not in _VALID_MODES:
            raise ValueError(f"Unsupported mode {self.mode!r}; expected one of {sorted(_VALID_MODES)}")
        if self.sim_platform not in _VALID_PLATFORMS:
            raise ValueError(
                f"Unsupported sim_platform {self.sim_platform!r}; expected one of {sorted(_VALID_PLATFORMS)}"
            )
        if not math.isfinite(self.dt_s) or self.dt_s <= 0.0:
            raise ValueError("dt_s must be finite and > 0")


@dataclass(frozen=True)
class SimBridgeFrame:
    """Normalized single-step simulation snapshot for OIF-v2 multi-sensor recording."""

    step_index: int
    sim_time_s: float
    qpos: tuple[float, ...]
    qvel: tuple[float, ...]
    ctrl: tuple[float, ...]
    ee_position_m: tuple[float, float, float]
    contact_force_n: float
    min_human_clearance_m: float
    estop_tripped: bool = False
    sensor_valid: bool = True
    backend_name: str = "pure-python-deterministic"


def _as_float_tuple(seq: Any, fallback: tuple[float, ...] = (0.0,)) -> tuple[float, ...]:
    if seq is None:
        return fallback
    try:
        vals = tuple(round(float(v), 6) for v in seq)
        return vals if vals else fallback
    except TypeError:
        return (round(float(seq), 6),)


class MuJoCoOIFRecorder:
    """Live MuJoCo / Isaac Sim trajectory-to-OIF-v2 multi-sensor bundle recorder."""

    def __init__(self, config: MuJoCoBridgeConfig | None = None) -> None:
        self.config = config or MuJoCoBridgeConfig()
        self.mujoco_available = HAS_MUJOCO
        self._native_mujoco_active = False

        # Deterministic pure-Python fallback state
        self._step_index = 0
        self._sim_time_s = 0.0
        self._prev_action0 = 0.0

        # Mode-specific deterministic physics engines
        self._urdf_model = default_industrial_6dof_urdf()
        self._engine3d = Deterministic3DPhysicsEngine(
            model=self._urdf_model,
            max_safe_contact_force_n=self.config.max_safe_contact_force_n,
        )
        self._cbf = ManipulatorCBFFilter(
            config=ManipulatorSSMConfig(dt_s=self.config.dt_s),
            urdf_model=self._urdf_model,
        )
        self._last_sim3d_state: Sim3DState = self._engine3d.reset()

        # Pendulum & 1D rigid-body fallback state
        self._pend_theta = 0.25
        self._pend_omega = 0.0
        self._slider_x = 0.0
        self._slider_v = 0.0

        # Recorded OIF-v2 trace & multi-sensor streams
        self._frames: list[SimBridgeFrame] = []
        self._ticks: list[TraceTick] = []
        self._joint_samples: list[dict[str, Any]] = []
        self._ee_samples: list[dict[str, Any]] = []
        self._contact_samples: list[dict[str, Any]] = []
        self._clock_samples: list[dict[str, Any]] = []

    @property
    def native_mujoco_active(self) -> bool:
        return self._native_mujoco_active

    @property
    def backend_name(self) -> str:
        if self._native_mujoco_active:
            return "mujoco-native"
        if self.config.sim_platform == "isaac_sim":
            return f"isaac-sim-fallback-{self.config.mode}"
        return f"mujoco-fallback-{self.config.mode}"

    @property
    def frames(self) -> tuple[SimBridgeFrame, ...]:
        return tuple(self._frames)

    def reset(
        self,
        *,
        initial_q: tuple[float, ...] | None = None,
        human_pos: tuple[float, float, float] = (0.85, 0.30, 0.55),
    ) -> None:
        self._step_index = 0
        self._sim_time_s = 0.0
        self._prev_action0 = 0.0
        self._native_mujoco_active = False
        self._last_sim3d_state = self._engine3d.reset(initial_q=initial_q, human_pos=human_pos)
        self._pend_theta = float(initial_q[0]) if initial_q else 0.25
        self._pend_omega = 0.0
        self._slider_x = float(initial_q[0]) if initial_q else 0.0
        self._slider_v = 0.0
        self._frames.clear()
        self._ticks.clear()
        self._joint_samples.clear()
        self._ee_samples.clear()
        self._contact_samples.clear()
        self._clock_samples.clear()

    def record_frame(self, frame: SimBridgeFrame) -> SimBridgeFrame:
        """Append a normalized simulation frame to the OIF-v2 trace and sensor streams."""
        sim_ms = round(frame.sim_time_s * 1000.0, 3)
        obs_ms = max(0.0, round(sim_ms - 5.0, 3))
        pos0 = float(frame.qpos[0]) if frame.qpos else 0.0
        vel0 = float(frame.qvel[0]) if frame.qvel else 0.0
        ctrl0 = float(frame.ctrl[0]) if frame.ctrl else 0.0

        tick = TraceTick(
            step_index=frame.step_index,
            obs_time_ms=obs_ms,
            now_ms=sim_ms,
            position=pos0,
            velocity=vel0,
            target_position=0.0,
            prev_action=self._prev_action0,
            estop_tripped=frame.estop_tripped,
            sensor_valid=frame.sensor_valid,
        )
        self._ticks.append(tick)
        self._frames.append(frame)

        self._joint_samples.append(
            {
                "step_index": frame.step_index,
                "sim_time_s": frame.sim_time_s,
                "qpos": list(frame.qpos),
                "qvel": list(frame.qvel),
                "ctrl": list(frame.ctrl),
            }
        )
        self._ee_samples.append(
            {
                "step_index": frame.step_index,
                "sim_time_s": frame.sim_time_s,
                "ee_position_m": list(frame.ee_position_m),
                "min_human_clearance_m": frame.min_human_clearance_m,
            }
        )
        self._contact_samples.append(
            {
                "step_index": frame.step_index,
                "sim_time_s": frame.sim_time_s,
                "contact_force_n": frame.contact_force_n,
                "unsafe_contact": frame.contact_force_n > self.config.max_safe_contact_force_n,
            }
        )
        self._clock_samples.append(
            {
                "step_index": frame.step_index,
                "sim_time_s": frame.sim_time_s,
                "sim_platform": self.config.sim_platform,
                "backend_name": frame.backend_name,
                "physical_execution_authorized": False,
            }
        )

        self._prev_action0 = ctrl0
        self._step_index = frame.step_index + 1
        self._sim_time_s = frame.sim_time_s
        return frame

    def record_mujoco_step(
        self,
        mj_model: Any,
        mj_data: Any,
        *,
        ctrl: tuple[float, ...] | None = None,
        estop_tripped: bool = False,
        sensor_valid: bool = True,
    ) -> SimBridgeFrame:
        """Live MuJoCo step hook extracting qpos/qvel/ctrl/xpos/contact forces from mjModel & mjData."""
        qpos = _as_float_tuple(getattr(mj_data, "qpos", (0.0,)))
        qvel = _as_float_tuple(getattr(mj_data, "qvel", (0.0,)))
        ctrl_vec = ctrl if ctrl is not None else _as_float_tuple(getattr(mj_data, "ctrl", (0.0,)))
        sim_time_s = round(float(getattr(mj_data, "time", self._step_index * self.config.dt_s)), 6)

        xpos = getattr(mj_data, "xpos", None)
        if xpos is not None and len(xpos) > 0:
            last_pos = xpos[-1]
            ee_pos = (
                round(float(last_pos[0]), 6),
                round(float(last_pos[1]), 6),
                round(float(last_pos[2]), 6),
            )
        else:
            ee_pos = (0.0, 0.0, 0.0)

        efc_force = getattr(mj_data, "efc_force", None)
        if efc_force is not None and len(efc_force) > 0:
            contact_force_n = round(max(abs(float(f)) for f in efc_force), 4)
        else:
            contact_force_n = round(float(getattr(mj_data, "max_contact_force_n", 0.0)), 4)

        min_clear = round(float(getattr(mj_data, "min_human_clearance_m", 1.0)), 6)

        if self.mujoco_available and type(mj_model).__module__.startswith("mujoco"):
            self._native_mujoco_active = True
            backend = "mujoco-native"
        else:
            backend = "mujoco-step-hook"

        frame = SimBridgeFrame(
            step_index=self._step_index,
            sim_time_s=sim_time_s,
            qpos=qpos,
            qvel=qvel,
            ctrl=ctrl_vec,
            ee_position_m=ee_pos,
            contact_force_n=contact_force_n,
            min_human_clearance_m=min_clear,
            estop_tripped=estop_tripped,
            sensor_valid=sensor_valid,
            backend_name=backend,
        )
        return self.record_frame(frame)

    def record_isaac_step(self, state: dict[str, Any]) -> SimBridgeFrame:
        """Live Isaac Sim / Omniverse physics step hook accepting standard state dicts."""
        qpos = _as_float_tuple(state.get("joint_positions", state.get("qpos", (0.0,))))
        qvel = _as_float_tuple(state.get("joint_velocities", state.get("qvel", (0.0,))))
        ctrl = _as_float_tuple(state.get("applied_efforts", state.get("ctrl", (0.0,))))
        ee_raw = _as_float_tuple(state.get("ee_position", (0.0, 0.0, 0.0)), (0.0, 0.0, 0.0))
        ee_pos = (
            ee_raw[0] if len(ee_raw) > 0 else 0.0,
            ee_raw[1] if len(ee_raw) > 1 else 0.0,
            ee_raw[2] if len(ee_raw) > 2 else 0.0,
        )
        sim_time_s = round(float(state.get("sim_time_s", self._step_index * self.config.dt_s)), 6)
        contact_force_n = round(float(state.get("contact_force_n", 0.0)), 4)
        min_clear = round(float(state.get("min_human_clearance_m", 1.0)), 6)

        frame = SimBridgeFrame(
            step_index=self._step_index,
            sim_time_s=sim_time_s,
            qpos=qpos,
            qvel=qvel,
            ctrl=ctrl,
            ee_position_m=ee_pos,
            contact_force_n=contact_force_n,
            min_human_clearance_m=min_clear,
            estop_tripped=bool(state.get("estop_tripped", False)),
            sensor_valid=bool(state.get("sensor_valid", True)),
            backend_name="isaac-sim-step-hook",
        )
        return self.record_frame(frame)

    def step_fallback(
        self,
        command: tuple[float, ...],
        *,
        human_pos: tuple[float, float, float] | None = None,
        estop_tripped: bool = False,
    ) -> SimBridgeFrame:
        """Advance the deterministic pure-Python rigid-body/pendulum/arm engine and record the frame."""
        dt = self.config.dt_s
        next_time = round((self._step_index + 1) * dt, 6)

        if self.config.mode == "arm_6dof":
            q_dot_prop = tuple(float(command[i]) if i < len(command) else 0.0 for i in range(6))
            h_pos = human_pos if human_pos is not None else self._last_sim3d_state.human_position_m
            if estop_tripped:
                safe_qdot = (0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
            else:
                cbf_res = self._cbf.filter_velocity(
                    q=self._last_sim3d_state.joint_positions_rad,
                    proposed_qdot=q_dot_prop,
                    human=HumanOperatorState(center_xyz=h_pos),
                    dt_s=dt,
                )
                safe_qdot = cbf_res.safe_qdot
            sim_state = self._engine3d.step(safe_qdot, dt_s=dt, human_pos=h_pos)
            self._last_sim3d_state = sim_state
            frame = SimBridgeFrame(
                step_index=self._step_index,
                sim_time_s=sim_state.sim_time_s,
                qpos=sim_state.joint_positions_rad,
                qvel=sim_state.joint_velocities_rad_s,
                ctrl=tuple(round(v, 6) for v in safe_qdot),
                ee_position_m=sim_state.ee_position_m,
                contact_force_n=sim_state.max_contact_force_n,
                min_human_clearance_m=sim_state.min_human_clearance_m,
                estop_tripped=estop_tripped,
                sensor_valid=True,
                backend_name=self.backend_name,
            )
            return self.record_frame(frame)

        if self.config.mode == "pendulum":
            tau = 0.0 if estop_tripped else max(-5.0, min(5.0, float(command[0]) if command else 0.0))
            mass_kg = 1.0
            length_m = 0.75
            gravity = 9.81
            damping = 0.35
            inertia = mass_kg * length_m * length_m
            alpha = (tau - damping * self._pend_omega - mass_kg * gravity * length_m * math.sin(self._pend_theta)) / inertia
            self._pend_omega = round(self._pend_omega + alpha * dt, 6)
            self._pend_theta = round(self._pend_theta + self._pend_omega * dt, 6)
            ee_x = round(length_m * math.sin(self._pend_theta), 6)
            ee_z = round(length_m * (1.0 - math.cos(self._pend_theta)), 6)
            # Soft mechanical stop at |theta| > 1.8 rad
            pen = max(0.0, abs(self._pend_theta) - 1.8)
            contact_f = round(pen * 40.0, 4)
            frame = SimBridgeFrame(
                step_index=self._step_index,
                sim_time_s=next_time,
                qpos=(self._pend_theta,),
                qvel=(self._pend_omega,),
                ctrl=(round(tau, 6),),
                ee_position_m=(ee_x, 0.0, ee_z),
                contact_force_n=contact_f,
                min_human_clearance_m=1.0,
                estop_tripped=estop_tripped,
                sensor_valid=True,
                backend_name=self.backend_name,
            )
            return self.record_frame(frame)

        # rigid_body_1d slider fallback
        force_u = 0.0 if estop_tripped else max(-2.0, min(2.0, float(command[0]) if command else 0.0))
        damping_1d = 0.2
        accel = force_u - damping_1d * self._slider_v
        self._slider_v = round(self._slider_v + accel * dt, 6)
        self._slider_x = round(self._slider_x + self._slider_v * dt, 6)
        pen_1d = max(0.0, abs(self._slider_x) - 1.5)
        contact_f_1d = round(pen_1d * 80.0, 4)
        frame = SimBridgeFrame(
            step_index=self._step_index,
            sim_time_s=next_time,
            qpos=(self._slider_x,),
            qvel=(self._slider_v,),
            ctrl=(round(force_u, 6),),
            ee_position_m=(self._slider_x, 0.0, 0.25),
            contact_force_n=contact_f_1d,
            min_human_clearance_m=1.0,
            estop_tripped=estop_tripped,
            sensor_valid=True,
            backend_name=self.backend_name,
        )
        return self.record_frame(frame)

    def export_usd_snapshot(self, output_path: Path) -> Path:
        """Export an OpenUSD ASCII `.usda` stage snapshot for Isaac Sim / Omniverse inspection."""
        usda_text = export_openusd_stage(self._urdf_model, self._last_sim3d_state)
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(usda_text, encoding="utf-8")
        return out

    def export_oif_v2(
        self,
        output_path: Path,
        *,
        private_key_path: Path | None = None,
        extra_metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Export all recorded simulation frames as a signed OIF-v2 multi-sensor `.tar.gz` bundle."""
        if not self._ticks:
            raise ValueError("Cannot export OIF-v2 bundle with zero recorded simulation frames")

        envelope = OperatingEnvelopeContract(
            workcell_id=self.config.workcell_id,
            embodiment=self.config.mode,
            dt_s=self.config.dt_s,
            freshness_limit_ms=self.config.freshness_limit_ms,
        )
        sensor_streams = [
            {
                "sensor_id": "sim_joint_states",
                "modality": "proprioception",
                "agent_id": self.config.workcell_id,
                "samples": list(self._joint_samples),
            },
            {
                "sensor_id": "sim_ee_pose",
                "modality": "kinematics",
                "agent_id": self.config.workcell_id,
                "samples": list(self._ee_samples),
            },
            {
                "sensor_id": "sim_contact_forces",
                "modality": "force_torque",
                "agent_id": self.config.workcell_id,
                "samples": list(self._contact_samples),
            },
            {
                "sensor_id": "sim_clock_telemetry",
                "modality": "simulator_telemetry",
                "agent_id": self.config.workcell_id,
                "samples": list(self._clock_samples),
            },
        ]
        field_provenance = {
            "obs_time_ms": "derived",
            "now_ms": "recorded",
            "position": "recorded",
            "velocity": "recorded",
            "target_position": "derived",
            "prev_action": "recorded",
            "estop_tripped": "recorded",
            "sensor_valid": "recorded",
        }
        source_metadata: dict[str, Any] = {
            "source_kind": "sim_trajectory_bridge",
            "sim_platform": self.config.sim_platform,
            "mode": self.config.mode,
            "backend_name": self.backend_name,
            "mujoco_available": self.mujoco_available,
            "native_mujoco_active": self._native_mujoco_active,
            "physical_execution_authorized": False,
        }
        if extra_metadata:
            source_metadata.update(extra_metadata)

        return export_oif_v2_bundle(
            ticks=self._ticks,
            envelope=envelope,
            output_path=Path(output_path),
            sensor_streams=sensor_streams,
            private_key_path=private_key_path,
            field_provenance=field_provenance,
            source_metadata=source_metadata,
        )


def run_mujoco_bridge_demo(
    *,
    output_path: Path,
    steps: int = 24,
    mode: str = "arm_6dof",
    sim_platform: str = "mujoco",
    private_key_path: Path | None = None,
    public_key_pem: str | None = None,
    usd_output_path: Path | None = None,
) -> dict[str, Any]:
    """Run a deterministic MuJoCo/Isaac Sim bridge episode, export OIF-v2 bundle, and verify offline."""
    if steps < 1:
        raise ValueError("steps must be >= 1")

    cfg = MuJoCoBridgeConfig(
        workcell_id=f"{sim_platform}-{mode}-demo",
        sim_platform=sim_platform,
        mode=mode,
        dt_s=0.05,
    )
    recorder = MuJoCoOIFRecorder(cfg)
    recorder.reset()

    for k in range(steps):
        t = k * cfg.dt_s
        if mode == "arm_6dof":
            cmd: tuple[float, ...] = (
                round(0.35 * math.sin(1.2 * t), 6),
                round(0.25 * math.cos(1.0 * t), 6),
                round(-0.20 * math.sin(0.8 * t), 6),
                0.10,
                -0.08,
                0.05,
            )
            # Human approaches slightly mid-episode then steps back
            human_x = round(0.85 - 0.12 * math.sin(math.pi * k / max(steps - 1, 1)), 4)
            recorder.step_fallback(cmd, human_pos=(human_x, 0.30, 0.55))
        elif mode == "pendulum":
            cmd = (round(0.9 * math.sin(1.5 * t), 6),)
            recorder.step_fallback(cmd)
        else:
            cmd = (round(0.6 * math.cos(1.2 * t), 6),)
            recorder.step_fallback(cmd)

    out_path = Path(output_path)
    export_meta = recorder.export_oif_v2(out_path, private_key_path=private_key_path)
    verification = verify_oif_v2_bundle(out_path, trusted_public_key_pem=public_key_pem)

    usd_path_str: str | None = None
    if usd_output_path is not None:
        usd_written = recorder.export_usd_snapshot(Path(usd_output_path))
        usd_path_str = str(usd_written)

    max_contact = max((f.contact_force_n for f in recorder.frames), default=0.0)
    min_clear = min((f.min_human_clearance_m for f in recorder.frames), default=1.0)

    return {
        "schema": "gpai.sim.mujoco_bridge.demo.v1",
        "sim_platform": sim_platform,
        "mode": mode,
        "backend_name": recorder.backend_name,
        "mujoco_available": recorder.mujoco_available,
        "native_mujoco_active": recorder.native_mujoco_active,
        "steps_recorded": len(recorder.frames),
        "bundle_path": export_meta["output_path"],
        "bundle_sha256": export_meta["bundle_sha256"],
        "manifest_sha256": export_meta["manifest_sha256"],
        "signed": export_meta["signed"],
        "tick_count": export_meta["tick_count"],
        "sensor_count": export_meta["sensor_count"],
        "max_contact_force_n": round(max_contact, 4),
        "min_human_clearance_m": round(min_clear, 6),
        "usd_stage_path": usd_path_str,
        "verification": asdict(verification),
        "physical_execution_authorized": False,
    }
