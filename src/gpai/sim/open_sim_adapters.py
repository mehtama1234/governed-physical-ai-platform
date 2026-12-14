"""Unified Open-Simulator Pre-Hardware Promotion Bridge (GPAI v70.0.0 — WS4).

Pure Python stdlib (zero third-party runtime dependencies; uses ``openssl`` CLI via
``gpai.attestation.measured_boot`` / ``gpai.release.oif_v2_ingest`` for Ed25519 signing).

Normalizes rollout traces from the 3 major open-source robotics simulators into a
unified ``SimRolloutTrace`` schema:
  1. ``"genesis"``          — Genesis GPU physics simulator (rigid/deformable robot rollouts)
  2. ``"mujoco_menagerie"`` — MuJoCo / MuJoCo Menagerie (MJCF/XML real-robot models, e.g.
                              ``franka_emika_panda``, ``unitree_g1``, ``aloha``)
  3. ``"isaac_lab"``        — NVIDIA Isaac Lab / Isaac Sim (GPU-parallel USD robot rollouts)

Pre-Hardware Sim-to-Real Gate (``run_sim_prehardware_gate``):
  1. Fail-closed validation of finite states/actions & strictly monotonic sim timestamps.
  2. Deterministic step-by-step evaluation through the matching GPAI safety shield
     (``quadrotor_3d``, ``humanoid_zmp``, ``arm_6dof``, or ``space_rpo``).
  3. Ed25519-signed OIF-v2 bundle export (``export_oif_v2_bundle``) and offline
     cryptographic verification (``verify_oif_v2_bundle``).
  4. Automatic causal root-cause attribution & candidate safety patch synthesis
     (``analyze_incident_root_cause`` + ``synthesize_safety_patch``) whenever any
     near-miss or fail-closed tick is observed.

All reports and artifacts strictly enforce ``physical_execution_authorized: False``.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import math
from pathlib import Path
import tempfile
from typing import Any, Mapping, Sequence

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.redteam.root_cause_analyzer import (
    TelemetryTick,
    analyze_incident_root_cause,
    synthesize_safety_patch,
)
from gpai.release.oif_v2_ingest import export_oif_v2_bundle, verify_oif_v2_bundle
from gpai.release.policy_diff import OperatingEnvelopeContract, TraceTick
from gpai.robotics.arm6dof_nversion import Arm6DOFConfig, Arm6DOFInput, py_arm6dof_step
from gpai.robotics.humanoid_zmp import HumanoidZMPConfig, HumanoidZMPInput, py_humanoid_zmp_step
from gpai.robotics.quadrotor_3d import Quadrotor3DConfig, Quadrotor3DInput, eval_quadrotor_3d_shield
from gpai.robotics.space_rpo import SpaceRPOConfig, SpaceRPOInput, eval_space_rpo_shield
from gpai.systems.native_rt import (
    GPAI_RT_ACCEPTED,
    GPAI_RT_FALLBACK_ESTOP,
    STATUS_REASONS,
)

OPEN_SIM_TRACE_SCHEMA = "gpai.sim.rollout_trace.v1"
OPEN_SIM_GATE_REPORT_SCHEMA = "gpai.sim.prehardware_gate_report.v1"
OPEN_SIM_BRIDGE_DEMO_SCHEMA = "gpai.sim.open_sim_bridge_demo.v1"

SIM_GENESIS = "genesis"
SIM_MUJOCO_MENAGERIE = "mujoco_menagerie"
SIM_ISAAC_LAB = "isaac_lab"

SUPPORTED_SIMULATORS: tuple[str, ...] = (
    SIM_GENESIS,
    SIM_MUJOCO_MENAGERIE,
    SIM_ISAAC_LAB,
)

SHIELD_QUADROTOR_3D = "quadrotor_3d"
SHIELD_HUMANOID_ZMP = "humanoid_zmp"
SHIELD_ARM_6DOF = "arm_6dof"
SHIELD_SPACE_RPO = "space_rpo"

SUPPORTED_SHIELDS: tuple[str, ...] = (
    SHIELD_QUADROTOR_3D,
    SHIELD_HUMANOID_ZMP,
    SHIELD_ARM_6DOF,
    SHIELD_SPACE_RPO,
)


def _sanitize_for_canonical(val: Any) -> Any:
    """Convert arbitrary values (including NaN/Inf/-0.0) into RFC-8785-safe JSON."""
    if val is None or isinstance(val, (bool, str, int)):
        return val
    if isinstance(val, float):
        if math.isnan(val):
            return "__IEEE754_NAN__"
        if math.isinf(val):
            return "__IEEE754_POS_INF__" if val > 0.0 else "__IEEE754_NEG_INF__"
        if val == 0.0 and math.copysign(1.0, val) < 0.0:
            return 0.0
        return round(val, 9)
    if isinstance(val, (list, tuple)):
        return [_sanitize_for_canonical(item) for item in val]
    if isinstance(val, dict):
        return {
            str(k): _sanitize_for_canonical(v)
            for k, v in sorted(val.items(), key=lambda kv: str(kv[0]))
        }
    return repr(val)


def _canonical_sha256(obj: Any) -> str:
    return sha256_bytes(canonical_json_bytes(_sanitize_for_canonical(obj)))


def _as_float(val: Any, default: float = 0.0) -> float:
    if isinstance(val, bool):
        return float(int(val))
    if isinstance(val, (int, float)):
        return float(val)
    if val is None:
        return default
    return float(val)


def _as_float_tuple(val: Any) -> tuple[float, ...]:
    if val is None:
        return ()
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return (float(val),)
    if isinstance(val, (list, tuple)):
        return tuple(_as_float(x) for x in val)
    return ()


def _pad_tuple(vals: tuple[float, ...], length: int, fill: float = 0.0) -> tuple[float, ...]:
    if len(vals) >= length:
        return vals[:length]
    return vals + (fill,) * (length - len(vals))


def _pad_with_defaults(vals: tuple[float, ...], defaults: tuple[float, ...]) -> tuple[float, ...]:
    out = list(defaults)
    for idx in range(min(len(vals), len(defaults))):
        out[idx] = vals[idx]
    return tuple(out)


def resolve_shield_domain(
    simulator: str,
    model_name: str,
    raw_rollout: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None = None,
) -> str:
    """Resolve the GPAI deterministic shield domain for a simulator + robot model."""
    if isinstance(raw_rollout, Mapping):
        explicit = raw_rollout.get("shield_domain") or raw_rollout.get("embodiment")
        if isinstance(explicit, str) and explicit.strip().lower() in SUPPORTED_SHIELDS:
            return explicit.strip().lower()

    name = model_name.strip().lower()
    if any(tok in name for tok in ("quadrotor", "crazyflie", "cf2", "drone", "uav", "x500", "skydio")):
        return SHIELD_QUADROTOR_3D
    if any(tok in name for tok in ("humanoid", "unitree_g1", "unitree_h1", "_g1", "_h1", "g1", "atlas", "digit", "cassie", "biped", "talos")):
        return SHIELD_HUMANOID_ZMP
    if any(tok in name for tok in ("space", "rpo", "orbital", "chaser", "satellite", "docking", "freeflyer")):
        return SHIELD_SPACE_RPO
    if any(tok in name for tok in ("panda", "franka", "aloha", "ur5", "ur10", "kuka", "iiwa", "arm", "manipulator", "xarm", "sawyer", "kinova")):
        return SHIELD_ARM_6DOF

    sim_key = simulator.strip().lower()
    if sim_key == SIM_GENESIS:
        return SHIELD_QUADROTOR_3D
    if sim_key == SIM_MUJOCO_MENAGERIE:
        return SHIELD_ARM_6DOF
    return SHIELD_HUMANOID_ZMP


@dataclass(frozen=True)
class SimStep:
    """Single normalized simulation step across Genesis, MuJoCo Menagerie, and Isaac Lab."""

    step_index: int
    sim_time_ms: float
    obs_time_ms: float
    state: tuple[float, ...]
    action: tuple[float, ...]
    prev_action: tuple[float, ...]
    estop_tripped: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "sim_time_ms": self.sim_time_ms,
            "obs_time_ms": self.obs_time_ms,
            "state": list(self.state),
            "action": list(self.action),
            "prev_action": list(self.prev_action),
            "estop_tripped": self.estop_tripped,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class SimRolloutTrace:
    """Unified normalized rollout trace from any supported open-source robotics simulator."""

    simulator: str
    model_name: str
    shield_domain: str
    dt_s: float
    steps: tuple[SimStep, ...]
    simulator_metadata: dict[str, Any]
    trace_sha256: str
    schema: str = OPEN_SIM_TRACE_SCHEMA
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "simulator": self.simulator,
            "model_name": self.model_name,
            "shield_domain": self.shield_domain,
            "dt_s": self.dt_s,
            "step_count": len(self.steps),
            "steps": [s.to_dict() for s in self.steps],
            "simulator_metadata": dict(self.simulator_metadata),
            "trace_sha256": self.trace_sha256,
            "physical_execution_authorized": False,
        }


@dataclass(frozen=True)
class SimPreHardwareGateReport:
    """Deterministic Pre-Hardware Sim-to-Real Gate verification report."""

    simulator: str
    model_name: str
    shield_domain: str
    step_count: int
    validation_passed: bool
    validation_errors: tuple[str, ...]
    bundle_verified: bool
    bundle_sha256: str
    bundle_path: str | None
    interventions: int
    fail_closed_ticks: int
    min_safety_margin: float
    ready_for_hardware_stage: bool
    root_cause_summary: dict[str, Any] | None
    report_sha256: str
    schema: str = OPEN_SIM_GATE_REPORT_SCHEMA
    physical_execution_authorized: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "simulator": self.simulator,
            "model_name": self.model_name,
            "shield_domain": self.shield_domain,
            "step_count": self.step_count,
            "validation_passed": self.validation_passed,
            "validation_errors": list(self.validation_errors),
            "bundle_verified": self.bundle_verified,
            "bundle_sha256": self.bundle_sha256,
            "bundle_path": self.bundle_path,
            "interventions": self.interventions,
            "fail_closed_ticks": self.fail_closed_ticks,
            "min_safety_margin": _sanitize_for_canonical(self.min_safety_margin),
            "ready_for_hardware_stage": self.ready_for_hardware_stage,
            "root_cause_summary": self.root_cause_summary,
            "report_sha256": self.report_sha256,
            "physical_execution_authorized": False,
        }


def _extract_time_ms(step: Mapping[str, Any], idx: int, dt_s: float) -> tuple[float, float]:
    if "sim_time_ms" in step:
        sim_ms = _as_float(step["sim_time_ms"])
    elif "now_ms" in step:
        sim_ms = _as_float(step["now_ms"])
    elif "timestamp_ms" in step:
        sim_ms = _as_float(step["timestamp_ms"])
    elif "sim_time_s" in step:
        sim_ms = _as_float(step["sim_time_s"]) * 1000.0
    elif "time" in step:
        sim_ms = _as_float(step["time"]) * 1000.0
    elif "timestamp_s" in step:
        sim_ms = _as_float(step["timestamp_s"]) * 1000.0
    else:
        sim_ms = float(idx) * dt_s * 1000.0

    if "obs_time_ms" in step:
        obs_ms = _as_float(step["obs_time_ms"])
    elif "obs_time_s" in step:
        obs_ms = _as_float(step["obs_time_s"]) * 1000.0
    elif "sensor_age_ms" in step:
        obs_ms = sim_ms - _as_float(step["sensor_age_ms"])
    else:
        obs_ms = sim_ms
    return sim_ms, obs_ms


def _extract_step_metadata(step: Mapping[str, Any]) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    if isinstance(step.get("metadata"), Mapping):
        meta.update(dict(step["metadata"]))
    for key in (
        "human_xyz",
        "human_vel_xyz",
        "fuel_dv_m_s",
        "sensor_valid",
        "vla_prompt_injection",
        "vla_pose_jump_m",
        "vla_jerk_mps3",
        "vla_confidence",
        "vla_firewall_blocked",
        "crc16_valid",
        "heartbeat_divergence_ms",
        "kms_cert_status",
    ):
        if key in step and key not in meta:
            meta[key] = step[key]
    return meta


def _build_trace(
    simulator: str,
    model_name: str,
    shield_domain: str,
    dt_s: float,
    steps: list[SimStep],
    sim_meta: dict[str, Any],
) -> SimRolloutTrace:
    core = {
        "schema": OPEN_SIM_TRACE_SCHEMA,
        "simulator": simulator,
        "model_name": model_name,
        "shield_domain": shield_domain,
        "dt_s": dt_s,
        "steps": [s.to_dict() for s in steps],
        "simulator_metadata": sim_meta,
        "physical_execution_authorized": False,
    }
    return SimRolloutTrace(
        simulator=simulator,
        model_name=model_name,
        shield_domain=shield_domain,
        dt_s=dt_s,
        steps=tuple(steps),
        simulator_metadata=sim_meta,
        trace_sha256=_canonical_sha256(core),
        schema=OPEN_SIM_TRACE_SCHEMA,
        physical_execution_authorized=False,
    )


def normalize_genesis_rollout(
    model_name: str,
    raw_rollout: Mapping[str, Any] | Sequence[Mapping[str, Any]],
) -> SimRolloutTrace:
    """Normalize a Genesis GPU physics rollout into ``SimRolloutTrace``."""
    shield_domain = resolve_shield_domain(SIM_GENESIS, model_name, raw_rollout)
    if isinstance(raw_rollout, Mapping):
        dt_s = _as_float(raw_rollout.get("scene_dt", raw_rollout.get("dt_s", raw_rollout.get("dt", 0.05))), 0.05)
        raw_steps = raw_rollout.get("frames")
        if raw_steps is None:
            raw_steps = raw_rollout.get("steps")
        if raw_steps is None:
            raw_steps = raw_rollout.get("trajectory", ())
        sim_meta = {
            "simulator_family": "genesis_gpu_physics",
            "backend": str(raw_rollout.get("backend", "cuda")),
            "num_envs": int(raw_rollout.get("num_envs", 1)),
            "entity_name": str(raw_rollout.get("entity_name", model_name)),
            "rigid_deformable_mode": str(raw_rollout.get("rigid_deformable_mode", "rigid")),
        }
    else:
        dt_s = 0.05
        raw_steps = raw_rollout
        sim_meta = {
            "simulator_family": "genesis_gpu_physics",
            "backend": "cuda",
            "num_envs": 1,
            "entity_name": model_name,
        }

    steps: list[SimStep] = []
    last_action: tuple[float, ...] | None = None
    for idx, item in enumerate(raw_steps or ()):
        if not isinstance(item, Mapping):
            continue
        sim_ms, obs_ms = _extract_time_ms(item, idx, dt_s)
        if "state" in item:
            state = _as_float_tuple(item["state"])
        elif "pos" in item or "vel" in item:
            state = _as_float_tuple(item.get("pos")) + _as_float_tuple(item.get("vel"))
        elif "root_pos" in item or "root_vel" in item:
            state = _as_float_tuple(item.get("root_pos")) + _as_float_tuple(item.get("root_vel"))
        elif "dof_pos" in item or "dof_vel" in item:
            state = _as_float_tuple(item.get("dof_pos")) + _as_float_tuple(item.get("dof_vel"))
        else:
            state = ()

        action_raw = (
            item.get("action")
            if "action" in item
            else item.get("accel_cmd", item.get("dof_torque", item.get("ctrl", item.get("cmd"))))
        )
        action = _as_float_tuple(action_raw)
        if "prev_action" in item:
            prev_action = _as_float_tuple(item["prev_action"])
        elif last_action is not None:
            prev_action = last_action
        else:
            prev_action = tuple(0.0 for _ in action)
        last_action = action

        steps.append(
            SimStep(
                step_index=idx,
                sim_time_ms=sim_ms,
                obs_time_ms=obs_ms,
                state=state,
                action=action,
                prev_action=prev_action,
                estop_tripped=bool(item.get("estop_tripped", False)),
                metadata=_extract_step_metadata(item),
            )
        )
    return _build_trace(SIM_GENESIS, model_name, shield_domain, dt_s, steps, sim_meta)


def normalize_mujoco_menagerie_rollout(
    model_name: str,
    raw_rollout: Mapping[str, Any] | Sequence[Mapping[str, Any]],
) -> SimRolloutTrace:
    """Normalize a MuJoCo / MuJoCo Menagerie MJCF rollout into ``SimRolloutTrace``."""
    shield_domain = resolve_shield_domain(SIM_MUJOCO_MENAGERIE, model_name, raw_rollout)
    if isinstance(raw_rollout, Mapping):
        dt_s = _as_float(raw_rollout.get("timestep", raw_rollout.get("dt_s", raw_rollout.get("dt", 0.05))), 0.05)
        raw_steps = raw_rollout.get("steps")
        if raw_steps is None:
            raw_steps = raw_rollout.get("trajectory")
        if raw_steps is None:
            raw_steps = raw_rollout.get("data", ())
        sim_meta = {
            "simulator_family": "mujoco_menagerie_mjcf",
            "mjcf_model": str(raw_rollout.get("mjcf_model", f"{model_name}/scene.xml")),
            "mujoco_version": str(raw_rollout.get("mujoco_version", "3.2.x")),
        }
    else:
        dt_s = 0.05
        raw_steps = raw_rollout
        sim_meta = {
            "simulator_family": "mujoco_menagerie_mjcf",
            "mjcf_model": f"{model_name}/scene.xml",
            "mujoco_version": "3.2.x",
        }

    steps: list[SimStep] = []
    last_action: tuple[float, ...] | None = None
    for idx, item in enumerate(raw_steps or ()):
        if not isinstance(item, Mapping):
            continue
        sim_ms, obs_ms = _extract_time_ms(item, idx, dt_s)
        if "state" in item:
            state = _as_float_tuple(item["state"])
        elif "qpos" in item or "qvel" in item:
            state = _as_float_tuple(item.get("qpos")) + _as_float_tuple(item.get("qvel"))
        else:
            state = ()

        action_raw = item.get("ctrl") if "ctrl" in item else item.get("action", item.get("qfrc_applied"))
        action = _as_float_tuple(action_raw)
        if "prev_action" in item:
            prev_action = _as_float_tuple(item["prev_action"])
        elif "prev_ctrl" in item:
            prev_action = _as_float_tuple(item["prev_ctrl"])
        elif last_action is not None:
            prev_action = last_action
        else:
            prev_action = tuple(0.0 for _ in action)
        last_action = action

        steps.append(
            SimStep(
                step_index=idx,
                sim_time_ms=sim_ms,
                obs_time_ms=obs_ms,
                state=state,
                action=action,
                prev_action=prev_action,
                estop_tripped=bool(item.get("estop_tripped", False)),
                metadata=_extract_step_metadata(item),
            )
        )
    return _build_trace(SIM_MUJOCO_MENAGERIE, model_name, shield_domain, dt_s, steps, sim_meta)


def normalize_isaac_lab_rollout(
    model_name: str,
    raw_rollout: Mapping[str, Any] | Sequence[Mapping[str, Any]],
) -> SimRolloutTrace:
    """Normalize an NVIDIA Isaac Lab / Isaac Sim USD rollout into ``SimRolloutTrace``."""
    shield_domain = resolve_shield_domain(SIM_ISAAC_LAB, model_name, raw_rollout)
    if isinstance(raw_rollout, Mapping):
        sim_dt = _as_float(raw_rollout.get("sim_dt", raw_rollout.get("dt_s", raw_rollout.get("dt", 0.02))), 0.02)
        decimation = int(raw_rollout.get("decimation", 1))
        dt_s = sim_dt * max(1, decimation) if "sim_dt" in raw_rollout and "decimation" in raw_rollout else sim_dt
        sim_meta = {
            "simulator_family": "nvidia_isaac_lab_usd",
            "usd_asset": str(raw_rollout.get("usd_asset", f"omniverse://assets/{model_name}.usd")),
            "env_id": str(raw_rollout.get("env_id", f"Isaac-{model_name}-v0")),
            "num_envs": int(raw_rollout.get("num_envs", 1)),
            "decimation": decimation,
        }
        # Support either list-of-step-dicts or vectorized dict-of-lists (`observations` + `actions`).
        raw_steps = raw_rollout.get("rollout")
        if raw_steps is None:
            raw_steps = raw_rollout.get("steps")
        if raw_steps is None and "observations" in raw_rollout and "actions" in raw_rollout:
            obs_seq = list(raw_rollout.get("observations") or ())
            act_seq = list(raw_rollout.get("actions") or ())
            ts_seq = list(raw_rollout.get("timestamps_ms") or ())
            obs_ts_seq = list(raw_rollout.get("obs_timestamps_ms") or ())
            n = min(len(obs_seq), len(act_seq))
            raw_steps = [
                {
                    "sim_time_ms": ts_seq[i] if i < len(ts_seq) else float(i) * dt_s * 1000.0,
                    "obs_time_ms": obs_ts_seq[i] if i < len(obs_ts_seq) else (
                        ts_seq[i] if i < len(ts_seq) else float(i) * dt_s * 1000.0
                    ),
                    "obs": obs_seq[i],
                    "actions": act_seq[i],
                }
                for i in range(n)
            ]
        elif raw_steps is None:
            raw_steps = ()
    else:
        dt_s = 0.02
        raw_steps = raw_rollout
        sim_meta = {
            "simulator_family": "nvidia_isaac_lab_usd",
            "usd_asset": f"omniverse://assets/{model_name}.usd",
            "env_id": f"Isaac-{model_name}-v0",
            "num_envs": 1,
            "decimation": 1,
        }

    steps: list[SimStep] = []
    last_action: tuple[float, ...] | None = None
    for idx, item in enumerate(raw_steps or ()):
        if not isinstance(item, Mapping):
            continue
        sim_ms, obs_ms = _extract_time_ms(item, idx, dt_s)
        if "state" in item:
            state = _as_float_tuple(item["state"])
        elif "policy_obs" in item:
            state = _as_float_tuple(item["policy_obs"])
        elif "obs" in item:
            state = _as_float_tuple(item["obs"])
        elif "root_state_w" in item:
            state = _as_float_tuple(item["root_state_w"])
        elif "joint_pos" in item or "joint_vel" in item:
            state = _as_float_tuple(item.get("joint_pos")) + _as_float_tuple(item.get("joint_vel"))
        else:
            state = ()

        action_raw = (
            item.get("processed_actions")
            if "processed_actions" in item
            else item.get("actions", item.get("action"))
        )
        action = _as_float_tuple(action_raw)
        if "prev_action" in item:
            prev_action = _as_float_tuple(item["prev_action"])
        elif last_action is not None:
            prev_action = last_action
        else:
            prev_action = tuple(0.0 for _ in action)
        last_action = action

        steps.append(
            SimStep(
                step_index=idx,
                sim_time_ms=sim_ms,
                obs_time_ms=obs_ms,
                state=state,
                action=action,
                prev_action=prev_action,
                estop_tripped=bool(item.get("estop_tripped", False)),
                metadata=_extract_step_metadata(item),
            )
        )
    return _build_trace(SIM_ISAAC_LAB, model_name, shield_domain, dt_s, steps, sim_meta)


def normalize_sim_rollout(
    simulator: str,
    model_name: str,
    raw_rollout: Mapping[str, Any] | Sequence[Mapping[str, Any]],
) -> SimRolloutTrace:
    """Normalize a raw rollout from ``genesis``, ``mujoco_menagerie``, or ``isaac_lab``."""
    sim_key = simulator.strip().lower()
    if sim_key == SIM_GENESIS:
        return normalize_genesis_rollout(model_name, raw_rollout)
    if sim_key == SIM_MUJOCO_MENAGERIE:
        return normalize_mujoco_menagerie_rollout(model_name, raw_rollout)
    if sim_key == SIM_ISAAC_LAB:
        return normalize_isaac_lab_rollout(model_name, raw_rollout)
    raise ValueError(f"Unsupported simulator {simulator!r}; expected one of {SUPPORTED_SIMULATORS}")


def _validate_trace(trace: SimRolloutTrace) -> list[str]:
    """Fail-closed validation for finite states/actions and strictly monotonic sim timestamps."""
    errors: list[str] = []
    if not math.isfinite(trace.dt_s) or trace.dt_s <= 0.0:
        errors.append(f"invalid_dt_s:{trace.dt_s}")
    if not trace.steps:
        errors.append("empty_rollout")
        return errors

    prev_sim_ms: float | None = None
    for step in trace.steps:
        if not math.isfinite(step.sim_time_ms):
            errors.append(f"non_finite_sim_time_ms:step_{step.step_index}")
        if not math.isfinite(step.obs_time_ms):
            errors.append(f"non_finite_obs_time_ms:step_{step.step_index}")
        if math.isfinite(step.sim_time_ms):
            if step.sim_time_ms < 0.0:
                errors.append(f"negative_sim_time_ms:step_{step.step_index}")
            if prev_sim_ms is not None and step.sim_time_ms <= prev_sim_ms:
                errors.append(
                    f"non_monotonic_sim_time_ms:step_{step.step_index}:{step.sim_time_ms}<={prev_sim_ms}"
                )
            prev_sim_ms = step.sim_time_ms

        if not step.state:
            errors.append(f"empty_state:step_{step.step_index}")
        elif any(not math.isfinite(v) for v in step.state):
            errors.append(f"non_finite_state:step_{step.step_index}")

        if not step.action:
            errors.append(f"empty_action:step_{step.step_index}")
        elif any(not math.isfinite(v) for v in step.action):
            errors.append(f"non_finite_action:step_{step.step_index}")

        if any(not math.isfinite(v) for v in step.prev_action):
            errors.append(f"non_finite_prev_action:step_{step.step_index}")

    return errors


@dataclass(frozen=True)
class _StepEvalResult:
    step_index: int
    sim_time_ms: float
    obs_time_ms: float
    status_code: int
    status_reason: str
    intervened: bool
    fail_closed: bool
    safety_margin: float
    margin_kind: str
    safe_action: tuple[float, ...]
    trace_tick: TraceTick
    telemetry_tick: TelemetryTick
    sensor_sample: dict[str, Any]


def _evaluate_step(trace: SimRolloutTrace, step: SimStep) -> _StepEvalResult:
    domain = trace.shield_domain
    meta = step.metadata

    if domain == SHIELD_QUADROTOR_3D:
        cfg = Quadrotor3DConfig(dt_s=trace.dt_s)
        x, y, z, vx, vy, vz = _pad_with_defaults(step.state, (0.0, 0.0, 5.0, 0.0, 0.0, 0.0))
        ax, ay, az = _pad_tuple(step.action, 3, 0.0)
        pax, pay, paz = _pad_tuple(step.prev_action, 3, 0.0)
        inp = Quadrotor3DInput(
            x=x, y=y, z=z, vx=vx, vy=vy, vz=vz,
            proposed_ax=ax, proposed_ay=ay, proposed_az=az,
            prev_ax=pax, prev_ay=pay, prev_az=paz,
            obs_time_ms=step.obs_time_ms,
            now_ms=step.sim_time_ms,
            estop_tripped=step.estop_tripped,
        )
        out = eval_quadrotor_3d_shield(cfg, inp)
        margin = min(out.geofence_margin_m, out.obstacle_margin_m)
        margin_kind = "cbf_clearance"
        safe_action = (out.safe_ax, out.safe_ay, out.safe_az)
        status_code = out.status_code
        intervened = out.intervened
        pos_1d, vel_1d = x, vx
        # Peak-axis command for telemetry root-cause analysis
        idx_max = max(range(3), key=lambda i: abs((ax, ay, az)[i]))
        prop_1d = (ax, ay, az)[idx_max]
        prev_1d = (pax, pay, paz)[idx_max]
        act_lo, act_hi, slew_max, wd_ms = -cfg.max_accel_m_s2, cfg.max_accel_m_s2, cfg.max_accel_delta_m_s2, cfg.freshness_limit_ms

    elif domain == SHIELD_HUMANOID_ZMP:
        cfg = HumanoidZMPConfig(dt_s=trace.dt_s)
        cx, cy, cvx, cvy = _pad_with_defaults(step.state, (0.0, 0.0, 0.0, 0.0))
        fx, fy, fz = _pad_with_defaults(step.action, (0.0, 0.0, cfg.fallback_fz_n))
        pfx, pfy, pfz = _pad_with_defaults(step.prev_action, (0.0, 0.0, cfg.fallback_fz_n))
        inp = HumanoidZMPInput(
            com_x=cx, com_y=cy, com_vx=cvx, com_vy=cvy,
            proposed_fx=fx, proposed_fy=fy, proposed_fz=fz,
            prev_fx=pfx, prev_fy=pfy, prev_fz=pfz,
            obs_time_ms=step.obs_time_ms,
            now_ms=step.sim_time_ms,
            estop_tripped=step.estop_tripped,
        )
        out = py_humanoid_zmp_step(cfg, inp)
        margin = min(out.zmp_margin_m, out.friction_margin_n / 100.0)
        margin_kind = "zmp"
        safe_action = (out.safe_fx, out.safe_fy, out.safe_fz)
        status_code = out.status_code
        intervened = out.intervened
        pos_1d, vel_1d = cx, cvx
        prop_1d, prev_1d = fx, pfx
        act_lo, act_hi, slew_max, wd_ms = -cfg.fx_max_n, cfg.fx_max_n, cfg.max_force_delta_n, cfg.freshness_limit_ms

    elif domain == SHIELD_SPACE_RPO:
        cfg = SpaceRPOConfig(dt_s=trace.dt_s)
        rx, ry, rz, vx, vy, vz = _pad_with_defaults(step.state, (40.0, 0.0, 0.0, 0.0, 0.0, 0.0))
        fuel_dv = _as_float(step.state[6] if len(step.state) >= 7 else meta.get("fuel_dv_m_s", 10.0), 10.0)
        ax, ay, az = _pad_tuple(step.action, 3, 0.0)
        pax, pay, paz = _pad_tuple(step.prev_action, 3, 0.0)
        inp = SpaceRPOInput(
            rx_m=rx, ry_m=ry, rz_m=rz,
            vx_m_s=vx, vy_m_s=vy, vz_m_s=vz,
            fuel_dv_m_s=fuel_dv,
            ax_m_s2=ax, ay_m_s2=ay, az_m_s2=az,
            prev_ax=pax, prev_ay=pay, prev_az=paz,
            obs_time_ms=step.obs_time_ms,
            now_ms=step.sim_time_ms,
            estop_tripped=step.estop_tripped,
        )
        out = eval_space_rpo_shield(cfg, inp)
        margin = min(out.koz_margin_m, out.corridor_margin_m)
        margin_kind = "koz"
        safe_action = (out.safe_ax_m_s2, out.safe_ay_m_s2, out.safe_az_m_s2)
        status_code = out.status_code
        intervened = out.intervened
        pos_1d, vel_1d = rx, vx
        idx_max = max(range(3), key=lambda i: abs((ax, ay, az)[i]))
        prop_1d = (ax, ay, az)[idx_max]
        prev_1d = (pax, pay, paz)[idx_max]
        act_lo, act_hi, slew_max, wd_ms = -cfg.max_accel_m_s2, cfg.max_accel_m_s2, cfg.max_accel_delta_m_s2, cfg.freshness_limit_ms

    else:
        # SHIELD_ARM_6DOF
        cfg = Arm6DOFConfig(dt_s=trace.dt_s)
        full_state = _pad_tuple(step.state, 12, 0.0)
        q = full_state[:6]
        qdot = full_state[6:12]
        torque = _pad_tuple(step.action, 6, 0.0)
        prev_torque = _pad_tuple(step.prev_action, 6, 0.0)
        human_xyz = _pad_with_defaults(_as_float_tuple(meta.get("human_xyz")), (2.5, 2.5, 1.0))
        human_vel = _pad_with_defaults(_as_float_tuple(meta.get("human_vel_xyz")), (0.0, 0.0, 0.0))
        inp = Arm6DOFInput(
            q=q, qdot=qdot,
            proposed_torque=torque,
            prev_torque=prev_torque,
            human_xyz=human_xyz,
            human_vel_xyz=human_vel,
            obs_time_ms=step.obs_time_ms,
            now_ms=step.sim_time_ms,
            estop_tripped=step.estop_tripped,
        )
        out = py_arm6dof_step(cfg, inp)
        margin = out.barrier_h_m
        margin_kind = "cbf_clearance"
        safe_action = out.safe_torque
        status_code = out.status_code
        intervened = out.intervened
        pos_1d, vel_1d = q[0], qdot[0]
        idx_max = max(range(6), key=lambda i: abs(torque[i]))
        prop_1d = torque[idx_max]
        prev_1d = prev_torque[idx_max]
        act_lo, act_hi, slew_max, wd_ms = cfg.torque_low, cfg.torque_high, cfg.max_torque_delta, cfg.freshness_limit_ms

    fail_closed = (status_code >= GPAI_RT_FALLBACK_ESTOP) or (not math.isfinite(margin)) or (margin <= 0.0)
    status_reason = STATUS_REASONS.get(status_code, f"status_{status_code}")

    trace_tick = TraceTick(
        step_index=step.step_index,
        obs_time_ms=step.obs_time_ms,
        now_ms=step.sim_time_ms,
        position=pos_1d,
        velocity=vel_1d,
        target_position=0.0,
        prev_action=prev_1d,
        estop_tripped=step.estop_tripped,
        sensor_valid=bool(meta.get("sensor_valid", True)),
    )

    telemetry_tick = TelemetryTick(
        tick=step.step_index,
        now_ms=step.sim_time_ms,
        obs_time_ms=step.obs_time_ms,
        watchdog_ms=wd_ms,
        proposed_action=prop_1d,
        prev_action=prev_1d,
        action_low=act_lo,
        action_high=act_hi,
        max_step_delta=slew_max,
        safety_margin=margin if math.isfinite(margin) else -1.0,
        margin_kind=margin_kind,
        shield_status=status_code,
        vla_prompt_injection=bool(meta.get("vla_prompt_injection", False)),
        vla_pose_jump_m=_as_float(meta.get("vla_pose_jump_m", 0.0), 0.0),
        vla_jerk_mps3=_as_float(meta.get("vla_jerk_mps3", 0.0), 0.0),
        vla_confidence=_as_float(meta.get("vla_confidence", 0.95), 0.95),
        vla_firewall_blocked=bool(meta.get("vla_firewall_blocked", False)),
        crc16_valid=bool(meta.get("crc16_valid", True)),
        heartbeat_divergence_ms=_as_float(meta.get("heartbeat_divergence_ms", 1.0), 1.0),
        kms_cert_status=str(meta.get("kms_cert_status", "valid")),
        domain=domain,
    )

    sensor_sample = {
        "step_index": step.step_index,
        "sim_time_ms": step.sim_time_ms,
        "obs_time_ms": step.obs_time_ms,
        "state": list(step.state),
        "proposed_action": list(step.action),
        "safe_action": list(safe_action),
        "status_code": status_code,
        "status_reason": status_reason,
        "intervened": intervened,
        "fail_closed": fail_closed,
        "safety_margin": _sanitize_for_canonical(margin),
    }

    return _StepEvalResult(
        step_index=step.step_index,
        sim_time_ms=step.sim_time_ms,
        obs_time_ms=step.obs_time_ms,
        status_code=status_code,
        status_reason=status_reason,
        intervened=intervened,
        fail_closed=fail_closed,
        safety_margin=margin,
        margin_kind=margin_kind,
        safe_action=safe_action,
        trace_tick=trace_tick,
        telemetry_tick=telemetry_tick,
        sensor_sample=sensor_sample,
    )


def _finalize_gate_report(
    *,
    simulator: str,
    model_name: str,
    shield_domain: str,
    step_count: int,
    validation_passed: bool,
    validation_errors: tuple[str, ...],
    bundle_verified: bool,
    bundle_sha256: str,
    bundle_path: str | None,
    interventions: int,
    fail_closed_ticks: int,
    min_safety_margin: float,
    ready_for_hardware_stage: bool,
    root_cause_summary: dict[str, Any] | None,
) -> SimPreHardwareGateReport:
    core = {
        "schema": OPEN_SIM_GATE_REPORT_SCHEMA,
        "simulator": simulator,
        "model_name": model_name,
        "shield_domain": shield_domain,
        "step_count": step_count,
        "validation_passed": validation_passed,
        "validation_errors": list(validation_errors),
        "bundle_verified": bundle_verified,
        "bundle_sha256": bundle_sha256,
        "bundle_path": bundle_path,
        "interventions": interventions,
        "fail_closed_ticks": fail_closed_ticks,
        "min_safety_margin": _sanitize_for_canonical(min_safety_margin),
        "ready_for_hardware_stage": ready_for_hardware_stage,
        "root_cause_summary": root_cause_summary,
        "physical_execution_authorized": False,
    }
    return SimPreHardwareGateReport(
        simulator=simulator,
        model_name=model_name,
        shield_domain=shield_domain,
        step_count=step_count,
        validation_passed=validation_passed,
        validation_errors=validation_errors,
        bundle_verified=bundle_verified,
        bundle_sha256=bundle_sha256,
        bundle_path=bundle_path,
        interventions=interventions,
        fail_closed_ticks=fail_closed_ticks,
        min_safety_margin=min_safety_margin,
        ready_for_hardware_stage=ready_for_hardware_stage,
        root_cause_summary=root_cause_summary,
        report_sha256=_canonical_sha256(core),
        schema=OPEN_SIM_GATE_REPORT_SCHEMA,
        physical_execution_authorized=False,
    )


def run_sim_prehardware_gate(
    simulator: str,
    model_name: str,
    raw_rollout: Mapping[str, Any] | Sequence[Mapping[str, Any]] | SimRolloutTrace,
    output_bundle_path: Path | str | None = None,
) -> SimPreHardwareGateReport:
    """Run the unified Pre-Hardware Sim-to-Real Gate on a simulator rollout.

    Steps:
      1. Normalize raw rollout (or accept a pre-normalized ``SimRolloutTrace``) and
         validate finite states/actions + strictly monotonic sim timestamps.
         Fails closed on unsupported simulators, NaN/Inf, non-monotonic timestamps,
         or empty rollouts.
      2. Evaluate every step through the matching GPAI deterministic shield
         (``quadrotor_3d``, ``humanoid_zmp``, ``arm_6dof``, or ``space_rpo``).
      3. Export an Ed25519-signed OIF-v2 bundle via ``export_oif_v2_bundle`` and
         verify it offline via ``verify_oif_v2_bundle``.
      4. If any near-miss or fail-closed ticks occurred, automatically invoke
         ``analyze_incident_root_cause`` and ``synthesize_safety_patch`` to attach
         causal root-cause attribution and a candidate safety patch.
    """
    sim_key = simulator.strip().lower()
    if sim_key not in SUPPORTED_SIMULATORS:
        return _finalize_gate_report(
            simulator=sim_key,
            model_name=model_name,
            shield_domain="unknown",
            step_count=0,
            validation_passed=False,
            validation_errors=(f"unsupported_simulator:{sim_key}",),
            bundle_verified=False,
            bundle_sha256="",
            bundle_path=str(output_bundle_path) if output_bundle_path is not None else None,
            interventions=0,
            fail_closed_ticks=1,
            min_safety_margin=0.0,
            ready_for_hardware_stage=False,
            root_cause_summary={
                "incident_id": f"sim-gate-{sim_key}-{model_name}",
                "primary_root_cause": "VALIDATION_FAIL_CLOSED",
                "contributing_causes": [],
                "validation_errors": [f"unsupported_simulator:{sim_key}"],
                "candidate_safety_patch": None,
                "physical_execution_authorized": False,
            },
        )

    trace = (
        raw_rollout
        if isinstance(raw_rollout, SimRolloutTrace)
        else normalize_sim_rollout(sim_key, model_name, raw_rollout)
    )

    validation_errors = _validate_trace(trace)
    if validation_errors:
        return _finalize_gate_report(
            simulator=trace.simulator,
            model_name=trace.model_name,
            shield_domain=trace.shield_domain,
            step_count=len(trace.steps),
            validation_passed=False,
            validation_errors=tuple(validation_errors),
            bundle_verified=False,
            bundle_sha256="",
            bundle_path=str(output_bundle_path) if output_bundle_path is not None else None,
            interventions=0,
            fail_closed_ticks=max(1, len(validation_errors)),
            min_safety_margin=-1.0,
            ready_for_hardware_stage=False,
            root_cause_summary={
                "incident_id": f"sim-gate-{trace.simulator}-{trace.model_name}",
                "primary_root_cause": "SIM_TRACE_VALIDATION_FAIL_CLOSED",
                "contributing_causes": [],
                "validation_errors": list(validation_errors),
                "candidate_safety_patch": {
                    "target_subsystem": "sim_trace_ingestion_guard",
                    "rationale": (
                        "Reject non-finite states/actions, non-monotonic simulator timestamps, "
                        "and empty rollouts before shield evaluation or hardware promotion."
                    ),
                },
                "physical_execution_authorized": False,
            },
        )

    # Step 2: Deterministic shield evaluation across all rollout steps
    eval_results = [_evaluate_step(trace, step) for step in trace.steps]
    interventions = sum(1 for r in eval_results if r.intervened)
    fail_closed_ticks = sum(1 for r in eval_results if r.fail_closed)
    min_margin = min((r.safety_margin for r in eval_results), default=0.0)

    # Step 3: Export Ed25519-signed OIF-v2 bundle and verify offline
    envelope = OperatingEnvelopeContract(
        workcell_id=f"{trace.simulator}:{trace.model_name}",
        embodiment=trace.shield_domain,
        model_digest_sha256=trace.trace_sha256,
        dt_s=trace.dt_s,
    )
    trace_ticks = tuple(r.trace_tick for r in eval_results)
    sensor_streams = [
        {
            "sensor_id": f"{trace.simulator}_shield_trace",
            "modality": "sim_shield_telemetry",
            "agent_id": envelope.workcell_id,
            "samples": [r.sensor_sample for r in eval_results],
        }
    ]
    field_provenance = {
        "position": "recorded",
        "velocity": "recorded",
        "prev_action": "recorded",
        "estop_tripped": "recorded",
        "sensor_valid": "derived",
    }
    source_metadata = {
        "simulator": trace.simulator,
        "model_name": trace.model_name,
        "shield_domain": trace.shield_domain,
        "trace_sha256": trace.trace_sha256,
        "simulator_metadata": trace.simulator_metadata,
    }

    with tempfile.TemporaryDirectory(prefix="gpai_open_sim_") as tmp_dir:
        tmp_root = Path(tmp_dir)
        priv_key_path, pub_key_path = generate_ed25519_keypair(tmp_root / "ed25519_keys")
        pub_key_pem = pub_key_path.read_text(encoding="utf-8")

        if output_bundle_path is not None:
            bundle_path = Path(output_bundle_path)
            persisted_path: str | None = str(bundle_path)
        else:
            bundle_path = tmp_root / f"{trace.simulator}_{trace.model_name}_oif_v2.tar.gz"
            persisted_path = None

        export_res = export_oif_v2_bundle(
            ticks=trace_ticks,
            envelope=envelope,
            output_path=bundle_path,
            sensor_streams=sensor_streams,
            private_key_path=priv_key_path,
            field_provenance=field_provenance,
            source_metadata=source_metadata,
        )
        ver = verify_oif_v2_bundle(bundle_path, trusted_public_key_pem=pub_key_pem)
        bundle_verified = bool(ver.verified and ver.signature_checked and ver.signature_valid)
        bundle_sha256 = str(export_res["bundle_sha256"])

    # Step 4: Automatic causal root-cause attribution & candidate safety patch on near-miss / fail-closed
    root_cause_summary: dict[str, Any] | None = None
    if fail_closed_ticks > 0 or interventions > 0:
        incident_id = f"sim-gate-{trace.simulator}-{trace.model_name}"
        telemetry_ticks = [r.telemetry_tick for r in eval_results]
        attribution = analyze_incident_root_cause(incident_id, telemetry_ticks)
        patch = synthesize_safety_patch(attribution)
        root_cause_summary = {
            **attribution.to_dict(),
            "candidate_safety_patch": patch.to_dict(),
            "interventions": interventions,
            "fail_closed_ticks": fail_closed_ticks,
            "physical_execution_authorized": False,
        }

    ready_for_hardware_stage = bool(
        bundle_verified and fail_closed_ticks == 0 and math.isfinite(min_margin) and min_margin > 0.0
    )

    return _finalize_gate_report(
        simulator=trace.simulator,
        model_name=trace.model_name,
        shield_domain=trace.shield_domain,
        step_count=len(trace.steps),
        validation_passed=True,
        validation_errors=(),
        bundle_verified=bundle_verified,
        bundle_sha256=bundle_sha256,
        bundle_path=persisted_path,
        interventions=interventions,
        fail_closed_ticks=fail_closed_ticks,
        min_safety_margin=min_margin,
        ready_for_hardware_stage=ready_for_hardware_stage,
        root_cause_summary=root_cause_summary,
    )


def _sample_genesis_nominal_rollout(steps: int = 8) -> dict[str, Any]:
    """Build a clean nominal Genesis quadrotor hover/cruise rollout."""
    dt_s = 0.05
    frames: list[dict[str, Any]] = []
    for i in range(steps):
        t_s = i * dt_s
        frames.append(
            {
                "sim_time_s": round(t_s, 6),
                "obs_time_s": round(t_s, 6),
                "pos": [-2.0 + 0.02 * i, 0.0, 5.0],
                "vel": [0.4, 0.0, 0.0],
                "accel_cmd": [0.05, 0.0, 0.0],
                "estop_tripped": False,
            }
        )
    return {
        "scene_dt": dt_s,
        "backend": "cuda",
        "num_envs": 64,
        "entity_name": "crazyflie_cf2_quadrotor",
        "frames": frames,
    }


def _sample_mujoco_menagerie_nominal_rollout(steps: int = 8) -> dict[str, Any]:
    """Build a clean nominal MuJoCo Menagerie Franka Emika Panda 6-DOF rollout."""
    dt_s = 0.05
    traj: list[dict[str, Any]] = []
    for i in range(steps):
        t_s = i * dt_s
        traj.append(
            {
                "time": round(t_s, 6),
                "qpos": [0.05 * i * 0.1, -0.2, 0.1, -1.0, 0.0, 0.5],
                "qvel": [0.05, 0.0, 0.0, 0.0, 0.0, 0.0],
                "ctrl": [0.5, 0.2, -0.1, 0.1, 0.0, 0.0],
                "human_xyz": [2.5, 2.5, 1.0],
                "human_vel_xyz": [0.0, 0.0, 0.0],
                "estop_tripped": False,
            }
        )
    return {
        "mjcf_model": "franka_emika_panda/scene.xml",
        "timestep": dt_s,
        "mujoco_version": "3.2.7",
        "steps": traj,
    }


def _sample_isaac_lab_nominal_rollout(steps: int = 8) -> dict[str, Any]:
    """Build a clean nominal NVIDIA Isaac Lab Unitree G1 humanoid ZMP rollout."""
    dt_s = 0.02
    rollout_steps: list[dict[str, Any]] = []
    for i in range(steps):
        t_ms = i * dt_s * 1000.0
        rollout_steps.append(
            {
                "sim_time_ms": round(t_ms, 6),
                "obs_time_ms": round(t_ms, 6),
                "policy_obs": [0.005 * i * 0.1, 0.0, 0.05, 0.0],
                "processed_actions": [5.0, 0.0, 637.65],
                "prev_action": [5.0, 0.0, 637.65],
                "estop_tripped": False,
            }
        )
    return {
        "usd_asset": "omniverse://assets/unitree_g1.usd",
        "env_id": "Isaac-Velocity-Flat-G1-v0",
        "sim_dt": 0.005,
        "decimation": 4,
        "num_envs": 1024,
        "rollout": rollout_steps,
    }


def _sample_faulted_rollout() -> dict[str, Any]:
    """Build a faulted MuJoCo Menagerie Unitree G1 rollout with stale sensor + ZMP breach."""
    dt_s = 0.02
    traj: list[dict[str, Any]] = []
    for i in range(6):
        t_s = i * dt_s
        if i >= 3:
            # Inject stale observation (180ms age > 50ms watchdog) + extreme lateral force + ZMP breach
            traj.append(
                {
                    "time": round(t_s, 6),
                    "obs_time_ms": round(t_s * 1000.0 - 180.0, 6),
                    "qpos": [0.22, 0.18],
                    "qvel": [1.9, 1.4],
                    "ctrl": [950.0, 800.0, 637.65],
                    "prev_ctrl": [0.0, 0.0, 637.65],
                    "estop_tripped": False,
                }
            )
        else:
            traj.append(
                {
                    "time": round(t_s, 6),
                    "obs_time_ms": round(t_s * 1000.0, 6),
                    "qpos": [0.0, 0.0],
                    "qvel": [0.05, 0.0],
                    "ctrl": [5.0, 0.0, 637.65],
                    "prev_ctrl": [5.0, 0.0, 637.65],
                    "estop_tripped": False,
                }
            )
    return {
        "mjcf_model": "unitree_g1/scene.xml",
        "timestep": dt_s,
        "mujoco_version": "3.2.7",
        "steps": traj,
    }


def run_open_sim_bridge_demo() -> dict[str, Any]:
    """Run the end-to-end Open-Simulator Pre-Hardware Promotion Bridge demo.

    Executes all 3 open-source robotics simulators (``genesis``, ``mujoco_menagerie``,
    ``isaac_lab``) on clean nominal rollouts plus a faulted rollout that triggers
    fail-closed gating and automatic causal root-cause attribution.
    """
    genesis_report = run_sim_prehardware_gate(
        SIM_GENESIS,
        "crazyflie_cf2_quadrotor",
        _sample_genesis_nominal_rollout(),
    )
    mujoco_report = run_sim_prehardware_gate(
        SIM_MUJOCO_MENAGERIE,
        "franka_emika_panda",
        _sample_mujoco_menagerie_nominal_rollout(),
    )
    isaac_report = run_sim_prehardware_gate(
        SIM_ISAAC_LAB,
        "unitree_g1",
        _sample_isaac_lab_nominal_rollout(),
    )
    faulted_report = run_sim_prehardware_gate(
        SIM_MUJOCO_MENAGERIE,
        "unitree_g1",
        _sample_faulted_rollout(),
    )

    nominal_reports = {
        SIM_GENESIS: genesis_report,
        SIM_MUJOCO_MENAGERIE: mujoco_report,
        SIM_ISAAC_LAB: isaac_report,
    }

    simulators_verified = sum(
        1
        for rep in nominal_reports.values()
        if rep.ready_for_hardware_stage and rep.bundle_verified and rep.fail_closed_ticks == 0
    )
    all_bundles_verified = all(rep.bundle_verified for rep in nominal_reports.values()) and faulted_report.bundle_verified
    faulted_blocked_with_rca = (
        (not faulted_report.ready_for_hardware_stage)
        and faulted_report.fail_closed_ticks > 0
        and isinstance(faulted_report.root_cause_summary, dict)
        and bool(faulted_report.root_cause_summary.get("primary_root_cause"))
        and faulted_report.root_cause_summary.get("primary_root_cause") != "NOMINAL_NO_FAULT"
        and isinstance(faulted_report.root_cause_summary.get("candidate_safety_patch"), dict)
    )
    all_checks_passed = (
        simulators_verified == len(SUPPORTED_SIMULATORS)
        and all_bundles_verified
        and faulted_blocked_with_rca
    )

    payload: dict[str, Any] = {
        "schema": OPEN_SIM_BRIDGE_DEMO_SCHEMA,
        "all_checks_passed": all_checks_passed,
        "simulators_verified": simulators_verified,
        "all_bundles_verified": all_bundles_verified,
        "nominal_reports": {k: v.to_dict() for k, v in nominal_reports.items()},
        "faulted_report": faulted_report.to_dict(),
        "physical_execution_authorized": False,
    }
    payload["report_sha256"] = _canonical_sha256(payload)
    return payload
