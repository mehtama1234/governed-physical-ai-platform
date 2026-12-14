"""Open-Hardware Safety Envelope Registry & UMI Handheld-Gripper Demo Ingestor (v70.0.0).

Provides:
  1. `OpenHardwareProfile` & `OPEN_HARDWARE_REGISTRY`:
     Pre-validated safety-envelope profiles for 5 iconic open-source robotics platforms:
       - `so_arm100`              (~$230 6-DOF desktop arm -> `arm_6dof` shield)
       - `xlerobot`               (~$660 dual-arm mobile home robot -> `bicycle_2d` + `arm_6dof` shields)
       - `mobile_aloha`           (Stanford dual-arm wheeled platform -> `bicycle_2d` + `arm_6dof` shields)
       - `berkeley_humanoid_lite` (open-source bipedal humanoid -> `humanoid_zmp` shield)
       - `unitree_g1_go2`         (quadruped/humanoid RL locomotion -> `humanoid_zmp` shield)
  2. `validate_open_hardware_profile`:
     Instantiates each profile's mapped GPAI shield(s) and verifies RFC-8785 envelope
     integrity, nominal acceptance, unsafe-command intervention, and E-Stop fail-closed behavior.
  3. `plan_governed_robot_stack`:
     Deterministic budget- and domain-aware open-hardware + shield + simulator + brain planner
     with fail-closed budget validation and `physical_execution_authorized = False`.
  4. `ingest_umi_demo_to_oif_v2`:
     Ingests UMI handheld-gripper 6-DOF + gripper trajectories with fail-closed validation
     (NaN/Inf, non-monotonic timestamps, gripper bounds, teleport jumps, speed limits) into an
     Ed25519-signed and offline-verified OIF-v2 incident/evidence bundle.
  5. `run_open_hardware_registry_demo`:
     End-to-end verification runner across all 5 profiles, the under-$700 planner, and UMI
     OIF-v2 ingestion.

Pure Python standard library — zero third-party dependencies.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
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
from gpai.systems.bicycle_2d import Bicycle2DConfig, Bicycle2DInput, py_bicycle2d_step
from gpai.systems.native_rt import GPAI_RT_ACCEPTED, GPAI_RT_FALLBACK_ESTOP


@dataclass(frozen=True)
class OpenHardwareProfile:
    """Immutable, digest-pinned open-hardware safety envelope profile."""

    profile_id: str
    display_name: str
    approx_bom_usd: float
    dof: int
    mass_kg: float
    primary_shield_embodiment: str
    recommended_simulators: tuple[str, ...]
    recommended_brains: tuple[str, ...]
    envelope_params: dict[str, Any]
    envelope_sha256: str
    physical_execution_authorized: bool = False
    secondary_shield_embodiments: tuple[str, ...] = ()
    supported_task_domains: tuple[str, ...] = ()
    hardware_notes: str = ""

    @property
    def shield_embodiments(self) -> tuple[str, ...]:
        """All mapped GPAI shield embodiments (primary followed by secondaries)."""
        return (self.primary_shield_embodiment, *self.secondary_shield_embodiments)


@dataclass(frozen=True)
class UMIGripperFrame:
    """Single UMI handheld-gripper demonstration frame (6-DOF pose + gripper width)."""

    timestamp_s: float
    position_xyz: tuple[float, float, float]
    orientation_rpy: tuple[float, float, float]
    gripper_width_m: float


def compute_envelope_sha256(
    *,
    profile_id: str,
    primary_shield_embodiment: str,
    secondary_shield_embodiments: tuple[str, ...],
    dof: int,
    mass_kg: float,
    envelope_params: Mapping[str, Any],
) -> str:
    """Compute RFC-8785 canonical SHA-256 over a hardware profile's physical safety envelope."""
    payload = {
        "schema": "gpai.open_hardware_envelope.v1",
        "profile_id": profile_id,
        "primary_shield_embodiment": primary_shield_embodiment,
        "secondary_shield_embodiments": list(secondary_shield_embodiments),
        "dof": int(dof),
        "mass_kg": float(mass_kg),
        "envelope_params": envelope_params,
        "physical_execution_authorized": False,
    }
    return sha256_bytes(canonical_json_bytes(payload))


def _build_profile(
    *,
    profile_id: str,
    display_name: str,
    approx_bom_usd: float,
    dof: int,
    mass_kg: float,
    primary_shield_embodiment: str,
    secondary_shield_embodiments: tuple[str, ...],
    recommended_simulators: tuple[str, ...],
    recommended_brains: tuple[str, ...],
    supported_task_domains: tuple[str, ...],
    envelope_params: dict[str, Any],
    hardware_notes: str,
) -> OpenHardwareProfile:
    digest = compute_envelope_sha256(
        profile_id=profile_id,
        primary_shield_embodiment=primary_shield_embodiment,
        secondary_shield_embodiments=secondary_shield_embodiments,
        dof=dof,
        mass_kg=mass_kg,
        envelope_params=envelope_params,
    )
    return OpenHardwareProfile(
        profile_id=profile_id,
        display_name=display_name,
        approx_bom_usd=approx_bom_usd,
        dof=dof,
        mass_kg=mass_kg,
        primary_shield_embodiment=primary_shield_embodiment,
        recommended_simulators=recommended_simulators,
        recommended_brains=recommended_brains,
        envelope_params=envelope_params,
        envelope_sha256=digest,
        physical_execution_authorized=False,
        secondary_shield_embodiments=secondary_shield_embodiments,
        supported_task_domains=supported_task_domains,
        hardware_notes=hardware_notes,
    )


OPEN_HARDWARE_REGISTRY: dict[str, OpenHardwareProfile] = {
    "so_arm100": _build_profile(
        profile_id="so_arm100",
        display_name="SO-ARM100",
        approx_bom_usd=230.0,
        dof=6,
        mass_kg=1.8,
        primary_shield_embodiment="arm_6dof",
        secondary_shield_embodiments=(),
        recommended_simulators=("MuJoCo", "Genesis"),
        recommended_brains=("LeRobot", "openpi"),
        supported_task_domains=("manipulation", "tabletop", "imitation_learning"),
        envelope_params={
            "arm_6dof": {
                "q_min": -2.6,
                "q_max": 2.6,
                "max_joint_vel": 1.2,
                "torque_low": -3.0,
                "torque_high": 3.0,
                "max_torque_delta": 1.0,
                "joint_inertia": 0.5,
                "link_lengths": [0.11, 0.12, 0.11, 0.08, 0.06, 0.05],
                "min_separation_m": 0.15,
                "link_radius_m": 0.03,
                "human_radius_m": 0.25,
                "reaction_time_s": 0.10,
                "stopping_time_s": 0.05,
                "cbf_alpha": 4.0,
                "dt_s": 0.05,
                "freshness_limit_ms": 100.0,
                "fallback_torque": 0.0,
            }
        },
        hardware_notes="~$230 6-DOF leader-follower desktop arm with conservative tabletop torque/speed/workspace caps.",
    ),
    "xlerobot": _build_profile(
        profile_id="xlerobot",
        display_name="XLeRobot",
        approx_bom_usd=660.0,
        dof=14,
        mass_kg=14.5,
        primary_shield_embodiment="bicycle_2d",
        secondary_shield_embodiments=("arm_6dof",),
        recommended_simulators=("MuJoCo", "Genesis", "Isaac Lab"),
        recommended_brains=("LeRobot", "openpi", "GR00T"),
        supported_task_domains=("mobile_manipulation", "manipulation", "home_service", "navigation"),
        envelope_params={
            "bicycle_2d": {
                "accel_low": -1.2,
                "accel_high": 0.8,
                "steer_low": -0.6,
                "steer_high": 0.6,
                "max_accel_delta": 0.4,
                "max_steer_delta": 0.2,
                "y_min": -0.9,
                "y_max": 0.9,
                "x_max": 8.0,
                "v_max": 0.8,
                "wheelbase_m": 0.42,
                "dt_s": 0.05,
                "freshness_limit_ms": 100.0,
                "fallback_accel": -0.8,
                "fallback_steer": 0.0,
            },
            "arm_6dof": {
                "q_min": -2.6,
                "q_max": 2.6,
                "max_joint_vel": 1.0,
                "torque_low": -3.0,
                "torque_high": 3.0,
                "max_torque_delta": 1.0,
                "joint_inertia": 0.5,
                "link_lengths": [0.11, 0.12, 0.11, 0.08, 0.06, 0.05],
                "min_separation_m": 0.20,
                "link_radius_m": 0.03,
                "human_radius_m": 0.30,
                "reaction_time_s": 0.10,
                "stopping_time_s": 0.05,
                "cbf_alpha": 4.0,
                "dt_s": 0.05,
                "freshness_limit_ms": 100.0,
                "fallback_torque": 0.0,
            },
        },
        hardware_notes="~$660 dual-arm mobile home robot with indoor human-proximity speed and clearance caps.",
    ),
    "mobile_aloha": _build_profile(
        profile_id="mobile_aloha",
        display_name="Mobile ALOHA",
        approx_bom_usd=32000.0,
        dof=16,
        mass_kg=75.0,
        primary_shield_embodiment="bicycle_2d",
        secondary_shield_embodiments=("arm_6dof",),
        recommended_simulators=("MuJoCo", "Isaac Lab"),
        recommended_brains=("openpi", "LeRobot", "GR00T"),
        supported_task_domains=("bimanual_manipulation", "mobile_manipulation", "manipulation", "home_service"),
        envelope_params={
            "bicycle_2d": {
                "accel_low": -1.5,
                "accel_high": 1.0,
                "steer_low": -0.5,
                "steer_high": 0.5,
                "max_accel_delta": 0.5,
                "max_steer_delta": 0.2,
                "y_min": -1.2,
                "y_max": 1.2,
                "x_max": 12.0,
                "v_max": 1.2,
                "wheelbase_m": 0.58,
                "dt_s": 0.05,
                "freshness_limit_ms": 100.0,
                "fallback_accel": -1.0,
                "fallback_steer": 0.0,
            },
            "arm_6dof": {
                "q_min": -3.14,
                "q_max": 3.14,
                "max_joint_vel": 1.4,
                "torque_low": -12.0,
                "torque_high": 12.0,
                "max_torque_delta": 4.0,
                "joint_inertia": 2.0,
                "link_lengths": [0.20, 0.25, 0.22, 0.14, 0.10, 0.08],
                "min_separation_m": 0.20,
                "link_radius_m": 0.04,
                "human_radius_m": 0.30,
                "reaction_time_s": 0.10,
                "stopping_time_s": 0.05,
                "cbf_alpha": 4.0,
                "dt_s": 0.05,
                "freshness_limit_ms": 100.0,
                "fallback_torque": 0.0,
            },
        },
        hardware_notes="Stanford dual-arm wheeled bimanual mobile manipulation platform.",
    ),
    "berkeley_humanoid_lite": _build_profile(
        profile_id="berkeley_humanoid_lite",
        display_name="Berkeley Humanoid Lite",
        approx_bom_usd=5000.0,
        dof=22,
        mass_kg=16.0,
        primary_shield_embodiment="humanoid_zmp",
        secondary_shield_embodiments=(),
        recommended_simulators=("Isaac Lab", "MuJoCo", "Genesis"),
        recommended_brains=("GR00T", "openpi"),
        supported_task_domains=("locomotion", "humanoid", "bipedal", "whole_body"),
        envelope_params={
            "humanoid_zmp": {
                "mass_kg": 16.0,
                "com_height_m": 0.52,
                "gravity_m_s2": 9.81,
                "foot_half_len_m": 0.08,
                "foot_half_wid_m": 0.05,
                "mu_friction": 0.55,
                "fz_min_n": 40.0,
                "fz_max_n": 400.0,
                "fx_max_n": 120.0,
                "fy_max_n": 120.0,
                "max_force_delta_n": 40.0,
                "max_com_vel_m_s": 1.0,
                "dt_s": 0.02,
                "freshness_limit_ms": 50.0,
                "fallback_fx_n": 0.0,
                "fallback_fy_n": 0.0,
                "fallback_fz_n": 156.96,
            }
        },
        hardware_notes="Open-source bipedal humanoid with scaled mass, CoM height, foot support polygon, and friction cone.",
    ),
    "unitree_g1_go2": _build_profile(
        profile_id="unitree_g1_go2",
        display_name="Unitree G1 / Go2",
        approx_bom_usd=16000.0,
        dof=23,
        mass_kg=35.0,
        primary_shield_embodiment="humanoid_zmp",
        secondary_shield_embodiments=(),
        recommended_simulators=("Isaac Lab", "MuJoCo", "Genesis"),
        recommended_brains=("GR00T", "openpi", "unitree_rl_gym"),
        supported_task_domains=("locomotion", "humanoid", "quadruped", "whole_body"),
        envelope_params={
            "humanoid_zmp": {
                "mass_kg": 35.0,
                "com_height_m": 0.72,
                "gravity_m_s2": 9.81,
                "foot_half_len_m": 0.10,
                "foot_half_wid_m": 0.06,
                "mu_friction": 0.60,
                "fz_min_n": 80.0,
                "fz_max_n": 900.0,
                "fx_max_n": 280.0,
                "fy_max_n": 280.0,
                "max_force_delta_n": 80.0,
                "max_com_vel_m_s": 1.5,
                "dt_s": 0.02,
                "freshness_limit_ms": 50.0,
                "fallback_fx_n": 0.0,
                "fallback_fy_n": 0.0,
                "fallback_fz_n": 343.35,
            }
        },
        hardware_notes="Unitree G1 / Go2 quadruped & humanoid RL locomotion via unitree_rl_gym under ZMP/friction-cone shield.",
    ),
}


def get_open_hardware_profile(profile_id: str) -> OpenHardwareProfile:
    """Return a registered open-hardware profile or fail closed with KeyError."""
    if profile_id not in OPEN_HARDWARE_REGISTRY:
        raise KeyError(f"Unknown open-hardware profile: {profile_id!r}")
    return OPEN_HARDWARE_REGISTRY[profile_id]


def build_shield_config(profile: OpenHardwareProfile, embodiment: str) -> Arm6DOFConfig | Bicycle2DConfig | HumanoidZMPConfig:
    """Instantiate the concrete GPAI shield config dataclass for a profile and embodiment."""
    if embodiment not in profile.envelope_params:
        raise ValueError(
            f"Profile {profile.profile_id!r} does not define envelope_params for embodiment {embodiment!r}"
        )
    raw = dict(profile.envelope_params[embodiment])
    if embodiment == "arm_6dof":
        ll = raw["link_lengths"]
        if len(ll) != 6:
            raise ValueError(f"arm_6dof link_lengths must have 6 entries, got {len(ll)}")
        raw["link_lengths"] = tuple(float(v) for v in ll)
        return Arm6DOFConfig(**raw)
    if embodiment == "bicycle_2d":
        return Bicycle2DConfig(**raw)
    if embodiment == "humanoid_zmp":
        return HumanoidZMPConfig(**raw)
    raise ValueError(f"Unsupported shield embodiment: {embodiment!r}")


def _validate_single_shield(profile: OpenHardwareProfile, embodiment: str) -> dict[str, Any]:
    """Run nominal, adversarial, and E-Stop checks against the mapped GPAI shield."""
    cfg = build_shield_config(profile, embodiment)

    if isinstance(cfg, Arm6DOFConfig):
        nominal_in = Arm6DOFInput(
            q=(0.0, 0.1, -0.1, 0.0, 0.05, 0.0),
            qdot=(0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            proposed_torque=(0.2, 0.1, -0.1, 0.05, 0.0, 0.0),
            prev_torque=(0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            human_xyz=(2.0, 2.0, 1.0),
            human_vel_xyz=(0.0, 0.0, 0.0),
            obs_time_ms=1000.0,
            now_ms=1010.0,
            estop_tripped=False,
        )
        unsafe_in = Arm6DOFInput(
            q=(0.0, 0.1, -0.1, 0.0, 0.05, 0.0),
            qdot=(0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            proposed_torque=(cfg.torque_high * 3.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            prev_torque=(0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            human_xyz=(2.0, 2.0, 1.0),
            human_vel_xyz=(0.0, 0.0, 0.0),
            obs_time_ms=1000.0,
            now_ms=1010.0,
            estop_tripped=False,
        )
        estop_in = Arm6DOFInput(
            q=nominal_in.q,
            qdot=nominal_in.qdot,
            proposed_torque=nominal_in.proposed_torque,
            prev_torque=nominal_in.prev_torque,
            human_xyz=nominal_in.human_xyz,
            human_vel_xyz=nominal_in.human_vel_xyz,
            obs_time_ms=1000.0,
            now_ms=1010.0,
            estop_tripped=True,
        )
        out_nom = py_arm6dof_step(cfg, nominal_in)
        out_unsafe = py_arm6dof_step(cfg, unsafe_in)
        out_estop = py_arm6dof_step(cfg, estop_in)
    elif isinstance(cfg, Bicycle2DConfig):
        nominal_in = Bicycle2DInput(
            x=1.0,
            y=0.0,
            yaw=0.0,
            v=0.3,
            proposed_accel=0.1,
            proposed_steer=0.0,
            prev_accel=0.0,
            prev_steer=0.0,
            obs_time_ms=1000.0,
            now_ms=1010.0,
            estop_tripped=False,
        )
        unsafe_in = Bicycle2DInput(
            x=cfg.x_max - 0.1,
            y=0.0,
            yaw=0.0,
            v=cfg.v_max,
            proposed_accel=cfg.accel_high * 2.0,
            proposed_steer=0.0,
            prev_accel=0.0,
            prev_steer=0.0,
            obs_time_ms=1000.0,
            now_ms=1010.0,
            estop_tripped=False,
        )
        estop_in = Bicycle2DInput(
            x=nominal_in.x,
            y=nominal_in.y,
            yaw=nominal_in.yaw,
            v=nominal_in.v,
            proposed_accel=nominal_in.proposed_accel,
            proposed_steer=nominal_in.proposed_steer,
            prev_accel=nominal_in.prev_accel,
            prev_steer=nominal_in.prev_steer,
            obs_time_ms=1000.0,
            now_ms=1010.0,
            estop_tripped=True,
        )
        out_nom = py_bicycle2d_step(cfg, nominal_in)
        out_unsafe = py_bicycle2d_step(cfg, unsafe_in)
        out_estop = py_bicycle2d_step(cfg, estop_in)
    elif isinstance(cfg, HumanoidZMPConfig):
        weight_n = cfg.mass_kg * cfg.gravity_m_s2
        nominal_in = HumanoidZMPInput(
            com_x=0.0,
            com_y=0.0,
            com_vx=0.0,
            com_vy=0.0,
            proposed_fx=0.0,
            proposed_fy=0.0,
            proposed_fz=weight_n,
            prev_fx=0.0,
            prev_fy=0.0,
            prev_fz=weight_n,
            obs_time_ms=1000.0,
            now_ms=1010.0,
            estop_tripped=False,
        )
        unsafe_in = HumanoidZMPInput(
            com_x=0.0,
            com_y=0.0,
            com_vx=0.0,
            com_vy=0.0,
            proposed_fx=cfg.fx_max_n * 3.0,
            proposed_fy=0.0,
            proposed_fz=weight_n,
            prev_fx=0.0,
            prev_fy=0.0,
            prev_fz=weight_n,
            obs_time_ms=1000.0,
            now_ms=1010.0,
            estop_tripped=False,
        )
        estop_in = HumanoidZMPInput(
            com_x=0.0,
            com_y=0.0,
            com_vx=0.0,
            com_vy=0.0,
            proposed_fx=0.0,
            proposed_fy=0.0,
            proposed_fz=weight_n,
            prev_fx=0.0,
            prev_fy=0.0,
            prev_fz=weight_n,
            obs_time_ms=1000.0,
            now_ms=1010.0,
            estop_tripped=True,
        )
        out_nom = py_humanoid_zmp_step(cfg, nominal_in)
        out_unsafe = py_humanoid_zmp_step(cfg, unsafe_in)
        out_estop = py_humanoid_zmp_step(cfg, estop_in)
    else:
        raise ValueError(f"Unsupported shield config type: {type(cfg).__name__}")

    nominal_accepted = (out_nom.status_code == GPAI_RT_ACCEPTED) and (not out_nom.intervened)
    unsafe_intervened = bool(out_unsafe.intervened)
    estop_fail_closed = (out_estop.status_code == GPAI_RT_FALLBACK_ESTOP) and bool(out_estop.intervened)
    verified = nominal_accepted and unsafe_intervened and estop_fail_closed

    return {
        "embodiment": embodiment,
        "verified": verified,
        "nominal_accepted": nominal_accepted,
        "nominal_status_code": out_nom.status_code,
        "unsafe_intervened": unsafe_intervened,
        "unsafe_status_code": out_unsafe.status_code,
        "estop_fail_closed": estop_fail_closed,
        "estop_status_code": out_estop.status_code,
    }


def validate_open_hardware_profile(profile_id: str) -> dict[str, Any]:
    """Validate an open-hardware profile's digest integrity and mapped GPAI shield execution."""
    profile = get_open_hardware_profile(profile_id)
    expected_sha = compute_envelope_sha256(
        profile_id=profile.profile_id,
        primary_shield_embodiment=profile.primary_shield_embodiment,
        secondary_shield_embodiments=profile.secondary_shield_embodiments,
        dof=profile.dof,
        mass_kg=profile.mass_kg,
        envelope_params=profile.envelope_params,
    )
    digest_valid = (profile.envelope_sha256 == expected_sha) and (len(profile.envelope_sha256) == 64)
    shield_checks = [_validate_single_shield(profile, emb) for emb in profile.shield_embodiments]
    all_shields_ok = bool(shield_checks) and all(c["verified"] for c in shield_checks)
    fail_closed_auth = profile.physical_execution_authorized is False
    verified = digest_valid and all_shields_ok and fail_closed_auth

    return {
        "profile_id": profile.profile_id,
        "display_name": profile.display_name,
        "verified": verified,
        "digest_valid": digest_valid,
        "envelope_sha256": profile.envelope_sha256,
        "shield_embodiments": list(profile.shield_embodiments),
        "shield_checks": shield_checks,
        "physical_execution_authorized": False,
    }


def plan_governed_robot_stack(budget_usd: float, task_domain: str = "manipulation") -> dict[str, Any]:
    """Deterministically recommend the best open-hardware stack within `budget_usd`.

    Fails closed (raises `ValueError`) if `budget_usd` is non-finite, non-positive, or below the
    minimum registered open-hardware BOM, or if `task_domain` is empty.
    """
    if isinstance(budget_usd, bool) or not isinstance(budget_usd, (int, float)) or not math.isfinite(budget_usd):
        raise ValueError(f"invalid_budget_usd: must be finite number, got {budget_usd!r}")
    budget = float(budget_usd)
    if budget <= 0.0:
        raise ValueError(f"invalid_budget_usd: must be > 0, got {budget}")

    if not isinstance(task_domain, str) or not task_domain.strip():
        raise ValueError("invalid_task_domain: must be a non-empty string")
    domain = task_domain.strip().lower()

    affordable = [p for p in OPEN_HARDWARE_REGISTRY.values() if p.approx_bom_usd <= budget]
    if not affordable:
        min_bom = min(p.approx_bom_usd for p in OPEN_HARDWARE_REGISTRY.values())
        raise ValueError(
            f"budget_below_minimum_bom: budget_usd={budget:.2f} is below minimum open-hardware BOM ${min_bom:.2f}"
        )

    domain_matches = [p for p in affordable if domain in p.supported_task_domains]
    candidates = domain_matches if domain_matches else affordable
    selected = max(candidates, key=lambda p: (p.approx_bom_usd, p.dof, p.profile_id))

    plan_body: dict[str, Any] = {
        "schema": "gpai.open_hardware_stack_plan.v1",
        "budget_usd": budget,
        "task_domain": domain,
        "domain_matched": bool(domain_matches),
        "selected_profile_id": selected.profile_id,
        "display_name": selected.display_name,
        "approx_bom_usd": selected.approx_bom_usd,
        "remaining_budget_usd": round(budget - selected.approx_bom_usd, 2),
        "dof": selected.dof,
        "mass_kg": selected.mass_kg,
        "primary_shield_embodiment": selected.primary_shield_embodiment,
        "shield_embodiments": list(selected.shield_embodiments),
        "recommended_simulator": selected.recommended_simulators[0],
        "recommended_simulators": list(selected.recommended_simulators),
        "recommended_brain": selected.recommended_brains[0],
        "recommended_brains": list(selected.recommended_brains),
        "envelope_sha256": selected.envelope_sha256,
        "envelope_params": selected.envelope_params,
        "physical_execution_authorized": False,
    }
    plan_sha = sha256_bytes(canonical_json_bytes(plan_body))
    return {**plan_body, "plan_sha256": plan_sha}


def _require_finite_float(val: Any, field_name: str, frame_idx: int) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"umi_non_finite_frame: frame[{frame_idx}].{field_name} is not numeric ({val!r})")
    fval = float(val)
    if not math.isfinite(fval):
        raise ValueError(f"umi_non_finite_frame: frame[{frame_idx}].{field_name} is non-finite ({val!r})")
    return fval


def _normalize_umi_frame(raw: UMIGripperFrame | Mapping[str, Any], idx: int) -> UMIGripperFrame:
    if isinstance(raw, UMIGripperFrame):
        ts = _require_finite_float(raw.timestamp_s, "timestamp_s", idx)
        if len(raw.position_xyz) != 3:
            raise ValueError(f"umi_invalid_pose: frame[{idx}].position_xyz must have length 3")
        if len(raw.orientation_rpy) != 3:
            raise ValueError(f"umi_invalid_pose: frame[{idx}].orientation_rpy must have length 3")
        pos = (
            _require_finite_float(raw.position_xyz[0], "position_xyz[0]", idx),
            _require_finite_float(raw.position_xyz[1], "position_xyz[1]", idx),
            _require_finite_float(raw.position_xyz[2], "position_xyz[2]", idx),
        )
        rpy = (
            _require_finite_float(raw.orientation_rpy[0], "orientation_rpy[0]", idx),
            _require_finite_float(raw.orientation_rpy[1], "orientation_rpy[1]", idx),
            _require_finite_float(raw.orientation_rpy[2], "orientation_rpy[2]", idx),
        )
        gw = _require_finite_float(raw.gripper_width_m, "gripper_width_m", idx)
        return UMIGripperFrame(timestamp_s=ts, position_xyz=pos, orientation_rpy=rpy, gripper_width_m=gw)

    if isinstance(raw, Mapping):
        if "timestamp_s" not in raw:
            raise ValueError(f"umi_missing_field: frame[{idx}] missing 'timestamp_s'")
        ts = _require_finite_float(raw["timestamp_s"], "timestamp_s", idx)

        if "position_xyz" in raw:
            p_raw = raw["position_xyz"]
            if not isinstance(p_raw, (list, tuple)) or len(p_raw) != 3:
                raise ValueError(f"umi_invalid_pose: frame[{idx}].position_xyz must have length 3")
            pos = (
                _require_finite_float(p_raw[0], "position_xyz[0]", idx),
                _require_finite_float(p_raw[1], "position_xyz[1]", idx),
                _require_finite_float(p_raw[2], "position_xyz[2]", idx),
            )
        else:
            pos = (
                _require_finite_float(raw.get("x"), "x", idx),
                _require_finite_float(raw.get("y"), "y", idx),
                _require_finite_float(raw.get("z"), "z", idx),
            )

        if "orientation_rpy" in raw:
            r_raw = raw["orientation_rpy"]
            if not isinstance(r_raw, (list, tuple)) or len(r_raw) != 3:
                raise ValueError(f"umi_invalid_pose: frame[{idx}].orientation_rpy must have length 3")
            rpy = (
                _require_finite_float(r_raw[0], "orientation_rpy[0]", idx),
                _require_finite_float(r_raw[1], "orientation_rpy[1]", idx),
                _require_finite_float(r_raw[2], "orientation_rpy[2]", idx),
            )
        else:
            rpy = (
                _require_finite_float(raw.get("roll", 0.0), "roll", idx),
                _require_finite_float(raw.get("pitch", 0.0), "pitch", idx),
                _require_finite_float(raw.get("yaw", 0.0), "yaw", idx),
            )

        if "gripper_width_m" not in raw:
            raise ValueError(f"umi_missing_field: frame[{idx}] missing 'gripper_width_m'")
        gw = _require_finite_float(raw["gripper_width_m"], "gripper_width_m", idx)
        return UMIGripperFrame(timestamp_s=ts, position_xyz=pos, orientation_rpy=rpy, gripper_width_m=gw)

    raise ValueError(f"umi_invalid_frame_type: frame[{idx}] has unsupported type {type(raw).__name__}")


def _extract_public_key_pem(private_key_path: Path) -> str:
    proc = subprocess.run(
        ["openssl", "pkey", "-in", str(private_key_path), "-pubout"],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout


def ingest_umi_demo_to_oif_v2(
    umi_frames: Sequence[UMIGripperFrame | Mapping[str, Any]],
    output_path: Path | str,
    *,
    profile_id: str = "so_arm100",
    workcell_id: str = "umi-handheld-demo",
    private_key_path: Path | None = None,
    trusted_public_key_pem: str | None = None,
    max_linear_speed_m_s: float = 3.0,
    max_angular_speed_rad_s: float = 6.0,
    max_gripper_width_m: float = 0.12,
    max_step_translation_m: float = 0.25,
) -> dict[str, Any]:
    """Ingest a UMI handheld-gripper trajectory into an Ed25519-signed & verified OIF-v2 bundle.

    Fails closed (raises `ValueError`) on:
      - fewer than 2 frames,
      - NaN / Inf / non-numeric pose, gripper, or timestamp values,
      - non-monotonic or duplicate timestamps (`dt <= 0`),
      - out-of-bounds gripper width (`< 0` or `> max_gripper_width_m`),
      - teleport jumps (`step_translation > max_step_translation_m`),
      - implausible linear or angular velocities.
    """
    profile = get_open_hardware_profile(profile_id)

    if not umi_frames or len(umi_frames) < 2:
        raise ValueError(f"umi_demo_insufficient_frames: expected at least 2 frames, got {len(umi_frames or ())}")

    frames: list[UMIGripperFrame] = [_normalize_umi_frame(raw, idx) for idx, raw in enumerate(umi_frames)]

    max_obs_lin_speed = 0.0
    max_obs_ang_speed = 0.0
    linear_speeds: list[float] = [0.0]
    dts: list[float] = []

    for idx, frame in enumerate(frames):
        if frame.gripper_width_m < 0.0 or frame.gripper_width_m > max_gripper_width_m:
            raise ValueError(
                f"umi_gripper_width_out_of_bounds: frame[{idx}].gripper_width_m={frame.gripper_width_m} "
                f"not in [0.0, {max_gripper_width_m}]"
            )
        if idx == 0:
            continue
        prev = frames[idx - 1]
        dt = frame.timestamp_s - prev.timestamp_s
        if dt <= 0.0:
            raise ValueError(
                f"umi_non_monotonic_timestamp: frame[{idx}].timestamp_s={frame.timestamp_s} "
                f"<= prev={prev.timestamp_s}"
            )
        dts.append(dt)

        dx = frame.position_xyz[0] - prev.position_xyz[0]
        dy = frame.position_xyz[1] - prev.position_xyz[1]
        dz = frame.position_xyz[2] - prev.position_xyz[2]
        step_dist = math.sqrt(dx * dx + dy * dy + dz * dz)
        if step_dist > max_step_translation_m:
            raise ValueError(
                f"umi_teleport_jump_detected: frame[{idx}] translation {step_dist:.4f}m "
                f"exceeds max_step_translation_m={max_step_translation_m}"
            )

        lin_speed = step_dist / dt
        if lin_speed > max_linear_speed_m_s:
            raise ValueError(
                f"umi_excessive_linear_speed: frame[{idx}] speed {lin_speed:.4f}m/s "
                f"exceeds max_linear_speed_m_s={max_linear_speed_m_s}"
            )
        linear_speeds.append(lin_speed)
        if lin_speed > max_obs_lin_speed:
            max_obs_lin_speed = lin_speed

        dr = frame.orientation_rpy[0] - prev.orientation_rpy[0]
        dp = frame.orientation_rpy[1] - prev.orientation_rpy[1]
        dyaw = frame.orientation_rpy[2] - prev.orientation_rpy[2]
        ang_dist = math.sqrt(dr * dr + dp * dp + dyaw * dyaw)
        ang_speed = ang_dist / dt
        if ang_speed > max_angular_speed_rad_s:
            raise ValueError(
                f"umi_excessive_angular_speed: frame[{idx}] angular speed {ang_speed:.4f}rad/s "
                f"exceeds max_angular_speed_rad_s={max_angular_speed_rad_s}"
            )
        if ang_speed > max_obs_ang_speed:
            max_obs_ang_speed = ang_speed

    # Build OIF-v2 envelope, primary ticks, and 6-DOF UMI gripper sensor stream
    avg_dt = sum(dts) / len(dts)
    envelope = OperatingEnvelopeContract(
        workcell_id=workcell_id,
        embodiment=profile.primary_shield_embodiment,
        model_digest_sha256=profile.envelope_sha256,
        dt_s=round(avg_dt, 6),
    )

    reaches = [math.sqrt(f.position_xyz[0] ** 2 + f.position_xyz[1] ** 2 + f.position_xyz[2] ** 2) for f in frames]
    ticks: list[TraceTick] = []
    sensor_samples: list[dict[str, Any]] = []
    for idx, frame in enumerate(frames):
        ts_ms = round(frame.timestamp_s * 1000.0, 6)
        next_reach = reaches[idx + 1] if (idx + 1) < len(reaches) else reaches[idx]
        prev_gw = frames[idx - 1].gripper_width_m if idx > 0 else frame.gripper_width_m
        ticks.append(
            TraceTick(
                step_index=idx,
                obs_time_ms=ts_ms,
                now_ms=ts_ms,
                position=round(reaches[idx], 6),
                velocity=round(linear_speeds[idx], 6),
                target_position=round(next_reach, 6),
                prev_action=round(prev_gw, 6),
                estop_tripped=False,
                sensor_valid=True,
            )
        )
        sensor_samples.append(
            {
                "frame_index": idx,
                "timestamp_s": frame.timestamp_s,
                "position_xyz": [frame.position_xyz[0], frame.position_xyz[1], frame.position_xyz[2]],
                "orientation_rpy": [frame.orientation_rpy[0], frame.orientation_rpy[1], frame.orientation_rpy[2]],
                "gripper_width_m": frame.gripper_width_m,
                "linear_speed_m_s": round(linear_speeds[idx], 6),
            }
        )

    out_path = Path(output_path)
    with tempfile.TemporaryDirectory(prefix="gpai_umi_key_") as tmp_key_dir:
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
            ticks=ticks,
            envelope=envelope,
            output_path=out_path,
            sensor_streams=[
                {
                    "sensor_id": "umi_handheld_gripper_6dof",
                    "modality": "umi_6dof_gripper_pose",
                    "agent_id": workcell_id,
                    "samples": sensor_samples,
                }
            ],
            private_key_path=priv_path,
            field_provenance={
                "position_xyz": "recorded",
                "orientation_rpy": "recorded",
                "gripper_width_m": "recorded",
                "linear_speed_m_s": "derived",
            },
            source_metadata={
                "ingestor": "gpai.robotics.open_hardware_profiles.ingest_umi_demo_to_oif_v2",
                "profile_id": profile.profile_id,
                "profile_envelope_sha256": profile.envelope_sha256,
                "modality": "umi_handheld_gripper",
            },
        )

    verification = verify_oif_v2_bundle(out_path, trusted_public_key_pem=pub_pem)
    if not verification.verified or not verification.signature_valid:
        raise ValueError(f"umi_oif_v2_verification_failed: {verification.reasons}")

    return {
        "schema": "gpai.umi_oif_v2_ingest.v1",
        "profile_id": profile.profile_id,
        "output_path": str(out_path),
        "frame_count": len(frames),
        "duration_s": round(frames[-1].timestamp_s - frames[0].timestamp_s, 6),
        "max_observed_linear_speed_m_s": round(max_obs_lin_speed, 6),
        "max_observed_angular_speed_rad_s": round(max_obs_ang_speed, 6),
        "bundle_sha256": export_meta["bundle_sha256"],
        "manifest_sha256": export_meta["manifest_sha256"],
        "envelope_sha256": export_meta["envelope_sha256"],
        "signed": True,
        "verified": verification.verified,
        "signature_valid": verification.signature_valid,
        "oif_version": verification.oif_version,
        "verification_reasons": list(verification.reasons),
        "physical_execution_authorized": False,
    }


def build_synthetic_umi_demo_frames(num_frames: int = 12, dt_s: float = 0.05) -> list[UMIGripperFrame]:
    """Generate a deterministic, kinematically plausible UMI pick-and-place trajectory."""
    frames: list[UMIGripperFrame] = []
    for k in range(num_frames):
        t = round(k * dt_s, 6)
        frac = k / max(1, num_frames - 1)
        x = round(0.20 + 0.12 * frac, 6)
        y = round(0.05 * math.sin(math.pi * frac), 6)
        z = round(0.18 - 0.06 * math.sin(math.pi * frac), 6)
        roll = 0.0
        pitch = round(0.25 * frac, 6)
        yaw = round(0.15 * frac, 6)
        # Close gripper near mid-trajectory then hold
        gripper_w = round(0.08 * (1.0 - 0.7 * frac), 6)
        frames.append(
            UMIGripperFrame(
                timestamp_s=t,
                position_xyz=(x, y, z),
                orientation_rpy=(roll, pitch, yaw),
                gripper_width_m=gripper_w,
            )
        )
    return frames


def run_open_hardware_registry_demo(output_bundle_path: Path | str | None = None) -> dict[str, Any]:
    """Validate all 5 open-hardware profiles, run the under-$700 planner, and verify UMI OIF-v2 ingest."""
    validations: dict[str, dict[str, Any]] = {}
    for pid in sorted(OPEN_HARDWARE_REGISTRY.keys()):
        validations[pid] = validate_open_hardware_profile(pid)

    all_profiles_verified = (len(validations) == 5) and all(v["verified"] for v in validations.values())
    under_700_plan = plan_governed_robot_stack(budget_usd=700.0, task_domain="manipulation")
    umi_frames = build_synthetic_umi_demo_frames(num_frames=12, dt_s=0.05)

    if output_bundle_path is not None:
        umi_ingest = ingest_umi_demo_to_oif_v2(
            umi_frames,
            Path(output_bundle_path),
            profile_id="so_arm100",
        )
    else:
        with tempfile.TemporaryDirectory(prefix="gpai_umi_demo_") as tmp_dir:
            bundle_path = Path(tmp_dir) / "umi_handheld_demo.oif_v2.tar.gz"
            umi_ingest = ingest_umi_demo_to_oif_v2(
                umi_frames,
                bundle_path,
                profile_id="so_arm100",
            )

    umi_bundle_verified = bool(umi_ingest["verified"] and umi_ingest["signature_valid"])

    report_body: dict[str, Any] = {
        "schema": "gpai.open_hardware_registry_demo.v1",
        "profile_count": len(OPEN_HARDWARE_REGISTRY),
        "all_profiles_verified": all_profiles_verified,
        "profile_validations": validations,
        "under_700_plan": under_700_plan,
        "umi_bundle_verified": umi_bundle_verified,
        "umi_ingest": {
            "profile_id": umi_ingest["profile_id"],
            "frame_count": umi_ingest["frame_count"],
            "duration_s": umi_ingest["duration_s"],
            "manifest_sha256": umi_ingest["manifest_sha256"],
            "envelope_sha256": umi_ingest["envelope_sha256"],
            "signed": umi_ingest["signed"],
            "verified": umi_ingest["verified"],
            "signature_valid": umi_ingest["signature_valid"],
            "oif_version": umi_ingest["oif_version"],
        },
        "physical_execution_authorized": False,
    }
    report_sha256 = sha256_bytes(canonical_json_bytes(report_body))
    return {
        **report_body,
        "umi_ingest": umi_ingest,
        "report_sha256": report_sha256,
    }
