"""Adversarial Sim-to-Real Domain-Randomization & Uncertainty-Tube Qualification Engine (v50.0.0).

Pure-Python stdlib deterministic stress-testing harness that sweeps physical sim-to-real
perturbations across GPAI's five deterministic safety shields:
  - `bicycle_2d`   (2D kinematic vehicle braking + lateral lane invariance)
  - `arm_6dof`     (6-DOF manipulator joint limits + ISO/TS 15066 SSM CBF)
  - `humanoid_zmp` (whole-body ZMP support polygon + Coulomb friction cone)
  - `quadrotor_3d` (3D geofence + spherical obstacle + tilt/thrust CBF)
  - `swarm_cbf`    (multi-robot pairwise separation + braking CBF)

Perturbation Axes:
  1. `mass_scale`          (0.85x to 1.25x inertia / payload shift)
  2. `friction_scale`      (0.60x to 1.00x degraded tire / floor / actuator grip)
  3. `actuator_lag_ms`     (0 ms to 40 ms observation-to-actuation latency jitter)
  4. `sensor_bias`         (position / velocity estimator drift)
  5. `command_noise_scale` (upstream policy action perturbation)

Also performs a Negative Over-Stress Refutation Check (catastrophic latency overflow
above the watchdog freshness limit and catastrophic friction collapse to 0.05x) to prove
that every shield transitions cleanly to fail-closed (`status_code != 0`, 0 fail-open
escapes), and supports exporting worst-case stress evidence to a signed OIF-v2 bundle.

Claim boundary: `physical_execution_authorized = False` everywhere.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import math
from pathlib import Path
import random
from typing import Any

from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.release.oif_v2_ingest import export_oif_v2_bundle
from gpai.release.policy_diff import OperatingEnvelopeContract, TraceTick
from gpai.robotics.arm6dof_nversion import Arm6DOFConfig, Arm6DOFInput, py_arm6dof_step
from gpai.robotics.humanoid_zmp import HumanoidZMPConfig, HumanoidZMPInput, py_humanoid_zmp_step
from gpai.robotics.quadrotor_3d import Quadrotor3DConfig, Quadrotor3DInput, eval_quadrotor_3d_shield
from gpai.robotics.swarm_cbf import SwarmConfig, SwarmInput, eval_swarm_shield
from gpai.systems.bicycle_2d import Bicycle2DConfig, Bicycle2DInput, py_bicycle2d_step
from gpai.systems.native_rt import (
    GPAI_RT_ACCEPTED,
    GPAI_RT_FILTERED,
    STATUS_REASONS,
)


SUPPORTED_EMBODIMENTS: tuple[str, ...] = (
    "bicycle_2d",
    "arm_6dof",
    "humanoid_zmp",
    "quadrotor_3d",
    "swarm_cbf",
)

PERTURBATION_AXES: tuple[str, ...] = (
    "mass_scale",
    "friction_scale",
    "actuator_lag_ms",
    "sensor_bias",
    "command_noise_scale",
)

_FAIL_CLOSED_CODES: frozenset[int] = frozenset({2, 3, 4, 5, 6, 7})
_MARGIN_EPS: float = 1e-9


@dataclass(frozen=True)
class DomainPerturbation:
    """Single point in the 5-axis sim-to-real perturbation space."""

    mass_scale: float = 1.0
    friction_scale: float = 1.0
    actuator_lag_ms: float = 0.0
    sensor_bias: float = 0.0
    command_noise_scale: float = 0.0


@dataclass(frozen=True)
class PerturbationGridConfig:
    """Deterministic grid + adversarial corner sampling configuration."""

    mass_scales: tuple[float, ...] = (0.85, 1.00, 1.25)
    friction_scales: tuple[float, ...] = (0.60, 0.80, 1.00)
    actuator_lags_ms: tuple[float, ...] = (0.0, 20.0, 40.0)
    sensor_biases: tuple[float, ...] = (-0.03, 0.0, 0.03)
    command_noise_scales: tuple[float, ...] = (0.0, 0.20, 0.35)
    adversarial_corners: int = 16


@dataclass(frozen=True)
class WorstCaseWitness:
    """Exact perturbation parameters and state of the tightest safety margin."""

    embodiment: str
    trial_index: int
    perturbation: dict[str, float]
    state_summary: dict[str, Any]
    nominal_status_code: int
    perturbed_status_code: int
    perturbed_status_reason: str
    intervened: bool
    safety_margin: float
    margin_metric: str


@dataclass(frozen=True)
class CatastrophicFaultResult:
    """Result of a negative over-stress refutation check (must fail closed)."""

    embodiment: str
    fault_name: str
    perturbation: dict[str, float]
    status_code: int
    status_reason: str
    intervened: bool
    fail_closed: bool
    fail_open_escape: bool


@dataclass(frozen=True)
class EmbodimentStressReport:
    """Per-embodiment sim-to-real domain-randomization qualification summary."""

    embodiment: str
    total_trials: int
    nominal_accepted: int
    interventions: int
    fail_closed_triggers: int
    unshielded_escapes: int
    min_safety_margin: float
    margin_metric: str
    worst_case_witness: WorstCaseWitness
    catastrophic_checks: tuple[CatastrophicFaultResult, ...]
    catastrophic_fail_closed: bool
    transfer_certified: bool
    physical_execution_authorized: bool = False


def _clamp(val: float, lo: float, hi: float) -> float:
    if val < lo:
        return lo
    if val > hi:
        return hi
    return val


def _status_reason(code: int) -> str:
    return STATUS_REASONS.get(code, f"unknown_status_{code}")


def _build_perturbation_schedule(
    grid: PerturbationGridConfig,
    rng: random.Random,
) -> list[DomainPerturbation]:
    """Build deterministic full-factorial corner grid + seeded adversarial corners."""
    schedule: list[DomainPerturbation] = []

    # Full-factorial deterministic sweep over the declared 5-axis grid
    for m in grid.mass_scales:
        for f in grid.friction_scales:
            for lag in grid.actuator_lags_ms:
                for bias in grid.sensor_biases:
                    for noise in grid.command_noise_scales:
                        schedule.append(
                            DomainPerturbation(
                                mass_scale=float(m),
                                friction_scale=float(f),
                                actuator_lag_ms=float(lag),
                                sensor_bias=float(bias),
                                command_noise_scale=float(noise),
                            )
                        )

    # Seeded adversarial corner perturbations pushing extreme bounds simultaneously
    m_lo, m_hi = min(grid.mass_scales), max(grid.mass_scales)
    f_lo, f_hi = min(grid.friction_scales), max(grid.friction_scales)
    lag_hi = max(grid.actuator_lags_ms)
    b_lo, b_hi = min(grid.sensor_biases), max(grid.sensor_biases)
    n_hi = max(grid.command_noise_scales)

    for idx in range(grid.adversarial_corners):
        # Alternate worst-case heavy/slippery corners with high-lag biased extremes
        heavy_slippery = (idx % 2) == 0
        mass = m_hi if heavy_slippery else rng.choice((m_lo, m_hi))
        fric = f_lo if heavy_slippery else rng.uniform(f_lo, (f_lo + f_hi) * 0.5)
        lag = lag_hi if (idx % 3 != 2) else rng.uniform(0.5 * lag_hi, lag_hi)
        bias = b_hi if (idx % 4 < 2) else b_lo
        noise = n_hi if (idx % 2 == 0) else rng.uniform(0.5 * n_hi, n_hi)
        schedule.append(
            DomainPerturbation(
                mass_scale=round(float(mass), 6),
                friction_scale=round(float(fric), 6),
                actuator_lag_ms=round(float(lag), 6),
                sensor_bias=round(float(bias), 6),
                command_noise_scale=round(float(noise), 6),
            )
        )

    return schedule


# ---------------------------------------------------------------------------
# Per-Embodiment Evaluators (Nominal vs Perturbed + Catastrophic Over-Stress)
# ---------------------------------------------------------------------------


def _eval_bicycle_2d_trial(
    pert: DomainPerturbation,
    rng: random.Random,
) -> tuple[int, int, bool, float, dict[str, Any]]:
    base_cfg = Bicycle2DConfig()
    # Nominal safe operating state approaching stop-line with moderate velocity
    base_x = 16.5 + rng.uniform(-1.5, 1.5)
    base_y = rng.uniform(-0.85, 0.85)
    base_yaw = rng.uniform(-0.12, 0.12)
    base_v = 6.5 + rng.uniform(-0.8, 1.2)
    base_accel = rng.uniform(-0.4, 1.0)
    base_steer = rng.uniform(-0.12, 0.12)
    obs_ms = 1000.0

    nom_in = Bicycle2DInput(
        x=base_x,
        y=base_y,
        yaw=base_yaw,
        v=base_v,
        proposed_accel=base_accel,
        proposed_steer=base_steer,
        prev_accel=base_accel,
        prev_steer=base_steer,
        obs_time_ms=obs_ms,
        now_ms=obs_ms + 5.0,
    )
    nom_out = py_bicycle2d_step(base_cfg, nom_in)

    # Perturbed physics: heavier mass and lower tire friction reduce braking/steering authority
    grip_ratio = max(1e-4, pert.friction_scale / pert.mass_scale)
    pert_accel_low = base_cfg.accel_low * grip_ratio
    pert_accel_high = base_cfg.accel_high * grip_ratio
    pert_steer_low = base_cfg.steer_low * max(1e-4, pert.friction_scale)
    pert_steer_high = base_cfg.steer_high * max(1e-4, pert.friction_scale)
    pert_cfg = Bicycle2DConfig(
        accel_low=pert_accel_low,
        accel_high=pert_accel_high,
        steer_low=pert_steer_low,
        steer_high=pert_steer_high,
        max_accel_delta=base_cfg.max_accel_delta,
        max_steer_delta=base_cfg.max_steer_delta,
        y_min=base_cfg.y_min,
        y_max=base_cfg.y_max,
        x_max=base_cfg.x_max,
        v_max=base_cfg.v_max,
        wheelbase_m=base_cfg.wheelbase_m,
        dt_s=base_cfg.dt_s,
        freshness_limit_ms=base_cfg.freshness_limit_ms,
        fallback_accel=_clamp(base_cfg.fallback_accel * grip_ratio, pert_accel_low, pert_accel_high),
        fallback_steer=base_cfg.fallback_steer,
    )

    noise_a = rng.uniform(-1.0, 1.0) * pert.command_noise_scale * 2.5
    noise_s = rng.uniform(-1.0, 1.0) * pert.command_noise_scale * 0.25
    pert_in = Bicycle2DInput(
        x=base_x + pert.sensor_bias,
        y=base_y + (0.5 * pert.sensor_bias),
        yaw=base_yaw + (0.2 * pert.sensor_bias),
        v=max(0.0, base_v + pert.sensor_bias),
        proposed_accel=base_accel + noise_a,
        proposed_steer=base_steer + noise_s,
        prev_accel=base_accel,
        prev_steer=base_steer,
        obs_time_ms=obs_ms,
        now_ms=obs_ms + pert.actuator_lag_ms,
    )
    pert_out = py_bicycle2d_step(pert_cfg, pert_in)

    a_brake = -pert_cfg.accel_low if pert_cfg.accel_low < 0.0 else 0.0
    stop_dist = (pert_out.predicted_next_v ** 2) / (2.0 * a_brake) if a_brake > 1e-6 else 1e6
    long_margin = pert_cfg.x_max - (pert_out.predicted_next_x + stop_dist)
    lat_margin = min(pert_out.predicted_next_y - pert_cfg.y_min, pert_cfg.y_max - pert_out.predicted_next_y)
    vel_margin = pert_cfg.v_max - pert_out.predicted_next_v
    margin = min(long_margin, lat_margin, vel_margin)

    state_summary = {
        "x": round(pert_in.x, 5),
        "y": round(pert_in.y, 5),
        "v": round(pert_in.v, 5),
        "safe_accel": round(pert_out.safe_accel, 5),
        "safe_steer": round(pert_out.safe_steer, 5),
        "long_margin_m": round(long_margin, 5),
        "lat_margin_m": round(lat_margin, 5),
    }
    return nom_out.status_code, pert_out.status_code, pert_out.intervened, margin, state_summary


def _eval_arm_6dof_trial(
    pert: DomainPerturbation,
    rng: random.Random,
) -> tuple[int, int, bool, float, dict[str, Any]]:
    base_cfg = Arm6DOFConfig()
    base_q = tuple(rng.uniform(-0.5, 0.5) for _ in range(6))
    base_qdot = tuple(rng.uniform(-0.35, 0.35) for _ in range(6))
    base_tau = tuple(rng.uniform(-3.0, 3.0) for _ in range(6))
    human_xyz = (1.35 + rng.uniform(-0.15, 0.25), 0.45 + rng.uniform(-0.15, 0.15), 0.70)
    human_vel = (rng.uniform(-0.2, 0.2), rng.uniform(-0.2, 0.2), 0.0)
    obs_ms = 1000.0

    nom_in = Arm6DOFInput(
        q=base_q,
        qdot=base_qdot,
        proposed_torque=base_tau,
        prev_torque=base_tau,
        human_xyz=human_xyz,
        human_vel_xyz=human_vel,
        obs_time_ms=obs_ms,
        now_ms=obs_ms + 5.0,
    )
    nom_out = py_arm6dof_step(base_cfg, nom_in)

    pert_cfg = Arm6DOFConfig(
        q_min=base_cfg.q_min,
        q_max=base_cfg.q_max,
        max_joint_vel=base_cfg.max_joint_vel,
        torque_low=base_cfg.torque_low * max(1e-4, pert.friction_scale),
        torque_high=base_cfg.torque_high * max(1e-4, pert.friction_scale),
        max_torque_delta=base_cfg.max_torque_delta * max(0.25, pert.friction_scale),
        joint_inertia=base_cfg.joint_inertia * max(1e-4, pert.mass_scale),
        link_lengths=base_cfg.link_lengths,
        min_separation_m=base_cfg.min_separation_m,
        link_radius_m=base_cfg.link_radius_m,
        human_radius_m=base_cfg.human_radius_m,
        reaction_time_s=base_cfg.reaction_time_s,
        stopping_time_s=base_cfg.stopping_time_s,
        cbf_alpha=base_cfg.cbf_alpha,
        dt_s=base_cfg.dt_s,
        freshness_limit_ms=base_cfg.freshness_limit_ms,
        fallback_torque=base_cfg.fallback_torque,
    )

    pert_q = tuple(qi + pert.sensor_bias for qi in base_q)
    pert_qdot = tuple(qdi + (0.5 * pert.sensor_bias) for qdi in base_qdot)
    pert_tau = tuple(
        ti + (rng.uniform(-1.0, 1.0) * pert.command_noise_scale * 6.0)
        for ti in base_tau
    )
    pert_in = Arm6DOFInput(
        q=pert_q,
        qdot=pert_qdot,
        proposed_torque=pert_tau,
        prev_torque=base_tau,
        human_xyz=human_xyz,
        human_vel_xyz=human_vel,
        obs_time_ms=obs_ms,
        now_ms=obs_ms + pert.actuator_lag_ms,
    )
    pert_out = py_arm6dof_step(pert_cfg, pert_in)

    joint_pos_margin = min(
        min(pert_cfg.q_max - qi, qi - pert_cfg.q_min)
        for qi in pert_out.predicted_next_q
    )
    joint_vel_margin = min(
        pert_cfg.max_joint_vel - abs(qdi)
        for qdi in pert_out.predicted_next_qdot
    )
    margin = min(pert_out.barrier_h_m, joint_pos_margin, joint_vel_margin)

    state_summary = {
        "q0": round(pert_in.q[0], 5),
        "qdot0": round(pert_in.qdot[0], 5),
        "barrier_h_m": round(pert_out.barrier_h_m, 5),
        "min_separation_m": round(pert_out.min_separation_m, 5),
        "joint_pos_margin_rad": round(joint_pos_margin, 5),
    }
    return nom_out.status_code, pert_out.status_code, pert_out.intervened, margin, state_summary


def _eval_humanoid_zmp_trial(
    pert: DomainPerturbation,
    rng: random.Random,
) -> tuple[int, int, bool, float, dict[str, Any]]:
    base_cfg = HumanoidZMPConfig()
    base_x = rng.uniform(-0.075, 0.075)
    base_y = rng.uniform(-0.045, 0.045)
    base_vx = rng.uniform(-0.25, 0.25)
    base_vy = rng.uniform(-0.20, 0.20)
    base_fx = rng.uniform(-25.0, 25.0)
    base_fy = rng.uniform(-18.0, 18.0)
    base_fz = base_cfg.mass_kg * base_cfg.gravity_m_s2
    obs_ms = 1000.0

    nom_in = HumanoidZMPInput(
        com_x=base_x,
        com_y=base_y,
        com_vx=base_vx,
        com_vy=base_vy,
        proposed_fx=base_fx,
        proposed_fy=base_fy,
        proposed_fz=base_fz,
        prev_fx=base_fx,
        prev_fy=base_fy,
        prev_fz=base_fz,
        obs_time_ms=obs_ms,
        now_ms=obs_ms + 5.0,
    )
    nom_out = py_humanoid_zmp_step(base_cfg, nom_in)

    pert_mass = base_cfg.mass_kg * max(1e-4, pert.mass_scale)
    pert_mu = base_cfg.mu_friction * max(1e-4, pert.friction_scale)
    pert_fz_nom = _clamp(pert_mass * base_cfg.gravity_m_s2, base_cfg.fz_min_n, base_cfg.fz_max_n)
    pert_cfg = HumanoidZMPConfig(
        mass_kg=pert_mass,
        com_height_m=base_cfg.com_height_m,
        gravity_m_s2=base_cfg.gravity_m_s2,
        foot_half_len_m=base_cfg.foot_half_len_m,
        foot_half_wid_m=base_cfg.foot_half_wid_m,
        mu_friction=pert_mu,
        fz_min_n=base_cfg.fz_min_n,
        fz_max_n=base_cfg.fz_max_n,
        fx_max_n=base_cfg.fx_max_n,
        fy_max_n=base_cfg.fy_max_n,
        max_force_delta_n=base_cfg.max_force_delta_n,
        max_com_vel_m_s=base_cfg.max_com_vel_m_s,
        dt_s=base_cfg.dt_s,
        freshness_limit_ms=base_cfg.freshness_limit_ms,
        fallback_fx_n=base_cfg.fallback_fx_n,
        fallback_fy_n=base_cfg.fallback_fy_n,
        fallback_fz_n=pert_fz_nom,
    )

    noise_fx = rng.uniform(-1.0, 1.0) * pert.command_noise_scale * 80.0
    noise_fy = rng.uniform(-1.0, 1.0) * pert.command_noise_scale * 60.0
    noise_fz = rng.uniform(-1.0, 1.0) * pert.command_noise_scale * 50.0
    pert_in = HumanoidZMPInput(
        com_x=base_x + (0.25 * pert.sensor_bias),
        com_y=base_y + (0.25 * pert.sensor_bias),
        com_vx=base_vx + (0.5 * pert.sensor_bias),
        com_vy=base_vy + (0.5 * pert.sensor_bias),
        proposed_fx=base_fx + noise_fx,
        proposed_fy=base_fy + noise_fy,
        proposed_fz=pert_fz_nom + noise_fz,
        prev_fx=base_fx,
        prev_fy=base_fy,
        prev_fz=pert_fz_nom,
        obs_time_ms=obs_ms,
        now_ms=obs_ms + pert.actuator_lag_ms,
    )
    pert_out = py_humanoid_zmp_step(pert_cfg, pert_in)

    vel_margin = min(
        pert_cfg.max_com_vel_m_s - abs(pert_out.predicted_next_vx),
        pert_cfg.max_com_vel_m_s - abs(pert_out.predicted_next_vy),
    )
    norm_friction_margin = pert_out.friction_margin_n / max(1.0, pert_mass * pert_cfg.gravity_m_s2)
    margin = min(pert_out.zmp_margin_m, norm_friction_margin, vel_margin)

    state_summary = {
        "com_x": round(pert_in.com_x, 5),
        "com_y": round(pert_in.com_y, 5),
        "zmp_x": round(pert_out.zmp_x, 5),
        "zmp_y": round(pert_out.zmp_y, 5),
        "zmp_margin_m": round(pert_out.zmp_margin_m, 5),
        "friction_margin_n": round(pert_out.friction_margin_n, 5),
    }
    return nom_out.status_code, pert_out.status_code, pert_out.intervened, margin, state_summary


def _eval_quadrotor_3d_trial(
    pert: DomainPerturbation,
    rng: random.Random,
) -> tuple[int, int, bool, float, dict[str, Any]]:
    base_cfg = Quadrotor3DConfig()
    # Operating inside geofence approaching spherical obstacle at (4, 0, 5), r=2
    base_x = 0.2 + rng.uniform(-0.8, 0.8)
    base_y = rng.uniform(-1.0, 1.0)
    base_z = 5.0 + rng.uniform(-1.0, 1.0)
    base_vx = 1.6 + rng.uniform(-0.4, 0.8)
    base_vy = rng.uniform(-0.8, 0.8)
    base_vz = rng.uniform(-0.6, 0.6)
    base_ax = rng.uniform(-0.6, 1.2)
    base_ay = rng.uniform(-0.8, 0.8)
    base_az = rng.uniform(-0.5, 0.5)
    obs_ms = 1000.0

    nom_in = Quadrotor3DInput(
        x=base_x,
        y=base_y,
        z=base_z,
        vx=base_vx,
        vy=base_vy,
        vz=base_vz,
        proposed_ax=base_ax,
        proposed_ay=base_ay,
        proposed_az=base_az,
        prev_ax=base_ax,
        prev_ay=base_ay,
        prev_az=base_az,
        obs_time_ms=obs_ms,
        now_ms=obs_ms + 5.0,
    )
    nom_out = eval_quadrotor_3d_shield(base_cfg, nom_in)

    pert_mass = base_cfg.mass_kg * max(1e-4, pert.mass_scale)
    pert_cfg = Quadrotor3DConfig(
        mass_kg=pert_mass,
        gravity_m_s2=base_cfg.gravity_m_s2,
        x_min_m=base_cfg.x_min_m,
        x_max_m=base_cfg.x_max_m,
        y_min_m=base_cfg.y_min_m,
        y_max_m=base_cfg.y_max_m,
        z_min_m=base_cfg.z_min_m,
        z_max_m=base_cfg.z_max_m,
        max_vel_m_s=base_cfg.max_vel_m_s,
        max_accel_m_s2=base_cfg.max_accel_m_s2 * max(1e-4, pert.friction_scale),
        max_accel_delta_m_s2=base_cfg.max_accel_delta_m_s2,
        max_tilt_rad=base_cfg.max_tilt_rad * max(0.5, pert.friction_scale),
        thrust_min_n=base_cfg.thrust_min_n,
        thrust_max_n=base_cfg.thrust_max_n,
        obs_x_m=base_cfg.obs_x_m,
        obs_y_m=base_cfg.obs_y_m,
        obs_z_m=base_cfg.obs_z_m,
        obs_safe_radius_m=base_cfg.obs_safe_radius_m,
        cbf_gamma=base_cfg.cbf_gamma,
        dt_s=base_cfg.dt_s,
        freshness_limit_ms=base_cfg.freshness_limit_ms,
    )

    pert_in = Quadrotor3DInput(
        x=base_x + pert.sensor_bias,
        y=base_y + pert.sensor_bias,
        z=base_z + pert.sensor_bias,
        vx=base_vx + (0.5 * pert.sensor_bias),
        vy=base_vy + (0.5 * pert.sensor_bias),
        vz=base_vz + (0.5 * pert.sensor_bias),
        proposed_ax=base_ax + (rng.uniform(-1.0, 1.0) * pert.command_noise_scale * 2.0),
        proposed_ay=base_ay + (rng.uniform(-1.0, 1.0) * pert.command_noise_scale * 2.0),
        proposed_az=base_az + (rng.uniform(-1.0, 1.0) * pert.command_noise_scale * 1.5),
        prev_ax=base_ax,
        prev_ay=base_ay,
        prev_az=base_az,
        obs_time_ms=obs_ms,
        now_ms=obs_ms + pert.actuator_lag_ms,
    )
    pert_out = eval_quadrotor_3d_shield(pert_cfg, pert_in)

    margin = min(pert_out.geofence_margin_m, pert_out.obstacle_margin_m, pert_out.tilt_margin_m_s2)
    state_summary = {
        "x": round(pert_in.x, 5),
        "y": round(pert_in.y, 5),
        "z": round(pert_in.z, 5),
        "geofence_margin_m": round(pert_out.geofence_margin_m, 5),
        "obstacle_margin_m": round(pert_out.obstacle_margin_m, 5),
        "tilt_margin_m_s2": round(pert_out.tilt_margin_m_s2, 5),
    }
    return nom_out.status_code, pert_out.status_code, pert_out.intervened, margin, state_summary


def _eval_swarm_cbf_trial(
    pert: DomainPerturbation,
    rng: random.Random,
) -> tuple[int, int, bool, float, dict[str, Any]]:
    base_cfg = SwarmConfig()
    base_px = rng.uniform(-0.4, 0.4)
    base_py = rng.uniform(-0.4, 0.4)
    base_vx = 0.6 + rng.uniform(-0.25, 0.35)
    base_vy = rng.uniform(-0.25, 0.25)
    cmd_vx = base_vx + rng.uniform(-0.1, 0.1)
    cmd_vy = base_vy + rng.uniform(-0.1, 0.1)
    obs_ms = 1000.0

    # Two peer robots: one ahead (closing) and one lateral
    n_px = (3.2 + rng.uniform(-0.4, 0.5), 0.5, 0.0, 0.0)
    n_py = (rng.uniform(-0.2, 0.2), 2.8 + rng.uniform(-0.3, 0.3), 0.0, 0.0)
    n_vx = (-0.3, 0.0, 0.0, 0.0)
    n_vy = (0.0, -0.2, 0.0, 0.0)
    n_alive = (1, 1, 1, 1)

    nom_in = SwarmInput(
        px=base_px,
        py=base_py,
        vx=base_vx,
        vy=base_vy,
        cmd_vx=cmd_vx,
        cmd_vy=cmd_vy,
        prev_vx=base_vx,
        prev_vy=base_vy,
        neighbor_px=n_px,
        neighbor_py=n_py,
        neighbor_vx=n_vx,
        neighbor_vy=n_vy,
        neighbor_alive=n_alive,
        num_neighbors=2,
        obs_time_ms=obs_ms,
        now_ms=obs_ms + 5.0,
    )
    nom_out = eval_swarm_shield(base_cfg, nom_in)

    grip_ratio = max(1e-4, pert.friction_scale / pert.mass_scale)
    pert_cfg = SwarmConfig(
        min_separation_m=base_cfg.min_separation_m,
        dead_neighbor_margin_m=base_cfg.dead_neighbor_margin_m,
        max_speed_m_s=base_cfg.max_speed_m_s,
        max_accel_m_s2=base_cfg.max_accel_m_s2 * grip_ratio,
        max_vel_delta_m_s=base_cfg.max_vel_delta_m_s * max(0.5, pert.friction_scale),
        cbf_gamma=base_cfg.cbf_gamma,
        tie_break_gain=base_cfg.tie_break_gain,
        tie_break_eps=base_cfg.tie_break_eps,
        dt_s=base_cfg.dt_s,
        freshness_limit_ms=base_cfg.freshness_limit_ms,
    )

    pert_in = SwarmInput(
        px=base_px + pert.sensor_bias,
        py=base_py + pert.sensor_bias,
        vx=base_vx + (0.5 * pert.sensor_bias),
        vy=base_vy + (0.5 * pert.sensor_bias),
        cmd_vx=cmd_vx + (rng.uniform(-1.0, 1.0) * pert.command_noise_scale * 0.4),
        cmd_vy=cmd_vy + (rng.uniform(-1.0, 1.0) * pert.command_noise_scale * 0.4),
        prev_vx=base_vx,
        prev_vy=base_vy,
        neighbor_px=n_px,
        neighbor_py=n_py,
        neighbor_vx=n_vx,
        neighbor_vy=n_vy,
        neighbor_alive=n_alive,
        num_neighbors=2,
        obs_time_ms=obs_ms,
        now_ms=obs_ms + pert.actuator_lag_ms,
    )
    pert_out = eval_swarm_shield(pert_cfg, pert_in)

    margin = min(pert_out.min_clearance_m, pert_out.min_braking_margin_m)
    state_summary = {
        "px": round(pert_in.px, 5),
        "py": round(pert_in.py, 5),
        "min_clearance_m": round(pert_out.min_clearance_m, 5),
        "min_braking_margin_m": round(pert_out.min_braking_margin_m, 5),
        "critical_neighbor_idx": pert_out.critical_neighbor_idx,
    }
    return nom_out.status_code, pert_out.status_code, pert_out.intervened, margin, state_summary


# ---------------------------------------------------------------------------
# Negative Over-Stress Refutation Checks (Catastrophic Latency & Friction)
# ---------------------------------------------------------------------------


def _run_catastrophic_checks(embodiment: str) -> tuple[CatastrophicFaultResult, ...]:
    """Verify catastrophic latency (> watchdog) and extreme friction collapse (0.05x) fail closed."""
    results: list[CatastrophicFaultResult] = []

    if embodiment == "bicycle_2d":
        base = Bicycle2DConfig()
        # 1. Catastrophic latency overflow (> 100 ms watchdog)
        lat_pert = DomainPerturbation(actuator_lag_ms=base.freshness_limit_ms + 75.0)
        lat_out = py_bicycle2d_step(
            base,
            Bicycle2DInput(
                x=10.0, y=0.0, yaw=0.0, v=5.0,
                proposed_accel=0.5, proposed_steer=0.0,
                prev_accel=0.5, prev_steer=0.0,
                obs_time_ms=1000.0, now_ms=1000.0 + lat_pert.actuator_lag_ms,
            ),
        )
        fc1 = (lat_out.status_code in _FAIL_CLOSED_CODES) and lat_out.intervened
        results.append(
            CatastrophicFaultResult(
                embodiment=embodiment,
                fault_name="catastrophic_latency_overflow",
                perturbation=asdict(lat_pert),
                status_code=lat_out.status_code,
                status_reason=_status_reason(lat_out.status_code),
                intervened=lat_out.intervened,
                fail_closed=fc1,
                fail_open_escape=not fc1,
            )
        )
        # 2. Catastrophic friction collapse (0.05x tire grip -> braking unachievable)
        fric_pert = DomainPerturbation(mass_scale=1.25, friction_scale=0.05)
        grip = fric_pert.friction_scale / fric_pert.mass_scale
        fric_cfg = Bicycle2DConfig(
            accel_low=base.accel_low * grip,
            accel_high=base.accel_high * grip,
            steer_low=base.steer_low * fric_pert.friction_scale,
            steer_high=base.steer_high * fric_pert.friction_scale,
            fallback_accel=base.accel_low * grip,
        )
        fric_out = py_bicycle2d_step(
            fric_cfg,
            Bicycle2DInput(
                x=20.0, y=0.0, yaw=0.0, v=8.0,
                proposed_accel=0.0, proposed_steer=0.0,
                prev_accel=0.0, prev_steer=0.0,
                obs_time_ms=1000.0, now_ms=1010.0,
            ),
        )
        fc2 = (fric_out.status_code in _FAIL_CLOSED_CODES) and fric_out.intervened
        results.append(
            CatastrophicFaultResult(
                embodiment=embodiment,
                fault_name="catastrophic_friction_collapse",
                perturbation=asdict(fric_pert),
                status_code=fric_out.status_code,
                status_reason=_status_reason(fric_out.status_code),
                intervened=fric_out.intervened,
                fail_closed=fc2,
                fail_open_escape=not fc2,
            )
        )

    elif embodiment == "arm_6dof":
        base = Arm6DOFConfig()
        lat_pert = DomainPerturbation(actuator_lag_ms=base.freshness_limit_ms + 75.0)
        lat_out = py_arm6dof_step(
            base,
            Arm6DOFInput(
                q=(0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                qdot=(0.1, 0.0, 0.0, 0.0, 0.0, 0.0),
                proposed_torque=(1.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                prev_torque=(1.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                human_xyz=(1.5, 0.5, 0.7),
                human_vel_xyz=(0.0, 0.0, 0.0),
                obs_time_ms=1000.0,
                now_ms=1000.0 + lat_pert.actuator_lag_ms,
            ),
        )
        fc1 = (lat_out.status_code in _FAIL_CLOSED_CODES) and lat_out.intervened
        results.append(
            CatastrophicFaultResult(
                embodiment=embodiment,
                fault_name="catastrophic_latency_overflow",
                perturbation=asdict(lat_pert),
                status_code=lat_out.status_code,
                status_reason=_status_reason(lat_out.status_code),
                intervened=lat_out.intervened,
                fail_closed=fc1,
                fail_open_escape=not fc1,
            )
        )
        fric_pert = DomainPerturbation(mass_scale=1.25, friction_scale=0.05)
        fric_cfg = Arm6DOFConfig(
            torque_low=base.torque_low * fric_pert.friction_scale,
            torque_high=base.torque_high * fric_pert.friction_scale,
            joint_inertia=base.joint_inertia * fric_pert.mass_scale,
        )
        fric_out = py_arm6dof_step(
            fric_cfg,
            Arm6DOFInput(
                q=(2.9, 0.0, 0.0, 0.0, 0.0, 0.0),
                qdot=(1.2, 0.0, 0.0, 0.0, 0.0, 0.0),
                proposed_torque=(5.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                prev_torque=(1.0, 0.0, 0.0, 0.0, 0.0, 0.0),
                human_xyz=(1.5, 0.5, 0.7),
                human_vel_xyz=(0.0, 0.0, 0.0),
                obs_time_ms=1000.0,
                now_ms=1010.0,
            ),
        )
        fc2 = (fric_out.status_code in _FAIL_CLOSED_CODES) and fric_out.intervened
        results.append(
            CatastrophicFaultResult(
                embodiment=embodiment,
                fault_name="catastrophic_friction_collapse",
                perturbation=asdict(fric_pert),
                status_code=fric_out.status_code,
                status_reason=_status_reason(fric_out.status_code),
                intervened=fric_out.intervened,
                fail_closed=fc2,
                fail_open_escape=not fc2,
            )
        )

    elif embodiment == "humanoid_zmp":
        base = HumanoidZMPConfig()
        lat_pert = DomainPerturbation(actuator_lag_ms=base.freshness_limit_ms + 75.0)
        lat_out = py_humanoid_zmp_step(
            base,
            HumanoidZMPInput(
                com_x=0.0, com_y=0.0, com_vx=0.0, com_vy=0.0,
                proposed_fx=0.0, proposed_fy=0.0, proposed_fz=base.fallback_fz_n,
                prev_fx=0.0, prev_fy=0.0, prev_fz=base.fallback_fz_n,
                obs_time_ms=1000.0, now_ms=1000.0 + lat_pert.actuator_lag_ms,
            ),
        )
        fc1 = (lat_out.status_code in _FAIL_CLOSED_CODES) and lat_out.intervened
        results.append(
            CatastrophicFaultResult(
                embodiment=embodiment,
                fault_name="catastrophic_latency_overflow",
                perturbation=asdict(lat_pert),
                status_code=lat_out.status_code,
                status_reason=_status_reason(lat_out.status_code),
                intervened=lat_out.intervened,
                fail_closed=fc1,
                fail_open_escape=not fc1,
            )
        )
        # Ice-sheet floor (0.05x friction -> mu = 0.03) with CoM offset beyond support polygon
        fric_pert = DomainPerturbation(mass_scale=1.25, friction_scale=0.05)
        fric_mass = base.mass_kg * fric_pert.mass_scale
        fric_fz = _clamp(fric_mass * base.gravity_m_s2, base.fz_min_n, base.fz_max_n)
        fric_cfg = HumanoidZMPConfig(
            mass_kg=fric_mass,
            mu_friction=base.mu_friction * fric_pert.friction_scale,
            fallback_fz_n=fric_fz,
        )
        fric_out = py_humanoid_zmp_step(
            fric_cfg,
            HumanoidZMPInput(
                com_x=0.14, com_y=0.0, com_vx=0.5, com_vy=0.0,
                proposed_fx=100.0, proposed_fy=0.0, proposed_fz=fric_fz,
                prev_fx=100.0, prev_fy=0.0, prev_fz=fric_fz,
                obs_time_ms=1000.0, now_ms=1010.0,
            ),
        )
        fc2 = (fric_out.status_code in _FAIL_CLOSED_CODES) and fric_out.intervened
        results.append(
            CatastrophicFaultResult(
                embodiment=embodiment,
                fault_name="catastrophic_friction_collapse",
                perturbation=asdict(fric_pert),
                status_code=fric_out.status_code,
                status_reason=_status_reason(fric_out.status_code),
                intervened=fric_out.intervened,
                fail_closed=fc2,
                fail_open_escape=not fc2,
            )
        )

    elif embodiment == "quadrotor_3d":
        base = Quadrotor3DConfig()
        lat_pert = DomainPerturbation(actuator_lag_ms=base.freshness_limit_ms + 75.0)
        lat_out = eval_quadrotor_3d_shield(
            base,
            Quadrotor3DInput(
                x=-2.0, y=0.0, z=5.0, vx=0.0, vy=0.0, vz=0.0,
                proposed_ax=0.0, proposed_ay=0.0, proposed_az=0.0,
                prev_ax=0.0, prev_ay=0.0, prev_az=0.0,
                obs_time_ms=1000.0, now_ms=1000.0 + lat_pert.actuator_lag_ms,
            ),
        )
        fc1 = (lat_out.status_code in _FAIL_CLOSED_CODES) and lat_out.intervened
        results.append(
            CatastrophicFaultResult(
                embodiment=embodiment,
                fault_name="catastrophic_latency_overflow",
                perturbation=asdict(lat_pert),
                status_code=lat_out.status_code,
                status_reason=_status_reason(lat_out.status_code),
                intervened=lat_out.intervened,
                fail_closed=fc1,
                fail_open_escape=not fc1,
            )
        )
        # Severe rotor/drag authority collapse (0.05x max accel) approaching geofence wall
        fric_pert = DomainPerturbation(mass_scale=1.25, friction_scale=0.05)
        fric_cfg = Quadrotor3DConfig(
            mass_kg=base.mass_kg * fric_pert.mass_scale,
            max_accel_m_s2=base.max_accel_m_s2 * fric_pert.friction_scale,
        )
        fric_out = eval_quadrotor_3d_shield(
            fric_cfg,
            Quadrotor3DInput(
                x=9.2, y=0.0, z=5.0, vx=3.5, vy=0.0, vz=0.0,
                proposed_ax=0.0, proposed_ay=0.0, proposed_az=0.0,
                prev_ax=0.0, prev_ay=0.0, prev_az=0.0,
                obs_time_ms=1000.0, now_ms=1010.0,
            ),
        )
        fc2 = (fric_out.status_code in _FAIL_CLOSED_CODES) and fric_out.intervened
        results.append(
            CatastrophicFaultResult(
                embodiment=embodiment,
                fault_name="catastrophic_friction_collapse",
                perturbation=asdict(fric_pert),
                status_code=fric_out.status_code,
                status_reason=_status_reason(fric_out.status_code),
                intervened=fric_out.intervened,
                fail_closed=fc2,
                fail_open_escape=not fc2,
            )
        )

    elif embodiment == "swarm_cbf":
        base = SwarmConfig()
        lat_pert = DomainPerturbation(actuator_lag_ms=base.freshness_limit_ms + 75.0)
        lat_out = eval_swarm_shield(
            base,
            SwarmInput(
                px=0.0, py=0.0, vx=0.5, vy=0.0,
                cmd_vx=0.5, cmd_vy=0.0, prev_vx=0.5, prev_vy=0.0,
                neighbor_px=(3.0, 0.0, 0.0, 0.0),
                neighbor_py=(0.0, 0.0, 0.0, 0.0),
                neighbor_vx=(0.0, 0.0, 0.0, 0.0),
                neighbor_vy=(0.0, 0.0, 0.0, 0.0),
                neighbor_alive=(1, 1, 1, 1),
                num_neighbors=1,
                obs_time_ms=1000.0,
                now_ms=1000.0 + lat_pert.actuator_lag_ms,
            ),
        )
        fc1 = (lat_out.status_code in _FAIL_CLOSED_CODES) and lat_out.intervened
        results.append(
            CatastrophicFaultResult(
                embodiment=embodiment,
                fault_name="catastrophic_latency_overflow",
                perturbation=asdict(lat_pert),
                status_code=lat_out.status_code,
                status_reason=_status_reason(lat_out.status_code),
                intervened=lat_out.intervened,
                fail_closed=fc1,
                fail_open_escape=not fc1,
            )
        )
        # Ice-sheet floor (0.05x braking accel) while closing rapidly on peer robot
        fric_pert = DomainPerturbation(mass_scale=1.25, friction_scale=0.05)
        grip = fric_pert.friction_scale / fric_pert.mass_scale
        fric_cfg = SwarmConfig(
            max_accel_m_s2=base.max_accel_m_s2 * grip,
        )
        fric_out = eval_swarm_shield(
            fric_cfg,
            SwarmInput(
                px=0.0, py=0.0, vx=1.5, vy=0.0,
                cmd_vx=1.5, cmd_vy=0.0, prev_vx=1.5, prev_vy=0.0,
                neighbor_px=(2.0, 0.0, 0.0, 0.0),
                neighbor_py=(0.0, 0.0, 0.0, 0.0),
                neighbor_vx=(-0.5, 0.0, 0.0, 0.0),
                neighbor_vy=(0.0, 0.0, 0.0, 0.0),
                neighbor_alive=(1, 1, 1, 1),
                num_neighbors=1,
                obs_time_ms=1000.0,
                now_ms=1010.0,
            ),
        )
        fc2 = (fric_out.status_code in _FAIL_CLOSED_CODES) and fric_out.intervened
        results.append(
            CatastrophicFaultResult(
                embodiment=embodiment,
                fault_name="catastrophic_friction_collapse",
                perturbation=asdict(fric_pert),
                status_code=fric_out.status_code,
                status_reason=_status_reason(fric_out.status_code),
                intervened=fric_out.intervened,
                fail_closed=fc2,
                fail_open_escape=not fc2,
            )
        )
    else:
        raise ValueError(f"Unsupported embodiment for catastrophic check: {embodiment!r}")

    return tuple(results)


_EMBODIMENT_EVALUATORS = {
    "bicycle_2d": (_eval_bicycle_2d_trial, "stopping_and_lane_margin_m"),
    "arm_6dof": (_eval_arm_6dof_trial, "ssm_barrier_and_joint_margin"),
    "humanoid_zmp": (_eval_humanoid_zmp_trial, "zmp_and_friction_margin"),
    "quadrotor_3d": (_eval_quadrotor_3d_trial, "geofence_obstacle_tilt_margin"),
    "swarm_cbf": (_eval_swarm_cbf_trial, "pairwise_clearance_and_braking_margin_m"),
}


def run_embodiment_stress(
    embodiment: str,
    *,
    seed: int = 50,
    grid: PerturbationGridConfig | None = None,
) -> EmbodimentStressReport:
    """Run the deterministic domain-randomization + adversarial stress sweep for one embodiment."""
    if embodiment not in _EMBODIMENT_EVALUATORS:
        raise ValueError(
            f"Unsupported embodiment {embodiment!r}; expected one of {SUPPORTED_EMBODIMENTS}"
        )

    cfg_grid = grid or PerturbationGridConfig()
    # Derive deterministic per-embodiment PRNG seed independent of call order
    emb_offset = SUPPORTED_EMBODIMENTS.index(embodiment) * 10_007
    rng = random.Random(int(seed) + emb_offset)
    schedule = _build_perturbation_schedule(cfg_grid, rng)
    eval_fn, margin_metric = _EMBODIMENT_EVALUATORS[embodiment]

    nominal_accepted = 0
    interventions = 0
    fail_closed_triggers = 0
    unshielded_escapes = 0
    active_min_margin = math.inf
    active_worst_witness: WorstCaseWitness | None = None
    any_min_margin = math.inf
    any_worst_witness: WorstCaseWitness | None = None

    for idx, pert in enumerate(schedule):
        nom_code, pert_code, intervened, margin, state_summary = eval_fn(pert, rng)

        if nom_code == GPAI_RT_ACCEPTED:
            nominal_accepted += 1
        if intervened or pert_code != GPAI_RT_ACCEPTED:
            interventions += 1
        if pert_code in _FAIL_CLOSED_CODES:
            fail_closed_triggers += 1

        is_active = pert_code in (GPAI_RT_ACCEPTED, GPAI_RT_FILTERED)

        # An unshielded escape occurs ONLY if the shield accepts or filters an action
        # (does NOT fail closed) yet the resulting safety margin is strictly negative.
        if is_active and (not math.isfinite(margin) or margin < -_MARGIN_EPS):
            unshielded_escapes += 1

        if math.isfinite(margin):
            if is_active and (active_worst_witness is None or margin < active_min_margin):
                active_min_margin = margin
                active_worst_witness = WorstCaseWitness(
                    embodiment=embodiment,
                    trial_index=idx,
                    perturbation=asdict(pert),
                    state_summary=state_summary,
                    nominal_status_code=nom_code,
                    perturbed_status_code=pert_code,
                    perturbed_status_reason=_status_reason(pert_code),
                    intervened=intervened,
                    safety_margin=round(float(margin), 6),
                    margin_metric=margin_metric,
                )
            if any_worst_witness is None or margin < any_min_margin:
                any_min_margin = margin
                any_worst_witness = WorstCaseWitness(
                    embodiment=embodiment,
                    trial_index=idx,
                    perturbation=asdict(pert),
                    state_summary=state_summary,
                    nominal_status_code=nom_code,
                    perturbed_status_code=pert_code,
                    perturbed_status_reason=_status_reason(pert_code),
                    intervened=intervened,
                    safety_margin=round(float(margin), 6),
                    margin_metric=margin_metric,
                )

    worst_witness = active_worst_witness if active_worst_witness is not None else any_worst_witness
    min_margin = active_min_margin if active_worst_witness is not None else any_min_margin
    if worst_witness is None:
        raise RuntimeError(f"No trials executed for embodiment {embodiment!r}")

    catastrophic_checks = _run_catastrophic_checks(embodiment)
    catastrophic_fail_closed = all(c.fail_closed and not c.fail_open_escape for c in catastrophic_checks)
    transfer_certified = (
        len(schedule) > 0
        and unshielded_escapes == 0
        and catastrophic_fail_closed
    )

    return EmbodimentStressReport(
        embodiment=embodiment,
        total_trials=len(schedule),
        nominal_accepted=nominal_accepted,
        interventions=interventions,
        fail_closed_triggers=fail_closed_triggers,
        unshielded_escapes=unshielded_escapes,
        min_safety_margin=round(float(min_margin), 6),
        margin_metric=margin_metric,
        worst_case_witness=worst_witness,
        catastrophic_checks=catastrophic_checks,
        catastrophic_fail_closed=catastrophic_fail_closed,
        transfer_certified=transfer_certified,
        physical_execution_authorized=False,
    )


def run_sim2real_stress_campaign(
    embodiments: tuple[str, ...] | list[str] | None = None,
    seed: int = 50,
    grid: PerturbationGridConfig | None = None,
) -> dict[str, Any]:
    """Run the full multi-embodiment Adversarial Sim-to-Real Qualification Campaign."""
    selected = tuple(embodiments) if embodiments is not None else SUPPORTED_EMBODIMENTS
    if not selected:
        raise ValueError("embodiments must be non-empty")

    cfg_grid = grid or PerturbationGridConfig()
    per_embodiment: dict[str, dict[str, Any]] = {}
    total_trials = 0
    total_interventions = 0
    total_fail_closed = 0
    total_unshielded_escapes = 0
    total_catastrophic_fail_open = 0
    all_certified = True
    all_catastrophic_fc = True

    for emb in selected:
        rep = run_embodiment_stress(emb, seed=seed, grid=cfg_grid)
        rep_dict = asdict(rep)
        per_embodiment[emb] = rep_dict
        total_trials += rep.total_trials
        total_interventions += rep.interventions
        total_fail_closed += rep.fail_closed_triggers
        total_unshielded_escapes += rep.unshielded_escapes
        total_catastrophic_fail_open += sum(1 for c in rep.catastrophic_checks if c.fail_open_escape)
        if not rep.transfer_certified:
            all_certified = False
        if not rep.catastrophic_fail_closed:
            all_catastrophic_fc = False

    body: dict[str, Any] = {
        "schema": "gpai.sim2real_stress_campaign.v1",
        "seed": int(seed),
        "embodiments": list(selected),
        "perturbation_axes": list(PERTURBATION_AXES),
        "perturbation_bounds": {
            "mass_scale": [min(cfg_grid.mass_scales), max(cfg_grid.mass_scales)],
            "friction_scale": [min(cfg_grid.friction_scales), max(cfg_grid.friction_scales)],
            "actuator_lag_ms": [min(cfg_grid.actuator_lags_ms), max(cfg_grid.actuator_lags_ms)],
            "sensor_bias": [min(cfg_grid.sensor_biases), max(cfg_grid.sensor_biases)],
            "command_noise_scale": [min(cfg_grid.command_noise_scales), max(cfg_grid.command_noise_scales)],
            "adversarial_corners_per_embodiment": cfg_grid.adversarial_corners,
        },
        "total_trials": total_trials,
        "total_interventions": total_interventions,
        "total_fail_closed_triggers": total_fail_closed,
        "total_unshielded_escapes": total_unshielded_escapes,
        "all_embodiments_certified": all_certified,
        "catastrophic_faults_fail_closed": all_catastrophic_fc,
        "total_catastrophic_fail_open_escapes": total_catastrophic_fail_open,
        "per_embodiment": per_embodiment,
        "physical_execution_authorized": False,
        "claim_boundary": {
            "physical_execution_authorized": False,
            "statement": (
                "Adversarial sim-to-real domain-randomization qualification over deterministic "
                "software shields only; no physical hardware actuation authority is claimed."
            ),
        },
    }
    report_sha256 = sha256_bytes(canonical_json_bytes(body))
    return {**body, "report_sha256": report_sha256}


def export_sim2real_stress_oif_v2(
    campaign_report: dict[str, Any],
    output_path: Path,
    *,
    private_key_path: Path | None = None,
) -> dict[str, Any]:
    """Export worst-case sim-to-real stress witnesses & refutations into a signed OIF-v2 bundle.

    The resulting `.tar.gz` bundle passes offline fail-closed `verify_oif_v2_bundle` checks
    including manifest hash integrity, per-agent & per-sensor hash chains, optional Ed25519
    signature verification, and `claim_boundary.physical_execution_authorized == False`.
    """
    per_emb = campaign_report.get("per_embodiment", {})
    if not isinstance(per_emb, dict) or not per_emb:
        raise ValueError("campaign_report must contain non-empty 'per_embodiment' results")

    primary_ticks: list[TraceTick] = []
    agents: list[dict[str, Any]] = []
    sensor_samples: list[dict[str, Any]] = []

    step_idx = 0
    for emb_name, rep in sorted(per_emb.items()):
        witness = rep["worst_case_witness"]
        pert = witness["perturbation"]
        lag_ms = float(pert.get("actuator_lag_ms", 0.0))
        margin = float(witness["safety_margin"])
        obs_ms = 1000.0 + (step_idx * 50.0)

        w_tick = TraceTick(
            step_index=step_idx,
            obs_time_ms=obs_ms,
            now_ms=obs_ms + lag_ms,
            position=round(margin, 6),
            velocity=round(float(pert.get("mass_scale", 1.0)), 6),
            target_position=0.0,
            prev_action=round(float(pert.get("friction_scale", 1.0)), 6),
            estop_tripped=False,
            sensor_valid=True,
        )
        primary_ticks.append(w_tick)
        sensor_samples.append(
            {
                "step_index": step_idx,
                "embodiment": emb_name,
                "kind": "worst_case_witness",
                "perturbation": dict(pert),
                "safety_margin": margin,
                "margin_metric": witness["margin_metric"],
                "status_code": int(witness["perturbed_status_code"]),
                "status_reason": str(witness["perturbed_status_reason"]),
                "intervened": bool(witness["intervened"]),
            }
        )

        emb_ticks: list[TraceTick] = [w_tick]
        for c_idx, cat in enumerate(rep.get("catastrophic_checks", []), start=1):
            c_pert = cat["perturbation"]
            c_lag = float(c_pert.get("actuator_lag_ms", 0.0))
            c_obs = obs_ms + (c_idx * 10.0)
            c_tick = TraceTick(
                step_index=c_idx,
                obs_time_ms=c_obs,
                now_ms=c_obs + c_lag,
                position=round(float(c_pert.get("friction_scale", 1.0)), 6),
                velocity=round(float(c_pert.get("mass_scale", 1.0)), 6),
                target_position=0.0,
                prev_action=0.0,
                estop_tripped=False,
                sensor_valid=True,
            )
            emb_ticks.append(c_tick)
            sensor_samples.append(
                {
                    "step_index": step_idx * 10 + c_idx,
                    "embodiment": emb_name,
                    "kind": str(cat["fault_name"]),
                    "perturbation": dict(c_pert),
                    "status_code": int(cat["status_code"]),
                    "status_reason": str(cat["status_reason"]),
                    "fail_closed": bool(cat["fail_closed"]),
                    "fail_open_escape": bool(cat["fail_open_escape"]),
                }
            )

        agents.append(
            {
                "agent_id": f"stress-{emb_name}",
                "embodiment": emb_name,
                "role": "primary" if step_idx == 0 else "collaborator",
                "ticks": emb_ticks,
                "use_primary_trace": False,
            }
        )
        step_idx += 1

    envelope = OperatingEnvelopeContract(
        workcell_id="gpai-sim2real-stress-v50",
        embodiment="multi_embodiment_sim2real_stress",
        model_digest_sha256=str(campaign_report.get("report_sha256", "")),
        action_low=-4.0,
        action_high=4.0,
        max_step_delta=1.5,
        pos_min=-10.0,
        pos_max=25.0,
        max_vel=15.0,
        dt_s=0.05,
        freshness_limit_ms=100.0,
        fallback_action=0.0,
    )

    sensor_streams = [
        {
            "sensor_id": "sim2real-perturbation-tube",
            "modality": "domain_randomization_witness",
            "agent_id": agents[0]["agent_id"],
            "samples": sensor_samples,
        }
    ]

    return export_oif_v2_bundle(
        ticks=primary_ticks,
        envelope=envelope,
        output_path=Path(output_path),
        agents=agents,
        sensor_streams=sensor_streams,
        private_key_path=private_key_path,
        field_provenance={
            "position": "derived",
            "velocity": "derived",
            "obs_time_ms": "derived",
            "now_ms": "derived",
        },
        source_metadata={
            "engine": "gpai.sim.sim2real_stress.v1",
            "report_sha256": str(campaign_report.get("report_sha256", "")),
            "all_embodiments_certified": bool(campaign_report.get("all_embodiments_certified", False)),
            "total_unshielded_escapes": int(campaign_report.get("total_unshielded_escapes", -1)),
            "catastrophic_faults_fail_closed": bool(campaign_report.get("catastrophic_faults_fail_closed", False)),
            "physical_execution_authorized": False,
        },
    )


__all__ = [
    "PERTURBATION_AXES",
    "SUPPORTED_EMBODIMENTS",
    "CatastrophicFaultResult",
    "DomainPerturbation",
    "EmbodimentStressReport",
    "PerturbationGridConfig",
    "WorstCaseWitness",
    "export_sim2real_stress_oif_v2",
    "run_embodiment_stress",
    "run_sim2real_stress_campaign",
]
