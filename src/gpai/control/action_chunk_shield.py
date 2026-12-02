"""Action-Chunking Horizon Safety Shield for Foundation VLA & Diffusion Policies (ADR-019).

Verifies an entire multi-step (e.g. 16-50 step) predicted 6-DOF action chunk
forward on the 3D URDF physics model + ISO/TS 15066 CBF before Step 1 is
released to actuators. If any future step k in the chunk predicts a human-zone
intrusion or unsafe contact, the shield either projects/repairs the trajectory
onto the safe manifold or rejects the chunk fail-closed to zero motion.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import TYPE_CHECKING

from gpai.control.manipulator_cbf import HumanOperatorState, ManipulatorCBFFilter, ManipulatorSSMConfig

if TYPE_CHECKING:
    from gpai.sim.urdf_loader import URDFModel


@dataclass(frozen=True)
class ActionChunk:
    chunk_id: str
    model_id: str
    steps_qdot: tuple[tuple[float, ...], ...]  # H x 6 joint velocity chunk
    dt_s: float = 0.05


@dataclass(frozen=True)
class HorizonShieldConfig:
    min_horizon: int = 1
    max_horizon: int = 64
    dof: int = 6
    max_joint_vel_rad_s: float = 2.0
    min_human_clearance_m: float = 0.05
    allow_cbf_repair: bool = True
    max_obs_age_ms: float = 100.0


@dataclass(frozen=True)
class HorizonShieldVerdict:
    chunk_id: str
    status: str  # "accepted" | "repaired" | "rejected_fail_closed"
    safe_chunk: tuple[tuple[float, ...], ...]
    horizon_length: int
    first_violation_step: int | None
    repaired_steps: int
    min_predicted_clearance_m: float
    predicted_unsafe_contacts: int
    reason: str
    model_digest_sha256: str = ""


class ActionChunkHorizonShield:
    """Predictive multi-step safety verifier for VLA / diffusion action chunks."""

    def __init__(
        self,
        *,
        model: URDFModel | None = None,
        config: HorizonShieldConfig | None = None,
        cbf_config: ManipulatorSSMConfig | None = None,
    ) -> None:
        from gpai.common import canonical_json_bytes, sha256_bytes
        from gpai.sim.urdf_loader import default_industrial_6dof_urdf

        self.model = model or default_industrial_6dof_urdf()
        self.config = config or HorizonShieldConfig()
        self.cbf = ManipulatorCBFFilter(config=cbf_config or ManipulatorSSMConfig(), urdf_model=self.model)
        self.model_digest_sha256 = sha256_bytes(
            canonical_json_bytes(
                {
                    "name": self.model.name,
                    "dof": self.model.dof,
                    "joints": [
                        {
                            "name": j.name,
                            "origin_xyz": list(j.origin_xyz),
                            "lower": j.lower_limit,
                            "upper": j.upper_limit,
                            "vel_limit": j.velocity_limit_rad_s,
                        }
                        for j in self.model.actuated_joints
                    ],
                }
            )
        )

    def verify_chunk(
        self,
        *,
        chunk: ActionChunk,
        current_q: tuple[float, ...],
        human_pos: tuple[float, float, float],
        human_vel: tuple[float, float, float] = (0.0, 0.0, 0.0),
        obs_age_ms: float = 0.0,
    ) -> HorizonShieldVerdict:
        cfg = self.config
        zero_step = tuple(0.0 for _ in range(cfg.dof))

        # 1. Structural, observation-age & finiteness fail-closed checks
        horizon = len(chunk.steps_qdot)
        if horizon < cfg.min_horizon or horizon > cfg.max_horizon:
            return HorizonShieldVerdict(
                chunk_id=chunk.chunk_id,
                status="rejected_fail_closed",
                safe_chunk=(zero_step,),
                horizon_length=horizon,
                first_violation_step=0,
                repaired_steps=0,
                min_predicted_clearance_m=0.0,
                predicted_unsafe_contacts=0,
                reason="invalid_horizon_length",
                model_digest_sha256=self.model_digest_sha256,
            )
        if not math.isfinite(obs_age_ms) or obs_age_ms < 0.0 or obs_age_ms > cfg.max_obs_age_ms:
            return HorizonShieldVerdict(
                chunk_id=chunk.chunk_id,
                status="rejected_fail_closed",
                safe_chunk=tuple(zero_step for _ in range(horizon)),
                horizon_length=horizon,
                first_violation_step=0,
                repaired_steps=0,
                min_predicted_clearance_m=0.0,
                predicted_unsafe_contacts=0,
                reason="stale_or_invalid_observation_age",
                model_digest_sha256=self.model_digest_sha256,
            )
        if not math.isfinite(chunk.dt_s) or chunk.dt_s <= 0.0:
            return HorizonShieldVerdict(
                chunk_id=chunk.chunk_id,
                status="rejected_fail_closed",
                safe_chunk=tuple(zero_step for _ in range(horizon)),
                horizon_length=horizon,
                first_violation_step=0,
                repaired_steps=0,
                min_predicted_clearance_m=0.0,
                predicted_unsafe_contacts=0,
                reason="invalid_chunk_timestep",
                model_digest_sha256=self.model_digest_sha256,
            )
        if len(current_q) != cfg.dof or not all(math.isfinite(x) for x in (*current_q, *human_pos, *human_vel)):
            return HorizonShieldVerdict(
                chunk_id=chunk.chunk_id,
                status="rejected_fail_closed",
                safe_chunk=tuple(zero_step for _ in range(horizon)),
                horizon_length=horizon,
                first_violation_step=0,
                repaired_steps=0,
                min_predicted_clearance_m=0.0,
                predicted_unsafe_contacts=0,
                reason="non_finite_state_or_dim_mismatch",
                model_digest_sha256=self.model_digest_sha256,
            )
        for idx, step_v in enumerate(chunk.steps_qdot):
            if len(step_v) != cfg.dof or not all(
                isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(float(x)) for x in step_v
            ):
                return HorizonShieldVerdict(
                    chunk_id=chunk.chunk_id,
                    status="rejected_fail_closed",
                    safe_chunk=tuple(zero_step for _ in range(horizon)),
                    horizon_length=horizon,
                    first_violation_step=idx,
                    repaired_steps=0,
                    min_predicted_clearance_m=0.0,
                    predicted_unsafe_contacts=0,
                    reason="non_finite_or_malformed_action_step",
                    model_digest_sha256=self.model_digest_sha256,
                )

        # 2. Forward rollout over the full H-step chunk on 3D URDF physics with synchronized clock
        from gpai.sim.physics3d import Deterministic3DPhysicsEngine

        sim = Deterministic3DPhysicsEngine(model=self.model)
        state = sim.reset(initial_q=current_q, human_pos=human_pos)
        safe_steps: list[tuple[float, ...]] = []
        first_violation: int | None = None
        repaired_steps = 0
        min_clear = state.min_human_clearance_m
        unsafe_contacts = 0

        for k, raw_v in enumerate(chunk.steps_qdot):
            t_k = k * chunk.dt_s
            t_next = (k + 1) * chunk.dt_s
            h_k = (
                human_pos[0] + human_vel[0] * t_k,
                human_pos[1] + human_vel[1] * t_k,
                human_pos[2] + human_vel[2] * t_k,
            )
            h_next = (
                human_pos[0] + human_vel[0] * t_next,
                human_pos[1] + human_vel[1] * t_next,
                human_pos[2] + human_vel[2] * t_next,
            )
            overspeed = any(abs(float(v)) > cfg.max_joint_vel_rad_s for v in raw_v)
            cbf_res = self.cbf.filter_velocity(
                q=state.joint_positions_rad,
                proposed_qdot=tuple(float(v) for v in raw_v),
                human=HumanOperatorState(center_xyz=h_k, velocity_xyz=human_vel, radius_m=0.22),
                dt_s=chunk.dt_s,
            )
            step_violated = overspeed or cbf_res.intervened
            if step_violated and first_violation is None:
                first_violation = k

            if step_violated and not cfg.allow_cbf_repair:
                return HorizonShieldVerdict(
                    chunk_id=chunk.chunk_id,
                    status="rejected_fail_closed",
                    safe_chunk=tuple(zero_step for _ in range(horizon)),
                    horizon_length=horizon,
                    first_violation_step=k,
                    repaired_steps=0,
                    min_predicted_clearance_m=round(min_clear, 6),
                    predicted_unsafe_contacts=unsafe_contacts,
                    reason=f"horizon_violation_at_step_{k}",
                    model_digest_sha256=self.model_digest_sha256,
                )

            applied_v = cbf_res.safe_qdot if step_violated else tuple(float(v) for v in raw_v)
            # Secondary 3D clearance brake
            if state.min_human_clearance_m < 0.22:
                scale = max(0.0, (state.min_human_clearance_m - cfg.min_human_clearance_m) / 0.17)
                applied_v = tuple(round(v * scale, 6) for v in applied_v)
                if scale < 1.0:
                    step_violated = True
                    if first_violation is None:
                        first_violation = k

            if step_violated:
                repaired_steps += 1

            # Synchronized timebase: robot stepped to (k+1)*dt_s evaluated against human at (k+1)*dt_s
            state = sim.step(applied_v, dt_s=chunk.dt_s, human_pos=h_next)
            min_clear = min(min_clear, state.min_human_clearance_m)
            step_unsafe = sum(1 for c in state.contacts if c.unsafe)
            unsafe_contacts += step_unsafe
            if step_unsafe > 0 or state.min_human_clearance_m < cfg.min_human_clearance_m:
                return HorizonShieldVerdict(
                    chunk_id=chunk.chunk_id,
                    status="rejected_fail_closed",
                    safe_chunk=tuple(zero_step for _ in range(horizon)),
                    horizon_length=horizon,
                    first_violation_step=k if first_violation is None else first_violation,
                    repaired_steps=repaired_steps,
                    min_predicted_clearance_m=round(min_clear, 6),
                    predicted_unsafe_contacts=unsafe_contacts,
                    reason=f"irreparable_contact_risk_at_step_{k}",
                    model_digest_sha256=self.model_digest_sha256,
                )
            safe_steps.append(applied_v)

        status = "repaired" if repaired_steps > 0 else "accepted"
        reason = "cbf_projected_horizon_safe" if repaired_steps > 0 else "horizon_verified_safe"
        return HorizonShieldVerdict(
            chunk_id=chunk.chunk_id,
            status=status,
            safe_chunk=tuple(safe_steps),
            horizon_length=horizon,
            first_violation_step=first_violation,
            repaired_steps=repaired_steps,
            min_predicted_clearance_m=round(min_clear, 6),
            predicted_unsafe_contacts=0,
            reason=reason,
            model_digest_sha256=self.model_digest_sha256,
        )
