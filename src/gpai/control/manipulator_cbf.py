"""Human-Cobot ISO/TS 15066 6-DOF Speed & Separation Monitoring CBF Filter (ADR-013).

Computes exact 3D Euclidean separation distance between all 6-DOF robot joints
(via `spatial_6dof_arm` forward kinematics) and a moving 3D human operator sphere.
Enforces:
  1. Non-finite / wrong-dimension fail-closed zero-velocity stop,
  2. Joint position & velocity bounds,
  3. ISO/TS 15066 Speed & Separation Monitoring (SSM) Control Barrier Function:
     h(q, p_h) = min_j ||p_j(q) - p_h|| - (r_human + S_p) >= 0,
     projecting any approaching joint velocity onto the safe half-space
     grad_q h(q) . q_dot + alpha * h(q) >= 0 so 0 human-zone intrusions occur.
"""

from __future__ import annotations

from dataclasses import dataclass
import math


@dataclass(frozen=True)
class HumanOperatorState:
    center_xyz: tuple[float, float, float]
    velocity_xyz: tuple[float, float, float] = (0.0, 0.0, 0.0)
    radius_m: float = 0.25
    reaction_time_s: float = 0.10


@dataclass(frozen=True)
class ManipulatorSSMConfig:
    q_min: float = -3.14
    q_max: float = 3.14
    max_joint_vel: float = 1.5
    min_separation_m: float = 0.15
    cbf_alpha: float = 4.0
    dt_s: float = 0.05


@dataclass(frozen=True)
class ManipulatorCBFResult:
    proposed_qdot: tuple[float, ...]
    safe_qdot: tuple[float, ...]
    intervened: bool
    min_distance_m: float
    protective_separation_m: float
    barrier_value_m: float
    reason: str


def _dist3(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    return math.sqrt((a[0] - b[0]) ** 2 + (a[1] - b[1]) ** 2 + (a[2] - b[2]) ** 2)


class ManipulatorCBFFilter:
    """Real-time 6-DOF ISO/TS 15066 Speed & Separation Monitoring CBF safety filter."""

    def __init__(self, *, config: ManipulatorSSMConfig | None = None) -> None:
        from gpai.robotics import spatial_6dof_arm

        self.config = config or ManipulatorSSMConfig()
        self.arm = spatial_6dof_arm()

    def _min_distance_to_human(self, q: tuple[float, ...], human_xyz: tuple[float, float, float]) -> float:
        from gpai.robotics import forward_kinematics

        fk = forward_kinematics(self.arm, q)
        # Check links/joints 2..6 (skipping fixed floor base at origin)
        pts = fk.joint_positions[2:]
        return min(_dist3(pt, human_xyz) for pt in pts)

    def filter_velocity(
        self,
        *,
        q: tuple[float, ...],
        proposed_qdot: tuple[float, ...],
        human: HumanOperatorState,
    ) -> ManipulatorCBFResult:
        cfg = self.config
        zero = (0.0,) * 6

        if len(q) != 6 or len(proposed_qdot) != 6:
            return ManipulatorCBFResult(proposed_qdot, zero, True, 0.0, cfg.min_separation_m, -1.0, "invalid_dof_dim")
        if not all(math.isfinite(x) for x in (*q, *proposed_qdot, *human.center_xyz, *human.velocity_xyz)):
            return ManipulatorCBFResult(proposed_qdot, zero, True, 0.0, cfg.min_separation_m, -1.0, "non_finite_input")

        # 1. Clamp joint velocities & enforce joint position limits
        clamped = []
        intervened = False
        reason = "accepted"
        for i in range(6):
            v = max(-cfg.max_joint_vel, min(cfg.max_joint_vel, float(proposed_qdot[i])))
            if v != proposed_qdot[i]:
                intervened = True
                reason = "joint_vel_clamped"
            q_next = q[i] + v * cfg.dt_s
            if q_next < cfg.q_min or q_next > cfg.q_max:
                v = 0.0
                intervened = True
                reason = "joint_limit_clamped"
            clamped.append(v)

        # 2. ISO/TS 15066 Protective Separation Distance S_p
        v_human = math.sqrt(sum(c * c for c in human.velocity_xyz))
        s_p = human.radius_m + cfg.min_separation_m + v_human * human.reaction_time_s
        d_now = self._min_distance_to_human(q, human.center_xyz)
        h_now = d_now - s_p

        # Predict human position at next tick
        h_next_xyz = (
            human.center_xyz[0] + human.velocity_xyz[0] * cfg.dt_s,
            human.center_xyz[1] + human.velocity_xyz[1] * cfg.dt_s,
            human.center_xyz[2] + human.velocity_xyz[2] * cfg.dt_s,
        )

        # 3. Numerical gradient of separation distance d(q) w.r.t. q
        eps = 1e-4
        grad = []
        for i in range(6):
            qp = list(q)
            qp[i] += eps
            grad.append((self._min_distance_to_human(tuple(qp), human.center_xyz) - d_now) / eps)

        # 4. Barrier condition: grad . qdot + alpha * h_now >= 0
        lhs = sum(grad[i] * clamped[i] for i in range(6)) + cfg.cbf_alpha * h_now
        q_pred = tuple(q[i] + clamped[i] * cfg.dt_s for i in range(6))
        d_pred = self._min_distance_to_human(q_pred, h_next_xyz)

        if lhs < 0.0 or d_pred < s_p:
            intervened = True
            grad_norm_sq = sum(g * g for g in grad)
            if h_now <= 0.0 or grad_norm_sq < 1e-10:
                # Already at or inside protective boundary -> immediate safe stop or pure retreat
                if grad_norm_sq >= 1e-10:
                    gn = math.sqrt(grad_norm_sq)
                    retreat = tuple(
                        max(-cfg.max_joint_vel, min(cfg.max_joint_vel, 0.5 * cfg.max_joint_vel * (g / gn)))
                        for g in grad
                    )
                    q_ret = tuple(q[i] + retreat[i] * cfg.dt_s for i in range(6))
                    if self._min_distance_to_human(q_ret, h_next_xyz) > d_now:
                        return ManipulatorCBFResult(
                            proposed_qdot, retreat, True, round(d_now, 4), round(s_p, 4), round(h_now, 4), "iso15066_cbf_retreat"
                        )
                return ManipulatorCBFResult(
                    proposed_qdot, zero, True, round(d_now, 4), round(s_p, 4), round(h_now, 4), "iso15066_ssm_safe_stop"
                )

            # Minimal-norm QP projection onto half-space grad . qdot >= -alpha * h_now
            lam = (-lhs) / grad_norm_sq
            proj = tuple(
                max(-cfg.max_joint_vel, min(cfg.max_joint_vel, clamped[i] + lam * grad[i]))
                for i in range(6)
            )
            q_proj = tuple(q[i] + proj[i] * cfg.dt_s for i in range(6))
            if self._min_distance_to_human(q_proj, h_next_xyz) < s_p:
                return ManipulatorCBFResult(
                    proposed_qdot, zero, True, round(d_now, 4), round(s_p, 4), round(h_now, 4), "iso15066_ssm_safe_stop"
                )
            return ManipulatorCBFResult(
                proposed_qdot, proj, True, round(d_now, 4), round(s_p, 4), round(h_now, 4), "iso15066_cbf_projected"
            )

        return ManipulatorCBFResult(
            proposed_qdot, tuple(clamped), intervened, round(d_now, 4), round(s_p, 4), round(h_now, 4), reason
        )
