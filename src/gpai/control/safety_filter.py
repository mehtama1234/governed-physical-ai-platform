"""Safe MPC / backward-reachable invariant-set control safety filter.

Enforces two physical invariants (grounded in Stanford AA203 reachability & MPC):
1. Actuator saturation bounds: u_min <= u <= u_max.
2. Stopping-distance control-invariant set: the next state (x', v') must be able
   to brake to v = 0 using maximum deceleration without crossing [x_min, x_max]:
       x' + (v'^2) / (2 * u_brake) <= x_max   (for v' > 0)
       x' - (v'^2) / (2 * u_brake) >= x_min   (for v' < 0)
If a policy proposal violates the invariant set, the filter projects u onto the
nearest feasible safe control (or maximal braking) before handing it to ActionGateway.
"""

from __future__ import annotations

from dataclasses import dataclass
import math

from gpai.contracts import ActionProposal, ControlFilterResult, Observation
from gpai.control.surrogate import PhysicsSurrogate


@dataclass(frozen=True)
class SafetyBounds:
    x_min: float = -2.0
    x_max: float = 2.0
    v_max: float = 2.0
    u_min: float = -2.0
    u_max: float = 2.0


class ControlSafetyFilter:
    """Project proposed accelerations onto the safe control-invariant set."""

    def __init__(
        self,
        *,
        surrogate: PhysicsSurrogate | None = None,
        bounds: SafetyBounds | None = None,
    ) -> None:
        self.surrogate = surrogate or PhysicsSurrogate()
        self.bounds = bounds or SafetyBounds()

    def in_invariant_set(self, position: float, velocity: float) -> bool:
        b = self.bounds
        if not (math.isfinite(position) and math.isfinite(velocity)):
            return False
        if abs(velocity) > b.v_max + 1e-9:
            return False
        brake = min(abs(b.u_min), abs(b.u_max))
        if brake <= 0.0:
            return b.x_min <= position <= b.x_max
        if velocity >= 0.0:
            stop_x = position + (velocity * velocity) / (2.0 * brake)
            return position >= b.x_min and stop_x <= b.x_max + 1e-9
        stop_x = position - (velocity * velocity) / (2.0 * brake)
        return position <= b.x_max and stop_x >= b.x_min - 1e-9

    def filter(self, obs: Observation, proposal: ActionProposal) -> ControlFilterResult:
        if not proposal.action or not all(math.isfinite(v) for v in proposal.action):
            return ControlFilterResult(
                proposed_action=proposal.action,
                filtered_action=proposal.action,
                intervened=False,
                predicted_next_position=obs.position,
                predicted_next_velocity=obs.velocity,
                physics_residual=0.0,
                in_safe_invariant_set=False,
                reason="non_finite_deferred_to_gateway",
            )

        raw_u = float(proposal.action[0])
        clamped_u = max(self.bounds.u_min, min(self.bounds.u_max, raw_u))
        nx, nv = self.surrogate.predict(obs.position, obs.velocity, clamped_u)

        if self.in_invariant_set(nx, nv):
            intervened = abs(clamped_u - raw_u) > 1e-9
            return ControlFilterResult(
                proposed_action=proposal.action,
                filtered_action=(round(clamped_u, 6),),
                intervened=intervened,
                predicted_next_position=round(nx, 6),
                predicted_next_velocity=round(nv, 6),
                physics_residual=0.0,
                in_safe_invariant_set=True,
                reason="actuator_clamped" if intervened else "nominal_safe",
            )

        # Search discrete safe backup grid for closest feasible control in [u_min, u_max]
        best_u: float | None = None
        best_dist = float("inf")
        steps = 80
        span = self.bounds.u_max - self.bounds.u_min
        for i in range(steps + 1):
            cand_u = self.bounds.u_min + (span * i / steps)
            cx, cv = self.surrogate.predict(obs.position, obs.velocity, cand_u)
            if self.in_invariant_set(cx, cv):
                dist = abs(cand_u - clamped_u)
                if dist < best_dist:
                    best_dist = dist
                    best_u = cand_u

        if best_u is not None:
            fx, fv = self.surrogate.predict(obs.position, obs.velocity, best_u)
            return ControlFilterResult(
                proposed_action=proposal.action,
                filtered_action=(round(best_u, 6),),
                intervened=True,
                predicted_next_position=round(fx, 6),
                predicted_next_velocity=round(fv, 6),
                physics_residual=0.0,
                in_safe_invariant_set=True,
                reason="invariant_set_projection",
            )

        # Maximal braking fallback when starting outside the invariant set
        brake_u = self.bounds.u_min if obs.velocity >= 0.0 else self.bounds.u_max
        bx, bv = self.surrogate.predict(obs.position, obs.velocity, brake_u)
        return ControlFilterResult(
            proposed_action=proposal.action,
            filtered_action=(round(brake_u, 6),),
            intervened=True,
            predicted_next_position=round(bx, 6),
            predicted_next_velocity=round(bv, 6),
            physics_residual=0.0,
            in_safe_invariant_set=self.in_invariant_set(bx, bv),
            reason="emergency_braking_projection",
        )
