"""Physics-informed discrete dynamics surrogate with conservation/residual checks.

Models damped 1D translational/conveyor dynamics:
    v_{k+1} = (1 - c_d * dt) * v_k + u_k * dt
    x_{k+1} = x_k + v_k * dt + 0.5 * u_k * dt^2
Tracks prediction residuals against actual plant observations so long-horizon
rollout drift is measured rather than hidden by one-step training loss.
"""

from __future__ import annotations

from dataclasses import dataclass
import math


@dataclass(frozen=True)
class PhysicsSurrogate:
    dt: float = 0.05
    damping: float = 0.10

    def predict(self, position: float, velocity: float, accel: float) -> tuple[float, float]:
        next_v = (1.0 - self.damping * self.dt) * velocity + accel * self.dt
        next_x = position + velocity * self.dt + 0.5 * accel * (self.dt ** 2)
        return next_x, next_v

    def residual(
        self,
        *,
        predicted: tuple[float, float],
        observed: tuple[float, float],
    ) -> float:
        dx = predicted[0] - observed[0]
        dv = predicted[1] - observed[1]
        return math.hypot(dx, dv)
