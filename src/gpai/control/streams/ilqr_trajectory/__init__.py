"""Wave 3 Stream 10: Iterative LQR (iLQR) nonlinear trajectory optimizer."""

from gpai.control.streams.ilqr_trajectory.ilqr import (
    Matrix2x2,
    State,
    Vec2,
    evaluate_trajectory_cost,
    iLQRConfig,
    iLQRConfigError,
    iLQRError,
    iLQRResult,
    pendulum_jacobians,
    pendulum_step,
    rollout_pendulum,
    solve_ilqr_pendulum,
)

__all__ = [
    "Matrix2x2",
    "State",
    "Vec2",
    "evaluate_trajectory_cost",
    "iLQRConfig",
    "iLQRConfigError",
    "iLQRError",
    "iLQRResult",
    "pendulum_jacobians",
    "pendulum_step",
    "rollout_pendulum",
    "solve_ilqr_pendulum",
]
