"""Wave 2 Stream 11: Receding-Horizon Linear/Quadratic MPC with Recursive Feasibility."""

from gpai.control.streams.mpc_receding.mpc import (
    MPCConfig,
    MPCConfigError,
    MPCError,
    MPCInfeasibleError,
    MPCResult,
    RecedingHorizonMPC,
)

__all__ = [
    "MPCConfig",
    "MPCConfigError",
    "MPCError",
    "MPCInfeasibleError",
    "MPCResult",
    "RecedingHorizonMPC",
]
