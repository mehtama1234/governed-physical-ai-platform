"""Stream 40 (robo-cross-embodiment): Embodiment-agnostic normalized state/action schema."""

from gpai.robotics.streams.cross_embodiment.schema import (
    ARM_6DOF_SPEC,
    CART_1D_SPEC,
    CONVEYOR_2D_SPEC,
    NORMALIZED_HIGH,
    NORMALIZED_LOW,
    SCHEMA_VERSION,
    EmbodimentAdapter,
    EmbodimentSpec,
    GovernedActionResult,
    NormalizedAction,
    NormalizedState,
)

__all__ = [
    "ARM_6DOF_SPEC",
    "CART_1D_SPEC",
    "CONVEYOR_2D_SPEC",
    "NORMALIZED_HIGH",
    "NORMALIZED_LOW",
    "SCHEMA_VERSION",
    "EmbodimentAdapter",
    "EmbodimentSpec",
    "GovernedActionResult",
    "NormalizedAction",
    "NormalizedState",
]
