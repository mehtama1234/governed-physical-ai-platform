"""Stream 35 (robo-placement-oracle): Independent physical placement oracle."""

from gpai.robotics.streams.placement_oracle.oracle import (
    CRITERION_NAMES,
    SCHEMA_VERSION,
    PlacementFrame,
    PlacementSpec,
    PlacementVerdict,
    Vec3,
    compute_placement_digest,
    evaluate_placement,
)

__all__ = [
    "CRITERION_NAMES",
    "SCHEMA_VERSION",
    "PlacementFrame",
    "PlacementSpec",
    "PlacementVerdict",
    "Vec3",
    "compute_placement_digest",
    "evaluate_placement",
]
