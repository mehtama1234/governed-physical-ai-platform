"""Horizon 3 Domain Facade: Multi-Robot Fleet Governance & Incident-to-Regression Flywheel."""

from gpai.fleet.coordinator import (
    FleetAuditSummary,
    FleetLeaseCoordinator,
    LeaseDecision,
    ZoneLease,
)
from gpai.fleet.flywheel import (
    FlywheelBundle,
    IncidentEvent,
    IncidentFlywheel,
)
from gpai.fleet.multi_embodiment import (
    EMBODIMENT_SAFETY_RADIUS_M,
    FleetAgentState,
    MoveProposal,
    MultiEmbodimentFleetCoordinator,
    MultiEmbodimentStepReport,
)
from gpai.fleet.shadow_rollout import (
    FleetShadowCanaryController,
    FleetShadowRolloutReport,
    RobotShadowSample,
)
from gpai.fleet.federated_immunity import (
    GlobalImmunityFlywheel,
    GlobalImmunityReport,
    ImmunityPatch,
    RawSiteIncident,
    SanitizedHazardSignature,
    sanitize_incident,
)
from gpai.fleet.shift_ops import (
    ShiftHandoverReport,
    ShiftOrchestrator,
)

__all__ = [
    "EMBODIMENT_SAFETY_RADIUS_M",
    "FleetAgentState",
    "FleetAuditSummary",
    "FleetLeaseCoordinator",
    "FleetShadowCanaryController",
    "FleetShadowRolloutReport",
    "FlywheelBundle",
    "GlobalImmunityFlywheel",
    "GlobalImmunityReport",
    "ImmunityPatch",
    "IncidentEvent",
    "IncidentFlywheel",
    "LeaseDecision",
    "MoveProposal",
    "MultiEmbodimentFleetCoordinator",
    "MultiEmbodimentStepReport",
    "RawSiteIncident",
    "RobotShadowSample",
    "SanitizedHazardSignature",
    "ShiftHandoverReport",
    "ShiftOrchestrator",
    "ZoneLease",
    "sanitize_incident",
]
