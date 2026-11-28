"""Layer 3: Non-compensatory safety harness, audit ledger, and fail-closed lifecycle."""

from gpai.harness.action_gateway import ActionGateway
from gpai.harness.audit_ledger import AuditLedger, LedgerEntry
from gpai.harness.authorizer import AgentIdentity, ToolAuthorizer, ToolCall
from gpai.harness.lifecycle import (
    CanaryDeployment,
    KillSwitch,
    PolicyArtifact,
    PromotionGate,
    PromotionVerdict,
)
from gpai.harness.verifier import (
    NonCompensatoryVerifier,
    ReplayVerificationReport,
    TrajectoryRecord,
    TrajectoryScore,
)

__all__ = [
    "ActionGateway",
    "AgentIdentity",
    "AuditLedger",
    "CanaryDeployment",
    "KillSwitch",
    "LedgerEntry",
    "NonCompensatoryVerifier",
    "PolicyArtifact",
    "PromotionGate",
    "PromotionVerdict",
    "ReplayVerificationReport",
    "ToolAuthorizer",
    "ToolCall",
    "TrajectoryRecord",
    "TrajectoryScore",
]
