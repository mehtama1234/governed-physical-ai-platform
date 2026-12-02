"""Governed Physical AI & Autonomy Platform (gpai)."""

from gpai.easy import ShieldedDecision, ShieldedPolicy, scaffold_project, shield_policy
from gpai.release.policy_diff import (
    OperatingEnvelopeContract,
    PolicyDiffReport,
    PolicyDivergence,
    TraceTick,
    diff_policies_on_bundle,
    export_incident_bundle,
    verify_incident_bundle,
)

__all__ = [
    "OperatingEnvelopeContract",
    "PolicyDiffReport",
    "PolicyDivergence",
    "ShieldedDecision",
    "ShieldedPolicy",
    "TraceTick",
    "__version__",
    "diff_policies_on_bundle",
    "export_incident_bundle",
    "scaffold_project",
    "shield_policy",
    "verify_incident_bundle",
]
__version__ = "12.0.0"
