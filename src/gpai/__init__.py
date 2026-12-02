"""Governed Physical AI & Autonomy Platform (gpai)."""

from gpai.easy import ShieldedDecision, ShieldedPolicy, scaffold_project, shield_policy
from gpai.release.envelope_claims import EnvelopeChangeReport, evaluate_envelope_change
from gpai.release.near_miss_exchange import (
    RegressionSuiteReport,
    SanitizationResult,
    run_near_miss_regression_suite,
    sanitize_incident_bundle,
)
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
    "EnvelopeChangeReport",
    "OperatingEnvelopeContract",
    "PolicyDiffReport",
    "PolicyDivergence",
    "RegressionSuiteReport",
    "SanitizationResult",
    "ShieldedDecision",
    "ShieldedPolicy",
    "TraceTick",
    "__version__",
    "diff_policies_on_bundle",
    "evaluate_envelope_change",
    "export_incident_bundle",
    "run_near_miss_regression_suite",
    "sanitize_incident_bundle",
    "scaffold_project",
    "shield_policy",
    "verify_incident_bundle",
]
__version__ = "13.0.0"
