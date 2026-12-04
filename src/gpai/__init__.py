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
    diff_precomputed_outputs_on_bundle,
    export_incident_bundle,
    verify_incident_bundle,
)
from gpai.release.self_audit import SelfAuditReport, run_adversarial_self_audit
from gpai.release.trace_ingest import (
    ingest_123d_to_oif,
    ingest_csv_to_oif,
    ingest_lerobot_to_oif,
    ingest_ndjson_to_oif,
    ingest_opengigaflow_to_oif,
    ingest_raceline_csv_to_oif,
    ingest_ros2_twist_to_oif,
)
from gpai.sdk.client import (
    BundleVerificationError,
    EnvelopeBlockedError,
    GPAIClient,
    GPAIError,
    PolicyRegressionError,
)
from gpai.sim.industrial_plants import run_multi_industry_plant_benchmark
from gpai.sim.self_play_bridge import SelfPlayBridgeReport, run_self_play_governance_bridge
from gpai.sim.usdcraft_stability import (
    CompiledPartSolverSettings,
    PartCoupling,
    PhysicsTypedPart,
    StaticValidationDiagnostic,
    USDCraftValidationReport,
    validate_physics_typed_asset,
)
from gpai.systems.bicycle_2d import (
    Bicycle2DConfig,
    Bicycle2DInput,
    Bicycle2DNVersionVoter,
    Bicycle2DOutput,
    Bicycle2DTraceTick,
    export_bicycle2d_incident_bundle,
    prove_bicycle2d_invariance,
    verify_bicycle2d_3way_parity,
)

__all__ = [
    "Bicycle2DConfig",
    "Bicycle2DInput",
    "Bicycle2DNVersionVoter",
    "Bicycle2DOutput",
    "Bicycle2DTraceTick",
    "BundleVerificationError",
    "CompiledPartSolverSettings",
    "EnvelopeBlockedError",
    "EnvelopeChangeReport",
    "GPAIClient",
    "GPAIError",
    "OperatingEnvelopeContract",
    "PartCoupling",
    "PhysicsTypedPart",
    "PolicyDiffReport",
    "PolicyDivergence",
    "PolicyRegressionError",
    "RegressionSuiteReport",
    "SanitizationResult",
    "SelfAuditReport",
    "SelfPlayBridgeReport",
    "ShieldedDecision",
    "ShieldedPolicy",
    "StaticValidationDiagnostic",
    "TraceTick",
    "USDCraftValidationReport",
    "__version__",
    "diff_policies_on_bundle",
    "diff_precomputed_outputs_on_bundle",
    "evaluate_envelope_change",
    "export_bicycle2d_incident_bundle",
    "export_incident_bundle",
    "ingest_123d_to_oif",
    "ingest_csv_to_oif",
    "ingest_lerobot_to_oif",
    "ingest_ndjson_to_oif",
    "ingest_opengigaflow_to_oif",
    "ingest_raceline_csv_to_oif",
    "ingest_ros2_twist_to_oif",
    "prove_bicycle2d_invariance",
    "run_adversarial_self_audit",
    "run_multi_industry_plant_benchmark",
    "run_near_miss_regression_suite",
    "run_self_play_governance_bridge",
    "sanitize_incident_bundle",
    "scaffold_project",
    "shield_policy",
    "validate_physics_typed_asset",
    "verify_bicycle2d_3way_parity",
    "verify_incident_bundle",
]
__version__ = "24.0.0"
