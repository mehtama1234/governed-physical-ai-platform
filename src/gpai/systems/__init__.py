"""Layer 6 (AI Systems): WCET Guard, Zero-Alloc Ring, Roofline, KV-Cache, Async Pipeline, OTel, Soak & Chaos."""

from gpai.systems.streams.async_pipeline import DualRatePipeline, FastTickResult, SlowPlan
from gpai.systems.streams.chaos_injector import (
    ChaosReport,
    ChaosScenario,
    ChaosStepOutcome,
    run_compound_chaos_suite,
)
from gpai.systems.streams.kv_cache_budgeter import (
    InferenceBudgetRequest,
    KVBudgetVerdict,
    ModelKVConfig,
    evaluate_kv_budget,
)
from gpai.systems.streams.load_soak import SoakConfig, SoakReport, run_load_soak
from gpai.systems.streams.otel_metrics import (
    Counter,
    Gauge,
    Histogram,
    MetricRegistry,
    export_otlp_json,
    export_prometheus_text,
)
from gpai.systems.streams.roofline_budgeter import (
    HardwareTarget,
    PolicyComputeProfile,
    RooflineAssessment,
    assess_roofline,
)
from gpai.systems.n_version import (
    DifferentialFuzzReport,
    NVersionSafetyVoter,
    RustRTBridge,
    VoterDecision,
    run_three_way_differential_fuzz,
)
from gpai.systems.native_rt import (
    NativeRTBridge,
    RTBenchReport,
    RTConfig,
    RTStepInput,
    RTStepOutput,
    py_filter_step,
)
from gpai.systems.hard_rt import (
    HardRTCertificationReport,
    HardRTConfig,
    HardRTDeadlineLatch,
    StaticMemoryAudit,
    audit_native_zero_heap,
    run_hard_rt_edge_certification,
)
from gpai.systems.streams.wcet_guard import WCETBudget, WCETGuard, WCETReport, check_regression
from gpai.systems.streams.zeroalloc_ring import TelemetryRingBuffer, TelemetrySample

__all__ = [
    "ChaosReport",
    "ChaosScenario",
    "ChaosStepOutcome",
    "Counter",
    "DifferentialFuzzReport",
    "DualRatePipeline",
    "FastTickResult",
    "Gauge",
    "HardRTCertificationReport",
    "HardRTConfig",
    "HardRTDeadlineLatch",
    "HardwareTarget",
    "Histogram",
    "InferenceBudgetRequest",
    "KVBudgetVerdict",
    "MetricRegistry",
    "ModelKVConfig",
    "NVersionSafetyVoter",
    "NativeRTBridge",
    "PolicyComputeProfile",
    "RTBenchReport",
    "RTConfig",
    "RTStepInput",
    "RTStepOutput",
    "RooflineAssessment",
    "RustRTBridge",
    "SlowPlan",
    "SoakConfig",
    "SoakReport",
    "StaticMemoryAudit",
    "TelemetryRingBuffer",
    "TelemetrySample",
    "VoterDecision",
    "WCETBudget",
    "WCETGuard",
    "WCETReport",
    "assess_roofline",
    "audit_native_zero_heap",
    "check_regression",
    "evaluate_kv_budget",
    "export_otlp_json",
    "export_prometheus_text",
    "py_filter_step",
    "run_compound_chaos_suite",
    "run_hard_rt_edge_certification",
    "run_load_soak",
    "run_three_way_differential_fuzz",
]
