"""Stream 39 (robo-sim2real-domain-rand): 50-seed sim-to-real domain randomization harness."""

from gpai.robotics.streams.sim2real_dr.domain_rand import (
    SCHEMA_VERSION,
    DomainRandRanges,
    DomainRandReport,
    SeedEpisodeOutcome,
    SeedPlantParams,
    TailRiskGateConfig,
    compute_cvar,
    compute_percentile,
    compute_report_digest,
    evaluate_seed_episode,
    run_domain_randomization_sweep,
    run_nominal_episode,
    sample_plant_params,
)

__all__ = [
    "SCHEMA_VERSION",
    "DomainRandRanges",
    "DomainRandReport",
    "SeedEpisodeOutcome",
    "SeedPlantParams",
    "TailRiskGateConfig",
    "compute_cvar",
    "compute_percentile",
    "compute_report_digest",
    "evaluate_seed_episode",
    "run_domain_randomization_sweep",
    "run_nominal_episode",
    "sample_plant_params",
]
