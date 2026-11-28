"""Wave 5 Stream 05: Online proxy-vs-true-oracle Goodhart / reward-hacking detector."""

from gpai.policy.streams.reward_hacking.detector import (
    DetectorConfig,
    EvaluationPoint,
    HackingAlert,
    RewardHackingDetector,
    ols_slope,
    pearson_correlation,
    spearman_correlation,
)

__all__ = [
    "DetectorConfig",
    "EvaluationPoint",
    "HackingAlert",
    "RewardHackingDetector",
    "ols_slope",
    "pearson_correlation",
    "spearman_correlation",
]
