"""Stream 37 (robo-multimodal-hidden): Calibrated audio-visual hidden-object fusion."""

from gpai.robotics.streams.multimodal_hidden.fusion import (
    SCHEMA_VERSION,
    CalibrationMetrics,
    FusionDecision,
    ModalityPrediction,
    MultimodalHiddenObjectFusion,
    compute_ece,
    compute_fusion_digest,
    jensen_shannon_divergence,
    temperature_scaled_softmax,
)

__all__ = [
    "SCHEMA_VERSION",
    "CalibrationMetrics",
    "FusionDecision",
    "ModalityPrediction",
    "MultimodalHiddenObjectFusion",
    "compute_ece",
    "compute_fusion_digest",
    "jensen_shannon_divergence",
    "temperature_scaled_softmax",
]
