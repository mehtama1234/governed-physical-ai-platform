"""Formal Verification Domain Facade: Interval Arithmetic & Forward-Invariance Prover."""

from gpai.formal.interval import Interval
from gpai.formal.prover import (
    FormalProverConfig,
    FormalSafetyCertificate,
    prove_invariant_set_reachability,
)

__all__ = [
    "FormalProverConfig",
    "FormalSafetyCertificate",
    "Interval",
    "prove_invariant_set_reachability",
]
