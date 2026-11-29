"""Public-Key Measured-Boot Attestation Domain Facade (ADR-012)."""

from gpai.attestation.measured_boot import (
    AttestationQuote,
    AttestationVerification,
    PCRMeasurement,
    create_attestation_quote,
    generate_ed25519_keypair,
    measure_platform_pcr,
    run_self_attestation_check,
    verify_attestation_quote,
)

__all__ = [
    "AttestationQuote",
    "AttestationVerification",
    "PCRMeasurement",
    "create_attestation_quote",
    "generate_ed25519_keypair",
    "measure_platform_pcr",
    "run_self_attestation_check",
    "verify_attestation_quote",
]
