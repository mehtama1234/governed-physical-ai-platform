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

from gpai.attestation.tpm2_quote import (
    TPM2PCRBank,
    TPM2Quote,
    TPM2QuoteVerification,
    generate_tpm2_quote,
    hardware_tpm2_present,
    measure_platform_pcr_bank,
    verify_tpm2_quote,
)

__all__ = [
    "AttestationQuote",
    "AttestationVerification",
    "PCRMeasurement",
    "TPM2PCRBank",
    "TPM2Quote",
    "TPM2QuoteVerification",
    "create_attestation_quote",
    "generate_ed25519_keypair",
    "generate_tpm2_quote",
    "hardware_tpm2_present",
    "measure_platform_pcr",
    "measure_platform_pcr_bank",
    "run_self_attestation_check",
    "verify_attestation_quote",
    "verify_tpm2_quote",
]
