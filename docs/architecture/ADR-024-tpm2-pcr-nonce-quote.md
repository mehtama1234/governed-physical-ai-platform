# ADR-024: Hardware TPM 2.0 PCR0..PCR7 Extend Bank & Nonce-Bound Attestation Quote

- **Status:** Accepted (`v7.0.0`)
- **Context:** Edge nodes deployed in untrusted physical facilities need hardware-rooted PCR measurement banks and nonce-bound quotes to prevent replay of stale boot attestations.
- **Decision:** Add `TPM2PCRBank`, `generate_tpm2_quote`, and `verify_tpm2_quote` (`src/gpai/attestation/tpm2_quote.py`) with `/dev/tpmrm0` detection, SHA-256 `PCR0..PCR7` extend chain, and OpenSSL Ed25519 nonce-bound quote verification (`Mission AF`).
- **Consequences:** Blocks replayed or tampered edge boot quotes before actuation authorization.
