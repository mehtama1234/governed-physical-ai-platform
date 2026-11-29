# ADR-012: Asymmetric Ed25519 Measured-Boot Attestation

- **Status:** Accepted · **Date:** 2026-11-28 · **Scope:** `src/gpai/attestation/`, Mission T

## Decision
Measure compiled native kernels (`libgpai_rt.so`, `libgpai_rt_rust.so`) and core safety modules into a deterministic SHA-256 PCR chain and sign quotes using **asymmetric Ed25519** via system `openssl` (zero third-party Python deps). External auditors verify quotes using only the public key; any unauthorized file modification fails closed before tick 0.
