# ADR-008: N-Version Diverse Redundancy (Rust + C99 + Python) & 3-Way Voter

- **Status:** Accepted
- **Date:** 2026-11-28
- **Scope:** `native/gpai_rt_rust/`, `src/gpai/systems/n_version.py`, Mission P

## Decision
Implement a zero-crate Rust (`cdylib`) safety kernel mirroring `native/gpai_rt_core/gpai_rt.c` and `py_filter_step`, and wrap all three in `NVersionSafetyVoter`. Any divergence between redundant kernels immediately fails closed to `fallback_action`. Continuous CI verifies 100% bit-exact 3-way parity across 100,000 randomized + adversarial inputs.
