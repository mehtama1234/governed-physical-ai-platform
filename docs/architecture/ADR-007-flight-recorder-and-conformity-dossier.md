# ADR-007: Aviation-Grade Flight Recorder & Regulatory Conformity Dossier

- **Status:** Accepted
- **Date:** 2026-11-28
- **Scope:** `src/gpai/release/conformity_dossier.py`, `src/gpai/cli.py` (`gpai dossier`)

## Context
Industrial regulators, plant safety officers, and insurers require auditable, tamper-evident conformity evidence linking software releases to safety standards (ISO 10218-2, IEC 61508 advisory boundary, NIST AI RMF, EU AI Act High-Risk AI Systems).

## Decision
Provide `generate_conformity_dossier` and independent offline `verify_conformity_dossier` (`gpai dossier --verify`) producing `artifacts/conformity_dossier.json`:
1. Embeds SHA-256 digests of `release_readiness.json`, `benchmarks.json` (Missions A–G), `audit_ledger.jsonl`, CycloneDX 1.5 SBOM, and PII/secret scan results.
2. Includes a verified $O(\log N)$ Merkle inclusion proof from the live audit ledger.
3. Evaluates structured checklists across ISO 10218-2, IEC 61508 (advisory boundary), NIST AI RMF, and EU AI Act High-Risk Articles 9–15.
4. Signs the canonical payload with SHA-256 + HMAC-SHA256 envelope and preserves `physical_execution_authorized: false`.

## Consequences
- Shift-level and release-level conformity evidence can be generated and independently verified offline in seconds.
