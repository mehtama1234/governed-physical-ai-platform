# ADR-009: Symbolic Formal Verification via Interval-Arithmetic Reachability

- **Status:** Accepted
- **Date:** 2026-11-28
- **Scope:** `src/gpai/formal/`, `artifacts/formal_certificate.json`, Mission Q

## Decision
Complement empirical fuzzing with sound interval-arithmetic reachability analysis over the continuous operating envelope $(x, v) \in [-1.5, 1.5] \times [-2.0, 2.0]$. Partition the continuous safe invariant set into grid intervals, propagate every interval through discrete dynamics under the safety filter, verify zero escape intervals, and sign the resulting `FormalSafetyCertificate`.
