# ADR-006: Federated Multi-Robot Fleet Governance & Incident Flywheel

- **Status:** Accepted
- **Date:** 2026-11-28
- **Scope:** `src/gpai/fleet/`, `src/gpai/benchmarks/suite.py` (Mission G)

## Context
Single-cell safety does not prevent inter-robot collisions in shared aisles or loading bays, and field anomalies often disappear into log archives instead of strengthening CI and training datasets.

## Decision
Introduce a dedicated `gpai.fleet` domain facade containing:
1. **`FleetLeaseCoordinator`:** Enforces exclusive spatial-temporal zone reservations with monotonic lease expiry, deterministic priority-based deadlock avoidance, and an atomic fleet-wide E-Stop that revokes all active zone leases immediately.
2. **`IncidentFlywheel`:** Ingests any anomaly/OOD/E-Stop event stream and deterministically emits:
   - a canonical SHA-256 replay bundle,
   - a runnable Python `unittest` regression test source file,
   - targeted ActionGateway fuzzing seeds, and
   - a DAgger human-in-the-loop training episode JSON.

## Consequences
- Guarantees `0` spatial zone overlaps under concurrent multi-robot contention.
- Closes the self-improvement loop safely: every incident permanently hardens CI and offline training data.
