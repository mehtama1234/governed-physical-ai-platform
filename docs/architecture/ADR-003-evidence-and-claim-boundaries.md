# ADR-003: Measured Evidence & Explicit Epistemic Claim Boundaries

## Status
Accepted

## Context
Prototype robotics and AI platforms frequently mix synthetic constants (e.g., hardcoded `1.0 ms` latency or hardcoded rollback lists) with real telemetry, undermining engineering credibility and safety reviews.

## Decision
1. **Real Measurements Only:** All latency and jitter numbers in `release_readiness.json` and `site/index.html` are measured live via `time.monotonic_ns()` across real execution backends (including localhost Modbus TCP loopback sockets).
2. **Tamper-Evident Offline Replay:** Every decision, fault injection, and lifecycle transition is persisted to a thread-safe, `fsync`ed SHA-256 `AuditLedger` and independently re-verified without invoking any policy model.
3. **Explicit Claim Boundary:** Every readiness packet explicitly separates `unit_and_property_verified`, `physics_twin_verified`, `hil_loopback_verified`, and `offline_replay_verified` from `physical_execution_authorized` (always `False` in software/HIL qualification).

## Consequences
- Reviewers and CI gates can audit exact provenance from raw JSONL ledger hash to rendered Executive Cockpit metrics.
