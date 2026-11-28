# ADR-004: Untrusted VLA / Foundation-Policy Sandbox

- **Status:** Accepted
- **Date:** 2026-11-28
- **Scope:** `src/gpai/policy/vla_adapter.py`, `src/gpai/benchmarks/suite.py` (Mission E)

## Context
Vision-Language-Action (VLA) models and LLM planners exhibit high variance latency (50–500+ ms), occasional hallucinations, out-of-bounds velocity targets, and non-deterministic failures. Connecting them directly to physical actuators violates real-time WCET budgets and non-compensatory safety.

## Decision
All VLA/foundation policies are wrapped in `UntrustedVLASandbox`:
1. **Strict Async / Non-Blocking Decoupling:** The slow VLA proposer runs out-of-band (or under a strict socket timeout for HTTP endpoints); the fast control loop never blocks waiting on inference.
2. **Freshness TTL & Decay Watchdog:** Every cached VLA proposal carries a monotonic timestamp and TTL. Expired proposals immediately decay to the deterministic safe fallback policy (`ReferenceLQRPolicy` or zero-velocity hold).
3. **Sanitization & Physics Projection:** Any `NaN`, `Inf`, non-finite scalar, or magnitude violation is rejected fail-closed and counted as a blocked hallucination before passing through the invariant-set `ControlSafetyFilter`.

## Consequences
- Even a 100% adversarial or stalled VLA proposer produces **0 unsafe actuator commands**.
- Real external HTTP VLA servers can plug in cleanly via `HTTPVLAProposer` without adding any third-party Python dependencies.
