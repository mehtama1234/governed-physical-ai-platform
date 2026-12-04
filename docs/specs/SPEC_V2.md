# Technical Specification — Governed Physical AI Platform V2 (Horizons 2–4)

> **Status:** Active Execution Charter · **Baseline:** v1.0 (`56/56` streams, `487` tests, zero external runtime dependencies) · **Claim Boundary:** `physical_execution_authorized: false` until physical hardware safety-PLC commissioning.

---

## 1. Scope & Execution Epics

V2 advances the platform from its verified v1.0 governance kernel across **five concrete engineering epics** spanning Horizons 2, 3, and 4:

1. **Epic 1 (Horizon 2A) — Live Operator Console & Industrial Benchmark Scorecard:**
   - Upgrade `ControlPlaneServer` (`src/gpai/server/app.py`) to expose `/api/v1/benchmarks` alongside `/health`, `/ready`, `/metrics`, `/api/v1/status`, `/api/v1/step`, `/api/v1/estop/trip`, `/api/v1/estop/reset`, and `/api/v1/ledger/proof`.
   - Upgrade the zero-CDN Executive Cockpit (`site/index.html`) to embed the full **Industrial Benchmark Scorecard (Missions A–G)** and an interactive **Live Control-Plane Operator Console** (gracefully operating in Snapshot Mode on static GitHub Pages and Live Mode when served by `gpai serve`).
2. **Epic 2 (Horizon 2B) — Untrusted VLA / Foundation-Policy Sandbox (`gpai.policy.vla_adapter`):**
   - Treat external Vision-Language-Action (VLA) models and LLM planners as *untrusted, slow, probabilistic action proposers* (2–10 Hz).
   - Enforce strict dual-rate decoupling: background/non-blocking proposal ingestion with hard TTL freshness watchdog, NaN/Inf/bounds rejection, latency-stall fail-closed fallback, and invariant-set control safety filtering at 50–1,000 Hz.
   - **Acceptance Gate (Mission E):** `0` unsafe actions under adversarial VLA hallucinations, NaN/Inf outputs, stale proposals, and 500 ms inference stalls.
3. **Epic 3 (Horizon 2C) — Native Real-Time C99 Hot-Path Core (`native/gpai_rt_core/` + `gpai.systems.native_rt`):**
   - Zero-allocation, MISRA-friendly C99 shared library (`libgpai_rt.so`) implementing the deterministic safety filter, ActionGateway bounds/freshness/E-Stop check, fixed-capacity ring buffer, and in-C `CLOCK_MONOTONIC` 100,000-tick latency profiler.
   - Loaded via stdlib `ctypes` with automatic **bit-exact pure-Python fallback** when the native `.so` is absent.
   - **Acceptance Gate (Mission F):** `< 0.1 ms` (`100 µs`) p99 control-tick overhead over 100,000 ticks + 100% bit-exact parity with pure-Python reference.
4. **Epic 4 (Horizon 3) — Federated Multi-Robot Fleet Governance & Incident-to-Regression Flywheel (`gpai.fleet`):**
   - `FleetLeaseCoordinator`: Spatial-temporal zone reservation across heterogeneous assets with priority-based deadlock-free arbitration, lease expiry, and atomic fleet-wide E-Stop propagation (`0` spatial overlaps).
   - `IncidentFlywheel`: Automatically transforms any field anomaly, OOD event, or E-Stop tick stream into (a) a bit-exact replay bundle, (b) a runnable `unittest` regression test case, (c) targeted fuzzing seeds, and (d) a DAgger human-in-the-loop training episode.
   - **Acceptance Gate (Mission G):** 8-robot fleet conflict storm with `0` spatial overlaps, atomic fleet E-Stop, and end-to-end anomaly-to-regression artifact generation.
5. **Epic 5 (Horizon 4) — Automated Regulatory Conformity Dossier & "Black Box" Flight Recorder (`gpai.release.conformity_dossier`):**
   - `gpai dossier` emits a canonically signed, auditor-ready conformity bundle (`artifacts/conformity_dossier.json`) aggregating `release_readiness.json`, `benchmarks.json` (Missions A–G), Merkle-anchored audit ledger root + inclusion proof, CycloneDX 1.5 SBOM, PII/secret scan verdict, and mapped checklists for **ISO 10218-2**, **IEC 61508 (advisory boundary)**, **NIST AI RMF**, and **EU AI Act (High-Risk AI Systems)**.
   - Independent offline verification via `gpai dossier --verify`.

---

## 2. Architecture Decision Records

- [ADR-004: Untrusted VLA / Foundation-Policy Sandbox](architecture/ADR-004-untrusted-vla-sandbox.md)
- [ADR-005: Native Real-Time C99 Hot-Path Core & Parity Fallback](architecture/ADR-005-native-realtime-hotpath.md)
- [ADR-006: Federated Multi-Robot Fleet Governance & Incident Flywheel](architecture/ADR-006-federated-fleet-governance.md)
- [ADR-007: Aviation-Grade Flight Recorder & Regulatory Conformity Dossier](architecture/ADR-007-flight-recorder-and-conformity-dossier.md)

---

## 3. Claim-Boundary Promotion Ladder

| Rung | Stage | `physical_execution_authorized` | Required Evidence |
| :--- | :--- | :--- | :--- |
| **L0** | Headless Physics Twin | `false` | Unit tests + deterministic twin replay |
| **L1** | Loopback HIL & Native Hot-Path | `false` | `make check` + Missions A–G + `gpai dossier --verify` |
| **L2** | Shadow Mode on Real Plant Telemetry | `false` | Counterfactual safety margin proof + 0 fail-opens |
| **L3** | Hardware Safety-PLC Workcell Pilot | Site-gated | Certified Cat-3/PLd Safety PLC + commissioning sign-off |
| **L4** | Multi-Robot Fleet Production | Site-gated | Continuous fleet monitoring + shift conformity dossiers |
