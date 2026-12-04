# Technical Specification — Governed Physical AI Platform V3 (Closing the Vision Loop)

> **Status:** Active Execution · **Baseline:** V2 (`56/56` v1 streams, `5/5` v2 epics, `493` tests, `7/7` benchmarks) · **Claim Boundary:** `physical_execution_authorized: false` in software/HIL qualification; hardware authority strictly gated by `SiteCommissioningGate` + certified Safety PLC.

---

## 1. V3 Epics (Realizing Horizons 2D, 2E, 3B & 4B)

1. **Epic 6 (Horizon 2D) — Live Counterfactual Shadow-Canary Evaluator (`gpai.policy.shadow_evaluator`):**
   - Evaluates candidate policies (RL, VLA, tuned LQR) in shadow mode alongside the active baseline policy on identical live sensor streams without touching the actuator.
   - Computes counterfactual stopping-distance invariant margins, tracking RMSE, and CVaR-5% tail risk.
   - Fails closed: blocks promotion on any single counterfactual safety violation or CVaR regression.
   - **Mission H:** Proves safe candidate passes and aggressive unsafe candidate is blocked with `0` actuator impact.

2. **Epic 7 (Horizon 2E) — Site Commissioning & Safety-PLC Interlock Gate (`gpai.harness.commissioning`):**
   - Formalizes the `L0 → L1 → L2 → L3 → L4` claim-boundary promotion ladder.
   - Enforces Separation of Duties (distinct `safety_officer_id` and `controls_engineer_id`), certified hardware Safety PLC rating (`SIL-2`/`SIL-3`/`PLd`/`PLe`), verified conformity dossier SHA-256, and live hardware interlock status (light curtain, dual-channel E-Stop relay, Safe Torque Off, guard door, watchdog).
   - **Mission I:** Proves single-operator SoD violations, bad dossier hashes, and light-curtain trips revoke physical authorization fail-closed in 1 tick.

3. **Epic 8 (Horizon 3B) — Live SSE Telemetry Stream & Fleet Control-Plane API (`gpai.server` + `site/index.html`):**
   - Extends `ControlPlaneServer` with `GET /api/v1/stream` (zero-dependency Server-Sent Events), `GET /api/v1/fleet/status`, `POST /api/v1/fleet/acquire`, and `POST /api/v1/fleet/estop`.
   - Upgrades the Executive Cockpit (`site/index.html`) with the **11-Mission Benchmark Scorecard**, **Regulatory Conformity Dossier Verification Badge**, and **Fleet & Live SSE Console**.
   - **Mission J:** Verifies live SSE streaming, multi-robot fleet lease acquisition, and atomic fleet E-Stop over HTTP.

4. **Epic 9 (Horizon 4B) — Aviation-Grade Flight-Recorder Black-Box Archive (`gpai.release.blackbox` + `gpai blackbox`):**
   - Exports a single deterministic, tamper-evident `.tar.gz` archive (`artifacts/flight_recorder_blackbox.tar.gz`) containing `MANIFEST.sha256.json`, `release_readiness.json`, `benchmarks.json`, `conformity_dossier.json`, `audit_ledger.jsonl`, and CycloneDX 1.5 SBOM.
   - Independent offline `verify_flight_recorder_archive` (`gpai blackbox --verify`) validates every member SHA-256, dossier HMAC/Merkle attestation, and full ledger hash chain.
   - **Mission K:** Verifies clean archive export, offline verification, and 1-byte tamper detection.
