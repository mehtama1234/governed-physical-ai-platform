# Technical Specification — Governed Physical AI Platform V4 (Open Ecosystem, Dual-TCP VLA+HIL & Shift Ops)

> **Status:** Active Execution · **Baseline:** V3 (`56/56` v1 streams, `5/5` v2 epics, `4/4` v3 epics, `498` tests, `11/11` benchmarks) · **Claim Boundary:** `physical_execution_authorized: false` in software/HIL qualification.

---

## 1. V4 Epics (Realizing the Open Ecosystem & Shift Operations Vision)

1. **Epic 10 (Horizon 4C) — Open Third-Party Plugin SDK & Non-Compensatory Leaderboard (`gpai.sdk`):**
   - Versioned public plugin contracts (`PluginManifest`, `PolicyPlugin`, `BackendPlugin`) with strict conformance validators (`validate_policy_plugin`, `validate_backend_plugin`).
   - `evaluate_policy_plugins(...)`: evaluates competing third-party policies across nominal tracking, fault-injection fail-closed checks, and CVaR tail-risk sweeps—enforcing non-compensatory ranking (any safety violation forces score `0.0` and disqualification) and emitting signed `artifacts/leaderboard.json`.
   - Reference external example in `examples/custom_policy_plugin.py`.
   - **Mission L:** Verifies plugin conformance validation and non-compensatory leaderboard ranking.

2. **Epic 11 (Horizon 2F) — Dual-TCP Live HTTP VLA Server + Modbus TCP HIL Closed-Loop Stress (`gpai.policy.vla_server`):**
   - Threaded stdlib HTTP VLA inference server (`MockHTTPVLAServer`) simulating a real remote VLA endpoint with configurable hallucinations (`NaN`, `999.0`), stale timestamps, and network delays.
   - Closed-loop test wiring `HTTPVLAProposer` → `UntrustedVLASandbox` → `ControlSafetyFilter` → `ActionGateway` → `ModbusHILBackend` over **two simultaneous real TCP sockets**.
   - **Mission M:** Proves `0` unsafe actuator writes over live dual-TCP HTTP VLA + Modbus HIL loopback.

3. **Epic 12 (Horizon 3C) — Multi-Workcell Shift Orchestrator & Automated Handover Report (`gpai.fleet.shift_ops`):**
   - `ShiftOrchestrator`: coordinates conveyor HIL + manipulator cell + multi-robot fleet leases across a full simulated shift, injects mid-shift anomalies, automatically invokes `IncidentFlywheel` to emit runnable regression tests + DAgger episodes, and produces a signed `ShiftHandoverReport`.
   - **Mission N:** Proves `0` fail-opens, `0` fleet overlaps, and automated incident-to-regression handover reporting.

4. **Epic 13 (Horizon 4D) — Unified Ecosystem CLI (`gpai leaderboard`, `gpai shift`) & 14-Mission Cockpit:**
   - Exposes `gpai leaderboard` and `gpai shift` in `src/gpai/cli.py` and `Makefile`.
   - Embeds the 14-Mission Industrial Benchmark Scorecard (`A–N`) and Non-Compensatory Policy Leaderboard in `site/index.html`.
