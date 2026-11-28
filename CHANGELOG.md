# Changelog

All notable changes to the **Governed Physical AI & Autonomy Platform (`gpai`)** are documented here.

## [2.0.0] — 2026-11-28

### Horizons 2–4 Complete (`56/56` v1 Streams + `16/16` V2–V5 Epics)
- **Live HTTP Control-Plane, SSE Telemetry & Fleet API (`gpai.server`):** Zero-dependency `ControlPlaneServer` exposing `/health`, `/ready`, `/metrics` (Prometheus), `/api/v1/status`, `/api/v1/step`, `/api/v1/estop/trip`, `/api/v1/estop/reset`, `/api/v1/ledger/proof` ($O(\log N)$ Merkle), `/api/v1/stream` (SSE), `/api/v1/fleet/*`, `/api/v1/benchmarks`, and `/api/v1/dossier`.
- **Untrusted VLA / Foundation-Policy Sandbox (`gpai.policy.vla_adapter`, `vla_server`):** Dual-rate async sandbox + live threaded `MockHTTPVLAServer`, proven with `0` unsafe actuator writes over dual-TCP HTTP VLA + Modbus TCP HIL loopback (ADR-004).
- **Native Real-Time C99 Hot-Path Core (`native/gpai_rt_core/`, `gpai.systems.native_rt`):** Zero-allocation C99 safety filter (`p99 = 0.05 µs` over 100k ticks) with `ctypes` loader and bit-exact pure-Python fallback (ADR-005).
- **Federated Multi-Robot Fleet Governance, Incident Flywheel & Shift Ops (`gpai.fleet`):** `FleetLeaseCoordinator` (`0` spatial overlaps, atomic fleet E-Stop, dual-operator SoD reset), `IncidentFlywheel` (auto-emits runnable `unittest` regressions + DAgger episodes), and `ShiftOrchestrator` (ADR-006).
- **Counterfactual Shadow-Canary & Hardware Safety-PLC Commissioning (`gpai.policy.shadow_evaluator`, `gpai.harness.commissioning`):** Zero-actuator-impact shadow evaluation and `L0 → L4` hardware Safety-PLC interlock commissioning gate.
- **Regulatory Conformity Dossier & Aviation-Grade Flight-Recorder Black-Box (`gpai.release`):** Signed `gpai dossier --verify` (ISO 10218-2, IEC 61508 advisory, NIST AI RMF 1.0, EU AI Act High-Risk) and tamper-evident `gpai blackbox --verify` `.tar.gz` archive (ADR-007).
- **Open Third-Party Plugin SDK & Non-Compensatory Leaderboard (`gpai.sdk`):** Versioned `PolicyPlugin` contracts, conformance validator, `gpai leaderboard`, and `examples/custom_policy_plugin.py`.
- **Pre-Flight Diagnostics (`gpai doctor`) & 15-Mission Industrial Benchmarks (`A–O`):** Upgraded zero-CDN Executive Cockpit (`site/index.html`) with live SVG charts, 15-mission scorecard, Non-Compensatory Leaderboard, Regulatory Conformity table, and interactive Live Control-Plane / Fleet / SSE Operator Console.

## [1.0.0] — 2026-11-28
- Initial 7-layer DAG monorepo (`gpai.common` + 7 domain facades + `GovernedAutonomyRuntime` + `gpai` CLI), all 56 production streams across 7 tracks, threaded Modbus TCP HIL bench, 8-fault fail-closed matrix, CycloneDX 1.5 SBOM, ISO/IEC/NIST traceability, and zero-CDN Executive Cockpit.
