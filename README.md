# Governed Physical AI & Autonomy Platform

An industrial-grade, end-to-end reference platform unifying **Reinforcement Learning & Policy Selection**, **Physics-Informed Surrogates & Safe MPC/Reachability Control**, a **Non-Compensatory Safety Harness**, **Hash-Chained Audit Ledgers**, and a **Threaded Modbus TCP Hardware-in-the-Loop (HIL) Qualification Bench**.

> **Explicit Claim Boundary:** All qualification runs verify software contracts, deterministic physics-twin dynamics, localhost Modbus TCP HIL loopback, and tamper-evident offline replay. `physical_execution_authorized` remains `false` by design—this platform complements, and never replaces, a certified hardware Safety PLC.

---

## 5-Layer Architecture

```text
  [1] POLICY & LEARNING ENGINE       (src/gpai/policy/)
      Reference LQR + Candidate Policies + Empirical-Mean Offline RL + Real Latency Profiler
                                         │
                                         ▼
  [2] PHYSICS & CONTROL LAYER        (src/gpai/control/)
      Physics-Informed Discrete Surrogate + Backward-Reachable Invariant-Set Safety Filter
                                         │
                                         ▼
  [3] NON-COMPENSATORY HARNESS       (src/gpai/harness/)
      Fail-Closed ActionGateway + Mandatory Asset ToolAuthorizer + Thread-Safe AuditLedger
      + Fail-Closed PromotionGate / Canary Rollback / Irreversible KillSwitch
                                         │
                                         ▼
  [4] SWAPPABLE EXECUTION BACKENDS   (src/gpai/backends/)
      Headless PhysicsTwinBackend + Hardened Threaded Modbus TCP HIL Server & Client
                                         │
                                         ▼
  [5] MEASURED QUALIFICATION & UI    (src/gpai/qualification/)
      8-Fault Fail-Closed Matrix + Offline Model-Free Replay + Executive Cockpit (site/)
```

---

## One-Command Quickstart

Requires **Python 3.11+** (zero required third-party runtime dependencies):

```bash
# Run full test suite (485+ tests), live Modbus TCP HIL qualification, PII/SBOM/ISO gates,
# 56/56 factory verification, and Executive Cockpit verification
make check
```

Unified production CLI (`python3 -m gpai.cli` or `gpai` after `pip install -e .`):

```bash
PYTHONPATH=src python3 -m gpai.cli info        # Platform domains & 56/56 stream inventory
PYTHONPATH=src python3 -m gpai.cli qualify     # Live HIL + 8-fault matrix + build site/index.html
PYTHONPATH=src python3 -m gpai.cli security    # PII & secret CI gate (0 leaks)
PYTHONPATH=src python3 -m gpai.cli sbom        # Deterministic CycloneDX 1.5 SBOM audit
PYTHONPATH=src python3 -m gpai.cli compliance  # ISO 10218 / IEC 61508 / NIST AI RMF links
PYTHONPATH=src python3 -m gpai.cli drills      # 4/4 executable operational incident drills
PYTHONPATH=src python3 -m gpai.cli soak        # Continuous load soak (0 FD/thread leaks)
PYTHONPATH=src python3 -m gpai.cli chaos       # Compound simultaneous fault storm (0 fail-opens)
PYTHONPATH=src python3 -m gpai.cli benchmark   # 14-mission full-stack industrial benchmarks (A-N)
PYTHONPATH=src python3 -m gpai.cli leaderboard # Non-compensatory third-party PolicyPlugin leaderboard
PYTHONPATH=src python3 -m gpai.cli shift       # Multi-workcell governed shift & signed handover report
PYTHONPATH=src python3 -m gpai.cli dossier --verify  # Signed Regulatory Conformity Dossier (ISO/IEC/NIST/EU AI Act)
PYTHONPATH=src python3 -m gpai.cli blackbox --verify # Tamper-evident Flight-Recorder Black-Box .tar.gz archive
PYTHONPATH=src python3 -m gpai.cli serve --port 8080 # Live HTTP Control-Plane, SSE Stream, Fleet API & Prometheus
```

Artifacts produced:
- `artifacts/release_readiness.json` — Live measured latency/jitter, fault-matrix verdict, offline RL selection, and SHA-256 ledger root.
- `artifacts/benchmarks.json` — Signed 14-mission industrial benchmark evidence (`A–N`: HIL, 6-DOF, CVaR/Goodhart, Chaos, VLA Sandbox, C99 Hot-Path, Fleet/Flywheel, Shadow-Canary, Safety-PLC Commissioning, SSE/Fleet API, Black-Box Flight Recorder, Plugin SDK Leaderboard, Dual-TCP VLA+HIL, Shift Orchestrator).
- `artifacts/leaderboard.json` — Non-compensatory third-party policy leaderboard (`examples/custom_policy_plugin.py`).
- `artifacts/conformity_dossier.json` — Signed offline-verifiable Regulatory Conformity Dossier (ISO 10218-2, IEC 61508 advisory, NIST AI RMF, EU AI Act).
- `artifacts/flight_recorder_blackbox.tar.gz` — Tamper-evident aviation-grade Black-Box archive bundling all evidence + SHA-256 manifest.
- `artifacts/audit_ledger.jsonl` — Thread-safe, `fsync`ed, hash-chained evidence ledger.
- `site/index.html` — Zero-CDN responsive Executive Cockpit with live SVG charts, 14-mission scorecard & Live Control-Plane / Fleet / SSE Operator Console.

---

## Architecture Documentation

- [Platform Vision & Four-Horizon Roadmap](docs/VISION.md)
- [V2 Technical Specification (Horizons 2–4)](docs/SPEC_V2.md)
- [V3 Technical Specification (Shadow-Canary, Commissioning, SSE/Fleet & Black-Box)](docs/SPEC_V3.md)
- [V4 Technical Specification (Plugin SDK, Dual-TCP VLA+HIL & Shift Ops)](docs/SPEC_V4.md)
- [System Design & Layer Dependency Graph](docs/SYSTEM_DESIGN.md)
- [ADR-001: Non-Compensatory Safety Harness & Fail-Closed Lifecycle](docs/architecture/ADR-001-non-compensatory-harness.md)
- [ADR-002: Physics-Informed Surrogate & Invariant-Set Control Filter](docs/architecture/ADR-002-control-safety-filter.md)
- [ADR-003: Measured Evidence & Explicit Epistemic Claim Boundaries](docs/architecture/ADR-003-evidence-and-claim-boundaries.md)
- [ADR-004: Untrusted VLA / Foundation-Policy Sandbox](docs/architecture/ADR-004-untrusted-vla-sandbox.md)
- [ADR-005: Native Real-Time C99 Hot-Path Core & Parity Fallback](docs/architecture/ADR-005-native-realtime-hotpath.md)
- [ADR-006: Federated Multi-Robot Fleet Governance & Incident Flywheel](docs/architecture/ADR-006-federated-fleet-governance.md)
- [ADR-007: Flight Recorder & Regulatory Conformity Dossier](docs/architecture/ADR-007-flight-recorder-and-conformity-dossier.md)
- [Failure Mode & Effects Analysis (FMEA)](docs/FMEA.md)
- [Requirement Traceability Matrix](docs/REQUIREMENT_TRACEABILITY.md)

---

## Connected Knowledge & Research Spine

Each platform layer is grounded in first-principles research, mathematical proofs, and interactive labs across the companion portfolio:
- **RL & Self-Improving Agents:** [Stanford CS329A Site](https://mehtama1234.github.io/stanford-cs329a-self-improving-ai-agents-concepts-research/) · `rl-first-principles` · `build-a-reasoning-lab-src` · `build-an-llm-lab-src`
- **Systems & Latency Engineering:** `ai-systems-engineering`
- **Optimal Control & Physics-Informed ML:** [Stanford AA203 Site](https://mehtama1234.github.io/stanford-aa203-optimal-learning-control-concepts-research/) · [Physics-Informed ML Site](https://mehtama1234.github.io/physics-informed-machine-learning-concepts-research/)
- **Harness & Robotics Execution:** `harnessresearchsurvey` · `robotics-conferences-2025` · `robot-autonomy-lab` · `physical-ai-lab`

## License

MIT License — see [LICENSE](LICENSE).
