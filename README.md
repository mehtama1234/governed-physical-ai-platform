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
PYTHONPATH=src python3 -m gpai.cli benchmark   # 41-mission full-stack industrial benchmarks (A–AO)
PYTHONPATH=src python3 -m gpai.cli diff-policy # Read-only incident bundle & offline policy-diff verifier
PYTHONPATH=src python3 -m gpai.cli envelope-diff # Machine-checkable Operating Envelope claim invalidation
PYTHONPATH=src python3 -m gpai.cli regression-suite # Cross-vendor Near-Miss Regression Exchange CI suite
PYTHONPATH=src python3 -m gpai.cli ingest trace.csv -o bundle.tar.gz # Convert CSV / NDJSON / ROS 2 bag JSON -> OIF-v1
PYTHONPATH=src python3 -m gpai.cli plants-bench # Multi-industry nonlinear plant suite (CSTR Reactor, Grid Battery, Quadrotor)
PYTHONPATH=src python3 -m gpai.cli self-audit  # 8-point automated adversarial self-audit (incl. Go==Python OIF-v1)
./native/gpai_oif_verifier/gpai-oif-verify corpus/oif_v1_conformance/01_valid_unsigned.tar.gz # Independent Go OIF-v1 verifier
PYTHONPATH=src python3 -m gpai.cli formal      # Directed-rounding interval-arithmetic formal reachability proof
PYTHONPATH=src python3 -m gpai.cli nversion    # 100k-case 3-way differential fuzz (Python == C99 == Rust)
PYTHONPATH=src python3 -m gpai.cli attest      # Public-key Ed25519 measured-boot PCR attestation
PYTHONPATH=src python3 -m gpai.cli redteam     # Evolutionary adversarial red-team & regression synthesis
PYTHONPATH=src python3 -m gpai.cli evolve      # Closed-loop non-compensatory self-improvement cycle
PYTHONPATH=src python3 -m gpai.cli leaderboard # Non-compensatory third-party PolicyPlugin leaderboard
PYTHONPATH=src python3 -m gpai.cli shift       # Multi-workcell governed shift & signed handover report
PYTHONPATH=src python3 -m gpai.cli dossier --verify  # Signed Regulatory Conformity Dossier (ISO/IEC/NIST/EU AI Act)
PYTHONPATH=src python3 -m gpai.cli blackbox --verify # Tamper-evident Flight-Recorder Black-Box .tar.gz archive
PYTHONPATH=src python3 -m gpai.cli doctor      # Pre-flight systems diagnostics (15 facades, 3-way parity, evidence)
PYTHONPATH=src python3 -m gpai.cli serve --port 8080 # Live HTTP Control-Plane, SSE Stream, Fleet API & Prometheus
```

Artifacts produced:
- `artifacts/release_readiness.json` — Live measured latency/jitter, fault-matrix verdict, offline RL selection, and SHA-256 ledger root.
- `artifacts/benchmarks.json` — Signed 41-mission industrial benchmark evidence (`A–AO`).
- `artifacts/formal_certificate.json` — Signed outward-rounded interval-arithmetic existential invariance certificate (`0` escape cells on wholly admitted cells, with explicit uncovered boundary count and witness digest).
- `artifacts/evolution_report.json` — Signed closed-loop self-improvement promotion & quarantine report.
- `artifacts/leaderboard.json` — Non-compensatory third-party policy leaderboard (`examples/custom_policy_plugin.py`).
- `artifacts/conformity_dossier.json` — Signed offline-verifiable Regulatory Conformity Dossier (ISO 10218-2, IEC 61508 advisory, NIST AI RMF, EU AI Act).
- `artifacts/flight_recorder_blackbox.tar.gz` — Tamper-evident Flight-Recorder Black-Box archive bundling all evidence + SHA-256 manifest.
- `artifacts/audit_ledger.jsonl` — Thread-safe, `fsync`ed, hash-chained evidence ledger.
- `site/index.html` — Zero-CDN responsive Mission Control Cockpit with live SVG charts, 60 FPS Interactive Canvas Digital Twin, 41-mission scorecard, live WebCrypto SHA-256 release verifier, Conformity Dossier & Control-Plane Console.

---

## Architecture Documentation

- [**Getting Started — Pick Your Role (3-Command Onboarding)**](docs/GETTING_STARTED.md)
- [Live Mission Control Cockpit (GitHub Pages)](https://mehtama1234.github.io/governed-physical-ai-platform/)
- [Product & Platform Vision: `v4.0 → v10.0` Long-Term Roadmap](docs/ROADMAP_V5_V10.md)
- [v10.0.0 Technical Specification (Certified Skill Marketplace, Global Immunity Flywheel & Autonomous L0→L4 Commissioning)](docs/SPEC_V10_0.md)
- [v9.0.0 Technical Specification (Automated GSN Safety Case, Live Airworthiness Auto-Revocation & Regulator Audit Portal)](docs/SPEC_V9_0.md)
- [v8.0.0 Technical Specification (100-Agent Multi-Embodiment Fleet, Shadow-Canary & Multi-Site Zero-Trust Mesh)](docs/SPEC_V8_0.md)
- [v7.0.0 Technical Specification (1 kHz Hard-RT Edge, PROFIsafe Fieldbus & Hardware TPM 2.0)](docs/SPEC_V7_0.md)
- [v6.0.0 Technical Specification (Action-Chunk Horizon Shield, VLA Prompt/OOD Firewall & World-Model Monitor)](docs/SPEC_V6_0.md)
- [v5.0.0 Technical Specification (3D URDF Physics, OpenUSD, Live ROS 2 Bridge & Docker Live Sandbox)](docs/SPEC_V5_0.md)
- [Platform Vision & Four-Horizon Roadmap](docs/VISION.md)
- [v4.0.0 Technical Specification (Ed25519 Attestation, ISO/TS 15066 6-DOF CBF, Red-Team & Self-Improvement)](docs/SPEC_V4_0.md)
- [v3.0.0 Technical Specification (Rust N-Version, Formal Prover, Zero-Trust OT Mesh & Canvas Twin)](docs/SPEC_V3_0.md)
- [V2 Technical Specification (Horizons 2–4)](docs/SPEC_V2.md)
- [V3 Technical Specification (Shadow-Canary, Commissioning, SSE/Fleet & Black-Box)](docs/SPEC_V3.md)
- [V4 Technical Specification (Plugin SDK, Dual-TCP VLA+HIL & Shift Ops)](docs/SPEC_V4.md)
- [System Design & Layer Dependency Graph](docs/SYSTEM_DESIGN.md)
- [ADR-001](docs/architecture/ADR-001-non-compensatory-harness.md) · [ADR-002](docs/architecture/ADR-002-control-safety-filter.md) · [ADR-003](docs/architecture/ADR-003-evidence-and-claim-boundaries.md) · [ADR-004](docs/architecture/ADR-004-untrusted-vla-sandbox.md) · [ADR-005](docs/architecture/ADR-005-native-realtime-hotpath.md) · [ADR-006](docs/architecture/ADR-006-federated-fleet-governance.md) · [ADR-007](docs/architecture/ADR-007-flight-recorder-and-conformity-dossier.md) · [ADR-008](docs/architecture/ADR-008-n-version-rust-c99-redundancy.md) · [ADR-009](docs/architecture/ADR-009-interval-formal-verification.md) · [ADR-010](docs/architecture/ADR-010-zero-trust-ot-mesh-partition-safety.md) · [ADR-011](docs/architecture/ADR-011-interactive-canvas-digital-twin.md) · [ADR-012](docs/architecture/ADR-012-ed25519-measured-boot-attestation.md) · [ADR-013](docs/architecture/ADR-013-iso-15066-manipulator-cbf.md) · [ADR-014](docs/architecture/ADR-014-evolutionary-redteam-engine.md) · [ADR-015](docs/architecture/ADR-015-closed-loop-self-improvement.md) · [ADR-016](docs/architecture/ADR-016-3d-urdf-physics-and-openusd.md) · [ADR-017](docs/architecture/ADR-017-live-ros2-bridge-runtime.md) · [ADR-018](docs/architecture/ADR-018-one-command-live-sandbox.md) · [ADR-019](docs/architecture/ADR-019-action-chunk-horizon-shield.md) · [ADR-020](docs/architecture/ADR-020-vla-prompt-perception-firewall.md) · [ADR-021](docs/architecture/ADR-021-world-model-divergence-monitor.md) · [ADR-022](docs/architecture/ADR-022-hard-rt-1khz-wcet-and-zero-heap.md) · [ADR-023](docs/architecture/ADR-023-profisafe-safety-fieldbus.md) · [ADR-024](docs/architecture/ADR-024-tpm2-pcr-nonce-quote.md) · [ADR-025](docs/architecture/ADR-025-multi-embodiment-100-agent-coordinator.md) · [ADR-026](docs/architecture/ADR-026-fleet-shadow-canary-rollout.md) · [ADR-027](docs/architecture/ADR-027-multi-site-federated-mesh.md) · [ADR-028](docs/architecture/ADR-028-automated-gsn-safety-case.md) · [ADR-029](docs/architecture/ADR-029-live-airworthiness-auto-revocation.md) · [ADR-030](docs/architecture/ADR-030-regulator-insurer-audit-portal.md) · [ADR-031](docs/architecture/ADR-031-certified-skill-marketplace.md) · [ADR-032](docs/architecture/ADR-032-global-federated-immunity-flywheel.md) · [ADR-033](docs/architecture/ADR-033-autonomous-l0-l4-commissioning.md)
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
