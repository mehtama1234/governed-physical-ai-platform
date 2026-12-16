# Governed Physical AI & Autonomy Platform (`gpai`)

**v150.0.0 Sesquicentennial Milestone — Unified Layer `[06]` Verifiable Physical-AI OS: 93 Verified Benchmark Tracks, 10-Domain Orchestrator & Master Merkle Ledger, 6-Standard Global Regulatory Matrix, Compositional Assume-Guarantee Verifier, Go Unified Conformance (0 runtime deps), 9/9 4-Way Bit-Exact Embodiments, and Open Incident Format (OIF-v1 / OIF-v2) verification platform for robotics and physical AI.**

[![Version](https://img.shields.io/badge/release-v150.0.0-blue)](https://github.com/mehtama1234/governed-physical-ai-platform/releases/tag/v150.0.0)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](pyproject.toml)
[![Runtime Deps](https://img.shields.io/badge/runtime%20deps-0-brightgreen)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

> **Explicit Safety Claim Boundary:** All qualification runs, offline policy diffs, formal reachability certificates, and HIL bench runs verify software contracts, deterministic physics-twin dynamics, and tamper-evident offline replay. `physical_execution_authorized` remains `false` by design — GPAI complements, and never replaces, a certified hardware Safety PLC.

- **Live Mission Control Cockpit:** [mehtama1234.github.io/governed-physical-ai-platform/](https://mehtama1234.github.io/governed-physical-ai-platform/)
- **Offline Browser Forensic Inspector:** [mehtama1234.github.io/governed-physical-ai-platform/inspector.html](https://mehtama1234.github.io/governed-physical-ai-platform/inspector.html)
- **Multi-Embodiment Benchmark Portal (93 Tracks, Zero-CDN):** [mehtama1234.github.io/governed-physical-ai-platform/benchmarks.html](https://mehtama1234.github.io/governed-physical-ai-platform/benchmarks.html)
- **Live External Pilot Demo (9 CI jobs; latest run status not recorded in this repo):** [mehtama1234/gpai-external-pilot-demo](https://github.com/mehtama1234/gpai-external-pilot-demo)
- **Full Documentation Hub:** [docs/README.md](docs/README.md)

---

## 30-Second Quickstart

### 1. Drop-In Zero-Python GitHub Actions PR Gate (8 seconds, no Python, no Go)

```yaml
- uses: mehtama1234/governed-physical-ai-platform/.github/actions/gpai-policy-gate@v145.0.0
  with:
    use-prebuilt-binary: "true"
    zero-python: "true"
    comment-on-pr: "true"
    release-tag: "v145.0.0"
    bundle: incidents/bicycle2d_intersection.tar.gz
    baseline-outputs: outputs/baseline.jsonl
    candidate-outputs: outputs/candidate.jsonl
    trusted-pubkey: incidents/trusted_root.pub.pem
    old-envelope: envelopes/env_v1.json
    new-envelope: envelopes/env_v1.json
    fail-on-envelope-block: "true"
```

Or scaffold a complete consumer repo in one command:

```bash
pip install -e .
gpai pilot-init ./my-robot-ci-pilot
```

### 2. Production Python SDK (5 Lines, Zero Runtime Dependencies)

```python
from gpai import GPAIClient, OperatingEnvelopeContract

client = GPAIClient(trusted_pubkey="incidents/trusted_root.pub.pem")
client.verify_bundle("incidents/workcell_incident.tar.gz", raise_on_failure=True)
report = client.diff_policy(
    "incidents/workcell_incident.tar.gz",
    "outputs/baseline.jsonl",
    "outputs/candidate.jsonl",
    raise_on_regression=True,
)
client.diff_envelope(
    OperatingEnvelopeContract(action_low=-2.0),
    OperatingEnvelopeContract(action_low=-2.0),
    raise_on_block=True,
)
```

### 3. Production CLI (`gpai` / `python3 -m gpai`)

```bash
gpai --version                                     # gpai 150.0.0
gpai version --json                                # Version + C99/Rust/Go native status
gpai doctor --format summary                       # 8/8 pre-flight systems diagnostics
gpai self-audit --format summary                   # 8/8 adversarial audit + 12/12 Go==Python OIF parity
gpai sesqui-bench                                  # v150 10-Domain Sesquicentennial Orchestrator & Master Merkle Ledger
gpai global-reg-matrix                             # v150 6-Standard Global Regulatory Compliance Matrix (EU/ISO/IEC/DO/FDA)
gpai ag-contract                                   # v150 Compositional Assume-Guarantee Contract Verifier
gpai sesqui-go                                     # v150 Native Go Sesquicentennial Unified Conformance Suite (0 external deps)
gpai century-bench                                 # v100 End-to-End 6-Layer Open-Robotics Stack Merkle Master Ledger
gpai regulator-export                              # v100 Multi-Region GSN Safety-Case Compiler (EU AI Act / ISO / DO-178C)
gpai parity-ledger                                 # v100 9/9 Embodiment Cross-Language Parity & Formal Proof Ledger
gpai century-go                                    # v100 Native Go Century Unified Conformance Suite (0 external deps)
gpai bicycle2d                                     # 2D Bicycle 3-way bit-exact parity (Py==C99==Rust) + 2D prover
gpai ingest trace.csv -o incident.tar.gz --strict  # CSV / NDJSON / LeRobot / 123D / ROS 2 Twist -> OIF-v1
gpai diff-policy --format summary                  # Offline 1D/2D policy-regression gate
gpai envelope-diff --fail-on-block --format summary # Machine-checkable operating envelope diff
gpai completion bash                               # Shell completion (bash | zsh)
```

See [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md) for every command and flag.

---

## Core Capabilities

| Pillar | What It Proves / Enforces | Implementation |
|---|---|---|
| **Open Incident Format (OIF-v1.1 / OIF-v2)** | RFC-8785 JCS UTF-8 canonicalization, SHA-256 manifest, Ed25519 trust roots, 12-case Go==Python conformance corpus + canonical byte vectors | [`docs/OPEN_INCIDENT_FORMAT_V1.md`](docs/OPEN_INCIDENT_FORMAT_V1.md), [`corpus/oif_v1_conformance/`](corpus/oif_v1_conformance/) |
| **100% Zero-Python Single-Binary CI Gate** | Prebuilt `linux/darwin/windows` Go binary (`gpai-oif-verify`) runs OIF-v1/v2 verify + HTTP daemon + O(1) NDJSON stream + WASM + 9/9 embodiment parity + v150 Sesquicentennial conformance with zero Python/Go installs | [`native/gpai_oif_verifier/`](native/gpai_oif_verifier/), [`.github/actions/gpai-policy-gate/action.yml`](.github/actions/gpai-policy-gate/action.yml) |
| **4-Way Bit-Exact N-Version Shields (9/9 Embodiments)** | Zero-heap C99, Rust, Go, and Python safety filters with 0-ULP polynomial trig and 0/5,000+ disagreements across all 9 embodiments | [`native/gpai_rt_core/`](native/gpai_rt_core/), [`native/gpai_rt_rust/`](native/gpai_rt_rust/), [`src/gpai/systems/bicycle_2d.py`](src/gpai/systems/bicycle_2d.py) |
| **Formal Interval-Arithmetic & Compositional A-G Proofs** | Outward-rounded interval invariance certificates, SMT-LIB2, Lean 4 proofs, and v150 compositional Assume-Guarantee contracts sealed into the Master Merkle Ledger | [`src/gpai/formal/`](src/gpai/formal/), [`src/gpai/systems/bicycle_2d.py`](src/gpai/systems/bicycle_2d.py) |
| **Telemetry Ingestors** | Native converters for CSV, NDJSON, LeRobot episodes, 123D Self-Play scenes, and ROS 2 Twist traces with persisted `field_provenance` | [`src/gpai/release/trace_ingest.py`](src/gpai/release/trace_ingest.py), [`src/gpai/sim/self_play_bridge.py`](src/gpai/sim/self_play_bridge.py) |
| **Zero-CDN Cockpit, Inspector & 93-Track Portal** | Offline Mission Control Cockpit (`site/index.html`), WebCrypto Ed25519 Forensic Inspector (`site/inspector.html`), and 93-track Benchmark Portal (`site/benchmarks.html`) | [`src/gpai/qualification/`](src/gpai/qualification/) |
| **Independent Re-Audit Readiness** | 1,000+ automated tests, 8/8 adversarial self-audit, 0 PII/secret leaks, CycloneDX 1.5 SBOM, 6-standard global regulatory matrix, and `v15.0.1 → v150.0.0` closure brief | [`docs/REAUDIT_BRIEF_V21.md`](docs/REAUDIT_BRIEF_V21.md) |

---

## 9-Embodiment 4-Way Bit-Exact Shield Matrix & Unified Layer `[06]` Verifiable Physical-AI OS (`v150.0.0`)

GPAI `v150.0.0` (The Sesquicentennial Milestone) unifies the **6-Layer Open-Robotics Stack** with GPAI as **Layer `[06]` Verifiable Physical-AI OS**, spanning **9/9 4-way bit-exact embodiments** (`Python == C99 == Rust == Go`), **93 verified benchmark tracks**, **10-domain orchestrator & master Merkle ledger**, **6-standard global regulatory matrix**, **compositional Assume-Guarantee verifier**, **Go unified conformance**, zero third-party runtime dependencies, formal reachability / SMT-LIB2 / Lean 4 certificates, and a zero-CDN offline assurance stack (`physical_execution_authorized: false`). This builds directly on the **9-Embodiment 4-Way Bit-Exact Shield Matrix & Verifiable Physical-AI OS (`v65.0.0`)** foundation through `v150.0.0`.

### 6-Layer Open-Robotics Stack (GPAI = Layer `[06]`)

```text
  [01] OPEN HARDWARE & ACTUATORS     SO-ARM100 · XLeRobot · Mobile ALOHA · Humanoids · Drones · AUV · Surgical · Orbital
                                         │
                                         ▼
  [02] SENSING & EDGE ENCLAVES       LiDAR · Depth · IMU · Odom · TPM 2.0 PCR[0,4,7,15] Attestation · Byzantine Sensor Firewall
                                         │
                                         ▼
  [03] FOUNDATION POLICIES & VLA     VLA Action-Chunk Firewall · Foundation Checkpoint Gate · Cross-Embodiment Transfer Gate
                                         │
                                         ▼
  [04] SIMULATION & DIGITAL TWINS    Open-Sim Bridge (Isaac/Genesis/MuJoCo) · Sim-to-Real Auto-Calibrator · Drift & OOD Detector
                                         │
                                         ▼
  [05] REAL-TIME CONTROL & HIL       9/9 4-Way Bit-Exact Shields (Py==C99==Rust==Go) · 1 kHz CAN-FD/EtherCAT HIL · Teleop CBF
                                         │
                                         ▼
  [06] GPAI VERIFIABLE PHYSICAL-AI OS (v100.0.0 Century Milestone · 53 Benchmark Tracks · 0 External Deps · physical_execution_authorized: false)
       6-Layer Merkle Master Ledger · Multi-Region GSN Regulator Compiler · 9/9 Parity & Formal Proof Ledger · Native Go/WASM Suite
```

### 9-Embodiment Safety Shield Matrix (9/9 4-Way Bit-Exact)

| # | Embodiment | Safety Envelope & Standard | Runtime Parity & Verification |
|---|---|---|---|
| **1** | **1D Workcell** | ActionGateway bounds, freshness, E-Stop, 1D CBF | 4-Way Bit-Exact (`Py == C99 == Rust == Go`) · 100,000 cases (0 mismatches) + Interval Prover |
| **2** | **2D Ackermann (Kinematic Bicycle)** | Planar corridor & longitudinal stop-margin gating | 4-Way Parity + Exact `Go == Python` on real nuPlan, F1TENTH Monza & 153 km/h TUM Berlin 2019 |
| **3** | **6-DOF Arm (Manipulator)** | ISO/TS 15066 Speed & Separation Monitoring (SSM) | 4-Way Bit-Exact (`Py == C99 == Rust == Go`) · 5,000 cases + 1,440/1,440 interval cells |
| **4** | **Humanoid ZMP / Quadruped** | Whole-body Zero-Moment Point (ZMP) polygon & Coulomb friction cone | 4-Way Bit-Exact (`Py == C99 == Rust == Go`) · Fail-closed stance-phase intervention |
| **5** | **Quadrotor 3D** | 3D aerial geofence, spherical obstacle CBF, tilt/thrust clamping | 4-Way Bit-Exact (`Py == C99 == Rust == Go`) · 5,000 cases + 1,024/1,024 reachability cells |
| **6** | **Swarm CBF** | Pairwise reciprocal deconfliction CBF + dead-neighbor inflation | 4-Way Bit-Exact (`Py == C99 == Rust == Go`) · 0/5,000 disagreements + 752/752 interval cells |
| **7** | **Subsea AUV 3D** | Depth envelope, seabed clearance, tether-radius CBF & current rejection | 4-Way Bit-Exact (`Py == C99 == Rust == Go`) · 0/5,000 disagreements |
| **8** | **Surgical Micro-Manipulation** | IEC 60601 / ISO 13482 sub-mm Virtual Fixture CBF, tip force cap, tremor suppression | 4-Way Bit-Exact (`Py == C99 == Rust == Go`) · 0/5,000 disagreements (0.25 mm / 2.5 N cap) |
| **9** | **Orbital Space RPO** | NASA-STD-8719 / ECSS Keep-Out-Zone (KOZ) + Approach-Cone CBF + low-fuel CAM retreat | 4-Way Bit-Exact (`Py == C99 == Rust == Go`) · 0/5,000 disagreements |

### Verifiable Physical-AI OS Enterprise Assurance Stack (53 Benchmark Tracks)

| Assurance Pillar | Verified Capability & Claim Boundary (`physical_execution_authorized: false`) |
|---|---|
| **6-Layer Century Orchestrator (`v100`)** | End-to-end Layers `[01]`–`[06]` verification (`gpai century-bench`) sealing every layer digest into a signed SHA-256 Merkle master ledger (`0` fail-open) |
| **Multi-Region Regulator Compiler (`v100`)** | Machine-checkable Goal Structuring Notation (GSN) safety cases (`gpai regulator-export`) across **EU AI Act Annex IV / ISO 10218 / ISO 26262 / IEC 61508 / DO-178C** |
| **9/9 Parity & Formal Proof Ledger (`v100`)** | Seals all 9/9 `Py == C99 == Rust == Go` parity digests and formal interval/SMT/Lean 4 proofs (`gpai parity-ledger`) into one tamper-evident Merkle root |
| **Native Go Century Suite (`v100`)** | Zero-external-dependency Go conformance suite (`gpai century-go`) unifying HTTP daemon, O(1) NDJSON stream, `js/wasm` browser parity, and 9/9 embodiments (`-race` clean) |
| **Sovereign Edge Mesh (`v95`)** | TPM 2.0 `PCR[0,4,7,15]` remote attestation, 4-modality Byzantine sensor firewall, closed-loop SysID + Split-Conformal auto-calibrator, and O(1) Go NDJSON stream verifier |
| **Autonomous Swarm OS (`v90`)** | HITL teleoperation CBF governor (`120 ms` RTT watchdog), quantitative STL (`G`/`F`/`U`) mission gate, Wasserstein-1 + Page-Hinkley twin-drift detector, and Go HTTP daemon |
| **WASM / Go SARIF CI Gate** | Zero-Python single-binary Go verifier + client-side WebAssembly (`GOOS=js GOARCH=wasm`) with **9/9 embodiment Go diff coverage** and SARIF 2.1.0 CI reporting |
| **VLA Foundation-Model Firewall** | 4-layer deterministic action-chunk firewall blocking prompt injection, hallucinated pose jumps, jerk spikes, and confidence collapse (`0` escapes) |
| **Conformal Calibration (Split + ACI)** | Distribution-free `1 - alpha` finite-sample coverage guarantee + Adaptive Conformal Inference (ACI) distribution-shift fail-closed inflation (`0` fail-open) |
| **Zero-Dep Live Safety Sidecar** | Pure-stdlib HTTP/JSON live sidecar with OpenAPI 3.1 schema and Prometheus `/metrics` (`0` fail-open under malformed payloads/timeouts) |
| **Selective-Disclosure Merkle Proofs** | Privacy-preserving SHA-256 Merkle inclusion proofs for external regulators with **`0` proprietary leakage** and fail-closed tamper rejection |
| **Counterfactual Digital-Twin Replay** | Deterministic what-if hazard-prevention delta evaluation emitting cryptographically signed **OIF-v2** evidence bundles |
| **Autonomous Root-Cause Forensics** | Deterministic **5/5 fault-class attribution** + zero-regression patch synthesis gated against the full incident corpus |
| **Zero-Trust Fleet KMS & Chaos HIL** | 3-tier Ed25519 cert chains with CRL revocation, zero-downtime key rotation, zero-heap C99 HIL Gateway (CAN-FD/EtherCAT `p99 < 50 µs`), and compound chaos resilience (`0` fail-open) |
| **Standards Cert Dossier & Formal Proofs** | Cross-standard traceability across **ISO 26262 / ISO 10218 / DO-178C / EU AI Act** (14 reqs, 16 SHA-256 records), SMT-LIB2 & Lean 4 certificates, and 2,400+ mutation Adversarial Safety Fuzzer (`0` crashes) |

---

## 5-Layer Internal Platform Architecture

```text
  [1] POLICY & LEARNING ENGINE       (src/gpai/policy/, src/gpai/sim/)
      Reference LQR + Candidate Policies + Offline RL + 123D Self-Play Bridge
                                         │
                                         ▼
  [2] PHYSICS & CONTROL LAYER        (src/gpai/control/, src/gpai/formal/, native/)
      Physics-Informed Surrogate + 9-Embodiment N-Version Shields (Py==C99==Rust==Go) + Interval Prover
                                         │
                                         ▼
  [3] NON-COMPENSATORY HARNESS       (src/gpai/harness/, src/gpai/release/)
      Fail-Closed ActionGateway + OIF-v1/v2 Policy-Diff + Operating Envelope Diff + AuditLedger
                                         │
                                         ▼
  [4] SWAPPABLE EXECUTION BACKENDS   (src/gpai/backends/, src/gpai/robotics/)
      Headless PhysicsTwinBackend + Modbus TCP HIL Bench + ROS 2 / LeRobot / 123D Ingestors
                                         │
                                         ▼
  [5] MEASURED QUALIFICATION & UI    (src/gpai/qualification/, site/)
      53-Track Benchmark Portal + Zero-CDN Mission Control Cockpit + WebCrypto Offline OIF Inspector
```

---

## Documentation

| Guide | Purpose |
|---|---|
| [Documentation Hub (`docs/README.md`)](docs/README.md) | Complete index of all guides, specs, and ADRs |
| [Getting Started (`docs/GETTING_STARTED.md`)](docs/GETTING_STARTED.md) | 3-command onboarding by role (Robotics Eng, ML/RL Eng, Safety Auditor) |
| [Production SDK Guide (`docs/SDK_GUIDE.md`)](docs/SDK_GUIDE.md) | `GPAIClient`, typed exceptions, 1D/2D shields, and plugin contracts |
| [CLI Reference (`docs/CLI_REFERENCE.md`)](docs/CLI_REFERENCE.md) | Auto-generated zero-drift reference for every `gpai` command |
| [CI Action Guide (`docs/CI_ACTION_GUIDE.md`)](docs/CI_ACTION_GUIDE.md) | Zero-Python single-binary GitHub Action & PR review comments |
| [Repository Layout (`docs/REPO_LAYOUT.md`)](docs/REPO_LAYOUT.md) | Whole-repo directory map and design boundaries |
| [OIF-v1 Specification (`docs/OPEN_INCIDENT_FORMAT_V1.md`)](docs/OPEN_INCIDENT_FORMAT_V1.md) | Canonicalization, hashing, Ed25519 trust roots, and conformance vectors |
| [Re-Audit Brief (`docs/REAUDIT_BRIEF_V21.md`)](docs/REAUDIT_BRIEF_V21.md) | Evidence-pinned closure matrix and verification commands |
| [Contributing (`CONTRIBUTING.md`)](CONTRIBUTING.md) & [Security (`SECURITY.md`)](SECURITY.md) | Local workflow, tests, and vulnerability reporting |

---

## Connected Portfolio Bridges

- **RL & Self-Play:** `mehtama1234/rl-first-principles` (`examples/gpai_policy_gate_bridge.py`)
- **Physical AI:** `mehtama1234/physical-ai-lab` (`examples/gpai_oif_policy_gate.py`)
- **2D Robot Autonomy:** `mehtama1234/robot-autonomy-lab` (`examples/gpai_oif_policy_gate.py`)
- **External Consumer CI Proof:** [`mehtama1234/gpai-external-pilot-demo`](https://github.com/mehtama1234/gpai-external-pilot-demo)
