# Governed Physical AI & Autonomy Platform (`gpai`)

**Production Python SDK, 100% Zero-Python Single-Binary Go CI Gate, and Open Incident Format (OIF-v1) verification platform for robotics and physical AI.**

[![Version](https://img.shields.io/badge/release-v22.0.0-blue)](https://github.com/mehtama1234/governed-physical-ai-platform/releases/tag/v22.0.0)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue)](pyproject.toml)
[![Runtime Deps](https://img.shields.io/badge/runtime%20deps-0-brightgreen)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

> **Explicit Safety Claim Boundary:** All qualification runs, offline policy diffs, formal reachability certificates, and HIL bench runs verify software contracts, deterministic physics-twin dynamics, and tamper-evident offline replay. `physical_execution_authorized` remains `false` by design — GPAI complements, and never replaces, a certified hardware Safety PLC.

- **Live Mission Control Cockpit:** [mehtama1234.github.io/governed-physical-ai-platform/](https://mehtama1234.github.io/governed-physical-ai-platform/)
- **Offline Browser Forensic Inspector:** [mehtama1234.github.io/governed-physical-ai-platform/inspector.html](https://mehtama1234.github.io/governed-physical-ai-platform/inspector.html)
- **Live External Pilot Demo (7/7 Green CI):** [mehtama1234/gpai-external-pilot-demo](https://github.com/mehtama1234/gpai-external-pilot-demo)
- **Full Documentation Hub:** [docs/README.md](docs/README.md)

---

## 30-Second Quickstart

### 1. Drop-In Zero-Python GitHub Actions PR Gate (8 seconds, no Python, no Go)

```yaml
- uses: mehtama1234/governed-physical-ai-platform/.github/actions/gpai-policy-gate@v22.0.0
  with:
    use-prebuilt-binary: "true"
    zero-python: "true"
    comment-on-pr: "true"
    release-tag: "v22.0.0"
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
gpai --version                                     # gpai 22.0.0
gpai version --json                                # Version + C99/Rust/Go native status
gpai doctor --format summary                       # 8/8 pre-flight systems diagnostics
gpai self-audit --format summary                   # 8/8 adversarial audit + 12/12 Go==Python OIF parity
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
| **Open Incident Format (OIF-v1.1)** | RFC-8785 JCS UTF-8 canonicalization, SHA-256 manifest, Ed25519 trust roots, 12-case Go==Python conformance corpus + canonical byte vectors | [`docs/OPEN_INCIDENT_FORMAT_V1.md`](docs/OPEN_INCIDENT_FORMAT_V1.md), [`corpus/oif_v1_conformance/`](corpus/oif_v1_conformance/) |
| **100% Zero-Python Single-Binary CI Gate** | Prebuilt `linux/darwin/windows` Go binary (`gpai-oif-verify`) runs OIF-v1 verify + 1D/2D `diff-policy` + `envelope-diff` with zero Python/Go installs | [`native/gpai_oif_verifier/`](native/gpai_oif_verifier/), [`.github/actions/gpai-policy-gate/action.yml`](.github/actions/gpai-policy-gate/action.yml) |
| **3-Way Bit-Exact N-Version Shields (1D & 2D)** | Zero-heap C99, Rust, and Python safety filters with 0-ULP polynomial trig and 0/2,000 2D & 0/100,000 1D disagreements | [`native/gpai_rt_core/`](native/gpai_rt_core/), [`native/gpai_rt_rust/`](native/gpai_rt_rust/), [`src/gpai/systems/bicycle_2d.py`](src/gpai/systems/bicycle_2d.py) |
| **Formal Interval-Arithmetic Reachability** | Outward-rounded interval invariance certificates for 1D & 2D kinematics | [`src/gpai/formal/`](src/gpai/formal/), [`src/gpai/systems/bicycle_2d.py`](src/gpai/systems/bicycle_2d.py) |
| **Telemetry Ingestors** | Native converters for CSV, NDJSON, LeRobot episodes, 123D Self-Play scenes, and ROS 2 Twist traces with persisted `field_provenance` | [`src/gpai/release/trace_ingest.py`](src/gpai/release/trace_ingest.py), [`src/gpai/sim/self_play_bridge.py`](src/gpai/sim/self_play_bridge.py) |
| **Zero-CDN Cockpit & Browser Inspector** | Offline Mission Control Cockpit (`site/index.html`) + WebCrypto Ed25519 Forensic Inspector (`site/inspector.html`) | [`src/gpai/qualification/`](src/gpai/qualification/) |
| **Independent Re-Audit Readiness** | 580+ automated tests, 8/8 adversarial self-audit, 0 PII/secret leaks, CycloneDX 1.5 SBOM, and `v15.0.1 → v21+` closure brief | [`docs/REAUDIT_BRIEF_V21.md`](docs/REAUDIT_BRIEF_V21.md) |

---

## 5-Layer Architecture

```text
  [1] POLICY & LEARNING ENGINE       (src/gpai/policy/, src/gpai/sim/)
      Reference LQR + Candidate Policies + Offline RL + 123D Self-Play Bridge
                                         │
                                         ▼
  [2] PHYSICS & CONTROL LAYER        (src/gpai/control/, src/gpai/formal/, native/)
      Physics-Informed Surrogate + 1D/2D N-Version Shields (Py==C99==Rust==Go) + Interval Prover
                                         │
                                         ▼
  [3] NON-COMPENSATORY HARNESS       (src/gpai/harness/, src/gpai/release/)
      Fail-Closed ActionGateway + OIF-v1 Policy-Diff + Operating Envelope Diff + AuditLedger
                                         │
                                         ▼
  [4] SWAPPABLE EXECUTION BACKENDS   (src/gpai/backends/, src/gpai/robotics/)
      Headless PhysicsTwinBackend + Modbus TCP HIL Bench + ROS 2 / LeRobot / 123D Ingestors
                                         │
                                         ▼
  [5] MEASURED QUALIFICATION & UI    (src/gpai/qualification/, site/)
      8-Fault Matrix + Zero-CDN Mission Control Cockpit + WebCrypto Offline OIF-v1 Inspector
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
