# Repository Layout & Module Ownership

This document maps every top-level directory and core package in `governed-physical-ai-platform`.

## Top-Level Directory Map

```text
governed-physical-ai-platform/
├── .github/
│   ├── actions/gpai-policy-gate/   # Reusable GitHub Action (zero-Python single-binary + PR comments)
│   └── workflows/                  # Platform CI (Linux/macOS/Windows), Release Binaries, GitHub Pages
├── corpus/
│   ├── near_misses/                # Cross-vendor sanitized near-miss regression bundles
│   └── oif_v1_conformance/         # 12-case Go==Python OIF-v1 corpus + RFC-8785 canonical_vectors.json
├── docs/
│   ├── README.md                   # Documentation Hub
│   ├── GETTING_STARTED.md          # 3-command role-based onboarding
│   ├── SDK_GUIDE.md                # Production Python SDK (GPAIClient) guide
│   ├── CLI_REFERENCE.md            # Auto-generated zero-drift CLI reference
│   ├── CI_ACTION_GUIDE.md          # Zero-Python GitHub Action guide
│   ├── REPO_LAYOUT.md              # This file
│   ├── OPEN_INCIDENT_FORMAT_V1.md  # OIF-v1.1 specification
│   ├── REAUDIT_BRIEF_V21.md        # Independent re-audit closure brief
│   ├── architecture/               # 33 Architecture Decision Records (ADR-001..ADR-033)
│   └── specs/                      # Archived historical milestone specifications (v2..v10)
├── examples/                       # Runnable SDK & integration examples (01..06 + custom plugin)
├── native/
│   ├── gpai_oif_verifier/          # Independent Go OIF-v1 verifier, envelope-diff & 1D/2D diff-policy
│   ├── gpai_rt_core/               # Zero-heap C99 real-time safety shield (1D & 2D)
│   └── gpai_rt_rust/               # Zero-heap Rust real-time safety shield (1D & 2D)
├── schemas/                        # JSON Schemas for OIF-v1 manifests and contracts
├── site/                           # Built zero-CDN Mission Control Cockpit & Offline Forensic Inspector
├── src/gpai/                       # Core zero-dependency Python package (PEP 561 typed)
│   ├── __init__.py                 # Curated public SDK exports
│   ├── __main__.py                 # Enables `python3 -m gpai`
│   ├── cli.py                      # Unified production CLI (`gpai`)
│   ├── easy.py                     # 10-line policy shielding & workcell scaffolding
│   ├── sdk/                        # GPAIClient, typed exceptions, plugin contracts, marketplace
│   ├── release/                    # OIF-v1 export/verify, policy-diff, envelope-diff, trace ingest, self-audit
│   ├── systems/                    # 2D Kinematic Bicycle-Model shield/prover, soak, chaos, edge-cert
│   ├── formal/                     # Outward-rounded interval-arithmetic formal reachability prover
│   ├── control/                    # Physics-informed surrogate & safe MPC/reachability filters
│   ├── harness/                    # Non-compensatory ActionGateway, AuditLedger, PromotionGate, KillSwitch
│   ├── backends/                   # Headless physics twin & threaded Modbus TCP HIL server/client
│   ├── qualification/              # Qualification runner, Cockpit generator & Browser Forensic Inspector
│   ├── attestation/                # Ed25519 measured-boot quotes & PCR verification
│   ├── sim/                        # 123D Self-Play RL bridge, multi-industry plants, 3D URDF
│   ├── policy/                     # Reference LQR, offline RL & latency profiler
│   ├── fleet/                      # Multi-workcell shift orchestrator & shadow-canary
│   ├── mesh/                       # Zero-trust multi-site federation hub
│   ├── robotics/                   # ROS 2 bridge contracts & ISO/TS 15066 manipulator CBF
│   ├── redteam/                    # Evolutionary adversarial red-team & self-improvement loop
│   └── server/                     # Live HTTP control-plane, SSE stream & Prometheus metrics
└── tests/                          # 580+ unit, property, conformance, cross-language, and E2E tests
```

## Non-Negotiable Architectural Boundaries

1. **Zero required third-party Python runtime dependencies** (`dependencies = []` in [`pyproject.toml`](../pyproject.toml)).
2. **Zero external CDN tags** in `site/index.html` and `site/inspector.html` (100% air-gapped offline operation).
3. **Bit-exact cross-language parity**: 0-ULP agreement across Python, C99, Rust, and Go for safety shields and RFC-8785 OIF-v1 canonicalization.
4. **Fail-closed claim boundary**: `physical_execution_authorized` is always `false` in all software outputs.
