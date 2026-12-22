# GPAI CLI Reference

> Auto-generated directly from `gpai.cli.build_parser()` (version `170.0.0`). Regenerate with `gpai docs-gen --output docs/CLI_REFERENCE.md`.

Invoke via `gpai <command> [options]` (after `pip install -e .`) or `python3 -m gpai <command> [options]`.

## Global Flags

- `-V`, `--version` — Print installed GPAI version and exit.
- `-h`, `--help` — Show grouped command overview.

## Core OIF-v1 & CI Gates

| Command | Description | Key Options |
|---|---|---|
| `gpai diff-policy` | Read-only offline 1D/2D policy-diff regression verifier on an OIF-v1 bundle | `--bundle`, `--candidate-mode`, `--baseline-outputs`, `--candidate-outputs`, `--trusted-pubkey`, `--format` |
| `gpai envelope-diff` | Machine-checkable Operating Envelope claim invalidation check | `--scenario`, `--old-envelope`, `--new-envelope`, `--fail-on-block`, `--format` |
| `gpai ingest` | Convert CSV / NDJSON / LeRobot / 123D / ROS 2 Twist / OpenGigaflow telemetry into OIF-v1 | `<input>`, `-o/--output`, `--format`, `--sign-key`, `--actions-out`, `--strict` |
| `gpai regression-suite` | Run Cross-Vendor Near-Miss Regression Exchange suite in CI | `--corpus-dir`, `--candidate-mode` |
| `gpai pilot-init` | Scaffold a zero-Python external consumer repo wired to gpai-policy-gate | `<target_dir>` |
| `gpai wasm-verify` | Build & verify offline Go/WebAssembly Verifier Bundle (js/wasm magic header, SHA-256, HMAC, 9 embodiments) | *(none)* |
| `gpai go-daemon` | Verify Native Go Zero-Dep OIF-v2 HTTP Verification Daemon (-race + js/wasm + 5 endpoints) | *(none)* |
| `gpai go-stream` | Verify Native Go O(1)-Memory Streaming NDJSON Wire-Protocol Verifier (-race + js/wasm) | *(none)* |
| `gpai go-merkle` | Verify Native Go Domain-Separated Selective-Disclosure Merkle Audit Engine (-race + js/wasm) | *(none)* |
| `gpai go-crl` | Verify Native Go Zero-Dep Ed25519 Trust-Root Rotation & CRL Verifier (-race + js/wasm) | *(none)* |
| `gpai go-wire` | Verify Native Go Zero-Dep Compact Binary OIF-v2 Wire Codec (-race + js/wasm + 9 embodiments) | *(none)* |
| `gpai go-timeline` | Verify Native Go Zero-Dep Multi-Robot OIF-v2 Timeline & Hash-Chain Gap Reconstructor (-race + js/wasm) | *(none)* |
| `gpai go-fuzz` | Run Native Go 2,400-Input Property & Fuzz Conformance Suite (-race + js/wasm) | *(none)* |
| `gpai go-quorum` | Verify Native Go Zero-Dep M-of-N Ed25519 Quorum Receipt Verifier (-race + js/wasm) | *(none)* |
| `gpai go-bundle-diff` | Verify Native Go Zero-Dep OIF-v2 Structural Bundle Diff & Tamper Locator (-race + js/wasm) | *(none)* |
| `gpai go-residency` | Verify Native Go Zero-Dep Telemetry PII & Cross-Border Residency Scanner (-race + js/wasm) | *(none)* |
| `gpai go-envelope` | Verify Native Go Zero-Dep OIF-v2 Canonical Policy-Envelope & Rate-Limit Verifier (-race + js/wasm) | *(none)* |
| `gpai go-domains` | Verify Native Go Zero-Dep 4-Domain Critical-Infrastructure Envelope Verifier (-race + js/wasm) | *(none)* |
| `gpai go-world-os` | Verify Native Go Zero-Dep 101-Track World-OS Domain Verifier (-race + js/wasm) | *(none)* |
| `gpai go-federation` | Verify Native Go Zero-Dep Cross-Org Federation & Parametric Claim Verifier (-race + js/wasm) | *(none)* |
| `gpai go-coc-cbf` | Verify Native Go Zero-Dep Sensor-CoC & Pairwise CBF Verifier (-race + js/wasm) | *(none)* |
| `gpai century-go` | Run Native Go Century Unified Conformance Suite (0 external deps, 9/9 embodiments, HTTP + NDJSON + WASM) | *(none)* |
| `gpai sesqui-go` | Verify Native Go Zero-Dep Sesquicentennial Unified Conformance Matrix (-race + js/wasm) | *(none)* |

## 2D, 3D & Sim Bridges

| Command | Description | Key Options |
|---|---|---|
| `gpai bicycle2d` | Run 2D Kinematic Bicycle-Model 3-Way Bit-Exact Parity (Py==C99==Rust) & 2D Formal Prover | `--iterations` |
| `gpai arm6dof` | Run 6-DOF Manipulator 4-Way Bit-Exact Shield Parity (Py==C99==Rust==Go) & 6-DOF Formal Prover | `--iterations` |
| `gpai humanoid-zmp` | Run Humanoid/Quadruped Whole-Body ZMP 4-Way Bit-Exact Shield (Py==C99==Rust==Go) & Prover | `--iterations` |
| `gpai quad3d` | Run Quadrotor 3D Aerial CBF 4-Way Bit-Exact Shield (Py==C99==Rust==Go) & Interval Prover | `--iterations` |
| `gpai swarm-shield` | Run Multi-Robot Swarm Deconfliction 4-Way Bit-Exact Shield (Py==C99==Rust==Go) & Prover | `--iterations` |
| `gpai hetero-swarm` | Run Heterogeneous 4-Robot Open-Robotics Swarm Mission (XLeRobot+SO-ARM100+Humanoid+Quad3D) & signed OIF-v2 | `--steps` |
| `gpai swarm-hil-bus` | Run Real-Time HIL Multi-Robot CAN-FD/EtherCAT Swarm Bus Simulator (CRC-16, STO, CBF, p99 < 50us) | `--cycles` |
| `gpai teleop-governor` | Run Governed Human-in-the-Loop Teleoperation & Shared-Autonomy Governor suite with signed OIF-v2 | *(none)* |
| `gpai hrc-governor` | Run Human-Robot Collaboration ISO/TS 15066 Proxemics & Biomechanical Force Governor suite | *(none)* |
| `gpai thermal-shield` | Run Battery / Thermal Runaway & Power-Envelope Safety Shield suite (dT/dt cutoff + 3-tier derating) | *(none)* |
| `gpai wear-governor` | Run Predictive Actuator Wear, Palmgren-Miner Fatigue & LOTO Maintenance Governor suite | *(none)* |
| `gpai coop-load` | Run Multi-Robot Shared-Payload & Cooperative Load-Balance Safety Shield suite | *(none)* |
| `gpai tactile-grasp` | Run Tactile Slip & Fragile-Object Grasp-Force Safety Shield suite (Coulomb cone + anti-crush) | *(none)* |
| `gpai acoustic-shield` | Run Acoustic & Ultrasonic Noise-Exposure Safety Shield suite (OSHA/NIOSH dBA + hospital quiet-zone) | *(none)* |
| `gpai atex-shield` | Run Hazardous-Atmosphere & ATEX/IECEx Intrinsically-Safe Energy Governor suite (Zone 0/1/2 + T1..T6) | *(none)* |
| `gpai agri-shield` | Run ISO 18497 / ASABE Autonomous Agriculture & Forestry Safety Shield suite | *(none)* |
| `gpai grid-hv-shield` | Run NFPA 70E / IEEE 516 Autonomous Energy-Grid & High-Voltage Substation Shield suite | *(none)* |
| `gpai mining-shield` | Run ISO 17757 / MSHA Autonomous Mining & Excavation Safety Shield suite | *(none)* |
| `gpai maritime-shield` | Run COLREGs & Autonomous Port-Crane Logistics Safety Shield suite | *(none)* |
| `gpai rail-transit-shield` | Run EN 50126 / EN 50129 / PTC Autonomous Rail & Transit Safety Shield suite | *(none)* |
| `gpai clinical-robot-shield` | Run IEC 60601 / ISO 13482 / USP <797> Clinical & Pharmacy Robot Shield suite | *(none)* |
| `gpai fab-cryo-shield` | Run SEMI S2/S8 Semiconductor-Fab OHT & Cryogenic Cleanroom Shield suite | *(none)* |
| `gpai sar-disaster-shield` | Run Wildfire, Search-and-Rescue & Disaster-Zone Robot Shield suite | *(none)* |
| `gpai geofence-utm` | Run Multi-Zone 3D Geofence & 4D Corridor UTM Deconfliction Engine suite with signed OIF-v2 | *(none)* |
| `gpai sensor-firewall` | Run Multi-Modal Sensor-Fusion Spoof & Byzantine Fault Firewall suite (LiDAR/Depth/IMU/Odom) | *(none)* |
| `gpai auv-shield` | Run Subsea/Maritime AUV 3D 4-Way Bit-Exact Shield (Py==C99==Rust==Go) & Interval Prover | `--iterations` |
| `gpai surgical-shield` | Run Surgical Micro-Manipulation 4-Way Bit-Exact Shield (Py==C99==Rust==Go) & Interval Prover | `--iterations` |
| `gpai space-rpo-shield` | Run Orbital / Space RPO Docking 4-Way Bit-Exact Shield (Py==C99==Rust==Go) & Interval Prover | `--iterations` |
| `gpai open-hardware` | Validate Open-Hardware Envelope Registry (SO-ARM100, XLeRobot, ALOHA, Berkeley Humanoid, Unitree) & UMI ingestor | *(none)* |
| `gpai self-play-bridge` | Run 123D Self-Play RL -> OIF-v1 -> N-Version Shield -> PR Gate bridge | `--root`, `--output-dir` |
| `gpai mujoco-bridge` | Run MuJoCo / Isaac Sim 4-stream trajectory-to-OIF-v2 live recorder demo | `--steps` |
| `gpai open-sim-bridge` | Run Unified Open-Sim Pre-Hardware Bridge (Genesis, MuJoCo Menagerie, Isaac Lab -> signed OIF-v2) | *(none)* |
| `gpai mcp-ros2-bridge` | Run Live MCP-to-ROS 2 & Isaac/Genesis Governed Bridge demo with signed OIF-v2 | *(none)* |
| `gpai counterfactual-replay` | Run Deterministic Multi-Embodiment Digital Twin Counterfactual Replay & signed OIF-v2 demo | *(none)* |
| `gpai sim2real-stress` | Run 5-Axis Adversarial Sim-to-Real Domain-Randomization Stress Campaign across embodiments | `--seed` |
| `gpai twin-drift` | Run Continuous Sim-to-Real Digital-Twin Drift & OOD Detector (Wasserstein-1 + Page-Hinkley 3-tier) | *(none)* |
| `gpai auto-calibrate` | Run Closed-Loop Sim-to-Real Auto-Calibrator & Monotonic Envelope Tightener suite | *(none)* |
| `gpai plants-bench` | Run Multi-Industry Nonlinear Plant Suite (CSTR Reactor, Grid Battery, Quadrotor) | `--steps` |
| `gpai sim3d` | Run 3D URDF Rigid-Body Physics + Human-Entry CBF + OpenUSD Export (ADR-016) | `--steps`, `--usd-out` |
| `gpai usd-validate` | Run USDCraft v2 simulation-free physics-typed OpenUSD stability & validation gate | `--spec` |
| `gpai sandbox` | Launch One-Command Live Sandbox (ControlPlane+Cockpit+HIL+VLA+ROS2, ADR-018) | `--host`, `--port`, `--site-dir`, `--smoke-test` |

## Verification, Formal & Security

| Command | Description | Key Options |
|---|---|---|
| `gpai self-audit` | Run 8-point automated adversarial self-audit including Go==Python OIF-v1 conformance | `--root`, `--format` |
| `gpai doctor` | Run pre-flight systems diagnostics across facades, native parity & evidence | `--root`, `--format` |
| `gpai formal` | Run Interval-Arithmetic Formal Reachability Prover & emit certificate | `--grid`, `--output` |
| `gpai stl-mission` | Run Quantitative Signal Temporal Logic (STL) Multi-Robot Mission Verifier & counterexample gate | *(none)* |
| `gpai rv-monitor` | Run Deterministic Online O(1)-Memory Runtime Verification (ptMTL/LTL3) Monitor suite | *(none)* |
| `gpai fault-tree` | Run Deterministic Fault-Tree Analysis & Minimal Cut-Set Probability Verifier suite (IEC 61508 SIL-2/3/4) | *(none)* |
| `gpai fmeda-dc` | Run ISO 26262 / IEC 61508 FMEDA & Hardware Diagnostic-Coverage (SPFM/LFM/PMHF) Verifier suite | *(none)* |
| `gpai ag-contract` | Run Formal Compositional Assume-Guarantee (A/G) Contract Verifier suite | *(none)* |
| `gpai invariant-compiler` | Run Closed-Loop Field-Incident to Formal-Invariant Synthesis Compiler suite | *(none)* |
| `gpai cbf-arbiter` | Run Deterministic Multi-Agent Control Barrier Function (CBF) Conflict Arbiter suite | *(none)* |
| `gpai parity-ledger` | Verify & seal 9-Embodiment Cross-Language Bit-Exact Parity & Formal Invariance Master Ledger | *(none)* |
| `gpai proof-export` | Emit & audit machine-checkable SMT-LIB2 and Lean 4 safety certificates across all 5 embodiments | `--output-dir` |
| `gpai conformal-calibrate` | Run Split-Conformal & Adaptive Conformal (ACI) Safety Margin Calibration Suite | `--alpha`, `--seed` |
| `gpai cert-dossier` | Compile fail-closed ISO 26262 / ISO 10218 / DO-178C / EU AI Act Certification Dossier | `--output-dir` |
| `gpai regulator-export` | Compile Multi-Region GSN Regulator Safety Case (EU AI Act / ISO 10218 / ISO 26262 / IEC 61508 / DO-178C) | *(none)* |
| `gpai global-reg-matrix` | Run Global Multi-Jurisdiction 6-Standard Regulatory Harmonization Matrix compiler | *(none)* |
| `gpai iso42001-gate` | Run ISO/IEC 42001 & EU AI Act Post-Market Drift-Revocation Lifecycle Gate suite | *(none)* |
| `gpai safety-case-diff` | Run Deterministic Safety-Case Delta & Cross-Version Regression Diff Compiler suite | *(none)* |
| `gpai fmea-stpa` | Run Automated Deterministic FMEA / STPA Hazard-Matrix & Residual-Risk Analyzer suite | *(none)* |
| `gpai sbom-gate` | Run Software Supply-Chain CycloneDX 1.5 SBOM & Zero-Trust Policy Gate suite | *(none)* |
| `gpai residency-redactor` | Run Cross-Border Data Residency & Biometric/PII Telemetry Redaction Governor suite (EU/US/JP) | *(none)* |
| `gpai fleet-underwrite` | Run Continuous Fleet Compliance & Actuarial Insurance Underwriting Engine (AAA-DECLINED + Merkle certs) | *(none)* |
| `gpai insurance-oracle` | Run Real-Time Parametric Robotics Insurance & Risk-Pool Oracle suite | *(none)* |
| `gpai zkp-audit` | Run Privacy-Preserving Selective-Disclosure Merkle Audit Proof & tamper-rejection demo | *(none)* |
| `gpai vla-firewall` | Run VLA Foundation-Model 4-Layer Action-Chunk Safety Firewall & signed OIF-v2 demo | *(none)* |
| `gpai open-vla-gate` | Run Open Foundation-Brain Adapters (openpi, GR00T, OpenVLA, Diffusion, ACT++) & LeRobot Checkpoint Gate | *(none)* |
| `gpai model-provenance` | Run VLA Foundation-Model Weight Provenance & SLSA Supply-Chain Gate (Merkle + SLSA L3 + canary) | *(none)* |
| `gpai transfer-gate` | Run Cross-Embodiment Zero-Shot Policy Transfer Qualification Gate demo | *(none)* |
| `gpai fuzz-shields` | Run Boundary-Guided Adversarial Safety Fuzzer & Corpus Minimizer across shields & VLA Firewall | `--iterations`, `--seed` |
| `gpai swarm-arena` | Run 5-Campaign Adversarial Multi-Robot Swarm Red-Team Arena & signed OIF-v2 bundle | *(none)* |
| `gpai root-cause` | Run Autonomous Forensic Incident Root-Cause Analyzer & zero-regression patch synthesizer demo | *(none)* |
| `gpai nversion` | Run 3-way differential fuzzing across Python, C99 & Rust safety kernels | `--iterations`, `--seed` |
| `gpai attest` | Run Ed25519 Measured-Boot Attestation self-check (ADR-012) | `--root` |
| `gpai enclave-attest` | Run Air-Gapped Edge Enclave & TPM 2.0 Remote Attestation suite (PCR[0,4,7,15], anti-downgrade, OIF-v2) | *(none)* |
| `gpai pqc-verify` | Run Post-Quantum Hash-Based (WOTS+/XMSS) Hybrid OIF-v2 Signature & Anti-Reuse suite | *(none)* |
| `gpai quorum-ceremony` | Run M-of-N Quorum Key-Custody & HSM Signing Ceremony Engine suite (3-of-5 custodians) | *(none)* |
| `gpai sensor-coc` | Run Cryptographic Sensor-to-Actuator Chain-of-Custody Attestation suite (<= 50 ms) | *(none)* |
| `gpai blackbox-recorder` | Run Cryptographic Tamper-Proof Black-Box Flight Recorder & Post-Incident Reconstructor suite | *(none)* |
| `gpai security` | Run PII & secret CI scan across production directories | `--root` |
| `gpai sbom` | Generate and audit CycloneDX 1.5 SBOM | `--root`, `--output` |
| `gpai compliance` | Validate ISO 10218 / IEC 61508 / NIST AI RMF links | `--root` |

## Qualification, Benchmarks & Ops

| Command | Description | Key Options |
|---|---|---|
| `gpai qualify` | Run live end-to-end HIL qualification & build cockpit | `--output-dir`, `--site-dir`, `--steps` |
| `gpai verify` | Verify generated cockpit and release readiness artifacts | `--site-dir`, `--artifacts-dir` |
| `gpai benchmark` | Run full-stack industrial benchmark suite | `--root`, `--output` |
| `gpai benchmark-portal` | Generate zero-CDN Multi-Embodiment Benchmark Portal HTML (site/benchmarks.html) | `--output` |
| `gpai century-bench` | Run End-to-End 6-Layer Open-Robotics Stack Century Grand-Challenge Orchestrator & Merkle Ledger | *(none)* |
| `gpai sesqui-bench` | Run Sesquicentennial 10-Domain End-to-End Physical-AI Safety-Stack Orchestrator (v105..v145) | *(none)* |
| `gpai soak` | Run continuous load/soak test verifying 0 FD/thread leaks | `--steps` |
| `gpai chaos` | Run compound multi-fault chaos suite | `--storm-steps`, `--seed` |
| `gpai chaos-resilience` | Run Compound Hardware-Fault Chaos & Sidecar/HIL/KMS Resilience Suite with signed OIF-v2 export | `--concurrency`, `--seed` |
| `gpai drills` | Execute all 4 operational incident runbook drills | *(none)* |
| `gpai edge-bench` | Run zero-heap C99 Edge Flight-Recorder WCET benchmark & signed OIF-v1 black-box dump | `--steps`, `--fault-step` |
| `gpai hil-bench` | Run zero-heap C99 HIL Gateway (CAN-FD / EtherCAT PDO) WCET benchmark & signed OIF-v2 export | `--steps`, `--fault-step`, `--protocol` |
| `gpai sidecar-bench` | Run Zero-Dep Live Safety Sidecar (HTTP/JSON + OpenAPI 3.1 + Prometheus) loopback benchmark | `--requests` |
| `gpai telemetry-breaker` | Run Live Telemetry Streamer & Dual-Operator Anomaly Circuit-Breaker demo | *(none)* |
| `gpai mcp-server` | Run Zero-Dep Governed Physical-AI MCP Server (JSON-RPC 2.0 demo or --stdio transport) | `--stdio` |
| `gpai mcp-swarm` | Run Multi-Agent Governed MCP Swarm Coordinator (ACL + HMAC tokens + pairwise CBF + ledger) demo | *(none)* |
| `gpai swarm-auction` | Run Governed Multi-Robot VCG Task-Allocation & Auction Market suite with signed OIF-v2 proofs | *(none)* |
| `gpai r2r-broadcast` | Run Cryptographic R2R / V2X Safety-Broadcast & Intent-Sharing Protocol suite with signed OIF-v2 | *(none)* |
| `gpai comms-blackout` | Run RF Jamming, Comms-Blackout & Autonomous Safe-Return (Limp-Home) Governor suite | *(none)* |
| `gpai building-interlock` | Run Building-Systems PLC Interlock Governor suite (elevator/fire-door/conveyor + fire-alarm override) | *(none)* |
| `gpai intersection-row` | Run Dynamic Fleet Traffic-Intersection & Deadlock-Free Right-of-Way Reservation Governor suite | *(none)* |
| `gpai incident-exchange` | Run Cross-Org Federated Near-Miss Threat-Intelligence Exchange suite (k>=3, zero PII) | *(none)* |
| `gpai energy-scheduler` | Run Safety-Constrained Multi-Robot Energy & Charging-Dock Scheduler suite (no-stranding + breaker cap) | *(none)* |
| `gpai tenant-isolation` | Run Multi-Tenant Robotic Workcell Isolation & Zero-Trust Capability RBAC suite | *(none)* |
| `gpai shadow-splitter` | Run Deterministic Shadow-A/B Policy Traffic Splitter & Instant Safety-Regression Demoter suite | *(none)* |
| `gpai ota-patcher` | Run Cryptographic Fleet OTA A/B Delta Patcher & Atomic Bank Rollback Gate suite | *(none)* |
| `gpai canary-rollout` | Run Zero-Downtime 4-Stage Canary Policy Rollout & Atomic Auto-Rollback demo | *(none)* |
| `gpai federated-swarm` | Run 3-Site Multi-Workcell Federated Swarm Consensus, KMS & WAN-Partition Immunity demo | *(none)* |
| `gpai dossier` | Generate or verify signed Regulatory Conformity Dossier (ADR-007) | `--root`, `--output`, `--verify` |
| `gpai blackbox` | Export or verify tamper-evident Flight-Recorder Black-Box .tar.gz archive | `--root`, `--output`, `--verify` |
| `gpai shift` | Execute Multi-Workcell Governed Shift & emit signed Handover Report | `--shift-id`, `--steps`, `--output-dir` |
| `gpai serve` | Start live HTTP control-plane & Prometheus telemetry server | `--host`, `--port`, `--ledger`, `--site-dir` |

## SDK, Ecosystem & Utilities

| Command | Description | Key Options |
|---|---|---|
| `gpai init` | Scaffold a ready-to-run Governed Physical AI starter workcell | `<target_dir>`, `--name`, `--embodiment`, `--force` |
| `gpai leaderboard` | Run Non-Compensatory Third-Party Policy Leaderboard | `--output` |
| `gpai redteam` | Run Evolutionary Adversarial Red-Team Engine (ADR-014) | `--generations`, `--population`, `--seed`, `--output-dir` |
| `gpai evolve` | Run Closed-Loop Non-Compensatory Self-Improvement Cycle (ADR-015) | `--seeds`, `--output` |
| `gpai harness-improve` | Run USDCraft-v2 Self-Improving Safety Harness Compiler with zero-regression gate | *(none)* |
| `gpai fleet-immunity` | Run 5-site Federated Fleet Immunity & Byzantine-resistant patch consensus demo | *(none)* |
| `gpai fleet-kms` | Run Zero-Trust Fleet KMS 3-tier Ed25519 cert-chain, CRL revocation & key-rotation demo | *(none)* |
| `gpai vla-audit` | Run Foundation VLA Horizon Shield, Firewall & World-Model Audit (v6.0.0) | *(none)* |
| `gpai edge-cert` | Run 1 kHz Hard-RT WCET, PROFIsafe & TPM 2.0 Edge Certification (v7.0.0) | `--root` |
| `gpai fleet-os` | Run 100-Agent Multi-Embodiment, Shadow-Canary & Multi-Site Mesh Audit (v8.0.0) | *(none)* |
| `gpai certify` | Run GSN Safety Case, Live Airworthiness & Regulator Audit Portal (v9.0.0) | `--root` |
| `gpai ecosystem` | Run Certified Skill Marketplace, Global Immunity & L0->L4 Commissioning (v10.0.0) | `--root` |
| `gpai version` | Print GPAI version, Python runtime, and native C99/Rust/Go capabilities | `--json`, `--root` |
| `gpai completion` | Emit shell completion script for bash or zsh | `<shell>` |
| `gpai docs-gen` | Generate deterministic docs/CLI_REFERENCE.md from the live CLI parser | `--output` |
| `gpai info` | Print platform metadata and stream inventory | *(none)* |
