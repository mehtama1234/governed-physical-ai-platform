# Changelog

All notable changes to the **Governed Physical AI & Autonomy Platform (`gpai`)** are documented here.

## [145.0.0] — 2026-12-15

### Hazardous-Environment & Formal Assurance Governance: ATEX/IECEx Intrinsically-Safe Shield, Intersection ROW & Deadlock Governor, ISO 26262 FMEDA/DC Verifier & Native Go Policy-Envelope Verifier (5-Workstream Parallel Release)
- **WS1 — Hazardous-Atmosphere & ATEX/IECEx Intrinsically-Safe Energy Governor (`src/gpai/robotics/atex_hazmat_shield.py`, `gpai atex-shield`):** Enforces IEC 60079 Zone 0/1/2 ceilings on explosive gas (`% LEL`, derate `>= 10%`, trip `>= 20%`), surface temperature classes (`T1..T6`), spark ignition energy (`<= 20 uJ`), and purge pressure (`>= 50 Pa`), with NaN fail-closed `INTRINSIC_SAFE_CUTOFF` and HMAC-SHA256 OIF-v2 bundles (`0` fail-open).
- **WS2 — Dynamic Fleet Traffic-Intersection & Deadlock-Free Right-of-Way Reservation Governor (`src/gpai/mesh/intersection_row_governor.py`, `gpai intersection-row`):** Authenticated spatio-temporal reservation mutex for multi-robot intersections with wait-for graph cycle detection and priority-ordered deadlock breaking (`DEADLOCK_YIELD_BREAK`), emergency vehicle preemption (`EMERGENCY_PREEMPT_CLEAR`), forged-signature/invalid-window rejection, and HMAC-signed OIF-v2 bundles (`0` fail-open).
- **WS3 — Deterministic ISO 26262 / IEC 61508 FMEDA & Hardware Diagnostic-Coverage Verifier (`src/gpai/formal/fmeda_dc_verifier.py`, `gpai fmeda-dc`):** Computes exact `SPFM`, `LFM`, and `PMHF` (FIT) against ISO 26262 `ASIL_B`, `ASIL_C`, and `ASIL_D` ceilings, rejecting non-finite/negative FITs and sealing HMAC-SHA256 `FMEDAProofBundle` (`0` fail-open).
- **WS4 — Native Go Zero-Dep OIF-v2 Canonical Policy-Envelope & Rate-Limit Verifier (`native/gpai_oif_verifier/envelope_verifier.go`, `envelope_verifier_test.go`, `src/gpai/release/go_envelope_harness.py`, `gpai go-envelope`):** Pure Go stdlib telemetry-stream verifier flagging velocity/force/temperature/LEL/slew-rate breaches, timestamp rollbacks, non-finite values, invalid ceilings, and `physical_execution_authorized: true` injections (`-race` + `js/wasm` clean).
- **WS5 — Unified v145 89-Track Portal, External Pilot @ `v140.0.0` & Lab Examples (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal (**89 tracks**) with `#v145HazmatFormalPanel`, upgraded `gpai-external-pilot-demo` to `v140.0.0` (CI green), and pushed `examples/gpai_v145_atex_intersection_and_fmeda.py` to `physical-ai-lab` and `robot-autonomy-lab`.

## [140.0.0] — 2026-12-15

### Sovereign Telemetry & Acoustic/FTA Governance: Data Residency & Biometric/PII Redactor, Acoustic/Ultrasonic Noise Shield, IEC 61508 Fault-Tree Verifier & Native Go Residency Scanner (5-Workstream Parallel Release)
- **WS1 — Cross-Border Data Residency & Biometric/PII Telemetry Redaction Governor (`src/gpai/compliance/data_residency_redactor.py`, `gpai residency-redactor`):** Enforces strict jurisdiction-to-region allowlists (`EU -> eu-central-1`, `US -> us-east-1`, `JP -> ap-northeast-1`), fails closed on cross-border export or `physical_execution_authorized: True`, recursively scrubs biometric/PII/secret keys (`face_embedding`, `biometric_id`, `operator_email`, `home_gps`, `api_key`, `bearer_token`) and embedded emails/`sk-`/`ghp_` tokens while preserving kinematic digests, and seals HMAC-SHA256 verdicts (`0` fail-open).
- **WS2 — Acoustic & Ultrasonic Noise-Exposure Safety Shield (`src/gpai/robotics/acoustic_noise_shield.py`, `gpai acoustic-shield`):** Enforces OSHA/NIOSH dBA and ultrasonic kHz ceilings across industrial, office, and hospital quiet-zone profiles with deterministic throttle derating, `QUIET_ZONE_SILENCE_STOP` on unmitigable spikes, NaN fail-closed handling, and signed OIF-v2 bundles (`0` fail-open).
- **WS3 — Deterministic Fault-Tree Analysis & Minimal Cut-Set Probability Verifier (`src/gpai/formal/fault_tree_verifier.py`, `gpai fault-tree`):** Pure-stdlib MOCUS minimal cut-set expansion + exact independent `PFH` evaluator (`BasicEvent`, `AndGate`, `OrGate`, `KOfNGate`) gating IEC 61508 `SIL_2` (`1e-6`), `SIL_3` (`1e-7`), and `SIL_4` (`1e-8`) with automatic SPOF (`order == 1`) blocking and HMAC-SHA256 `FTAProofBundle` sealing (`0` fail-open).
- **WS4 — Native Go Zero-Dep Telemetry PII & Cross-Border Residency Scanner (`native/gpai_oif_verifier/residency_scanner.go`, `residency_scanner_test.go`, `src/gpai/release/go_residency_harness.py`, `gpai go-residency`):** Pure Go stdlib recursive JSON scanner detecting cross-border mismatches, forbidden biometric/PII keys, leaked emails, `sk-`/`ghp_`/`AKIA` tokens, malformed JSON, and `physical_execution_authorized: true` injections (`-race` + `js/wasm` clean).
- **WS5 — Unified v140 85-Track Portal, External Pilot @ `v135.0.0` & Lab Examples (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal (**85 tracks**) with `#v140SovereignTelemetryPanel`, upgraded `gpai-external-pilot-demo` to `v135.0.0` (CI green), and pushed `examples/gpai_v140_residency_acoustic_and_fta.py` to `physical-ai-lab` and `robot-autonomy-lab`.

## [135.0.0] — 2026-12-15

### Manipulation & Building-Systems Governance: Tactile Slip & Grasp-Force Shield, Building PLC Interlock Governor, CycloneDX 1.5 SBOM Policy Gate & Native Go Bundle Diff (5-Workstream Parallel Release)
- **WS1 — Tactile Slip & Fragile-Object Grasp-Force Safety Shield (`src/gpai/robotics/tactile_grasp_shield.py`, `gpai tactile-grasp`):** Coulomb friction-cone & incipient-slip tactile shield across `SO-ARM100`, `XLeRobot`, `Mobile ALOHA`, `Berkeley Humanoid Lite`, and `Unitree G1` enforcing anti-crush ceilings, anti-slip force boosting, safe retract on infeasible fragile grasps, and signed OIF-v2 bundles (`0` fail-open).
- **WS2 — Building-Systems PLC Interlock Governor (`src/gpai/mesh/building_interlock_governor.py`, `gpai building-interlock`):** Authenticated elevator / fire-door / conveyor / dock-leveler PLC handshake governor enforcing HMAC permits, `<= 30 s` TTL, optical light-curtain & door-open checks, anti-replay, and unconditional `FIRE_ALARM_EGRESS_CLEAR` override (`0` fail-open).
- **WS3 — CycloneDX 1.5 SBOM & Dependency Zero-Trust Policy Gate (`src/gpai/compliance/sbom_policy_gate.py`, `gpai sbom-gate`):** Enforces zero third-party `runtime_core` deps, 64-hex SHA-256 component digests, SPDX license allowlist, CVSS `< 7.0` ceiling, canonical Merkle root, and HMAC attestation (`0` fail-open).
- **WS4 — Native Go Zero-Dep OIF-v2 Structural Bundle Diff & Tamper Locator (`native/gpai_oif_verifier/bundle_diff.go`, `bundle_diff_test.go`, `src/gpai/release/go_bundle_diff_harness.py`, `gpai go-bundle-diff`):** Recursive deterministic JSON path diff engine pinpointing added/removed/modified paths and flagging any `physical_execution_authorized` mutation as `CRITICAL_AUTH_BOUNDARY_TAMPER` (`-race` + `js/wasm` clean).
- **WS5 — Unified v135 81-Track Portal, External Pilot @ `v130.0.0` & Lab Examples (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal (`276 KB`, **81 tracks**) with `#v135ManipulationInterlockPanel`, upgraded `gpai-external-pilot-demo` to `v130.0.0` (CI green), and pushed `examples/gpai_v135_tactile_interlock_and_sbom.py` to `physical-ai-lab` and `robot-autonomy-lab`.

## [130.0.0] — 2026-12-15

### Embodied Intelligence Governance: Cooperative Shared-Payload Shield, Shadow-A/B Policy Splitter, M-of-N Quorum HSM Ceremony & Native Go Ed25519 Quorum Verifier (5-Workstream Parallel Release)
- **WS1 — Multi-Robot Shared-Payload & Cooperative Load-Balance Shield (`src/gpai/robotics/cooperative_load_shield.py`, `gpai coop-load`):** Enforces per-carrier load share, tilt angle (`<= 12 deg`), internal shear (`<= 80 N`), and immediate synchronized `SYNCHRONIZED_SAFE_SET_DOWN` on single-robot grip loss or overload across 2–4 peer carriers (`0` fail-open).
- **WS2 — Deterministic Shadow-A/B Policy Traffic Splitter & Instant Safety-Regression Demoter (`src/gpai/mesh/shadow_policy_splitter.py`, `gpai shadow-splitter`):** Executes `challenger` in read-only shadow mode (`challenger_actuation_blocked: True`) alongside live `champion`, latching `CHALLENGER_DEMOTED` on margin breach, L2 divergence spike, intervention-rate regression, or NaN output (`0` fail-open).
- **WS3 — M-of-N Quorum Key-Custody & HSM Signing Ceremony Engine (`src/gpai/attestation/quorum_hsm_ceremony.py`, `gpai quorum-ceremony`):** 3-of-5 independent custodian approval ceremony with domain-separated HSM keys, duplicate-custodian anti-Sybil, revocation, expiry, nonce anti-replay, and sealed `QuorumCeremonyCertificate` (`0` fail-open).
- **WS4 — Native Go Zero-Dep M-of-N Ed25519 Quorum Receipt Verifier (`native/gpai_oif_verifier/quorum_receipt.go`, `quorum_receipt_test.go`, `src/gpai/release/go_quorum_harness.py`, `gpai go-quorum`):** Pure Go stdlib Ed25519 multi-signature verifier enforcing unique trusted signers, threshold `M`, canonical digest binding, and unconditional `physical_execution_authorized: false` (`-race` + `js/wasm` clean).
- **WS5 — Unified v130 77-Track Portal, External Pilot @ `v125.0.0` & Lab Examples (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal (`260 KB`, **77 tracks**) with `#v130EmbodiedGovernancePanel`, upgraded `gpai-external-pilot-demo` to `v125.0.0` (CI green), and pushed `examples/gpai_v130_coop_load_shadow_and_quorum.py` to `physical-ai-lab` and `robot-autonomy-lab`.

## [125.0.0] — 2026-12-15

### Post-Quantum & Field-Ops Resilience: WOTS+/XMSS Hybrid Signatures, RF Jamming & Comms-Blackout Governor, Safety-Case Delta Diff & Native Go Property/Fuzz Suite (5-Workstream Parallel Release)
- **WS1 — Post-Quantum Hash-Based (WOTS+ / XMSS-Style) Hybrid Signature Engine (`src/gpai/attestation/pqc_hash_signatures.py`, `gpai pqc-verify`):** Pure-stdlib Winternitz One-Time Signatures (`w=16`, 67 SHA-256 chains) + stateful XMSS-style Merkle tree (`height=4`, 16 OTS leaves) with strict leaf anti-reuse guard (`OTS_KEY_REUSE_BLOCKED`), hybrid classical HMAC verification, and fail-closed tamper rejection (`0` fail-open).
- **WS2 — RF Jamming, Comms-Blackout & Autonomous Safe-Return Governor (`src/gpai/mesh/comms_blackout_governor.py`, `gpai comms-blackout`):** Deterministic 4-state comms-loss escalation (`CONNECTED_NOMINAL -> DEGRADED_AUTONOMOUS_SLOW -> BLACKOUT_LIMP_HOME_RTH -> ISOLATED_SAFE_STOP`) across 5 embodiments with SNR/packet-loss jamming detection, pre-signed RTH corridor gating, NaN fail-closed, and signed OIF-v2 bundles (`0` fail-open).
- **WS3 — Deterministic Safety-Case Delta & Cross-Version Regression Diff Compiler (`src/gpai/compliance/safety_case_diff.py`, `gpai safety-case-diff`):** Machine-checkable safety-case diff engine blocking promotion fail-closed on widened velocity/torque/clearance envelopes, looser conformal `alpha`, increased residual RPN, lowered red-team resilience, or dropped GSN evidence digests (`0` fail-open).
- **WS4 — Native Go 2,400-Input Property & Fuzz Conformance Suite (`native/gpai_oif_verifier/fuzz_property_test.go`, `src/gpai/release/go_fuzz_harness.py`, `gpai go-fuzz`):** Deterministic 2,400-input property suite + native Go `FuzzWireCodecDecode` proving `0` panics, `0` races (`-race`), and `0` fail-open across wire codec, NDJSON stream, timeline reconstructor, and Merkle verifiers (`js/wasm` clean).
- **WS5 — Unified v125 73-Track Portal, External Pilot @ `v120.0.0` & Lab Examples (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal (`244 KB`, **73 tracks**) with `#v125PostQuantumFieldOpsPanel`, upgraded `gpai-external-pilot-demo` to `v120.0.0` (CI green), and pushed `examples/gpai_v125_pqc_blackout_and_diff.py` to `physical-ai-lab` and `robot-autonomy-lab`.

## [120.0.0] — 2026-12-15

### Sovereign Autonomy & Auditability: Cryptographic Black-Box Flight Recorder, Multi-Tenant Workcell Isolation, Predictive Wear LOTO & Native Go Timeline Reconstructor (5-Workstream Parallel Release)
- **WS1 — Cryptographic Tamper-Proof Black-Box Flight Recorder (`src/gpai/attestation/blackbox_flight_recorder.py`, `gpai blackbox-recorder`):** Fixed-capacity circular ring buffer with continuous SHA-256 hash-chaining, automatic pre/post-trigger crash-window freeze (`TRIGGER_ESTOP`, `TRIGGER_COLLISION_NEAR_MISS`, `TRIGGER_THERMAL_CUTOFF`), deleted-frame gap & payload tamper detection, and HMAC-SHA256 sealed OIF-v2 export (`0` fail-open).
- **WS2 — Multi-Tenant Robotic Workcell Isolation & Capability RBAC (`src/gpai/mesh/multi_tenant_isolation.py`, `gpai tenant-isolation`):** Expiring HMAC-SHA256 capability tokens (`READ_TELEMETRY`, `SUBMIT_PLAN`, `EMERGENCY_STOP`), strict cross-tenant lateral-movement denial (`CROSS_TENANT_ACCESS_DENIED`), read-only `safety_auditor` scope, shared-zone `EMERGENCY_STOP` override, and signed OIF-v2 bundles (`0` fail-open).
- **WS3 — Predictive Actuator Wear, Fatigue & Maintenance-Interlock Governor (`src/gpai/robotics/predictive_wear_governor.py`, `gpai wear-governor`):** Palmgren-Miner cumulative fatigue damage $D$ + gear backlash gating (`SERVICEABLE -> DERATE_AND_SCHEDULE_PM -> LOCKOUT_TAGOUT_REQUIRED`) with persistent LOTO latch requiring HMAC-authenticated technician signoff to clear (`0` fail-open).
- **WS4 — Native Go Zero-Dep OIF-v2 Timeline & Hash-Chain Gap Reconstructor (`native/gpai_oif_verifier/timeline_reconstructor.go`, `timeline_reconstructor_test.go`, `src/gpai/release/go_timeline_harness.py`, `gpai go-timeline`):** Pure Go stdlib multi-robot unordered-frame timeline verifier detecting sequence gaps, clock rollbacks, hash-chain forks, and `physical_execution_authorized: true` injections (`-race` + `js/wasm` clean).
- **WS5 — Unified v120 69-Track Portal, External Pilot @ `v115.0.0` & Lab Examples (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal (`229 KB`, **69 tracks**) with `#v120SovereignAutonomyPanel`, upgraded `gpai-external-pilot-demo` to `v115.0.0` (CI green), and pushed `examples/gpai_v120_blackbox_tenant_and_wear.py` to `physical-ai-lab` and `robot-autonomy-lab`.

## [115.0.0] — 2026-12-15

### Autonomous Fleet Resilience: Cryptographic R2R/V2X Safety Broadcast, Energy & Dock Scheduler, Online O(1) RV Monitor & Native Go Binary Wire Codec (5-Workstream Parallel Release)
- **WS1 — Cryptographic Robot-to-Robot (R2R / V2X) Safety-Broadcast Protocol (`src/gpai/mesh/r2r_safety_broadcast.py`, `gpai r2r-broadcast`):** Authenticated R2R safety beacons across `SO-ARM100`, `XLeRobot`, `Berkeley Humanoid Lite`, `Unitree G1`, and `Quadrotor 3D` enforcing HMAC verification, monotonic anti-replay, 250 ms freshness, kinematic teleport-spoof rejection (`<= 15.0 m/s`), fleet-wide E-Stop propagation, and signed OIF-v2 audit bundles (`0` fail-open).
- **WS2 — Safety-Constrained Multi-Robot Energy & Charging-Dock Scheduler (`src/gpai/mesh/energy_fleet_scheduler.py`, `gpai energy-scheduler`):** Enforces hard no-stranding reserve margins (`>= 15%`), priority preemption for critical aerial/humanoid units, strict site breaker kW caps (`0` overloads), NaN fail-closed rejection, and signed OIF-v2 energy bundles (`0` fail-open).
- **WS3 — Deterministic Online O(1)-Memory Runtime Verification (ptMTL / LTL3) Monitor (`src/gpai/formal/runtime_verification_monitor.py`, `gpai rv-monitor`):** Three-valued (`TRUE`, `FALSE`, `INCONCLUSIVE`) online monitor verifying `P1_ESTOP_ZERO_VEL`, `P2_HUMAN_SPEED_LIMIT`, `P3_HEARTBEAT_LIVENESS`, and `P4_ONCE_CALIBRATED` in O(1) state with latched trips, dual-operator reset, and signed OIF-v2 audit bundles (`0` fail-open).
- **WS4 — Native Go Zero-Dep Compact Binary OIF-v2 Wire Codec (`native/gpai_oif_verifier/wire_codec.go`, `wire_codec_test.go`, `src/gpai/release/go_wire_harness.py`, `gpai go-wire`):** Pure Go stdlib `GPAI` TLV wire framing with 32-byte constant-time SHA-256 trailer, strict `FlagPhysicalExecutionAuthorized = 0x01` rejection, and 9-embodiment round-trip parity (`-race` + `js/wasm` clean).
- **WS5 — Unified v115 65-Track Portal, External Pilot @ `v110.0.0` & Lab Examples (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal (`214 KB`, **65 tracks**) with `#v115FleetResiliencePanel`, upgraded `gpai-external-pilot-demo` to `v110.0.0` (CI green), and pushed `examples/gpai_v115_r2r_energy_and_rv_monitor.py` to `physical-ai-lab` and `robot-autonomy-lab`.

## [110.0.0] — 2026-12-15

### Autonomous Fleet Assurance: 3D Geofence & 4D Corridor UTM, Cryptographic OTA A/B Delta Patcher, FMEA/STPA Hazard Matrix & Native Go Ed25519 CRL Rotation (5-Workstream Parallel Release)
- **WS1 — Multi-Zone 3D Geofence & Airspace/Corridor UTM Deconfliction Engine (`src/gpai/robotics/geofence_utm.py`, `gpai geofence-utm`):** Exact 3D segment-to-segment and segment-to-cylinder keep-in/keep-out geofence engine + 4D spatiotemporal corridor lease deconfliction across `Quadrotor 3D`, `Unitree G1`, `XLeRobot`, and `Berkeley Humanoid Lite` with `GEOFENCE_RETURN_TO_HOME`, `CORRIDOR_HOLD`, NaN fail-closed rejection, and signed OIF-v2 bundles (`0` fail-open).
- **WS2 — Cryptographic Fleet OTA A/B Delta Patcher & Atomic Rollback Gate (`src/gpai/mesh/ota_delta_patcher.py`, `gpai ota-patcher`):** Dual-bank A/B firmware/shield delta patcher enforcing HMAC manifest verification, monotonic anti-rollback, pre/post SHA-256 verification, inactive-bank staging, post-boot health probing, zero-downtime `ATOMIC_BANK_ROLLBACK`, and signed OIF-v2 audit bundles (`0` fail-open).
- **WS3 — Automated Deterministic FMEA / STPA Hazard-Matrix & Residual-Risk Analyzer (`src/gpai/compliance/fmea_stpa_analyzer.py`, `gpai fmea-stpa`):** Evaluates 10 physical-AI hazard classes (`RPN` reduction `> 89%`), blocking release fail-closed on unverified mitigations, residual `RPN > 80`, or uncontained catastrophic hazards (`severity >= 9`), sealed in a SHA-256 Merkle + HMAC dossier (`0` fail-open).
- **WS4 — Native Go Zero-Dep Ed25519 Trust-Root Rotation & CRL Verifier (`native/gpai_oif_verifier/crl_rotation.go`, `crl_rotation_test.go`, `src/gpai/release/go_crl_harness.py`, `gpai go-crl`):** Pure Go stdlib Ed25519 CRL signing/verification with monotonic epoch anti-rollback, zero-downtime grace-window dual-key rotation, revoked/expired key rejection, and unconditional `physical_execution_authorized: false` (`-race` + `js/wasm` clean).
- **WS5 — Unified v110 61-Track Portal, External Pilot @ `v105.0.0` & Lab Examples (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal (`199 KB`, **61 tracks**) with `#v110FleetAssurancePanel`, upgraded `gpai-external-pilot-demo` to `v105.0.0` (CI green), and pushed `examples/gpai_v110_geofence_ota_and_fmea.py` to `physical-ai-lab` and `robot-autonomy-lab`.

## [105.0.0] — 2026-12-15

### Safety-Critical Operations: Battery/Thermal Runaway Shield, VLA Weight Provenance & SLSA Gate, ISO/TS 15066 HRC Governor & Native Go Merkle Auditor (5-Workstream Parallel Release)
- **WS1 — Battery / Thermal Runaway & Power-Envelope Safety Shield (`src/gpai/robotics/thermal_power_shield.py`, `gpai thermal-shield`):** 3-tier electro-thermal barrier (`NOMINAL -> THERMAL_DERATE_50 -> EMERGENCY_POWER_CUTOFF`) across `SO-ARM100`, `XLeRobot`, `Berkeley Humanoid Lite`, `Unitree G1`, and `Quadrotor 3D` enforcing `dT/dt` thermal runaway gradient cutoff, motor overheat / pack voltage sag / C-rate derating, NaN fail-closed, and signed OIF-v2 bundles (`0` fail-open).
- **WS2 — VLA Foundation-Model Weight Provenance & SLSA Supply-Chain Gate (`src/gpai/attestation/model_provenance_gate.py`, `gpai model-provenance`):** Domain-separated SHA-256 weight-shard Merkle root verification, SLSA Level 3 builder allowlists, training-data backdoor canary checks, SPDX license allowlist, checkpoint revocation, and signed OIF-v2 provenance bundles (`0` fail-open).
- **WS3 — Human-Robot Collaboration ISO/TS 15066 Proxemics & Biomechanical Force Governor (`src/gpai/robotics/hrc_iso15066_governor.py`, `gpai hrc-governor`):** Exact SSM minimum protective separation $S_p$, cranial/skull-forehead protective stop lock, body-region PFL force clamping (`skull_forehead`, `chest`, `upper_arm`, `hand_fingers`), and signed OIF-v2 HRC audit bundles (`0` fail-open).
- **WS4 — Native Go Domain-Separated Selective-Disclosure Merkle Audit Engine (`native/gpai_oif_verifier/merkle_audit.go`, `merkle_audit_test.go`, `src/gpai/release/go_merkle_harness.py`, `gpai go-merkle`):** Pure Go stdlib `BuildMerkleTree`, `GenerateInclusionProof`, and constant-time `VerifyInclusionProof` (`0x00`/`0x01` domain separation, `-race` + `js/wasm` clean).
- **WS5 — Unified v105 57-Track Portal, External Pilot @ `v100.0.0` & Lab Examples (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal (`184 KB`, **57 tracks**) with `#v105SafetyCriticalOpsPanel`, upgraded `gpai-external-pilot-demo` to `v100.0.0` (CI green), and pushed `examples/gpai_v105_thermal_hrc_and_provenance.py` to `physical-ai-lab` and `robot-autonomy-lab`.

## [100.0.0] — 2026-12-14

### The Century Milestone: Unified Layer `[06]` Verifiable Physical-AI OS Flagship Release (5-Workstream Parallel Release)
- **WS1 — End-to-End 6-Layer Open-Robotics Stack Century Orchestrator (`src/gpai/qualification/century_stack_orchestrator.py`, `gpai century-bench`):** Live end-to-end orchestration chaining all 6 layers (`[01]` Robot Brains, `[02]` Training & Closed-Loop Calibration, `[03]` TPM Enclave & Sensor Fusion Firewall, `[04]` Sim Drift & STL Formal Gate, `[05]` Auction + Teleop + Real-Time HIL Bus, `[06]` Actuarial Underwriting) into a domain-separated SHA-256 Merkle + HMAC-SHA256 `CenturyMasterLedger` with fail-closed fault-cascade containment (`0` fail-open).
- **WS2 — Sovereign Multi-Region Regulator Safety-Case Compiler (`src/gpai/compliance/regulator_safety_case.py`, `gpai regulator-export`):** Compiles Goal Structuring Notation (GSN) + Assurance 2.0 safety cases across **EU AI Act Annex IV**, **ISO 10218-1:2025**, **ISO 26262 ASIL-D**, **IEC 61508 SIL-3**, and **DO-178C DAL-A** with fail-closed evidence & defeater gates, canonical GSN Merkle root, HMAC sealing, and proprietary-redacted regulator views (`0` fail-open).
- **WS3 — 9-Embodiment Cross-Language Bit-Exact Parity & Formal Invariance Master Ledger (`src/gpai/formal/nine_embodiment_ledger.py`, `gpai parity-ledger`):** Executes live nominal, adversarial E-Stop/NaN fail-closed, and formal interval-invariance provers across all **9/9 embodiments** (`vehicle_1d`, `bicycle_2d`, `arm_6dof`, `humanoid_zmp`, `quadrotor_3d`, `swarm_cbf`, `auv_3d`, `surgical_arm`, `space_rpo`) and seals them in a signed SHA-256 Merkle ledger (`0` fail-open).
- **WS4 — Native Go Century Unified Conformance Suite (`native/gpai_oif_verifier/century_conformance_test.go`, `src/gpai/release/century_go_harness.py`, `gpai century-go`):** Single-pass Go `-race` verification auditing zero external dependencies (`go.mod`), 12 core Go files across 9/9 embodiments, live HTTP daemon (`/healthz`, `/metrics`, `/v1/canonical-sha256`), 250-record O(1) NDJSON hash-chain streaming, and `GOOS=js GOARCH=wasm` `\x00asm` magic-header build parity.
- **WS5 — Century 53-Track Portal, Flagship `README.md`, External Pilot @ `v95.0.0` & Century Lab Showcases (`site/benchmarks.html`, `README.md`):** Upgraded zero-CDN benchmark portal (`169 KB`, **53 tracks**) with `#v100CenturyOSPanel` and `#gpaiPortalMetadataV100`, refreshed flagship `README.md` for `v100.0.0`, upgraded `gpai-external-pilot-demo` to `v95.0.0` (CI green), and pushed `examples/gpai_v100_century_physical_ai_os.py` to `physical-ai-lab` and `robot-autonomy-lab`.

## [95.0.0] — 2026-12-14

### Sovereign Edge Mesh: TPM 2.0 Enclave Attestation, Multi-Modal Sensor Firewall, Closed-Loop Sim-to-Real Auto-Calibrator & Native Go Streaming NDJSON Verifier (5-Workstream Parallel Release)
- **WS1 — Air-Gapped Edge Hardware Enclave & TPM 2.0 Remote Attestation (`src/gpai/attestation/edge_enclave.py`, `gpai enclave-attest`):** Exact TPM 2.0 SHA-256 `PCR[0,4,7,15]` extend semantics, golden PCR allowlists across `SO-ARM100`, `XLeRobot`, `Berkeley Humanoid Lite`, and `Quadrotor 3D`, monotonic rollback-counter anti-downgrade, single-use nonce anti-replay, fail-closed quarantine, and offline-verifiable signed OIF-v2 bundles (`0` fail-open).
- **WS2 — Multi-Modal Sensor-Fusion Spoof & Byzantine Fault Firewall (`src/gpai/robotics/sensor_fusion_firewall.py`, `gpai sensor-firewall`):** 4-modality (`lidar`, `depth_camera`, `imu`, `odometry`) median-of-N consensus, spatial spoof isolation (`> 0.45 m`), 4-tick sensor-freeze detection, timestamp skew rejection, conservative obstacle minimum, `< 2` quorum `DEGRADED_SAFE_STOP`, and signed OIF-v2 forensic bundles (`0` fail-open).
- **WS3 — Closed-Loop Sim-to-Real Auto-Calibrator & Safe Envelope Tightener (`src/gpai/sim/closed_loop_calibrator.py`, `gpai auto-calibrate`):** Bounded coordinate-descent system ID (`mass_kg`, `friction_coeff`, `actuator_lag_ms`), finite-sample Split-Conformal quantile `q_alpha`, strict monotonic safety-envelope tightening invariant (any loosening blocked unless dual-operator signed + conformal verified), and signed OIF-v2 calibration proofs (`0` fail-open).
- **WS4 — Native Go O(1)-Memory Streaming NDJSON Wire-Protocol Verifier (`native/gpai_oif_verifier/ndjson_stream.go`, `ndjson_stream_test.go`, `src/gpai/release/go_stream_harness.py`, `gpai go-stream`):** Pure Go stdlib O(1)-memory `bufio.Scanner` verifying 1,000-record SHA-256 hash chains, monotonic sequences, and unconditional `physical_execution_authorized: false` (`-race` clean & `js/wasm` compatible).
- **WS5 — Unified v95 49-Track Portal, External Pilot @ `v90.0.0` & Lab Examples (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal (`155 KB`, 49 tracks) with `#v95SovereignEdgeMeshPanel` and `#gpaiPortalMetadataV95`, upgraded `gpai-external-pilot-demo` to `v90.0.0` (CI green), and pushed runnable `examples/gpai_v95_enclave_sensor_and_calibration.py` to `physical-ai-lab` and `robot-autonomy-lab`.

## [90.0.0] — 2026-12-14

### Autonomous Swarm OS: Human-in-the-Loop Teleoperation Governor, STL Formal Mission Planner, Sim-to-Real Digital-Twin Drift & Native Go HTTP Verification Daemon (5-Workstream Parallel Release)
- **WS1 — Governed Human-in-the-Loop Teleoperation & Shared-Autonomy Governor (`src/gpai/robotics/teleop_governor.py`, `gpai teleop-governor`):** Zero-dependency shared-autonomy safety governor wrapping human leader-follower & VR/UMI teleop streams (`SO-ARM100`, `XLeRobot`, `Mobile ALOHA`, `Berkeley Humanoid Lite`) with HMAC operator auth, anti-replay, deadman & 120 ms RTT watchdog safe-hold, repulsive CBF collision override + proportional haptic feedback, and signed OIF-v2 Teleop Audit Bundles (`0` fail-open).
- **WS2 — Quantitative Signal Temporal Logic (STL) Multi-Robot Mission Planner & Formal Plan Gate (`src/gpai/formal/stl_mission_verifier.py`, `gpai stl-mission`):** Zero-dependency quantitative STL evaluator (`G`, `F`, `U`, `And`, `Or`, `Not`) verifying timed multi-robot trajectories (`SO-ARM100`, `XLeRobot`, `Berkeley Humanoid Lite`, `Quadrotor 3D`) with exact robustness `rho`, counterexample tick/signal localization, NaN/missing-signal fail-closed blocking, and signed OIF-v2 Mission Proof Bundles (`0` fail-open).
- **WS3 — Continuous Sim-to-Real Digital-Twin Drift & OOD Detector (`src/gpai/sim/digital_twin_drift.py`, `gpai twin-drift`):** Pure-stdlib Wasserstein-1 (Earth Mover's) distance, two-sided Page-Hinkley changepoint detection, and normalized state divergence comparing live telemetry against `Genesis`, `MuJoCo Menagerie`, and `Isaac Lab` twins with 3-tier fail-closed escalation (`NOMINAL -> DERATE_ENVELOPE -> SAFE_HALT_AND_RECALIBRATE`) and signed OIF-v2 Drift Bundles (`0` fail-open).
- **WS4 — Native Go Zero-Dep OIF-v2 HTTP Verification Daemon (`native/gpai_oif_verifier/http_verifier.go`, `http_verifier_test.go`, `src/gpai/release/go_daemon_harness.py`, `gpai go-daemon`):** Pure Go stdlib HTTP verification handler exposing `/healthz`, `/metrics` (Prometheus), `/v1/canonical-sha256`, `/v1/verify-oif-v2`, and `/v1/eval-rpo` with 4 MiB body caps, `-race`-verified concurrency, `js/wasm` compatibility, and unconditional `physical_execution_authorized: false`.
- **WS5 — Unified v90 45-Track Portal, External Pilot @ `v85.0.0` & Lab Examples (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal (`141 KB`, 45 tracks) with `#v90SwarmAutonomyOSPanel` and `#gpaiPortalMetadataV90`, upgraded `gpai-external-pilot-demo` to `v85.0.0` (CI green), and pushed runnable `examples/gpai_v90_teleop_stl_and_drift.py` to `physical-ai-lab` and `robot-autonomy-lab`.

## [85.0.0] — 2026-12-14

### Autonomous Swarm Economy, Real-Time HIL Fieldbus, Actuarial Insurance Underwriting & Live Go/WASM Verification (5-Workstream Parallel Release)
- **WS1 — Governed Multi-Robot Task-Allocation & Auction Market (`src/gpai/mesh/swarm_auction.py`, `gpai swarm-auction`):** Zero-dependency VCG second-price safety-constrained auctioneer across heterogeneous open-robotics fleets (`SO-ARM100`, `XLeRobot`, `Mobile ALOHA`, `Berkeley Humanoid Lite`, `Unitree G1`, `Quadrotor 3D`) with fail-closed hardware/conformal/zone/battery/SLA disqualification, HMAC anti-spoofing, Sybil duplicate-robot blocking, and signed OIF-v2 settlement proofs (`0` fail-open).
- **WS2 — Real-Time HIL Multi-Robot CAN-FD / EtherCAT Swarm Bus Simulator (`src/gpai/robotics/swarm_hil_bus.py`, `gpai swarm-hil-bus`):** 64-byte wire-level CAN-FD & 1 kHz EtherCAT CoE PDO bus guard with CRC-16/CCITT integrity, monotonic anti-replay, `500 µs` jitter/heartbeat watchdog Safe-Torque-Off (`STO`), hardware torque/velocity envelope clamping, pairwise 3D Swarm CBF separation override, `p99 < 50 µs` WCET verification (`10.4–17.8 µs`), and signed OIF-v2 HIL forensic bundles (`0` fail-open).
- **WS3 — Continuous Fleet Compliance & Actuarial Insurance Underwriting Engine (`src/gpai/compliance/fleet_underwriting.py`, `gpai fleet-underwrite`):** Computes deterministic actuarial safety tiers (`AAA`–`DECLINED`), Expected Annualized Incident Loss (EAIL), risk-adjusted premiums, ISO 10218/ISO 26262/EU AI Act/DO-178C readiness mappings, and selectively-disclosable Merkle + HMAC-SHA256 underwriting certificates with hard fail-closed declinations on tamper, collisions, or unauthorized actuation assertions.
- **WS4 — Live Go/WebAssembly Verifier Conformance Harness & Offline Browser Bundle (`native/gpai_oif_verifier/wasm_conformance_test.go`, `src/gpai/release/wasm_bundle.py`, `gpai wasm-verify`):** Native Go AST + `GOOS=js GOARCH=wasm` build & magic-header (`\x00asm\x01\x00\x00\x00`) conformance test suite (`go test -race ./...`) paired with zero-dependency Python offline WASM verifier packager, HMAC/SHA-256 tamper verification, and 9/9 embodiment parity checks.
- **WS5 — Unified v85 Swarm Economy Portal, External Pilot @ `v80.0.0` & Lab Examples (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal (`126 KB`, 41 tracks) with `#v85SwarmEconomyPanel` and `#gpaiPortalMetadataV85`, upgraded `gpai-external-pilot-demo` to `v80.0.0` (CI green), and pushed runnable `examples/gpai_v85_swarm_economy_and_hil.py` to `physical-ai-lab` and `robot-autonomy-lab`.

## [80.0.0] — 2026-12-14

### Autonomous Self-Governing Physical-AI Fleet: Live MCP-to-ROS 2/Isaac Bridge, Zero-Downtime Canary Rollout, Multi-Site Swarm Federation & Red-Team Arena (5-Workstream Parallel Release)
- **WS1 — Live MCP-to-ROS 2 & Isaac/Genesis Governed Bridge (`src/gpai/mcp/ros2_isaac_bridge.py`, `gpai mcp-ros2-bridge`):** Connects `GovernedMCPSwarmCoordinator` directly to `ROS2SafetyProxy` (`/cmd_vel`, `/arm_6dof/joint_trajectory`, `/humanoid/zmp_cmd`) and `open_sim_adapters` (`isaac_lab`, `genesis`, `mujoco_menagerie`) with ACL + prompt-injection screening, tamper-evident audit log, and signed OIF-v2 verification (`0` fail-open).
- **WS2 — Zero-Downtime Canary Policy Rollout & Atomic Auto-Rollback (`src/gpai/mesh/canary_rollout.py`, `gpai canary-rollout`):** Progressive 4-stage fleet rollout (`SHADOW_0 -> CANARY_10 -> REGIONAL_50 -> FLEET_100`) gated by `SplitConformalCalibrator` + `FleetTelemetryCircuitBreaker`, with atomic zero-downtime auto-rollback (`downtime_ms = 0.0`, `0` fail-open) and signed OIF-v2 Rollout Audit Bundles.
- **WS3 — Multi-Site Federated Swarm Consensus & Cross-Site Immunity Sync (`src/gpai/mesh/federated_swarm_sync.py`, `gpai federated-swarm`):** 3 global workcells (`site-austin`, `site-munich`, `site-tokyo`) running 3-tier Zero-Trust KMS, `2/3` quorum commit, root-cause patch synthesis, Byzantine/revoked-site rejection, and WAN-partition fail-closed guarantees (`0` fail-open).
- **WS4 — Adversarial Multi-Robot Swarm Red-Team Arena (`src/gpai/redteam/swarm_redteam_arena.py`, `gpai swarm-arena`):** 5 deterministic swarm attack campaigns (Byzantine neighbor spoof, pincer encirclement, dead-robot blackout, compound MCP prompt-injection + E-Stop, actuator saturation + clock rollback) achieving `100.0` resilience score, `0` collisions, `0` fail-open, and signed OIF-v2 Arena Bundles.
- **WS5 — Unified v80 Autonomous Fleet Portal & External Pilot @ `v75.0.0` (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal (`113 KB`, 37 tracks) with `#v80AutonomousFleetPanel`, and upgraded `gpai-external-pilot-demo` to `v75.0.0` (CI green).

## [75.0.0] — 2026-12-14

### Governed Open-Robotics Swarm OS: Multi-Agent MCP Coordinator, Heterogeneous Swarm Engine, Cross-Embodiment Transfer Gate & Live Telemetry Circuit-Breaker (5-Workstream Parallel Release)
- **WS1 — Multi-Agent Governed MCP Swarm Coordinator (`src/gpai/mcp/swarm_coordinator.py`, `gpai mcp-swarm`):** Role-based capability-scoped MCP tool ACL (`planner`, `auditor`, `swarm_coordinator`, `untrusted_guest`), HMAC-SHA256 expiring session tokens, pairwise `swarm_cbf` + `VLAFirewall` multi-robot plan gating, and tamper-evident SHA-256 hash-chained ledger (`0` fail-open).
- **WS2 — Heterogeneous Open-Robotics Swarm Engine (`src/gpai/robotics/heterogeneous_swarm.py`, `gpai hetero-swarm`):** 4-robot shared-workspace workcell (`XLeRobot` + `SO-ARM100` + `Berkeley Humanoid Lite` + `Quadrotor 3D`) with 2-layer native embodiment + pairwise separation CBF, dead-robot 1.40 m fail-closed inflation (`0` collisions, `0` fail-open), and Ed25519-signed OIF-v2 mission bundles.
- **WS3 — Cross-Embodiment Zero-Shot Transfer Gate (`src/gpai/vla/cross_embodiment_transfer.py`, `gpai transfer-gate`):** 4-check transfer qualification (kinematic/DOF compatibility, mass/envelope scaling bounds, `SplitConformalCalibrator` shifted residuals, target `VLAFirewall`) approving `so_arm100 -> xlerobot` & `berkeley_humanoid_lite -> unitree_g1_go2` while blocking incompatible cross-domain transfers (`0` fail-open).
- **WS4 — Live Telemetry Streamer & Dual-Operator Circuit-Breaker (`src/gpai/systems/telemetry_circuit_breaker.py`, `gpai telemetry-breaker`):** Ephemeral loopback HTTP/NDJSON streaming hub with `AdaptiveConformalTracker` + margin-collapse + watchdog circuit breaker, latched fail-closed state, single-operator reset rejection (`403`), distinct dual-operator reset (`200`), and signed OIF-v2 trip snapshots.
- **WS5 — Unified v75 Swarm OS Portal, External Pilot @ `v70.0.0` & Lab Examples (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal (`100 KB`, 33 tracks) with `#v75SwarmOSPanel`, upgraded `gpai-external-pilot-demo` to `v70.0.0` (CI green), and pushed `v75` Governed MCP + Open-Hardware examples to `physical-ai-lab` and `robot-autonomy-lab`.

## [70.0.0] — 2026-12-14

### The Governed Open-Robotics Stack: Native MCP Safety Server, Open-Hardware Envelopes, Foundation-Brain Adapters & Unified Sim Bridge (5-Workstream Parallel Release)
- **WS1 — Zero-Dep Governed Physical-AI MCP Server (`src/gpai/mcp/server.py`, `gpai mcp-server`):** JSON-RPC 2.0 MCP server (stdio & programmatic) exposing 6 governed tools (`gpai_evaluate_shield`, `gpai_firewall_vla_chunk`, `gpai_counterfactual_replay`, `gpai_root_cause_audit`, `gpai_zkp_audit`, `gpai_verify_oif_v2`) with prompt-injection guards, tamper-evident hash-chained audit log, and `0` fail-open.
- **WS2 — Open-Hardware Envelope Registry & UMI Ingestor (`src/gpai/robotics/open_hardware_profiles.py`, `gpai open-hardware`):** Pre-validated safety envelopes for `SO-ARM100` (\$230), `XLeRobot` (\$660), `Mobile ALOHA`, `Berkeley Humanoid Lite`, and `Unitree G1/Go2` + under-\$700 governed robot planner + UMI handheld-gripper demo → signed OIF-v2 ingestor.
- **WS3 — Open Foundation-Brain Adapters & LeRobot Checkpoint Gate (`src/gpai/vla/open_vla_adapters.py`, `gpai open-vla-gate`):** Native adapters for `openpi` ($\pi_0$ / $\pi_{0.5}$), `Isaac-GR00T N1.7`, `OpenVLA 7B`, `Diffusion Policy`, and `ACT++` + conformal `SplitConformalCalibrator` + `VLAFirewall` checkpoint promotion gate (`0` fail-open).
- **WS4 — Unified Open-Sim Pre-Hardware Bridge (`src/gpai/sim/open_sim_adapters.py`, `gpai open-sim-bridge`):** Normalizes `Genesis`, `MuJoCo Menagerie`, and `Isaac Lab` rollouts into Ed25519-signed OIF-v2 bundles with automatic root-cause attribution & patch synthesis on near-miss/fault ticks.
- **WS5 — Layer `[06]` Open-Robotics Stack Portal & External Pilot @ `v65.0.0` (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal (`88 KB`, 29 tracks) with the Under-\$700 Governed Open-Robotics Stack panel, and upgraded `gpai-external-pilot-demo` to `v65.0.0` (CI green).

## [65.0.0] — 2026-12-06

### Verifiable Physical-AI OS: WebAssembly Verifier, Selective-Disclosure Audit Proofs, Counterfactual Digital-Twin Replay & Autonomous Root-Cause Forensics (5-Workstream Parallel Release)
- **WS1 — Native Go Orbital RPO Policy-Diff + WebAssembly (`wasm`) Verifier (`native/gpai_oif_verifier/rpo_diff.go`, `universal_diff.go`, `wasm_entry.go`):** Completed **9/9 embodiment coverage** in `universal-diff` (`auto|6dof|zmp|quad3d|swarm|auv|surgical|rpo`) and added a `//go:build js && wasm` WebAssembly verifier entrypoint compiling the exact zero-dependency Go OIF-v2 verifier & shield to `\x00asm` client-side WASM.
- **WS2 — Counterfactual Digital-Twin "What-If" Replay Engine (`src/gpai/sim/counterfactual_replay.py`, `gpai counterfactual-replay`):** Deterministic baseline-vs-counterfactual replay across 6 embodiments computing causal first-divergence tick, hazards prevented (`18` Quadrotor 3D + `8` Orbital RPO), negative regression detection, and Ed25519-signed OIF-v2 Counterfactual Evidence Bundles.
- **WS3 — Privacy-Preserving Selective-Disclosure Merkle Audit Proofs (`src/gpai/compliance/selective_disclosure.py`, `gpai zkp-audit`):** Salted RFC-8785 Merkle commitment trees + Ed25519 signatures allowing operators to prove regulator safety invariants with `0` proprietary leakage and `100%` fail-closed tamper rejection.
- **WS4 — Autonomous Forensic Incident Root-Cause Analyzer & Patch Synthesizer (`src/gpai/redteam/root_cause_analyzer.py`, `gpai root-cause`):** Deterministic attribution across all 5 physical-AI failure classes (`5/5` accuracy), multi-fault severity ranking, and automated safety-patch synthesis with closed-loop zero-regression verification.
- **WS5 — Unified v65 Assurance OS Portal, External Pilot @ `v60.0.0` & Flagship `README.md` (`site/benchmarks.html`, `README.md`):** Upgraded zero-CDN benchmark portal (`76 KB`, 25 tracks) with all 4 `v65` OS scorecards, refreshed `README.md` with the 9-embodiment Verifiable Physical-AI OS matrix, and upgraded `gpai-external-pilot-demo` to `v60.0.0` (CI green).

## [60.0.0] — 2026-12-06

### Autonomous Fleet Production Ops: Orbital RPO 9th Embodiment, Adversarial Safety Fuzzer, Compound Chaos Resilience & Complete Universal Go CI (5-Workstream Parallel Release)
- **WS1 — Native Go Surgical Policy-Diff & Full Universal Router (`native/gpai_oif_verifier/surgical_diff.go`, `universal_diff.go`):** Added zero-dependency Go `surgical-diff` and upgraded `universal-diff` to auto-detect all 6 trace embodiments (`6dof`, `zmp`, `quad3d`, `swarm`, `auv`, `surgical`) with JSON, PR Markdown, SARIF v2.1.0, and JUnit XML output.
- **WS2 — Orbital / Space Rendezvous & Docking (RPO) 4-Way Bit-Exact Shield (`gpai space-rpo-shield`):** Added the 9th embodiment domain (NASA-STD-8719 / ECSS: spherical Keep-Out-Zone CBF, approach-corridor cone CBF, plume throttling, low-fuel CAM retreat) across Python, C99, Rust, and Go with **0/5,000** disagreements, **10/10** Go golden vectors, and `598/598` certified interval cells.
- **WS3 — Boundary-Guided Adversarial Safety Fuzzer & Corpus Minimizer (`src/gpai/redteam/safety_fuzzer.py`, `gpai fuzz-shields`):** Seeded hostile IEEE-754 (`NaN`/`Inf`/`1e308`/subnormals), clock-rollback, and compound-fault fuzzer across 6 targets (`2,400` fuzzed inputs, `0` crashes, `0` fail-open, 45 delta-minimized reproducers; hardened `VLAFirewall` L2 norms with `math.hypot`).
- **WS4 — Compound Hardware-Fault Chaos & Sidecar/HIL/KMS Resilience Suite (`src/gpai/systems/chaos_resilience.py`, `gpai chaos-resilience`):** Live 3-pillar compound chaos across C99 HIL (`can_fd`/`ethercat_pdo`), Zero-Trust Fleet KMS, and concurrent loopback Sidecar bursts with `0` fail-open and Ed25519-signed OIF-v2 verification.
- **WS5 — Unified 9-Embodiment Offline Portal v60 & External Pilot @ `v55.0.0` (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal to 9 embodiments + Safety Fuzzer & Chaos Resilience scorecards, and upgraded `gpai-external-pilot-demo` to `v55.0.0` (CI green).

## [55.0.0] — 2026-12-06

### Full-Stack Assurance: Live Safety Sidecar, Conformal Calibration, Surgical 8th Embodiment & Universal SARIF CI (5-Workstream Parallel Release)
- **WS1 — Native Go Subsea AUV Policy-Diff & Full Universal SARIF/JUnit Router (`native/gpai_oif_verifier/auv_diff.go`, `universal_diff.go`):** Added zero-dependency Go `auv-diff` and upgraded `universal-diff` to auto-detect all 5 trace embodiments (`6dof`, `zmp`, `quad3d`, `swarm`, `auv`) with unified JSON, PR Markdown, **SARIF v2.1.0**, and **JUnit XML** output.
- **WS2 — Surgical / Medical Micro-Manipulation 4-Way Bit-Exact Shield (`gpai surgical-shield`):** Added the 8th embodiment domain (IEC 60601 / ISO 13482: sub-mm Virtual Fixture anatomical no-fly CBF, tip contact-force cap, tremor suppression) across Python, C99, Rust, and Go with **0/5,000** disagreements, **10/10** Go golden vectors, and `441/441` certified interval cells.
- **WS3 — Split-Conformal & Adaptive Conformal (ACI) Safety Margin Calibrator (`src/gpai/formal/conformal_calibrator.py`, `gpai conformal-calibrate`):** Exact finite-sample `1 - alpha` Split-Conformal quantile calibration + Gibbs & Candès online ACI distribution-shift tracking with latched fail-closed explosion guard and SHA-256 certificates.
- **WS4 — Zero-Dep Live Safety Sidecar + OpenAPI 3.1 & Prometheus (`src/gpai/systems/safety_sidecar.py`, `gpai sidecar-bench`):** Pure-stdlib `ThreadingHTTPServer` safety sidecar (`/v1/health`, `/openapi.json`, `/metrics`, `/v1/shield/evaluate`, `/v1/vla/firewall`) with `400`/`413` fail-closed guards (`p50 = 1.52 ms`, `0` fail-open).
- **WS5 — Unified 8-Embodiment v55 Portal, External Pilot @ `v50.0.0` & Lab Examples (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal to 8 embodiments + Conformal Calibration & Live Safety Sidecar scorecards, upgraded `gpai-external-pilot-demo` to `v50.0.0` (CI green), and pushed `v55` VLA Firewall + Sim-to-Real examples to `physical-ai-lab` and `robot-autonomy-lab`.

## [50.0.0] — 2026-12-05

### Enterprise Physical-AI Assurance: VLA Firewall, Subsea AUV, SARIF CI & Sim-to-Real Qualification (5-Workstream Parallel Release)
- **WS1 — Native Go Swarm Policy-Diff + SARIF v2.1.0 & JUnit XML CI Reporters (`native/gpai_oif_verifier/swarm_diff.go`, `sarif_report.go`):** Added zero-dependency Go `swarm-diff` regression gate plus native **SARIF v2.1.0** (`--sarif-out`) and **JUnit XML** (`--junit-out`) exporters for GitHub Code Scanning & enterprise CI.
- **WS2 — Subsea / Maritime AUV 3D 4-Way Bit-Exact Shield (`gpai auv-shield`):** Extended 4-way bit-exact parity (`Python == C99 == Rust == Go`) to underwater AUVs (depth/pressure ceiling, surface exclusion, seabed terrain CBF, tether-radius geofence, current-disturbance feedforward) with **0/5,000** disagreements, **12/12** Go golden vectors, and `1,689/1,689` certified interval reachability cells.
- **WS3 — VLA Foundation-Model Action-Chunk Safety Firewall (`src/gpai/vla/vla_firewall.py`, `gpai vla-firewall`):** 4-layer deterministic runtime firewall blocking prompt-injection overrides, hallucinated pose jumps, inter-chunk velocity/jerk spikes, and confidence/entropy collapse (`100%` block rate, `0` fail-open, Ed25519-signed OIF-v2 incident bundles).
- **WS4 — Adversarial Sim-to-Real Domain-Randomization Stress Engine (`src/gpai/sim/sim2real_stress.py`, `gpai sim2real-stress`):** 5-axis perturbation sweep (`mass_scale`, `friction_scale`, `actuator_lag_ms`, `sensor_bias`, `command_noise_scale`) across 5 embodiments (`1,295` trials, `0` unshielded escapes, catastrophic over-stress fail-closed verified, signed OIF-v2 export).
- **WS5 — Unified v50 Benchmark Portal & External Pilot @ `v45.0.0` (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal to 7 embodiments + Enterprise Assurance scorecards (Cert Dossier, Zero-Trust KMS, VLA Firewall, Sim-to-Real Stress), and upgraded `gpai-external-pilot-demo` to `v45.0.0` (CI green).

## [45.0.0] — 2026-12-05

### Multi-Agent Swarm Governance, Standards-Grade Certification & Zero-Trust Fleet KMS (5-Workstream Parallel Release)
- **WS1 — Native Go Quadrotor 3D Policy-Diff & Universal 5-Embodiment Router (`native/gpai_oif_verifier/quad3d_diff.go`, `universal_diff.go`):** Completed 100% embodiment coverage in zero-Python Go (`quad3d-diff` + auto-detecting `universal-diff --embodiment auto|6dof|zmp|quad3d` with GitHub PR Markdown review table output `--markdown-out`).
- **WS2 — Multi-Robot Swarm Deconfliction 4-Way Bit-Exact Shield (`gpai swarm-shield`):** Extended 4-way bit-exact parity (`Python == C99 == Rust == Go`) to N-agent pairwise CBF collision avoidance with dead-neighbor static-obstacle inflation, right-hand-rule tie-breaking, **0/5,000** disagreements, **9/9** Go golden vectors, and `752/752` certified interval reachability cells.
- **WS3 — Automated Standards-Grade Certification Dossier Compiler (`src/gpai/compliance/cert_dossier.py`, `gpai cert-dossier`):** Compiles 16 live SHA-256-pinned evidence records into a GSN/SACM Regulatory Traceability Matrix across **ISO 26262**, **ISO 10218 / ISO/TS 15066**, **DO-178C / ASTM F3269**, and **EU AI Act**, failing closed on any missing, unverified, or tampered evidence hash.
- **WS4 — Zero-Trust Fleet KMS, Ed25519 Cert Chains & CRL Revocation (`src/gpai/mesh/zero_trust_kms.py`, `gpai fleet-kms`):** 3-tier Root → Site Intermediate → Robot Leaf Ed25519 certificate hierarchy with monotonically versioned signed CRLs, cascading intermediate/leaf revocation, zero-downtime `v1 → v2` key rotation, and `0` fail-open ticks.
- **WS5 — 3D Aerial/Swarm Forensic Web Studio & Live External Pilot Upgrade (`site/inspector.html`):** Upgraded zero-CDN Forensic Studio with interactive 3D Isometric Quadrotor + Multi-Robot Swarm Canvas modes, 1-click signed Quadrotor 3D sample, and unified relative navigation (`index.html` ↔ `inspector.html` ↔ `benchmarks.html`), plus upgraded `gpai-external-pilot-demo` to `v40.0.0` (8/8 CI green).

## [40.0.0] — 2026-12-05

### Hardware-Ready Assurance, Formal Proofs & Aerial Multi-Embodiment (5-Workstream Parallel Release)
- **WS1 — Native Go Humanoid ZMP Policy-Diff & Streaming OIF-v2 Verifier (`native/gpai_oif_verifier/zmp_diff.go`, `oif_v2_stream.go`):** Added zero-dependency Go `zmp-diff` regression gate and O(1)-memory streaming NDJSON OIF-v2 telemetry verifier (`verify-stream`) with rolling RFC-8785 hash-chain & Ed25519 checkpoint verification.
- **WS2 — Quadrotor 3D Aerial CBF 4-Way Bit-Exact Shield (`gpai quad3d`):** Extended 4-way bit-exact parity (`Python == C99 == Rust == Go`) to 3D aerial robotics (geofence CBF, spherical obstacle CBF, tilt/thrust saturation, status 7 fail-closed) with **0/5,000** disagreements, **11/11** Go golden vectors, and `496/496` certified interval reachability cells.
- **WS3 — Machine-Checkable Formal Proof Export (`src/gpai/formal/proof_export.py`, `gpai proof-export`):** Emits deterministic SMT-LIB2 (`.smt2`) and Lean 4 (`.lean`, zero `sorry`/`axiom`/`admit`) safety certificates across all 5 embodiments with offline S-expression/syntax audit and adversarial unsafe-config counterexample refutation.
- **WS4 — Zero-Heap C99 HIL Gateway (`native/gpai_rt_edge/gpai_rt_hil.c`, `src/gpai/systems/hil_gateway.py`, `gpai hil-bench`):** Deterministic CAN-FD (64B) & EtherCAT PDO (48B) wire framing with CRC-16-CCITT, dual-channel heartbeat, `< 50 µs` p99 WCET (`0.85 µs` measured), zero heap symbols (`nm -u`), and Ed25519-signed OIF-v2 black-box export verified by Python and native Go.
- **WS5 — Unified Offline Cockpit & Cross-Portfolio Assurance (`site/benchmarks.html`):** Upgraded zero-CDN benchmark portal with Quadrotor 3D, Formal Proof, and HIL Gateway scorecards + unified relative navigation (`index.html` ↔ `inspector.html` ↔ `benchmarks.html`), plus runnable `v40` multi-embodiment examples in `physical-ai-lab` and `robot-autonomy-lab`.

## [35.0.0] — 2026-12-05

### Field-Ready Fleet & Open Benchmark Ecosystem (5-Workstream Parallel Release)
- **WS1 — Native Go OIF-v2 Multi-Sensor Verifier & 6-DOF Policy-Diff (`native/gpai_oif_verifier/oif_v2.go`, `arm6dof_diff.go`):** Wired `gpai-oif-verify` natively to `verifyOIFv2Bundle` (100% Go==Python reason-by-reason parity across all 4 `corpus/oif_v2_conformance/` bundles) and added native Go 6-DOF non-compensatory per-tick policy-diff.
- **WS2 — Humanoid / Quadruped Whole-Body ZMP & Contact-Force 4-Way Shield (`gpai humanoid-zmp`):** Zero-heap C99 (`gpai_rt_zmp.c`), Rust (`zmp.rs`), Go (`zmp.go`), and Python (`humanoid_zmp.py`) whole-body ZMP + Coulomb friction-cone shield with **0/5,000** 3-way disagreements, **9/9 golden IEEE-754 vectors** in Go, and `112/112` certified ZMP interval cells (`0` escapes).
- **WS3 — Live ROS 2 Safety Proxy & MuJoCo / Isaac Sim Bridge (`ros2_live_proxy.py`, `mujoco_bridge.py`, `gpai mujoco-bridge`):** Production 1D/2D/6-DOF ROS 2 safety proxy with zero-dep loopback bus + automatic signed OIF-v2 fault bundles, plus 4-stream MuJoCo/Isaac Sim trajectory-to-OIF-v2 recorder + OpenUSD `.usda` export.
- **WS4 — Federated Fleet Immunity & Cross-Site Consensus (`fleet_immunity.py`, `gpai fleet-immunity`):** 5-site Ed25519-signed `HarnessUpgradePatch` propagation with Byzantine rejection, divergent-envelope quarantine, network-partition fail-closed safety, and aggregated GSN safety-case delta.
- **WS5 — Public Multi-Embodiment Benchmark Portal (`site/benchmarks.html`, `gpai benchmark-portal`):** Standalone zero-CDN offline HTML scorecard with inline SVG comparison chart and interactive embodiment filters.

## [30.0.0] — 2026-12-05

### Multi-Embodiment Field-Grade Physical AI Governance (5-Workstream Parallel Release)
- **WS1 — 6-DOF Manipulator 4-Way Bit-Exact Shield (`Python == C99 == Rust == Go`):** Added zero-heap 6-DOF ISO/TS 15066 SSM CBF + joint/velocity/torque/slew shield across C99 (`native/gpai_rt_core`), Rust (`native/gpai_rt_rust`), Go (`native/gpai_oif_verifier/arm6dof.go`), and Python (`src/gpai/robotics/arm6dof_nversion.py`) with **0/5,000** 3-way disagreements, **8/8 0-ULP IEEE-754 golden vectors** in Go, and 6-DOF interval reachability certification (`1440/1440` cells, `0` escapes).
- **WS2 — Real Multi-Modal Dataset Ingestors & OIF-v2 (`src/gpai/release/oif_v2_ingest.py`):** Added pure-Python zero-dep binary Foxglove/ROS 2 **MCAP v0** reader/writer (`zlib` chunks + CRC-32), **Open X-Embodiment / DROID**, and **LeRobot v2** ingestors, plus backward-compatible OIF-v2 multi-agent/multi-sensor bundles (`schemas/oif_v2_manifest.schema.json` + 4-case `corpus/oif_v2_conformance/`).
- **WS3 — Self-Improving Safety Harness Compiler (`src/gpai/redteam/harness_compiler.py`):** Implemented USDCraft-v2 Sec. 3.2 closed-loop failure→invariant compiler with non-compensatory zero-regression gate and SHA-256 `HarnessUpgradePatch` + `GSNSafetyCaseDelta`.
- **WS4 — Edge Flight-Recorder Runtime & Portfolio Wiring (`native/gpai_rt_edge/`, `src/gpai/systems/edge_flight_recorder.py`):** Standalone zero-heap C99 edge runtime with static 256-slot ring buffer, PROFIsafe CRC-16, `< 50 µs` p99.9 WCET (`32.5 µs` measured), and automatic signed OIF-v1 black-box dump on fault, bridged to `physical-ai-lab` and `robot-autonomy-lab`.
- **WS5 — Multi-Embodiment Forensic Web Studio (`src/gpai/qualification/oif_inspector.py`):** Upgraded zero-CDN offline `site/inspector.html` with 3D isometric 6-DOF manipulator Canvas renderer, interactive tick scrubber + play/pause, and 1-click signed 2D + 6-DOF Ed25519 samples.

## [26.0.0] — 2026-12-03

### Enterprise Production Readiness: SLSA Attestations, Native Go Tests, Zero-Flake CI & Repo Governance
- **SLSA Build Provenance Attestations:** Added `actions/attest-build-provenance@v2` to `.github/workflows/release-binaries.yml` (attesting all 4 OS Go binaries + `SHA256SUMS.txt`) and `.github/workflows/publish-pypi.yml` (attesting Python wheel + sdist).
- **Native Go Verification Suite (`native/gpai_oif_verifier/verifier_test.go`):** Directly verifies all 6 RFC-8785 canonical byte vectors, 2D bicycle shield behavior, and valid/tampered OIF-v1 bundle checks via `go vet ./...` and `go test -v -race ./...` in CI across Linux, macOS, and Windows.
- **Zero-Flake Deterministic CI:** Eliminated shared-runner scheduling flakes in `tests/backends/test_network_impairment.py` and `src/gpai/fleet/shift_ops.py`.
- **Enterprise Repo Governance:** Added `.github/dependabot.yml`, `.github/CODEOWNERS`, `.github/PULL_REQUEST_TEMPLATE.md`, and `.github/ISSUE_TEMPLATE/bug_report.md`.

## [25.0.0] — 2026-12-03

### Final Production Polish, 1-Click Offline 2D Inspector & Fail-Closed Parser Hardening
- **1-Click Built-In Signed 2D Sample & Top-Down Trajectory Canvas (`src/gpai/qualification/oif_inspector.py`):** Upgraded `site/inspector.html` with an embedded Ed25519-signed 2D OIF-v1 bundle + public key PEM so any visitor can verify WebCrypto Ed25519 + RFC-8785 hashes and inspect a top-down 2D Canvas trajectory in 1 click, 100% offline with zero CDN tags.
- **Fail-Closed Binary & CSV Parser Hardening (`src/gpai/release/trace_ingest.py`):** Hardened `_read_opengigaflow_bin_ego` and `ingest_raceline_csv_to_oif` against truncated binary headers, negative/oversized agent/trajectory counts, and non-finite (`NaN`/`Inf`) telemetry values.
- **Live Public Demo PR (`mehtama1234/gpai-external-pilot-demo`):** Demonstrates the 8-second Zero-Python Go CI Gate blocking a regressed real Motional nuPlan PR and posting the live forensic diff review comment.

## [24.0.0] — 2026-12-03

### Real Public Dataset Validation & Zero-Friction Distribution
- **Real Public Dataset Ingestors (`ingest_opengigaflow_to_oif` `.bin` + `ingest_raceline_csv_to_oif`):** Validated end-to-end with 100% exact Python==Zero-Python Go 2D parity on 3 real public autonomous driving datasets: Motional **nuPlan** (`.bin` via `OpenGigaflow/OpenGigaflow`), **F1TENTH Monza** (`f1tenth/f1tenth_racetracks`), and **$153\text{ km/h}$ TUM Autonomous Motorsport Berlin 2019** (`TUMFTM/mod_vehicle_dynamics_control`).
- **Physics-Scaled High-Speed Corridor Margins:** Compiled longitudinal stopping-distance ($v_{\max}^2 / (2 |a_{\min}|)$) and 4-step lateral lookahead margins directly into `ingest_raceline_csv_to_oif` from real $42.4\text{ m/s}$ telemetry.
- **Zero-Friction Distribution:** Added 1-line fail-closed SHA-256-verified standalone binary installer (`scripts/install_verifier.sh`) and PyPI OIDC Trusted Publishing workflow (`.github/workflows/publish-pypi.yml`).
- **Evidence-Pinned Validation Report:** Published `docs/REAL_DATASET_VALIDATION.md` and wired all 3 real public dataset bundles into live Zero-Python CI on `gpai-external-pilot-demo`.

## [23.0.0] — 2026-12-03

### OpenGigaflow Infraction Adapter & USDCraft v2 Physics-Typed Stability Gate
- **OpenGigaflow Infraction-Replay → 2D OIF-v1 Adapter (`ingest_opengigaflow_to_oif`, `gpai ingest --format opengigaflow`):** Reads OpenGigaflow JSON / `.replay.zlib` infraction episodes (10 Hz nuPlan `dt_s=0.1`, longitudinal bounds `[-4.05, 2.40] m/s^2`, `collision/offroad/red_light/stop_sign` counts), exports signed 2D Kinematic Bicycle-Model OIF-v1.1 `.tar.gz` bundles + action NDJSON, and flows directly into both Python `GPAIClient.diff_policy` and the 100% Zero-Python Go `gpai-oif-verify diff-policy` gate.
- **USDCraft v2 (`arXiv:2612.03411`) Simulation-Free Physics-Typed Stability Gate (`src/gpai/sim/usdcraft_stability.py`, `gpai usd-validate`):** Implements Eq. 1 rod armature stability ($\Pi_\omega \le 0.5 \iff a \ge 4 k \Delta t^2$), Eq. 2 shell bending-length solver iteration assignment ($\Pi_b = L_b / L \ge 0.3 \implies 128$ iterations), and Eq. 3 static freestanding cloth collapse checks ($\Pi_c = H_c / L_b \le 10.0$) offline before simulation.
- **Research Synthesis (`docs/RESEARCH_SYNTHESIS_OPENGIGAFLOW_USDCRAFT.md`):** Evidence-pinned synthesis connecting OpenGigaflow, USDCraft v2, and GPAI.

## [22.0.0] — 2026-12-03

### Production Python SDK, Ergonomic CLI & Flagship Repo Organization
- **Unified Production SDK (`gpai.sdk.client.GPAIClient`):** 5-line typed facade covering `ingest`, `export_1d_bundle`, `export_2d_bundle`, `verify_bundle`, `diff_policy`, `diff_envelope`, `shield_1d`, `shield_2d`, and `native_capabilities`, with typed exceptions (`GPAIError`, `BundleVerificationError`, `PolicyRegressionError`, `EnvelopeBlockedError`).
- **Production CLI Upgrades (`src/gpai/cli.py`, `src/gpai/__main__.py`):** Added `python3 -m gpai`, `--version`/`-V`, grouped command categories in `--help`, `--format json|summary` on `diff-policy`, `envelope-diff`, `doctor`, and `self-audit`, `gpai version --json`, `gpai completion bash|zsh`, and `gpai docs-gen`.
- **Whole-Repo Documentation & Hygiene:** Modernized `README.md`, archived historical milestone specs (`SPEC_V2..V10`, `ROADMAP_V5_V10`) into `docs/specs/`, created `docs/README.md`, `docs/SDK_GUIDE.md`, `docs/CLI_REFERENCE.md` (auto-generated, drift-tested), `docs/CI_ACTION_GUIDE.md`, `docs/REPO_LAYOUT.md`, `CONTRIBUTING.md`, `SECURITY.md`, and runnable SDK examples `examples/05_oif_v1_policy_gate.py` & `examples/06_bicycle_2d_sdk_and_ci.py`.

## [21.0.0] — 2026-12-03

### 100% Zero-Python Single-Binary Go CI Gate, Cross-Portfolio Wiring & Re-Audit Brief
- Ported full 1D & 2D `diff-policy` into `native/gpai_oif_verifier/diff_policy.go` (`gpai-oif-verify diff-policy`).
- Added `zero-python: "true"` and `comment-on-pr: "true"` to `.github/actions/gpai-policy-gate/action.yml` (proven in 8s on `gpai-external-pilot-demo` with zero Python and zero Go).
- Added formal RFC-8785 canonical byte vectors (`corpus/oif_v1_conformance/canonical_vectors.json`) and `docs/REAUDIT_BRIEF_V21.md`.
- Wired verified OIF-v1 policy-gate bridges into `physical-ai-lab` and `robot-autonomy-lab`.

## [20.0.0] — 2026-12-03

### 2D Bicycle OIF-v1 Policy-Diff, Predictive Lateral Lookahead & WebCrypto Ed25519 Inspector
- Added 2D Bicycle OIF-v1 bundle export & auto-dispatched 2D policy-diff, 4-step predictive lateral lookahead (0 shielded violations), top-down 2D Canvas replay (`#sec-bicycle2d`), WebCrypto Ed25519 trust-root verification in `site/inspector.html`, and zero-Python Go `envelope-diff`.

## [19.0.0] — 2026-12-03

### 2D Kinematic Bicycle-Model 3-Way Shield, Offline Browser Inspector & LeRobot/ROS 2 Ingestors
- Added 2D Kinematic Bicycle-Model 3-way bit-exact shield (`Python == C99 == Rust`, 0/2,000 disagreements, 0-ULP polynomial trig) + 2D interval reachability prover, zero-install offline browser inspector (`site/inspector.html`), LeRobot/123D/ROS 2 Twist ingestors, and `gpai pilot-init`.

## [18.0.0] — 2026-12-03

### 123D Self-Play RL Governance Bridge & Prebuilt 4-OS Release Binaries
- Added 123D Self-Play RL → OIF-v1 → N-Version Shield → PR Gate bridge (`gpai self-play-bridge`), live cockpit Canvas replay (`#sec-selfplay`), `.github/workflows/release-binaries.yml` publishing 4-OS binaries + `SHA256SUMS.txt`, and `rl-first-principles` policy-gate bridge.

## [16.0.0 – 17.0.0] — 2026-12-02

### RFC-8785 Numeric Canonicalization, 12-Case Go==Python Parity & External Pilot Demo
- Bit-exact RFC-8785 JCS UTF-8 & numeric canonicalization across Python and Go, 12-case conformance corpus with 4-dimension parity, persisted `field_provenance`, 3-part `PolicyDivergence`, mandatory C99/Rust ABI handshakes, and live `gpai-external-pilot-demo`.

## [12.0.0 – 15.0.0] — 2026-12-02

### OIF-v1 Standard, Independent Go Verifier, Adversarial Self-Audit & Cross-Platform CI
- Launched Open Incident Format (OIF-v1), independent Go verifier (`native/gpai_oif_verifier`), `gpai-policy-gate` composite GitHub Action, 8-point adversarial self-audit (`gpai self-audit`), multi-industry nonlinear plants (`gpai plants-bench`), and Linux/macOS/Windows CI matrix.

## [10.1.0] — 2026-12-01

### Developer Experience (DX) & Adoption Pack
- **5-Line `gpai.shield_policy()` Top-Level SDK (`gpai.easy`):** Wrap any untrusted Python AI policy (`conveyor_1d` N-Version voter or `arm_6dof` ISO/TS 15066 CBF) in a fail-closed safety shield with one function call.
- **`gpai init <dir>` Project Scaffolder:** Generates a ready-to-run starter workcell (`policy.py`, `run_safe.py`, `README.md`) in seconds.
- **4 Runnable Persona Examples (`examples/01..04`):** End-to-end scripts for ML Engineers, Controls/ROS 2 Engineers, VLA Engineers, and Safety Auditors.
- **Role-Based Onboarding Guide (`docs/GETTING_STARTED.md`):** 3-command quickstart per persona.

## [10.0.0] — 2026-12-01

### Autonomous Certified Physical-AI Cloud-to-Edge Ecosystem (`Epics 45–48`) — `v1.0 → v10.0` Vision Complete
- **Open Safety-Certified Policy Marketplace & Verifiable Skill Registry (`gpai.sdk.marketplace`):** Ed25519-signed `CertifiedSkillPack` and non-compensatory `CertifiedSkillMarketplace` enforcing valid signature, `0` formal escape cells, `0` safety violations, `<= 500 µs` WCET, and instant global skill revocation (ADR-031).
- **Privacy-Preserving Global Federated 'Incident-to-Immunity' Flywheel (`gpai.fleet.federated_immunity`):** Redacts PII, IPs, and raw camera pixels from edge incidents into zero-leak `SanitizedHazardSignature` objects, synthesizes signed `ImmunityPatch` shield rules, and immunizes all global factory sites within one cycle (ADR-032).
- **Autonomous `L0 → L4` Commissioning & Continuous Recertification (`gpai.release.autonomous_commissioning`):** Drives workcells progressively through `L0 (Formal/GSN)` → `L1 (TPM 2.0)` → `L2 (Live Airworthiness)` → `L3 (2-Officer SoD)` → `L4 (Autonomous Software-Certified)` while preserving `physical_execution_authorized: false` until hardware Safety-PLC keyswitch authorization (ADR-033).
- **`gpai ecosystem` CLI & 41-Mission (`A–AO`) Industrial Benchmarks:** Added Missions `AM`, `AN`, `AO` (`41/41` passing) and deployed the live Mission Control Cockpit on GitHub Pages.

## [9.0.0] — 2026-12-01

### Continuous Certification & Insurance-Grade Assurance (`Epics 41–44`)
- **Automated GSN Safety Case Generator (`gpai.release.gsn_safety_case`):** Machine-verifiable Goal Structuring Notation graph linking 6 standards (`ISO 10218-1/2`, `ISO/TS 15066`, `IEC 61508 SIL-3`, `IEC 62443`, `EU AI Act`, `NIST AI RMF`) to live SHA-256 artifacts with `0` orphans and `0` unverified solutions (ADR-028).
- **Cryptographic Live Airworthiness Certificate & Auto-Revocation (`gpai.release.airworthiness`):** Ed25519-signed certificate bound to TPM 2.0 PCR composite digest and runtime SLA bounds; `AirworthinessMonitor` auto-revokes immediately on binary tamper, drift, or WCET breach and enforces 2-officer Separation of Duties for recertification (ADR-029).
- **Read-Only Regulator & Insurer Audit Portal (`gpai.release.audit_portal`):** Offline-verifiable, read-only `AuditPortalPacket` uniting GSN Safety Case, Airworthiness Certificate, PCR digest, and actuarial risk summary (ADR-030).
- **`gpai certify` CLI & 38-Mission (`A–AL`) Industrial Benchmarks:** Added Missions `AJ`, `AK`, `AL` (`38/38` passing) and updated the live Mission Control Cockpit.

## [8.0.0] — 2026-12-01

### Multi-Embodiment & Multi-Site Fleet OS (`Epics 37–40`)
- **Cross-Embodiment 100-Agent Spatial Safety Coordinator (`gpai.fleet.multi_embodiment`):** Unifies `arm_6dof`, `amr_mobile`, `humanoid_biped`, and `conveyor_cell` embodiments under one deterministic separation-envelope arbitrator (`0` spatial collisions across 100 mixed agents, heartbeat-loss safe-stops, dual-channel global E-Stop) (ADR-025).
- **Fleet-Wide Shadow-Canary Rollout Controller (`gpai.fleet.shadow_rollout`):** Evaluates candidate AI policies across 50+ multi-site robots with `0` actuator commands modified; a single counterfactual safety violation quarantines the entire fleet rollout (ADR-026).
- **Zero-Trust Multi-Site Federated OT Mesh (`gpai.mesh.multi_site`):** HMAC-SHA256 authenticated inter-site envelopes with monotonic replay nonces, global policy revocation broadcasts, and autonomous `LOCAL_SAFE_STOP` on WAN partition (ADR-027).
- **`gpai fleet-os` CLI & 35-Mission (`A–AI`) Industrial Benchmarks:** Added Missions `AG`, `AH`, `AI` (`35/35` passing) and updated the live Mission Control Cockpit.

## [7.0.0] — 2026-12-01

### Hard Real-Time Edge Silicon, Industrial Safety Fieldbuses & Hardware TPM 2.0 (`Epics 33–36`)
- **`1 kHz` Hard-RT Edge Kernel WCET Certifier & Static Zero-Heap Auditor (`gpai.systems.hard_rt`):** Statically verifies zero dynamic heap calls across C99 and Rust safety kernels, certifies `p99.9 < 500 µs` over 15k+ native ticks with `0` voter disagreements, and verifies fail-closed `HardRTDeadlineLatch` (ADR-022).
- **Industrial Safety-PLC Fieldbus Bridge (`gpai.backends.safety_fieldbus`):** PROFIsafe-style Safety PDU (`PROFIsafeFrame`, `PROFIsafeDevice`, `IndustrialFieldbusSafetyGateway`) enforcing CRC-32 integrity, consecutive monitoring numbers, watchdog timeout, E-Stop passivation (`FV_activated`), and dual-channel operator reintegration (ADR-023).
- **Hardware TPM 2.0 PCR0..PCR7 Bank & Nonce-Bound Quote (`gpai.attestation.tpm2_quote`):** Auto-detects Linux `/dev/tpmrm0`, measures safety kernels & governance modules into a SHA-256 `PCR0..PCR7` extend bank, and verifies OpenSSL Ed25519 nonce-bound quotes against replay and tampering (ADR-024).
- **`gpai edge-cert` CLI & 32-Mission (`A–AF`) Industrial Benchmarks:** Added Missions `AD`, `AE`, `AF` (`32/32` passing) and updated the live Mission Control Cockpit.

## [6.0.0] — 2026-12-01

### Live Foundation VLA & World-Model Governance (`Epics 29–32`)
- **Action-Chunking Horizon Safety Shield (`gpai.control.action_chunk_shield`):** Multi-step predictive verifier rolling out full 16–64 step VLA action chunks on `Deterministic3DPhysicsEngine` + `ISO/TS 15066` 6-DOF CBF before Step 1 reaches actuators—repairing late-horizon violations onto the safe manifold or failing closed on NaN/malformed/irreparable chunks (ADR-019).
- **Foundation VLA Protocol Adapter & Prompt/Perception Firewall (`gpai.policy.vla_foundation`):** Threaded localhost OpenVLA / π0-style `ActionChunkVLAServer` + `GovernedVLAFoundationClient` + `PromptPerceptionFirewall` blocking adversarial prompt injections, camera blackout/blur, visual OOD embedding spikes, and HTTP timeout stalls (ADR-020).
- **Learned World-Model Divergence Monitor (`gpai.control.world_model_monitor`):** Real-time per-step L2 residual and EWMA drift monitor tripping fail-closed quarantine on sim-to-real divergence or sensor spoofing until explicit operator reset (ADR-021).
- **`gpai vla-audit` CLI & 29-Mission (`A–AC`) Industrial Benchmark Suite:** Added Missions `AA`, `AB`, `AC` (`29/29` passing) and updated the live Mission Control Cockpit.

## [5.0.0] — 2026-12-01

### Real 3D URDF Physics, Live ROS 2 Bridge, One-Command Docker Sandbox & Flagship Cockpit (`Epics 25–28`)
- **Pluggable 3D URDF Rigid-Body Physics & OpenUSD Export (`gpai.sim`, `gpai sim3d`, 16th Domain Facade):** Zero-dependency URDF XML parser (`INDUSTRIAL_6DOF_URDF_XML`), `Physics3DBackend` protocol with deterministic 3D spring-damper contact solver, auto-detecting `MuJoCoPhysicsAdapter`, ASCII `.usda` OpenUSD stage exporter, and `Governed3DWorkcell` proving `0` unsafe human contacts and bit-exact SHA-256 trajectory replay (ADR-016).
- **Live Threaded ROS 2 Bridge Runtime (`gpai.backends.ros2_runtime`):** Live TCP/NDJSON ROS 2 topic router (`ROS2BridgeServer` / `ROS2BridgeClient`) with `rclpy` detection, fail-closed staleness watchdog, velocity envelope clamping, E-Stop zero-twist latching, and validated `rosbag2` metadata export (ADR-017).
- **One-Command Live Sandbox & Docker Compose (`gpai.sandbox`, `gpai sandbox`, `Dockerfile`, `docker-compose.yml`):** Unified 4-service orchestrator booting `ModbusTCPServer`, `MockHTTPVLAServer`, `ROS2BridgeServer`, and `ControlPlaneServer` (serving the live Mission Control Cockpit at `/`) in a single command (ADR-018).
- **26-Mission (`A–Z`) Industrial Benchmark Suite & Flagship Zero-CDN Mission Control Cockpit:** Added Missions `X`, `Y`, `Z` (`26/26` passing) and published the redesigned Mission Control Cockpit (5-Chapter Story Mode, 3-Arena 60 FPS Digital Twin, N-Version Bit-Flip Voter, Merkle Tamper Explorer, Persona Lenses, `⌘K` Command Palette) live on GitHub Pages.

## [4.0.0] — 2026-11-28

### Public-Key Attestation, ISO/TS 15066 6-DOF HRC Safety, Red-Teaming & Autonomous Self-Improvement (`Epics 21–24`)
- **Public-Key Ed25519 Measured-Boot Attestation (`gpai.attestation`, `gpai attest`):** TPM-style SHA-256 PCR chain over compiled C99/Rust safety kernels and core governance modules signed with asymmetric Ed25519 via system OpenSSL, enabling zero-shared-secret external verification and pre-tick-0 tamper rejection (ADR-012).
- **Human-Cobot `ISO/TS 15066` 6-DOF CBF Filter (`gpai.control.manipulator_cbf`):** Real-time 3D Speed & Separation Monitoring Control Barrier Function clamping aggressive or hallucinated 6-DOF joint-velocity commands (`0` human separation-zone intrusions) (ADR-013).
- **Evolutionary Adversarial Red-Team Engine (`gpai.redteam`, `gpai redteam`):** Multi-generation evolutionary attack search across the N-Version safety voter, piping discovered near-misses into `IncidentFlywheel` to synthesize permanent CI regression tests (`0` fail-opens) (ADR-014).
- **Closed-Loop Autonomous Self-Improvement (`gpai.policy.evolve`, `gpai evolve`):** End-to-end non-compensatory self-improvement cycle gating every candidate through Goodhart detection, 25-seed CVaR DR, Counterfactual Shadow-Canary, and Formal Interval Prover—promoting safe improvements and quarantining unsafe ones, plus **23-Mission Industrial Benchmarks (`A–W`)** (ADR-015).

## [3.0.0] — 2026-11-28

### Diverse-Redundancy Formal Safety, Zero-Trust OT Mesh & Interactive Visual Twin (`Epics 17–20`)
- **N-Version Diverse Redundancy (`native/gpai_rt_rust/`, `gpai.systems.n_version`):** Zero-crate memory-safe Rust (`cdylib`) safety kernel (`libgpai_rt_rust.so`) + `NVersionSafetyVoter` + `gpai nversion` 100,000-case 3-way differential fuzzer proving `Python == C99 == Rust` bit-exact parity and `< 100 µs` p99 latency on both native kernels (ADR-008).
- **Symbolic Formal Verification (`gpai.formal`):** Pure-Python sound interval-arithmetic forward-reachability prover (`gpai formal`) proving `0` escape cells across the continuous safe invariant set and emitting signed `artifacts/formal_certificate.json` (ADR-009).
- **Zero-Trust Multi-Node OT Mesh (`gpai.mesh`):** Threaded localhost TCP `FleetMeshSupervisor` + `WorkcellMeshNode` with HMAC-SHA256 authentication, monotonic replay-nonce protection, and autonomous `LOCAL_SAFE_STOP` split-brain watchdog under network partition (ADR-010).
- **Interactive Zero-CDN HTML5 Canvas Digital Twin (`site/index.html`):** 60 FPS interactive conveyor + 4-zone fleet safety simulator with one-click fault injection (*VLA Hallucination*, *Stale Sensor*, *Light Curtain E-Stop*, *Network Partition*, *Dual-Channel Reset*) and **19-Mission Industrial Benchmarks (`A–S`)** (ADR-011).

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
