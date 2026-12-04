# v7.0.0 Technical Specification — Hard Real-Time Edge Silicon, Industrial Safety Fieldbuses & Hardware TPM 2.0

## Scope & Epics
1. **Epic 33 (`ADR-022`) — `1 kHz` Hard-RT Edge Kernel WCET Certifier & Static Zero-Heap Auditor (`gpai.systems.hard_rt`):**
   - Statically audits `native/gpai_rt_core/gpai_rt.c` and `native/gpai_rt_rust/src/lib.rs` for zero dynamic heap allocations.
   - Certifies `1 kHz` (`1,000 µs` period, `p99.9 < 500 µs`) WCET across both native kernels with `0` voter disagreements and fail-closed `HardRTDeadlineLatch`.
2. **Epic 34 (`ADR-023`) — Industrial Safety-PLC Fieldbus Bridge (`gpai.backends.safety_fieldbus`):**
   - Implements PROFIsafe-style Safety PDUs (`PROFIsafeFrame`, `PROFIsafeDevice`, `IndustrialFieldbusSafetyGateway`) enforcing CRC-32 integrity, consecutive monitoring numbers, watchdog timeout, E-Stop latch, and zero-energy `FV_activated` passivation until explicit dual-channel operator reintegration.
3. **Epic 35 (`ADR-024`) — Hardware TPM 2.0 PCR0..PCR7 Bank & Nonce-Bound Quote (`gpai.attestation.tpm2_quote`):**
   - Auto-detects `/dev/tpmrm0` hardware TPM 2.0, implements a SHA-256 `PCR0..PCR7` extend bank over compiled safety kernels and governance modules, and verifies OpenSSL Ed25519 nonce-bound `TPM2_Quote` objects against replay and binary tampering.
4. **Epic 36 — `gpai edge-cert` CLI & 32-Mission (`A–AF`) Industrial Benchmarks:**
   - Adds `Mission AD`, `Mission AE`, `Mission AF` (`32/32` passing) and updates the live Mission Control Cockpit.
