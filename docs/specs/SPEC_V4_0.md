# Technical Specification — Governed Physical AI Platform v4.0.0

> **Status:** Active Execution · **Baseline:** `v3.0.0` (`56/56` v1 streams, `20/20` V2–V3.0 epics, `505` tests, `19/19` benchmarks) · **Claim Boundary:** `physical_execution_authorized: false` in software/HIL qualification.

---

## 1. Four Visionary Pillars (`v4.0.0`)

1. **Pillar 1 (Epic 21) — Public-Key Ed25519 Measured-Boot Attestation (`gpai.attestation`, `gpai attest`):**
   - Computes TPM-style Platform Configuration Register (PCR) SHA-256 digests over compiled C99 (`libgpai_rt.so`), Rust (`libgpai_rt_rust.so`), core safety contracts, `ActionGateway`, and `ControlSafetyFilter`.
   - Signs canonical `AttestationQuote` with **asymmetric Ed25519** (system `openssl`, zero Python deps) so external auditors verify integrity with **only a public key**.
   - **Mission T:** Proves valid public-key verification, wrong-key rejection, and live binary/file tamper detection before tick 0.

2. **Pillar 2 (Epic 22) — Human-Cobot `ISO/TS 15066` 6-DOF Separation-Monitoring CBF Filter (`gpai.control.manipulator_cbf`):**
   - Real-time 6-DOF joint-space & task-space Control Barrier Function (CBF) filter enforcing **ISO/TS 15066 Speed & Separation Monitoring (SSM)** against a moving 3D human operator sphere.
   - Clamps/projects aggressive or hallucinated 6-DOF joint-velocity commands (`NaN`, high speed, direct human-approach) to enforce protective separation distance.
   - **Mission U:** `0` human separation-zone intrusions across adversarial moving-human trajectories.

3. **Pillar 3 (Epic 23) — Evolutionary Adversarial Red-Team Engine (`gpai.redteam`, `gpai redteam`):**
   - Multi-generation evolutionary search (mutation + crossover + elitism) hunting for worst-case compound fault genomes across `ActionGateway`, `UntrustedVLASandbox`, and `NativeRTBridge`.
   - Automatically pipes top near-miss genomes into `IncidentFlywheel` to synthesize permanent regression tests and DAgger episodes, emitting signed `artifacts/redteam_report.json`.
   - **Mission V:** `0` fail-opens across all evolutionary attack generations + automated regression test synthesis.

4. **Pillar 4 (Epic 24) — Closed-Loop Autonomous Self-Improvement Pipeline (`gpai.policy.evolve`, `gpai evolve`):**
   - Executes the complete safe self-improvement loop: rollout collection + red-team near-misses → candidate generation → 4 stacked non-compensatory gates (Goodhart detector + 25-seed CVaR DR + Counterfactual Shadow-Canary + Formal Interval Prover) → signed promotion of safe improved candidate & automatic quarantine of unsafe candidates.
   - **Mission W:** Proves safe candidate promotion and unsafe self-improvement quarantine in 1 auditable cycle.
