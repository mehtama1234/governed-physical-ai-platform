# ADR-033: Autonomous L0->L4 Commissioning & Continuous Recertification Orchestrator

- **Status:** Accepted (`v10.0.0`)
- **Context:** Industrial sites need a repeatable, cryptographically auditable progression from offline simulation (`L0`) to autonomous certified operation (`L4`) with strict human-in-the-loop Separation of Duties.
- **Decision:** Add `AutonomousCommissioningOrchestrator` (`src/gpai/release/autonomous_commissioning.py`) gating `L0 → L4` on GSN Safety Case, TPM 2.0 Quote, Live Airworthiness Certificate, and 2-officer SoD while keeping `physical_execution_authorized: false` in software (`Mission AO`).
- **Consequences:** Completes the end-to-end `v1.0 → v10.0` Governed Physical AI lifecycle.
