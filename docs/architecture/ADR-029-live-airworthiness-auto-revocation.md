# ADR-029: Cryptographic Live Airworthiness Certificate & Auto-Revocation

- **Status:** Accepted (`v9.0.0`)
- **Context:** Static point-in-time certificates do not protect against runtime drift, binary tampering, or latency regressions.
- **Decision:** Add `issue_airworthiness_certificate` and `AirworthinessMonitor` (`src/gpai/release/airworthiness.py`) signing certificates with Ed25519, auto-revoking on PCR/WCET/drift breaches, and requiring dual-officer Separation of Duties to recertify (`Mission AK`).
- **Consequences:** Converts safety certification into a live, fail-closed cryptographic control.
