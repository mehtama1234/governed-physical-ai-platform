# v9.0.0 Technical Specification — Continuous Certification & Insurance-Grade Assurance

## Scope & Epics
1. **Epic 41 (`ADR-028`) — Automated Goal Structuring Notation (GSN) Safety Case Generator (`gpai.release.gsn_safety_case`):**
   - Builds a machine-verifiable GSN Assurance Case Graph (`Goal -> Strategy -> Sub-Goal -> Solution/Evidence`) linking 6 regulatory standards (`ISO 10218-1/2`, `ISO/TS 15066`, `IEC 61508 SIL-3`, `IEC 62443`, `EU AI Act`, `NIST AI RMF`) to live SHA-256 artifacts with `0` orphan goals and `0` unverified solutions.
2. **Epic 42 (`ADR-029`) — Cryptographic Live Airworthiness Certificate & Auto-Revocation (`gpai.release.airworthiness`):**
   - Ed25519-signed `AirworthinessCertificate` bound to TPM 2.0 PCR composite digest, GSN case digest, and SLA thresholds; `AirworthinessMonitor` auto-revokes immediately on binary tamper, drift, or WCET breach and requires 2-officer Separation of Duties to recertify.
3. **Epic 43 (`ADR-030`) — Read-Only Regulator & Insurer Audit Portal (`gpai.release.audit_portal`):**
   - Produces an offline-verifiable, read-only `AuditPortalPacket` uniting GSN Safety Case, Live Airworthiness Certificate, PCR digest, and actuarial risk summary (`physical_execution_authorized: false`).
4. **Epic 44 — `gpai certify` CLI & 38-Mission (`A–AL`) Industrial Benchmarks:**
   - Adds Missions `AJ`, `AK`, `AL` (`38/38` passing) and updates the live Mission Control Cockpit.
