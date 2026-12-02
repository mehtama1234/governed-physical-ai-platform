# ADR-032: Privacy-Preserving Global Federated 'Incident-to-Immunity' Flywheel

- **Status:** Accepted (`v10.0.0`)
- **Context:** An incident on one robot in one factory should harden every connected robot globally without leaking proprietary camera feeds, IP addresses, or operator PII.
- **Decision:** Add `sanitize_incident` and `GlobalImmunityFlywheel` (`src/gpai/fleet/federated_immunity.py`) to redact PII/IPs/pixels and broadcast signed `ImmunityPatch` shield rules to all global sites (`Mission AN`).
- **Consequences:** Turns every edge near-miss into immediate, privacy-preserving fleet-wide immunity.
