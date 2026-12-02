# ADR-030: Read-Only Regulator & Insurer Audit Portal Packet

- **Status:** Accepted (`v9.0.0`)
- **Context:** External regulators and insurers require zero-trust, read-only verification of safety cases, boot integrity, and actuarial risk metrics without write access to production control planes.
- **Decision:** Add `build_regulator_audit_packet` (`src/gpai/release/audit_portal.py`) emitting a self-verifying, read-only `AuditPortalPacket` (`Mission AL`).
- **Consequences:** Enables instant offline third-party assurance and underwriting verification.
