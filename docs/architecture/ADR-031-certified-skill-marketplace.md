# ADR-031: Open Safety-Certified Skill Marketplace & Verifiable Skill Registry

- **Status:** Accepted (`v10.0.0`)
- **Context:** Scaling Physical AI across vendors requires an open skill ecosystem where third-party policies can be shared only with cryptographic proof of formal safety and real-time latency.
- **Decision:** Add `CertifiedSkillPack` and `CertifiedSkillMarketplace` (`src/gpai/sdk/marketplace.py`) enforcing Ed25519 verification, non-compensatory admission (`0` escapes, `0` violations, `<= 500 µs`), and global revocation (`Mission AM`).
- **Consequences:** Prevents tampered or unsafe skills from ever entering the global registry.
