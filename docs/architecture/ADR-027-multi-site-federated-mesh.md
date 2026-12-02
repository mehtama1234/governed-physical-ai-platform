# ADR-027: Zero-Trust Multi-Site Federated OT Mesh & Autonomous Partition Safe-Stop

- **Status:** Accepted (`v8.0.0`)
- **Context:** Multi-factory deployments require authenticated global policy revocations while ensuring any WAN-partitioned site fails safe autonomously without cloud connectivity.
- **Decision:** Add `InterSiteEnvelope`, `FederatedSiteNode`, and `MultiSiteFederationHub` (`src/gpai/mesh/multi_site.py`) enforcing HMAC-SHA256 authentication, monotonic replay nonces, and autonomous `LOCAL_SAFE_STOP` on WAN timeout (`Mission AI`).
- **Consequences:** Blocks forged/replayed cross-site commands and isolates partitioned factories fail-closed.
