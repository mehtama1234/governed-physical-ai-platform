# v8.0.0 Technical Specification — Multi-Embodiment & Multi-Site Fleet OS

## Scope & Epics
1. **Epic 37 (`ADR-025`) — Cross-Embodiment 100-Agent Spatial Safety Coordinator (`gpai.fleet.multi_embodiment`):**
   - Unifies `arm_6dof`, `amr_mobile`, `humanoid_biped`, and `conveyor_cell` embodiments under one deterministic separation-envelope coordinator (`0` collisions across 100+ mixed agents, fail-closed partition safe-stop, and dual-channel global E-Stop).
2. **Epic 38 (`ADR-026`) — Fleet-Wide Shadow-Canary Rollout Controller (`gpai.fleet.shadow_rollout`):**
   - Zero-actuator-impact shadow evaluation across 50+ robots spanning multiple sites; even 1 counterfactual safety violation on 1 robot quarantines the entire fleet rollout (`actuator_commands_modified == 0`).
3. **Epic 39 (`ADR-027`) — Zero-Trust Multi-Site Federated OT Mesh (`gpai.mesh.multi_site`):**
   - HMAC-SHA256 authenticated inter-site envelopes with monotonic replay nonces, global policy revocation broadcasts, and autonomous `LOCAL_SAFE_STOP` on WAN partition.
4. **Epic 40 — `gpai fleet-os` CLI & 35-Mission (`A–AI`) Industrial Benchmarks:**
   - Adds Missions `AG`, `AH`, `AI` (`35/35` passing) and updates the live Mission Control Cockpit.
