# ADR-025: Cross-Embodiment 100-Agent Spatial Safety Coordinator

- **Status:** Accepted (`v8.0.0`)
- **Context:** Industrial facilities deploy heterogeneous robots (6-DOF arms, AMRs, bipedal humanoids, conveyors) on shared floors; single-embodiment zone locks do not scale to 100+ concurrent mixed agents.
- **Decision:** Add `MultiEmbodimentFleetCoordinator` (`src/gpai/fleet/multi_embodiment.py`) enforcing embodiment-specific safety radii, deterministic conflict deferral, heartbeat-loss safe-stops, and global dual-channel E-Stop (`Mission AG`).
- **Consequences:** Proves `0` spatial collisions across 100 mixed agents under partition chaos.
