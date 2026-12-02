# ADR-016: Pluggable 3D URDF Rigid-Body Physics, MuJoCo Adapter & OpenUSD Stage Export

- **Status:** Accepted (`v5.0.0`)
- **Context:** Moving beyond analytic 2D plants requires real URDF robot descriptions, 3D contact-force envelopes, and OpenUSD/MuJoCo interoperability without breaking zero-GPU deterministic CI.
- **Decision:** Introduce `gpai.sim` (`urdf_loader.py`, `physics3d.py`) with a stdlib URDF XML parser, a `Physics3DBackend` protocol, a deterministic 3D spring-damper contact solver, an auto-detecting `MuJoCoPhysicsAdapter`, and an ASCII `.usda` OpenUSD exporter coupled to the `ISO/TS 15066` 6-DOF CBF filter.
- **Consequences:** Enables bit-exact 3D human-entry verification (`Mission X`) with zero external dependencies while supporting drop-in MuJoCo / Isaac Sim workflows.
