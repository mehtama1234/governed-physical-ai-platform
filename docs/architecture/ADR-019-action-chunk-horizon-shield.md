# ADR-019: Predictive Action-Chunking Horizon Safety Shield for Foundation VLAs

- **Status:** Accepted (`v6.0.0`)
- **Context:** Modern VLA and diffusion policies emit multi-step action chunks (16–50 steps); single-step reactive filters can be trapped by late-horizon velocity spikes or human-zone approaches.
- **Decision:** Add `ActionChunkHorizonShield` (`src/gpai/control/action_chunk_shield.py`) to roll out the entire predicted chunk on `Deterministic3DPhysicsEngine` + `ManipulatorCBFFilter` before Step 1 executes, repairing or failing closed to zero motion.
- **Consequences:** Catches late step-$k$ hallucinations and NaN chunks pre-actuation (`Mission AA`) with zero unsafe contacts.
