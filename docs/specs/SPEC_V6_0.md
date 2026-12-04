# v6.0.0 Technical Specification — Live Foundation VLA & World-Model Governance

## Scope & Epics
1. **Epic 29 (`ADR-019`) — Action-Chunking Horizon Safety Shield (`gpai.control.action_chunk_shield`):**
   - Simulates entire 16–64 step predicted 6-DOF VLA action chunks forward on the 3D URDF physics engine + `ISO/TS 15066` CBF before Step 1 reaches actuators.
   - Repairs late-horizon violations onto the safe manifold or rejects malformed/NaN/irreparable chunks fail-closed to zero motion.
2. **Epic 30 (`ADR-020`) — Foundation VLA Protocol Adapter & Prompt/Perception Firewall (`gpai.policy.vla_foundation`):**
   - `PromptPerceptionFirewall` blocking adversarial prompt-injection overrides, camera blackout/blur, and out-of-distribution (OOD) visual embeddings.
   - `ActionChunkVLAServer` (threaded localhost OpenVLA / π0-style `POST /v1/predict_chunk` server) and `GovernedVLAFoundationClient` enforcing firewall + timeout budget + predictive horizon shield.
3. **Epic 31 (`ADR-021`) — Learned World-Model Divergence Monitor (`gpai.control.world_model_monitor`):**
   - Tracks per-step L2 prediction error, EWMA residual drift, and consecutive breaches between predicted and measured states; trips fail-closed quarantine on sim-to-real drift or sensor spoofing.
4. **Epic 32 — `gpai vla-audit` CLI & 29-Mission (`A–AC`) Industrial Benchmark Suite:**
   - Adds `Mission AA` (Action-Chunk Horizon Shield), `Mission AB` (VLA Prompt-Injection & Visual-OOD Firewall), and `Mission AC` (World-Model Divergence Quarantine) → `29/29` benchmarks passing.
