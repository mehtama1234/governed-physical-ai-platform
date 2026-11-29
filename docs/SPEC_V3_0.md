# Technical Specification — Governed Physical AI Platform v3.0.0

> **Status:** Active Execution · **Baseline:** `v2.0.0` (`56/56` v1 streams, `16/16` V2–V5 epics, `500` tests, `15/15` benchmarks) · **Claim Boundary:** `physical_execution_authorized: false` in software/HIL qualification.

---

## 1. Four Visionary Pillars (`v3.0.0`)

1. **Pillar 1 (Epic 17) — N-Version Diverse Redundancy: Rust Safety Kernel + 3-Way Differential Fuzzing (`native/gpai_rt_rust/`, `gpai.systems.n_version`):**
   - Zero-crate, memory-safe Rust `cdylib` (`libgpai_rt_rust.so`) implementing the exact deterministic safety filter & 100k-tick latency profiler alongside C99 (`libgpai_rt.so`) and pure-Python reference.
   - `NVersionSafetyVoter` executes diverse kernels and fails closed on any discrepancy.
   - **Mission P:** 100,000-case 3-way differential fuzzing (`Python == C99 == Rust`) proving **100% bit-exact parity** and `< 100 µs` p99 latency on both native kernels.

2. **Pillar 2 (Epic 18) — Symbolic Formal Verification & Interval-Arithmetic Reachability Prover (`gpai.formal`):**
   - Pure-Python rigorous interval arithmetic (`Interval(lo, hi)`) partitioning the entire certified continuous operating box $(x, v) \in [-1.5, 1.5] \times [-2.0, 2.0]$ into continuous cells.
   - Proves forward invariance of the stopping-distance safe set under closed-loop discrete dynamics and emits signed `artifacts/formal_certificate.json`.
   - **Mission Q:** `0` unsafe escape cells across the entire continuous operating envelope.

3. **Pillar 3 (Epic 19) — Zero-Trust Multi-Node Distributed OT Mesh & Split-Brain Safety (`gpai.mesh`):**
   - Multi-socket localhost TCP `FleetMeshSupervisor` + independent `WorkcellMeshNode` clients using HMAC-SHA256 authenticated, nonce-protected, replay-resistant control envelopes.
   - **Zero-Trust OT:** Spoofed HMAC, tampered payload, and replayed nonces are rejected fail-closed (`0` accepted).
   - **Split-Brain Partition Safety:** Losing supervisor heartbeat for `> heartbeat_timeout_ms` autonomously drops each workcell into `LOCAL_SAFE_STOP` without waiting for central intervention.
   - **Mission R:** 3-node live TCP mesh + security attack rejection + split-brain partition safe-stop proof.

4. **Pillar 4 (Epic 20) — Interactive Zero-CDN HTML5 Canvas Digital-Twin & Fleet Visualizer (`site/index.html`):**
   - Interactive 60 FPS HTML5 Canvas simulator embedded in `site/index.html` visualizing the conveyor cart, stopping-distance invariant boundary, and 4-zone AMR fleet with one-click fault injection (*VLA Hallucination*, *Stale Sensor*, *Light Curtain E-Stop*, *Network Partition*, *Dual-Channel Reset*).
   - **Mission S:** Verifies interactive digital twin, Formal Safety Certificate badge, and N-Version parity badge in `site/index.html`.
