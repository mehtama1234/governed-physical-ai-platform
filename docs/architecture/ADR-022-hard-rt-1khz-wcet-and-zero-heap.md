# ADR-022: 1 kHz Hard Real-Time Edge Kernel WCET Certification & Static Zero-Heap Audit

- **Status:** Accepted (`v7.0.0`)
- **Context:** Edge industrial deployments (`ARM64` Jetson / `PREEMPT_RT` Linux / safety MCUs) require bounded `1 kHz` (`1 ms`) worst-case execution time and zero dynamic heap allocations in the hot-path safety kernels.
- **Decision:** Add `audit_native_zero_heap`, `HardRTDeadlineLatch`, and `run_hard_rt_edge_certification` (`src/gpai/systems/hard_rt.py`) certifying zero heap calls in C99/Rust sources and `p99.9 < 500 µs` across 15k+ native ticks (`Mission AD`).
- **Consequences:** Guarantees hard-RT determinism and fail-closed deadline-miss latching on every CI run.
