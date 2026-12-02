# ADR-021: Learned World-Model Divergence Monitor & Quarantine Gate

- **Status:** Accepted (`v6.0.0`)
- **Context:** Learned world models can silently diverge from physical reality due to sim-to-real drift, payload changes, or sensor spoofing.
- **Decision:** Add `WorldModelDivergenceMonitor` (`src/gpai/control/world_model_monitor.py`) tracking per-step L2 residual error, EWMA drift, and consecutive breach limits, tripping fail-closed quarantine until explicit operator reset.
- **Consequences:** Verified in `Mission AC` to catch sustained drift/spoofing immediately while allowing clean nominal operation.
