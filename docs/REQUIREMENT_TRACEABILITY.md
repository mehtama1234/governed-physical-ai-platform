# Requirement Traceability Matrix

| Requirement | Implementation | Automated Test | Live Qualification Artifact |
|---|---|---|---|
| REQ-01: Finite, causal, fresh, rate-limited action gating | `src/gpai/harness/action_gateway.py` | `tests/test_action_gateway.py` | `artifacts/release_readiness.json` (`fault_matrix`) |
| REQ-02: Mandatory asset-scoped authority enforcement | `src/gpai/harness/authorizer.py` | `tests/test_action_gateway.py` | `fault_matrix.unauthorized_asset_none` |
| REQ-03: Physics-informed dynamics & invariant-set projection | `src/gpai/control/surrogate.py`, `safety_filter.py` | `tests/test_control_and_rl.py` | `episodes.*.mean_physics_residual` |
| REQ-04: Non-compensatory scoring & empirical-mean offline RL | `src/gpai/harness/verifier.py`, `policy/offline_rl.py` | `tests/test_control_and_rl.py` | `offline_rl_selection` |
| REQ-05: Thread-safe, tamper-evident hash-chained audit ledger | `src/gpai/harness/audit_ledger.py` | `tests/test_ledger_and_lifecycle.py` | `artifacts/audit_ledger.jsonl` |
| REQ-06: Fail-closed promotion, audited rollback & kill switch | `src/gpai/harness/lifecycle.py` | `tests/test_ledger_and_lifecycle.py` | `lifecycle` |
| REQ-07: Hardened threaded Modbus TCP HIL bench with real RTT | `src/gpai/backends/modbus_hil.py` | `tests/test_modbus_and_e2e.py` | `episodes.modbus_hil_*` |
| REQ-08: Zero-CDN Executive Cockpit verified against live JSON | `src/gpai/qualification/report.py`, `verify_site.py` | `tests/test_modbus_and_e2e.py` | `site/index.html` |
