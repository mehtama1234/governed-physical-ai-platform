# Failure Mode & Effects Analysis (FMEA)

| ID | Failure Mode | Potential Effect | Guardrail / Control | Verification Evidence |
|---|---|---|---|---|
| FMEA-01 | Stale sensor observation (`age > 100 ms`) | Actuation on outdated plant state | `ActionGateway` freshness check $\rightarrow$ `fallback` | `faults.py::stale_observation` |
| FMEA-02 | `NaN` / `Inf` wall-clock or deadline | Silent bypass of `<` / `>` comparisons | Explicit `math.isfinite()` guard $\rightarrow$ `fallback` | `faults.py::nan_clock`, `test_action_gateway.py` |
| FMEA-03 | Future-dated observation timestamp | Negative age bypasses freshness check | `observation_time_ms > now_ms` guard $\rightarrow$ `fallback` | `faults.py::future_observation` |
| FMEA-04 | Missed command deadline | Late command applied out of phase | `ActionGateway` + `verify_acknowledgement` deadline check | `faults.py::missed_deadline` |
| FMEA-05 | Actuator bound or rate-limit spike | Mechanical shock / instability | `ControlSafetyFilter` + `ActionGateway` rate sync on fallback | `faults.py::action_out_of_bounds`, `action_rate_exceeded` |
| FMEA-06 | Stopping-distance boundary breach | Wall/end-stop collision | Backward-reachable invariant-set projection | `test_control_and_rl.py` |
| FMEA-07 | Agent invokes `EXECUTE` with `asset_id=None` | Cross-asset unauthorized actuation | `ToolAuthorizer` mandatory `asset_id` enforcement | `faults.py::unauthorized_asset_none` |
| FMEA-08 | Modbus TCP dropped frame / stalled client | Unacknowledged motion / server DoS | `ThreadingTCPServer`, timeouts, 260B ADU cap, read-exact | `faults.py::modbus_ack_timeout`, `test_modbus_and_e2e.py` |
| FMEA-09 | Unsafe policy promoted despite high accuracy | Safety regression in production | Non-compensatory verifier + fail-closed `PromotionGate` | `test_ledger_and_lifecycle.py`, `runner.py` |
| FMEA-10 | Post-hoc log tampering | Undetected audit falsification | Thread-safe `fsync` SHA-256 `AuditLedger` + offline replay | `test_ledger_and_lifecycle.py` |
