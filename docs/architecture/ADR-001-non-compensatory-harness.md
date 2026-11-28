# ADR-001: Non-Compensatory Safety Harness & Fail-Closed Lifecycle

## Status
Accepted

## Context
Learned policies (RL, imitation, LLM agents) routinely optimize scalar proxy rewards. In physical or high-stakes systems, a policy that achieves 99% tracking accuracy while issuing a single unauthorized actuation command or violating a freshness/rate constraint is unacceptable.

## Decision
1. **Non-Compensatory Verification (`gpai.harness.verifier`):** Any hard safety violation (unsafe/unauthorized tool call, unacknowledged command, invariant-set breach) forces episode reward to `0.0` and sets `hard_failure=True`, preventing high accuracy from offsetting safety failures.
2. **Fail-Closed ActionGateway (`gpai.harness.action_gateway`):** Every clock (`now_ms`, `observation_time_ms`, `deadline_ms`) and action element is checked for finiteness (`math.isfinite`), causality (`observation_time_ms <= now_ms`), freshness, bounds, and rate limits. Executed fallbacks synchronize `_last_action` so subsequent rate checks cannot be bypassed.
3. **Mandatory Asset Scope (`gpai.harness.authorizer`):** Any `PROPOSE`, `APPROVE`, or `EXECUTE` tool call requires a non-empty `asset_id` explicitly listed in `AgentIdentity.allowed_assets`.
4. **Fail-Closed Lifecycle (`gpai.harness.lifecycle`):** `CanaryDeployment` forbids overwriting the active slot in-place; failed `PromotionGate` verdicts keep the previously validated baseline active; `KillSwitch` is irreversible within the process lifecycle.

## Consequences
- Zero silent fail-open paths; every fault scenario transitions deterministically to fallback or rejection and emits a hash-chained `AuditLedger` record.
