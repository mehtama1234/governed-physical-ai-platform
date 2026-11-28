# ADR-002: Physics-Informed Surrogate & Invariant-Set Control Filter

## Status
Accepted

## Context
End-to-end learned policies can propose accelerations that lie inside instantaneous actuator bounds (`|u| <= u_max`) yet drive the plant into states from which no bounded braking control can prevent boundary collision.

## Decision
1. **Physics-Informed Discrete Surrogate (`gpai.control.surrogate`):** Predicts next state `(x_{k+1}, v_{k+1})` under damped translational dynamics and measures actual prediction residuals against observed plant states on every step (catching long-horizon model mismatch rather than relying on one-step training loss).
2. **Control-Invariant Set Projection (`gpai.control.safety_filter`):** Checks whether the predicted next state satisfies the stopping-distance invariant set `x' ± v'^2 / (2 u_brake) ∈ [x_min, x_max]`. Unsafe proposals are projected onto the nearest feasible safe acceleration before reaching `ActionGateway`.

## Consequences
- Separates *performance optimization* (Layer 1 policy) from *physical invariance* (Layer 2 control filter) and *governance/timing* (Layer 3 harness).
