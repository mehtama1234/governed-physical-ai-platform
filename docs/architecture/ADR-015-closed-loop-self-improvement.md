# ADR-015: Closed-Loop Non-Compensatory Self-Improvement Pipeline (`gpai evolve`)

- **Status:** Accepted · **Date:** 2026-11-28 · **Scope:** `src/gpai/policy/evolve.py`, Mission W

## Decision
Close the Slow Deliberative Loop with `ClosedLoopEvolutionEngine` (`gpai evolve`): every self-improved candidate policy must pass 4 stacked non-compensatory gates (Goodhart detection, 25-seed CVaR DR, Counterfactual Shadow-Canary, and Formal Interval Prover) before promotion; unsafe candidates are automatically quarantined.
