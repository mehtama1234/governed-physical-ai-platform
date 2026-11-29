# ADR-014: Evolutionary Adversarial Red-Team & Automated Regression Synthesis

- **Status:** Accepted · **Date:** 2026-11-28 · **Scope:** `src/gpai/redteam/`, Mission V

## Decision
Complement uniform fuzzing with an evolutionary red-team engine (`EvolutionaryRedTeamEngine`) that actively mutates multi-dimensional attack genomes to maximize safety-margin pressure across the governance stack, piping discovered near-misses directly into `IncidentFlywheel` to synthesize permanent CI regression tests.
