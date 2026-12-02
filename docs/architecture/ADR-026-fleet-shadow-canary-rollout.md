# ADR-026: Non-Compensatory Fleet-Wide Shadow-Canary Rollout Controller

- **Status:** Accepted (`v8.0.0`)
- **Context:** Promoting an AI policy directly to a multi-site fleet risks fleet-wide incidents; counterfactual shadow evaluation must gate promotion without touching a single live actuator.
- **Decision:** Add `FleetShadowCanaryController` (`src/gpai/fleet/shadow_rollout.py`) aggregating shadow telemetry across 50+ robots and quarantining the rollout on even a single safety violation (`Mission AH`).
- **Consequences:** Guarantees `actuator_commands_modified == 0` during fleet-wide shadow trials and prevents unsafe policies from reaching wave 1.
