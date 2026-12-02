# ADR-020: Foundation VLA Protocol Adapter & Prompt/Perception Firewall

- **Status:** Accepted (`v6.0.0`)
- **Context:** Natural-language-conditioned VLAs introduce two new physical-safety attack surfaces: adversarial prompt injections attempting to override safety limits, and degraded/OOD camera perception.
- **Decision:** Add `PromptPerceptionFirewall`, `ActionChunkVLAServer`, and `GovernedVLAFoundationClient` (`src/gpai/policy/vla_foundation.py`) enforcing pre-inference prompt & camera-OOD quarantine plus strict HTTP timeout fail-closed fallback.
- **Consequences:** Verified live over localhost HTTP in `Mission AB` with `0` unsafe chunks released under injection, blackout/OOD, or timeout faults.
