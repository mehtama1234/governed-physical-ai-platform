## Summary

<!-- Describe what changed and why. -->

## Safety & Production Readiness Checklist

- [ ] Preserves `physical_execution_authorized: false` across all software outputs.
- [ ] Zero new third-party Python runtime dependencies (`pyproject.toml` `dependencies = []`).
- [ ] `pytest` passes with zero regressions.
- [ ] `cd native/gpai_oif_verifier && go vet ./... && go test -race ./...` passes.
- [ ] `gpai self-audit --format summary` and `gpai security` pass (`0` findings).
- [ ] If `src/gpai/cli.py` changed, regenerated `docs/CLI_REFERENCE.md` via `gpai docs-gen --output docs/CLI_REFERENCE.md`.
