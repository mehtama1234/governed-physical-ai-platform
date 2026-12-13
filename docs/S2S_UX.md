# S2S UX: the gateway as a scale model, wired to the control plane

`site/s2s/` is a drawing-kit front end for the platform. It is served by the existing zero-dependency
control-plane server (`src/gpai/server/app.py`), uses self-hosted fonts (`site/s2s/fonts/`, SIL OFL 1.1,
see `LICENSES.txt`) and loads nothing from a CDN.

```bash
PYTHONPATH=src python3 -m gpai.cli serve      # then open http://127.0.0.1:8080/s2s/
```

## Screens and what they call

| Screen | Wired to | State source |
|---|---|---|
| Home: fresh / stale toggle | `POST /api/v1/gateway/evaluate` → live policy proposal → control safety filter → a fresh `ActionGateway` built from `RuntimeConfig` | loading / error + retry / decision come from the request |
| Bundle inspector | `GET /api/v1/oif/conformance` → `verify_incident_bundle` on each of the 12 corpus bundles, compared with `expected_verdicts.json` | empty (before a run), loading, error + retry, populated |
| Inspector upload zone | — · not wired: the control plane has no upload endpoint | ghost |
| How it works, Evidence, Deck | static, every figure cited as `file:line` | — |
| Test | 5 usability tasks; the form submits nowhere ("nothing sent") | — |

The gateway preview is read-only: it builds its own `ActionGateway` (no slew-rate history), never actuates
and never writes the audit ledger. `physical_execution_authorized` stays `false`.

## Unknowns shown as ghosts

- Consumer-repo CI pass/fail: no run results are stored in either repository.
- HIL gateway p99 measured on hardware: the code gates `p99_us < 50.0` (`src/gpai/systems/hil_gateway.py:1031`), but no stored run exists in `artifacts/`.
- Bundle upload from the browser: no endpoint.

## Proposed README fixes (not applied)

1. `README.md:5`, `:24`, `:29` pin `v22.0.0`; the package is `65.0.0` (`pyproject.toml:7`).
2. `site/inspector.html:6` title reads `v45.0.0`.
3. `README.md:14` says the consumer demo has "7/7 Green CI"; its workflows define 9 jobs.
4. `README.md:94` says "580+ automated tests"; `tests/` holds 810+ test functions.

## Tests

`tests/test_s2s_ux.py` covers both endpoints, static serving (including path traversal) and, when the
Python `playwright` package and a Chromium are present, a browser smoke test: every page loads with
0 console errors and the inspector passes through empty, loading, error + retry and populated.
