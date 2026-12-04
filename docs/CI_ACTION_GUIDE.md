# GitHub Actions CI Gate Guide (`gpai-policy-gate`)

The composite GitHub Action [`.github/actions/gpai-policy-gate/action.yml`](../.github/actions/gpai-policy-gate/action.yml) blocks unsafe robotics/autonomy policy PRs and unverified operating-envelope changes directly inside GitHub Actions.

## Recommended Mode: 100% Zero-Python Single-Binary (~8s)

No `setup-python`, no `setup-go`, no `pip install`. The action downloads the SHA-256-verified prebuilt `gpai-oif-verify` binary for Linux, macOS, or Windows from the GitHub Release and runs:
1. OIF-v1 archive, RFC-8785 hash, and Ed25519 trust-root verification.
2. Auto-dispatched 1D or 2D Kinematic Bicycle-Model `diff-policy`.
3. Machine-checkable `envelope-diff` with `--fail-on-block`.
4. Optional Pull Request review comment (`comment-on-pr: "true"`).

```yaml
name: GPAI Policy-Regression & Envelope Gate
on: [push, pull_request]

permissions:
  contents: read
  pull-requests: write  # only needed if comment-on-pr is "true"

jobs:
  policy-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mehtama1234/governed-physical-ai-platform/.github/actions/gpai-policy-gate@v22.0.0
        with:
          use-prebuilt-binary: "true"
          zero-python: "true"
          comment-on-pr: "true"
          release-tag: "v22.0.0"
          bundle: incidents/bicycle2d_intersection.tar.gz
          baseline-outputs: outputs/baseline.jsonl
          candidate-outputs: outputs/candidate.jsonl
          trusted-pubkey: incidents/trusted_root.pub.pem
          old-envelope: envelopes/env_v1.json
          new-envelope: envelopes/env_v1.json
          fail-on-envelope-block: "true"
```

## Action Inputs

| Input | Default | Description |
|---|---|---|
| `use-prebuilt-binary` | `"false"` | Download SHA-256-verified prebuilt `gpai-oif-verify` binary (no Go build). |
| `zero-python` | `"false"` | Execute OIF-v1 verify + 1D/2D `diff-policy` + `envelope-diff` 100% in the single Go binary. |
| `comment-on-pr` | `"false"` | Post the Markdown gate summary as a Pull Request comment on `pull_request` events. |
| `release-tag` | `"v22.0.0"` | GitHub Release tag to fetch prebuilt binaries and `SHA256SUMS.txt` from. |
| `bundle` | `""` | Path to a single OIF-v1 `.tar.gz` incident bundle. |
| `baseline-outputs` | `""` | NDJSON file of baseline controller proposals. |
| `candidate-outputs` | `""` | NDJSON file of candidate PR controller proposals. |
| `trusted-pubkey` | `""` | Ed25519 public key PEM path to verify `MANIFEST.sig`. |
| `old-envelope` / `new-envelope` | `""` | Baseline and candidate `OperatingEnvelopeContract` JSON files. |
| `fail-on-envelope-block` | `"false"` | Exit non-zero if `promotion_blocked=true`. |

## One-Command Scaffolding

Generate a ready-to-push consumer repository layout locally:

```bash
gpai pilot-init ./my-robot-pilot
```

See the live 7-job reference consumer repository: [`mehtama1234/gpai-external-pilot-demo`](https://github.com/mehtama1234/gpai-external-pilot-demo).
