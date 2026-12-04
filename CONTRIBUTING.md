# Contributing to Governed Physical AI Platform

Thank you for contributing! This repository enforces strict deterministic, fail-closed, zero-dependency engineering standards.

## Local Development Setup

```bash
python3 -m pip install -e ".[dev]"
make native   # Builds C99, Rust, and independent Go OIF-v1 verifier binaries
```

## Required Verification Before Opening a Pull Request

```bash
# 1. Run the full test suite (580+ tests)
pytest

# 2. Run adversarial self-audit, security PII/secret scan, and doctor
gpai self-audit --format summary
gpai security
gpai doctor --format summary

# 3. Keep CLI reference docs in sync if you changed src/gpai/cli.py
gpai docs-gen --output docs/CLI_REFERENCE.md
```

## Engineering Rules

- **Zero third-party Python runtime dependencies** (`pyproject.toml` `dependencies = []`).
- **Preserve `physical_execution_authorized: false`** across all software outputs and reports.
- **Bit-exact cross-language parity**: any change to 1D or 2D safety shield math or RFC-8785 canonicalization must be updated identically across Python, C99, Rust, and Go and verified by the parity test suites.
- **Zero external CDN tags** in `site/index.html` and `site/inspector.html`.
- **Keep docs synchronized**: `tests/test_v22_sdk_cli_and_docs.py` verifies zero CLI doc drift and zero broken internal Markdown links.
