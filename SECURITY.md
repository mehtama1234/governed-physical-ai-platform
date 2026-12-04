# Security Policy

## Scope & Safety Claim Boundary

`governed-physical-ai-platform` is a software verification, offline policy-diff, and formal reachability platform. By design, `physical_execution_authorized` is always `false`; this software complements, and never replaces, a certified hardware Safety PLC.

## Cryptographic & Supply-Chain Controls

- **OIF-v1.1 Bundles:** RFC-8785 JCS UTF-8 canonicalization, SHA-256 content addressing, and optional Ed25519 detached signatures (`MANIFEST.sig`) verified independently in Python, Go, and WebCrypto (`site/inspector.html`).
- **Prebuilt Release Binaries:** Published via GitHub Actions with `SHA256SUMS.txt` verified before execution by `.github/actions/gpai-policy-gate/action.yml`.
- **Zero Runtime Dependencies:** The Python package requires no third-party runtime packages (`dependencies = []`) and emits a deterministic CycloneDX 1.5 SBOM (`gpai sbom`).
- **Automated Secret & PII Gate:** `gpai security` runs in CI and fails closed on any secret or PII finding.

## Reporting a Vulnerability

Please open a private GitHub Security Advisory on `mehtama1234/governed-physical-ai-platform` with:
- Affected version (`gpai --version`) and component (Python SDK, Go verifier, C99/Rust shield, or GitHub Action).
- Minimal deterministic reproduction steps or OIF-v1 test vector.
- Expected fail-closed behavior vs observed behavior.
