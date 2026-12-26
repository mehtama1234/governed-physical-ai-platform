# Governed Physical AI — Documentation Hub

Welcome to the canonical documentation index for **Governed Physical AI & Autonomy Platform (`gpai`)**.

## Plain-English Guides (Start Here — Simple Words, `v170.0.0`)

- [01. Platform Overview (Plain English)](plain-english/01_PLATFORM_OVERVIEW.md) — What this platform is, why it exists, its 6 safety planes, and honest limits.
- [02. All 12 Real-World Physical-AI Domains](plain-english/02_TWELVE_REAL_WORLD_DOMAINS.md) — Factory, hospital, ATEX, clinical, agriculture, grid HV, mining, maritime, rail, fab, SAR, and airspace/space explained simply.
- [03. Math Proofs, Crypto Attestation, Go/WASM & Fleet Federation](plain-english/03_PROOFS_CRYPTO_AND_FEDERATION.md) — Fault trees, FMEDA, CBFs, black-box chain-of-custody, PQC, k-anonymous near-miss exchange, and parametric insurance.
- [04. Connected Repositories & 6-Page Editorial Guide Website](plain-english/04_ECOSYSTEM_AND_FRONTEND_GUIDE.md) — How the connected GitHub repositories and the 14-guard editorial frontend fit together.

## Technical Onboarding & Reference

- [Getting Started (Pick Your Role)](GETTING_STARTED.md) — 3-command onboarding for Robotics Engineers, ML/RL Engineers, and Safety Auditors.
- [Production Python SDK Guide](SDK_GUIDE.md) — `GPAIClient`, typed exceptions, 1D/2D shields, OIF-v1 ingestion, and runnable examples.
- [CLI Reference](CLI_REFERENCE.md) — Auto-generated, zero-drift reference for every `gpai` subcommand and flag.
- [CI GitHub Action Guide](CI_ACTION_GUIDE.md) — Zero-Python single-binary PR gate (`gpai-policy-gate@v65.0.0`) and PR review comments.
- [Repository Layout](REPO_LAYOUT.md) — Whole-repo directory structure and module ownership.

## Standards, Safety & Verification

- [Open Incident Format (OIF-v1.1) Specification](OPEN_INCIDENT_FORMAT_V1.md) — RFC-8785 JCS canonicalization, SHA-256 manifest, Ed25519 trust roots, and conformance vectors.
- [Independent Re-Audit Brief](REAUDIT_BRIEF_V21.md) — Evidence-pinned closure matrix (`v15.0.1 → v21+`) with single-command verification.
- [Research Synthesis: OpenGigaflow × USDCraft v2 × GPAI](RESEARCH_SYNTHESIS_OPENGIGAFLOW_USDCRAFT.md) — Deep mapping of self-play driving, physics-typed OpenUSD stability rules, and zero-Python CI gates.
- [Real Public Dataset Validation Report](REAL_DATASET_VALIDATION.md) — End-to-end Go==Python 2D gate validation on real nuPlan, F1TENTH Monza, and 153 km/h TUM Berlin 2019 datasets.
- [System Design & Layer Dependency Graph](SYSTEM_DESIGN.md) — 5-layer architecture and non-compensatory boundaries.
- [Failure Mode & Effects Analysis (FMEA)](FMEA.md) — Failure modes, detection mechanisms, and fail-closed responses.
- [Requirement Traceability Matrix](REQUIREMENT_TRACEABILITY.md) — Mapping from safety requirements to code and tests.
- [Platform Vision](VISION.md) — Long-term four-horizon autonomy vision.

## Architecture Decision Records & Historical Specs

- **ADRs (`docs/architecture/`):** 33 Architecture Decision Records (`ADR-001` through `ADR-033`) documenting every major design decision from the non-compensatory harness through L0→L4 commissioning.
- **Historical Milestone Specifications (`docs/specs/`):** Archived milestone specs (`SPEC_V2.md` through `SPEC_V10_0.md`, `ROADMAP_V5_V10.md`) preserved for provenance and audit traceability.
