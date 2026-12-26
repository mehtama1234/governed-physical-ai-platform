# Governed Physical AI — Documentation Hub

Welcome to the canonical documentation index for **Governed Physical AI & Autonomy Platform (`gpai`)**.

## Plain-English Zero-Prerequisite Handbook (Start Here — `v170.0.0`)

Read from scratch with **no prior background** in robotics, physics, math, cryptography, or safety law. Every concept, unit, and formula is built recursively from everyday examples and worked numbers:

- [00. Zero-Prerequisite Primer](plain-english/00_ZERO_PREREQUISITE_PRIMER.md) — Start here if you know nothing about robots, AI brains, determinism, fail-closed switches, `NaN`, digital fingerprints (SHA-256), or math proofs vs. tests.
- [01. Platform Overview: Life of One Robot Command](plain-english/01_PLATFORM_OVERVIEW.md) — Step-by-step trace from sensor reading to `ActionGateway` verdict, 3 worked numerical examples, all 6 safety planes, measured `v170.0.0` facts, honest limits (`physical_execution_authorized: false`), and a 60-second walkthrough.
- [02. Domains 1–4: Indoor & Human-Shared Robots](plain-english/02_DOMAINS_INDOOR_AND_HUMAN_SHARED.md) — Factories & delicate grip, smart buildings/elevators/fire egress/quiet zones, explosive atmospheres (ATEX), and clinical/pharmacy cleanrooms (`USP <797>`).
- [03. Domains 5–8: Outdoor & Critical Infrastructure](plain-english/03_DOMAINS_OUTDOOR_AND_INFRASTRUCTURE.md) — Agriculture & forestry, high-voltage power grids (`15 kV`–`500 kV`), mining & excavation, and maritime & port cranes.
- [04. Domains 9–12: Transit, Cleanrooms, Disaster & Frontier](plain-english/04_DOMAINS_TRANSIT_CLEANROOM_DISASTER_FRONTIER.md) — Rail & level crossings, semiconductor fabs & cryogenics, wildfire & search-and-rescue, and airspace/underwater/surgical/orbital shields.
- [05. Math Proofs, Cryptography & Independent Go/WASM From Scratch](plain-english/05_MATH_PROOFS_AND_CRYPTO_FROM_SCRATCH.md) — Fault trees (`SIL`), FMEDA (`FIT`/`ASIL`), Assume-Guarantee contracts, Control Barrier Functions, invariant synthesis, black-box chains, post-quantum signatures, quorum keys, and independent Go/WebAssembly verification.
- [06. Privacy, Global Laws, Fleet Federation, Insurance & Ecosystem](plain-english/06_FEDERATION_REGULATIONS_AND_ECOSYSTEM.md) — EU/US/JP data residency, 6-standard regulatory matrix, ISO 42001 drift revocation (`PSI`), `k >= 3` anonymous near-miss sharing, parametric robotics insurance, connected GitHub repos, and the 6-page `site/guide/` website with its 14 guards.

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
