# 01. Governed Physical AI Platform — Plain-Language Overview (`v170.0.0`)

## The Short Answer

Most robotics software tries to make a robot **smarter** — moving faster, picking up new objects, or running larger AI models.

The **Governed Physical AI Platform (`gpai`)** solves the other half of the problem: **proving a robot software update will not hurt someone, break safety rules, or fail silently before it ever reaches a real machine.**

Think of it as three familiar systems combined into one software package:
1. **A Safety Circuit Breaker (Shields):** Checks every proposed robot command against hard physical rules (speed, force, heat, human distance, explosive gas, braking distance). If a sensor glitches or a limit is crossed, it **fails closed** — it stops safely instead of guessing.
2. **An Airplane Black Box (`OIF-v1` / `OIF-v2`):** Records every safety decision and near-miss inside a tamper-proof, SHA-256 hash-chained bundle. Nobody can quietly edit or delete a bad test run later.
3. **An Independent Building Inspector (Go + WebAssembly Verifier):** A separate, zero-dependency Go binary checks the safety bundles without trusting or even installing our Python code.

> **Important honesty boundary:** Every module, CLI command, Go binary, and web page in this repository enforces `physical_execution_authorized: false`. This platform is a **verification, qualification, and audit engine** — it never sends live power to real robot motors.

---

## Why This Exists (The Everyday Problem)

Imagine a warehouse or hospital updates the AI brain on 50 robots on Friday night.
- On paper, the new AI is 4% faster at picking packages.
- Nobody noticed that in one rare corner case — a wet glass bottle or a sudden fire alarm — the new AI squeezes too hard or blocks an exit door.

Without an automated safety gate:
- Teams rely on manual checklists and spreadsheets that drift out of sync with the actual code.
- Bugs are discovered on the factory floor instead of in automated tests.
- When an incident happens, logs are incomplete or unsigned, so engineers, regulators, and insurers cannot prove what happened.

With `gpai`:
- Every Pull Request runs deterministic physics, formal-math, supply-chain, and privacy checks automatically.
- If safety margins get worse, the merge is blocked automatically.
- Every passing run produces a cryptographically signed safety dossier that can be verified offline in seconds.

---

## The Six Planes of the Platform

| Plane | Plain-English Job | Example Commands |
|---|---|---|
| **1. Physical Safety Shields** | Check forces, speeds, heat, gas, noise, and clearances across 12 real-world domains. | `gpai tactile-grasp`, `gpai atex-shield`, `gpai rail-transit-shield` |
| **2. Fleet & Building Interlocks** | Coordinate elevators, fire doors, shared heavy loads, and multi-robot intersections without deadlocks. | `gpai building-interlock`, `gpai intersection-row`, `gpai coop-load` |
| **3. Formal Math Proofs** | Compute exact reliability numbers (Fault Trees, ISO 26262 FMEDA, Control Barrier Functions, Assume-Guarantee contracts). | `gpai fault-tree`, `gpai fmeda-dc`, `gpai cbf-arbiter`, `gpai ag-contract` |
| **4. Tamper-Proof Attestation** | Chain black-box frames, sensor-to-actuator provenance, post-quantum signatures, and 3-of-5 custodian approvals. | `gpai blackbox-recorder`, `gpai sensor-coc`, `gpai pqc-verify`, `gpai quorum-ceremony` |
| **5. Zero-Python Go/WASM & Privacy** | Verify evidence bundles in pure Go/WASM, scrub PII/biometrics across EU/US/JP borders, and check SBOMs. | `gpai go-coc-cbf`, `gpai residency-redactor`, `gpai sbom-gate` |
| **6. Global Standards & Fleet Economics** | Map proof digests across 6 global standards, enforce ISO 42001 drift revocation, share k-anonymous near-misses, and price parametric insurance. | `gpai global-reg-matrix`, `gpai iso42001-gate`, `gpai incident-exchange`, `gpai insurance-oracle` |

---

## Where We Stand Today (`v170.0.0`)

Every number below comes from a measured run of `scripts/e2e_rigor_audit.py`:
- **109** verified benchmark tracks across releases `v35` through `v170`.
- **153** CLI subcommands in `gpai`.
- **12** real-world physical-AI domains governed.
- **0** third-party Python runtime dependencies (`pyproject.toml` `dependencies = []`, verified with `python3 -I -S`).
- **0** external Go dependencies (`native/gpai_oif_verifier/go.mod` uses Go standard library only).
- **0** static PII or secret findings (`gpai security`).
- **6** live editorial guide web pages (`site/guide/`, built on `house-kit` v2.0.0) passing **14/14** static and Playwright browser guards.

---

## Where the Analogy Stops (Honest Limits)

Comparing `gpai` to an airplane black box and building inspector helps explain its role, **but the analogy has clear limits**:
- **Software proof is not physical hardware testing.** Passing every check in `gpai` proves the software logic, envelopes, and math formulas are sound — it does **not** replace physical crash tests, certified hardware safety PLCs, or notified-body field inspection.
- **Models depend on honest inputs.** If a real physical sensor is miscalibrated or physically wired backwards on a robot, software cannot detect that until hardware-in-the-loop (HIL) calibration is performed.

---

## Try It in 60 Seconds

```bash
# 1. Verify the core 10-domain orchestrator
PYTHONPATH=src python3 -m gpai sesqui-bench

# 2. Verify sensor-to-actuator chain-of-custody and multi-agent barrier arbiter
PYTHONPATH=src python3 -m gpai sensor-coc
PYTHONPATH=src python3 -m gpai cbf-arbiter

# 3. Verify using the independent Go verifier (no Python logic in the verifier)
PYTHONPATH=src python3 -m gpai go-coc-cbf

# 4. Run the full end-to-end rigor audit
python3 scripts/e2e_rigor_audit.py
```

---

## Next Guides in This Series

- [02. All 12 Real-World Physical-AI Domains Explained Simply](02_TWELVE_REAL_WORLD_DOMAINS.md)
- [03. Math Proofs, Tamper-Proof Evidence, Go/WASM & Fleet Federation](03_PROOFS_CRYPTO_AND_FEDERATION.md)
- [04. How All 5 Connected Repositories & the 6-Page Website Fit Together](04_ECOSYSTEM_AND_FRONTEND_GUIDE.md)
