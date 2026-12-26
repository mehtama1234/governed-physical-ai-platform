# 06. Global Regulations, Fleet Federation, Parametric Insurance & Ecosystem Guide — Explained From Scratch

**Reading time:** ~18 minutes · **Prerequisites:** None (zero background in privacy law, global safety standards, statistics, insurance, or web engineering required) · **Platform version:** `v170.0.0`

---

## Why Safety Does Not Stop at One Robot's Computer

Suppose your robot passes every single mathematical proof in [Chapter 05](05_MATH_PROOFS_AND_CRYPTO_FROM_SCRATCH.md). Its brakes have zero single points of failure, its logs are tamper-proof, and its hallway bumpers work.

Now try to actually **ship** that robot across borders, insure a fleet of 50 of them, and learn from near-misses at other companies' factories. Four brand-new real-world problems appear immediately:
1. **Privacy laws:** A warehouse camera in Germany records a worker's face. Shipping that raw log to a server in Virginia can violate European privacy law.
2. **Six overlapping rulebooks:** A factory robot operating near humans and flammable paint fumes has to satisfy *six* different international safety laws at once.
3. **Seasons change:** An AI trained on dry summer warehouse floors can get confused by shiny wet winter floors — and nobody notices until something breaks.
4. **Rivals refuse to share:** Factory A discovers a dangerous slippery-floor bug, but refuses to tell Factory B because it does not want competitors or regulators knowing *who* had the close call.

This chapter explains — in plain everyday English with zero jargon — how the **Governed Physical AI Platform (`gpai` v170.0.0)** solves all four problems, prices fleet risk automatically, and publishes its honest evidence across a connected GitHub ecosystem and 6-page editorial guide website.

As always, `physical_execution_authorized` is unconditionally `false` on every check, verdict, and website artifact.

---

## 1. Cross-Border Data Residency & PII Scrubbing (`gpai residency-redactor`)

### The Everyday Picture: Keeping the Speedometer, Erasing the Passenger's Face

Imagine a car crash investigator needs to know two things: *How fast was the car going?* and *How many meters away was the wall?* The investigator does **not** need the driver's home address, personal email, biometric face scan, or secret cloud passwords.

In the real world, strict **data residency laws** (such as Europe's GDPR, US sector rules, and Japan's APPI) forbid copying personal or biometric data across national borders. If a robot's safety log accidentally mixes a worker's face scan with its wheel-speed telemetry, you cannot legally export that log to another region.

### How `gpai residency-redactor` Solves It

`src/gpai/compliance/data_residency_redactor.py` enforces two unbreakable rules before any telemetry bundle leaves a robot:

1. **Strict Region Allowlist (No Secret Border Crossings):**
   - Data born in **`EU`** may only stay in **`eu-central-1`**.
   - Data born in **`US`** may only stay in **`us-east-1`**.
   - Data born in **`JP`** may only stay in **`ap-northeast-1`**.
   - If a script tries to export an `EU` bundle to `us-east-1`, the governor refuses immediately with **`CROSS_BORDER_EXPORT_BLOCKED`**. Any unknown country code fails closed with **`UNKNOWN_ORIGIN_JURISDICTION`**.

2. **Recursive PII & Secret Scrubbing (Keep the Physics, Erase the People):**
   The redactor walks through every nested field in the JSON record:
   - **Erased (`[REDACTED]`):** Any sensitive identity or secret field — `face_embedding`, `biometric_id`, `operator_email`, `home_gps`, `api_key`, and `bearer_token`. It also scans free-text notes to replace any embedded personal email address with `[REDACTED_EMAIL]` and any embedded cloud access token with `[REDACTED_TOKEN]`.
   - **Preserved (Physics Safety Numbers):** The exact motion and safety numbers needed to prove the robot behaved safely — `pos_xyz` (position), `vel_mps` (speed), and `safety_margin` (clearance).
   - **Sealed:** It computes a deterministic SHA-256 fingerprint over the surviving physics fields (`kinematic_digest_sha256`), performs a post-redaction leak re-scan (`POST_REDACTION_LEAK_DETECTED` if anything slipped through), and stamps the verdict (`IN_REGION_REDACTED_EXPORT`) with HMAC-SHA256.

**Worked Example:**
- **Allowed:** `origin = EU`, `destination = eu-central-1`, containing `pos_xyz`, `vel_mps`, `safety_margin`, plus a worker's `face_embedding`. Result: `face_embedding` becomes `[REDACTED]`, the physics numbers survive intact, and the bundle is approved as `IN_REGION_REDACTED_EXPORT`.
- **Blocked:** Same bundle sent to `us-east-1`. Result: **BLOCKED** (`CROSS_BORDER_EXPORT_BLOCKED`).

```text
BEFORE REDACTION (Raw Robot Log)         AFTER REDACTION (Safe to Store in eu-central-1)
  pos_xyz:       [1.2, 0.4, 0.0]           pos_xyz:       [1.2, 0.4, 0.0]   (KEPT)
  vel_mps:       0.85                      vel_mps:       0.85              (KEPT)
  safety_margin: 0.72                      safety_margin: 0.72              (KEPT)
  face_embedding:[0.12, -0.44, ...]        face_embedding:"[REDACTED]"      (ERASED)
  home_gps:      [52.52, 13.40]            home_gps:      "[REDACTED]"      (ERASED)
```

**Try it yourself:** Run `gpai residency-redactor` to verify in-region redaction, cross-border blocking, and leak detection.

---

## 2. Global 6-Standard Regulatory Matrix (`gpai global-reg-matrix`)

### The Everyday Picture: One Master Binder for Six Different Inspectors

When you open a restaurant, the fire marshal checks the sprinklers, the health inspector checks the fridge temperature, and the electrical inspector checks the wiring. You do not build three separate restaurants — you keep **one organized binder** showing which proof satisfies each inspector.

Physical AI faces **six major international safety standards**. Instead of rewriting compliance spreadsheets by hand, `src/gpai/compliance/global_regulatory_matrix.py` maps cryptographically verified SHA-256 evidence digests into **one signed dossier** covering all six:

| # | Standard ID | Plain-English Focus (What the Inspector Cares About) | Required SHA-256 Evidence Digests |
|---|---|---|---|
| 1 | **`EU_AI_ACT_HIGH_RISK`** | **EU AI Act (Reg. 2024/1689):** Is the AI transparent, privacy-safe, traceable, and monitored after launch? | `residency_redaction_digest`, `sbom_merkle_root`, `blackbox_hash_chain`, `safety_case_diff_digest` |
| 2 | **`ISO_10218_2025`** | **Industrial Robot Safety:** Do robot arms grip safely, share heavy loads cleanly, and obey factory door/elevator interlocks? | `tactile_grasp_digest`, `coop_load_digest`, `building_interlock_digest` |
| 3 | **`ISO_TS_15066`** | **Collaborative Robots (Cobots):** If a robot bumps a human coworker, is the contact force and noise strictly below human pain thresholds? | `hrc_force_digest`, `acoustic_shield_digest`, `tactile_grasp_digest` |
| 4 | **`IEC_61508_SIL3`** | **Functional Safety (`SIL 3`):** Do fault trees, hardware diagnostics, and runtime monitors prove catastrophic failures are astronomically rare? | `fta_proof_digest`, `fmeda_proof_digest`, `rv_monitor_digest` |
| 5 | **`ISO_26262_ASIL_D`** | **Mobile Autonomy (`ASIL D`):** Does the moving robot's hardware and independent Go safety envelope meet the strictest automotive safety bar? | `fmeda_proof_digest`, `fta_proof_digest`, `go_envelope_digest` |
| 6 | **`IEC_60079_ATEX`** | **Explosive Atmospheres (ATEX):** In chemical plants or grain silos, are hot surfaces and sparks strictly shut down before gas can ignite? | `atex_shield_digest`, `thermal_shield_digest`, `go_envelope_digest` |

### One Proof, Multiple Stamps (Fail-Closed Harmonization)

Notice how one cryptographic proof automatically satisfies multiple standards at once without duplicating engineering work:
- `fmeda_proof_digest` and `fta_proof_digest` satisfy **both** `IEC_61508_SIL3` and `ISO_26262_ASIL_D`.
- `go_envelope_digest` satisfies **both** `ISO_26262_ASIL_D` and `IEC_60079_ATEX`.
- `tactile_grasp_digest` satisfies **both** `ISO_10218_2025` and `ISO_TS_15066`.

To earn **`HARMONIZED_APPROVED`**, the matrix requires a **`1.0` (100%) coverage ratio** across all 6 standards and valid 64-character lowercase SHA-256 hex digests for every required artifact.
- Missing even one standard -> **`HARMONIZATION_BLOCKED`** (`MISSING_REQUIRED_STANDARD`).
- Missing one digest or passing a dummy placeholder string -> **`HARMONIZATION_BLOCKED`** (`MISSING_REQUIRED_ARTIFACT` or `INVALID_ARTIFACT_DIGEST`).

**Try it yourself:** Run `gpai global-reg-matrix` to compile and verify the 6-standard dossier.

---

## 3. ISO/IEC 42001 Lifecycle & Drift Revocation (`gpai iso42001-gate`)

### What Is "Distribution Drift"? (Summer Floors vs. Winter Floors)

Suppose you train a warehouse robot's vision AI during a dry, sunny July. Every floor tile is dull gray and dry. The AI gets 99.9% accuracy and earns its safety certificate.

Now it is January. Delivery trucks track melted snow onto the loading dock. The floor turns shiny, dark, and reflective. Suddenly, the robot's camera sees reflections of ceiling lights on puddles and mistakes them for open hallways! Nothing in the robot's code changed, yet the **world around the robot drifted** away from what it was trained on. That mismatch is called **distribution drift** (or *out-of-distribution / OOD drift*).

### What Is Population Stability Index (`PSI >= 0.25`)?

Statisticians measure how much the live world has drifted from the training world using a single number called the **Population Stability Index (PSI)**:
- Divide a sensor reading (like floor reflectivity or braking distance) into buckets (for example: low, medium, high).
- Compare the **expected percentage** in each bucket during training ($E$) against the **actual percentage** seen today ($A$):
  $$\text{PSI} = \sum (A - E) \times \ln\!\left(\frac{A}{E}\right)$$
- **Plain-English scale:**
  - `PSI < 0.10`: Almost no change (business as usual).
  - `0.10 <= PSI < 0.25`: Noticeable shift — monitor closely.
  - **`PSI >= 0.25`**: Major shift — the world no longer looks like the training set!

**Quick Intuition Check:** If dry floors used to be `80%` of observations (`E = 0.80`) and wet reflective floors `20%` (`E = 0.20`), and winter flips them to `50%` dry (`A = 0.50`) and `50%` wet (`A = 0.50`):
- Bucket 1: `(0.50 - 0.80) × ln(0.50 / 0.80) = (-0.30) × (-0.470) = +0.141`
- Bucket 2: `(0.50 - 0.20) × ln(0.50 / 0.20) = (+0.30) × (+0.916) = +0.275`
- Total `PSI = 0.141 + 0.275 = 0.416 >= 0.25` -> **Automatic Revocation!**

### Every Gate Enforced by `gpai iso42001-gate`

`src/gpai/compliance/iso42001_lifecycle_gate.py` checks six continuous lifecycle obligations mapped to **ISO/IEC 42001** and **EU AI Act Articles 14, 62, and 72**:

| Lifecycle Requirement | Passing Rule | Fail-Closed Revocation Code |
|---|---|---|
| **Model & Dataset Lineage** | Valid 64-hex SHA-256 `model_card_digest_sha256` & `dataset_lineage_digest_sha256` | `INVALID_LINEAGE_DIGEST` |
| **Distribution Drift** | `drift_psi < 0.25` | `OOD_DRIFT_REVOCATION_TRIGGERED` |
| **Human Oversight Takeover SLA** | `human_oversight_sla_s <= 5.0` seconds (a human can take control within 5 seconds) | `OVERSIGHT_SLA_EXCEEDED` |
| **Serious Incident Reporting SLA** | `incident_report_sla_hrs <= 24.0` hours | `INCIDENT_REPORT_SLA_EXCEEDED` |
| **Adversarial Red-Team Gate** | `red_team_passed == True` | `RED_TEAM_GATE_FAILED` |
| **Post-Market Monitoring** | `post_market_monitor_active == True` | `POST_MARKET_MONITOR_INACTIVE` |

**Worked Lifecycle Comparison:**

| Model Snapshot | `drift_psi` | Human Takeover | Incident SLA | Verdict |
|---|---|---|---|---|
| `nav-v2.1-summer` | `0.08` | `2.4 s` | `12.0 h` | **`CERTIFICATE_ACTIVE`** |
| `nav-v2.1-winter` | `0.416` (`>= 0.25`) | `2.4 s` | `12.0 h` | **`MODEL_CERTIFICATE_REVOKED`** (`OOD_DRIFT_REVOCATION_TRIGGERED`) |
| `nav-v2.1-slow-ui` | `0.08` | `7.5 s` (`> 5.0 s`) | `12.0 h` | **`MODEL_CERTIFICATE_REVOKED`** (`OVERSIGHT_SLA_EXCEEDED`) |

If all six pass, the verdict is **`CERTIFICATE_ACTIVE`**. If **even one** fails (or any metric is negative/NaN), the gate immediately emits **`MODEL_CERTIFICATE_REVOKED`** sealed with HMAC-SHA256.

**Try it yourself:** Run `gpai iso42001-gate` to test active approval, drift revocation (`PSI = 0.31`), slow human takeover, and tampered verdicts.

---

## 4. Cross-Org Federated Near-Miss Exchange (`gpai incident-exchange`)

### The Everyday Picture: "Never the Only Red Hat in a Room of Three"

In aviation, when Airline A experiences a near-miss with a runway light, **every** airline learns about it so no other plane hits that same hazard. Robotics companies want the same fleet-wide immunity — but Rival Factory A will never publish a report that screams *"Factory A's robot almost dropped a pallet on Line 4!"*

How do you share a lifesaving warning without outing the victim? Through **`k`-anonymity** with **`k >= 3`** (`DEFAULT_K_ANONYMITY_MIN = 3`):

> **Everyday Rule:** Never publish a warning until **at least 3 completely separate organizations** have reported the same hazard class and mitigation rule. If you are standing in a room where at least 3 people are wearing the same red hat, an outsider looking at a red-hat bulletin can never point to one person and say *"that was definitely you."*

### How `gpai incident-exchange` Prevents Cheating and Leaks

`src/gpai/mesh/federated_incident_exchange.py` enforces four fail-closed shields on every `RedactedIncidentSubmission`:
1. **Verified Org Signature:** Each participating company signs its submission with its own HMAC-SHA256 key (`INVALID_ORG_SIGNATURE` if forged or unregistered).
2. **Zero PII Allowed:** Recursively scans every field and nested `metadata` dictionary for forbidden keys (`operator_email`, `face_embedding`, `biometric_id`, `home_gps`, `api_key`, `bearer_token`) and embedded email or secret patterns -> rejects immediately with **`PII_LEAK_BLOCKED`**.
3. **Anti-Sybil Deduplication:** Deduplicates submissions by `(org_id, incident_class, mitigation_rule_digest)`. One company cannot submit 3 duplicate copies of its own report to fake `k = 3`!
4. **`k >= 3` Publication Gate:** Only when 3 or more *unique* organizations independently corroborate the same hazard does the exchange seal a **`FederatedAdvisoryBulletin`** with a `canonical_fingerprint` (SHA-256) and `attestation_hmac`. With only 1 or 2 organizations, publication fails closed with **`K_ANONYMITY_THRESHOLD_NOT_MET`**.

**Step-by-Step Walkthrough:**
1. **Org A** submits a redacted `SLIP_NEAR_MISS` -> accepted (`unique_orgs = 1 < 3`, bulletin held back).
2. **Org A** tries submitting 2 more copies of the same report -> deduplicated (`unique_orgs` stays `1`, Sybil inflation blocked).
3. **Org B** independently submits the same hazard class -> accepted (`unique_orgs = 2 < 3`, still held back).
4. **Org C** submits the third independent report -> `unique_orgs = 3 >= 3` -> **`FederatedAdvisoryBulletin` published** to all fleets with zero org names attached!

**Try it yourself:** Run `gpai incident-exchange` to watch 6 scenarios including k-anonymity approval, under-threshold blocking, Sybil deduplication, and PII blocking.

---

## 5. Parametric Robotics Insurance Oracle (`gpai insurance-oracle`)

### Traditional Insurance vs. Parametric Insurance

- **Traditional Insurance:** A robot damages a warehouse shelf. You file a paper claim. An adjuster flies out weeks later, argues over who was negligent, and sends a check six months later. Premiums are mostly guesswork.
- **Parametric Insurance:** Works like **automatic flight-delay insurance**. You do not argue with an adjuster about how annoyed you were at the airport — if official aviation radar confirms your flight landed 3 hours late, the payout triggers automatically based on verified data.

`src/gpai/compliance/parametric_insurance_oracle.py` brings parametric pricing and claim settlement to robot fleets using cryptographically verified safety telemetry.

### Exact Risk-Pool Pricing Formula (Worked 10-Robot Comparison)

Starting from a base rate of **\$4,800 per robot per year** (`DEFAULT_BASE_RATE_PER_ROBOT_USD = 4800.0`), the oracle multiplies four transparent risk factors:
$$\text{Annual Premium} = \$4{,}800 \times N_{\text{robots}} \times M_{\text{tier}} \times (1.50 - 0.70 \cdot \text{margin}) \times (1.0 + 0.12 \cdot \text{near\_miss}) \times (1.0 + 0.60 \cdot \text{wear})$$

where the verified safety-tier multipliers ($M_{\text{tier}}$) reward stronger formal proofs:
- **`ASIL_D`:** `0.72` (28% discount) · **`SIL_4`:** `0.78` (22% discount) · **`SIL_3`:** `1.00` (baseline) · **`SIL_2`:** `1.35` (35% surcharge).

Let us compare two **10-robot** fleets side by side:
- **Fleet A (Well-Governed):** `ASIL_D` (`0.72`), high safety margin `0.80`, low near-miss rate `0.5` per 1k hrs, low wear `0.20`:
  - `margin_factor = 1.50 - (0.70 × 0.80) = 0.94`
  - `near_miss_factor = 1.0 + (0.12 × 0.5) = 1.06`
  - `wear_factor = 1.0 + (0.60 × 0.20) = 1.12`
  - **Annual Premium:** `4,800 × 10 × 0.72 × 0.94 × 1.06 × 1.12 = $38,567.85/year` (`$3,856.79` per robot) -> **`POLICY_BOUND`**.
- **Fleet B (Bare-Minimum):** `SIL_2` (`1.35`), tight safety margin `0.30`, near-miss rate `2.0` per 1k hrs, wear `0.50`:
  - `margin_factor = 1.50 - (0.70 × 0.30) = 1.29`
  - `near_miss_factor = 1.0 + (0.12 × 2.0) = 1.24`
  - `wear_factor = 1.0 + (0.60 × 0.50) = 1.30`
  - **Annual Premium:** `4,800 × 10 × 1.35 × 1.29 × 1.24 × 1.30 = $134,750.30/year` (`$13,475.03` per robot — **3.49× more expensive!**).

### Why Coverage Suspends or Claims Deny Automatically

Better math proofs do not just lower premiums — dishonest or broken safety controls immediately void coverage:
- **`fail_open_count > 0`:** If a safety shield ever "failed open" (let an unsafe command through), underwriting suspends coverage (**`COVERAGE_SUSPENDED_FAIL_OPEN`**) and any claim is denied (**`FAIL_OPEN_CLAIM_DENIED`**).
- **`wear_index >= 0.90`:** If robot joints are 90%+ worn out without Lockout/Tagout maintenance, underwriting suspends coverage (**`CRITICAL_WEAR_LOTO_REQUIRED`**).
- **Tampered Black-Box Chain (`blackbox_chain_intact == False`):** If anyone altered or deleted frames in the flight recorder, underwriting suspends (**`BROKEN_BLACKBOX_CHAIN`**) and claims are rejected (**`TAMPERED_BLACKBOX_CLAIM_DENIED`**).
- **Over Policy Cap:** Requesting more than `policy_cap_usd` fails closed with **`EXCEEDS_POLICY_CAP`**. Valid parametric triggers (`CONFIRMED_ESTOP_DAMAGE`, `THERMAL_RUNAWAY_CONTAINMENT`, `ATEX_EMERGENCY_CUTOFF`) with intact chains settle automatically as **`CLAIM_PAYOUT_AUTHORIZED_SIM`** (simulation only).

**Try it yourself:** Run `gpai insurance-oracle` to see underwriting quotes, fail-open suspensions, and claim settlements.

---

## 6. The Connected GitHub Ecosystem & 6-Page Editorial Guide (`site/guide/`)

### How the Repositories Fit Together

`governed-physical-ai-platform` is the standalone core engine (`v170.0.0`, **336 Python modules**, **153 CLI commands**, **109 benchmark tracks**, **249 test files**, **73 Go files**, **0 external runtime dependencies**), connected to three companion repositories and one vendored design kit:

| Repository / Asset | Plain-English Role | How It Connects |
|---|---|---|
| **`governed-physical-ai-platform`** | Core platform, Python SDK, Go/WASM verifier, GitHub Action, and GitHub Pages site. | Single source of truth. Every release publishes PyPI wheels, 4-OS Go binaries (`SHA256SUMS.txt`), and GitHub Pages. |
| **`gpai-external-pilot-demo`** | Separate customer-style repo proving drop-in pull-request safety gating. | Calls `.github/actions/gpai-policy-gate` using the prebuilt Go binary with **zero Python installed**. |
| **`physical-ai-lab`** | Hands-on physical-AI research & lab repository. | Keeps runnable release examples (`examples/gpai_v30_*.py` through `examples/gpai_v170_coc_iso42001_and_cbf.py`) in lockstep. |
| **`robot-autonomy-lab`** | Hands-on robot-autonomy repository. | Keeps matching runnable examples (`examples/gpai_v30_*.py` through `examples/gpai_v170_coc_iso42001_and_cbf.py`) verified on every release. |
| **Vendored `house-kit` v2.0.0** | Local editorial design system inside `site/guide/house-kit/`. | Bundles `tokens.css`, `components.css`, `drawkit/` 30-degree isometric drawing engine, and `guards/` with **zero external CDNs**. |

### The 6-Page Editorial Guide Website (`site/guide/`)

Running `python3 scripts/build_guide_site.py` reads **real measured verification data** from `site/guide/data/live_evidence.json` (generated by `scripts/e2e_rigor_audit.py` across 34 CLI suites with `0` fail-open and `0` security findings) and deterministically builds **6 connected, zero-CDN, light/dark HTML pages**:

1. **`site/guide/index.html` (Start / Flagship Landing):** Opens with one plain question (*"Before a robot moves, who proves it will not hurt someone?"*), 6 live-measured stat cards, a 30-degree isometric **ActionGateway** engineering drawing, a 4-rung Reading-Depth Ladder, and 5 question-driven doors.
2. **`site/guide/domains.html` (Universal Domain Atlas):** Covers all **12 governed physical-AI domains** — factories, hospitals, warehouses, labs, farms, energy grids, mines, ports, railways, chip fabs, disaster zones, and orbital/undersea systems.
3. **`site/guide/federation.html` (Fleet Federation & Safety Economics):** Explains k-anonymous near-miss exchange, parametric robotics insurance, closed-loop invariant synthesis, sensor-to-actuator chain-of-custody, ISO 42001 drift revocation, and multi-agent CBF arbitration.
4. **`site/guide/whitepaper.html` (6-Plane Architectural Whitepaper):** Long-form technical walkthrough structured in a **4-Beat Conceptual Arc** (`01 · The Problem`, `02 · Why Shortcuts Fail`, `03 · The Mechanism`, `04 · Where Proof Stops`) with collapsible `<details>` worked checks.
5. **`site/guide/workbench.html` (Interactive Live Proof Workbench):** Lets visitors switch between 6 real measured shield payloads, inspect raw JSON verdicts, and re-verify SHA-256 hashes right inside the browser (with full no-JavaScript `<details>` fallbacks).
6. **`site/guide/ledger.html` (Cryptographic Audit Ledger):** Lists every measured CLI suite, runtime in milliseconds, `0` fail-open count, SHA-256 output digest, Go/WASM metrics, and the explicit **`Not run`** live-hardware boundary.

The 6 editorial pages also link directly to the platform's three technical engineering surfaces:
- **109-Track Benchmark Atlas** (`site/benchmarks.html`)
- **OIF-v1 Browser Forensic Inspector** (`site/inspector.html`)
- **Executive Qualification Cockpit** (`site/index.html`)

```text
Repeatable Evidence-to-Website Pipeline:
  1. scripts/e2e_rigor_audit.py       -> runs 34 CLI suites + Go -race + WASM -> live_evidence.json
  2. scripts/build_guide_site.py      -> renders 6 zero-CDN pages in site/guide/ using house-kit v2.0.0
  3. scripts/verify_guide_frontend.py -> enforces all 14 static & Playwright guards (mobile + desktop)
```

### Keeping the Website Honest: All 14 Automated Guards (`scripts/verify_guide_frontend.py`)

Websites are notoriously easy to clutter with hype, broken links, or hidden third-party trackers. Running `python3 scripts/verify_guide_frontend.py` enforces **14 automated static and headless-Chromium Playwright guards** across both **390 px mobile** and **1440 px desktop** in **light and dark themes**:

| # | Guard Name | Plain-English Check |
|---|---|---|
| 1 | **`h1`** (`h1_guard.py`) | Exactly **one** `<h1>` page title per HTML file so screen readers and hierarchy stay clean. |
| 2 | **`token`** (`token_guard.py`) | Zero raw hex color codes — every color must come from `house-kit/tokens.css`, with **zero green anywhere** (preventing fake "all green / certified" badges). |
| 3 | **`type`** (`type_guard.py`) | Readable typography (`>= 14 px` body text and clean type scale). |
| 4 | **`terms`** (`terms_guard.py`) | Zero banned marketing clichés (no hype words in HTML or `gpai-guide.css`). |
| 5 | **`one_label`** (`one_label_guard.py`) | Every figure and evidence pill uses only pre-approved honest labels from `site/guide/labels.txt` (such as `Measured local run` or `Not run`). |
| 6 | **`words`** (`words_guard.py`) | Plain-language sentence discipline (`<= 25` words per sentence). |
| 7 | **`tap_390`** (`tap_guard.py` at 390 px) | Every clickable link and button on a phone screen is at least `44 px` tall/wide so thumbs never mis-tap. |
| 8 | **`tap_1440`** (`tap_guard.py` at 1440 px) | Same `>= 44 px` comfortable tap/click targets on desktop monitors. |
| 9 | **`length`** (`length_guard.py`, `--budget 12`) | Keeps vertical page length within a 12-screen scroll budget so pages stay focused. |
| 10 | **`layout`** (`layout_guard.py`) | Zero horizontal scrollbars and zero overlapping text or boxes on mobile or desktop. |
| 11 | **`one_accent`** (`one_accent_guard.py`) | Exactly **one rust focus mark** per page/diagram so the reader's eye lands on the single most important component. |
| 12 | **`look`** (`look_guard.py`) | Visual rendering check and zero browser console errors in both light and dark modes. |
| 13 | **`zero_cdn_and_links`** | Zero external CDN `<script>`/`<link>` tags, zero broken local links, and `physical_execution_authorized: false` visibly present on all 6 pages. |
| 14 | **`live_evidence`** | Confirms `site/guide/data/live_evidence.json` exists, reports `all_passed: true`, and enforces `physical_execution_authorized: false`. |

---

## Quick Command Cheat Sheet

| Want to verify... | Run this command | What it proves |
|---|---|---|
| Privacy & cross-border rules | `gpai residency-redactor` | EU/US/JP region lock, PII scrubbing, kinematic SHA-256 seal |
| 6-standard global compliance | `gpai global-reg-matrix` | 100% SHA-256 coverage across EU AI Act, ISO 10218/15066/26262, IEC 61508, ATEX |
| Drift & lifecycle governance | `gpai iso42001-gate` | Revokes model at `PSI >= 0.25`, `> 5 s` oversight, or `> 24 h` incident SLA |
| Rival-safe near-miss sharing | `gpai incident-exchange` | `k >= 3` unique orgs, zero PII, anti-Sybil deduplication |
| Parametric fleet insurance | `gpai insurance-oracle` | Proof-based pricing, fail-open suspension, tampered-claim denial |
| Rebuild 6-page editorial site | `python3 scripts/build_guide_site.py` | Renders all 6 pages deterministically from `live_evidence.json` |
| Run all 14 frontend guards | `python3 scripts/verify_guide_frontend.py` | Static + Playwright mobile/desktop light/dark verification |

---

**Previous chapter:** [05. Math Proofs, Tamper-Proof Logs & Independent Verifiers — Explained From Scratch](05_MATH_PROOFS_AND_CRYPTO_FROM_SCRATCH.md)
