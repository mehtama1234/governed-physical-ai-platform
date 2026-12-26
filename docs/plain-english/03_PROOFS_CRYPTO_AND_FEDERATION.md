# 03. Math Proofs, Tamper-Proof Evidence, Go/WASM & Fleet Federation — In Plain Words

Safety shields protect a robot on a single tick. To earn trust from **regulators, insurers, and multi-company fleets**, you also need math proofs, tamper-proof records, and a way to learn from near-misses without leaking private data.

Here is how those layers work in everyday terms.

---

## 1. Formal Math Proofs (Proving Safety Before Deployment)

Running 100 happy-path tests never proves a rare hardware failure is impossible. `gpai` includes five pure-stdlib formal engines that compute exact safety numbers:

- **Fault-Tree Analysis (`gpai fault-tree`):** Maps how small component failures combine (`AND`, `OR`, `K-of-N` gates) into a top-level hazard. It automatically catches any **Single Point of Failure (SPOF)** and checks IEC 61508 `SIL_2`, `SIL_3`, and `SIL_4` probability ceilings.
- **Hardware Diagnostic Coverage — FMEDA (`gpai fmeda-dc`):** Computes exact ISO 26262 hardware metrics (`SPFM`, `LFM`, and `PMHF` in FITs) to check whether diagnostics catch single-point and latent faults fast enough for `ASIL_B`, `ASIL_C`, or `ASIL_D`.
- **Compositional Assume-Guarantee Contracts (`gpai ag-contract`):** Checks chained software stages (`perception -> planner -> shield -> interlock`) to guarantee that what each downstream stage assumes is strictly promised by the upstream stage, with no circular dependencies.
- **Multi-Agent Control Barrier Functions (`gpai cbf-arbiter`):** When 2 to 6 robots move near each other, checks pairwise safety barriers (`||p_i - p_j||^2 - R^2 >= 0`). If two robots are on a collision course, it projects their velocities into safe directions — or stops everyone if no safe path exists.
- **Closed-Loop Invariant Synthesis (`gpai invariant-compiler`):** When a real near-miss occurs in the field, this compiler synthesizes a **strictly tighter** safety bound so that exact near-miss can never happen again — and blocks any change that tries to weaken an existing safety limit.

---

## 2. Tamper-Proof Evidence & Sensor Provenance

- **Black-Box Flight Recorder (`gpai blackbox-recorder`):** Keeps a circular ring buffer of telemetry frames chained by SHA-256 hashes. If an E-Stop or near-miss happens, it freezes the pre/post-trigger window. Deleting or editing a single frame breaks the chain.
- **Sensor-to-Actuator Chain-of-Custody (`gpai sensor-coc`):** Links every step from `SENSOR_FRAME -> PERCEPTION_STATE -> PLANNER_INTENT -> SHIELD_VERDICT` with monotonic sequence numbers, parent hashes, per-link HMAC signatures, and a strict `<= 50 ms` end-to-end latency ceiling.
- **Post-Quantum Hash Signatures (`gpai pqc-verify`):** Implements pure-stdlib WOTS+ / XMSS-style one-time hash signatures with strict leaf anti-reuse protection, protecting long-lived safety archives against future quantum attacks.
- **M-of-N Quorum Key Custody (`gpai quorum-ceremony`):** Requires 3 out of 5 independent custodians to sign off on a critical policy release — blocking duplicate/Sybil approvals, revoked keys, or expired ceremonies.

---

## 3. Why We Built a Separate Zero-Python Go & WebAssembly Verifier

If the same Python program that makes a safety decision is also the only program that verifies its own log, a shared bug could fool both.

So we built a completely independent verifier in **pure Go** (`native/gpai_oif_verifier/`, zero external dependencies):
- Compiles into a single standalone binary for **Linux, macOS, and Windows** (`gpai-oif-verify`) that runs in GitHub Actions with **zero Python installed**.
- Also compiles to **WebAssembly (`GOOS=js GOARCH=wasm`, ~7.58 MB)** so an auditor can inspect bundles right inside a web browser without uploading private files to any server.
- Tested under Go's `-race` detector across 8 concurrent goroutines (`gpai go-residency`, `gpai go-envelope`, `gpai go-domains`, `gpai go-world-os`, `gpai go-federation`, `gpai go-coc-cbf`, `gpai sesqui-go`).

---

## 4. Privacy, Global Standards & Fleet Economics

- **Cross-Border Data Residency & PII Redaction (`gpai residency-redactor`):** Enforces strict regional rules (`EU -> eu-central-1`, `US -> us-east-1`, `JP -> ap-northeast-1`), scrubs biometric/PII/secret fields (`face_embedding`, `biometric_id`, `home_gps`, emails, API keys), and preserves only kinematic safety digests.
- **Global 6-Standard Regulatory Matrix (`gpai global-reg-matrix`):** Maps SHA-256 evidence digests across **EU AI Act**, **ISO 10218**, **ISO/TS 15066**, **IEC 61508**, **ISO 26262**, and **IEC 60079 ATEX** in one signed dossier.
- **ISO/IEC 42001 Lifecycle & Drift-Revocation Gate (`gpai iso42001-gate`):** Monitors model cards, dataset lineage, human-oversight SLAs (`<= 5 s`), incident-reporting SLAs (`<= 24 h`), and automatically revokes a model's certificate if distribution drift (`PSI`) hits `>= 0.25`.
- **Cross-Org Federated Near-Miss Exchange (`gpai incident-exchange`):** Lets 3 or more separate companies share redacted near-miss warnings with `k >= 3` anonymity and zero PII leakage.
- **Parametric Robotics Insurance Oracle (`gpai insurance-oracle`):** Computes risk-adjusted underwriting quotes from verified SIL/ASIL proofs and safety margins, suspends coverage if `fail_open_count > 0`, and rejects any claim whose black-box hash chain was tampered with.
