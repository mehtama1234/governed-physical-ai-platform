# 05. Math Proofs, Tamper-Proof Logs & Independent Verifiers — Explained From Scratch

**Reading time:** ~18 minutes · **Prerequisites:** None (zero background in probability, control theory, cryptography, or computer languages required) · **Platform version:** `v170.0.0`

---

## Why Testing a Robot 100 Times Is Never Enough

Imagine a friend builds a brand-new bridge and drives a truck across it 100 times in sunny weather. Nothing breaks. Would you let a school bus cross it during a storm?

Probably not. Driving across 100 times only proves the bridge survived those 100 trips. It does **not** prove what happens if one steel cable snaps, if two heavy trucks meet in the middle, or if someone secretly edits the inspection log afterward.

Robots in hospitals, factories, and warehouses face the exact same problem. Running 100 happy-path tests never proves a rare failure is impossible. That is why the **Governed Physical AI Platform (`gpai` v170.0.0)** pairs its live safety shields with **five mathematical proof engines**, **four tamper-proof logging and cryptography tools**, and a **second, completely independent verifier written in a different computer language**.

Every single tool in this chapter obeys one hard rule: `physical_execution_authorized` is always `false`. These engines calculate proofs, seal audit records, and block unsafe designs in software — they never spin a live motor on their own.

Let us unpack every single one from everyday life, step by step, with exact numbers you can check on a pocket calculator.

---

## 1. Fault-Tree Analysis (`gpai fault-tree`)

### The Everyday Puzzle: Backup Brakes vs. One Cheap Fuse

Suppose you ride a bicycle down a steep hill.
- If your bike has **two independent brakes** (front and rear), you only lose all braking if the front brake fails **AND** the rear brake fails at the same time.
- Now suppose both brakes are electric and share **one single cheap power fuse**. If that fuse blows, **both** brakes die together. That single fuse is a **Single Point of Failure (SPOF)** — one broken part that ruins the whole safety system.

**Fault-Tree Analysis (FTA)** is a way of drawing a family tree of everything that can go wrong, starting from small parts at the bottom (`BasicEvent`) and climbing up to one disaster at the top.

### The Three Logic Gates (In Everyday Words)

1. **`AND` Gate (`AndGate` — "Both Must Break"):** Like a bank vault with two separate locks. If Lock A has a 1-in-10,000 chance of failing in an hour (`0.0001`), and Lock B independently has a 1-in-10,000 chance (`0.0001`), the chance that **both** break in the same hour is:
   $$0.0001 \times 0.0001 = 0.00000001 = 10^{-8}$$
   Multiplying small fractions makes the failure chance dramatically smaller.
2. **`OR` Gate (`OrGate` — "Either One Breaks Everything"):** Like a chain of links. If Link A breaks **OR** Link B breaks, the chain snaps. Adding more parts to an `OR` gate makes failure *more* likely, not less.
3. **`K-of-N` Voting Gate (`KOfNGate` — "Majority Rules"):** Suppose a robot uses **3** independent distance sensors and stops whenever at least **2** of them disagree. The system only gets fooled if **2 out of 3** sensors fail during the same hour.

### What `SIL 2`, `SIL 3`, and `SIL 4` Mean in Human Years

Safety engineers measure rare hazards using **PFH** — the *Probability of Hazardous Failure per Hour*. Because decimals like `0.0000001` are hard to picture, let us translate the international **IEC 61508** safety tiers enforced by `gpai fault-tree` into human years (1 year = 8,760 hours):

| Safety Tier | Max Allowed PFH (per hour) | Plain-English Meaning (Average Time Between Failures) |
|---|---|---|
| **`SIL_2`** | `<= 1e-6` (`0.000001`) | At most 1 failure per **1,000,000 hours** (about **114 years**) |
| **`SIL_3`** | `<= 1e-7` (`0.0000001`) | At most 1 failure per **10,000,000 hours** (about **1,141 years**) |
| **`SIL_4`** | `<= 1e-8` (`0.00000001`) | At most 1 failure per **100,000,000 hours** (about **11,415 years**) |

### Worked Arithmetic: Safe Design vs. Blocked Design

- **Safe (`SIL_4` Pass):** Dual independent brakes in an `AndGate`, each with `pfh = 0.0001` (`1e-4`).
  - Minimal Cut Set (the smallest group of broken parts that causes the hazard): `{brake_A, brake_B}` — size 2, so **zero Single Points of Failure**.
  - Top-event PFH: `0.0001 × 0.0001 = 1e-8 <= 1e-8` -> **APPROVED for `SIL_4`**.
- **Blocked (SPOF + Too Risky):** Put those same dual brakes behind an `OrGate` with one shared power fuse (`pfh = 0.0001`).
  - Minimal Cut Sets: `{shared_fuse}` (size 1!) and `{brake_A, brake_B}` (size 2).
  - Top-event PFH: roughly `0.0001` (`1e-4`), which is **1,000 times worse** than `SIL_3`.
  - Verdict: **BLOCKED** with `SINGLE_POINT_OF_FAILURE_DETECTED` and `PFH_EXCEEDS_SIL_TARGET`.
- **Voting Check (`2-of-3` Sensors):** If 3 sensors each have `pfh = 0.0001`, the exact chance that 2 or 3 fail together is `3 × (0.0001)^2 × (0.9999) + (0.0001)^3 ≈ 3 × 10^-8`. That has zero SPOFs and passes `SIL_3` (`<= 1e-7`), though it would not pass `SIL_4` (`<= 1e-8`).

```text
   SAFE DESIGN (Zero SPOF)              BLOCKED DESIGN (1 SPOF!)
         [AND Gate]                           [OR Gate]
        /          \                         /         \
  [Brake A]      [Brake B]            [Shared Fuse]   [AND Gate]
  p = 0.0001     p = 0.0001            p = 0.0001     /        \
                                                [Brake A]   [Brake B]
  PFH = 1e-8 -> SIL_4 PASS             PFH ≈ 1e-4 -> BLOCKED (SPOF!)
```

`gpai fault-tree` also rejects broken math inputs fail-closed: passing `NaN` or `Infinity` triggers `NON_FINITE_PFH`, and passing a probability outside `[0.0, 1.0]` triggers `OUT_OF_RANGE_PFH`.

**Try it yourself:** Run `gpai fault-tree` to execute the deterministic fault-tree suite and inspect its SHA-256 + HMAC-SHA256 sealed proof bundle.

---

## 2. Hardware Diagnostic Coverage — FMEDA (`gpai fmeda-dc`)

### What Is a `FIT`?

Computer chips and motor drivers fail very rarely, so writing `0.000000001` failures per hour gets messy fast. Engineers instead use a unit called a **FIT** (*Failure In Time*):

> **1 FIT = 1 hardware failure per 1,000,000,000 (one billion) operating hours — roughly 114,155 years!**

If a chip is rated at `100 FIT`, that means if you ran 100,000 identical chips continuously for 100 hours (10 million chip-hours), you would expect about 1 random hardware failure.

### Single-Point Faults vs. Silent "Latent" Faults

Not all hardware breaks are equally dangerous. Think about a **smoke detector** in your hallway:
1. **Single-Point Fault:** A wire inside your toaster shorts out and starts a fire immediately. A **safety mechanism** (like a thermal cutoff switch) is designed to catch this fault right away. The fraction it catches is called **Single-Point Diagnostic Coverage (`dc_spf`)**.
2. **Latent Fault ("Hidden Backup Failure"):** The battery inside your smoke detector quietly dies in June. Nothing catches fire in June, so nobody notices. Then in December, the toaster shorts out — and because the backup alarm was silently dead, the house burns down. The fraction of backup failures caught by periodic self-tests (like a "low battery" chirp) is called **Latent Diagnostic Coverage (`dc_lfm`)**.

### The Three ISO 26262 Scores (`SPFM`, `LFM`, `PMHF`)

**FMEDA** (*Failure Modes, Effects, and Diagnostic Analysis*) adds up the FIT rates of every safety-related part (`lambda_sr`) and computes three exact scores defined in `src/gpai/formal/fmeda_dc_verifier.py`:

1. **Unprotected single-point + residual fault rate:** $\lambda_{\text{spf,rf}} = \sum \text{FIT} \times (1 - \text{dc\_spf})$
2. **Silent latent fault rate:** $\lambda_{\text{mpf,l}} = \sum \text{FIT} \times \text{dc\_spf} \times (1 - \text{dc\_lfm})$
3. **Three final grades:**
   - **SPFM (Single-Point Fault Metric):** $1 - (\lambda_{\text{spf,rf}} / \lambda_{\text{sr}})$ — percentage of immediate hazards caught.
   - **LFM (Latent Fault Metric):** $1 - (\lambda_{\text{mpf,l}} / (\lambda_{\text{sr}} - \lambda_{\text{spf,rf}}))$ — percentage of hidden backup faults caught before a second fault strikes.
   - **PMHF (Probabilistic Metric for random Hardware Failures):** $\lambda_{\text{spf,rf}} + 0.01 \times \lambda_{\text{mpf,l}}$ (measured in FITs).

Here are the exact **ISO 26262** passing bars enforced by `gpai fmeda-dc`:

| Automotive / Mobile Grade | Minimum `SPFM` | Minimum `LFM` | Maximum `PMHF` |
|---|---|---|---|
| **`ASIL_B`** | `>= 90%` (`0.90`) | `>= 60%` (`0.60`) | `<= 100.0 FIT` |
| **`ASIL_C`** | `>= 97%` (`0.97`) | `>= 80%` (`0.80`) | `<= 100.0 FIT` |
| **`ASIL_D`** (strictest) | `>= 99%` (`0.99`) | `>= 90%` (`0.90`) | `<= 10.0 FIT` |

### Worked Arithmetic: Passing `ASIL_D` vs. Failing on a Silent Battery

Suppose a robot brake controller has a total safety-related failure rate of `lambda_sr = 100 FIT`.
- **Safe (`ASIL_D` Pass):** Its safety watchdog catches `99.5%` of immediate faults (`dc_spf = 0.995`) and its power-on self-test catches `95%` of hidden backup faults (`dc_lfm = 0.95`).
  - `lambda_spf_rf = 100 × (1 - 0.995) = 0.5 FIT`
  - `lambda_mpf = 100 × 0.995 = 99.5 FIT`
  - `lambda_mpf_l = 99.5 × (1 - 0.95) = 4.975 FIT`
  - `SPFM = 1 - (0.5 / 100) = 99.5%` (beats `99%`)
  - `LFM = 1 - (4.975 / 99.5) = 95.0%` (beats `90%`)
  - `PMHF = 0.5 + (0.01 × 4.975) = 0.54975 FIT` (far below `10.0 FIT`) -> **APPROVED for `ASIL_D`**.
- **Blocked (Broken Self-Test):** Keep everything identical, except the self-test only catches `50%` of hidden faults (`dc_lfm = 0.50`).
  - `lambda_mpf_l` jumps to `49.75 FIT`, so `LFM` drops to `50.0%` (below `90%`).
  - Verdict: **BLOCKED** with `LFM_BELOW_ASIL_TARGET`.

**Try it yourself:** Run `gpai fmeda-dc` to see all passing, failing, and tampered-bundle checks.

---

## 3. Assume-Guarantee Contracts (`gpai ag-contract`)

### The Everyday Picture: A 4-Person Relay Race

Imagine a 4-person relay team passing a baton down a track:
1. **Perception** (spots people and walls)
2. **Planner** (chooses a path)
3. **Shield** (checks speed and force limits)
4. **Interlock** (hardware safety gate)

Each runner can be an Olympic champion on their own and still drop the baton! Why? Suppose Runner 1 promises: *"I will hand you the baton somewhere within 15 centimeters of the white line."* Meanwhile, Runner 2 was built assuming: *"The baton will always arrive within 10 centimeters of the white line."* Both runners pass their solo tests, yet the handoff fails in real life.

### Strict Interval Entailment & Circular-Loop Catching

In `src/gpai/formal/assume_guarantee_verifier.py`, every software stage writes down a formal **contract** made of closed number intervals `[min_val, max_val]`:
- **Assumptions:** What this stage *needs* from upstream stages to stay safe.
- **Guarantees:** What this stage *promises* to deliver to downstream stages.

A handoff is mathematically valid (**entailed**) if and only if the upstream promise fits **completely inside** the downstream need:
$$\text{promised\_min} \ge \text{required\_min} \quad \text{AND} \quad \text{promised\_max} \le \text{required\_max}$$

### Worked Example: Safe Handoff vs. Dropped Baton vs. Infinite Loop

- **Safe Handoff:** Perception guarantees position error in `[-0.05, +0.05] m`. Planner assumes `[-0.10, +0.10] m`. Since `-0.05 >= -0.10` and `+0.05 <= +0.10`, the promise sits safely inside the assumption -> **APPROVED**.
- **Blocked Handoff:** Perception upgrades its camera and now only guarantees `[-0.15, +0.15] m`, while Planner still assumes `[-0.10, +0.10] m`. The error can spill outside Planner's safe zone -> **BLOCKED** with `ASSUMPTION_NOT_ENTAILED` (plus an exact counterexample showing the gap).
- **Blocked Circular Dependency:** What if Perception claims *"I stay accurate as long as Planner keeps speed low"* while Planner claims *"I keep speed low as long as Perception stays accurate"*? That is circular logic — nobody proved the first step! `gpai ag-contract` runs **Kahn's topological sort** on the module graph and blocks any cycle immediately with `CYCLIC_CONTRACT_DEPENDENCY`.

**Try it yourself:** Run `gpai ag-contract` to inspect compositional contract verification across a multi-stage pipeline.

---

## 4. Multi-Agent Control Barrier Functions (`gpai cbf-arbiter`)

### The Everyday Picture: Invisible Rubber Bumpers in a Hallway

Now put **two to six moving robots** into the same warehouse hallway. Even if every single robot obeys its own speed limit, two robots walking toward each other from opposite ends will still collide unless someone coordinates them.

Picture an **invisible circular rubber bumper** of radius $R$ (default `1.5 m`) around every pair of robots. Let Robot $i$ sit at $(x_i, y_i)$ and Robot $j$ sit at $(x_j, y_j)$. The distance squared between them minus the bumper radius squared is called the **barrier function** $h_{ij}$:
$$h_{ij} = (x_i - x_j)^2 + (y_i - y_j)^2 - R^2 \ge 0$$

- If $h_{ij} > 0$, the robots are safely outside each other's rubber bumper.
- If $h_{ij} = 0$, their bumpers are touching.
- If $h_{ij} < 0$, they have already breached the safety bubble!

Knowing they are safe *right now* is not enough — what if they are sprinting straight at each other? A **Control Barrier Function (CBF)** also checks how fast the bubble is shrinking ($\dot{h}_{ij}$) and enforces one simple rule:
$$\dot{h}_{ij} + \alpha \cdot h_{ij} \ge 0$$
where $\dot{h}_{ij} = 2 \cdot \big((x_i - x_j)(v_{x,i} - v_{x,j}) + (y_i - y_j)(v_{y,i} - v_{y,j})\big)$ and $\alpha > 0$ (default `1.0`) controls how gently the robots must slow down as they approach the bumper edge. Think of it as: *"The closer you get to the bumper, the slower you are allowed to close the remaining gap."*

### Exact 2-Robot Worked Calculation (Velocity Projection vs. All-Stop)

Let `R = 1.5 m` (so `R^2 = 2.25`) and `alpha = 1.0`.
- **Setup:** Robot A is at `(0.0, 0.0)` and Robot B is at `(2.0, 0.0)`.
  - Horizontal gap `dx = x_A - x_B = 0.0 - 2.0 = -2.0 m`, vertical gap `dy = 0.0`.
  - Current barrier: `h_AB = (-2.0)^2 + 0^2 - 2.25 = 4.0 - 2.25 = +1.75` (safe right now!).
- **Case 1 — Head-On Rush (Fixed by `CBF_SAFE_PROJECTION`):**
  - Robot A wants to drive right at `vx_A = +1.0 m/s`. Robot B wants to drive left at `vx_B = -1.0 m/s`.
  - Relative velocity: `vx_A - vx_B = 1.0 - (-1.0) = +2.0 m/s`.
  - Rate of barrier change: `h_dot = 2 × (-2.0) × (+2.0) = -8.0`.
  - CBF margin: `h_dot + alpha × h_AB = -8.0 + (1.0 × 1.75) = -6.25 < 0` -> **UNSAFE!** At this speed they would slam through the bumper.
  - **What `gpai cbf-arbiter` does:** It does not just panic. It projects their velocities onto the nearest safe velocities that make `h_dot >= -1.75`. Solving `2 × (-2.0) × (vx_A - vx_B) >= -1.75` gives `vx_A - vx_B <= 0.4375 m/s`. Splitting the slowdown evenly between both robots yields `vx_A = +0.21875 m/s` and `vx_B = -0.21875 m/s`. Check the math: `h_dot = 2 × (-2.0) × 0.4375 = -1.75`, so `margin = -1.75 + 1.75 = 0.0 >= 0`. Both robots keep moving smoothly without colliding!
- **Case 2 — Already Inside the Bumper (Forced `MULTI_AGENT_ALL_STOP`):**
  - Suppose Robot B is already at `(1.0, 0.0)`. Now `h_AB = (-1.0)^2 - 2.25 = -1.25 < 0`.
  - Verdict: **BLOCKED** with `INITIAL_SAFETY_RADIUS_BREACHED` -> `MULTI_AGENT_ALL_STOP`, commanding `(0.0, 0.0)` for every robot. The same all-stop triggers if 3 or more robots box each other in with no feasible safe velocity (`CBF_PROJECTION_INFEASIBLE`).

```text
Hallway (R = 1.5 m rubber bumper):
  Robot A (0.0, 0.0) ---> +1.0 m/s        -1.0 m/s <--- (2.0, 0.0) Robot B
  Projected safe speeds: +0.21875 m/s  |  -0.21875 m/s  (margin = 0.0 >= 0)
```

Every `CBFProofBundle` emits exactly one of three deterministic actions:
- **`NOMINAL_SAFE_PASS`** — requested velocities already satisfy `h_dot + alpha * h >= 0` for every pair.
- **`CBF_SAFE_PROJECTION`** — arbiter trims closing velocities just enough to keep every bumper intact.
- **`MULTI_AGENT_ALL_STOP`** — initial radius breached, non-finite inputs, or no safe path exists; all robots halt to `(0.0, 0.0)`.

**Try it yourself:** Run `gpai cbf-arbiter` to inspect all 5 multi-agent scenarios and their sealed `CBFProofBundle` digests.

---

## 5. Closed-Loop Invariant Synthesis (`gpai invariant-compiler`)

### The Everyday Picture: Lowering a Speed Limit After a Skid — and Locking Out Loopholes

Suppose a warehouse hallway has a speed limit of `2.0 m/s`. One rainy Tuesday, a robot driving at `1.80 m/s` skids slightly around a corner — nobody is hurt, so it is a **near-miss**.

If an engineer merely writes a sticky note saying *"be careful on Tuesday,"* the next software update could repeat the exact same skid. Instead, `src/gpai/formal/incident_to_invariant_compiler.py` turns the near-miss telemetry (`NearMissTrace`) into a **new, strictly tighter mathematical limit** (`EnvelopeBound`) with a built-in safety buffer (`safety_buffer_ratio`, between `0%` and `50%`).

### Worked Arithmetic: Monotonic Tightening vs. Blocked Weakening

- **Tightening an `UPPER` limit (Safe Synthesis):**
  - Old limit: `2.00 m/s`.
  - Near-miss peak observed: `1.80 m/s`, with a `15%` safety buffer (`safety_buffer_ratio = 0.15`).
  - Formula: `buffered = peak × (1 - 0.15) = 1.80 × 0.85 = 1.53 m/s`.
  - New limit: `min(2.00, 1.53) = 1.53 m/s`.
  - Check both requirements: `1.53 < 2.00` (strictly tighter) AND `1.80 > 1.53` (the near-miss speed is now permanently outlawed) -> **APPROVED**.
- **Blocking a Sneaky Weakening Patch:**
  - Next month, someone submits a patch trying to bump the speed limit from `1.53 m/s` back up to `1.90 m/s` (or tries to push a `LOWER` minimum-clearance limit downward).
  - `verify_monotone_tightening` refuses the change immediately with `INVARIANT_WEAKENING_BLOCKED`. Safety boundaries are a one-way ratchet: field near-misses can only tighten them, never loosen them silently.

**Try it yourself:** Run `gpai invariant-compiler` to verify upper tightening, lower tightening, and weakening rejection.

---

## 6. Tamper-Proof Provenance & Cryptography

Before explaining the four cryptographic tools, let us define two building blocks in 30 seconds:
- **SHA-256 Hash (a "Digital Fingerprint"):** Feed any file or JSON record into SHA-256 and out pops a unique 64-character hex code. Change even one single digit from `1.50` to `1.51`, and the entire 64-character fingerprint scrambles beyond recognition. You also cannot reverse-engineer the file from its fingerprint.
- **HMAC-SHA256 (a "Wax Seal With a Secret Stamp"):** Anyone can compute a SHA-256 fingerprint, so an attacker could edit a file *and* recompute its fingerprint. An **HMAC** mixes in a **secret key** before hashing. Without that secret key, nobody can forge a matching stamp.

Here is how `gpai` uses those two primitives across four layers:

### 6.1 Black-Box Flight Recorder (`gpai blackbox-recorder`)
Just like an airplane's orange flight recorder, `src/gpai/attestation/blackbox_flight_recorder.py` keeps a fixed-size **64-frame circular ring buffer** (`capacity=64`).
- Every frame includes the SHA-256 fingerprint of the **previous frame**, forming an unbroken chain starting from `"GENESIS"`.
- If an emergency happens (`TRIGGER_ESTOP`, `TRIGGER_COLLISION_NEAR_MISS`, or `TRIGGER_THERMAL_CUTOFF`), the recorder captures **5 more post-trigger frames** (`post_trigger_frames=5`) and then **permanently freezes** the buffer so new telemetry cannot overwrite the crash evidence.
- **Tamper test:** Delete frame 12 -> `SEQUENCE_GAP_DETECTED`. Edit one number in frame 12 -> `FRAME_HASH_MISMATCH` and `CHAIN_LINK_BROKEN`. Forge the outer seal -> `HMAC_SIGNATURE_INVALID`.

### 6.2 Sensor-to-Actuator Chain-of-Custody (`gpai sensor-coc`)
How do you prove a robot's braking command actually came from *this* camera frame taken 12 milliseconds ago, and not from a stale or spoofed message?
`src/gpai/attestation/sensor_actuator_coc.py` stamps every single tick across **four mandatory stages in exact order**:
1. `SENSOR_FRAME` (parent hash = `"0" * 64`)
2. `PERCEPTION_STATE` (links to stage 1's hash)
3. `PLANNER_INTENT` (links to stage 2's hash)
4. `SHIELD_VERDICT` (links to stage 3's hash)

Every link must satisfy four hard checks:
- **Exact stage order** (`INVALID_STAGE_ORDER` if skipped or swapped).
- **Strictly increasing sequence numbers** (`1, 2, 3, 4` -> catches replays with `NON_MONOTONIC_SEQUENCE`).
- **Non-decreasing timestamps AND total end-to-end latency `<= 50 ms`** (`TIMESTAMP_ROLLBACK` or `LATENCY_BUDGET_EXCEEDED`). Why `50 ms`? At `2 m/s`, a 100 ms stale reading means the robot is acting on where a human stood 20 cm ago!
- **Per-link HMAC-SHA256 hardware Root-of-Trust stamp** (`INVALID_LINK_HMAC` if forged).

**Worked Timeline:**
- **Pass (`CHAIN_VERIFIED`):** `SENSOR_FRAME (seq=1, t=1000 ms)` -> `PERCEPTION_STATE (seq=2, t=1012 ms)` -> `PLANNER_INTENT (seq=3, t=1028 ms)` -> `SHIELD_VERDICT (seq=4, t=1044 ms)`. Total elapsed = `44 ms <= 50 ms`, every parent hash matches, every HMAC matches.
- **Blocked (`CHAIN_REJECTED_FAIL_CLOSED`):** If `SHIELD_VERDICT` arrives at `t=1060 ms`, total elapsed = `60 ms > 50 ms` -> **`LATENCY_BUDGET_EXCEEDED`**.

### 6.3 Post-Quantum Hash Signatures (`gpai pqc-verify`)
Today's common internet signatures (RSA, ECDSA) rely on math puzzles that a large future **quantum computer** could crack — meaning a 20-year-old safety archive could theoretically be forged decades from now.

`src/gpai/attestation/pqc_hash_signatures.py` implements **WOTS+ / XMSS-style hash-based signatures** using only SHA-256, which quantum computers cannot break efficiently.
- **The Everyday Picture (Scratch-Off Lottery Booklet):** Imagine a booklet of **16 single-use scratch-off tickets** (`height=4`, $2^4 = 16$ leaves). Each ticket has **67 mini-chains** (`32` SHA-256 bytes = `64` base-16 nibbles + `3` checksum digits = `67` chains, max `15` hash steps per chain). To sign a document, you scratch off a specific pattern on Ticket #0 matching the document's fingerprint. Anyone can verify the ticket against the booklet's single **Merkle root** cover seal.
- **Why reusing a ticket is strictly forbidden:** Scratching off Ticket #0 a *second* time for a different document reveals extra hidden cells that let an attacker forge a third signature! That is why the engine tracks every spent leaf and fails closed with `OTS_KEY_REUSE_BLOCKED` on reuse and `OTS_TREE_EXHAUSTED` once all 16 tickets are spent.
- **Hybrid belt-and-suspenders:** `verify_hybrid_pqc_signature` checks **both** the post-quantum WOTS+/Merkle proof **and** a classical HMAC-SHA256 tag.

### 6.4 M-of-N Quorum Key Custody (`gpai quorum-ceremony`)
Never let one rogue engineer (or one stolen laptop) push a safety-policy change to a fleet of robots. `src/gpai/attestation/quorum_hsm_ceremony.py` works like a nuclear launch room requiring **3 out of 5 independent keys** (`M = 3`, `N = 5`):
1. `safety_officer` (`custodian-safety-01`)
2. `chief_engineer` (`custodian-chief-02`)
3. `external_auditor` (`custodian-auditor-03`)
4. `ops_lead` (`custodian-ops-04`)
5. `security_lead` (`custodian-security-05`)

Every approval share is bound to one exact `ceremony_id`, one single-use `nonce`, one `payload_sha256`, and a **300-second (5-minute) validity window**.
- **Blocked attacks:** One custodian submitting 3 copies of their own key -> `DUPLICATE_CUSTODIAN_SYBIL`. A fired custodian trying to sign -> `CUSTODIAN_UNKNOWN_OR_REVOKED`. Reusing an old ceremony approval -> `CEREMONY_NONCE_REPLAY`. Submitting after 5 minutes -> `SHARE_EXPIRED`.

---

## 7. Why We Built an Independent Go & WebAssembly Verifier (`native/gpai_oif_verifier/`)

### Two Independent Accountants Checking the Same Ledger

Suppose a bank writes a Python program that calculates customer balances **and** uses that exact same Python program to audit its own ledger. If there is a subtle bug in the Python code — say, misreading a negative number — the auditor shares the exact same blind spot!

That is why `gpai` includes a completely separate verifier written from scratch in **Go** (`native/gpai_oif_verifier/`, **36 Go source files / 73 total Go files**, **zero external dependencies**):
- **What is Go?** A fast, compiled programming language with strict types and no Python runtime needed. It compiles into a single self-contained executable (`gpai-oif-verify`) for **Linux, macOS, and Windows**. A customer's GitHub Actions workflow can download that one binary and verify safety bundles with **zero Python installed**.
- **What is WebAssembly (`GOOS=js GOARCH=wasm`)?** Normally, web browsers only run JavaScript. **WebAssembly (WASM)** is a safe, sandboxed bytecode format that lets browsers run compiled Go code locally on your own computer. Our Go verifier compiles to a `~7.59 MB` (`7,586,698` bytes) `.wasm` module (`wasm_entry.go`) exposing `gpaiVerifyOIFv2Bytes`, `gpaiEvalSpaceRPOJSON`, and `gpaiCanonicalSHA256`. That means a regulator or insurer can drop a private safety bundle into the browser inspector and verify every hash **without ever uploading the file to any cloud server**.
- **What does `-race` concurrency testing mean?** In real deployments, 8 robots or 8 CI jobs might verify bundles at the exact same millisecond. If two workers accidentally scribble over the same piece of memory at once (a **data race**), a verifier can produce random garbage. Go's built-in `-race` detector watches every memory read and write while **8 concurrent goroutines** hammer the verifier simultaneously.

| Go `-race` CLI Command | What the Independent Go Verifier Cross-Checks |
|---|---|
| `gpai go-residency` | Cross-border region lock & zero PII leakage |
| `gpai go-envelope` | Safety envelope bounds & non-finite guards |
| `gpai go-domains` | Critical-infrastructure domain shields |
| `gpai go-world-os` | Universal physical-AI world-OS safety invariants |
| `gpai go-federation` | Federated near-miss exchange & parametric insurance oracle |
| `gpai go-coc-cbf` | 4-stage Sensor-to-Actuator CoC (`<= 50 ms`) & pairwise CBF barriers |
| `gpai sesqui-go` | Cross-release sesquicentennial conformance suite (`0` races) |

---

## Quick Command Cheat Sheet

| Want to verify... | Run this CLI command | What it proves |
|---|---|---|
| Fault trees & SIL 2/3/4 | `gpai fault-tree` | No SPOFs; exact PFH under IEC 61508 ceilings |
| Hardware FMEDA & ASIL B/C/D | `gpai fmeda-dc` | Exact SPFM, LFM, and PMHF (FITs) under ISO 26262 |
| Pipeline handoff contracts | `gpai ag-contract` | Upstream guarantees entail downstream assumptions; zero cycles |
| Multi-robot hallway safety | `gpai cbf-arbiter` | Pairwise CBF velocity projection or fail-closed all-stop |
| Near-miss rule tightening | `gpai invariant-compiler` | Strictly tighter bounds; blocks any safety weakening |
| Crash ring-buffer log | `gpai blackbox-recorder` | 64-frame hash chain, 5-frame crash freeze, tamper detection |
| Sensor-to-shield lineage | `gpai sensor-coc` | 4-stage order, monotonic `seq`, `<= 50 ms` latency, per-link HMAC |
| Post-quantum archive seals | `gpai pqc-verify` | WOTS+/XMSS + HMAC hybrid check; blocks leaf reuse |
| 3-of-5 release approvals | `gpai quorum-ceremony` | 3-of-5 HSM shares; blocks Sybil, revoked, expired, or replayed shares |
| Independent Go + `-race` check | `gpai go-coc-cbf` | Zero-Python Go verification under 8-worker `-race` testing |

---

**Next chapter:** [06. Global Regulations, Fleet Federation, Parametric Insurance & Ecosystem Guide](06_FEDERATION_REGULATIONS_AND_ECOSYSTEM.md)
