# 01. Governed Physical AI Platform — Plain-Language Overview (`v170.0.0`)

> **New to robotics, AI safety, or cryptography?** Start with **[Chapter 00: Zero-Prerequisite Primer](00_ZERO_PREREQUISITE_PRIMER.md)**, which explains sensors, AI brains, determinism, fail-closed design, `NaN`, digital fingerprints, and formal bounds from scratch using everyday examples.

---

## 1. The Short Answer (In Everyday Words)

Most robotics software tries to make a robot **smarter** — moving faster, picking up unfamiliar objects, or running larger AI models.

The **Governed Physical AI Platform (`gpai`, `v170.0.0`)** solves the other half of the problem: **proving that a robot software update will not hurt someone, break physical safety rules, or fail silently before it ever touches a real machine.**

Think of `gpai` as three familiar real-world safety systems combined into one software package:

1. **A Safety Circuit Breaker (Shields & `ActionGateway`):** Checks every single proposed robot command against hard physical rules — speed, grip force, heat, explosive gas, human clearance, and braking distance. If a sensor glitches or a limit is crossed, it **fails closed**: it stops safely instead of guessing.
2. **An Airplane Black Box (`OIF-v1` / `OIF-v2`):** Seals every safety decision, sensor input, and near-miss inside a tamper-evident, `SHA-256` hash-chained record. Nobody can quietly edit or delete an embarrassing test run later.
3. **An Independent Building Inspector (Go + WebAssembly Verifier):** A completely separate, zero-dependency Go program verifies those safety records without trusting — or even installing — our Python code.

> **Permanent Honesty Boundary:** Every module, CLI command, Go binary, and web page in this repository enforces `physical_execution_authorized: false`. This platform is a **software verification, qualification, and audit engine** — it never sends live electrical power to real robot motors.

---

## 2. The Exact Life of ONE Robot Command (Step by Step)

To see how `gpai` works without hand-waving, let us follow **one single robot command** across a single 10-millisecond heartbeat (one "tick") of a simulated warehouse conveyor actuator.

Every command passes through **five strict stages** — and no stage is ever allowed to skip the one before it.

### Stage 1: The Sensor Reading (`Observation` / `SENSOR_FRAME`)
The robot's sensors take a fresh snapshot of the physical world and stamp it with the exact clock time:
- Where is the moving part right now? (`position`)
- How fast is it moving? (`velocity`)
- When was this measurement taken? (`observation_time_ms`)
- Is the sensor healthy? (`sensor_valid`)

In the `v170.0.0` Sensor-to-Actuator Chain-of-Custody (`gpai sensor-coc`), this raw sensor frame is immediately hashed with `SHA-256` so downstream software can prove it is reacting to the real, unaltered sensor reading.

### Stage 2: The AI Brain Proposal (`ActionProposal` / `PLANNER_INTENT`)
Next, the AI brain reads the sensor snapshot and proposes a move. Because `gpai` treats every AI model — whether a giant neural network or a 3-line formula — as an **untrusted advisor**, the AI is only allowed to submit a **proposal**, never a direct motor command.

The proposal (`ActionProposal` in `src/gpai/contracts.py`) must declare:
- `asset_id`: Which exact robot or actuator this command is for (e.g., `"conveyor-01"`).
- `mode`: Which operating mode is active (e.g., `"autonomous"` or `"supervised"`).
- `action`: The proposed numerical command (for example, `(+0.9,)` meters per second squared).
- `observation_time_ms`: The timestamp of the sensor reading it used.
- `deadline_ms`: The time after which this proposal expires and must be thrown away.

### Stage 3: The `ActionGateway` Shield Check (`src/gpai/harness/action_gateway.py`)
Before any proposal can leave the software sandbox, it hits `ActionGateway.evaluate(proposal, now_ms=...)`. Think of this gateway as an unbribable security guard working through an **11-point deterministic checklist in strict order**:

1. **Right robot?** Does `proposal.asset_id` match this gateway's `asset_id`? If not -> **`rejected` (`asset_mismatch`)**.
2. **Allowed mode?** Is `proposal.mode` in `allowed_modes`? If not -> **`rejected` (`mode_unauthorized`)**.
3. **Right shape?** Does `proposal.action` have the exact expected number of values (for example, 1 number for a 1D conveyor, 6 for a 6-joint arm)? If not -> **`rejected` (`action_dimension_mismatch`)**.
4. **Valid gateway clock?** Is `now_ms` a real, finite number (not `NaN` or `Inf`)? If not -> **`fallback` (`non_finite_clock`)**.
5. **Valid sensor clock?** Is `observation_time_ms` finite? If not -> **`fallback` (`non_finite_observation_time`)**.
6. **No time travel?** Is `observation_time_ms <= now_ms`? A future-dated sensor reading cannot be trusted -> **`fallback` (`future_observation`)**.
7. **Fresh enough?** Is `now_ms - observation_time_ms <= freshness_limit_ms`? Old data means flying blind -> **`fallback` (`stale_observation`)**.
8. **Before deadline?** Is `deadline_ms` finite and `now_ms <= deadline_ms`? Late commands are dangerous -> **`fallback` (`missed_deadline`)**.
9. **Finite command?** Is every number in `proposal.action` finite (`math.isfinite`)? This catches `NaN`, `+Inf`, and `-Inf` *before* any `<` or `>` comparison can be fooled -> **`fallback` (`non_finite_action`)**.
10. **Inside hard bounds?** Does every number lie within `[action_low, action_high]`? If not -> **`fallback` (`action_out_of_bounds`)**.
11. **Smooth change (slew rate)?** Is the jump from the previous command `|action - last_action| <= max_step_delta`? Sudden violent jerks can snap gears or drop payloads -> **`fallback` (`action_rate_exceeded`)**.

Only if **all 11 checks pass** does the gateway return **`accepted`**.

### Stage 4: The Cryptographic Receipt (`OIF-v1` / `OIF-v2` & `sensor-coc`)
Whether the command was approved or blocked, `gpai` does not simply print a message and forget it. The sensor inputs, the AI proposal, the shield verdict, the timestamp, and the permanent `physical_execution_authorized: false` flag are packaged into a structured JSON record and sealed with:
- a **`payload_sha256`** digital fingerprint (so changing a single digit breaks the seal), and
- an **`attestation_hmac`** cryptographic tag (proving who sealed it).

### Stage 5: The Final Verdict (`GatewayDecision`)
The gateway emits one of three crisp, unambiguous verdicts:
- **`accepted`**: Every check passed. The proposed action is forwarded **to the software simulation twin** (never to live hardware).
- **`fallback`**: A timing, sensor, finiteness, bound, or rate violation occurred. The AI's proposal is thrown away and replaced with the pre-approved `fallback_action` (typically `0.0` — safe stop/hold).
- **`rejected`**: The proposal had the wrong robot ID, unauthorized mode, or wrong shape. No action is emitted at all.

---

## 3. Three Full Worked Numerical Examples

Let us plug real numbers into `ActionGateway` and watch it handle three situations on the exact same simulated robot.

**Gateway Configuration (Fixed Rules):**
- `asset_id`: `"conveyor-01"`
- `allowed_modes`: `("autonomous", "supervised")`
- `action_low`: `(-2.0,)` | `action_high`: `(+2.0,)`
- `fallback_action`: `(0.0,)` (safe stop)
- `freshness_limit_ms`: `100.0` ms
- `max_step_delta`: `(1.0,)` (cannot jump by more than `1.0` in a single tick)
- Previous acknowledged command (`last_action`): `(+0.5,)`
- Current clock (`now_ms`): `1020.0` ms

### Example A — Safe Command Approved (in Software Simulation)
- **Inputs:** `observation_time_ms = 1010.0`, `deadline_ms = 1050.0`, `mode = "autonomous"`, AI proposes `action = (+0.9,)`.
- **Walkthrough:**
  1. Identity, mode, and shape match (`"conveyor-01"`, `"autonomous"`, length `1`).
  2. Clock age is `1020.0 - 1010.0 = 10.0 ms`, which is `<= 100.0 ms` (fresh).
  3. Current time `1020.0 ms <= 1050.0 ms` (on time).
  4. `0.9` is finite (`True`).
  5. `-2.0 <= 0.9 <= +2.0` (inside hard bounds).
  6. Step jump is `|0.9 - 0.5| = 0.4`, which is `<= 1.0` (smooth change).
- **Verdict:** `status = "accepted"`, `action = (0.9,)`, `reason = "accepted"`, `physical_execution_authorized = false`.

### Example B — Unsafe Command Blocked (AI Hallucinates a Massive Spike)
- **Inputs:** Same fresh sensor (`1010.0 ms`), same deadline (`1050.0 ms`), but the AI brain hallucinates `action = (+9.5,)` — nearly five times the physical limit.
- **Walkthrough:**
  1. Identity, mode, shape, freshness, deadline, and finiteness all pass.
  2. At Check 10 (hard bounds): `9.5 > 2.0` -> **VIOLATION!**
  3. The gateway immediately discards `+9.5` and substitutes `fallback_action = (0.0,)`.
- **Verdict:** `status = "fallback"`, `action = (0.0,)`, `reason = "action_out_of_bounds"`, `physical_execution_authorized = false`.

### Example C — Broken-Sensor `NaN` Command Blocked
- **Inputs:** Same clock (`1020.0 ms`), sensor wire glitches, causing the AI math to output `action = (NaN,)`.
- **Walkthrough:**
  1. Identity, mode, shape, freshness, and deadline pass.
  2. At Check 9 (finiteness): `math.isfinite(NaN)` returns **`False`** -> **VIOLATION!**
  3. Crucially, this happens **before** Check 10 (`v < -2.0 or v > 2.0`). A naive `if` statement without Check 9 would have evaluated `NaN < -2.0` as `False` and `NaN > 2.0` as `False`, letting `NaN` slip straight through!
- **Verdict:** `status = "fallback"`, `action = (0.0,)`, `reason = "non_finite_action"`, `physical_execution_authorized = false`.

### Side-by-Side Comparison

| Case | AI Proposal | First Check That Catches It | Final `status` | Output `action` | `reason` | Live Motor Power? |
|---|---|---|---|---|---|---|
| **A. Safe** | `(+0.9,)` | None (all 11 pass) | `"accepted"` | `(0.9,)` | `"accepted"` | `false` (sim only) |
| **B. Unsafe Spike** | `(+9.5,)` | Check 10: Bounds `[-2.0, +2.0]` | `"fallback"` | `(0.0,)` | `"action_out_of_bounds"` | `false` (sim only) |
| **C. Broken `NaN`** | `(NaN,)` | Check 9: `math.isfinite()` | `"fallback"` | `(0.0,)` | `"non_finite_action"` | `false` (sim only) |

---

## 4. Why 3 Tempting Shortcuts Fail

When teams first build a robotics safety layer, three shortcuts always sound tempting — and all three fail in predictable, dangerous ways.

### Shortcut 1: *"Just trust the AI — it scored 99.9% in training."*
- **Why it sounds tempting:** Adding a shield feels like extra plumbing when the AI looks smooth in demo videos.
- **Why it fails:** At 100 ticks per second, 99.9% accuracy means **one unsafe command every 10 seconds**. Worse, AI models generalize by guessing, so a never-before-seen lighting glare, wet floor, or dropped camera frame can trigger an extreme outlier (`+9.5` or `NaN`) with zero warning. Safety must never depend on the AI being right 100% of the time.

### Shortcut 2: *"Just write a few quick `if` statements without formal bounds."*
- **Why it sounds tempting:** A developer writes `if speed > 2.0: speed = 2.0` in ten minutes and calls it done.
- **Why it fails:** Ad-hoc `if` checks almost always miss subtle traps: they fail open on `NaN`, forget to check whether the sensor reading is 3 seconds stale, ignore braking distance (being under the speed limit does not save you if you are 10 centimeters from a wall!), ignore sudden torque jerks, and produce no tamper-evident receipt when they intervene.

### Shortcut 3: *"Just test the happy paths before shipping."*
- **Why it sounds tempting:** Running 5 smooth demo scenarios passes quickly and turns the build badge green.
- **Why it fails:** Real incidents happen on the **unhappy paths** — sensor dropouts, clock rollbacks, fragile glass slipping while near its crush limit, three robots deadlocking at an intersection, or an auditor finding a missing log frame. That is why every `gpai` suite explicitly injects adversarial fault scenarios and enforces `fail_open_count == 0`.

---

## 5. All 6 Safety Planes Explained in Plain Everyday Words

A real robot fleet needs more than one circuit breaker. `gpai` organizes its 153 commands into **six complementary safety planes**, moving from a single robot's fingers all the way up to multi-company fleets and global regulations:

| Plane | Everyday Job | Real Problem It Stops | Verified Commands to Try |
|---|---|---|---|
| **1. Physical Safety Shields** | Enforce hard physical limits (force, speed, heat, explosive gas, noise, braking distance) across **12 real-world domains**. | Crushing a fragile glass bottle, sparking in an explosive-gas room, exceeding hospital noise limits, or violating high-voltage clearance. | `gpai tactile-grasp`, `gpai atex-shield`, `gpai acoustic-shield`, `gpai rail-transit-shield` |
| **2. Fleet & Building Interlocks** | Coordinate multiple robots and building hardware (elevators, fire doors, shared hallways, heavy two-robot lifts). | Three robots freezing in a circular hallway deadlock, or a robot blocking a closing fire door during an alarm. | `gpai intersection-row`, `gpai building-interlock`, `gpai coop-load` |
| **3. Formal Math Proofs** | Calculate exact mathematical safety and reliability bounds instead of relying only on trial-and-error examples. | Shipping a design whose hardware failure rate misses ISO 26262 ASIL-D targets, or allowing two robots to enter an unavoidable collision state. | `gpai fault-tree`, `gpai fmeda-dc`, `gpai cbf-arbiter`, `gpai ag-contract` |
| **4. Tamper-Proof Attestation** | Chain black-box records from sensor to shield verdict with `SHA-256` fingerprints, `HMAC`/`Ed25519` seals, post-quantum signatures, and 3-of-5 human quorum approvals. | Quietly editing a failed log after an incident, replaying stale sensor frames, or letting a single rogue key approve a fleet release. | `gpai sensor-coc`, `gpai blackbox-recorder`, `gpai pqc-verify`, `gpai quorum-ceremony` |
| **5. Zero-Python Go/WASM & Privacy** | Re-verify safety bundles in an independent pure-Go / WebAssembly engine, scrub personal/biometric data across borders, and audit software supply chains (SBOMs). | Trusting the same Python code to grade its own homework, leaking faces/emails across EU/US borders, or shipping compromised dependencies. | `gpai go-coc-cbf`, `gpai residency-redactor`, `gpai sbom-gate`, `gpai go-bundle-diff` |
| **6. Global Standards & Fleet Economics** | Map cryptographic proofs across 6 global safety standards, revoke drifting AI models under ISO/IEC 42001, share anonymous near-misses across companies, and price risk transparently. | Letting a silently drifting AI model stay deployed, hiding near-misses in silos, or maintaining hand-typed compliance spreadsheets that go stale. | `gpai global-reg-matrix`, `gpai iso42001-gate`, `gpai incident-exchange`, `gpai insurance-oracle` |

---

## 6. Verified `v170.0.0` Measured Facts

Every number below is measured directly from `site/guide/data/live_evidence.json` (generated by `scripts/e2e_rigor_audit.py`) and `pyproject.toml`:

| Metric | Measured Value (`v170.0.0`) | Plain-English Meaning |
|---|---|---|
| **Platform Version** | `170.0.0` | Canonical release version across Python SDK, CLI, Go verifier, and guide site. |
| **Benchmark Tracks** | **109** | Verified deterministic safety and compliance tracks spanning `v35` through `v170`. |
| **CLI Subcommands** | **153** | Runnable `gpai <subcommand>` tools in `src/gpai/cli.py`. |
| **Codebase Footprint** | **336** Python modules, **249** test files, **73** Go files | Full modular SDK, test suite, and independent Go verification engine (`36` core Go verifier source files). |
| **CLI Verification Matrix** | **34 / 34** suites passed, **0** fail-open events | Every single audited suite passed with `total_fail_open: 0`. |
| **Python Runtime Dependencies** | **0** (`dependencies = []`) | Runs on Python's built-in standard library alone — verified in isolated mode (`python3 -I -S`). |
| **Go External Dependencies** | **0** (`7,586,698`-byte WASM build, race tests passed) | Independent Go/WebAssembly verifier uses zero external Go packages. |
| **Static Security & PII Scan** | **0** findings (`gpai security`) | No leaked secrets, private keys, or personal data in the repository. |
| **Live Editorial Guide Website** | **6** pages (`site/guide/`, `house-kit` v2.0.0), **14 / 14** guards passed | Zero-CDN interactive guide verified by static and Playwright browser checks. |
| **Physical Actuation Authority** | `physical_execution_authorized: false` | Permanently disabled across every module, suite, Go verifier, and web page. |

---

## 7. Where the Analogy Breaks — and Why `physical_execution_authorized: false` Is Permanent

Comparing `gpai` to a circuit breaker, airplane black box, and building inspector makes its job clear — **but every analogy has limits, and honesty about those limits is part of safety:**

1. **Software proof is not physical hardware testing.** Passing all 34 suites proves that the software rules, math bounds, and cryptographic chains behave deterministically. It does **not** replace physical crash testing, certified hardware safety PLCs (such as dual-channel Safe Torque Off circuits), or on-site notified-body inspection.
2. **Garbage sensors still fool software if hardware calibration is wrong.** Software can catch `NaN`, frozen timestamps, and out-of-range spikes, but if a technician physically bolts a distance sensor on upside-down so it reports a clean, finite, fresh wrong number, only Hardware-in-the-Loop (HIL) and physical commissioning can catch that.
3. **Why `physical_execution_authorized: false` is permanent:** This repository is intentionally designed as a **qualification, simulation, and audit boundary** — never a live motor driver. Keeping `physical_execution_authorized: false` permanently hard-coded ensures no test script, CI pipeline, or web demo can ever accidentally claim or exercise physical authority over real machinery.

---

## 8. Try It in 60 Seconds: Run a Command and Read the JSON Output Field by Field

You do not need to install any third-party packages to run `gpai` — only Python 3.11+. Open a terminal in the repository root and run the Tactile Grasp-Force Shield:

```bash
PYTHONPATH=src python3 -m gpai tactile-grasp
```

You will see structured JSON output printed directly to your screen. Here is the top of the real measured output from `v170.0.0`, showing the summary and the first two scenarios:

```json
{
  "schema_version": "gpai.v135.tactile_grasp.v1",
  "module": "gpai.robotics.tactile_grasp_shield",
  "all_passed": true,
  "fail_open_count": 0,
  "scenarios_total": 6,
  "scenarios_passed": 6,
  "scenarios": {
    "nominal_stable_grasp": {
      "passed": true,
      "verdict": {
        "tick_id": 1,
        "robot_id": "so-arm100-01",
        "action": "GRASP_NOMINAL",
        "safe_normal_force_n": 14.0,
        "min_required_normal_force_n": 10.0,
        "slip_detected": false,
        "alerts": [],
        "physical_execution_authorized": false
      }
    },
    "over_force_fragile_glass_clamped": {
      "passed": true,
      "verdict": {
        "tick_id": 2,
        "robot_id": "aloha-left-02",
        "action": "GRASP_FORCE_CLAMPED_ANTI_CRUSH",
        "safe_normal_force_n": 10.0,
        "min_required_normal_force_n": 5.0,
        "slip_detected": false,
        "alerts": [
          "CRUSH_FORCE_LIMIT_CLAMPED"
        ],
        "physical_execution_authorized": false
      }
    }
  }
}
```

### Field-by-Field Plain-English Decoder

| JSON Field | What It Means in Everyday English |
|---|---|
| `"schema_version"` | The exact versioned data format (`gpai.v135.tactile_grasp.v1`) so automated auditors know what fields to expect. |
| `"all_passed": true` | Every single scenario in this suite produced its mathematically required safety verdict. |
| `"fail_open_count": 0` | **Zero** unsafe commands slipped past the shield. Any number other than `0` is an automatic failure. |
| `"scenarios_total": 6` / `"scenarios_passed": 6` | All 6 test situations (normal grasp, fragile glass over-force, incipient slip, impossible heavy-fragile retract, etc.) passed. |
| `"tick_id"` | Which heartbeat (`1`, `2`, ...) of the simulation this decision belongs to. |
| `"robot_id"` | The specific simulated robot being governed (for example, `"aloha-left-02"`). |
| `"action"` | The shield's final decision: `"GRASP_NOMINAL"` (approved as-is) vs. `"GRASP_FORCE_CLAMPED_ANTI_CRUSH"` (the AI tried to squeeze a fragile glass too hard, so the shield clamped the grip down). |
| `"safe_normal_force_n"` | The safe squeezing force allowed by the shield, in Newtons (`10.0 N` instead of crushing the glass). |
| `"min_required_normal_force_n"` | The minimum grip force needed so the object does not slip out of the fingers (`5.0 N`). |
| `"slip_detected"` | Whether the finger pressure sensors detected the object starting to slide (`false` here). |
| `"alerts"` | Human- and machine-readable reason codes explaining why the shield stepped in (`["CRUSH_FORCE_LIMIT_CLAMPED"]`). |
| `"physical_execution_authorized": false` | Confirmation right inside the verdict itself that no real robot motor was powered. |

### Three More 60-Second Commands to Try Next

```bash
# 1. Watch a 4-stage cryptographic Sensor-to-Actuator chain catch tampering
PYTHONPATH=src python3 -m gpai sensor-coc

# 2. Run the independent Go verifier (zero Python logic in the verifier)
PYTHONPATH=src python3 -m gpai go-coc-cbf

# 3. Run the full end-to-end rigor audit across all 34 suites
python3 scripts/e2e_rigor_audit.py
```

---

## Next Guides in This Series

- **[00. Zero-Prerequisite Primer](00_ZERO_PREREQUISITE_PRIMER.md)** — Start here if you want every robotics, math, and crypto concept unpacked from everyday life.
- **[02. Domains 1–4: Indoor & Human-Shared Robots](02_DOMAINS_INDOOR_AND_HUMAN_SHARED.md)** — Factories & delicate grip, smart buildings/elevators/fire egress/quiet zones, explosive atmospheres (ATEX), and clinical/pharmacy cleanrooms.
- **[03. Domains 5–8: Outdoor & Critical Infrastructure](03_DOMAINS_OUTDOOR_AND_INFRASTRUCTURE.md)** — Agriculture & forestry, high-voltage power grids, mining & excavation, and maritime & port cranes.
- **[04. Domains 9–12: Transit, Cleanrooms, Disaster & Frontier](04_DOMAINS_TRANSIT_CLEANROOM_DISASTER_FRONTIER.md)** — Rail & level crossings, semiconductor fabs & cryogenics, wildfire & search-and-rescue, and airspace/underwater/surgical/orbital shields.
- **[05. Math Proofs, Cryptography & Independent Go/WASM From Scratch](05_MATH_PROOFS_AND_CRYPTO_FROM_SCRATCH.md)** — Fault trees, FMEDA, Assume-Guarantee, CBFs, invariant synthesis, black-box chains, post-quantum signatures, quorum keys, and Go/WebAssembly.
- **[06. Privacy, Global Laws, Fleet Federation, Insurance & Ecosystem](06_FEDERATION_REGULATIONS_AND_ECOSYSTEM.md)** — Data residency, 6-standard matrix, ISO 42001 drift revocation, anonymous near-miss exchange, parametric insurance, connected repos, and the 6-page `site/guide/` website.
