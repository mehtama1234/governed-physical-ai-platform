# 00. Zero-Prerequisite Primer — Everything You Need Before Reading `gpai` (`v170.0.0`)

Welcome. You do **not** need a background in robotics, physics, mathematics, cryptography, software engineering, or industrial safety standards to understand the **Governed Physical AI Platform (`gpai`)**.

This primer builds every single core idea from everyday life, one step at a time. Whenever a technical word appears, we explain the ordinary physical idea underneath it first. By the time you finish this chapter, you will know what a robot control loop is, why modern AI brains cannot be trusted alone, what **deterministic** and **fail-closed** mean, why broken sensor numbers like `NaN` fool ordinary code, how **digital fingerprints** and **tamper-evident chains** work, and why proving a mathematical bound is fundamentally stronger than running a hundred test examples.

> **Permanent Honesty Boundary:** Every program, test, and web page in this repository enforces `physical_execution_authorized: false`. This platform is a **software verification, qualification, and audit engine** — it checks robot software in deterministic simulations and never sends live electrical power to real robot motors.

---

## 1. What Is a Robot, Really? (Sensors -> Brain -> Muscles)

Strip away the sci-fi movies and shiny metal shells, and every robot on Earth — whether it is a warehouse cart, a hospital delivery robot, a factory arm, or a walking humanoid — is made of just **three parts**, mirroring a human body:

| Human Body | Robot Part | Everyday Job | Concrete Examples |
|---|---|---|---|
| **Eyes, ears, and skin** | **Sensors** | Measure the physical world and turn it into numbers. | Cameras, laser distance meters, thermometers, finger pressure pads, explosive-gas sniffers. |
| **Brain** | **Software / AI Policy** | Look at the sensor numbers and decide what move to try next. | A neural network, a path planner, or a Vision-Language-Action (VLA) model. |
| **Muscles and brakes** | **Actuators** | Turn the chosen number into real physical motion or force. | Electric wheel motors, robotic arm joints, finger grippers, emergency brakes. |

A robot does not think once and coast forever. It runs in a rapid loop called a **tick** (or **control cycle**):

1. **Read sensors:** *"Where am I? How fast am I moving? Is a person standing nearby? How hot is my motor?"*
2. **Ask the brain:** *"Given those numbers, what command should I send next?"*
3. **Move the muscles:** *"Apply 12 Newtons of grip force"* or *"Spin the left wheel at 0.5 meters per second."*

Just like a movie is really 24 still photographs flashing every second, a robot's smooth motion is really **50 to 1,000 tiny ticks every second**. On every single tick, a fresh set of numbers arrives, a fresh decision is made, and a fresh command is issued.

That rapid loop is the heart of Physical AI — and it is also why even tiny software mistakes can turn into real-world physical accidents in a fraction of a second.

---

## 2. Why AI Brains Guess Brilliantly — But Cannot Make Promises

Modern AI models are remarkable at messy, unstructured tasks. Show an AI millions of videos of people folding shirts, sorting groceries, or navigating crowded hallways, and it learns subtle patterns that no human programmer could ever write down by hand.

Here is the catch: **an AI brain is a pattern-guesser, not a promise-keeper.**

Think of a talented jazz musician who has listened to ten thousand records. Put them on stage with a new band and they will improvise something impressive almost every time. Now ask yourself: *Would you bet someone's fingers that this musician will never play a single wrong note in ten thousand nights?* Of course not. Improvisation is built for creativity and adaptability, not 100% hard guarantees.

Now do the simple arithmetic for a robot running at **100 ticks per second**:

- Suppose a brilliant AI brain makes the right call **99.9% of the time** (only 1 mistake out of every 1,000 ticks).
- That sounds amazing on a slide deck!
- Yet at 100 ticks per second, 1,000 ticks take just **10 seconds**.
- A 99.9% reliable AI brain will propose a bad command **once every 10 seconds** — six times a minute, 360 times an hour.

Even if the AI is 99.999% reliable, a fleet of 50 warehouse robots running 10 hours a day executes **180 million ticks per day**. Rare surprises — a wet glass bottle, a sudden glare on a camera lens, an unexpected human stepping into an aisle — are guaranteed to happen.

This leads to the single most important design rule in `gpai`:

> **Let the AI propose. Never let the AI promise.**

The AI brain is treated as an **untrusted advisor**. It is free to be creative and propose clever moves. Between the AI brain and the robot's muscles sits a strict, simple, unbending **Safety Shield** (like a circuit breaker in your home's electrical panel) that checks every single proposal against hard physical rules before anything is allowed through.

---

## 3. What "Deterministic" Means (A Recipe vs. Jazz Improvisation)

You will see the word **deterministic** throughout this platform. It sounds intimidating, but the everyday idea is simple:

- **Non-deterministic (Jazz Improvisation):** Even if you hand the musician the exact same song title twice, you may get slightly different notes each night depending on mood, timing, or random chance. Many AI systems behave this way — run them twice on nearly identical inputs and you might get slightly different outputs.
- **Deterministic (A Strict Recipe or a Pocket Calculator):** If you type `2 + 2` into a calculator today, tomorrow, on your laptop, or on a safety inspector's computer ten years from now, you get `4` **every single time**. Same inputs in -> exact same output out, with zero randomness and zero hidden guesswork.

Why does determinism matter so much for robot safety?

1. **You can reproduce bugs.** If a robot blocked a command at 2:14 PM on Tuesday, engineers can replay the exact recorded sensor numbers on their desk and watch the shield make the **exact same decision** down to the last decimal place.
2. **You can compare software updates fairly.** Before shipping a new AI brain, you can replay yesterday's tricky near-misses through both the old brain and the new brain and see *exactly* where their decisions differ.
3. **Independent auditors can verify your work.** A regulator does not have to take your word for it. They can run the same inputs through an independent verifier (such as `gpai`'s standalone Go verifier) and confirm they get the exact same result.

In `gpai`, the AI brain can be as complex and creative as you like, **but the safety shields, gateways, and verifiers are 100% deterministic.**

---

## 4. What "Fail-Closed" Means (The Lawnmower Handle & Train Pedal)

Everything breaks eventually. Wires fray, batteries dip, Wi-Fi packets arrive late, clocks drift, and sensors freeze. Good safety engineering does not pretend failures will never happen; instead, it asks: ***"When something goes wrong, what happens by default?"***

There are only two ways a safety system can behave when it is confused or broken:

### Failing Open (Dangerous)
Imagine a railroad crossing gate whose motor loses power, so the wooden arm stays **up** while a train is coming. Or imagine a smoke alarm whose battery dies silently, so it never beeps during a fire. Because the safety mechanism stopped working, the dangerous action was **allowed to proceed**. That is called **failing open**.

### Failing Closed (Safe)
Now imagine the metal bar you have to squeeze against the handle of a push lawnmower. The instant your hand slips, or you trip, or you let go for any reason, a spring snaps the bar back and **kills the spinning blade immediately**. Trains have the same idea: a **dead-man's switch** (or vigilance pedal) that automatically slams on the brakes if the engineer stops pressing it.

That is **failing closed**:

- **Permission must be actively earned on every single tick.**
- If a sensor reading is missing, too old, corrupted, or contradictory — or if the safety rule itself encounters an unexpected error — the shield **never guesses and never shrugs**. It immediately refuses the AI's proposal and substitutes a pre-approved **safe fallback** (such as zero force, zero speed, or safe retract).

Throughout `gpai`'s measured test reports, you will see a counter called `fail_open_count`. Its required value across all 34 verification suites is **strictly `0`**. Even a single fail-open event fails the entire audit.

---

## 5. Broken Numbers (`NaN`, Infinity, and Stale Readings) — Why Naive Code Breaks

If you have never written computer code before, it is natural to assume that checking a speed limit is trivial:

> *"Just write: if the AI asks for a speed above 2.0, block it!"*

In the real world, that naive one-line check has a notorious hidden trap. To see why, we need to understand three strange kinds of "broken numbers" that show up whenever real sensors and computers talk to each other.

### Trap 1: `NaN` ("Not a Number")
Sometimes a sensor disconnects, a camera fails to detect an object, or a math formula accidentally divides `0 / 0`. Instead of crashing immediately, computer hardware produces a special placeholder value called **`NaN`** (short for **Not a Number**).

Here is the trap that has caused real software bugs for decades: in standard computer math (called IEEE 754), **`NaN` is never greater than anything, never less than anything, and not even equal to itself!**

Watch what happens to the naive safety check if the AI outputs `NaN`:
1. The naive code asks: *"Is `NaN` greater than `2.0`?"* -> Computer answers: **`False`**.
2. The naive code asks: *"Is `NaN` less than `-2.0`?"* -> Computer answers: **`False`**.
3. The naive code concludes: *"Great! Nothing violated the limit! Send `NaN` straight to the motor controller!"*

The safety check just **failed open** on a broken number!

### Trap 2: Infinity (`+Inf` and `-Inf`)
If a sensor divides by a tiny near-zero number (for instance, estimating distance from a glitchy pixel), the computer can produce **`+Infinity`** or **`-Infinity`**. Arithmetic on infinity quickly turns downstream formulas into `NaN` or overflows hardware registers.

### Trap 3: Stale and Future-Dated Readings
Suppose a robot's camera froze 2 seconds ago and is still repeating an old picture of an empty hallway, while a person has just walked right in front of the robot. The numbers look perfectly normal (`0.5`, `1.2`, no `NaN` at all), **but they describe the past, not the present.** Driving on a 2-second-old camera image is like driving a car on the highway with your eyes closed for two full seconds.

Similarly, if a sensor's clock jumps ahead of the system clock (a **future-dated observation**), the timing math can no longer be trusted.

### How `gpai` Defeats All Three Traps
Every hardened shield and gateway in `gpai` checks **validity first, bounds second**:

1. **Is every clock and command number a real, finite number?** (Rejects `NaN`, `+Inf`, `-Inf` immediately.)
2. **Is the sensor reading fresh — neither from the future nor older than the freshness limit?**
3. **Has the command missed its deadline?**
4. **Only after all of those pass** does it check physical limits (speed, force, heat, gas, rate of change).

If *any* step fails, the gateway fails closed to the safe fallback action.

---

## 6. Digital Fingerprints (`SHA-256`) and Tamper-Evident Chains

Suppose a robot passes all of its safety checks today, and six months later an auditor, customer, or insurer asks: *"How do I know nobody quietly edited the test logs yesterday to hide a failure?"*

To answer that question without requiring blind trust, `gpai` uses two simple ideas borrowed from centuries-old physical security: **wax seals** and **numbered ledger pages**.

### Idea 1: The Digital Fingerprint (Cryptographic Hash / `SHA-256`)
Imagine a magical, deterministic paper-shredder-and-blender called **`SHA-256`**. You can feed *anything* into it — a one-line robot decision, a 10-page safety report, or a 7-megabyte software file — and it always spits out a fixed-length **64-character code** made of digits `0–9` and letters `a–f` (for example: `8dea6acd2b528d2e...`).

That 64-character code is a **digital fingerprint** (technically called a **cryptographic hash**). It has three remarkable properties:

1. **Deterministic:** Feed the exact same text in a million times, and you get the exact same 64-character fingerprint every time.
2. **Hyper-sensitive (Avalanche Effect):** Change even **one single character** — say, changing a recorded force from `10.0` to `10.1`, or deleting a single comma — and the entire 64-character fingerprint scrambles into something completely unrecognizable.
3. **One-way and unforgeable:** You cannot reconstruct the original report from the fingerprint, and no computer on Earth can practically invent a different fake report that produces the same fingerprint.

### Idea 2: The Tamper-Evident Chain (Numbered Ledger Pages)
Now imagine a physical accounting notebook recording every safety decision a robot makes, one page per tick:

- **Page 1** records Tick 1's sensor reading and verdict, and stamps Page 1's fingerprint at the bottom.
- **Page 2** writes **Page 1's fingerprint at the very top**, records Tick 2, and stamps Page 2's fingerprint (which now depends on *both* Page 2 and Page 1!).
- **Page 3** writes **Page 2's fingerprint at the top**, records Tick 3, and stamps Page 3's fingerprint.

What happens if someone tries to cheat later by sneaking back to Page 1 and changing `"BLOCKED"` to `"APPROVED"`?

- Changing Page 1 scrambles Page 1's fingerprint.
- Now Page 1's fingerprint no longer matches the fingerprint written at the top of Page 2.
- Fixing Page 2 scrambles Page 2's fingerprint, which breaks Page 3, which breaks Page 4, all the way to the very last page!

That is a **tamper-evident hash chain** (used in `gpai`'s black-box recorder and its `v170.0.0` Sensor-to-Actuator Chain-of-Custody `gpai sensor-coc`). You cannot silently rewrite history without shattering the entire chain.

Here is how a 3-page chain looks on paper (using shortened 8-character fingerprints for readability):

| Ledger Page | Previous Fingerprint Written at Top | Recorded Event | This Page's New Fingerprint |
|---|---|---|---|
| **Page 1** | `00000000` (start of book) | `Tick 1: grip_force = 14.0 N -> APPROVED` | `a91c4e02` |
| **Page 2** | `a91c4e02` (copied from Page 1) | `Tick 2: grip_force = 45.0 N -> BLOCKED` | `7b03f19d` |
| **Page 3** | `7b03f19d` (copied from Page 2) | `Tick 3: grip_force = 10.0 N -> APPROVED` | `e4d2881a` |

If someone later edits Page 2 from `BLOCKED` to `APPROVED`, Page 2's fingerprint immediately changes from `7b03f19d` to something completely different (say `c5519a0e`). The moment an auditor inspects Page 3, they see Page 3 still expects `7b03f19d` at the top — catching the forgery in milliseconds.

### Idea 3: Signed Wax Seals (`HMAC` and `Ed25519`)
A fingerprint proves *nothing changed*. A **cryptographic signature** (such as an `HMAC` attestation tag or an `Ed25519` signature) is like pressing a unique brass signet ring into hot wax over that fingerprint: it also proves **who** stamped the record and that no unauthorized party forged it in transit.

---

## 7. Testing 100 Examples vs. Proving a Mathematical Bound

Imagine you just built a new steel footbridge across a river, and you want to know whether it is safe for delivery trucks. There are two very different ways to build confidence:

### Approach A: Testing 100 Examples (Empirical Testing)
You drive 100 different delivery trucks across the bridge. None of them fall into the river.

- **What this proves:** Those exact 100 trucks made it across under today's weather conditions.
- **What this does NOT prove:** What about Truck #101, which is 5% heavier, brakes hard in the middle of the span, and crosses during a gust of wind? You only know what happened on the 100 examples you tried.

### Approach B: Proving a Mathematical Bound (Formal Verification)
A structural engineer measures the thickness of the steel beams, the strength of the alloy, and the laws of gravity, and writes an equation proving that **any** truck weighing under 40 tons, braking at any point on the bridge, creates less stress than the steel can safely hold.

- **What this proves:** Not just 100 trucks — **infinitely many** possible trucks, speeds, and braking positions inside that 40-ton envelope are covered at once.
- **What it still depends on:** The bridge must actually be built out of the steel the equation assumed, and trucks over 40 tons must still be kept off the bridge.

### Why `gpai` Uses Both Together
In robotics safety, relying on examples alone leaves dangerous blind spots, while math equations alone can still have coding bugs if nobody runs them. So `gpai` combines both:

- **Mathematical bounds** (such as braking-distance envelopes, Control Barrier Functions for multi-robot collision avoidance, IEC 61508 Fault Trees, and ISO 26262 hardware reliability formulas) prove that whole *regions* of behavior stay safe.
- **Deterministic test suites** (34 CLI verification suites across 109 benchmark tracks, plus independent Go verification) execute the actual code and verify that `fail_open_count == 0` on every single run.

---

## 8. Quick Glossary of Everyday Translations

Keep this cheat sheet handy as you read the rest of the guide:

| Technical Term | Plain-English Translation |
|---|---|
| **Actuator** | A robot's "muscle" — a motor, brake, gripper, or valve that moves in the real world. |
| **Tick / Control Cycle** | One single heartbeat of the robot loop: read sensors -> ask brain -> check shield -> output command. |
| **Policy** | The AI brain's decision function that proposes what the robot should do next. |
| **ActionGateway / Shield** | The strict, deterministic circuit breaker sitting between the AI brain and the muscles. |
| **Deterministic** | Same inputs in -> exact same outputs out, every single time, like a pocket calculator. |
| **Fail-Closed** | When anything is missing, stale, or broken, automatically stop or hold safely instead of guessing. |
| **Fail-Open** | The dangerous opposite: letting an unsafe or broken command slip through when a check fails. |
| **`NaN` / `Inf`** | Broken computer numbers ("Not a Number" / Infinity) that can fool naive `<` or `>` checks. |
| **`SHA-256` Hash** | A unique 64-character digital fingerprint that scrambles completely if even one letter changes. |
| **Hash Chain** | Numbered ledger pages where each page locks in the fingerprint of the page before it. |
| **`OIF-v1` / `OIF-v2`** | Open Incident Format — `gpai`'s tamper-evident "airplane black box" file format for safety records. |
| **`physical_execution_authorized: false`** | Permanent safety lock confirming this software only verifies and simulates — it never powers live hardware. |

---

## 9. Quick Self-Check: 5 Everyday Questions

Before moving to Chapter 01, see if you can answer these five questions in your own words:

1. **Why isn't a 99.9% accurate AI brain safe enough on its own?**
   *Because at 100 robot ticks per second, a 0.1% mistake rate produces an unsafe command roughly once every 10 seconds.*
2. **If a robot's distance sensor freezes for 3 seconds, what should a fail-closed shield do?**
   *Stop or hold safely (fallback). It should never keep driving on stale data from the past.*
3. **Why does `if speed > 2.0: stop()` fail when `speed` is `NaN`?**
   *Because in computer math, `NaN > 2.0` evaluates to `False`, so the check lets `NaN` slip straight through unless you check finiteness first.*
4. **How does a hash chain catch someone who secretly alters Page 1 of a safety log?**
   *Changing Page 1 scrambles Page 1's `SHA-256` fingerprint, which immediately breaks the matching fingerprint recorded at the top of Page 2 and every page after it.*
5. **What does a mathematical bound give you that 100 passing test runs cannot?**
   *A guarantee across infinitely many possible situations inside the modeled boundary — not just the 100 examples you happened to try.*

---

## 10. Guided Reading Map (Chapters 01–06)

Now that every foundational building block is clear, here is your roadmap through the full plain-English guide series and the companion 6-page editorial website (`site/guide/`, built on `house-kit` v2.0.0):

| Chapter | File / Companion Page | What You Will Learn Next |
|---|---|---|
| **00 (You are here)** | `docs/plain-english/00_ZERO_PREREQUISITE_PRIMER.md` | Zero-prerequisite foundations: robots, AI vs. guarantees, determinism, fail-closed, `NaN`, hashes, and formal bounds. |
| **01. Platform Overview** | [01_PLATFORM_OVERVIEW.md](01_PLATFORM_OVERVIEW.md) | The exact life of one robot command, 3 worked numerical examples (safe, unsafe, `NaN`), why 3 tempting shortcuts fail, all 6 safety planes, verified `v170.0.0` numbers, and a 60-second JSON walkthrough. |
| **02. Domains 1–4: Indoor & Human-Shared** | [02_DOMAINS_INDOOR_AND_HUMAN_SHARED.md](02_DOMAINS_INDOOR_AND_HUMAN_SHARED.md) | Factories & delicate grip, smart buildings/elevators/fire egress/quiet zones, explosive atmospheres (ATEX), and clinical/pharmacy cleanrooms (`USP <797>`). |
| **03. Domains 5–8: Outdoor & Infrastructure** | [03_DOMAINS_OUTDOOR_AND_INFRASTRUCTURE.md](03_DOMAINS_OUTDOOR_AND_INFRASTRUCTURE.md) | Agriculture & forestry, high-voltage power grids (`15 kV`–`500 kV`), construction/mining, and maritime vessels & port gantry cranes. |
| **04. Domains 9–12: Transit, Cleanrooms & Frontier** | [04_DOMAINS_TRANSIT_CLEANROOM_DISASTER_FRONTIER.md](04_DOMAINS_TRANSIT_CLEANROOM_DISASTER_FRONTIER.md) | Rail & level crossings, semiconductor fabs & cryogenics, wildfire & search-and-rescue, and airspace/underwater/surgical/orbital shields. |
| **05. Math Proofs, Crypto & Go/WASM** | [05_MATH_PROOFS_AND_CRYPTO_FROM_SCRATCH.md](05_MATH_PROOFS_AND_CRYPTO_FROM_SCRATCH.md) | Fault trees (`SIL`), FMEDA (`FIT`/`ASIL`), Assume-Guarantee contracts, Control Barrier Functions, invariant synthesis, black-box chains, post-quantum signatures, quorum keys, and independent Go/WebAssembly verification. |
| **06. Privacy, Laws, Federation & Ecosystem** | [06_FEDERATION_REGULATIONS_AND_ECOSYSTEM.md](06_FEDERATION_REGULATIONS_AND_ECOSYSTEM.md) | EU/US/JP data residency, 6-standard regulatory matrix, ISO 42001 drift revocation (`PSI`), `k >= 3` anonymous near-miss sharing, parametric robotics insurance, connected GitHub repos, and the 6-page `site/guide/` website. |

Ready to watch a single robot command travel from a sensor reading through the safety gateway to a signed verdict? Continue to **[Chapter 01: Platform Overview](01_PLATFORM_OVERVIEW.md)**.
