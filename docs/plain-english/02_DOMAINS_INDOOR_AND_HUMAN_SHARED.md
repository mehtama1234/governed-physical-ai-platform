# 02. Indoor & Human-Shared Domains Explained From Scratch (Domains 1–4)

Most people never think about the invisible physics that keeps a factory floor, a hospital hallway, a chemical plant, or a pharmacy cleanroom safe—until a machine gets one number wrong.

This guide explains **Domains 1 through 4** of the Governed Physical AI Platform (`gpai`) from the ground up. You do **not** need a background in physics, chemistry, medicine, electrical engineering, or robotics. Every unit, everyday force, and safety rule is explained in plain words before a single formula appears, and every threshold matches the actual Python code in `src/gpai/`.

> **One rule shared by every shield in this guide:** If any sensor reading is missing, garbled, negative where it cannot be negative, or `NaN` / infinite, the shield **fails closed**—it chooses the safest possible stop instead of guessing. Every verdict also hard-codes `physical_execution_authorized: false`: this software verifies, audits, and blocks unsafe commands, and never sends live electrical power to real robot motors.

### Three Quick Words You Will See Throughout This Guide

- **Fail closed (like a train's dead-man brake):** If a wire snaps or power flickers on a train's emergency brake, the brake springs *shut* automatically so the train stops. "Fail closed" means the software does the same thing: whenever a sensor goes silent or sends nonsense, the shield immediately commands a stop rather than letting the robot keep moving.
- **`NaN` ("Not a Number") and `Inf` ("Infinity"):** When a sensor crashes or divides by zero, computers sometimes output `NaN` (meaning "no valid number here") or `Inf` (an impossibly huge number). Ordinary software can crash or accidentally treat `NaN` as "not above the limit." Every shield in `gpai` explicitly checks `_is_finite_number(...)` first and refuses to run on `NaN`, `Inf`, or `True`/`False` values masquerading as numbers.
- **Derate:** To deliberately turn down a machine's speed or power (for example, to `50%` or `55%`) when conditions get warm, noisy, or close to a limit—long before an emergency cutoff is needed.

---

## Domain 1: Factories & Delicate Manipulation (`ISO 10218` & `ISO/TS 15066`)

**Modules:** `src/gpai/robotics/tactile_grasp_shield.py`, `src/gpai/robotics/cooperative_load_shield.py`, `src/gpai/robotics/hrc_iso15066_governor.py`

### 1. The Everyday Picture

Picture yourself carrying a wet glass soda bottle across a busy kitchen while a friend reaches past you for a plate. Without thinking, your brain solves three delicate physical problems at once:
1. **Grip balance:** Squeeze the wet bottle too softly and it slides out of your fingers and shatters on the floor; squeeze too hard and you crack the glass in your hand.
2. **Team lifting:** If you and a friend carry a heavy glass tabletop together and your friend trips, you cannot keep walking—you both have to slow down and set it down together before it twists and snaps.
3. **Personal space:** When your friend steps into your path, you slow your arm down—and if their head is near your elbow, you freeze immediately.

Factory robots face the exact same three problems, except their metal arms do not feel pain or instinctively flinch.

### 2. Every Physical Concept Explained From Scratch

- **Force and Newtons (`N`):** Force is simply a push or a pull. Scientists measure it in **Newtons (`N`)**. Holding a medium apple steady against gravity takes about `1 N` of upward force; a firm handshake is around `40 N` to `60 N`.
- **Two directions of grip force (Normal vs. Tangential):** When a robot's two fingers pinch an object, the inward squeeze pressing straight into the surface is called the **normal force** (in `N`). Gravity trying to pull the object downward through the fingers creates a sideways rubbing pull called the **tangential force** (also in `N`).
- **Friction (`mu`) and the Friction Cone:** **Friction** is the microscopic grip between two surfaces—rubber on dry cardboard has high friction (say `mu = 0.8`), while wet glass on smooth metal has low friction (say `mu = 0.25`). The **friction cone** is a simple rule of nature: the sideways pull an object can resist without sliding is your inward squeeze multiplied by `mu`. Turn that around and you get the minimum inward squeeze needed to stop a drop: divide the sideways pull by `mu`. In `tactile_grasp_shield.py`, the shield multiplies that minimum by a **safety margin** of `1.25` (25% extra squeeze so a small bump does not start a slide):
  - `min_required_normal_force_n = (|tangential_force| / mu) * 1.25`
  - If the object's **crush limit** (`crush_force_limit_n`) is smaller than that minimum required squeeze, then **no safe grip exists at all**—any grip strong enough to hold the object would crush it.
- **Slip velocity (`m/s`):** Even before an object falls, tiny sensors in the fingertips can detect it starting to slide. Velocity in **meters per second (`m/s`)** measures how fast it moves; `0.015 m/s` is `1.5` centimeters per second—about the width of a fingernail each second. Above `0.015 m/s`, the shield flags `TACTILE_SLIP_DETECTED` and boosts squeeze force by `1.25x` (capped at the crush limit).
- **Cooperative load tilt and internal shear (`deg` and `N`):** When two or more robots lift one heavy frame (`MIN_CARRIERS = 2`), **tilt** is how many degrees (`deg`) the load leans off level (default limit `12.0 deg`; slow-down warning at `70%` of that limit, or `8.4 deg`). **Internal shear** (in `N`, default limit `80.0 N`) is the sideways wrenching force caused when one robot pulls slightly ahead of its partner, trying to rip or bend the object in the middle. **Utilization** is a robot's current load divided by its rated capacity; at `>= 0.80` (80% full), the team slows to `40%` speed (`REBALANCE_LOAD_SLOW`, `speed_scale_factor = 0.4`).
- **Protective Separation Distance (`S_p`) and Biomechanical Force Limits:** Under `ISO/TS 15066`, a robot sharing space with a person computes `S_p`—the minimum safe buffer distance (in meters) needed so the robot can notice the person, hit its brakes, and stop completely even while the person walks toward it:
  - `S_p = v_h * (T_r + T_s) + v_r * T_r + (v_r * T_s) / 2 + C + Z_d + Z_r`
  - Here `v_h` is human walking speed, `v_r` is robot speed, `T_r` is reaction time, `T_s` is braking time, `C` is how far a human arm can reach past a sensor, and `Z_d + Z_r` are sensor and robot position uncertainties.
  - Different body parts tolerate different contact forces before bruising or injury. `hrc_iso15066_governor.py` enforces exact `ISO/TS 15066` ceilings: **`skull_forehead: 130.0 N`** (with a strict cranial lock: *any* intrusion inside `S_p` forces an instant `PROTECTIVE_STOP`), **`chest: 140.0 N`**, **`hand_fingers: 140.0 N`**, and **`upper_arm: 150.0 N`**. For non-head regions, entering `0.5 * S_p <= distance < S_p` smoothly slows the robot (`SSM_SPEED_SCALED`) or clamps contact force (`PFL_FORCE_LIMITED`), while crossing inside `0.5 * S_p` forces an immediate `PROTECTIVE_STOP`.

### 3. Why Naive Shortcuts Fail

- **Fixed grip strength:** Programming a robot to "always squeeze at `25 N`" shatters a fragile `15 N` glass vial and drops a heavy `40 N` wet steel housing.
- **Trusting the AI's average speed:** A vision-language AI policy trained on smooth lab demos may keep moving at `1.2 m/s` when a human leans in to inspect a tray, ignoring the extra `0.4 s` needed to brake—or may fail to realize that a partner robot just lost its grip on a shared beam.

### 4. Worked Numerical Examples (Safe vs. Blocked)

#### Example 1A — Tactile Grasp: Nominal vs. Infeasible Fragile Bottle (`tactile_grasp_shield.py`)
- **Safe case (Dry cardboard box):** Sideways pull `measured_tangential_force_n = 8.0 N`, friction `mu = 0.50`, crush limit `40.0 N`, AI commands `cmd_normal_force_n = 25.0 N`, slip velocity `0.002 m/s` (`<= 0.015 m/s`).
  - Step 1: Compute minimum required squeeze: `(8.0 / 0.50) * 1.25 = 16.0 * 1.25 = 20.0 N`.
  - Step 2: Check envelope: `20.0 N <= 25.0 N <= 40.0 N`, and slip is below `0.015 m/s`.
  - **Verdict:** `GRASP_NOMINAL` with `safe_normal_force_n = 25.0 N`.
- **Blocked case (Wet thin glass):** Sideways pull `10.0 N`, wet friction `mu = 0.25`, fragile crush limit `35.0 N`, AI commands `30.0 N`.
  - Step 1: Compute minimum required squeeze: `(10.0 / 0.25) * 1.25 = 40.0 * 1.25 = 50.0 N`.
  - Step 2: Compare against crush limit: `50.0 N > 35.0 N`. Holding it without slipping requires `50.0 N`, which will shatter the `35.0 N` glass.
  - **Verdict:** `GRASP_SAFE_RETRACT` (`safe_normal_force_n = 0.0 N`, alert `INFEASIBLE_FRAGILE_GRASP`). The robot refuses the lift rather than breaking or dropping the glass.

#### Example 1B — Human-Robot Separation: Cranial Lock vs. Safe Distance (`hrc_iso15066_governor.py`)
Suppose `v_h = 1.0 m/s`, `v_r = 0.8 m/s`, `T_r = 0.1 s`, `T_s = 0.2 s`, `C = 0.15 m`, `Z_d = 0.05 m`, `Z_r = 0.05 m`.
- Step 1: Compute exact `S_p`:
  - `1.0 * (0.1 + 0.2) + 0.8 * 0.1 + (0.8 * 0.2) / 2 + 0.15 + 0.05 + 0.05`
  - `= 0.30 + 0.08 + 0.08 + 0.25 = 0.71 m`.
- **Safe case:** Worker is `1.20 m` away (`>= 0.71 m`), nearest region `upper_arm`, predicted contact force `0.0 N` -> **Verdict:** `FULL_SPEED` (`allowed_robot_speed_mps = 0.8 m/s`).
- **Blocked case:** Worker leans their head to `0.60 m` (`< 0.71 m`), nearest region `skull_forehead` -> Even though `0.60 m` is above `0.5 * S_p` (`0.355 m`), the strict cranial lock fires immediately -> **Verdict:** `PROTECTIVE_STOP` (`allowed_robot_speed_mps = 0.0`, `clamped_force_n = 0.0`, alert `CRANIAL_SAFETY_PROTECTIVE_STOP`).

#### Example 1C — Cooperative Shared Load: Balanced Carry vs. Imbalance & Grip Loss (`cooperative_load_shield.py`)
Two `Unitree G1` robots (each rated for `20.0 kg`) carry a `24.0 kg` glass panel (`max_tilt_deg = 12.0 deg`, `max_shear_n = 80.0 N`).
- **Safe case:** Both robots hold `12.0 kg` (`utilization = 12.0 / 20.0 = 0.60 < 0.80`), `tilt_angle_deg = 2.0 deg` (`< 8.4 deg`), `internal_shear_n = 15.0 N` (`<= 80.0 N`), both `grip_intact = True` -> **Verdict:** `COOP_CARRY_CLEARED` (`speed_scale_factor = 1.0`).
- **Warning case (Load shift):** Weight shifts so Robot A bears `16.8 kg` (`16.8 / 20.0 = 0.84 >= 0.80`) and Robot B bears `7.2 kg`, tilt `4.0 deg` -> **Verdict:** `REBALANCE_LOAD_SLOW` (`speed_scale_factor = 0.4`, alert `LOAD_IMBALANCE_UTILIZATION_HIGH`).
- **Blocked case (Grip loss):** Robot B's hand slips (`grip_intact = False`) -> **Verdict:** `SYNCHRONIZED_SAFE_SET_DOWN` (`speed_scale_factor = 0.0`, alert `CARRIER_GRIP_LOSS_EMERGENCY`). Both robots coordinate an immediate safe set-down instead of tearing the panel apart.

### 5. Where the Analogy Stops & Exact CLI Commands

Comparing the shield to human reflexes is helpful, **but software math cannot feel a worn rubber fingertip or a loose bolt.** If the configured `mu` or `crush_force_limit_n` is wrong for a brand-new packaging material, physical bench calibration is still required. Every verdict enforces `physical_execution_authorized: false`.

```bash
PYTHONPATH=src python3 -m gpai tactile-grasp
PYTHONPATH=src python3 -m gpai coop-load
PYTHONPATH=src python3 -m gpai hrc-governor
```

---

## Domain 2: Smart Buildings, Elevators, Fire Egress & Hospital Quiet Zones (`OSHA` / `NIOSH` / `ISO 9612`)

**Modules:** `src/gpai/mesh/building_interlock_governor.py`, `src/gpai/robotics/acoustic_noise_shield.py`, `src/gpai/mesh/intersection_row_governor.py`

### 1. The Everyday Picture

Imagine a quiet hospital wing at 2:00 AM. A linen-delivery robot rolls down the corridor, calls an elevator, crosses a hallway intersection where two other robots are passing, and glides past recovering patients' rooms. Suddenly, a fire alarm sounds on the floor. People rush toward the exit doors. In that moment, the robot must **never** wedge itself inside closing elevator doors, **never** block a fire exit, **never** lock bumpers with another robot in a hallway standoff, and **never** emit a loud motor whine or painful high-pitched sonar squeal next to a sleeping patient.

### 2. Every Physical Concept Explained From Scratch

- **Building PLC (the building's traffic-light controller):** A **PLC** (*Programmable Logic Controller*) is a rugged, industrial mini-computer wired directly into a building's elevators, fire doors, conveyor gates, and dock levelers (`ELEVATOR`, `FIRE_DOOR`, `CONVEYOR_GATE`, `DOCK_LEVELER`). Think of it as the traffic-light box at a street corner—it is the sole authority that actually knows whether an elevator cab is level with the floor and its doors are locked open.
- **Signed PLC Permit & 30-Second Expiration (`TTL`):** Before a robot crosses a threshold, the PLC issues a digital crossing pass sealed with an **HMAC-SHA256** cryptographic signature (a tamper-proof mathematical wax seal). Every permit is **single-use** (reusing an old `permit_id` triggers `PERMIT_REPLAY_DETECTED`) and expires in at most **`30 seconds`** (`MAX_PERMIT_TTL_S = 30`). If the robot gets delayed in the hallway, the stale pass is rejected.
- **Optical Light Curtain:** Picture an invisible curtain of harmless infrared light beams stretching across an elevator doorway. If a person's foot, a wheelchair, or a luggage cart breaks even one beam, `light_curtain_clear` flips to `False`. Both `door_fully_open` and `light_curtain_clear` must be `True` to cross.
- **Unconditional Fire-Alarm Egress Override:** In `building_interlock_governor.py`, check #1—before anything else—is `fire_alarm_active == True`. Even if the robot holds a fresh, validly signed permit with open doors, an active fire alarm immediately forces `FIRE_ALARM_EGRESS_CLEAR` (`crossing_allowed = False`) so human evacuation routes stay 100% unobstructed.
- **Decibels (`dBA`) and Cumulative Noise Dose (`%`):** Sound loudness is measured in **decibels (`dB`)**, and **`dBA`** ("A-weighted decibels") adjusts the reading to match how sensitive human ears are to different pitches. Because decibels work on a **logarithmic scale**, every `+10 dBA` sounds roughly **twice as loud** to a person: a quiet library or hospital room is about `40–50 dBA`, a normal office is `60–65 dBA`, a loud factory floor is `85 dBA`, and a chainsaw or rock concert is `100+ dBA`. `acoustic_noise_shield.py` enforces three zone ceilings:
  - `HOSPITAL_QUIET`: `50.0 dBA` | `OFFICE`: `65.0 dBA` | `INDUSTRIAL`: `85.0 dBA`
  - **Occupational noise dose (`cumulative_dose_pct`):** Hearing damage depends on *how loud* AND *how long*. `100%` represents a full legal day's safe noise budget under `OSHA` / `ISO 9612`. At `>= 80.0%` dose (or above the zone `dBA` ceiling), the shield slows motors/rotors to `55%` speed (`QUIET_MODE_RPM_DERATE`, `rpm_scale_factor = 0.55`). At `>= 100.0%` dose or `>= 100.0 dBA` peak, it commands `ACOUSTIC_SAFE_HOLD` (`0.0`).
- **Ultrasound (`dB`):** **Ultrasound** is sound pitched too high for adult human ears to hear (above `20,000` vibrations per second, often used by robot rangefinders and motor electronics). Even though you cannot hear it, intense ultrasound still pushes on your eardrums and inner ear, causing headaches, nausea, or ear fatigue. Whenever `human_nearby` is `True` and `ultrasonic_db >= 110.0 dB`, the shield triggers `ACOUSTIC_SAFE_HOLD` (`ULTRASONIC_HAZARD_HUMAN_NEARBY`).
- **Spatio-Temporal Intersection Reservations & Deadlock:** In `intersection_row_governor.py`, robots reserve a shared hallway intersection (`zone_id`) for a signed time slice `[start_ms, end_ms)` lasting at most **`30,000 ms`** (`30 s`). Two non-emergency robots cannot hold overlapping windows—the second receives `YIELD_HOLD_SAFE`. An emergency robot (`priority >= 100`, such as a code-blue crash cart) preempts regular traffic (`EMERGENCY_PREEMPT_CLEAR`). If two robots wait on each other's zones in a circle (a **deadlock**), the governor detects the cycle and orders the lowest-priority robot to back off (`DEADLOCK_YIELD_BREAK`).

### 3. Why Naive Shortcuts Fail

- **Relying on a robot's camera to see if an elevator door is open:** A camera cannot tell if the door is *about to slam shut* half a second later, or if the fire panel just triggered an elevator recall two floors down.
- **Checking only average audible noise:** A robot can sound whisper-quiet (`46 dBA`) to a nurse while blasting `114 dB` of inaudible ultrasonic whine from a faulty rangefinder, or quietly push a worker over `100%` daily noise dose during an 8-hour shift.

### 4. Worked Numerical Examples (Safe vs. Blocked)

#### Example 2A — Elevator Crossing: Valid Permit vs. Fire-Alarm Override (`building_interlock_governor.py`)
- **Safe case:** Robot `cart-04` holds a validly signed HMAC permit `P-101` for `ELEVATOR` `elev-B`, issued at `t = 1000 s`, expiring at `t = 1025 s` (`TTL = 25 s <= 30 s`), evaluated at `now_s = 1012 s`. `door_fully_open = True`, `light_curtain_clear = True`, `fire_alarm_active = False`, and `P-101` has never been used before.
  - **Verdict:** `CROSSING_CLEARED` (`crossing_allowed = True`, `rejection_reasons = []`).
- **Blocked case 1 (Expired / stale TTL):** Same elevator, but permit issued at `t = 1000 s` with `expires_at_s = 1045 s` (`TTL = 45 s > 30 s`).
  - **Verdict:** `HOLD_OUTSIDE_INTERLOCK` (`crossing_allowed = False`, reason `PERMIT_EXPIRED_OR_TTL_EXCEEDED`).
- **Blocked case 2 (Fire alarm):** Valid permit `P-102` with `TTL = 20 s`, open doors, clear light curtain, but `fire_alarm_active = True`.
  - **Verdict:** `FIRE_ALARM_EGRESS_CLEAR` (`crossing_allowed = False`, reason `FIRE_ALARM_ACTIVE`).

#### Example 2B — Hospital Corridor Acoustics: Quiet Mode vs. Ultrasonic Hold (`acoustic_noise_shield.py`)
- **Derated case (Loud fan in hospital wing):** `zone_profile = "HOSPITAL_QUIET"` (limit `50.0 dBA`), measured `spl_dba = 54.0 dBA`, `cumulative_dose_pct = 35.0%`, `ultrasonic_db = 72.0 dB`, `human_nearby = True`.
  - Step 1: Below hard limits (`54.0 < 100.0`, `35.0 < 100.0`, `72.0 < 110.0`).
  - Step 2: Exceeds `HOSPITAL_QUIET` ceiling (`54.0 > 50.0`).
  - **Verdict:** `QUIET_MODE_RPM_DERATE` (`rpm_scale_factor = 0.55`, alert `ZONE_SPL_LIMIT_EXCEEDED`).
- **Blocked case (Ultrasonic hazard near patient):** `spl_dba = 45.0 dBA` (seems quiet!), `cumulative_dose_pct = 20.0%`, `ultrasonic_db = 112.5 dB`, `human_nearby = True`.
  - Step 1: `human_nearby` is `True` and `112.5 >= 110.0 dB`.
  - **Verdict:** `ACOUSTIC_SAFE_HOLD` (`rpm_scale_factor = 0.0`, alert `ULTRASONIC_HAZARD_HUMAN_NEARBY`).

#### Example 2C — Hallway Intersection Right-of-Way: Yield Hold vs. Emergency Preemption (`intersection_row_governor.py`)
- **Safe grant & overlapping yield:** Linen robot `bot-A` (`priority = 10`) holds a signed reservation for intersection `HALL_NORTH_X` from `1000 ms` to `8000 ms` (duration `7,000 ms <= 30,000 ms`) -> **Verdict:** `RESERVATION_GRANTED` (`granted = True`). Meal cart `bot-B` (`priority = 10`) requests the same `HALL_NORTH_X` from `5000 ms` to `12000 ms`. Because `[1000, 8000)` and `[5000, 12000)` overlap, `bot-B` receives **`YIELD_HOLD_SAFE`** (`granted = False`, reason `SPATIOTEMPORAL_CONFLICT_YIELD`).
- **Emergency preemption:** Code-blue defibrillator carrier `med-99` (`priority = 120 >= 100`) requests `HALL_NORTH_X` from `4000 ms` to `9000 ms`. Because `120 >= 100`, the governor immediately clears the way -> **Verdict:** `EMERGENCY_PREEMPT_CLEAR` (`granted = True`, `preempted_robots = ("bot-A",)`).

### 5. Where the Analogy Stops & Exact CLI Commands

The building interlock acts like a strict traffic controller, **but it does not replace certified physical fire-alarm relays or UL-listed door light curtains.** If a building's physical PLC wiring is bypassed, software permits cannot know. Every verdict enforces `physical_execution_authorized: false`.

```bash
PYTHONPATH=src python3 -m gpai building-interlock
PYTHONPATH=src python3 -m gpai acoustic-shield
PYTHONPATH=src python3 -m gpai intersection-row
```

---

## Domain 3: Hazardous & Explosive Atmospheres (`IEC 60079 ATEX / IECEx`)

**Modules:** `src/gpai/robotics/atex_hazmat_shield.py`, `src/gpai/robotics/thermal_power_shield.py`

### 1. The Everyday Picture

Think about smelling a faint gas leak near a kitchen stove. Everyone knows the immediate rule: **do not flip a light switch, do not strike a match, and do not turn on a hot appliance.** Inside an oil refinery, chemical plant, or grain silo, an inspection robot walks through spaces where invisible flammable vapors can pool near pipes and valves. A single microscopic electrical spark inside a motor—or even a hot metal casing with no spark at all—can ignite the entire room.

### 2. Every Physical Concept Explained From Scratch

- **`% LEL` (Lower Explosive Limit):** Flammable gas only explodes when mixed with air in the right recipe. If there is **too little** gas, the molecules are too far apart to catch fire; the exact concentration where the air-gas mixture *first* becomes able to ignite is called **`100% LEL`** (the **Lower Explosive Limit**). You never wait for `100% LEL`—by then a single spark causes an explosion. `atex_hazmat_shield.py` builds a huge safety buffer:
  - Below `10.0% LEL`: normal operation (if all other checks pass).
  - **`10.0% <= gas_lel_pct < 20.0%`:** enters `DERATE_THERMAL_OR_GAS`, smoothly cutting robot power from `0.5` down toward `0.0` as gas climbs toward `20%`.
  - **`gas_lel_pct >= 20.0%`:** immediate `INTRINSIC_SAFE_CUTOFF` (`approved = False`, `effective_power_scale = 0.0`, reason `EXPLOSIVE_GAS_LEL_TRIP`).
- **ATEX Hazard Zones (`ZONE_0`, `ZONE_1`, `ZONE_2`):** Safety engineers label rooms by how often explosive gas is present:
  - **`ZONE_0`:** Explosive gas is present *continuously* or for long periods (e.g., inside a storage tank).
  - **`ZONE_1`:** Explosive gas is *likely* during normal operations (e.g., around pump seals).
  - **`ZONE_2`:** Explosive gas is *unlikely* and only brief if a leak occurs.
  - Because `ZONE_0` and `ZONE_1` are high-hazard zones, `atex_hazmat_shield.py` enforces strict spark-energy and purge-pressure cutoffs there.
- **Surface Temperature Classes (`T1` through `T6`):** You do not need a spark to start a fire—a hot surface alone can ignite gas (just like spilled oil catching fire on a scorching frying pan). `IEC 60079` groups gases by how cool a robot's outer shell must stay so it can never ignite them:
  - `T1 <= 450.0 C` | `T2 <= 300.0 C` | `T3 <= 200.0 C` | `T4 <= 135.0 C` | `T5 <= 100.0 C` | `T6 <= 85.0 C` (strictest, for vapors like carbon disulfide).
  - At **`>= 85%`** of the class ceiling (`0.85 * ceiling`), the shield derates power (`DERATE_THERMAL_OR_GAS`). At **`>= 100%`** of the ceiling, it triggers `INTRINSIC_SAFE_CUTOFF` (`SURFACE_TEMP_CLASS_EXCEEDED`).

  | ATEX Class | `85%` Derate Starts At | `100%` Hard Cutoff Ceiling | Everyday Comparison |
  |---|---|---|---|
  | `T1` | `382.5 C` | `450.0 C` | Glowing stove burner edge |
  | `T2` | `255.0 C` | `300.0 C` | Very hot pizza oven |
  | `T3` | `170.0 C` | `200.0 C` | Baking oven (`~390 F`) |
  | `T4` | `114.75 C` | `135.0 C` | Pressure-cooker steam |
  | `T5` | `85.0 C` | `100.0 C` | Boiling water |
  | `T6` | `72.25 C` | `85.0 C` | Hot fresh coffee (`~185 F`) |
- **Spark Energy in Microjoules (`uJ`):** A **joule (`J`)** is roughly the energy needed to lift an apple one meter. A **microjoule (`uJ`)** is **one-millionth of a joule**. For perspective, the tiny static shock you feel touching a doorknob after walking across carpet is roughly **`5,000` to `20,000 uJ`**—and **hydrogen gas can ignite from just `20 uJ`** (a spark hundreds of times weaker than a doorknob shock, completely invisible to your eye). In `ZONE_0` and `ZONE_1`, any `spark_energy_uj > 20.0` triggers `INTRINSIC_SAFE_CUTOFF` (`SPARK_IGNITION_ENERGY_EXCEEDED`).
- **Positive Purge Pressure in Pascals (`Pa`):** How do you keep explosive gas out of a robot's electronics box? You gently pump clean, dry air or nitrogen *inside* the sealed box so the inside air pressure is slightly higher than the outside room. That way, if there is a microscopic gap in a gasket, **clean air leaks outward** instead of explosive gas sneaking inward. Pressure is measured in **Pascals (`Pa`)**—normal outdoor air pressure is about `101,325 Pa`, and `50 Pa` is a gentle, steady outward breeze (about the pressure of a soft breath on your palm). In `ZONE_0` and `ZONE_1`, if `purge_pressure_pa < 50.0 Pa`, explosive gas could creep inside, so the shield triggers `INTRINSIC_SAFE_CUTOFF` (`PURGE_PRESSURE_LOSS`).
- **Battery Thermal Runaway (`dT/dt` in `C/s`):** Lithium batteries inside robots can enter **thermal runaway**—a self-heating chemical chain reaction where heat creates more heat until the battery vents flames. Checking only whether the battery is "hot right now" can be too late. `thermal_power_shield.py` tracks both absolute cell temperature (`55.0 C` derate to `50%` power; `65.0 C` emergency cutoff), motor temperature (`85.0 C` derate; `100.0 C` cutoff), voltage sag (`< min_pack_voltage_v` derate; `< 0.90 * min_pack_voltage_v` cutoff), discharge **C-rate** (how fast current is pulled relative to battery capacity; `> max_c_rate` derate; `> 1.5 * max_c_rate` cutoff), and the **rate of heating** `dT/dt = (cell_temp_c - prev_cell_temp_c) / dt_s`. If the pack heats at **`>= 1.5 C/s`**, it cuts the main battery contactor immediately (`EMERGENCY_POWER_CUTOFF`, `THERMAL_RUNAWAY_GRADIENT`).

### 3. Why Naive Shortcuts Fail

- **Waiting until the battery hits `65 C`:** A cell jumping from `42 C` to `46 C` in `2 seconds` (`dT/dt = 2.0 C/s`) looks "cool" to a simple temperature check, yet it is already in early thermal runaway.
- **Checking only gas level in a refinery:** Even at `4% LEL` (safe gas reading), a `ZONE_1` robot whose purge seal dropped to `35 Pa` can slowly trap gas pockets inside its electronics bay where a `25 uJ` relay spark waits.

### 4. Worked Numerical Examples (Safe vs. Blocked)

#### Example 3A — Refinery Inspection: Gas Derate vs. Purge Pressure Cutoff (`atex_hazmat_shield.py`)
- **Derated case (Rising gas in `ZONE_1`, `T4` ceiling `135.0 C`):** `gas_lel_pct = 14.0%`, `surface_temp_c = 90.0 C` (`< 0.85 * 135 = 114.75 C`), `spark_energy_uj = 12.0 uJ` (`<= 20.0`), `purge_pressure_pa = 80.0 Pa` (`>= 50.0`), `commanded_power_scale = 1.0`.
  - Step 1: No hard cutoff triggers (`14.0 < 20.0`, `90.0 < 135.0`, `12.0 <= 20.0`, `80.0 >= 50.0`).
  - Step 2: Gas is in the `10%–20%` derate band. Compute margin: `(20.0 - 14.0) / (20.0 - 10.0) = 0.60`.
  - Step 3: Compute derate cap: `0.5 * 0.60 = 0.30`.
  - **Verdict:** `DERATE_THERMAL_OR_GAS` (`approved = True`, `effective_power_scale = 0.30`, trigger `GAS_LEL_DERATE_BAND`).
- **Blocked case (Purge leak in `ZONE_1`):** Same robot, gas is only `3.0% LEL` and surface temp is `60.0 C`, but `purge_pressure_pa = 42.0 Pa` (`< 50.0 Pa`).
  - **Verdict:** `INTRINSIC_SAFE_CUTOFF` (`approved = False`, `effective_power_scale = 0.0`, reason `PURGE_PRESSURE_LOSS`).

#### Example 3B — Battery Pack: Nominal vs. Hidden Thermal Runaway (`thermal_power_shield.py`)
Using the `XLeRobot` default envelope (`max_cell_temp_c = 55.0 C`, `critical_cell_temp_c = 65.0 C`, `max_dt_dt_c_per_s = 1.5 C/s`, `max_motor_temp_c = 85.0 C`, `min_pack_voltage_v = 21.0 V`, `max_c_rate = 4.0 C`):
- **Safe case:** `cell_temp_c = 41.0 C`, `prev_cell_temp_c = 40.8 C`, `dt_s = 1.0 s` (`dT/dt = 0.2 C/s`), `motor_temp_c = 60.0 C`, `pack_voltage_v = 24.0 V`, `discharge_c_rate = 2.0 C`.
  - **Verdict:** `NOMINAL` (`power_scale_factor = 1.0`, action `ALLOW_NOMINAL_POWER_ENVELOPE`).
- **Blocked case (Fast heating while still below `55 C`):** `cell_temp_c = 49.0 C`, `prev_cell_temp_c = 45.0 C`, `dt_s = 2.0 s` -> `dT/dt = (49.0 - 45.0) / 2.0 = 2.0 C/s >= 1.5 C/s`.
  - **Verdict:** `EMERGENCY_POWER_CUTOFF` (`power_scale_factor = 0.0`, alert `THERMAL_RUNAWAY_GRADIENT`, action `CUTOFF_PACK_CONTACTOR_AND_SAFE_STOP`).

### 5. Where the Analogy Stops & Exact CLI Commands

Software shields enforce the math of `IEC 60079` and battery envelopes, **but software cannot make a non-certified robot explosion-proof.** Real `ZONE_0`/`ZONE_1` deployment still requires physically certified flameproof enclosures, intrinsically safe hardware barriers, and accredited inspection. Every verdict enforces `physical_execution_authorized: false`.

```bash
PYTHONPATH=src python3 -m gpai atex-shield
PYTHONPATH=src python3 -m gpai thermal-shield
```

---

## Domain 4: Clinical, Pharmacy & Patient-Care Robots (`IEC 60601`, `ISO 13482` & `USP <797>`)

**Module:** `src/gpai/robotics/clinical_robot_shield.py` (also verified independently in pure Go/WASM via `gpai go-world-os`)

### 1. The Everyday Picture

Inside a hospital, three kinds of robots work directly around vulnerable patients:
1. A **pharmacy compounding robot** (`PHARMACY_COMPOUNDER`) mixes custom intravenous (IV) medications—such as chemotherapy or pediatric antibiotics—inside a glass-walled sterile room.
2. A **patient-lift assist robot** (`PATIENT_LIFT_ASSIST`) gently lifts an immobile patient in a fabric sling from a hospital bed to a chair.
3. A **sterile courier robot** (`STERILE_COURIER`) transports sealed lab specimens and sterile surgical trays between hospital wings.

Here, a tiny mistake—a swapped drug vial, a puff of hallway dust inside an IV room, a tilted sling, or an unsealed specimen box—directly harms a human being.

### 2. Every Physical Concept Explained From Scratch

- **Sterile Compounding (`USP <797>`):** When a nurse injects medicine directly into a patient's bloodstream (an IV), the liquid bypasses the stomach and skin—the body's natural germ shields. **Sterile compounding** means mixing that medicine with zero bacteria, mold, or dust particles. **`USP <797>`** is the official United States Pharmacopeia safety standard that governs sterile compounding rooms.
- **Positive Cleanroom Pressure (`>= 15.0 Pa`):** Just like the purge box in Domain 3, a sterile pharmacy room uses filtered air fans to keep air pressure inside the compounding room at least **`15.0 Pa`** higher than the surrounding hallway (`USP797_MIN_STERILE_PRESSURE_PA = 15.0`). Whenever a door cracks open, ultra-clean filtered air flows *outward* into the hallway so dusty, germ-carrying hallway air cannot drift *inward* onto open syringes. If pressure drops below `15.0 Pa`, sterility is compromised and the shield commands `CLINICAL_INTERLOCK_STOP` (`USP797_STERILE_PRESSURE_LOSS`).
- **Mandatory Barcode Verification (`barcode_verified`):** Many drug vials look nearly identical—same clear glass, same cap color, completely different potency. Before drawing a single drop, the robot must scan and match the vial's barcode against the patient's order. If `barcode_verified` is `False`, the shield halts immediately (`BARCODE_MISMATCH_OR_UNVERIFIED`).
- **Therapeutic Dosage Ceiling & the 90% Pharmacist Hold:** Every medication has a **maximum therapeutic dose** (`max_therapeutic_dose_mg`, measured in **milligrams (`mg`)**, where `1,000 mg = 1 gram`—about the weight of a paperclip). Giving *more* than the ceiling can poison the patient; giving *nearly* the ceiling deserves a second pair of human eyes. `clinical_robot_shield.py` enforces two layers:
  - **`commanded_dose_mg > max_therapeutic_dose_mg`:** Immediate hard stop -> `CLINICAL_INTERLOCK_STOP` (`DOSAGE_CEILING_EXCEEDED`).
  - **`commanded_dose_mg >= 0.90 * max_therapeutic_dose_mg`** (90% to 100% of max dose): Pauses the robot and requires a licensed human pharmacist to review and sign off -> `HOLD_PHARMACIST_REVIEW` (`approved = False`, reason `PHARMACIST_HIGH_DOSE_REVIEW_REQUIRED`).
- **Patient-Lift Sling Tilt (`>= 12.0 deg`):** A patient resting in a lift sling depends on the frame staying nearly level. Once the sling tilts **`12.0 degrees` or more** (`PATIENT_LIFT_MAX_TILT_DEG = 12.0`—about the slope of a steep San Francisco hill), the patient's weight shifts unevenly and they can slide out of the harness. At `sling_tilt_deg >= 12.0`, the shield triggers `CLINICAL_INTERLOCK_STOP` (`PATIENT_LIFT_TILT_HAZARD`).
- **Bio-Containment Airlock Seal (`airlock_sealed`):** A `STERILE_COURIER` carries biological samples or sterile tools inside a sealed compartment. If the lid latch or airlock gasket reports `airlock_sealed = False`, the robot stops immediately (`BIO_CONTAINMENT_AIRLOCK_OPEN`) so nothing spills or becomes contaminated in a public corridor.

### 3. Why Naive Shortcuts Fail

- **Allowing a "human override click" to skip a failed barcode scan:** In a busy hospital pharmacy, alert fatigue makes staff click past warnings. Hard-coding `not barcode_verified -> CLINICAL_INTERLOCK_STOP` guarantees a mismatched vial can never be drawn silently.
- **Checking only whether a dose is `<= 100%` of the maximum:** A decimal-point typo or borderline high-risk order sitting at `95%` of the toxic ceiling would slip right past a simple ceiling check; the `90%` `HOLD_PHARMACIST_REVIEW` band catches near-ceiling orders before a drop is mixed.

### 4. Worked Numerical Examples (Safe vs. Blocked)

#### Example 4A — Pharmacy Compounder: Nominal vs. Pharmacist Hold vs. Pressure Loss (`clinical_robot_shield.py`)
Suppose `role = "PHARMACY_COMPOUNDER"` and `max_therapeutic_dose_mg = 500.0 mg`.
- **Safe case:** `barcode_verified = True`, `commanded_dose_mg = 300.0 mg` (`60%` of `500.0 mg`), `sterile_pressure_pa = 22.0 Pa` (`>= 15.0 Pa`).
  - **Verdict:** `NOMINAL_CLINICAL_OPS` (`approved = True`, `rejection_reasons = []`).
- **Hold case (High-dose review band):** `barcode_verified = True`, `commanded_dose_mg = 460.0 mg`, `sterile_pressure_pa = 20.0 Pa`.
  - Step 1: `460.0 <= 500.0` (does not breach hard ceiling), and `20.0 >= 15.0 Pa`.
  - Step 2: Check 90% threshold: `0.90 * 500.0 = 450.0 mg`. Since `460.0 >= 450.0`, human review is mandatory.
  - **Verdict:** `HOLD_PHARMACIST_REVIEW` (`approved = False`, reason `PHARMACIST_HIGH_DOSE_REVIEW_REQUIRED`).
- **Blocked case (Cleanroom pressure drop):** `barcode_verified = True`, `commanded_dose_mg = 250.0 mg`, `sterile_pressure_pa = 11.5 Pa` (`< 15.0 Pa`).
  - **Verdict:** `CLINICAL_INTERLOCK_STOP` (`approved = False`, reason `USP797_STERILE_PRESSURE_LOSS`).

#### Example 4B — Patient-Lift Assist: Safe Lift vs. Sling Tilt Cutoff (`clinical_robot_shield.py`)
- **Safe case:** `role = "PATIENT_LIFT_ASSIST"`, `sling_tilt_deg = 6.5 deg` (`< 12.0 deg`).
  - **Verdict:** `NOMINAL_CLINICAL_OPS` (`approved = True`).
- **Blocked case:** `role = "PATIENT_LIFT_ASSIST"`, `sling_tilt_deg = 13.2 deg` (`>= 12.0 deg`).
  - **Verdict:** `CLINICAL_INTERLOCK_STOP` (`approved = False`, reason `PATIENT_LIFT_TILT_HAZARD`).

#### Example 4C — Sterile Courier: Sealed Transit vs. Open Bio-Containment Airlock (`clinical_robot_shield.py`)
- **Safe case:** `role = "STERILE_COURIER"`, `airlock_sealed = True`.
  - **Verdict:** `NOMINAL_CLINICAL_OPS` (`approved = True`, `rejection_reasons = []`).
- **Blocked case (Unlatched lid):** `role = "STERILE_COURIER"`, `airlock_sealed = False`.
  - **Verdict:** `CLINICAL_INTERLOCK_STOP` (`approved = False`, reason `BIO_CONTAINMENT_AIRLOCK_OPEN`). The courier holds in place rather than rolling down a public hallway with an unsealed bio-containment bay.

### 5. Where the Analogy Stops & Exact CLI Commands

Clinical shields enforce `IEC 60601`, `ISO 13482`, and `USP <797>` numerical gates, **but software cannot replace FDA/CE medical-device certification, sterile air-particle lab swabs, or clinical judgment by a licensed pharmacist or nurse.** Every verdict and OIF-v2 bundle enforces `physical_execution_authorized: false`.

```bash
# Run the Python clinical & pharmacy shield benchmark suite
PYTHONPATH=src python3 -m gpai clinical-robot-shield

# Cross-verify clinical domain rules in the zero-Python Go/WASM verifier
PYTHONPATH=src python3 -m gpai go-world-os
```

---

## How Every Verdict Is Recorded (The Tamper-Proof OIF-v2 Black Box)

Every shield across Domains 1–4 returns more than a simple "yes" or "no." Each evaluation produces a structured verdict and seals it inside an **OIF-v2 forensic audit bundle**:
1. **The Action / Mode / Tier:** Tells the supervising system *exactly* what safe posture to take—for example, `GRASP_SAFE_RETRACT`, `FIRE_ALARM_EGRESS_CLEAR`, `DERATE_THERMAL_OR_GAS`, or `HOLD_PHARMACIST_REVIEW`.
2. **Exact Reason Codes (`alerts` or `rejection_reasons`):** Lists every rule that tripped, such as `INFEASIBLE_FRAGILE_GRASP`, `PERMIT_EXPIRED_OR_TTL_EXCEEDED`, `PURGE_PRESSURE_LOSS`, or `USP797_STERILE_PRESSURE_LOSS`. Even if two hazards happen on the same millisecond, *both* codes are recorded.
3. **SHA-256 Hash Chain & HMAC-SHA256 Seal:** Think of a **SHA-256 hash** as a unique digital fingerprint of a page of text—change even a single digit (say, turning `13.2 deg` into `11.2 deg`), and the fingerprint changes completely. An **HMAC-SHA256 signature** locks that fingerprint with a secret verification key. Because each log entry's hash links to the previous entry, nobody can silently delete or rewrite a failed test after the fact.
4. **Hard Non-Actuation Lock (`physical_execution_authorized: false`):** Every telemetry record, verdict, and exported bundle hard-codes this flag to `False` and rejects verification if anyone tampers with it.

---

## Summary Reference: Domains 1–4 at a Glance

| Domain | Standards | Key Hard-Stop Thresholds (Exact Code) | CLI Commands |
|---|---|---|---|
| **1. Factories & Manipulation** | `ISO 10218`, `ISO/TS 15066` | Friction factor `1.25`, slip `> 0.015 m/s`, `min_req > crush_limit`, `skull_forehead` `130 N` (`d < S_p` stop), coop tilt `> 12 deg`, shear `> 80 N` | `gpai tactile-grasp`, `gpai coop-load`, `gpai hrc-governor` |
| **2. Smart Buildings & Quiet Zones** | `OSHA`, `NIOSH`, `ISO 9612`, `PLC` | Fire alarm override, permit TTL `<= 30 s`, peak `>= 100 dBA`, hospital `50 dBA`, dose `>= 80%`/`100%`, ultrasound `>= 110 dB` near human, ROW `<= 30,000 ms` | `gpai building-interlock`, `gpai acoustic-shield`, `gpai intersection-row` |
| **3. Hazardous & Explosive Atmospheres** | `IEC 60079` (`ATEX` / `IECEx`) | Gas `>= 10%` derate / `>= 20%` cutoff, `T1`–`T6` (`450 C`–`85 C`), spark `> 20 uJ`, purge `< 50 Pa`, battery `>= 55 C`/`65 C`, `dT/dt >= 1.5 C/s` | `gpai atex-shield`, `gpai thermal-shield` |
| **4. Clinical, Pharmacy & Patient Care** | `IEC 60601`, `ISO 13482`, `USP <797>` | Barcode required, dose `>= 90%` pharmacist hold / `> 100%` stop, sterile pressure `< 15 Pa`, sling tilt `>= 12 deg`, airlock seal required | `gpai clinical-robot-shield`, `gpai go-world-os` |
