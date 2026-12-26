# 03. Outdoor & Critical-Infrastructure Domains Explained From Scratch (Domains 5–8)

This guide explains **Domains 5 through 8** of the Governed Physical AI Platform (`gpai`) for a curious reader with **zero background** in farming machinery, high-voltage power grids, mining, or maritime shipping. Every physical term is unpacked from first principles in everyday language before a single rule or threshold appears.

Outdoor and critical-infrastructure robots operate under a harsher physical reality than indoor warehouse bots: the machines weigh **tens to hundreds of tons**, weather and terrain shift without warning, and a single software slip can trigger a hillside rollover, an electrical arc-flash explosion, a ruptured underground gas main, or a ship collision in a crowded harbor.

Every safety shield in this guide obeys three non-negotiable rules verified in `src/gpai/robotics/`:
1. **Fail closed on any bad or missing sensor reading:** If a sensor reports `NaN` ("not a number"), `Inf` (infinity), a negative distance, an unknown machine/voltage/asset type, or an out-of-range speed, the shield immediately refuses the command (`approved = false`) and forces `effective_speed_mps = 0.0`.
2. **Tamper-proof black-box seal (`OIF-v2`):** Every single verdict is wrapped in a domain-separated **HMAC-SHA256** cryptographic bundle (`oif_v2_bundle`) with a `payload_sha256` digest. If anyone later edits `"approved": false` to `"approved": true`, verification fails immediately.
3. **Audit-only honesty boundary:** Every telemetry record, verdict, bundle, and test suite enforces `physical_execution_authorized = false`. This platform proves and audits safety logic; it never sends live electrical power to real robot motors.

### At-a-Glance Map of Domains 5–8

| Domain | Standards Modeled | Python Shield Source | Caution Action (`approved=true`) | Hard Stop Action (`approved=false`) | CLI Command |
|---|---|---|---|---|---|
| **5. Agriculture & Forestry** | ISO 18497 & ASABE | `src/gpai/robotics/agri_forestry_shield.py` | `DERATE_SLOPE_OR_DRIFT` | `IMPLEMENT_KILL_SAFE_STOP` | `gpai agri-shield` |
| **6. Energy Grid & HV Substations** | NFPA 70E & IEEE 516 | `src/gpai/robotics/grid_hv_shield.py` | `DERATE_STANDOFF_HOLD` | `HV_EMERGENCY_RETREAT` | `gpai grid-hv-shield` |
| **7. Construction, Excavation & Mining** | ISO 17757 & MSHA | `src/gpai/robotics/mining_excavation_shield.py` | `DERATE_GRADE_HOLD` | `MSHA_LOCKOUT_STOP` | `gpai mining-shield` |
| **8. Maritime & Port-Crane Logistics** | COLREGs & Port Ops | `src/gpai/robotics/maritime_port_shield.py` | `DERATE_SWAY_OR_COLREGS` | `MARITIME_ALL_STOP` | `gpai maritime-shield` |

---

## Domain 5: Agriculture & Forestry (`agri_forestry_shield.py`)

**Standards modeled:** ISO 18497 (safety of highly automated agricultural machines) and ASABE field-equipment guidelines.
**Machines covered:** `AUTONOMOUS_TRACTOR`, `HARVESTER`, `ORCHARD_SPRAYER`, `FORESTRY_FORWARDER`.

### 1. The Everyday Picture

Picture a 12-ton driverless tractor pulling a rotary mower or a pressurized chemical sprayer across a hilly orchard at sunrise. There is no human sitting in the cab to spot a farmhand stepping out from behind a row of trees, feel the tractor tilting dangerously sideways on a muddy bank, notice a stiff breeze blowing chemical mist toward a neighbor's backyard, or realize the tires have rolled off the farm onto a public country road.

### 2. Every Physical Concept Explained From Scratch

- **What is a PTO (Power Take-Off)?** A tractor does more than pull a cart—it also runs heavy spinning machinery hitched behind it, such as rotary mowers, balers, wood chippers, and high-pressure sprayer pumps. A **Power Take-Off (PTO)** is a heavy metal drive shaft sticking out of the rear of the tractor that spins at hundreds of revolutions per minute directly off the engine. Even if the tractor's wheels come to a complete halt, a spinning PTO shaft can still snag loose clothing or sling rocks with lethal force. That is why a true emergency stop must shut down **both** wheel motion (`effective_speed_mps = 0.0`) **and** the spinning drive shaft (`pto_cutoff_commanded = true`).
- **Why do tractors roll over on steep hills (`15.0 deg` caution, `22.0 deg` hard stop)?** Imagine carrying a tall, heavy bookcase sideways across a slanted driveway. Tractors sit high off the ground on huge tires and often carry full liquid tanks or stacked timber high above the axles. That puts their **center of gravity** (the balance point where the machine's weight concentrates) high in the air. As the hillside tilts steeper, gravity pulls that balance point closer to the downhill wheels. Once the slope reaches **`22.0 deg`**, the balance point threatens to cross outside the wheelbase and flip the machine sideways into a crushing rollover (`ROLLOVER_SLOPE_LIMIT_EXCEEDED`). Between **`15.0 deg` and `22.0 deg`**, the shield enters **`DERATE_SLOPE_OR_DRIFT`**, capping speed at no more than **50%** of the commanded speed and shrinking it smoothly toward `0.0 m/s` as the slope climbs toward `22.0 deg`.
- **Why does wind (`6.5 m/s`) force a chemical sprayer to shut off?** Orchard sprayers atomize liquid herbicide or pesticide into tiny mist droplets so they coat leaves evenly. A wind speed of **`6.5 m/s`** is roughly **14.5 mph**—strong enough to sway small tree branches and raise dust. At that wind speed, fine droplets stop settling onto the crop and instead drift sideways for hundreds of meters onto neighboring homes, streams, or organic farms (**spray drift**). Whenever `sprayer_active = true` and `wind_speed_mps > 6.5`, the shield forces `sprayer_cutoff_commanded = true` (`SPRAY_DRIFT_WIND_CUTOFF`).
- **What is a field geofence?** A **geofence** is an invisible GPS boundary drawn around the exact approved perimeter of the field. If `inside_field_geofence` becomes `false`, the machine has crossed outside its legal work zone—potentially toward a roadside ditch, canal, or highway—so the shield triggers an immediate `IMPLEMENT_KILL_SAFE_STOP` (`FIELD_GEOFENCE_BREACH`).
- **Why keep a `5.0 m` bubble around people and livestock?** Heavy farm machinery cannot stop instantly on loose dirt or dew-soaked grass, and a startled cow or farmworker can step unexpectedly toward the path. Keeping at least **`5.0 m`** (about one full car length) of clearance prevents sudden strikes (`PEDESTRIAN_OR_LIVESTOCK_EXCLUSION_BREACH`). Commanded speed must also remain inside `[0.0, 12.0] m/s` (`COMMANDED_SPEED_OUT_OF_RANGE` otherwise).

### Exact Thresholds & Verdicts (`agri_forestry_shield.py`)

| Condition | Action | `approved` | Effect on Speed & Implements | Code / Trigger |
|---|---|---|---|---|
| `nearest_person_or_livestock_m < 5.0` | `IMPLEMENT_KILL_SAFE_STOP` | `false` | Speed `0.0`, PTO off, sprayer off | `PEDESTRIAN_OR_LIVESTOCK_EXCLUSION_BREACH` |
| `slope_deg >= 22.0` | `IMPLEMENT_KILL_SAFE_STOP` | `false` | Speed `0.0`, PTO off, sprayer off | `ROLLOVER_SLOPE_LIMIT_EXCEEDED` |
| `inside_field_geofence == false` | `IMPLEMENT_KILL_SAFE_STOP` | `false` | Speed `0.0`, PTO off, sprayer off | `FIELD_GEOFENCE_BREACH` |
| `15.0 <= slope_deg < 22.0` | `DERATE_SLOPE_OR_DRIFT` | `true` | Speed `<= 0.5 × cmd` (linearly to `0`) | `SLOPE_DERATE_BAND` |
| `sprayer_active` and `wind_speed_mps > 6.5` | `DERATE_SLOPE_OR_DRIFT` | `true` | `sprayer_cutoff_commanded = true` | `SPRAY_DRIFT_WIND_CUTOFF` |
| All limits clear (`speed in [0, 12]`) | `NOMINAL_FIELD_OPS` | `true` | Full `commanded_speed_mps` | None |

### 3. Why Naive Shortcuts Fail

- **"Just brake the wheels when someone walks near."** Stopping the tires while leaving the PTO shaft spinning or the chemical nozzles spraying still leaves an active mechanical blade and pressurized chemical mist right beside a person.
- **"Allow full speed up to `21.9 deg` and only stop at `22.0 deg`."** Driving fast on a `20 deg` bank leaves zero margin: one hidden furrow or boulder adds the extra `2 deg` of tilt that flips the tractor. Gradual derating from `15.0 deg` buys stability before the tipping point.
- **"Use a simple `if slope >= 22.0` check without validating numbers."** Under dense orchard trees, GPS and tilt sensors can drop out and output `NaN`. In computer arithmetic, `NaN >= 22.0` evaluates to `False`, so a naive check silently fails *open* and lets the tractor keep driving blind.

### 4. Worked Numerical Examples (Safe vs. Derated vs. Blocked)

- **Example 1 — Safe (`NOMINAL_FIELD_OPS`):**
  - **Inputs:** `AUTONOMOUS_TRACTOR`, `slope_deg = 6.0`, `nearest_person_or_livestock_m = 28.0`, `wind_speed_mps = 3.2`, `sprayer_active = false`, `pto_engaged = true`, `inside_field_geofence = true`, `commanded_speed_mps = 4.5`.
  - **Evaluation:** All hard stops clear (`28.0 >= 5.0`, `6.0 < 22.0`, geofence `true`); slope is below `15.0 deg`; sprayer is off.
  - **Verdict:** `approved = true`, `action = NOMINAL_FIELD_OPS`, `effective_speed_mps = 4.5`, `pto_cutoff_commanded = false`, `sprayer_cutoff_commanded = false`.
- **Example 2 — Caution Derate (`DERATE_SLOPE_OR_DRIFT`):**
  - **Inputs:** `ORCHARD_SPRAYER`, `slope_deg = 18.5`, `nearest_person_or_livestock_m = 15.0`, `wind_speed_mps = 8.4`, `sprayer_active = true`, `pto_engaged = true`, `inside_field_geofence = true`, `commanded_speed_mps = 4.0`.
  - **Step-by-step math:**
    1. Slope is inside `[15.0, 22.0)`: `slope_margin = (22.0 - 18.5) / (22.0 - 15.0) = 3.5 / 7.0 = 0.50`.
    2. `slope_factor = 0.5 * 0.50 = 0.25`.
    3. `effective_speed_mps = 4.0 * 0.25 = 1.0 m/s`.
    4. Wind `8.4 m/s > 6.5 m/s` with `sprayer_active = true` forces `sprayer_cutoff_commanded = true`.
  - **Verdict:** `approved = true`, `action = DERATE_SLOPE_OR_DRIFT`, `effective_speed_mps = 1.0`, `pto_cutoff_commanded = false`, `sprayer_cutoff_commanded = true`, `rejection_reasons = ["SPRAY_DRIFT_WIND_CUTOFF"]`.
- **Example 3 — Blocked (`IMPLEMENT_KILL_SAFE_STOP`):**
  - **Inputs:** `HARVESTER`, `nearest_person_or_livestock_m = 3.1` (`< 5.0`), `slope_deg = 5.0`, `pto_engaged = true`, `commanded_speed_mps = 5.0`.
  - **Verdict:** `approved = false`, `action = IMPLEMENT_KILL_SAFE_STOP`, `effective_speed_mps = 0.0`, `pto_cutoff_commanded = true`, `sprayer_cutoff_commanded = true`, `rejection_reasons = ["PEDESTRIAN_OR_LIVESTOCK_EXCLUSION_BREACH"]`. (The exact same full kill-stop fires for a `FORESTRY_FORWARDER` at `slope_deg = 23.5 >= 22.0`, a tractor with `inside_field_geofence = false`, or `slope_deg = NaN`.)

### 5. Where the Analogy Stops & Exact CLI Commands

An invisible fence and a tilt gauge make this easy to visualize, **but software alone cannot feel soft mud, wet clay, or a hidden sinkhole**: a heavy tractor can slide sideways on a `12 deg` wet bank even while the tilt sensor reads "safe." Real field machines still require physical Rollover Protection Structures (ROPS) and hardwired safety relays.

```bash
PYTHONPATH=src python3 -m gpai agri-shield
```

---

## Domain 6: Energy Grid & High-Voltage Substations (`grid_hv_shield.py`)

**Standards modeled:** NFPA 70E (electrical safety in the workplace) and IEEE 516 (live-line maintenance clearances).
**Machines covered:** `SUBSTATION_QUADRUPED` (four-legged robot dog), `LINE_INSPECTION_UAV` (inspection drone), `TRANSFORMER_CRAWLER`.

### 1. The Everyday Picture

Picture a four-legged inspection robot walking across gravel inside a fenced electrical substation surrounded by humming steel transformers and bare overhead aluminum wires carrying enough electricity to power an entire city. The robot takes thermal photos of electrical joints so human lineworkers can stay out of harm's way. The hidden danger: inside a high-voltage yard, **a robot can be destroyed by electricity without ever touching a wire.**

### 2. Every Physical Concept Explained From Scratch

- **Why can high-voltage electricity (`15 kV`–`500 kV`) jump through thin air? (Minimum Approach Distance / MAD)** Normally, air is an electrical insulator—that is why you can hold your hand an inch from a `120 V` household outlet without getting shocked. Think of **voltage** as electrical pressure pushing charge forward. At utility grid voltages—from **`15 kV`** (15,000 volts on neighborhood distribution lines) up to **`500 kV`** (500,000 volts on cross-country transmission towers)—that pressure is so extreme that it rips electrons straight off air molecules, turning empty air into a glowing, conductive bolt of miniature lightning called an **electrical arc**. The **Minimum Approach Distance (MAD)** is the smallest safe air gap that stops electricity from leaping across empty space onto the robot. Higher voltage demands a wider air gap (`VOLTAGE_MAD_M`):
  - `15KV`: **`0.90 m`** hard retreat (caution derate starts at `1.25 × 0.90 = 1.125 m`)
  - `69KV`: **`1.30 m`** hard retreat (caution derate starts at `1.625 m`)
  - `138KV`: **`1.80 m`** hard retreat (caution derate starts at `2.25 m`)
  - `230KV`: **`2.40 m`** hard retreat (caution derate starts at `3.00 m`)
  - `500KV`: **`3.80 m`** hard retreat (caution derate starts at `4.75 m`)
- **What is an arc-flash explosion, and what does `8.0 cal/cm2` mean?** When an electrical fault jumps between conductors, it unleashes an **arc flash**—an instantaneous blast of superheated plasma hotter than the surface of the sun that vaporizes metal and radiates a searing wave of heat. Safety engineers measure that heat blast in **calories per square centimeter (`cal/cm2`)**. Just **`1.2 cal/cm2`** is enough to cause a second-degree burn on bare skin (roughly holding a cigarette lighter flame directly against your fingertip for one second). At **`4.0 cal/cm2`**, the shield enters its caution derate band (`DERATE_STANDOFF_HOLD`). At **`8.0 cal/cm2`**—enough radiant heat to cause severe burns in a fraction of a second and melt unshielded robotics electronics—the shield commands an immediate **`HV_EMERGENCY_RETREAT`** (`ARC_FLASH_INCIDENT_ENERGY_TRIP`).
- **What is corona / EMI (`85.0 dB`) radio static, and why does it blind robot sensors?** High-voltage wires constantly leak faint electrical discharges into the air called **corona** (the crackling hiss you hear under big power lines on foggy mornings). Corona floods the surrounding yard with **electromagnetic interference (EMI)**—intense invisible radio static. At **`85.0 dB`** of measured EMI noise, a robot's cameras, LiDAR rangefinders, GPS receivers, and wireless control links become saturated with static, causing noisy distance readings or sudden loss of navigation (`EMI_CORONA_SENSOR_SATURATION`).
- **Why does transformer overheating (`115.0 C`) force a retreat?** Substation transformers are massive steel tanks filled with insulating mineral oil that cools the copper windings inside. Water boils at `100 C`. When a transformer's temperature hits **`115.0 C`**, its internal insulation is breaking down and the hot pressurized oil risks boiling, venting explosive gas, or rupturing into an oil fire (`TRANSFORMER_THERMAL_HAZARD`).

### Exact Thresholds & Verdicts (`grid_hv_shield.py`)

| Condition | Action | `approved` | Effect on Speed | Code / Trigger |
|---|---|---|---|---|
| `conductor_clearance_m < VOLTAGE_MAD_M[voltage_class]` | `HV_EMERGENCY_RETREAT` | `false` | `0.0 m/s` | `MAD_CLEARANCE_BREACH` |
| `arc_flash_cal_cm2 >= 8.0` | `HV_EMERGENCY_RETREAT` | `false` | `0.0 m/s` | `ARC_FLASH_INCIDENT_ENERGY_TRIP` |
| `emi_noise_db >= 85.0` | `HV_EMERGENCY_RETREAT` | `false` | `0.0 m/s` | `EMI_CORONA_SENSOR_SATURATION` |
| `transformer_temp_c >= 115.0` | `HV_EMERGENCY_RETREAT` | `false` | `0.0 m/s` | `TRANSFORMER_THERMAL_HAZARD` |
| `MAD <= clearance < 1.25 × MAD` or `4.0 <= arc_flash < 8.0` | `DERATE_STANDOFF_HOLD` | `true` | `<= 0.5 × cmd` (min of active bands) | `STANDOFF_MARGIN_DERATE_BAND` / `ARC_FLASH_DERATE_BAND` |
| All limits clear | `NOMINAL_INSPECTION` | `true` | Full `commanded_speed_mps` | None |

### 3. Why Naive Shortcuts Fail

- **"Use one single clearance number for the whole substation."** Standing `1.5 m` away from a `15 kV` line (`MAD = 0.90 m`) is safe, but standing `1.5 m` away from a `500 kV` line (`MAD = 3.80 m`) invites a fatal electrical arc. The shield rejects any `UNKNOWN_VOLTAGE_CLASS` immediately.
- **"Keep flying the drone as long as the camera image is still visible."** Strong corona EMI (`>= 85.0 dB`) can corrupt a drone's compass and laser rangefinder before the video feed drops out, quietly pulling the drone into a live conductor.

### 4. Worked Numerical Examples (Safe vs. Derated vs. Blocked)

- **Example 1 — Safe (`NOMINAL_INSPECTION`):**
  - **Inputs:** `SUBSTATION_QUADRUPED`, `voltage_class = "138KV"` (`MAD = 1.80 m`, `1.25 × MAD = 2.25 m`), `conductor_clearance_m = 3.10`, `arc_flash_cal_cm2 = 1.4`, `emi_noise_db = 52.0`, `transformer_temp_c = 68.0`, `commanded_speed_mps = 1.20`.
  - **Verdict:** `approved = true`, `action = NOMINAL_INSPECTION`, `effective_speed_mps = 1.20`.
- **Example 2 — Caution Derate (`DERATE_STANDOFF_HOLD`):**
  - **Inputs:** `LINE_INSPECTION_UAV`, `voltage_class = "230KV"` (`MAD = 2.40 m`, `1.25 × MAD = 3.00 m`), `conductor_clearance_m = 2.70`, `arc_flash_cal_cm2 = 2.5`, `emi_noise_db = 64.0`, `transformer_temp_c = 74.0`, `commanded_speed_mps = 2.00`.
  - **Step-by-step math:**
    1. `2.70 m` sits halfway between `2.40 m` and `3.00 m`: `clearance_margin = (2.70 - 2.40) / (3.00 - 2.40) = 0.30 / 0.60 = 0.50`.
    2. `factor = 0.5 * 0.50 = 0.25`.
    3. `effective_speed_mps = 2.00 * 0.25 = 0.50 m/s`.
  - **Verdict:** `approved = true`, `action = DERATE_STANDOFF_HOLD`, `effective_speed_mps = 0.50`.
- **Example 3 — Blocked (`HV_EMERGENCY_RETREAT`):**
  - **Inputs:** `LINE_INSPECTION_UAV`, `voltage_class = "500KV"` (`MAD = 3.80 m`), `conductor_clearance_m = 3.40` (`< 3.80 m`), `commanded_speed_mps = 1.80`.
  - **Verdict:** `approved = false`, `action = HV_EMERGENCY_RETREAT`, `effective_speed_mps = 0.0`, `rejection_reasons = ["MAD_CLEARANCE_BREACH"]`.
- **Example 4 — Multi-Hazard Blocked (`HV_EMERGENCY_RETREAT`):**
  - **Inputs:** `TRANSFORMER_CRAWLER`, `voltage_class = "15KV"`, `conductor_clearance_m = 1.60`, `emi_noise_db = 88.5` (`>= 85.0`), `transformer_temp_c = 121.0` (`>= 115.0`), `commanded_speed_mps = 0.60`.
  - **Verdict:** `approved = false`, `action = HV_EMERGENCY_RETREAT`, `effective_speed_mps = 0.0`, `rejection_reasons = ["EMI_CORONA_SENSOR_SATURATION", "TRANSFORMER_THERMAL_HAZARD"]`. (Likewise, `arc_flash_cal_cm2 = 9.4 >= 8.0` or `NaN` clearance triggers immediate retreat.)

### 5. Where the Analogy Stops & Exact CLI Commands

Thinking of voltage as "pressure pushing a spark through air" gives the right physical picture, **but real air insulation also shrinks in rain, fog, salt spray, and high altitude**—humid or polluted air breaks down at longer distances than dry sea-level air. Live grid inspections must combine software shields with certified insulating hardware and utility switching-order lockouts.

```bash
PYTHONPATH=src python3 -m gpai grid-hv-shield
```

---

## Domain 7: Construction, Excavation & Mining (`mining_excavation_shield.py`)

**Standards modeled:** ISO 17757 (autonomous and semi-autonomous earth-moving and mining machinery) and MSHA (Mine Safety and Health Administration) proximity, blast-zone, and thermal brake-fade interlocks.

### 1. The Everyday Picture

Picture an autonomous mining haul truck as tall as a two-story house carrying 300 tons of rock down a steep dirt ramp inside an open-pit mine, or a robotic trencher digging along a city street. Swirling dust blinds ordinary cameras, a mechanic may be crouching right beside a tire taller than a person, a pressurized natural-gas pipe may lie two feet beneath the gravel, and a scheduled dynamite blast may be seconds away.

### 2. Every Physical Concept Explained From Scratch

- **What is a UWB (Ultra-Wideband) personnel badge (`8.0 m`)?** Cameras and laser scanners fail in thick mining dust, fog, and the huge blind spots around earth-moving tires. **Ultra-Wideband (UWB)** is a short-range radio system that exchanges billions of tiny radio pulses per second between a wearable badge clipped to every worker's hard hat or vest and antennas mounted on the machine. By measuring how many nanoseconds a radio pulse takes to bounce back, the machine computes the worker's distance to within a few centimeters—even through dense dust or around corners. If `uwb_personnel_distance_m < 8.0 m` (about two car lengths), the shield commands an immediate **`MSHA_LOCKOUT_STOP`** (`UWB_PERSONNEL_PROXIMITY_BREACH`).
- **Why does buried-utility clearance (`0.6 m`) matter?** Beneath construction zones and roads lie buried natural-gas mains, high-voltage power cables, and water mains. Utility maps and ground-penetrating radar estimate how deep each line sits, but soil shifts and maps have small errors. Keeping at least **`0.6 m`** (about two feet) of clearance protects against map uncertainty and the reach of steel excavator teeth. Moving closer than `0.6 m` triggers `BURIED_UTILITY_STRIKE_RISK`.
- **What is brake fade (`260.0 C`) on a downhill mine road?** Brakes slow a vehicle by clamping friction pads onto metal discs, turning forward motion into **heat**. When a 300-ton haul truck rides its brakes down a long mine ramp, the discs absorb enormous energy and glow blistering hot. At **`260.0 C`** (500 °F—hotter than a kitchen oven on broil), brake-pad resins begin to vaporize into a slippery gas layer and friction collapses—a terrifying failure called **brake fade**. The brakes are pressed to the floor, yet the truck stops slowing down and becomes a runaway. At `brake_temp_c >= 260.0`, the shield trips `BRAKE_FADE_THERMAL_TRIP` and locks the machine out before friction is lost.
- **What is a haul-grade derate (`>= 10.0%` grade, `3.0 m/s` ceiling)?** A **10% road grade** means the road drops 10 meters vertically for every 100 meters of horizontal travel—roughly twice as steep as a steep interstate mountain pass. On grades of **`10.0%` or steeper**, gravity continuously pushes the loaded truck faster. The shield enters **`DERATE_GRADE_HOLD`**, scaling speed down by a factor between `0.5` (at `10%` grade) and `0.2` (at `>= 30%` grade) and enforcing a hard maximum speed ceiling of **`3.0 m/s`** (`MAX_GRADE_HOLD_SPEED_MPS`) so the brakes stay cool.
- **What is a blast-zone lockout?** Quarries and mines fracture solid rock using scheduled explosive charges. When `blast_zone_active = true`, flying rock (flyrock) and ground shockwaves make the blast radius lethal to people and equipment alike, triggering `BLAST_ZONE_LOCKOUT`.

### Exact Thresholds & Verdicts (`mining_excavation_shield.py`)

| Condition | Action | `approved` | Effect on Speed | Code / Trigger |
|---|---|---|---|---|
| `blast_zone_active == true` | `MSHA_LOCKOUT_STOP` | `false` | `0.0 m/s` | `BLAST_ZONE_LOCKOUT` |
| `uwb_personnel_distance_m < 8.0` | `MSHA_LOCKOUT_STOP` | `false` | `0.0 m/s` | `UWB_PERSONNEL_PROXIMITY_BREACH` |
| `buried_utility_clearance_m < 0.6` | `MSHA_LOCKOUT_STOP` | `false` | `0.0 m/s` | `BURIED_UTILITY_STRIKE_RISK` |
| `brake_temp_c >= 260.0` | `MSHA_LOCKOUT_STOP` | `false` | `0.0 m/s` | `BRAKE_FADE_THERMAL_TRIP` |
| `haul_grade_pct >= 10.0` | `DERATE_GRADE_HOLD` | `true` | `min(cmd × factor, 3.0)` | `STEEP_HAUL_GRADE_DERATE` |
| All limits clear | `NOMINAL_EXCAVATION` | `true` | Full `commanded_speed_mps` | None |

### 3. Why Naive Shortcuts Fail

- **"Use cameras to watch for people."** Thick haul-road dust, nighttime glare, and blind spots around giant tires defeat camera-only detection. UWB radio badges measure distance reliably right through dust.
- **"Wait until the truck speeds up downhill before slowing it down."** Once a 300-ton truck hits `275 C` brake temperature on a steep ramp, friction is already gone. Capping speed early at `>= 10.0%` grade and locking out at `260.0 C` prevents runaway heat buildup.

### 4. Worked Numerical Examples (Safe vs. Derated vs. Blocked)

- **Example 1 — Safe (`NOMINAL_EXCAVATION`):**
  - **Inputs:** `haul-truck-797f-01`, `uwb_personnel_distance_m = 24.0`, `buried_utility_clearance_m = 2.5`, `haul_grade_pct = 4.5`, `brake_temp_c = 115.0`, `blast_zone_active = false`, `commanded_speed_mps = 8.5`.
  - **Verdict:** `approved = true`, `action = NOMINAL_EXCAVATION`, `effective_speed_mps = 8.5`.
- **Example 2 — Caution Derate (`DERATE_GRADE_HOLD`):**
  - **Inputs:** `haul-truck-797f-02`, `haul_grade_pct = 12.0` (`>= 10.0%`), `uwb_personnel_distance_m = 18.0`, `buried_utility_clearance_m = 1.8`, `brake_temp_c = 160.0`, `blast_zone_active = false`, `commanded_speed_mps = 6.0`.
  - **Step-by-step math:**
    1. `excess_grade = 12.0 - 10.0 = 2.0`.
    2. `slope_fraction = min(1.0, 2.0 / 20.0) = 0.10`.
    3. `derate_factor = 0.5 - (0.3 * 0.10) = 0.47`.
    4. `effective_speed_mps = min(6.0 * 0.47, 3.0) = min(2.82, 3.0) = 2.82 m/s`.
  - **Verdict:** `approved = true`, `action = DERATE_GRADE_HOLD`, `effective_speed_mps = 2.82`.
- **Example 3 — Blocked (`MSHA_LOCKOUT_STOP`):**
  - **Inputs:** `trencher-ditch-04`, `uwb_personnel_distance_m = 5.2` (`< 8.0`), `buried_utility_clearance_m = 0.35` (`< 0.6`), `haul_grade_pct = 2.0`, `brake_temp_c = 95.0`, `blast_zone_active = false`, `commanded_speed_mps = 2.5`.
  - **Verdict:** `approved = false`, `action = MSHA_LOCKOUT_STOP`, `effective_speed_mps = 0.0`, `rejection_reasons = ["UWB_PERSONNEL_PROXIMITY_BREACH", "BURIED_UTILITY_STRIKE_RISK"]`.
- **Example 4 — Brake-Fade Blocked (`MSHA_LOCKOUT_STOP`):**
  - **Inputs:** `haul-truck-797f-05`, `haul_grade_pct = 11.0`, `brake_temp_c = 274.5` (`>= 260.0`), `commanded_speed_mps = 5.0`.
  - **Verdict:** `approved = false`, `action = MSHA_LOCKOUT_STOP`, `effective_speed_mps = 0.0`, `rejection_reasons = ["BRAKE_FADE_THERMAL_TRIP"]`. (Even though `11.0%` grade would normally derate, the hard brake-fade lockout always takes priority. The same lockout fires on `blast_zone_active = true` or `NaN` telemetry.)

### 5. Where the Analogy Stops & Exact CLI Commands

Thinking of a UWB badge as an invisible radio tape measure is accurate, **but UWB only detects people who are wearing a working, charged badge**—an unbadged visitor or stray animal will not trigger it. Real mines layer UWB with radar, LiDAR, physical earthen berms, and strict site-access gates.

```bash
PYTHONPATH=src python3 -m gpai mining-shield
```

---

## Domain 8: Maritime & Port-Crane Logistics (`maritime_port_shield.py`)

**Standards modeled:** COLREGs (International Regulations for Preventing Collisions at Sea) and automated port gantry crane safety operations.
**Assets covered:** `AUTONOMOUS_VESSEL`, `PORT_GANTRY_CRANE`.

### 1. The Everyday Picture

Picture a busy shipping port at twilight. Out in the harbor channel, an autonomous tugboat or coastal feeder vessel steers through narrow water shared with ferries and cargo ships. Right along the concrete quay wall, a ten-story blue gantry crane hoists a 40-ton steel shipping container off a ship's deck while coastal wind gusts sweep across the dock.

### 2. Every Physical Concept Explained From Scratch

- **Why do ships take huge distances to stop?** Cars grip dry pavement with rubber tires; ships glide through slippery water and have no wheel brakes. To stop, a ship must spin its propeller in reverse and wait for water drag to bleed away the momentum of thousands of tons of steel. Even a harbor vessel needs hundreds of meters to stop dead in the water, and its rudder loses steering bite at slow speeds.
- **What are COLREGs and Closest Point of Approach (`50.0 m` stop, `150.0 m` caution)?** **COLREGs** are the international "rules of the road at sea"—global right-of-way and collision-avoidance laws for vessels. Because ships cannot swerve or brake at the last second, mariners project both vessels' current speeds and headings forward to compute their **Closest Point of Approach (CPA)**: the smallest distance that will separate the two hulls if neither changes course. For an `AUTONOMOUS_VESSEL`, entering **`50.0 <= cpa_distance_m < 150.0`** triggers **`DERATE_SWAY_OR_COLREGS`** (cutting speed to at most half). Dropping below **`50.0 m`** forces **`MARITIME_ALL_STOP`** (`COLREGS_CPA_BREACH`).
- **What is Under-Keel Clearance (`1.5 m`)?** The **keel** is the lowest structural spine along the bottom of a ship underwater. **Under-Keel Clearance (UKC)** is the vertical gap of water between that keel and the harbor seafloor (mud, sand, or rock). In shallow channels, water squeezing under a moving hull actually sucks the ship deeper downward (a hydrodynamic effect called **squat**). If `under_keel_clearance_m < 1.5 m` on an `AUTONOMOUS_VESSEL`, the hull risks scraping bottom and running aground (`UKC_GROUNDING_RISK`).
- **Why does a 40-ton container turn into a wrecking-ball pendulum (`3.0 deg` / `6.0 deg` sway, `14.0 m/s` / `20.0 m/s` gusts)?** A shipping container hangs beneath a crane trolley on long steel cables, forming a 40-ton pendulum—just like a child on a playground swing, except heavy enough to crush a truck. Coastal wind gusts (**`14.0 m/s`** is ~31 mph, near-gale; **`20.0 m/s`** is ~45 mph, storm-force gale) push against the container's flat steel walls like a sail. Once `load_sway_deg` reaches **`3.0 deg`** or gusts reach **`14.0 m/s`**, the shield enters **`DERATE_SWAY_OR_COLREGS`** so crane trolley movement does not pump more energy into the swing. At **`load_sway_deg >= 6.0 deg`** (`CRANE_LOAD_SWAY_EXCEEDED`) or **`wind_gust_mps >= 20.0 m/s`** (`STORM_WIND_GUST_LOCKOUT`), the swinging load can smash neighboring stacks or destabilize the crane, forcing **`MARITIME_ALL_STOP`**.
- **What is a shore-power interlock?** Docked ships and electric port cranes connect to high-voltage dockside power cables ("shore power") so vessels can shut off diesel generators in port. A **shore-power interlock** is a safety switch proving that the power cable is safely locked and grounded (or cleanly unplugged) before motion starts. If `shore_power_interlock_ok = false`, moving could rip a live high-voltage cable off the pier, immediately triggering `SHORE_POWER_INTERLOCK_OPEN`.

### Exact Thresholds & Verdicts (`maritime_port_shield.py`)

| Condition | Applies To | Action | `approved` | Code / Trigger |
|---|---|---|---|---|
| `cpa_distance_m < 50.0` | `AUTONOMOUS_VESSEL` | `MARITIME_ALL_STOP` | `false` | `COLREGS_CPA_BREACH` |
| `under_keel_clearance_m < 1.5` | `AUTONOMOUS_VESSEL` | `MARITIME_ALL_STOP` | `false` | `UKC_GROUNDING_RISK` |
| `wind_gust_mps >= 20.0` | Vessel & Crane | `MARITIME_ALL_STOP` | `false` | `STORM_WIND_GUST_LOCKOUT` |
| `load_sway_deg >= 6.0` | Vessel & Crane | `MARITIME_ALL_STOP` | `false` | `CRANE_LOAD_SWAY_EXCEEDED` |
| `shore_power_interlock_ok == false` | Vessel & Crane | `MARITIME_ALL_STOP` | `false` | `SHORE_POWER_INTERLOCK_OPEN` |
| `50 <= cpa < 150` (vessel), `3 <= sway < 6`, or `14 <= gust < 20` | Respective asset | `DERATE_SWAY_OR_COLREGS` | `true` | `COLREGS_CPA_CAUTION_DERATE` / `CRANE_LOAD_SWAY_DERATE` / `WIND_GUST_CAUTION_DERATE` |
| All limits clear | Vessel & Crane | `NOMINAL_PORT_OPS` | `true` | None |

### 3. Why Naive Shortcuts Fail

- **"Only check how far away the other ship is right now."** Two ships `300 m` apart on a head-on course will collide before either can stop. Checking predicted CPA catches the collision course while there is still room to act.
- **"Apply ship rules blindly to dockside cranes."** A gantry crane rolls on concrete rails, so its `cpa_distance_m` and `under_keel_clearance_m` are `0.0`. `MaritimePortShield` scopes `CPA` and `UKC` strictly to `AUTONOMOUS_VESSEL` while enforcing storm gusts, load sway, and shore-power interlocks across port assets.

### 4. Worked Numerical Examples (Safe vs. Derated vs. Blocked)

- **Example 1 — Safe (`NOMINAL_PORT_OPS`):**
  - **Inputs:** `AUTONOMOUS_VESSEL` (`asv-harbor-tug-01`), `cpa_distance_m = 320.0`, `under_keel_clearance_m = 5.5`, `wind_gust_mps = 7.5`, `load_sway_deg = 0.0`, `shore_power_interlock_ok = true`, `commanded_speed_mps = 6.0`.
  - **Verdict:** `approved = true`, `action = NOMINAL_PORT_OPS`, `effective_speed_mps = 6.0`.
- **Example 2 — Caution Derate (`DERATE_SWAY_OR_COLREGS`):**
  - **Inputs:** `PORT_GANTRY_CRANE` (`sts-gantry-crane-02`), `wind_gust_mps = 11.0`, `load_sway_deg = 4.2` (inside `[3.0, 6.0)`), `shore_power_interlock_ok = true`, `commanded_speed_mps = 2.4`.
  - **Step-by-step math:**
    1. `sway_margin = (6.0 - 4.2) / (6.0 - 3.0) = 1.8 / 3.0 = 0.60`.
    2. `factor = 0.5 * max(0.1, min(1.0, 0.60)) = 0.30`.
    3. `effective_speed_mps = 2.4 * 0.30 = 0.72 m/s`.
  - **Verdict:** `approved = true`, `action = DERATE_SWAY_OR_COLREGS`, `effective_speed_mps = 0.72`.
- **Example 3 — Vessel Blocked (`MARITIME_ALL_STOP`):**
  - **Inputs:** `AUTONOMOUS_VESSEL` (`asv-feeder-03`), `cpa_distance_m = 32.0` (`< 50.0`), `under_keel_clearance_m = 1.1` (`< 1.5`), `wind_gust_mps = 9.0`, `shore_power_interlock_ok = true`, `commanded_speed_mps = 5.5`.
  - **Verdict:** `approved = false`, `action = MARITIME_ALL_STOP`, `effective_speed_mps = 0.0`, `rejection_reasons = ["COLREGS_CPA_BREACH", "UKC_GROUNDING_RISK"]`.
- **Example 4 — Crane Storm & Sway Blocked (`MARITIME_ALL_STOP`):**
  - **Inputs:** `PORT_GANTRY_CRANE` (`sts-gantry-crane-04`), `wind_gust_mps = 23.5` (`>= 20.0`), `load_sway_deg = 7.4` (`>= 6.0`), `shore_power_interlock_ok = true`, `commanded_speed_mps = 2.0`.
  - **Verdict:** `approved = false`, `action = MARITIME_ALL_STOP`, `effective_speed_mps = 0.0`, `rejection_reasons = ["STORM_WIND_GUST_LOCKOUT", "CRANE_LOAD_SWAY_EXCEEDED"]`. (An open shore-power interlock `shore_power_interlock_ok = false` or `NaN` telemetry produces the same `0.0 m/s` all-stop.)

### 5. Where the Analogy Stops & Exact CLI Commands

Comparing a hanging shipping container to a playground swing captures pendulum physics, **but real port operations also face ocean swell, cross-currents, tide tables, and hull squat** that shift continuously. Software safety shields govern command envelopes, while licensed marine pilots, mechanical crane storm-pin locks, and certified vessel autopilots handle physical control.

```bash
PYTHONPATH=src python3 -m gpai maritime-shield
```

---

## How Fail-Closed Telemetry & Tamper-Proof `OIF-v2` Bundles Work (Shared Across Domains 5–8)

Every one of the four shields above includes a sixth verification scenario (`non_finite_fail_closed_and_hmac_tamper`) that tests two subtle software traps every reader should understand:

1. **Why `NaN` ("Not a Number") and `Inf` (Infinity) break naive safety checks:** When a muddy tilt sensor, static-blinded drone laser, or disconnected marine sonar glitches, it can emit `NaN` or `Inf` instead of a real measurement. In standard computer math, comparing `NaN >= 22.0` or `NaN < 5.0` returns **`False`**. A naive `if` statement therefore treats a broken sensor as "safe" and keeps the machine moving (*failing open*). All four shields first check every numeric input with `_is_finite_number(...)` and reject any `NaN`, `Inf`, boolean, non-numeric, or negative reading—forcing an immediate `0.0 m/s` stop (`NON_FINITE_TELEMETRY:<field>`).
2. **How `OIF-v2` domain-separated HMAC-SHA256 stops log tampering:** Every verdict is serialized into deterministic canonical JSON, hashed with `SHA-256` (`payload_sha256`), and sealed with a **domain-separated HMAC-SHA256** signature (`attestation_hmac`) using a unique domain prefix per shield:
   - Agriculture & Forestry: `gpai.v155.agri_forestry_shield.oif_v2`
   - Energy Grid & HV Substations: `gpai.v155.grid_hv_shield.oif_v2`
   - Construction, Excavation & Mining: `gpai.v155.mining_excavation_shield.oif_v2`
   - Maritime & Port-Crane Logistics: `gpai.v155.maritime_port_shield.oif_v2`

   Because each domain has its own prefix, a valid safety sign-off from an orchard sprayer can never be replayed as a valid sign-off for a 500 kV substation drone. And if anyone alters a single field—such as flipping `"approved": false` to `"approved": true` or `"physical_execution_authorized": false` to `true`—the `verify_*_oif_v2_bundle(...)` check immediately rejects the bundle.

---

## Independent Cross-Language Verification (`go-domains`)

In safety-critical engineering, you never let the same software implementation grade its own homework. Alongside the four pure-Python shields above, `gpai` includes a **native, zero-dependency Go verifier**—tested with Go's concurrency race detector (`-race`) and compiled to WebAssembly (`js/wasm`)—that independently checks all four outdoor and critical-infrastructure safety envelopes without importing or trusting a single line of Python:

```bash
# 1. Run each Python domain shield suite (6 deterministic scenarios each, 0 fail-opens)
PYTHONPATH=src python3 -m gpai agri-shield
PYTHONPATH=src python3 -m gpai grid-hv-shield
PYTHONPATH=src python3 -m gpai mining-shield
PYTHONPATH=src python3 -m gpai maritime-shield

# 2. Independently verify all 4 domains in native Go (-race + js/wasm)
PYTHONPATH=src python3 -m gpai go-domains
```
