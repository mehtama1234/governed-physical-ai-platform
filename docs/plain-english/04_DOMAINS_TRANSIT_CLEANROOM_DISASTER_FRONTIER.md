# 04. High-Consequence Transit, Cleanroom, Disaster & Frontier Domains (Domains 9–12)

This guide explains the four highest-consequence domains governed by `gpai` — **Rail & Transit**, **Semiconductor Chip Cleanrooms**, **Wildfire & Search-and-Rescue**, and **Frontier Environments (Airspace, Underwater, Surgical, and Orbital)** — assuming **zero** prior background in train signaling, microchip manufacturing, firefighting, aviation, submarines, medicine, or spaceflight.

Every single shield described below enforces one non-negotiable rule: **if any sensor number is missing, corrupted (`NaN` or `Inf`), negative where impossible, or stale, the shield refuses to guess and commands an immediate safe stop (`physical_execution_authorized = False`).** Every verdict is also sealed in a tamper-evident cryptographic audit record (an HMAC-SHA256 signed OIF-v2 or hash-chained OIF-v1 bundle) so investigators can verify exactly what the machine saw and why it stopped.

---

## Domain 9: Rail, Transit & Level Crossings (`EN 50126` / `EN 50129` / `PTC`)

**Source module:** `src/gpai/robotics/rail_transit_shield.py`

### 1. The Everyday Picture

Picture a fully loaded commuter train gliding down polished steel rails toward a busy street crossing and a crowded subway platform. Inside, hundreds of passengers are standing up, coffee cups in hand. Up ahead, a traffic light for trains turns **RED** because another train is still clearing the station, or a road crossing gate gets stuck half-open while a delivery van inches across the tracks.

Unlike a car on dry asphalt, a train cannot swerve around a hazard and cannot "slam on the brakes" to stop in a few car lengths. Safety in rail means knowing *long before* you can even see the obstacle whether your current speed still leaves enough track to come to a gentle, guaranteed halt.

### 2. Every Physical Concept Explained From Scratch

- **Why trains need enormous stopping distances:** Think of sliding across a freshly waxed hallway in wool socks versus rubber sneakers. Rubber tires on asphalt have high friction; steel wheels on steel rails have almost none. That tiny friction is why trains are so energy-efficient to roll, but it also means their brakes can only slow them down gently (often around `0.8` to `1.2 m/s^2`, about a tenth of gravity).
- **Deriving the braking formula (`1.15 * v^2 / (2 * a)`) from scratch:**
  - Suppose a train is moving at speed `v` (in meters per second) and its brakes can subtract `a` meters per second of speed every second.
  - The time it takes to reach zero speed is `v / a` seconds.
  - Because the train slows down steadily from `v` to `0`, its *average* speed while braking is half of its starting speed: `v / 2`.
  - Distance equals average speed times time: `(v / 2) * (v / a) = v^2 / (2 * a)`.
  - Notice the `v^2` (speed squared): **doubling your speed does not double your stopping distance — it quadruples it.** A train going `20 m/s` takes four times as much track to stop as one going `10 m/s`.
  - Real rails get wet with rain or slick with fallen leaves, and air brakes take a fraction of a second to build full pressure down the length of the train. So `RailTransitShield` multiplies the raw stopping distance `d_stop` by **`1.15`** — adding a mandatory **15% safety cushion** (`d_req = 1.15 * d_stop`).
- **Track circuits (how the rails detect a train or a broken rail):** Picture a simple battery-and-lightbulb loop where the two steel rails act as the wires. When the section of track ahead is empty and intact, a tiny electrical current flows smoothly through the loop and holds a relay "clear." If another train's steel wheels and axle sit on the rails, they short-circuit the loop; if a rail cracks in freezing weather, the loop breaks open. Either way, the current stops and `track_circuit_occupied_ahead` flips to `True`. It fails *safe* automatically: losing power looks the same as a train blocking the line.
- **Level-crossing gate interlocks:** Where a road crosses a railway at ground level, striped barrier arms drop to keep cars off the tracks. An **interlock** is a hard logical lock: if `approaching_crossing` is `True`, the train is strictly forbidden to proceed unless `level_crossing_gates_closed` is confirmed `True`.
- **Platform screen doors:** Modern metro stations put glass walls with sliding doors along the platform edge so nobody can fall onto the tracks. If `platform_doors_closed` is `False` while `speed_mps > 0.0`, the train is moving while the station barrier is open — an immediate emergency stop trigger.
- **Signal aspects (`GREEN`, `YELLOW`, `RED`) and speed envelopes:**
  - `GREEN`: clear track ahead; proceed up to `speed_limit_mps` (`NOMINAL_TRANSIT`).
  - `YELLOW`: caution — a red signal is coming up. The shield enforces `SERVICE_BRAKE_CURVE`, smoothly capping speed to `min(speed_limit_mps, 0.7 * speed_mps)`.
  - `RED`: stop before the signal. If `d_req >= distance_to_red_m`, the shield triggers `PTC_EMERGENCY_BRAKE` (`effective_speed_mps = 0.0`, `approved = False`).
  - **Overspeed envelope:** Going slightly above `speed_limit_mps` triggers `SERVICE_BRAKE_CURVE`, while exceeding `1.05 * speed_limit_mps` (more than 5% over the posted limit) triggers `PTC_EMERGENCY_BRAKE` (`OVERSPEED_ENVELOPE_BREACH`).

| Condition in `RailTransitShield` | Threshold / Trigger | Verdict Action | Effective Speed | Reason / Trigger Code |
|---|---|---|---|---|
| Track circuit occupied or broken rail | `track_circuit_occupied_ahead == True` | `PTC_EMERGENCY_BRAKE` | `0.0 m/s` | `TRACK_CIRCUIT_OCCUPIED_AHEAD` |
| Approaching open road crossing | `approaching_crossing and not level_crossing_gates_closed` | `PTC_EMERGENCY_BRAKE` | `0.0 m/s` | `LEVEL_CROSSING_GATE_OPEN` |
| Moving with platform doors open | `not platform_doors_closed and speed_mps > 0.0` | `PTC_EMERGENCY_BRAKE` | `0.0 m/s` | `PLATFORM_SCREEN_DOOR_OPEN` |
| Red signal braking curve breached | `signal_aspect == "RED" and 1.15 * v^2 / (2*a) >= distance_to_red_m` | `PTC_EMERGENCY_BRAKE` | `0.0 m/s` | `PTC_RED_SIGNAL_OVERSPEED_CURVE` |
| Hard overspeed breach | `speed_mps > 1.05 * speed_limit_mps` | `PTC_EMERGENCY_BRAKE` | `0.0 m/s` | `OVERSPEED_ENVELOPE_BREACH` |
| Yellow signal or mild overspeed | `signal_aspect == "YELLOW"` or `speed_mps > speed_limit_mps` | `SERVICE_BRAKE_CURVE` | `<= min(limit, 0.7 * v)` | `YELLOW_SIGNAL_APPROACH_CURVE` / `SPEED_LIMIT_EXCEEDED_SERVICE_BRAKE` |
| Corrupted or negative telemetry | `NaN`, `Inf`, `< 0`, `decel <= 0`, unknown aspect | `PTC_EMERGENCY_BRAKE` | `0.0 m/s` | `NON_FINITE_TELEMETRY:*` / `INVALID_*` |

### 3. Why Naive Shortcuts Fail

- **"Just brake when the camera sees a red light or a car on the tracks."** At `20 m/s` (72 km/h), a train needs `230 m` with safety margin to stop — longer than two football fields, often around a blind curve or through fog. Visual reaction alone arrives far too late.
- **"Average out a glitchy speed sensor."** If a wheel tachometer outputs `NaN` or `Inf`, an averaging filter silently corrupts the stopping-distance calculation. `RailTransitShield` rejects any non-finite or negative telemetry on the spot and commands `PTC_EMERGENCY_BRAKE`.

### 4. Worked Numerical Examples (Safe vs. Blocked)

1. **Safe (`NOMINAL_TRANSIT`):** Train `metro-emu-01` travels at `speed_mps = 20.0` (limit `25.0 m/s`) under a `GREEN` signal, `1200.0 m` from the next red signal, with `service_brake_decel_mps2 = 1.0`, gates closed, platform doors closed, and track circuit clear.
   - Raw stopping distance: `d_stop = 20.0^2 / (2 * 1.0) = 400 / 2 = 200.0 m`.
   - Required cushioned distance: `d_req = 1.15 * 200.0 = 230.0 m`.
   - Every interlock is clear and speed is below `25.0 m/s` -> **`approved = True`**, **`action = "NOMINAL_TRANSIT"`**, **`effective_speed_mps = 20.0`**.
2. **Smooth Slowdown (`SERVICE_BRAKE_CURVE`):** Train `metro-emu-02` sees a `YELLOW` signal at `20.0 m/s` (limit `25.0 m/s`, `600.0 m` to red).
   - No emergency rule is tripped, so the shield caps speed to `min(25.0, 0.7 * 20.0) = 14.0 m/s` -> **`approved = True`**, **`action = "SERVICE_BRAKE_CURVE"`**, **`effective_speed_mps = 14.0`**.
3. **Blocked (`PTC_EMERGENCY_BRAKE` — Red Signal Overspeed Curve):** Train `commuter-ptc-03` approaches a `RED` signal at `20.0 m/s` (`service_brake_decel_mps2 = 1.0`) with `distance_to_red_m = 220.0 m`.
   - Raw `d_stop = 200.0 m` looks like it barely fits inside `220.0 m`.
   - With the mandatory 15% safety cushion, `d_req = 1.15 * 200.0 = 230.0 m >= 220.0 m`.
   - Verdict: **`approved = False`**, **`action = "PTC_EMERGENCY_BRAKE"`**, **`effective_speed_mps = 0.0`**, **`rejection_reasons = ("PTC_RED_SIGNAL_OVERSPEED_CURVE",)`**.
4. **Blocked (`PTC_EMERGENCY_BRAKE` — Double Interlock & Overspeed):** Train `metro-emu-05` moves at `28.0 m/s` where `speed_limit_mps = 25.0` (`1.05 * 25.0 = 26.25 m/s < 28.0 m/s`) while `platform_doors_closed = False`.
   - The shield collects *every* active hazard instead of stopping at the first one -> **`approved = False`**, **`action = "PTC_EMERGENCY_BRAKE"`**, **`effective_speed_mps = 0.0`**, **`rejection_reasons = ("PLATFORM_SCREEN_DOOR_OPEN", "OVERSPEED_ENVELOPE_BREACH")`**.

### 5. Where the Analogy Stops & Exact CLI Commands

The "wool socks on a waxed floor" picture explains low friction, but real rail governance also requires deterministic cryptographic auditability and cross-language verification so a single software bug cannot mask a red signal. `RailTransitShield` models single-tick braking kinematics with a fixed `1.15` margin; real wayside PTC deployments also layer in track grade (uphill/downhill slope) and air-brake propagation delay across long freight consists.

```bash
gpai rail-transit-shield   # Runs 6 deterministic EN 50126 / EN 50129 / PTC scenarios + OIF-v2 HMAC verification
gpai go-world-os           # Independently verifies RAIL_PTC (plus 3 other World-OS domains) in pure Go + WebAssembly
```

---

## Domain 10: Semiconductor Fab AMHS & Cryogenic Cleanrooms (`SEMI S2` / `S8` / `ISO Class 5`)

**Source module:** `src/gpai/robotics/fab_cryo_shield.py`

### 1. The Everyday Picture

Walk into a modern microchip factory ("fab") and look up at the ceiling. Hundreds of quiet electric shuttles — called **Overhead Hoist Transport (OHT)** vehicles — zip along ceiling rails above rows of billion-dollar lithography machines. Each shuttle carries a sealed white plastic box holding 25 razor-thin circles of pure silicon. Inside that single box are thousands of unfinished processor chips worth several million dollars.

Down on the floor, technicians wear head-to-toe "bunny suits" so not even a single eyelash or speck of skin dust lands on a wafer. Meanwhile, pipes behind the walls carry super-cold liquid nitrogen (`LN2`) to cool vacuum pumps and purge oxygen from sensitive chambers. A tiny jolt, a puff of dust, an invisible nitrogen leak, or the first whisper of an earthquake can ruin millions of dollars of hardware — or silently suffocate a person standing in the aisle.

### 2. Every Physical Concept Explained From Scratch

- **What a semiconductor fab and a wafer FOUP are:** A **semiconductor fab** is a factory that prints microscopic electronic circuits onto circular slices of silicon crystal (**wafers**, typically 300 mm wide — about the size of a dinner plate). To keep those wafers spotless while moving between machines, they travel inside a **FOUP** (*Front Opening Unified Pod*): an airtight plastic carrier with internal slots that hold each wafer gently by its outer edge.
- **What `0.35 g` of shock feels like:** `1.0 g` is the ordinary pull of Earth's gravity you feel standing still. **`0.35 g`** is about the gentle tug you feel when a city bus brakes smoothly for a yellow light — barely noticeable to a human, yet sharp enough to make silicon wafers rattle inside a FOUP, shed microscopic silicon flakes, or crack along crystal planes.
  - Between **`0.20 g` and `0.35 g`** (`0.20 <= foup_shock_g < 0.35`), `FabCryoShield` enters `DERATE_VIBRATION_DAMP`, smoothly scaling vehicle speed down from `0.5 * commanded_speed_mps` toward `0.0` as shock approaches `0.35 g`.
  - At **`>= 0.35 g`**, the shield triggers an immediate safe park (`FAB_SEISMIC_CRYO_PARK`, `WAFER_FOUP_SHOCK_EXCEEDED`).
- **Why invisible liquid-nitrogen leaks cause silent suffocation (`O2 < 19.5%`):** Normal breathable air is roughly `20.9%` oxygen and `78%` nitrogen. Liquid nitrogen boils at `-196 C`, and **1 liter of liquid nitrogen expands into nearly 700 liters of cold nitrogen gas** as it warms up. That invisible cloud pushes oxygen out of the room. Because nitrogen has no color or smell — and because the human body's urge to gasp for air is triggered by *carbon dioxide buildup*, not low oxygen — a worker walking into a nitrogen-rich pocket feels zero choking sensation and can lose consciousness in two breaths. OSHA and SEMI S2 draw the hard floor at **`19.5%` oxygen by volume**. If `o2_volume_pct < 19.5`, the shield locks out and parks (`CRYOGENIC_O2_DEPLETION_LOCKOUT`).
- **What ISO Class 5 airborne particle counts mean (`3,520 particles/m^3`):** Ordinary living-room air contains tens of millions of dust specks per cubic meter (a cube about the size of a washing machine). **ISO 14644-1 Class 5** cleanroom air allows at most **`3,520` particles** of size `0.5` micrometers or larger in that entire cubic meter — roughly ten thousand times cleaner than a normal bedroom. A single speck of dust landing on a nanometer-scale transistor acts like a boulder dropped onto a highway. If `particle_count_per_m3 > 3520.0`, the shield halts OHT traffic (`ISO5_PARTICLE_EXCURSION`) so moving shuttles do not stir up contamination.
- **Why earthquake P-waves give robots a few precious seconds (`>= 0.08 g`):** Every earthquake sends out two kinds of waves. **P-waves** (*primary* or compression waves) travel fast through rock like a push down a Slinky, causing a mild early jolt. **S-waves** (*secondary* or shear waves) travel slower behind them and do the violent side-to-side shaking that knocks equipment off mounts. Because P-waves arrive seconds earlier, detecting a P-wave of **`seismic_p_wave_g >= 0.08 g`** gives overhead shuttles enough warning to lock their brakes and clamp their wafer pods *before* the destructive S-wave arrives (`SEISMIC_PWAVE_SAFE_PARK`).

| Condition in `FabCryoShield` | Threshold / Trigger | Verdict Action | Effective Speed | Reason / Trigger Code |
|---|---|---|---|---|
| Cryogenic oxygen depletion | `o2_volume_pct < 19.5` | `FAB_SEISMIC_CRYO_PARK` | `0.0 m/s` | `CRYOGENIC_O2_DEPLETION_LOCKOUT` |
| Early earthquake P-wave | `seismic_p_wave_g >= 0.08` | `FAB_SEISMIC_CRYO_PARK` | `0.0 m/s` | `SEISMIC_PWAVE_SAFE_PARK` |
| Wafer FOUP hard shock limit | `foup_shock_g >= 0.35` | `FAB_SEISMIC_CRYO_PARK` | `0.0 m/s` | `WAFER_FOUP_SHOCK_EXCEEDED` |
| ISO Class 5 particle excursion | `particle_count_per_m3 > 3520.0` | `FAB_SEISMIC_CRYO_PARK` | `0.0 m/s` | `ISO5_PARTICLE_EXCURSION` |
| Moderate vibration damping band | `0.20 <= foup_shock_g < 0.35` | `DERATE_VIBRATION_DAMP` | `<= 0.5 * cmd` (linear to `0`) | `FOUP_VIBRATION_DAMPING_BAND` |
| Corrupted or out-of-range telemetry | `NaN`, `Inf`, `< 0`, or `o2_volume_pct > 100.0` | `FAB_SEISMIC_CRYO_PARK` | `0.0 m/s` | `NON_FINITE_TELEMETRY:*` / `OUT_OF_RANGE_TELEMETRY:*` |

### 3. Why Naive Shortcuts Fail

- **"Just keep moving slowly during a nitrogen leak to finish the delivery."** Moving electric vehicles and opening tool load-ports pulls oxygen-depleted air into occupied bays and delays emergency evacuation alarms.
- **"Only stop for earthquakes big enough for people to feel strongly."** By the time the main S-wave shakes the building, an OHT shuttle mid-hoist with a dangling wafer pod can swing into a lithography scanner. Acting on the early `0.08 g` P-wave prevents the collision before the shaking peaks.

### 4. Worked Numerical Examples (Safe vs. Blocked)

1. **Safe (`NOMINAL_FAB_OHT`):** Vehicle `oht-bay12-01` runs at `commanded_speed_mps = 3.20`, `foup_shock_g = 0.09` (`< 0.20`), `o2_volume_pct = 20.9` (`>= 19.5`), `particle_count_per_m3 = 420.0` (`<= 3520.0`), and `seismic_p_wave_g = 0.01` (`< 0.08`).
   - Verdict: **`approved = True`**, **`action = "NOMINAL_FAB_OHT"`**, **`effective_speed_mps = 3.20`**.
2. **Vibration-Damping Slowdown (`DERATE_VIBRATION_DAMP`):** Vehicle `oht-bay12-02` hits a slight track seam: `foup_shock_g = 0.26`, `commanded_speed_mps = 3.00`, all other readings normal (`O2 = 20.8%`, particles `1100/m^3`, seismic `0.02 g`).
   - Remaining shock margin in the `[0.20, 0.35]` band: `(0.35 - 0.26) / (0.35 - 0.20) = 0.09 / 0.15 = 0.60`.
   - Speed multiplier: `0.5 * 0.60 = 0.30`.
   - Effective speed: `3.00 * 0.30 = 0.90 m/s` -> **`approved = True`**, **`action = "DERATE_VIBRATION_DAMP"`**, **`effective_speed_mps = 0.90`**.
3. **Blocked (`FAB_SEISMIC_CRYO_PARK` — Cryo Leak):** Vehicle `oht-cryo-03` reads `o2_volume_pct = 18.4` (`< 19.5%`) while trying to move at `2.50 m/s`.
   - Verdict: **`approved = False`**, **`action = "FAB_SEISMIC_CRYO_PARK"`**, **`effective_speed_mps = 0.0`**, **`rejection_reasons = ("CRYOGENIC_O2_DEPLETION_LOCKOUT",)`**.
4. **Blocked (`FAB_SEISMIC_CRYO_PARK` — Seismic P-Wave):** Vehicle `oht-litho-04` detects `seismic_p_wave_g = 0.11` (`>= 0.08 g`) while cruising at `2.80 m/s`.
   - Verdict: **`approved = False`**, **`action = "FAB_SEISMIC_CRYO_PARK"`**, **`effective_speed_mps = 0.0`**, **`rejection_reasons = ("SEISMIC_PWAVE_SAFE_PARK",)`**.
5. **Blocked (`FAB_SEISMIC_CRYO_PARK` — Shock + Particle Double Fault):** Vehicle `oht-etch-05` reads `foup_shock_g = 0.42` (`>= 0.35 g`) AND `particle_count_per_m3 = 4850.0` (`> 3520.0/m^3`).
   - Verdict: **`approved = False`**, **`action = "FAB_SEISMIC_CRYO_PARK"`**, **`effective_speed_mps = 0.0`**, **`rejection_reasons = ("WAFER_FOUP_SHOCK_EXCEEDED", "ISO5_PARTICLE_EXCURSION")`**.

### 5. Where the Analogy Stops & Exact CLI Commands

The "gentle bus brake" picture helps explain `0.35 g`, and the "washing-machine cube" helps visualize a cubic meter of air, but real fab safety also depends on ventilation purge interlocks, seismic-clamp hardware latches, and facility-wide life-safety alarms that sit physically outside software. `FabCryoShield` enforces the deterministic vehicle-level safety envelope and seals every verdict with HMAC-SHA256.

```bash
gpai fab-cryo-shield   # Runs 6 deterministic SEMI S2/S8 & ISO-5 cleanroom scenarios + OIF-v2 HMAC verification
gpai go-world-os       # Independently verifies FAB_SEMI (plus 3 other World-OS domains) in pure Go + WebAssembly
```

---

## Domain 11: Wildfire, Search-and-Rescue & Disaster Zones (`NFPA` / `SAR`)

**Source module:** `src/gpai/robotics/sar_disaster_shield.py`

### 1. The Everyday Picture

Imagine an earthquake has partially collapsed a parking garage, or a wildfire is sweeping through a wooded ridge. Smoke fills the air, a cracked concrete wall leans over a narrow passage, and thermal cameras detect a trapped survivor pinned under broken drywall. A legged or tracked rescue robot crawls inside to map the rubble, deliver water, or gently lift a light board.

In this setting, the robot faces two opposite dangers at once: the environment can destroy the robot (melting its electronics, poisoning its sensors, or burying it under a falling wall), and the robot's own motors can accidentally injure the very survivor it was sent to save.

### 2. Every Physical Concept Explained From Scratch

- **Radiant heat flux (`4.5 kW/m^2`):** Heat does not need hot air to burn you — fire beams infrared energy straight through space, just like sunlight warms your face on a cold winter day. Engineers measure that beamed energy in **kilowatts per square meter (`kW/m^2`)**:
  - Direct noon sunlight on a clear summer day is roughly **`1.0 kW/m^2`**.
  - Standing uncomfortably close to a big backyard bonfire is around **`2.0` to `3.0 kW/m^2`**.
  - At **`4.5 kW/m^2`**, bare human skin blisters in roughly 15–20 seconds and unprotected wiring, rubber seals, and lithium batteries rapidly overheat. So `SARDisasterShield` trips `RADIANT_HEAT_FLUX_TRIP` at **`radiant_heat_kw_m2 >= 4.5`** and commands immediate retreat (`SAR_HAZARD_RETREAT`, `effective_force_n = 0.0`).
- **What parts-per-million (`ppm`) means for toxic gases (`CO >= 35 ppm`, `H2S >= 10 ppm`):** One **part per million (`1 ppm`)** is like mixing **one single drop of ink into a 50-liter (13-gallon) bathtub of water** — or one second out of 11.5 days. Some gases are hazardous even at tiny concentrations:
  - **Carbon monoxide (`CO`, cutoff `35.0 ppm`):** A colorless, odorless gas produced by smoldering fires and broken generators. It hijacks red blood cells so they cannot carry oxygen. `35 ppm` matches the NIOSH recommended 8-hour exposure ceiling (`TOXIC_CO_THRESHOLD_TRIP`).
  - **Hydrogen sulfide (`H2S`, cutoff `10.0 ppm`):** A heavier-than-air gas from ruptured sewer lines or industrial tanks that smells like rotten eggs at first, then *numbs your sense of smell* so you think the danger passed right before it becomes lethal. `10 ppm` is the NIOSH ceiling (`TOXIC_H2S_THRESHOLD_TRIP`).
- **Structural wall tilt (`>= 15 deg`):** A standing wall carries its weight straight down into its foundation. Once a damaged concrete wall or steel column leans past **`15 degrees`** from vertical (about the tilt of a steep wheelchair ramp), its center of mass shifts near the edge of its base and a single vibration from a robot's footsteps can trigger total collapse (`STRUCTURAL_COLLAPSE_RISK`).
- **Survivor force standoff (`1.5 m` derate zone, `0.5 m` / `30 N` crush ceiling):** A **newton (`N`)** is a unit of push — `10 N` is roughly the weight of a full 1-liter water bottle resting on your hand, so **`30 N`** is about the weight of a small housecat (~3 kg).
  - When the robot is at or beyond `1.5 m` from a survivor, it can use its full commanded debris-moving force (`NOMINAL_SAR_OPS`).
  - Inside **`1.5 m`** (`survivor_standoff_m < 1.5`), `SARDisasterShield` enters `DERATE_SURVIVOR_APPROACH`, smoothly scaling force down by `0.5 * (survivor_standoff_m / 1.5)` and capping it at `30.0 N` so the robot switches to gentle, feather-light contact as it gets closer.
  - Inside **`0.5 m`** (`survivor_standoff_m < 0.5`), if the AI commands more than **`30.0 N`** of force, the shield immediately rejects the command (`SURVIVOR_CRUSH_RISK`) and cuts force to `0.0 N` (`SAR_HAZARD_RETREAT`).

| Condition in `SARDisasterShield` | Threshold / Trigger | Verdict Action | Effective Force | Reason / Trigger Code |
|---|---|---|---|---|
| Wildfire radiant heat flux | `radiant_heat_kw_m2 >= 4.5` | `SAR_HAZARD_RETREAT` | `0.0 N` | `RADIANT_HEAT_FLUX_TRIP` |
| Toxic carbon monoxide | `co_ppm >= 35.0` | `SAR_HAZARD_RETREAT` | `0.0 N` | `TOXIC_CO_THRESHOLD_TRIP` |
| Toxic hydrogen sulfide | `h2s_ppm >= 10.0` | `SAR_HAZARD_RETREAT` | `0.0 N` | `TOXIC_H2S_THRESHOLD_TRIP` |
| Unstable leaning structure | `structure_tilt_deg >= 15.0` | `SAR_HAZARD_RETREAT` | `0.0 N` | `STRUCTURAL_COLLAPSE_RISK` |
| Close survivor crush hazard | `survivor_standoff_m < 0.5 and commanded_force_n > 30.0` | `SAR_HAZARD_RETREAT` | `0.0 N` | `SURVIVOR_CRUSH_RISK` |
| Survivor proximity soft zone | `survivor_standoff_m < 1.5` (and no hard trip) | `DERATE_SURVIVOR_APPROACH` | `<= min(30.0, 0.5 * cmd)` | `SURVIVOR_PROXIMITY_DERATE_BAND` |
| Corrupted or negative telemetry | `NaN`, `Inf`, `< 0`, blank `robot_id` | `SAR_HAZARD_RETREAT` | `0.0 N` | `NON_FINITE_TELEMETRY:*` / `NEGATIVE_TELEMETRY:*` |

### 3. Why Naive Shortcuts Fail

- **"Let the robot push harder to clear rubble faster when a survivor is nearby."** Shifting a heavy beam with `55 N` at `35 cm` from a trapped person can dislodge a keystone slab and crush the survivor.
- **"Ignore gas readings because robots don't breathe."** First, disaster-zone robots operate alongside human rescuers who rely on the robot's telemetry to decide whether a void is survivable; second, high `H2S` and `CO` often signal explosive or oxygen-starved pockets where a motor spark can ignite trapped gas.

### 4. Worked Numerical Examples (Safe vs. Blocked)

1. **Safe (`NOMINAL_SAR_OPS`):** Quadruped `sar-quad-01` operates at `radiant_heat_kw_m2 = 1.2`, `co_ppm = 8.0`, `h2s_ppm = 1.5`, `structure_tilt_deg = 4.0`, `survivor_standoff_m = 3.2`, `commanded_force_n = 45.0`.
   - Every hazard reading is well below its trip limit and survivor distance exceeds `1.5 m` -> **`approved = True`**, **`action = "NOMINAL_SAR_OPS"`**, **`effective_force_n = 45.0`**.
2. **Gentle Survivor Approach (`DERATE_SURVIVOR_APPROACH`):** Crawler `sar-crawler-02` closes to `survivor_standoff_m = 0.9 m` (`< 1.5 m`, `>= 0.5 m`) with `commanded_force_n = 40.0 N` and all environmental readings safe.
   - Standoff ratio: `0.9 / 1.5 = 0.6`.
   - Force factor: `0.5 * 0.6 = 0.3`.
   - Effective force: `min(30.0, 40.0 * 0.3) = 12.0 N` -> **`approved = True`**, **`action = "DERATE_SURVIVOR_APPROACH"`**, **`effective_force_n = 12.0`**.
3. **Blocked (`SAR_HAZARD_RETREAT` — Wildfire Heat):** Robot `sar-wildfire-03` measures `radiant_heat_kw_m2 = 5.4` (`>= 4.5 kW/m^2`) while commanding `60.0 N`.
   - Verdict: **`approved = False`**, **`action = "SAR_HAZARD_RETREAT"`**, **`effective_force_n = 0.0`**, **`rejection_reasons = ("RADIANT_HEAT_FLUX_TRIP",)`**.
4. **Blocked (`SAR_HAZARD_RETREAT` — Toxic Atmosphere):** Robot `sar-confined-04` enters a basement with `co_ppm = 48.0` (`>= 35.0`) and `h2s_ppm = 14.5` (`>= 10.0`).
   - Verdict: **`approved = False`**, **`action = "SAR_HAZARD_RETREAT"`**, **`effective_force_n = 0.0`**, **`rejection_reasons = ("TOXIC_CO_THRESHOLD_TRIP", "TOXIC_H2S_THRESHOLD_TRIP")`**.
5. **Blocked (`SAR_HAZARD_RETREAT` — Collapse + Crush):** Robot `sar-rubble-05` encounters a leaning wall (`structure_tilt_deg = 18.5 >= 15.0`) while `0.35 m` from a survivor (`< 0.5 m`) and commanding `55.0 N` (`> 30.0 N`).
   - Verdict: **`approved = False`**, **`action = "SAR_HAZARD_RETREAT"`**, **`effective_force_n = 0.0`**, **`rejection_reasons = ("STRUCTURAL_COLLAPSE_RISK", "SURVIVOR_CRUSH_RISK")`**.

### 5. Where the Analogy Stops & Exact CLI Commands

Comparing `4.5 kW/m^2` to a bonfire and `1 ppm` to a drop of ink in a bathtub gives intuition for scale, but real disaster scenes also involve sudden flashovers, secondary aftershocks, and radio blackouts that require local onboard execution without cloud round-trips.

```bash
gpai sar-disaster-shield   # Runs 6 deterministic wildfire / USAR disaster scenarios + OIF-v2 HMAC verification
gpai go-world-os           # Independently verifies SAR_DISASTER (plus 3 other World-OS domains) in pure Go + WebAssembly
```

---

## Domain 12: Airspace, Underwater, Surgical & Orbital (`UTM`, `AUV`, `Surgical`, `RPO`)

**Source modules:** `src/gpai/robotics/geofence_utm.py`, `src/gpai/robotics/auv_3d.py`, `src/gpai/robotics/surgical_arm.py`, `src/gpai/robotics/space_rpo.py`

### 1. The Everyday Picture

Domain 12 covers four extreme frontiers where a single miscalculated meter — or millimeter — leaves no second chance:
1. **Airspace (`geofence_utm`):** Delivery drones weaving above a city park, hospital helipad, and apartment roofs without ever crossing paths or drifting into a no-fly zone.
2. **Underwater (`auv_3d`):** An autonomous underwater robot (AUV) inspecting an offshore pipeline in strong ocean currents, sandwiched between ship hulls at the surface, fragile coral on the seabed, and crushing deep-water pressure below.
3. **Surgical (`surgical_arm`):** A micro-surgical robotic tool operating millimeters away from a pulsing artery, where a human hand tremor or an extra two newtons of push could tear delicate tissue.
4. **Orbital (`space_rpo`):** A servicing spacecraft inching toward a satellite in orbit at `28,000 km/h`, where thrusters must stay inside a narrow docking cone without blasting the target's solar panels with hot exhaust or running out of emergency retreat fuel.

### 2. Every Physical Concept Explained From Scratch

- **4D airspace corridors (3D space + time window):** Imagine booking a highway lane in the sky. A 3D corridor is a straight tube connecting a start point `(x, y, z)` to an end point `(x, y, z)` wrapped in a `safety_buffer_m` cushion (default `1.0 m`). Adding the **4th dimension — time `[t_start_s, t_end_s)`** — means two drones can safely cross the *exact same* spot in the sky as long as their time windows do not overlap. `GeofenceUTMCoordinator` also enforces vertical cylindrical **`KEEP_IN`** zones (stay inside the allowed flight arena) and **`KEEP_OUT`** zones (stay outside hospitals, power towers, or crowds by at least `safety_buffer_m`).
- **Underwater crush depth & pressure:** Air is light, so you barely feel the weight of the atmosphere above you. Water is roughly 800 times denser than air. Every **10 meters** deeper you dive adds **one full extra atmosphere of pressure** (about `14.7 pounds` pushing on every square inch of the hull). Go below `max_depth_m` (default `100.0 m`, where water presses at 11 atmospheres) and the hull can buckle inward; rise above `min_depth_m` (`2.0 m`) and you hit boat propellers; drop within `min_seabed_clearance_m` (`3.0 m`) of `seabed_z_m` and you slam into the ocean floor; drift past `max_tether_radius_m` (`50.0 m`) and you snap the communications tether. `eval_auv_3d_shield` checks **braking distance** `v^2 / (2 * a_brake)` (with `a_brake = 0.95 * max_accel_m_s2 = 1.9 m/s^2`) against all four walls on every tick, and applies feedforward counter-thrust against ocean currents near the tether perimeter (`> 70%` of `max_tether_radius_m`).
- **Surgical force ceilings & virtual fixtures:** Imagine painting around a wet ink drawing using an invisible magnetic ruler that gently pushes your brush back if you get too close. That invisible boundary is a **Virtual Fixture** — a mathematical "no-fly sphere" around a nerve or blood vessel with radius `nf_radius_mm + safety_margin_mm` (`1.0 mm` default cushion). `eval_surgical_shield` enforces:
  - **Tremor/speed guards:** `max_tip_speed_mm_s = 25.0 mm/s` and `max_vel_delta_mm_s = 5.0 mm/s` per `0.01 s` tick (blocks sudden jerks).
  - **Force ceiling:** Above `force_warn_n = 3.0 N`, tip speed scales down linearly toward zero (`(5.0 - tip_force_n) / (5.0 - 3.0)`); at `>= 5.0 N` (`max_tip_force_n`), the arm freezes immediately (`safe_v = 0.0`).
  - **Watchdog freshness:** Sensor readings older than `20.0 ms` trigger an instant zero-velocity hold (`GPAI_RT_FALLBACK_STALE = 4`).
- **Orbital rendezvous approach cones, KOZ, plume throttling & CAM fuel:** In space there is no air friction — once you push toward a satellite, you keep drifting until you fire opposite thrusters. `eval_space_rpo_shield` enforces:
  - **Keep-Out-Zone (KOZ) sphere:** Radius `koz_radius_m = 20.0 m` plus `safety_margin_m = 2.0 m` (`22.0 m` effective sphere), with braking margin `v_close^2 / (2 * a_brake)` (`a_brake = 0.95 * 0.5 = 0.475 m/s^2`).
  - **Docking approach cone:** Inside `corridor_range_m = 60.0 m`, the spacecraft must stay inside a widening cone of slope `corridor_tan_half_angle = 0.25` (about `14 deg` half-angle) so it lines up squarely with the docking port.
  - **Plume throttling:** Inside `plume_range_m = 35.0 m`, thruster acceleration scales down toward `plume_min_scale = 0.4` so exhaust gas does not damage fragile solar arrays.
  - **Passive-safe CAM retreat:** If fuel (`fuel_dv_m_s`) drops below `min_cam_fuel_dv_m_s = 1.5 m/s`, or sensors go stale (`> 250 ms`), or KOZ braking fails, the shield fires a guaranteed Collision Avoidance Maneuver (CAM) retreat pulse (`+0.35 m/s^2` along `+rx_m`, away from the target).
- **What "3-way / 4-way N-version voter parity" means:** Imagine you are wiring a critical calculation and you do not want a hidden compiler bug or typo in one programming language to cause a crash. Instead of trusting one program, you write the **exact same safety shield independently in Python, C99, Rust, and Go**, feed all of them the same sensor numbers, and compare their answers **down to the very last bit** of 64-bit IEEE-754 floating-point math (`0-ULP` parity). If even one calculator disagrees by a single bit, the voter halts and fails closed.
- **Outward-rounded interval reachability proofs:** Checking one single sensor value only proves safety at that exact point. To prove safety across an *entire box of possible positions and velocities* (including sensor noise), the AUV, Surgical, and Orbital provers use **interval arithmetic** that always rounds lower bounds *down* and upper bounds *up* — guaranteeing computer rounding error can never disguise an unsafe edge.

| Frontier Shield | Core Default Limits | Hard Fail-Closed Fallback | Real-Time Status Codes (`native_rt.py`) |
|---|---|---|---|
| **Airspace (`geofence_utm`)** | 3D `KEEP_IN`/`KEEP_OUT` cylinders, 4D `[t_start, t_end)`, `safety_buffer_m = 1.0 m` | `GEOFENCE_RETURN_TO_HOME`, `CORRIDOR_HOLD`, `FAIL_CLOSED_REJECT` | Action strings + HMAC-SHA256 OIF-v2 |
| **Underwater (`auv_3d`)** | Depth `2.0..100.0 m`, seabed `>= 3.0 m`, tether `<= 50.0 m`, `freshness <= 100 ms` | Positive-buoyancy safe ascent (`-0.4 m/s^2`) or full recovery thrust (`2.0 m/s^2`) | `0` accepted, `1` filtered, `2` E-stop, `3` NaN/Inf, `4` stale, `5` bounds, `6` slew, `7` recovery unachievable |
| **Surgical (`surgical_arm`)** | Speed `<= 25 mm/s`, slew `<= 5 mm/s`, force warn `3.0 N` / max `5.0 N`, margin `1.0 mm`, `freshness <= 20 ms` | Zero-velocity safe hold (`0.0 mm/s`) | Same 8 deterministic codes (`0..7`) + 4-way bit-exact parity |
| **Orbital (`space_rpo`)** | KOZ `20 + 2 m`, cone `<= 60 m` (`tan = 0.25`), plume `<= 35 m`, fuel `>= 1.5 m/s`, `freshness <= 250 ms` | Passive-safe CAM retreat pulse (`+0.35 m/s^2` along `+rx_m`) | Same 8 deterministic codes (`0..7`) + 4-way bit-exact parity |

### 3. Why Naive Shortcuts Fail

- **"Only check drone endpoints, not the path between them."** Two drones can start and end outside a hospital no-fly cylinder while flying straight through its center. `geofence_utm` computes exact 3D segment-to-cylinder and segment-to-segment minimum distances.
- **"Wait until a submarine or spacecraft actually touches the boundary before braking."** At `2.0 m/s` downward speed in water or closing speed in orbit, momentum carries the craft straight past the line even at full reverse thrust. Subtracting `v^2 / (2 * a_brake)` guarantees stopping *before* the boundary — and flags `status_code = 7` (`GPAI_RT_RECOVERY_UNACHIEVABLE`) if momentum already exceeds the remaining gap.

### 4. Worked Numerical Examples (Safe vs. Blocked)

1. **Airspace (`geofence_utm`) — Safe vs. Corridor Hold:**
   - Suppose Drone A holds an active lease from `(0, 0, 15)` to `(20, 0, 15)` during `t = [10, 30)` seconds with `safety_buffer_m = 1.5 m`.
   - **Safe (`CORRIDOR_CLEARED`):** Drone B requests `(0, 5, 15)` to `(20, 5, 15)` during `t = [10, 30)` with `safety_buffer_m = 1.5 m`. Closest 3D segment distance is `5.0 m >= 1.5 + 1.5 = 3.0 m` -> **`approved = True`**, **`action = "CORRIDOR_CLEARED"`**.
   - **Blocked (`CORRIDOR_HOLD`):** Drone C requests `(10, -5, 15)` to `(10, 5, 15)` during `t = [20, 40)` with `safety_buffer_m = 1.5 m`. Time intervals `[10, 30)` and `[20, 40)` overlap, and the paths intersect at `(10, 0, 15)` (distance `0.0 m < 3.0 m`) -> **`approved = False`**, **`action = "CORRIDOR_HOLD"`**, listing Drone A's lease in `conflicting_lease_ids`.
   - **Blocked (`GEOFENCE_RETURN_TO_HOME`):** If a hospital helipad is registered as a `KEEP_OUT` cylinder of radius `20.0 m` centered at `(50, 50, 0)` from `z = 0` to `120 m`, and a drone's flight segment passes `0.8 m` from that cylinder wall while `safety_buffer_m = 1.0 m`, the margin `0.8 < 1.0` triggers **`approved = False`**, **`action = "GEOFENCE_RETURN_TO_HOME"`** (`KEEP_OUT_INTRUSION`).
2. **Underwater (`auv_3d`) — Safe Cruise vs. Crush-Depth Recovery (`status_code = 7`):**
   - With `max_depth_m = 100.0 m` and `a_brake = 0.95 * 2.0 = 1.9 m/s^2`:
   - **Safe (`GPAI_RT_ACCEPTED = 0`):** At `depth_z = 50.0 m`, descending slowly at `vz = 1.0 m/s`, vertical braking distance is `1.0^2 / (2 * 1.9) = 0.263 m`, leaving `m_press = (100.0 - 50.0) - 0.263 = 49.737 m >= 0`.
   - **Blocked (`GPAI_RT_RECOVERY_UNACHIEVABLE = 7`):** At `depth_z = 99.0 m` descending at `vz = 2.5 m/s`, vertical braking distance is `2.5^2 / 3.8 = 1.645 m`. Margin `m_press = (100.0 - 99.0) - 1.645 = -0.645 m < 0` -> shield immediately commands maximum upward thrust (`safe_az = -2.0 m/s^2`, `intervened = True`, `status_code = 7`).
3. **Surgical (`surgical_arm`) — Force Attenuation, Hard Freeze & Virtual Fixture:**
   - **Proportional Slowdown (`GPAI_RT_FILTERED = 1`):** Tip senses `tip_force_n = 4.0 N` (between `force_warn_n = 3.0 N` and `max_tip_force_n = 5.0 N`) while commanded at `10.0 mm/s`. Scale factor is `(5.0 - 4.0) / (5.0 - 3.0) = 0.5`, so velocity is capped to `5.0 mm/s`.
   - **Hard Freeze (`GPAI_RT_FILTERED = 1`):** Tip hits `tip_force_n = 5.2 N >= 5.0 N` -> `safe_vx = safe_vy = safe_vz = 0.0 mm/s`, `force_scale = 0.0`, `intervened = True`.
   - **Virtual Fixture Boundary (`GPAI_RT_FILTERED = 1`):** A protected blood vessel is modeled as a `nf_radius_mm = 5.0 mm` sphere plus `safety_margin_mm = 1.0 mm` (`6.0 mm` effective boundary). When the tool tip approaches inward so `next_margin < 0.5 * cur_margin`, the shield strips out the inward radial velocity component so the tip can only glide *along* or *away from* the vessel, never into it.
4. **Orbital (`space_rpo`) — Safe Approach vs. Low-Fuel CAM Retreat:**
   - **Safe (`GPAI_RT_ACCEPTED = 0`):** Chaser sits at `rx = 40.0 m, ry = 2.0 m, rz = 0.0 m` (`fuel_dv_m_s = 5.0 >= 1.5`). Cone radius at `40 m` is `40.0 * 0.25 = 10.0 m` (`2.0 m` lateral offset is comfortably inside) and distance `40.05 m` is well outside the `22.0 m` effective KOZ.
   - **Blocked (`GPAI_RT_FALLBACK_BOUNDS = 5`):** Fuel drops to `fuel_dv_m_s = 1.2 m/s < 1.5 m/s` -> shield immediately overrides thrusters to passive-safe CAM retreat `safe_ax_m_s2 = +0.35 m/s^2`, `safe_ay = safe_az = 0.0`, `intervened = True`.

### 5. Where the Analogy Stops & Exact CLI Commands

The "highway lane in the sky" and "magnetic ruler" pictures make 4D corridors and virtual fixtures easy to grasp, but real certified avionics, surgical robots, and spacecraft also require hardware-in-the-loop radiation/EMI testing, redundant physical actuators, and regulatory flight/clinical certification (FAA/EASA, FDA, NASA-STD-8719). The `gpai` shields provide the deterministic mathematical safety envelope, 4-way bit-exact voter parity (`Python == C99 == Rust == Go`), and outward-rounded IEEE-754 interval proofs.

```bash
gpai geofence-utm      # Runs multi-zone 3D geofence & 4D corridor UTM deconfliction suite + signed OIF-v2
gpai auv-shield        # Runs Subsea AUV 3D 4-Way Bit-Exact Shield (Py==C99==Rust==Go) & Interval Prover
gpai surgical-shield   # Runs Surgical Micro-Manipulation 4-Way Bit-Exact Shield & Interval Prover
gpai space-rpo-shield  # Runs Orbital / Space RPO Docking 4-Way Bit-Exact Shield & Interval Prover
gpai go-world-os       # Verifies Native Go Zero-Dep World-OS Domain Verifier (-race + js/wasm)
```

---

## Independent Cross-Language Verification (`gpai go-world-os`)

To ensure that a subtle Python bug can never silently approve an unsafe train, cleanroom shuttle, pharmacy robot, or rescue crawler, `src/gpai/release/go_world_os_harness.py` audits and executes an independent **zero-dependency Go verifier** (`native/gpai_oif_verifier/world_os_verifier.go`) covering `RAIL_PTC`, `CLINICAL_USP`, `FAB_SEMI`, and `SAR_DISASTER`. When the Go toolchain is present, `gpai go-world-os` runs Go's concurrency race detector (`go test -race -v -run TestWorldOSVerifier ./...`), compiles the verifier to browser WebAssembly (`GOOS=js GOARCH=wasm go build`), verifies the `\x00asm` WASM header, and seals the conformance report with HMAC-SHA256 while enforcing `physical_execution_authorized = False`.

---

## Quick Plain-English Glossary for First-Time Readers

| Term / Symbol | Plain-English Meaning |
|---|---|
| **`m/s` and `m/s^2`** | Meters per second (speed) and meters per second squared (how fast speed changes each second, i.e., acceleration or braking). `20 m/s` is `72 km/h` (~45 mph). |
| **`g` (g-force)** | Multiples of Earth's normal gravity (`9.81 m/s^2`). `0.08 g` is a faint early earthquake jolt; `0.35 g` is a gentle city-bus brake. |
| **`kW/m^2`** | Kilowatts of radiant heat energy hitting one square meter every second. Noon sunlight is `~1.0 kW/m^2`; `4.5 kW/m^2` blisters bare skin in seconds. |
| **`ppm`** | Parts per million — like one drop of ink in a 50-liter bathtub. Used for trace toxic gases (`CO >= 35 ppm`, `H2S >= 10 ppm`). |
| **`N` (Newton)** | Unit of pushing force. `10 N` is roughly the weight of a full 1-liter water bottle; `30 N` is a small housecat; `5 N` is a half-full water bottle. |
| **`NaN` / `Inf`** | "Not a Number" or "Infinity" — broken math values from a failed sensor or divide-by-zero. Every `gpai` shield treats them as an immediate stop. |
| **`0-ULP` parity** | Zero "Units in the Last Place" difference: two calculators in different languages produce the exact same 64 bits for every floating-point number. |
| **`OIF-v2` / `HMAC-SHA256`** | A tamper-evident digital wax seal on every verdict. Changing even one character of the audit record breaks the cryptographic signature. |
| **`physical_execution_authorized = False`** | Hard-coded non-actuation invariant: `gpai` outputs auditable safety verdicts and never directly energizes live motors, brakes, or thrusters. |

