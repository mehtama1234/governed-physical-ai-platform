# 02. All 12 Real-World Physical-AI Domains Explained Simply

AI-powered machines are moving out of controlled labs into factories, hospitals, farms, power substations, mines, ports, trains, chip fabs, and disaster zones.

Each environment has different physical dangers. Below is a plain-language guide to all **12 real-world domains** covered by `gpai` — what can go wrong, what our shield enforces, and the exact command to run it.

Every single shield follows the same rule: **if any sensor value is missing, `NaN`, infinite, or out of bounds, it fails closed and stops safely (`physical_execution_authorized: false`).**

---

## Indoor & Human-Shared Domains (1–4)

### 1. Factories & Delicate Manipulation (`ISO 10218` / `ISO/TS 15066`)
- **What can go wrong:** A robotic arm squeezes a fragile glass part until it shatters, drops a heavy object because its grip slips, or moves too fast near a human worker.
- **What the shield checks:** Coulomb friction-cone slip bounds, anti-crush force ceilings, human-robot proxemics and contact force limits, and synchronized safe set-down when 2–4 robots carry one shared payload.
- **Commands:** `gpai tactile-grasp`, `gpai coop-load`, `gpai hrc-governor`

### 2. Hospitals, Offices & Smart Buildings (`OSHA` / `NIOSH` / `PLC`)
- **What can go wrong:** A delivery robot enters an elevator whose doors are closing, blocks a fire exit during an alarm, or makes loud ultrasonic/motor noise in a hospital quiet zone.
- **What the shield checks:** Signed PLC permits that expire in `<= 30 s`, optical light-curtain checks, an **unconditional fire-alarm egress override** (`FIRE_ALARM_EGRESS_CLEAR`), and hospital quiet-zone dBA/ultrasonic ceilings.
- **Commands:** `gpai building-interlock`, `gpai acoustic-shield`, `gpai intersection-row`

### 3. Hazardous & Explosive Atmospheres (`IEC 60079 ATEX / IECEx`)
- **What can go wrong:** A robot inspecting a chemical plant or refinery enters a pocket of flammable gas with a hot motor casing or an electrical spark.
- **What the shield checks:** Explosive gas percentage (`>= 10% LEL` derates power; `>= 20% LEL` triggers immediate cutoff), surface temperature classes (`T1` through `T6`), spark ignition energy (`<= 20 uJ`), and positive purge pressure (`>= 50 Pa`).
- **Commands:** `gpai atex-shield`, `gpai thermal-shield`

### 4. Clinical, Pharmacy & Patient-Care Robots (`IEC 60601` / `USP <797>`)
- **What can go wrong:** A pharmacy robot compounds the wrong dose or skips a barcode check, a cleanroom loses positive sterile pressure, or a patient-lift sling tilts too far.
- **What the shield checks:** Mandatory barcode verification, therapeutic dosage ceilings (with pharmacist hold at `>= 90%` max dose), `>= 15 Pa` sterile pressure, `>= 12 deg` patient-lift tilt cutoff, and bio-containment airlock seals.
- **Command:** `gpai clinical-robot-shield`

---

## Outdoor & Critical-Infrastructure Domains (5–8)

### 5. Agriculture & Forestry Machinery (`ISO 18497` / `ASABE`)
- **What can go wrong:** An autonomous tractor approaches a farmworker or livestock, tips over on a steep hillside, drives outside its field boundary, or sprays chemicals in high wind.
- **What the shield checks:** `< 5.0 m` pedestrian/livestock exclusion with immediate PTO/implement kill-switch, `>= 22 deg` rollover slope stop, `> 6.5 m/s` wind spray-drift cutoff, and strict field geofencing.
- **Command:** `gpai agri-shield`

### 6. Energy Grid & High-Voltage Substations (`NFPA 70E` / `IEEE 516`)
- **What can go wrong:** An inspection quadruped or drone flies too close to a `138 kV` or `500 kV` live line, enters an arc-flash zone, or suffers corona/EMI sensor interference.
- **What the shield checks:** Voltage-class Minimum Approach Distances (`15 kV` to `500 kV`), arc-flash incident energy trips (`>= 8.0 cal/cm2`), EMI/corona sensor saturation (`>= 85 dB`), and transformer thermal limits (`>= 115 C`).
- **Command:** `gpai grid-hv-shield`

### 7. Construction, Excavation & Mining (`ISO 17757` / `MSHA`)
- **What can go wrong:** A haul truck or excavator gets too close to a worker, digs into a buried gas/power utility line, overheats its brakes on a steep haul grade, or enters an active blast zone.
- **What the shield checks:** UWB worker proximity (`< 8.0 m`), buried-utility clearance (`< 0.6 m`), haul-grade brake-fade thermal trips (`>= 260 C`), and immediate blast-zone lockout.
- **Command:** `gpai mining-shield`

### 8. Maritime & Port-Crane Logistics (`COLREGs` / Port Ops)
- **What can go wrong:** An autonomous vessel gets too close to another ship or runs aground in shallow water, or a port gantry crane swings a heavy container in storm-force gusts.
- **What the shield checks:** COLREGs closest-point-of-approach floor (`< 50 m`), under-keel clearance (`< 1.5 m`), storm wind-gust lockout (`>= 20 m/s`), load-sway limit (`>= 6 deg`), and shore-power interlocks.
- **Command:** `gpai maritime-shield`

---

## High-Consequence Transit, Cleanroom & Frontier Domains (9–12)

### 9. Rail, Transit & Level Crossings (`EN 50126 / EN 50129 / PTC`)
- **What can go wrong:** An autonomous train approaches a red signal too fast to stop, crosses a road while level-crossing gates are still open, or moves with platform doors open.
- **What the shield checks:** Deterministic braking curve (`1.15 * v^2 / 2a`) against distance to red signal, level-crossing gate-closed interlock, platform screen doors, and broken-rail track-circuit occupancy.
- **Command:** `gpai rail-transit-shield`

### 10. Semiconductor Fab AMHS & Cryogenic Cleanrooms (`SEMI S2 / S8`)
- **What can go wrong:** An overhead wafer carrier jars a fragile silicon wafer FOUP, a liquid-nitrogen leak drops room oxygen below breathable levels, or an earthquake P-wave arrives.
- **What the shield checks:** Wafer-FOUP shock ceiling (`< 0.35 g`), oxygen depletion evacuation lockout (`O2 < 19.5%`), ISO Class 5 particle excursion trips, and seismic P-wave safe-park (`>= 0.08 g`).
- **Command:** `gpai fab-cryo-shield`

### 11. Wildfire, Search-and-Rescue & Disaster Zones (`NFPA` / `SAR`)
- **What can go wrong:** A rescue robot enters a burning structure with lethal radiant heat or toxic gas, approaches an unstable collapsing wall, or pushes debris onto a trapped survivor.
- **What the shield checks:** Radiant heat-flux trip (`>= 4.5 kW/m2`), toxic `CO` (`>= 35 ppm`) and `H2S` (`>= 10 ppm`) cutoffs, structural-collapse tilt (`>= 15 deg`), and survivor no-crushing force standoff buffers.
- **Command:** `gpai sar-disaster-shield`

### 12. Airspace, Underwater, Surgical & Orbital (`UTM` / `AUV` / `RPO`)
- **What can go wrong:** Drones enter conflicting 4D flight corridors, underwater vehicles exceed crush depth, surgical arms exceed force bounds, or orbital vehicles breach rendezvous approach cones.
- **What the shield checks:** 3D geofence + 4D corridor deconfliction, 3-way N-version voter parity across Python/C99/Rust/Go, and deterministic envelope invariance proofs.
- **Commands:** `gpai geofence-utm`, `gpai auv-shield`, `gpai surgical-shield`, `gpai space-rpo-shield`

---

## Cross-Language Go Verification

Eight of the highest-stakes outdoor and infrastructure domains are also verified independently in **pure Go** (and compiled to browser WebAssembly) with zero Python involved:
- `gpai go-domains` — verifies Agriculture, Energy Grid HV, Mining, and Maritime.
- `gpai go-world-os` — verifies Rail/PTC, Clinical/USP `<797>`, Semiconductor Fab/Cryo, and Wildfire/SAR.
