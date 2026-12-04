# Real Public Dataset Validation Report (`v24.0.0`)

This report pins end-to-end validation of **Governed Physical AI (`gpai`)** on **three real, publicly hosted autonomous driving & racing datasets** — ingested directly with zero third-party Python runtime dependencies and verified bit-for-bit across both Python (`GPAIClient`) and the 100% Zero-Python Go binary (`gpai-oif-verify`).

> **Claim Boundary:** `physical_execution_authorized: false` across all runs.

---

## Pinned Upstream Datasets & Verified Results

| Dataset | Upstream Public Source | Raw File SHA-256 | Ingestor | Ticks | Signed OIF-v1 Bundle SHA-256 | Python == Zero-Python Go 2D Parity |
|---|---|---|---|---:|---|---|
| **Motional nuPlan** (via OpenGigaflow) | `OpenGigaflow/OpenGigaflow` (`opengigaflow/resources/nuplan/nuplan__00018a38-0063-54d1-a3c1-1ab931a4a1e5.bin`) | `2bd842a9fdf7443b634aa27c32993e8f56f4c7415995d33e21ceb3a961924e45` | `ingest_opengigaflow_to_oif` (pure-Python `struct` `.bin` reader) | 40 | `3fc5124c8369dd03eb14a4ff43523ba1ed19283365a30428902b164e8aaa44f4` | **Exact** (verify `rc=0`, safe `rc=0`, regressed `rc=1` at step 10) |
| **F1TENTH Monza** | `f1tenth/f1tenth_racetracks` (`Monza/Monza_raceline.csv`) | `0a28fa43852a914922e10082b1a49103d932c1ea501b594e74a509b4d1992bfa` | `ingest_raceline_csv_to_oif` (`wheelbase_m=0.33`) | 40 | `589678480e650a403d5c53480a8e775b1bc8bf7258f2a357ca70a13b69cbfe8d` | **Exact** (verify `rc=0`, safe `rc=0`, regressed `rc=1` at step 10) |
| **TUM Autonomous Motorsport Berlin 2019** ($153\text{ km/h}$ / $42.4\text{ m/s}$) | `TUMFTM/mod_vehicle_dynamics_control` (`racelines/Berlin2019.csv`) | `933bf3a97223cad1f0d9acd069bc78bd2004cf802e915b0797b1f2a9b2d416f5` | `ingest_raceline_csv_to_oif` (`wheelbase_m=2.97`) | 40 | `968cd275a7dcbbc6b7c2bd01f6b641a3daec1d52c67ff8ff32c8d9d516811892` | **Exact** (verify `rc=0`, safe `rc=0`, regressed `rc=1` at step 10) |

---

## Real-World Physics Lesson Discovered (USDCraft v2 Harness Principle)

Running on the real **$42.4\text{ m/s}$ ($153\text{ km/h}$) TUM Berlin 2019** racecar telemetry immediately surfaced two real physical scaling laws that synthetic $6\text{ m/s}$ fixtures never hit:
1. **Longitudinal Stopping Distance:** At $42.4\text{ m/s}$ with $a_{\min} = -4.0\text{ m/s}^2$, the physical stopping distance is $v^2 / (2 |a_{\min}|) \approx 225\text{ m}$. A static $5\text{ m}$ corridor margin caused the real baseline to trip longitudinal boundary protection immediately.
2. **4-Step Predictive Lateral Lookahead:** At $42.4\text{ m/s}$ and $\Delta t = 0.05\text{ s}$, 4-step lateral lookahead projects $4 \Delta t v \sin(\psi) \approx 6\text{ m}$ laterally.

Both scaling laws were compiled directly into [`ingest_raceline_csv_to_oif`](../src/gpai/release/trace_ingest.py) (`stop_margin = v_max^2 / (2*|accel_low|) + 10.0`, `lat_margin = max(5.0, 0.35 * max(vs))`), so every future high-speed autonomous vehicle dataset automatically receives physically consistent corridor margins.

---

## Live Continuous Verification in External Pilot CI

All three signed real-dataset bundles (`nuplan_real.tar.gz`, `f1tenth_monza.tar.gz`, `tum_berlin2019.tar.gz`) are committed to [`mehtama1234/gpai-external-pilot-demo`](https://github.com/mehtama1234/gpai-external-pilot-demo) and continuously gated on GitHub Actions using the **100% Zero-Python Single-Binary Go Action (`gpai-policy-gate@v24.0.0`)**.
