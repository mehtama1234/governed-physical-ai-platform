# Deep Research Synthesis: OpenGigaflow × USDCraft v2 × Governed Physical AI

> **Evidence Pinning & Honesty Notice:**
> - **Inspected primary sources:**
>   1. [`OpenGigaflow/OpenGigaflow`](https://github.com/OpenGigaflow/OpenGigaflow) (`README.md`, `opengigaflow/ocean/evaluation_utils/eval_replay.py`, `scripts/eval/render_obs_html.py`)
>   2. [`arXiv:2612.03411v1`](https://arxiv.org/html/2612.03411) — *USDCraft v2: Self-Improving Physics-Typed Programmatic Modeling of Everyday Objects for Simulation* (Zhang et al., NVIDIA / NTU / PKU, 2 Dec 2026)
> - **Unaccessible source:** `https://qinfengchen.substack.com/p/the-field-is-the-new-lab?r=8yavvd&` returned an access restriction / was not crawlable from the sandbox. No claims are invented for that article; paste excerpts if you want it pinned and mapped verbatim.

---

## The Unifying Architectural Principle

Both **OpenGigaflow** and **USDCraft v2** converge on the exact same core thesis that drives **Governed Physical AI (`gpai`)**:

> **Never fix one failure in isolation — compile every failure into a permanent, deterministic harness invariant that improves and gates every future policy or asset automatically.**

### 1. How USDCraft v2 (`arXiv:2612.03411v1`) Connects Deeply to GPAI

USDCraft v2 identifies why prior simulation asset generators fail at scale: they repair one failing object at a time inside a simulator, so a fix never transfers to the next object. Instead, USDCraft v2 introduces a **Self-Improving Harness Loop** with three modules that map 1-to-1 onto GPAI's architecture:

| USDCraft v2 Module (`arXiv:2612.03411v1`) | Exact Mechanism in Paper | Direct Mapping in `governed-physical-ai-platform` |
|---|---|---|
| **1. Harness Self-Improvement Loop** (Sec. 3.2) | Agent edits the *shared harness* (never individual assets) and keeps updates only if failures are removed and **zero passing regression objects regress**. | GPAI's **Non-Compensatory Evolution & Policy-Diff Gate** (`gpai evolve`, `gpai diff-policy`, `gpai regression-suite`): a candidate update is rejected if it introduces even 1 new failure on any prior near-miss bundle. |
| **2. Dimensionless Stability Rules** (Sec. 3.3, Eq. 1–2) | Compiler derives solver variables from physics: Rod armature $a \ge 4 k \Delta t^2$ ($\Pi_\omega \le \frac{1}{2}$); Shell bending length $L_b = (D / \rho_A g)^{1/3}$ assigns $128$ vs $16$ iterations when $\Pi_b = L_b / L \ge 0.3$. | Implemented directly in [`src/gpai/sim/usdcraft_stability.py`](../src/gpai/sim/usdcraft_stability.py) (`gpai usd-validate`), complementing GPAI's OpenUSD `.usda` export (`gpai sim3d`). |
| **3. Simulation-Free Static Validation** (Sec. 3.4, Eq. 3) | Checks $\mathcal{V} = \{(c, \Pi_c) \mid \Pi_c(P) \notin I_c\}$ (e.g., freestanding cloth collapse $\Pi_c = H_c / L_b > 10$) offline **without launching a simulator**, cutting cost and latency. | Mirrors GPAI's **Zero-Python Offline Gate** (`gpai-oif-verify`, `gpai envelope-diff`, `gpai formal`): catch physics/envelope violations statically in milliseconds before running expensive HIL or GPU rollouts. |
| **4. In-Simulation Regression Suite** (Sec. 3.5) | Runs everyday actions on development assets in Isaac Sim under $\pm 15^\circ$ / $1\text{ cm}$ perturbations and feeds failures $\mathcal{F}_k$ back into harness rules. | Mirrors GPAI's **OIF-v1 Near-Miss Regression Corpus** (`corpus/near_misses/`) + **8-Fault HIL Matrix** (`gpai qualify`) + **Evolutionary Red-Team** (`gpai redteam`). |

### 2. How OpenGigaflow Connects Deeply to GPAI

OpenGigaflow trains a single 2D multi-agent PPO driving policy from pure self-play on 128 CARLA maps and evaluates it on nuPlan / CARLA / Waymo (`py123d_flow`), capturing infraction replays (`collision`, `offroad`, `red_light`, `stop_sign`) as `.replay.zlib` + HTML pages.

- **Now directly wired via `ingest_opengigaflow_to_oif` (`gpai ingest --format opengigaflow`):**
  1. Reads OpenGigaflow JSON or `.replay.zlib` infraction episodes (10 Hz nuPlan `dt_s=0.1`, longitudinal bounds `[-4.05, 2.40] m/s^2`).
  2. Exports a **signed 2D Kinematic Bicycle-Model OIF-v1.1 `.tar.gz` bundle** + extracted `actions.jsonl`.
  3. Flows directly into GPAI's **100% Zero-Python Single-Binary Go CI Gate (`gpai-oif-verify diff-policy`)**, **3-Way Bit-Exact 2D Shield (`Python == C99 == Rust == Go`)**, and **Offline Browser Forensic Inspector (`site/inspector.html`)**.

### 3. The Closed End-to-End Physical AI Flywheel

```text
  [USDCraft v2]  Physics-typed OpenUSD worlds + simulation-free stability rules (gpai usd-validate)
        │
        ▼
  [OpenGigaflow] High-throughput self-play RL + infraction discovery (.replay.zlib)
        │
        ▼  gpai ingest --format opengigaflow
  [GPAI v23.0.0] Signed 2D OIF-v1.1 bundles -> 3-Way Bit-Exact Shield -> 8s Zero-Python Go PR Gate
```
