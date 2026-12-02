# Getting Started — Pick Your Role (3-Command Onboarding)

Welcome to the **Governed Physical AI & Autonomy Platform (`gpai`)**. Zero GPU and zero third-party Python runtime dependencies are required.

---

## 0. Install (15 Seconds)

```bash
git clone https://github.com/mehtama1234/governed-physical-ai-platform.git
cd governed-physical-ai-platform
pip install -e .
gpai doctor
```

---

## 1. Robotics / ML / VLA Engineer — *"Diff Policy Regressions in CI (Zero Actuator Authority)"*

Start read-only without giving `gpai` any actuator control: replay two policies on a hash-chained incident bundle and pinpoint the **exact first divergent tick, inputs, safety-gate reason, and consequence**:

```bash
gpai diff-policy --candidate-mode identical    # exit 0 (no regression)
gpai diff-policy --candidate-mode aggressive   # exit 1 (pinpoints first divergent tick)
```

Or wrap any untrusted Python AI policy (PyTorch, ONNX, VLA, or RL) in a fail-closed safety cage with explicit timestamped observations:

```python
from gpai import shield_policy

safe_ai = shield_policy(my_ai_policy, embodiment="arm_6dof", max_action=1.5)
decision = safe_ai(q, human_xyz=(0.85, 0.30, 0.55), obs_time_ms=1000.0, now_ms=1010.0, sensor_valid=True)
print(decision.safe_action, decision.intervened, decision.reason)
```

Or scaffold a brand-new workcell project automatically:

```bash
gpai init my-robot-cell --embodiment arm_6dof
python3 my-robot-cell/run_safe.py
gpai vla-audit
```

Runnable examples:
- [`examples/01_wrap_your_ai_in_10_lines.py`](../examples/01_wrap_your_ai_in_10_lines.py) — 10-line N-Version fail-closed wrapper
- [`examples/03_vla_action_chunk_firewall.py`](../examples/03_vla_action_chunk_firewall.py) — OpenVLA/π0 Action-Chunk Horizon Shield & Prompt Firewall

---

## 2. Controls / ROS 2 / Embedded Edge Engineer — *"Certify 1 kHz & Connect Fieldbuses"*

```bash
make native           # Compile zero-heap C99 + Rust safety kernels
gpai edge-cert        # Certify 1 kHz (<500us p99.9), PROFIsafe & TPM 2.0 Quote
gpai sandbox --port 8080   # Boot live HIL + VLA + ROS 2 Bridge + Cockpit
```

Runnable example:
- [`examples/02_ros2_live_client.py`](../examples/02_ros2_live_client.py) — Live TCP/NDJSON ROS 2 Bridge + QoS Watchdog + `rosbag2`

---

## 3. Safety Officer / Auditor / Insurer — *"Verify Cryptographic Proof Offline"*

No coding required—open the live **Mission Control Cockpit** at `https://mehtama1234.github.io/governed-physical-ai-platform/`, switch to the **Auditor** persona lens, or run:

```bash
gpai certify
gpai dossier --verify
gpai blackbox --verify
```

Runnable example:
- [`examples/04_auditor_offline_verify.py`](../examples/04_auditor_offline_verify.py) — Offline GSN Safety Case & Read-Only Regulator Audit Packet

---

## 4. Fleet Ops & Executive — *"Evaluate 100-Robot Fleet & L0→L4 Commissioning"*

```bash
gpai fleet-os         # 100-agent multi-embodiment + 50-robot shadow-canary + 3-site mesh
gpai ecosystem        # Certified skill marketplace + global immunity flywheel + L0->L4
docker compose up     # One-command containerized Live Mission Control Sandbox
```
