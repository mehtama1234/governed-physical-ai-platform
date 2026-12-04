# Getting Started — Pick Your Role (3-Command Onboarding)

Requires **Python 3.11+** (zero required third-party runtime dependencies).

```bash
pip install -e .
gpai version --json
```

---

## 1. Robotics / Autonomy Engineer (Add a Zero-Python PR Safety Gate in 60s)

```bash
# Scaffold a complete zero-Python consumer repo wired to gpai-policy-gate@v22.0.0
gpai pilot-init ./my-robot-ci

# Or run a 1D/2D policy-regression gate locally with human-readable output
gpai diff-policy --format summary

# Run the 2D Kinematic Bicycle-Model SDK example
python3 examples/06_bicycle_2d_sdk_and_ci.py
```

Next: [CI Action Guide](CI_ACTION_GUIDE.md) · [Production SDK Guide](SDK_GUIDE.md)

---

## 2. ML / RL / VLA Engineer (Ingest Traces & Block Reward-Hacking Checkpoints)

```bash
# Convert CSV, NDJSON, LeRobot, 123D Self-Play, or ROS 2 Twist telemetry to signed OIF-v1
gpai ingest trace.csv -o incident.tar.gz --strict

# Run the 123D Self-Play RL -> OIF-v1 -> N-Version Shield -> PR Gate bridge
gpai self-play-bridge

# Run the 1D GPAIClient policy & envelope gate example
python3 examples/05_oif_v1_policy_gate.py
```

---

## 3. Safety Auditor / Independent Reviewer (Offline Zero-Install Verification)

```bash
# 1. Run the 8-point adversarial self-audit (includes 12/12 Go==Python OIF-v1 parity)
gpai self-audit --format summary

# 2. Run pre-flight systems diagnostics (native parity, facades, qualification)
gpai doctor --format summary

# 3. Verify any OIF-v1 bundle directly with the independent Go binary (zero Python)
./native/gpai_oif_verifier/gpai-oif-verify corpus/oif_v1_conformance/01_valid_unsigned.tar.gz
```

Or drag-and-drop any `.tar.gz` OIF-v1 bundle into the zero-install offline browser inspector:
- [Open OIF-v1 Browser Forensic Inspector](https://mehtama1234.github.io/governed-physical-ai-platform/inspector.html)
- [Read the Independent Re-Audit Brief](REAUDIT_BRIEF_V21.md)
