# Production Python SDK Guide (`gpai`)

The `gpai` Python SDK has **zero required third-party runtime dependencies**, ships with PEP 561 type annotations (`py.typed`), and exposes a single high-level facade: [`GPAIClient`](../src/gpai/sdk/client.py).

## Installation

```bash
pip install -e .
```

Verify installation and native accelerator availability:

```bash
gpai version --json
```

## Quickstart: End-to-End OIF-v1 Policy Gate

```python
from gpai import (
    EnvelopeBlockedError,
    GPAIClient,
    OperatingEnvelopeContract,
    PolicyRegressionError,
)

client = GPAIClient(trusted_pubkey="incidents/trusted_root.pub.pem")

# 1. Verify archive integrity, RFC-8785 hashes, and Ed25519 signature
client.verify_bundle("incidents/workcell_incident.tar.gz", raise_on_failure=True)

# 2. Run auto-dispatched 1D or 2D offline policy-regression diff
try:
    report = client.diff_policy(
        "incidents/workcell_incident.tar.gz",
        "outputs/baseline.jsonl",
        "outputs/candidate.jsonl",
        raise_on_regression=True,
    )
except PolicyRegressionError as exc:
    print("Blocked at step:", exc.report.first_divergence.step_index)
    raise

# 3. Verify operating envelope claims are not invalidated
try:
    client.diff_envelope(
        OperatingEnvelopeContract(action_low=-2.0),
        OperatingEnvelopeContract(action_low=-2.0),
        raise_on_block=True,
    )
except EnvelopeBlockedError as exc:
    print("Invalidated claims:", exc.report.invalidated_claims)
    raise
```

## Real-Time 1D & 2D Safety Shielding

### 1D Policy Wrapper

```python
from gpai import GPAIClient

client = GPAIClient()
safe_policy = client.shield_1d(
    lambda obs: 12.0 * (obs["target_position"] - obs["position"]),
    max_action=1.5,
    max_velocity=1.0,
    position_limit=1.0,
)
decision = safe_policy({"position": 0.2, "velocity": 0.1, "target_position": 0.6})
assert decision.physical_execution_authorized is False
```

### 2D Kinematic Bicycle-Model N-Version Shield (`Python == C99 == Rust`)

```python
from gpai import Bicycle2DConfig, Bicycle2DInput, GPAIClient

client = GPAIClient()
out = client.shield_2d(
    Bicycle2DInput(
        x=12.0, y=1.35, yaw=0.18, v=8.0,
        prev_accel=0.0, prev_steer=0.0,
        proposed_accel=5.0, proposed_steer=0.4,
        obs_time_ms=1000.0, now_ms=1010.0,
    ),
    cfg=Bicycle2DConfig(),
)
print(out.safe_accel, out.safe_steer, out.status_code)
```

## Telemetry Ingestion to OIF-v1

```python
from gpai import GPAIClient

client = GPAIClient()
client.ingest("episode_00.json", "lerobot.tar.gz", fmt="lerobot", strict=True)
client.ingest("scene.json", "selfplay.tar.gz", fmt="123d", strict=True)
client.ingest("twist.jsonl", "ros2.tar.gz", fmt="ros2_twist", strict=True)
```

## Typed Exception Hierarchy

- `GPAIError` — Base SDK exception.
- `BundleVerificationError(message, report)` — Raised by `verify_bundle(..., raise_on_failure=True)`.
- `PolicyRegressionError(message, report)` — Raised by `diff_policy(..., raise_on_regression=True)`.
- `EnvelopeBlockedError(message, report)` — Raised by `diff_envelope(..., raise_on_block=True)`.

## Runnable Examples

- [`examples/01_wrap_your_ai_in_10_lines.py`](../examples/01_wrap_your_ai_in_10_lines.py) — Wrap any Python policy with a fail-closed shield.
- [`examples/02_ros2_live_client.py`](../examples/02_ros2_live_client.py) — ROS 2 live bridge client contract.
- [`examples/03_vla_action_chunk_firewall.py`](../examples/03_vla_action_chunk_firewall.py) — Foundation VLA action-chunk horizon shield.
- [`examples/04_auditor_offline_verify.py`](../examples/04_auditor_offline_verify.py) — Offline auditor verification workflow.
- [`examples/05_oif_v1_policy_gate.py`](../examples/05_oif_v1_policy_gate.py) — End-to-end 1D `GPAIClient` OIF-v1 policy & envelope gate.
- [`examples/06_bicycle_2d_sdk_and_ci.py`](../examples/06_bicycle_2d_sdk_and_ci.py) — End-to-end 2D Kinematic Bicycle shield & OIF-v1 policy gate.
