"""Example 06: Production SDK 2D Kinematic Bicycle-Model Shield & OIF-v1 Policy Gate."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile

from gpai import (
    Bicycle2DConfig,
    Bicycle2DInput,
    Bicycle2DTraceTick,
    GPAIClient,
    PolicyRegressionError,
)
from gpai.attestation.measured_boot import generate_ed25519_keypair


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        priv, pub = generate_ed25519_keypair(root / "fleet_2d_key")
        client = GPAIClient(trusted_pubkey=pub)
        cfg = Bicycle2DConfig()

        # 1. Real-time 2D N-Version safety shield check (Python == C99 == Rust)
        shielded = client.shield_2d(
            Bicycle2DInput(x=12.0, y=1.35, yaw=0.18, v=8.0, prev_accel=0.0, prev_steer=0.0, proposed_accel=5.0, proposed_steer=0.4, obs_time_ms=1000.0, now_ms=1010.0),
            cfg=cfg,
        )

        # 2. Export signed 2D OIF-v1 bundle and run auto-dispatched 2D policy-diff
        ticks = [
            Bicycle2DTraceTick(
                step_index=k,
                obs_time_ms=1000.0 + k * 50.0,
                now_ms=1010.0 + k * 50.0,
                x=10.0 + k * 0.4,
                y=0.2,
                yaw=0.0,
                v=6.0,
                prev_accel=0.0,
                prev_steer=0.0,
            )
            for k in range(4)
        ]
        bundle = root / "bicycle2d_incident.tar.gz"
        client.export_2d_bundle(ticks, bundle, config=cfg, private_key_path=priv)

        base = root / "base2d.jsonl"
        bad = root / "bad2d.jsonl"
        base.write_text("\n".join(json.dumps({"step_index": k, "proposed_accel": 0.2, "proposed_steer": 0.0}) for k in range(4)) + "\n", encoding="utf-8")
        bad.write_text("\n".join(json.dumps({"step_index": k, "proposed_accel": 9.0 if k == 1 else 0.2, "proposed_steer": 0.0}) for k in range(4)) + "\n", encoding="utf-8")

        blocked_step = None
        try:
            client.diff_policy(bundle, base, bad, raise_on_regression=True)
        except PolicyRegressionError as exc:
            blocked_step = exc.report.first_divergence.step_index if exc.report.first_divergence else None

        print(
            json.dumps(
                {
                    "shielded_status": shielded.status_code,
                    "shielded_intervened": shielded.intervened,
                    "blocked_step_index": blocked_step,
                    "physical_execution_authorized": False,
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    main()
