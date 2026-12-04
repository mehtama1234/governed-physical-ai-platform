"""Example 05: Production SDK 1D OIF-v1 Policy-Regression & Envelope Gate in 20 Lines."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile

from gpai import (
    EnvelopeBlockedError,
    GPAIClient,
    OperatingEnvelopeContract,
    PolicyRegressionError,
    TraceTick,
)
from gpai.attestation.measured_boot import generate_ed25519_keypair


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        priv, pub = generate_ed25519_keypair(root / "signing_key")
        client = GPAIClient(trusted_pubkey=pub)

        # 1. Export a signed OIF-v1 incident bundle
        ticks = [
            TraceTick(
                step_index=k,
                obs_time_ms=1000.0 + k * 50.0,
                now_ms=1010.0 + k * 50.0,
                position=0.1 * k,
                velocity=0.1,
                target_position=0.5,
                prev_action=0.0,
            )
            for k in range(5)
        ]
        bundle = root / "workcell_incident.tar.gz"
        client.export_1d_bundle(ticks, bundle, envelope=OperatingEnvelopeContract(workcell_id="café-sdk"), private_key_path=priv)
        verified = client.verify_bundle(bundle, raise_on_failure=True)

        # 2. Diff baseline vs aggressive candidate policy outputs
        base = root / "baseline.jsonl"
        bad = root / "candidate_bad.jsonl"
        base.write_text("\n".join(json.dumps({"step_index": k, "proposed_action": 0.2}) for k in range(5)) + "\n", encoding="utf-8")
        bad.write_text("\n".join(json.dumps({"step_index": k, "proposed_action": 9.5 if k == 2 else 0.2}) for k in range(5)) + "\n", encoding="utf-8")

        regression_blocked = False
        try:
            client.diff_policy(bundle, base, bad, raise_on_regression=True)
        except PolicyRegressionError as exc:
            regression_blocked = exc.report.regression_detected

        # 3. Evaluate operating envelope braking derate
        envelope_blocked = False
        try:
            client.diff_envelope(
                OperatingEnvelopeContract(action_low=-2.0),
                OperatingEnvelopeContract(action_low=-1.2),
                raise_on_block=True,
            )
        except EnvelopeBlockedError as exc:
            envelope_blocked = exc.report.promotion_blocked

        print(
            json.dumps(
                {
                    "bundle_verified": verified["verified"],
                    "regression_blocked": regression_blocked,
                    "envelope_blocked": envelope_blocked,
                    "physical_execution_authorized": False,
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    main()
