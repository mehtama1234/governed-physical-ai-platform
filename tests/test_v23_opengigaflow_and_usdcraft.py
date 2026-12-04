"""v23.0.0 Tests: OpenGigaflow .replay.zlib -> 2D OIF-v1 -> Zero-Python Go Gate & USDCraft v2 Stability Rules."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zlib

from gpai import (
    GPAIClient,
    PartCoupling,
    PhysicsTypedPart,
    PolicyRegressionError,
    ingest_opengigaflow_to_oif,
    validate_physics_typed_asset,
)
from gpai.attestation.measured_boot import generate_ed25519_keypair


REPO_ROOT = Path(__file__).resolve().parents[1]
GO_VERIFIER = REPO_ROOT / "native" / "gpai_oif_verifier" / "gpai-oif-verify"


class TestV23OpenGigaflowAndUSDCraft(unittest.TestCase):
    def test_opengigaflow_zlib_replay_to_2d_oif_and_python_plus_go_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            priv, pub = generate_ed25519_keypair(p / "ogf_root")
            replay_payload = {
                "map_name": "Town03",
                "seed": 1000,
                "episode_id": 42,
                "dt_s": 0.1,
                "frames": [
                    {
                        "step_index": k,
                        "timestamp": 1.0 + k * 0.1,
                        "x": 10.0 + k * 0.5,
                        "y": 0.15,
                        "yaw": 0.0,
                        "v": 5.0,
                        "raw_action": [0.2, 0.0],
                        "infractions": {"offroad": k == 3},
                    }
                    for k in range(5)
                ],
            }
            replay_path = p / "Town03__seed_1000__episode_000042.replay.zlib"
            replay_path.write_bytes(zlib.compress(json.dumps(replay_payload).encode("utf-8")))

            bundle = p / "ogf_infraction.tar.gz"
            base_actions = p / "seed_1000_actions.jsonl"
            meta = ingest_opengigaflow_to_oif(
                replay_path=replay_path,
                output_path=bundle,
                private_key_path=priv,
                actions_out_path=base_actions,
                strict=True,
            )
            self.assertTrue(meta["verified"])
            self.assertEqual(meta["source_format"], "opengigaflow")
            self.assertEqual(meta["infraction_counts"]["offroad"], 1)
            self.assertFalse(meta["physical_execution_authorized"])

            # Candidate checkpoint proposes unsafe acceleration spike exceeding nuPlan [-4.05, 2.40] m/s^2
            bad_actions = p / "candidate_regressed.jsonl"
            bad_actions.write_text(
                "\n".join(
                    json.dumps({"step_index": k, "proposed_accel": 6.5 if k == 2 else 0.2, "proposed_steer": 0.0})
                    for k in range(5)
                )
                + "\n",
                encoding="utf-8",
            )

            client = GPAIClient(trusted_pubkey=pub)
            with self.assertRaises(PolicyRegressionError) as ctx:
                client.diff_policy(bundle, base_actions, bad_actions, raise_on_regression=True)
            self.assertEqual(ctx.exception.report.first_divergence.step_index, 2)

            # Verify identical zero-Python Go binary verdict on the exact same OpenGigaflow bundle!
            if GO_VERIFIER.is_file():
                go_res = subprocess.run(
                    [
                        str(GO_VERIFIER),
                        "diff-policy",
                        "--bundle",
                        str(bundle),
                        "--baseline-outputs",
                        str(base_actions),
                        "--candidate-outputs",
                        str(bad_actions),
                        "--pubkey",
                        str(pub),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(go_res.returncode, 1)
                go_j = json.loads(go_res.stdout)
                self.assertTrue(go_j["regression_detected"])
                self.assertEqual(go_j["first_divergence"]["step_index"], 2)

    def test_usdcraft_v2_stability_rules_and_simulation_free_validation(self) -> None:
        # 1. Valid multi-type object (headphones: rigid headband + rod cable + stiff self-supporting shell + volume)
        rep_ok = validate_physics_typed_asset(
            asset_name="headphones",
            parts=[
                PhysicsTypedPart(name="headband", part_type="rigid", youngs_modulus_pa=2e9),
                PhysicsTypedPart(name="cable", part_type="rod", youngs_modulus_pa=5e7, radius_m=0.002, linear_density_kg_m=0.02),
                PhysicsTypedPart(name="bottle_wall", part_type="shell", youngs_modulus_pa=2e8, thickness_m=0.002, areal_density_kg_m2=1.2, extent_m=0.15),
                PhysicsTypedPart(name="cushion", part_type="volume", youngs_modulus_pa=5e4),
            ],
            couplings=[
                PartCoupling(part_a="cable", part_b="headband", kind="pin_rigid", pin_margin_mm=4.0),
            ],
        )
        self.assertTrue(rep_ok.valid)
        self.assertFalse(rep_ok.physical_execution_authorized)
        rod = next(c for c in rep_ok.compiled_parts if c.name == "cable")
        self.assertAlmostEqual(rod.dimensionless_numbers["pi_omega"], 0.5, places=5)
        shell = next(c for c in rep_ok.compiled_parts if c.name == "bottle_wall")
        self.assertEqual(shell.solver_iterations, 128)  # Pi_b >= 0.3 => 128 solver iterations

        # 2. Invalid freestanding cloth collapse (Pi_c = H_c / L_b > 10.0) caught offline before simulation
        rep_bad = validate_physics_typed_asset(
            asset_name="tall_unsupported_cloth",
            parts=[
                PhysicsTypedPart(
                    name="cloth",
                    part_type="shell",
                    youngs_modulus_pa=1e5,
                    thickness_m=0.0005,
                    areal_density_kg_m2=0.3,
                    extent_m=0.5,
                    standing_height_m=0.5,
                    unsupported=True,
                )
            ],
        )
        self.assertFalse(rep_bad.valid)
        self.assertTrue(any(d.check_id == "shell_freestanding_collapse" for d in rep_bad.diagnostics))

        # 3. CLI gpai usd-validate smoke test
        env = dict(os.environ, PYTHONPATH=str(REPO_ROOT / "src"))
        r = subprocess.run([sys.executable, "-m", "gpai", "usd-validate"], capture_output=True, text=True, env=env, check=False)
        self.assertEqual(r.returncode, 0, msg=r.stderr)
        data = json.loads(r.stdout)
        self.assertTrue(data["valid"])


if __name__ == "__main__":
    unittest.main()
