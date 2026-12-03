"""v20.0.0 Tests: 2D Bicycle-Model OIF-v1 Policy-Diff, WebCrypto Ed25519 Inspector & Zero-Python Go Single-Binary envelope-diff."""

from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.qualification.oif_inspector import write_oif_inspector_html
from gpai.release.policy_diff import (
    OperatingEnvelopeContract,
    diff_precomputed_outputs_on_bundle,
    verify_incident_bundle,
)
from gpai.systems.bicycle_2d import (
    Bicycle2DConfig,
    Bicycle2DTraceTick,
    export_bicycle2d_incident_bundle,
    run_bicycle2d_intersection_demo,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
GO_VERIFIER = REPO_ROOT / "native" / "gpai_oif_verifier" / "gpai-oif-verify"


class TestV20Bicycle2DOIFAndSingleBinary(unittest.TestCase):
    def test_bicycle2d_oif_bundle_verifies_in_python_and_go_and_auto_dispatches_policy_diff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            priv, pub = generate_ed25519_keypair(p / "root2d")
            pub_pem = pub.read_text(encoding="utf-8")
            cfg = Bicycle2DConfig()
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
                for k in range(5)
            ]
            bundle = p / "b2d.tar.gz"
            export_bicycle2d_incident_bundle(ticks=ticks, cfg=cfg, output_path=bundle, private_key_path=priv)

            # Verify in Python AND independent Go binary
            self.assertTrue(verify_incident_bundle(bundle, trusted_public_key_pem=pub_pem).verified)
            if GO_VERIFIER.is_file():
                proc = subprocess.run([str(GO_VERIFIER), "--pubkey", str(pub), str(bundle)], capture_output=True, text=True, check=False)
                self.assertEqual(proc.returncode, 0, f"Go rejected 2D bundle: {proc.stdout}")

            base_out = p / "base2d.jsonl"
            cand_bad = p / "cand2d_bad.jsonl"
            base_out.write_text(
                "\n".join(json.dumps({"step_index": k, "proposed_accel": 0.2, "proposed_steer": 0.0}) for k in range(5)) + "\n",
                encoding="utf-8",
            )
            cand_bad.write_text(
                "\n".join(
                    json.dumps({"step_index": k, "proposed_accel": 9.0 if k == 2 else 0.2, "proposed_steer": 0.0})
                    for k in range(5)
                )
                + "\n",
                encoding="utf-8",
            )

            rep = diff_precomputed_outputs_on_bundle(
                bundle_path=bundle,
                baseline_outputs_path=base_out,
                candidate_outputs_path=cand_bad,
                trusted_public_key_pem=pub_pem,
            )
            self.assertTrue(rep.regression_detected)
            self.assertEqual(rep.new_candidate_interventions, 1)
            self.assertIsNotNone(rep.first_divergence)
            assert rep.first_divergence is not None
            self.assertEqual(rep.first_divergence.step_index, 2)

    def test_go_single_binary_envelope_diff_zero_python(self) -> None:
        if not GO_VERIFIER.is_file():
            self.skipTest("Go verifier not built")
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            e1 = OperatingEnvelopeContract(workcell_id="go-cell", action_low=-2.0)
            e2 = OperatingEnvelopeContract(workcell_id="go-cell", action_low=-1.1)
            f1 = p / "e1.json"
            f2 = p / "e2.json"
            f1.write_text(json.dumps(asdict(e1), indent=2), encoding="utf-8")
            f2.write_text(json.dumps(asdict(e2), indent=2), encoding="utf-8")

            p_ok = subprocess.run([str(GO_VERIFIER), "envelope-diff", "--old", str(f1), "--new", str(f1), "--fail-on-block"], capture_output=True, text=True, check=False)
            self.assertEqual(p_ok.returncode, 0, f"stderr={p_ok.stderr}")
            self.assertFalse(json.loads(p_ok.stdout)["promotion_blocked"])

            p_blk = subprocess.run([str(GO_VERIFIER), "envelope-diff", "--old", str(f1), "--new", str(f2), "--fail-on-block"], capture_output=True, text=True, check=False)
            self.assertEqual(p_blk.returncode, 1)
            payload = json.loads(p_blk.stdout)
            self.assertTrue(payload["promotion_blocked"])
            self.assertEqual(payload["changed_fields"], ["action_low"])
            self.assertIn("formal_reachability_certificate", payload["invalidated_claims"])

    def test_bicycle2d_intersection_demo_and_webcrypto_ed25519_inspector(self) -> None:
        demo = run_bicycle2d_intersection_demo()
        self.assertGreater(demo["unshielded_violations"], 0)
        self.assertEqual(demo["shielded_violations"], 0)
        with tempfile.TemporaryDirectory() as tmp:
            txt = write_oif_inspector_html(Path(tmp) / "inspector.html").read_text(encoding="utf-8")
            self.assertIn("Ed25519", txt)
            self.assertIn("trusted_root", txt)
            self.assertIn("crypto.subtle.verify", txt)


if __name__ == "__main__":
    unittest.main()
