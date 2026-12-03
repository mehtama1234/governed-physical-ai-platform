"""v21.0.0 Tests: Zero-Python Go 1D & 2D diff-policy Parity, Canonical Byte Test Vectors & Re-Audit Brief."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from gpai.attestation.measured_boot import generate_ed25519_keypair
from gpai.common import canonical_json_bytes, sha256_bytes
from gpai.release.policy_diff import (
    OperatingEnvelopeContract,
    TraceTick,
    diff_precomputed_outputs_on_bundle,
    export_incident_bundle,
)
from gpai.systems.bicycle_2d import (
    Bicycle2DConfig,
    Bicycle2DTraceTick,
    export_bicycle2d_incident_bundle,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
GO_VERIFIER = REPO_ROOT / "native" / "gpai_oif_verifier" / "gpai-oif-verify"
VECTORS_PATH = REPO_ROOT / "corpus" / "oif_v1_conformance" / "canonical_vectors.json"


class TestV21ZeroPythonAndVectors(unittest.TestCase):
    def test_go_zero_python_diff_policy_1d_and_2d_matches_python(self) -> None:
        if not GO_VERIFIER.is_file():
            self.skipTest("Go verifier not built")
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            priv, pub = generate_ed25519_keypair(p / "root")
            pub_pem = pub.read_text(encoding="utf-8")

            # 1D bundle + outputs
            b1 = p / "b1d.tar.gz"
            ticks1 = [
                TraceTick(step_index=k, obs_time_ms=1000.0 + k * 50.0, now_ms=1010.0 + k * 50.0, position=0.1 * k, velocity=0.1, target_position=0.5, prev_action=0.0)
                for k in range(4)
            ]
            export_incident_bundle(ticks=ticks1, envelope=OperatingEnvelopeContract(workcell_id="café-1d"), output_path=b1, private_key_path=priv)
            base1 = p / "base1.jsonl"
            bad1 = p / "bad1.jsonl"
            base1.write_text("\n".join(json.dumps({"step_index": k, "proposed_action": 0.2}) for k in range(4)) + "\n", encoding="utf-8")
            bad1.write_text("\n".join(json.dumps({"step_index": k, "proposed_action": 9.5 if k == 2 else 0.2}) for k in range(4)) + "\n", encoding="utf-8")

            py1 = diff_precomputed_outputs_on_bundle(bundle_path=b1, baseline_outputs_path=base1, candidate_outputs_path=bad1, trusted_public_key_pem=pub_pem)
            go1 = subprocess.run(
                [str(GO_VERIFIER), "diff-policy", "--bundle", str(b1), "--baseline-outputs", str(base1), "--candidate-outputs", str(bad1), "--pubkey", str(pub)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(go1.returncode, 1)
            go1_j = json.loads(go1.stdout)
            self.assertEqual(go1_j["regression_detected"], py1.regression_detected)
            self.assertEqual(go1_j["new_candidate_interventions"], py1.new_candidate_interventions)
            self.assertEqual(go1_j["first_divergence"]["step_index"], 2)

            # 2D bicycle bundle + outputs
            b2 = p / "b2d.tar.gz"
            ticks2 = [
                Bicycle2DTraceTick(step_index=k, obs_time_ms=1000.0 + k * 50.0, now_ms=1010.0 + k * 50.0, x=10.0 + k * 0.4, y=0.2, yaw=0.0, v=6.0, prev_accel=0.0, prev_steer=0.0)
                for k in range(4)
            ]
            export_bicycle2d_incident_bundle(ticks=ticks2, cfg=Bicycle2DConfig(), output_path=b2, private_key_path=priv)
            base2 = p / "base2.jsonl"
            bad2 = p / "bad2.jsonl"
            base2.write_text("\n".join(json.dumps({"step_index": k, "proposed_accel": 0.2, "proposed_steer": 0.0}) for k in range(4)) + "\n", encoding="utf-8")
            bad2.write_text("\n".join(json.dumps({"step_index": k, "proposed_accel": 9.0 if k == 1 else 0.2, "proposed_steer": 0.0}) for k in range(4)) + "\n", encoding="utf-8")

            py2 = diff_precomputed_outputs_on_bundle(bundle_path=b2, baseline_outputs_path=base2, candidate_outputs_path=bad2, trusted_public_key_pem=pub_pem)
            go2 = subprocess.run(
                [str(GO_VERIFIER), "diff-policy", "--bundle", str(b2), "--baseline-outputs", str(base2), "--candidate-outputs", str(bad2), "--pubkey", str(pub)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(go2.returncode, 1)
            go2_j = json.loads(go2.stdout)
            self.assertEqual(go2_j["regression_detected"], py2.regression_detected)
            self.assertEqual(go2_j["new_candidate_interventions"], py2.new_candidate_interventions)
            self.assertEqual(go2_j["first_divergence"]["step_index"], 1)

    def test_canonical_byte_test_vectors_and_reaudit_brief_exist(self) -> None:
        self.assertTrue(VECTORS_PATH.is_file())
        vecs = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(vecs["vectors"]), 5)
        for v in vecs["vectors"]:
            raw = canonical_json_bytes(v["input"])
            self.assertEqual(raw.decode("utf-8"), v["expected_canonical_utf8"])
            self.assertEqual(sha256_bytes(raw), v["expected_sha256"])
        self.assertTrue((REPO_ROOT / "docs" / "REAUDIT_BRIEF_V21.md").is_file())
        action_txt = (REPO_ROOT / ".github" / "actions" / "gpai-policy-gate" / "action.yml").read_text(encoding="utf-8")
        self.assertIn("zero-python", action_txt)
        self.assertIn("comment-on-pr", action_txt)


if __name__ == "__main__":
    unittest.main()
