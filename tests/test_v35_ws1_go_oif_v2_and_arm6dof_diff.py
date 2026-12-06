"""Workstream 1 (GPAI v35.0.0): Native Go OIF-v2 Verifier & 6-DOF Policy-Diff parity tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from gpai.release.oif_v2_ingest import verify_oif_v2_bundle

REPO_ROOT = Path(__file__).resolve().parent.parent
GO_VERIFIER_DIR = REPO_ROOT / "native" / "gpai_oif_verifier"
CORPUS_DIR = REPO_ROOT / "corpus" / "oif_v2_conformance"


@unittest.skipUnless(shutil.which("go") is not None, "Go toolchain not installed")
class TestV35WS1GoOIFv2AndArm6DOFDiff(unittest.TestCase):
    def test_go_vet_passes(self) -> None:
        proc = subprocess.run(
            ["go", "vet", "./..."],
            cwd=GO_VERIFIER_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            msg=f"go vet failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )

    def test_go_oif_v2_and_arm6dof_diff_tests_and_python_parity(self) -> None:
        matrix = json.loads((CORPUS_DIR / "expected_verdicts.json").read_text(encoding="utf-8"))
        cases = matrix["cases"]
        self.assertEqual(len(cases), 4)

        trusted_pub_pem = (CORPUS_DIR / "trusted_root.pub.pem").read_text(encoding="utf-8")

        with tempfile.TemporaryDirectory() as tmp_dir:
            verdict_out = Path(tmp_dir) / "go_oif_v2_verdicts.json"
            env = dict(os.environ)
            env["GPAI_OIF_V2_VERDICT_OUT"] = str(verdict_out)

            proc = subprocess.run(
                [
                    "go",
                    "test",
                    "-v",
                    "-race",
                    "-count=1",
                    "-run",
                    "TestOIFv2|TestArm6DOFDiff",
                    "./...",
                ],
                cwd=GO_VERIFIER_DIR,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"go test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )
            self.assertIn("TestOIFv2ConformanceCorpusMatrix", proc.stdout)
            self.assertIn("TestArm6DOFDiffPolicyIdenticalAndRegressed", proc.stdout)

            self.assertTrue(verdict_out.exists(), "Go test did not emit OIF-v2 verdict JSON")
            go_verdicts = json.loads(verdict_out.read_text(encoding="utf-8"))
            self.assertEqual(set(go_verdicts.keys()), {c["bundle"] for c in cases})

            for case in cases:
                bundle_name = case["bundle"]
                bundle_path = CORPUS_DIR / bundle_name
                pub_pem = trusted_pub_pem if case["check_sig"] else None

                py_res = verify_oif_v2_bundle(bundle_path, trusted_public_key_pem=pub_pem)
                go_res = go_verdicts[bundle_name]

                self.assertFalse(py_res.physical_execution_authorized)
                self.assertEqual(py_res.verified, case["expected_verified"], msg=bundle_name)
                self.assertEqual(go_res["verified"], py_res.verified, msg=bundle_name)
                self.assertEqual(go_res["manifest_valid"], py_res.manifest_valid, msg=bundle_name)
                self.assertEqual(go_res["archive_integrity"], py_res.archive_integrity, msg=bundle_name)
                self.assertEqual(go_res["format_validity"], py_res.format_validity, msg=bundle_name)
                self.assertEqual(go_res["signature_checked"], py_res.signature_checked, msg=bundle_name)
                self.assertEqual(go_res["signature_valid"], py_res.signature_valid, msg=bundle_name)
                self.assertEqual(go_res["signature_validity"], py_res.signature_validity, msg=bundle_name)
                self.assertEqual(go_res["signer_trust"], py_res.signer_trust, msg=bundle_name)
                self.assertEqual(go_res["tick_count"], py_res.tick_count, msg=bundle_name)
                self.assertEqual(go_res["envelope_sha256"], py_res.envelope_sha256, msg=bundle_name)
                self.assertEqual(list(go_res["reasons"]), list(py_res.reasons), msg=bundle_name)

                if case["expected_rule"] is not None:
                    self.assertIn(case["expected_rule"], py_res.reasons, msg=bundle_name)
                    self.assertIn(case["expected_rule"], go_res["reasons"], msg=bundle_name)


if __name__ == "__main__":
    unittest.main()
