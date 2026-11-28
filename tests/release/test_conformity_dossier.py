"""Tests for Automated Regulatory Conformity Dossier & Offline Verifier (ADR-007)."""

from __future__ import annotations

import copy
from pathlib import Path
import tempfile
import unittest

from gpai.release import (
    generate_conformity_dossier,
    verify_conformity_dossier,
    verify_conformity_dossier_file,
)


REPO_ROOT = Path(__file__).resolve().parents[2]


class TestConformityDossier(unittest.TestCase):
    def test_generate_and_verify_dossier_detects_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "conformity_dossier.json"
            dossier = generate_conformity_dossier(repo_root=REPO_ROOT, output_path=out_path)
            self.assertTrue(out_path.is_file())

            res = verify_conformity_dossier(dossier)
            self.assertTrue(res.verified, f"Verification failed: {res}")
            self.assertTrue(res.signature_valid)
            self.assertTrue(res.merkle_proof_valid)
            self.assertTrue(res.all_frameworks_passed)
            self.assertTrue(res.claim_boundary_preserved)

            file_res = verify_conformity_dossier_file(out_path)
            self.assertTrue(file_res["verified"])

            # Tampering with claim boundary must fail both signature & claim checks
            tampered = copy.deepcopy(dossier)
            tampered["claim_boundary"]["physical_execution_authorized"] = True
            bad = verify_conformity_dossier(tampered)
            self.assertFalse(bad.verified)
            self.assertFalse(bad.signature_valid)
            self.assertFalse(bad.claim_boundary_preserved)


if __name__ == "__main__":
    unittest.main()
