"""Tests for Public-Key Ed25519 Measured-Boot Attestation (ADR-012)."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from gpai.attestation import (
    create_attestation_quote,
    generate_ed25519_keypair,
    verify_attestation_quote,
)


REPO_ROOT = Path(__file__).resolve().parents[2]


class TestMeasuredBootAttestation(unittest.TestCase):
    def test_ed25519_public_key_verification_wrong_key_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            priv, pub = generate_ed25519_keypair(tdir / "k1")
            _, wrong_pub = generate_ed25519_keypair(tdir / "k2")

            quote = create_attestation_quote(
                repo_root=REPO_ROOT,
                asset_id="cell-attested-01",
                private_key_path=priv,
                nonce="boot-42",
                output_path=tdir / "quote.json",
            )
            self.assertEqual(quote.algorithm, "Ed25519")
            self.assertFalse(quote.claim_boundary_physical_authorized)

            # 1. Valid public-key + live PCR verification
            ok = verify_attestation_quote(quote, public_key_path=pub, repo_root=REPO_ROOT)
            self.assertTrue(ok.verified, f"Expected verified: {ok}")
            self.assertTrue(ok.signature_valid)
            self.assertTrue(ok.pcr_live_match)

            # 2. Wrong public key fails closed
            bad_key = verify_attestation_quote(quote, public_key_path=wrong_pub, repo_root=REPO_ROOT)
            self.assertFalse(bad_key.verified)
            self.assertFalse(bad_key.signature_valid)

            # 3. Tampered PCR hash fails closed
            tampered = replace(quote, pcr_root_sha256="0" * 64)
            bad_pcr = verify_attestation_quote(tampered, public_key_path=pub, repo_root=REPO_ROOT)
            self.assertFalse(bad_pcr.verified)
            self.assertFalse(bad_pcr.signature_valid)
            self.assertFalse(bad_pcr.pcr_live_match)


if __name__ == "__main__":
    unittest.main()
