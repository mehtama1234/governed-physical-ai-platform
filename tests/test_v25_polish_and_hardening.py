"""v25.0.0 Tests: Adversarial Fail-Closed Hardening & 1-Click Offline 2D Inspector Verification."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import re
import struct
import tempfile
import unittest

from gpai import (
    ingest_opengigaflow_to_oif,
    ingest_raceline_csv_to_oif,
    verify_incident_bundle,
)
from gpai.qualification.oif_inspector import write_oif_inspector_html


class TestV25PolishAndHardening(unittest.TestCase):
    def test_bin_and_raceline_parsers_fail_closed_on_malformed_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            # 1. Truncated .bin header
            trunc = p / "trunc.bin"
            trunc.write_bytes(b"\x01\x00\x00")
            with self.assertRaises(ValueError):
                ingest_opengigaflow_to_oif(replay_path=trunc, output_path=p / "out1.tar.gz")

            # 2. Negative agent count in .bin
            neg = p / "neg.bin"
            neg.write_bytes(struct.pack("<iiii", -5, 0, 0, 0))
            with self.assertRaises(ValueError):
                ingest_opengigaflow_to_oif(replay_path=neg, output_path=p / "out2.tar.gz")

            # 3. Huge trajectory length in .bin
            huge = p / "huge.bin"
            huge.write_bytes(struct.pack("<iiii", 1, 0, 0, 0) + struct.pack("<iii", 0, 1, 9_999_999))
            with self.assertRaises(ValueError):
                ingest_opengigaflow_to_oif(replay_path=huge, output_path=p / "out3.tar.gz")

            # 4. NaN in raceline CSV
            bad_csv = p / "nan_raceline.csv"
            bad_csv.write_text("# s;x;y;psi;kappa;vx;ax\n0.0;1.0;nan;0.0;0.0;5.0;0.0\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                ingest_raceline_csv_to_oif(csv_path=bad_csv, output_path=p / "out4.tar.gz")

    def test_inspector_html_embeds_valid_signed_2d_bundle_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            html_path = write_oif_inspector_html(p / "inspector.html")
            txt = html_path.read_text(encoding="utf-8")
            self.assertIn("loadSampleBtn", txt)
            self.assertIn("Recorded 2D Planar Trajectory", txt)
            self.assertNotIn("https://cdn", txt.lower())
            self.assertNotIn("http://cdn", txt.lower())

            m_b64 = re.search(r'EMBEDDED_SAMPLE_B64 = "([^"]+)"', txt)
            m_pem = re.search(r"EMBEDDED_SAMPLE_PEM = (\"[^\"]+\");", txt)
            self.assertIsNotNone(m_b64)
            self.assertIsNotNone(m_pem)
            bundle_path = p / "embedded.tar.gz"
            bundle_path.write_bytes(base64.b64decode(m_b64.group(1)))
            pub_pem = json.loads(m_pem.group(1))
            ver = verify_incident_bundle(bundle_path, trusted_public_key_pem=pub_pem)
            self.assertTrue(ver.verified, msg=f"Embedded sample failed verification: {ver.reasons}")
            self.assertEqual(ver.signer_trust, "trusted_root")


if __name__ == "__main__":
    unittest.main()
