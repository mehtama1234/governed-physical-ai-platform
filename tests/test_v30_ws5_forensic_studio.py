"""v30.0.0 Workstream 5 Tests: Multi-Embodiment Forensic Web Studio (Zero-CDN Offline Inspector)."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import re
import tarfile
import tempfile
import unittest

from gpai.qualification.oif_inspector import write_oif_inspector_html
from gpai.release.policy_diff import verify_incident_bundle


class TestV30WS5ForensicStudio(unittest.TestCase):
    def test_forensic_studio_zero_cdn_controls_and_3d_isometric_renderer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            html_path = write_oif_inspector_html(Path(tmp) / "inspector.html")
            txt = html_path.read_text(encoding="utf-8")

            # Zero external CDN / script / stylesheet references
            low = txt.lower()
            self.assertNotIn("https://cdn", low)
            self.assertNotIn("http://cdn", low)
            self.assertNotIn("unpkg.com", low)
            self.assertNotIn("jsdelivr", low)
            self.assertNotIn("<script src=", low)

            # Existing v19/v20/v25 WebCrypto + 2D/1D inspector features preserved
            self.assertIn("DecompressionStream", txt)
            self.assertIn("crypto.subtle.digest", txt)
            self.assertIn("crypto.subtle.verify", txt)
            self.assertIn("Ed25519", txt)
            self.assertIn("trusted_root", txt)
            self.assertIn("loadSampleBtn", txt)
            self.assertIn("Recorded 2D Planar Trajectory", txt)
            self.assertIn("Recorded 1D Trajectory", txt)

            # New v30.0.0 Workstream 5 features
            self.assertIn('<input type="range" id="tickScrubber"', txt)
            self.assertIn("loadArm6DOFSampleBtn", txt)
            self.assertIn("drawArm6DOFIsometric", txt)
            self.assertIn("fk6DOF", txt)
            self.assertIn("3D Isometric 6-DOF Manipulator", txt)
            self.assertIn("ISO/TS 15066 SAFETY BAR", txt)
            self.assertIn("Hash-Chain Entry", txt)

    def test_both_embedded_signed_2d_and_6dof_samples_verify_as_trusted_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            html_path = write_oif_inspector_html(p / "inspector.html")
            txt = html_path.read_text(encoding="utf-8")

            # 1. Verify embedded signed 2D Bicycle sample
            m_2d_b64 = re.search(r'EMBEDDED_SAMPLE_B64 = "([^"]+)"', txt)
            m_2d_pem = re.search(r'EMBEDDED_SAMPLE_PEM = ("[^"]+");', txt)
            self.assertIsNotNone(m_2d_b64)
            self.assertIsNotNone(m_2d_pem)
            b2d_path = p / "embedded_2d.tar.gz"
            b2d_path.write_bytes(base64.b64decode(m_2d_b64.group(1)))
            pub_2d = json.loads(m_2d_pem.group(1))
            ver_2d = verify_incident_bundle(b2d_path, trusted_public_key_pem=pub_2d)
            self.assertTrue(ver_2d.verified, msg=f"Embedded 2D sample failed: {ver_2d.reasons}")
            self.assertEqual(ver_2d.signer_trust, "trusted_root")

            # 2. Verify embedded signed 6-DOF Manipulator sample
            m_6d_b64 = re.search(r'EMBEDDED_ARM6DOF_SAMPLE_B64 = "([^"]+)"', txt)
            m_6d_pem = re.search(r'EMBEDDED_ARM6DOF_SAMPLE_PEM = ("[^"]+");', txt)
            self.assertIsNotNone(m_6d_b64)
            self.assertIsNotNone(m_6d_pem)
            b6d_path = p / "embedded_6dof.tar.gz"
            b6d_path.write_bytes(base64.b64decode(m_6d_b64.group(1)))
            pub_6d = json.loads(m_6d_pem.group(1))
            ver_6d = verify_incident_bundle(b6d_path, trusted_public_key_pem=pub_6d)
            self.assertTrue(ver_6d.verified, msg=f"Embedded 6-DOF sample failed: {ver_6d.reasons}")
            self.assertEqual(ver_6d.signer_trust, "trusted_root")
            self.assertGreaterEqual(ver_6d.tick_count, 10)

            # Inspect 6-DOF archive contents: claim_boundary, embodiment, and 6-DOF joint angles
            with tarfile.open(b6d_path, mode="r:gz") as tf:
                manifest = json.loads(tf.extractfile("MANIFEST.sha256.json").read().decode("utf-8"))
                envelope = json.loads(tf.extractfile("envelope.json").read().decode("utf-8"))
                trace_lines = [
                    json.loads(ln)
                    for ln in tf.extractfile("trace.jsonl").read().decode("utf-8").splitlines()
                    if ln.strip()
                ]
            self.assertIs(manifest["claim_boundary"]["physical_execution_authorized"], False)
            self.assertEqual(envelope["embodiment"], "arm_6dof")
            self.assertEqual(len(trace_lines), ver_6d.tick_count)
            first = trace_lines[0]
            self.assertEqual(len(first["q"]), 6)
            self.assertEqual(len(first["qdot"]), 6)
            self.assertEqual(len(first["human_xyz"]), 3)
            self.assertIn("min_distance_m", first)
            self.assertIn("protective_separation_m", first)
            self.assertIn("barrier_value_m", first)
            self.assertIn("entry_hash", first)


if __name__ == "__main__":
    unittest.main()
