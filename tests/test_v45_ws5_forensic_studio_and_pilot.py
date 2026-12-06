"""v45.0.0 Workstream 5 Tests: Upgraded Offline Forensic Web Studio (Quadrotor 3D + Swarm + Unified Nav)."""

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


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestV45WS5ForensicStudioAndPilot(unittest.TestCase):
    def _assert_studio_html_invariants(self, txt: str) -> None:
        # 1. Unified relative navigation links matching benchmarks.html
        self.assertIn('href="./index.html"', txt)
        self.assertIn('href="./inspector.html"', txt)
        self.assertIn('href="./benchmarks.html"', txt)

        # 2. ZERO external CDN <script> or <link> tags (http:// or https://)
        self.assertIsNone(re.search(r"<script[^>]+src\s*=\s*['\"]?https?://", txt, re.IGNORECASE))
        self.assertIsNone(re.search(r"<link[^>]+href\s*=\s*['\"]?https?://", txt, re.IGNORECASE))
        self.assertNotIn("http://", txt.lower())
        self.assertNotIn("https://", txt.lower())

        # 3. Quadrotor 3D + Multi-Robot Swarm canvas rendering hooks & 1-click signed Quadrotor 3D sample
        self.assertIn("drawQuadrotor3DIsometric", txt)
        self.assertIn("drawSwarmTopDown", txt)
        self.assertIn("isQuad3DTick", txt)
        self.assertIn("isSwarmTick", txt)
        self.assertIn("loadSampleQuad3D", txt)
        self.assertIn("loadQuad3DSampleBtn", txt)
        self.assertIn("QUADROTOR 3D AERIAL CBF", txt)
        self.assertIn("SWARM DECONFLICTION HUD", txt)
        self.assertIn("3D Isometric Quadrotor Aerial Geofence & Obstacle CBF Trajectory", txt)
        self.assertIn("Multi-Robot Swarm Deconfliction (Top-Down X-Y CBF Safety Bubbles)", txt)

        # 4. Safety claim boundary clearly displayed
        self.assertIn('"physical_execution_authorized": false', txt)

    def test_generated_forensic_studio_html_and_embedded_quad3d_sample_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            html_path = write_oif_inspector_html(p / "inspector.html")
            txt = html_path.read_text(encoding="utf-8")
            self._assert_studio_html_invariants(txt)

            # Extract and cryptographically verify the embedded signed Quadrotor 3D sample
            m_q3_b64 = re.search(r'EMBEDDED_QUAD3D_SAMPLE_B64 = "([^"]+)"', txt)
            m_q3_pem = re.search(r'EMBEDDED_QUAD3D_SAMPLE_PEM = ("[^"]+");', txt)
            self.assertIsNotNone(m_q3_b64)
            self.assertIsNotNone(m_q3_pem)

            q3_bundle = p / "embedded_quad3d.tar.gz"
            q3_bundle.write_bytes(base64.b64decode(m_q3_b64.group(1)))
            pub_q3 = json.loads(m_q3_pem.group(1))

            ver = verify_incident_bundle(q3_bundle, trusted_public_key_pem=pub_q3)
            self.assertTrue(ver.verified, msg=f"Embedded Quadrotor 3D sample failed: {ver.reasons}")
            self.assertEqual(ver.signer_trust, "trusted_root")
            self.assertGreaterEqual(ver.tick_count, 20)

            with tarfile.open(q3_bundle, mode="r:gz") as tf:
                manifest = json.loads(tf.extractfile("MANIFEST.sha256.json").read().decode("utf-8"))
                envelope = json.loads(tf.extractfile("envelope.json").read().decode("utf-8"))
                trace_lines = [
                    json.loads(ln)
                    for ln in tf.extractfile("trace.jsonl").read().decode("utf-8").splitlines()
                    if ln.strip()
                ]

            self.assertIs(manifest["claim_boundary"]["physical_execution_authorized"], False)
            self.assertEqual(envelope["embodiment"], "quadrotor_3d")
            self.assertEqual(len(trace_lines), ver.tick_count)
            first = trace_lines[0]
            for field in ("x", "y", "z", "vx", "vy", "vz", "prev_ax", "prev_ay", "prev_az", "entry_hash"):
                self.assertIn(field, first)

    def test_regenerated_site_inspector_html_matches_v45_requirements(self) -> None:
        site_html = REPO_ROOT / "site" / "inspector.html"
        self.assertTrue(site_html.is_file(), "site/inspector.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self._assert_studio_html_invariants(txt)


if __name__ == "__main__":
    unittest.main()
