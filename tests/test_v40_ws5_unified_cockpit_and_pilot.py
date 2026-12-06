"""v40.0.0 Workstream 5 Tests: Unified Offline Multi-Embodiment Benchmark Portal & Cross-Portfolio Pilot."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

from gpai.qualification.benchmark_portal import (
    get_benchmark_portal_data,
    get_v40_benchmark_portal_data,
    render_benchmark_portal_html,
    write_benchmark_portal_html,
)


class TestV40WS5UnifiedCockpitAndPilot(unittest.TestCase):
    def test_v40_portal_html_zero_cdn_and_unified_navigation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            returned = write_benchmark_portal_html(out_path)
            self.assertEqual(returned, out_path)
            self.assertTrue(out_path.is_file())

            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Valid HTML5 boilerplate & v40.0.0 title
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn('<meta charset="utf-8">', txt)
            self.assertIn("v40.0.0", txt)

            # Unified Navigation Bar linking all 3 sibling pages with relative paths
            self.assertIn('id="unifiedNavBar"', txt)
            self.assertIn('href="./index.html"', txt)
            self.assertIn('href="./inspector.html"', txt)
            self.assertIn('href="./benchmarks.html"', txt)
            self.assertIn("Executive Cockpit", txt)
            self.assertIn("Forensic Studio", txt)
            self.assertIn("Multi-Embodiment Benchmark Portal", txt)

            # ZERO external CDN links in <script> or <link>
            self.assertNotIn("https://cdn", low)
            self.assertNotIn("http://cdn", low)
            self.assertNotIn("unpkg.com", low)
            self.assertNotIn("jsdelivr", low)
            self.assertNotIn("<script src=", low)
            self.assertIsNone(
                re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
                msg="External HTTP/HTTPS script or stylesheet link detected in v40 portal HTML",
            )

            # No local filesystem path leaks
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

    def test_all_five_embodiments_formal_proofs_and_hil_gateway_present(self) -> None:
        txt = render_benchmark_portal_html()

        # All 5 embodiments present
        self.assertIn('id="section-workcell-1d"', txt)
        self.assertIn('id="section-bicycle-2d"', txt)
        self.assertIn('id="section-arm-6dof"', txt)
        self.assertIn('id="section-humanoid-quadruped"', txt)
        self.assertIn('id="section-quadrotor-3d"', txt)

        # 5th Embodiment — Quadrotor 3D Aerial CBF Shield details
        self.assertIn("Quadrotor 3D Aerial CBF Shield", txt)
        self.assertIn("Py == C99 == Rust == Go", txt)
        self.assertIn("geofence", txt.lower())
        self.assertIn("obstacle", txt.lower())
        self.assertIn("tilt", txt.lower())
        self.assertIn("thrust", txt.lower())
        self.assertIn("reachability", txt.lower())
        self.assertIn('data-filter="quadrotor"', txt)

        # Formal Proof Certificates (SMT-LIB2 & Lean 4) across all 5 embodiments
        self.assertIn('id="section-formal-proofs"', txt)
        self.assertIn('id="formalProofsPanel"', txt)
        self.assertIn("SMT-LIB2", txt)
        self.assertIn("Lean 4", txt)
        self.assertIn('data-filter="proofs"', txt)

        # Zero-Heap C99 HIL Gateway (CAN-FD & EtherCAT PDO) scorecard
        self.assertIn('id="section-hil-gateway"', txt)
        self.assertIn('id="hilGatewayPanel"', txt)
        self.assertIn("CAN-FD", txt)
        self.assertIn("EtherCAT PDO", txt)
        self.assertIn("50 µs", txt)
        self.assertIn("CRC-16-CCITT", txt)
        self.assertIn("Dual-Channel Heartbeat", txt)
        self.assertIn('data-filter="hil"', txt)

    def test_embedded_metadata_and_claim_boundary_always_false(self) -> None:
        txt = render_benchmark_portal_html()
        self.assertIn("physical_execution_authorized: false", txt)

        match = re.search(
            r'<script type="application/json" id="gpaiPortalMetadata">(.*?)</script>',
            txt,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(match, "Missing inline #gpaiPortalMetadata JSON block")
        assert match is not None
        meta = json.loads(match.group(1))
        self.assertEqual(meta["version"], "40.0.0")
        self.assertEqual(meta["embodiment_count"], 5)
        self.assertIs(meta["physical_execution_authorized"], False)

        # Structured v40 data + v35 backwards compatibility
        v40 = get_v40_benchmark_portal_data()
        self.assertEqual(v40["version"], "40.0.0")
        self.assertEqual(v40["embodiment_count"], 5)
        self.assertIs(v40["physical_execution_authorized"], False)
        self.assertIs(v40["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(v40["formal_proofs"]["embodiments_certified"], 5)
        self.assertTrue(v40["hil_gateway"]["wcet_slo_passed"])
        self.assertLess(v40["hil_gateway"]["p99_us"], 50.0)

        v35 = get_benchmark_portal_data()
        self.assertEqual(v35["version"], "35.0.0")
        self.assertIs(v35["claim_boundary"]["physical_execution_authorized"], False)

    def test_cross_portfolio_v40_assurance_examples(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        portfolio_root = repo_root.parent
        env = dict(os.environ)
        env["PYTHONPATH"] = str(repo_root / "src")

        for sibling in ("physical-ai-lab", "robot-autonomy-lab"):
            script = portfolio_root / sibling / "examples" / "gpai_v40_multi_embodiment_assurance.py"
            if not script.is_file():
                continue
            proc = subprocess.run(
                [sys.executable, str(script)],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"{script} failed with rc={proc.returncode}\nstderr={proc.stderr}",
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["source_repo"], sibling)
            self.assertEqual(payload["version"], "40.0.0")
            self.assertIs(payload["physical_execution_authorized"], False)
            self.assertTrue(payload["humanoid_zmp"]["certified"])
            self.assertTrue(payload["federated_fleet_immunity"]["all_checks_passed"])
            self.assertEqual(payload["benchmark_portal"]["embodiment_count"], 5)


if __name__ == "__main__":
    unittest.main()
