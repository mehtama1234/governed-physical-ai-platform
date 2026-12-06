"""v60.0.0 Workstream 5 Tests: 9-Embodiment Benchmark Portal, Safety Fuzzer, Chaos Resilience & External Pilot."""

from __future__ import annotations

import json
from pathlib import Path
import re
import tempfile
import unittest

from gpai.qualification.benchmark_portal import (
    get_benchmark_portal_data,
    get_v40_benchmark_portal_data,
    get_v50_benchmark_portal_data,
    get_v55_benchmark_portal_data,
    get_v60_benchmark_portal_data,
    render_benchmark_portal_html,
    write_benchmark_portal_html,
)


class TestV60WS5PortalAndPilot(unittest.TestCase):
    def test_v60_structured_portal_data_contract(self) -> None:
        v60 = get_v60_benchmark_portal_data()
        self.assertEqual(v60["schema"], "gpai.benchmark_portal.v60")
        self.assertEqual(v60["version"], "60.0.0")
        self.assertEqual(v60["embodiment_count"], 9)
        self.assertEqual(len(v60["embodiments"]), 9)
        self.assertIn("Orbital / Space RPO Docking Shield", v60["embodiments"])
        self.assertIs(v60["physical_execution_authorized"], False)
        self.assertIs(v60["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v60["tracks"]), 21)

        # 9th Embodiment: Orbital / Space RPO Docking Shield
        orbital = v60["orbital_rpo"]
        self.assertIn("NASA-STD-8719", orbital["standards"])
        self.assertIn("ECSS", orbital["standards"])
        self.assertEqual(orbital["parity_languages"], "Python == C99 == Rust == Go")
        self.assertEqual(orbital["disagreements"], 0)
        self.assertGreaterEqual(orbital["parity_cases"], 5000)
        self.assertTrue(orbital["koz_cbf"])
        self.assertTrue(orbital["approach_cone_cbf"])
        self.assertTrue(orbital["low_fuel_cam_retreat"])
        self.assertTrue(orbital["certified"])
        self.assertIs(orbital["physical_execution_authorized"], False)

        # Boundary-Guided Adversarial Safety Fuzzer
        fuzzer = v60["safety_fuzzer"]
        self.assertGreaterEqual(fuzzer["mutations_executed"], 2400)
        self.assertEqual(fuzzer["crashes"], 0)
        self.assertEqual(fuzzer["fail_open_count"], 0)
        self.assertTrue(fuzzer["certified"])
        self.assertIs(fuzzer["physical_execution_authorized"], False)

        # Compound Hardware-Fault Chaos Resilience
        chaos = v60["chaos_resilience"]
        self.assertEqual(chaos["fail_open_count"], 0)
        self.assertTrue(chaos["signed_oif_v2"])
        self.assertTrue(chaos["recovery_verified"])
        self.assertTrue(chaos["certified"])
        self.assertIs(chaos["physical_execution_authorized"], False)

        # Backwards compatibility with v35, v40, v50, v55 helpers
        v55 = get_v55_benchmark_portal_data()
        self.assertEqual(v55["schema"], "gpai.benchmark_portal.v55")
        self.assertEqual(v55["version"], "55.0.0")
        self.assertEqual(v55["embodiment_count"], 8)
        self.assertIs(v55["physical_execution_authorized"], False)

        v50 = get_v50_benchmark_portal_data()
        self.assertEqual(v50["schema"], "gpai.benchmark_portal.v50")
        self.assertEqual(v50["version"], "50.0.0")
        self.assertEqual(v50["embodiment_count"], 7)
        self.assertIs(v50["physical_execution_authorized"], False)

        v40 = get_v40_benchmark_portal_data()
        self.assertEqual(v40["version"], "40.0.0")
        self.assertEqual(v40["embodiment_count"], 5)
        self.assertIs(v40["physical_execution_authorized"], False)

        v35 = get_benchmark_portal_data()
        self.assertEqual(v35["version"], "35.0.0")
        self.assertIs(v35["claim_boundary"]["physical_execution_authorized"], False)

    def test_v60_html_contains_all_9_embodiments_scorecards_nav_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v60.0.0", txt)
            self.assertIn("9 Embodiments", txt)

            # Unified relative nav links
            self.assertIn('id="unifiedNavBar"', txt)
            self.assertIn('href="./index.html"', txt)
            self.assertIn('href="./inspector.html"', txt)
            self.assertIn('href="./benchmarks.html"', txt)

            # ZERO external CDN links & no local path leaks
            self.assertNotIn("https://cdn", low)
            self.assertNotIn("http://cdn", low)
            self.assertNotIn("unpkg.com", low)
            self.assertNotIn("jsdelivr", low)
            self.assertNotIn("<script src=", low)
            self.assertIsNone(
                re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
                msg="External HTTP/HTTPS script or stylesheet link detected in v60 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # All 9 embodiment sections present
            for sec_id in (
                "section-workcell-1d",
                "section-bicycle-2d",
                "section-arm-6dof",
                "section-humanoid-quadruped",
                "section-quadrotor-3d",
                "section-swarm-cbf",
                "section-subsea-auv-3d",
                "section-surgical-micro",
                "section-orbital-rpo",
            ):
                self.assertIn(f'id="{sec_id}"', txt)

            # v60 Scorecards panel
            self.assertIn('id="v60AssurancePanel"', txt)

            # 9th Embodiment: Orbital / Space RPO Docking Shield
            self.assertIn('id="scorecardOrbitalRpo"', txt)
            self.assertIn("Orbital / Space RPO Docking Shield", txt)
            self.assertIn("NASA-STD-8719", txt)
            self.assertIn("ECSS", txt)
            self.assertIn("Py == C99 == Rust == Go", txt)
            self.assertIn("Keep-Out-Zone", txt)
            self.assertIn("Approach-Cone CBF", txt)
            self.assertIn("low-fuel CAM retreat", txt)
            self.assertIn('data-filter="orbital"', txt)

            # Boundary-Guided Adversarial Safety Fuzzer
            self.assertIn('id="section-safety-fuzzer"', txt)
            self.assertIn('id="scorecardSafetyFuzzer"', txt)
            self.assertIn("Boundary-Guided Adversarial Safety Fuzzer", txt)
            self.assertIn("2,400+", txt)
            self.assertIn("IEEE-754", txt)
            self.assertIn("prompt-injection", low)
            self.assertIn("0 crashes", low)
            self.assertIn("0 fail-open", low)
            self.assertIn('data-filter="fuzzer"', txt)

            # Compound Hardware-Fault Chaos Resilience
            self.assertIn('id="section-chaos-resilience"', txt)
            self.assertIn('id="scorecardChaosResilience"', txt)
            self.assertIn("Compound Hardware-Fault Chaos Resilience", txt)
            self.assertIn("HIL CAN-FD/EtherCAT", txt)
            self.assertIn("Zero-Trust KMS", txt)
            self.assertIn("Sidecar", txt)
            self.assertIn("Signed OIF-v2", txt)
            self.assertIn('data-filter="chaos"', txt)

            # Inline v60 metadata JSON block (plus preserved v40, v50, v55 blocks)
            for block_id, expected_ver, expected_count in (
                ("gpaiPortalMetadata", "40.0.0", 5),
                ("gpaiPortalMetadataV50", "50.0.0", 7),
                ("gpaiPortalMetadataV55", "55.0.0", 8),
                ("gpaiPortalMetadataV60", "60.0.0", 9),
            ):
                match = re.search(
                    rf'<script type="application/json" id="{block_id}">(.*?)</script>',
                    txt,
                    flags=re.DOTALL,
                )
                self.assertIsNotNone(match, f"Missing inline #{block_id} JSON block")
                assert match is not None
                meta = json.loads(match.group(1))
                self.assertEqual(meta["version"], expected_ver)
                self.assertEqual(meta["embodiment_count"], expected_count)
                self.assertIs(meta["physical_execution_authorized"], False)

    def test_committed_site_benchmarks_html_is_up_to_date_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v60.0.0", txt)
        self.assertIn("9 Embodiments", txt)
        self.assertIn("Orbital / Space RPO Docking Shield", txt)
        self.assertIn("Boundary-Guided Adversarial Safety Fuzzer", txt)
        self.assertIn("Compound Hardware-Fault Chaos Resilience", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
