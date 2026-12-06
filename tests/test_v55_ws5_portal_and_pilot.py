"""v55.0.0 Workstream 5 Tests: 8-Embodiment Benchmark Portal, Conformal Calibration, Live Sidecar & Cross-Portfolio Examples."""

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
    get_v50_benchmark_portal_data,
    get_v55_benchmark_portal_data,
    render_benchmark_portal_html,
    write_benchmark_portal_html,
)


class TestV55WS5PortalAndPilot(unittest.TestCase):
    def test_v55_structured_portal_data_contract(self) -> None:
        v55 = get_v55_benchmark_portal_data()
        self.assertEqual(v55["schema"], "gpai.benchmark_portal.v55")
        self.assertEqual(v55["version"], "55.0.0")
        self.assertEqual(v55["embodiment_count"], 8)
        self.assertEqual(len(v55["embodiments"]), 8)
        self.assertIn("Surgical Micro-Manipulation Shield", v55["embodiments"])
        self.assertIs(v55["physical_execution_authorized"], False)
        self.assertIs(v55["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v55["tracks"]), 18)

        # 8th Embodiment: Surgical Micro-Manipulation Shield
        surgical = v55["surgical_micro"]
        self.assertIn("IEC 60601", surgical["standards"])
        self.assertIn("ISO 13482", surgical["standards"])
        self.assertEqual(surgical["parity_languages"], "Python == C99 == Rust == Go")
        self.assertEqual(surgical["disagreements"], 0)
        self.assertGreaterEqual(surgical["parity_cases"], 5000)
        self.assertTrue(surgical["virtual_fixture_cbf_sub_mm"])
        self.assertLess(surgical["fixture_precision_mm"], 1.0)
        self.assertGreater(surgical["tip_contact_force_cap_n"], 0.0)
        self.assertTrue(surgical["tremor_suppression"])
        self.assertTrue(surgical["certified"])
        self.assertIs(surgical["physical_execution_authorized"], False)

        # Split-Conformal & Adaptive Conformal Calibration
        conformal = v55["conformal_calibration"]
        self.assertTrue(conformal["finite_sample_guarantee"])
        self.assertTrue(conformal["aci_shift_fail_closed"])
        self.assertEqual(conformal["fail_open_count"], 0)
        self.assertGreaterEqual(conformal["empirical_coverage"], conformal["target_coverage"])
        self.assertTrue(conformal["certified"])
        self.assertIs(conformal["physical_execution_authorized"], False)

        # Zero-Dep Live Safety Sidecar
        sidecar = v55["safety_sidecar"]
        self.assertTrue(sidecar["zero_dependency"])
        self.assertEqual(sidecar["protocol"], "HTTP/JSON")
        self.assertEqual(sidecar["openapi_version"], "3.1")
        self.assertEqual(sidecar["metrics_endpoint"], "/metrics")
        self.assertEqual(sidecar["metrics_format"], "Prometheus")
        self.assertEqual(sidecar["fail_open_count"], 0)
        self.assertTrue(sidecar["certified"])
        self.assertIs(sidecar["physical_execution_authorized"], False)

        # Backwards compatibility with v35, v40, v50 helpers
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

    def test_v55_html_contains_all_new_sections_nav_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v55.0.0", txt)
            self.assertIn("8 Embodiments", txt)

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
                msg="External HTTP/HTTPS script or stylesheet link detected in v55 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v55 Scorecards panel
            self.assertIn('id="v55AssurancePanel"', txt)

            # 8th Embodiment: Surgical Micro-Manipulation Shield
            self.assertIn('id="section-surgical-micro"', txt)
            self.assertIn('id="scorecardSurgicalMicro"', txt)
            self.assertIn("Surgical Micro-Manipulation Shield", txt)
            self.assertIn("IEC 60601", txt)
            self.assertIn("ISO 13482", txt)
            self.assertIn("Py == C99 == Rust == Go", txt)
            self.assertIn("Virtual Fixture CBF", txt)
            self.assertIn("contact-force cap", low)
            self.assertIn("tremor suppression", low)
            self.assertIn('data-filter="surgical"', txt)

            # Split-Conformal & Adaptive Conformal Calibration
            self.assertIn('id="section-conformal-calibration"', txt)
            self.assertIn('id="scorecardConformalCalibration"', txt)
            self.assertIn("Split-Conformal", txt)
            self.assertIn("Adaptive Conformal", txt)
            self.assertIn("1 - alpha", txt)
            self.assertIn("finite-sample", low)
            self.assertIn("ACI", txt)
            self.assertIn("distribution-shift", low)
            self.assertIn('data-filter="conformal"', txt)

            # Zero-Dep Live Safety Sidecar
            self.assertIn('id="section-safety-sidecar"', txt)
            self.assertIn('id="scorecardSafetySidecar"', txt)
            self.assertIn("Zero-Dep Live Safety Sidecar", txt)
            self.assertIn("HTTP/JSON", txt)
            self.assertIn("OpenAPI 3.1", txt)
            self.assertIn("Prometheus", txt)
            self.assertIn("/metrics", txt)
            self.assertIn("0 fail-open", low)
            self.assertIn('data-filter="sidecar"', txt)

            # Inline v55 metadata JSON block (plus preserved v40 and v50 blocks)
            match_v55 = re.search(
                r'<script type="application/json" id="gpaiPortalMetadataV55">(.*?)</script>',
                txt,
                flags=re.DOTALL,
            )
            self.assertIsNotNone(match_v55, "Missing inline #gpaiPortalMetadataV55 JSON block")
            assert match_v55 is not None
            meta_v55 = json.loads(match_v55.group(1))
            self.assertEqual(meta_v55["schema"], "gpai.benchmark_portal.v55")
            self.assertEqual(meta_v55["version"], "55.0.0")
            self.assertEqual(meta_v55["embodiment_count"], 8)
            self.assertIs(meta_v55["physical_execution_authorized"], False)

    def test_committed_site_benchmarks_html_is_up_to_date_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v55.0.0", txt)
        self.assertIn("8 Embodiments", txt)
        self.assertIn("Surgical Micro-Manipulation Shield", txt)
        self.assertIn("Split-Conformal", txt)
        self.assertIn("Zero-Dep Live Safety Sidecar", txt)
        self.assertIn("OpenAPI 3.1", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )

    def test_cross_portfolio_v55_vla_and_sim2real_examples(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        portfolio_root = repo_root.parent
        env = dict(os.environ)
        env["PYTHONPATH"] = str(repo_root / "src")

        for sibling in ("physical-ai-lab", "robot-autonomy-lab"):
            script = portfolio_root / sibling / "examples" / "gpai_v55_vla_and_sim2real.py"
            if not script.is_file():
                continue
            proc = subprocess.run(
                [sys.executable, str(script)],
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"{script} failed with rc={proc.returncode}\nstderr={proc.stderr}",
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["source_repo"], sibling)
            self.assertEqual(payload["version"], "55.0.0")
            self.assertIs(payload["physical_execution_authorized"], False)
            self.assertTrue(payload["vla_firewall"]["all_attacks_blocked"])
            self.assertEqual(payload["vla_firewall"]["fail_open_count"], 0)
            self.assertTrue(payload["sim2real_stress"]["all_embodiments_certified"])
            self.assertEqual(payload["sim2real_stress"]["total_unshielded_escapes"], 0)
            self.assertEqual(payload["benchmark_portal"]["embodiment_count"], 8)


if __name__ == "__main__":
    unittest.main()
