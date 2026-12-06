"""v65.0.0 Workstream 5 Tests: Verifiable Physical-AI OS Portal, 9-Embodiment README Matrix & External Pilot."""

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
    get_v65_benchmark_portal_data,
    write_benchmark_portal_html,
)


class TestV65WS5PortalAndPilot(unittest.TestCase):
    def test_v65_structured_portal_data_contract(self) -> None:
        v65 = get_v65_benchmark_portal_data()
        self.assertEqual(v65["schema"], "gpai.benchmark_portal.v65")
        self.assertEqual(v65["version"], "65.0.0")
        self.assertEqual(v65["embodiment_count"], 9)
        self.assertEqual(len(v65["embodiments"]), 9)
        self.assertIs(v65["physical_execution_authorized"], False)
        self.assertIs(v65["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v65["tracks"]), 25)

        # 1. WebAssembly (wasm) Client-Side Go Verifier
        wasm = v65["wasm_verifier"]
        self.assertEqual(wasm["build_target"], "GOOS=js GOARCH=wasm")
        self.assertEqual(wasm["embodiment_diff_coverage"], 9)
        self.assertEqual(wasm["embodiment_diff_total"], 9)
        self.assertTrue(wasm["zero_server_offline"])
        self.assertTrue(wasm["certified"])
        self.assertIs(wasm["physical_execution_authorized"], False)

        # 2. Counterfactual Digital-Twin Replay Engine
        cf = v65["counterfactual_replay"]
        self.assertTrue(cf["deterministic_hazard_delta"])
        self.assertTrue(cf["signed_oif_v2"])
        self.assertEqual(cf["fail_open_count"], 0)
        self.assertTrue(cf["certified"])
        self.assertIs(cf["physical_execution_authorized"], False)

        # 3. Selective-Disclosure Merkle Audit Proofs
        sd = v65["selective_disclosure"]
        self.assertEqual(sd["proprietary_leakage_count"], 0)
        self.assertTrue(sd["regulator_verifiable"])
        self.assertTrue(sd["fail_closed_tamper_rejection"])
        self.assertTrue(sd["certified"])
        self.assertIs(sd["physical_execution_authorized"], False)

        # 4. Autonomous Forensic Root-Cause Analyzer
        rc = v65["forensic_root_cause"]
        self.assertEqual(rc["fault_classes_attributed"], 5)
        self.assertEqual(rc["fault_classes_total"], 5)
        self.assertTrue(rc["zero_regression_patch_synthesis"])
        self.assertEqual(rc["regressions_introduced"], 0)
        self.assertTrue(rc["certified"])
        self.assertIs(rc["physical_execution_authorized"], False)

        # Backwards compatibility with v35, v40, v50, v55, v60 helpers
        v60 = get_v60_benchmark_portal_data()
        self.assertEqual(v60["schema"], "gpai.benchmark_portal.v60")
        self.assertEqual(v60["version"], "60.0.0")
        self.assertEqual(v60["embodiment_count"], 9)
        self.assertIs(v60["physical_execution_authorized"], False)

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

    def test_v65_html_contains_all_9_embodiments_4_v65_scorecards_nav_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v65.0.0", txt)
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
                msg="External HTTP/HTTPS script or stylesheet link detected in v65 portal HTML",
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

            # v65 Verifiable Physical-AI OS Scorecards panel
            self.assertIn('id="v65AssurancePanel"', txt)

            # 1. WebAssembly (wasm) Client-Side Go Verifier
            self.assertIn('id="section-wasm-verifier"', txt)
            self.assertIn('id="scorecardWasmVerifier"', txt)
            self.assertIn("WebAssembly (wasm) Client-Side Go Verifier", txt)
            self.assertIn("GOOS=js GOARCH=wasm", txt)
            self.assertIn("9/9", txt)
            self.assertIn('data-filter="wasm"', txt)

            # 2. Counterfactual Digital-Twin Replay Engine
            self.assertIn('id="section-counterfactual-replay"', txt)
            self.assertIn('id="scorecardCounterfactualReplay"', txt)
            self.assertIn("Counterfactual Digital-Twin Replay Engine", txt)
            self.assertIn("hazard-prevention delta", low)
            self.assertIn("Signed OIF-v2", txt)
            self.assertIn('data-filter="counterfactual"', txt)

            # 3. Selective-Disclosure Merkle Audit Proofs
            self.assertIn('id="section-selective-disclosure"', txt)
            self.assertIn('id="scorecardSelectiveDisclosure"', txt)
            self.assertIn("Selective-Disclosure Merkle Audit Proofs", txt)
            self.assertIn("0 proprietary leakage", low)
            self.assertIn('data-filter="disclosure"', txt)

            # 4. Autonomous Forensic Root-Cause Analyzer
            self.assertIn('id="section-forensic-root-cause"', txt)
            self.assertIn('id="scorecardForensicRootCause"', txt)
            self.assertIn("Autonomous Forensic Root-Cause Analyzer", txt)
            self.assertIn("5/5", txt)
            self.assertIn("zero-regression patch", low)
            self.assertIn('data-filter="forensics"', txt)

            # Inline v65 metadata JSON block (plus preserved v40, v50, v55, v60 blocks)
            for block_id, expected_ver, expected_count in (
                ("gpaiPortalMetadata", "40.0.0", 5),
                ("gpaiPortalMetadataV50", "50.0.0", 7),
                ("gpaiPortalMetadataV55", "55.0.0", 8),
                ("gpaiPortalMetadataV60", "60.0.0", 9),
                ("gpaiPortalMetadataV65", "65.0.0", 9),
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
        self.assertIn("v65.0.0", txt)
        self.assertIn("9 Embodiments", txt)
        self.assertIn("WebAssembly (wasm) Client-Side Go Verifier", txt)
        self.assertIn("Counterfactual Digital-Twin Replay Engine", txt)
        self.assertIn("Selective-Disclosure Merkle Audit Proofs", txt)
        self.assertIn("Autonomous Forensic Root-Cause Analyzer", txt)
        self.assertIn("gpaiPortalMetadataV65", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )

    def test_readme_contains_9_embodiment_matrix_and_v65_os_stack(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        readme = (repo_root / "README.md").read_text(encoding="utf-8")
        self.assertIn("9-Embodiment 4-Way Bit-Exact Shield Matrix & Verifiable Physical-AI OS (`v65.0.0`)", readme)
        self.assertIn("physical_execution_authorized", readme)
        for embodiment_token in (
            "1D Workcell",
            "2D Ackermann",
            "6-DOF Arm",
            "Humanoid ZMP",
            "Quadrotor 3D",
            "Swarm CBF",
            "Subsea AUV 3D",
            "Surgical Micro-Manipulation",
            "Orbital Space RPO",
        ):
            self.assertIn(embodiment_token, readme, f"Missing embodiment in README.md: {embodiment_token}")

        for pillar_token in (
            "WASM / Go SARIF CI Gate",
            "VLA Foundation-Model Firewall",
            "Conformal Calibration",
            "Zero-Dep Live Safety Sidecar",
            "Selective-Disclosure Merkle Proofs",
            "Counterfactual Digital-Twin Replay",
            "Autonomous Root-Cause Forensics",
            "Zero-Trust Fleet KMS",
            "Standards Cert Dossier",
        ):
            self.assertIn(pillar_token, readme, f"Missing assurance pillar in README.md: {pillar_token}")


if __name__ == "__main__":
    unittest.main()
