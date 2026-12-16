"""v150.0.0 Workstream 5 Tests: Sesquicentennial Milestone — 10-Domain Orchestrator, 6-Standard Global Regulatory Matrix, Compositional Assume-Guarantee Verifier & Go Unified Conformance Portal."""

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
    get_v70_benchmark_portal_data,
    get_v75_benchmark_portal_data,
    get_v80_benchmark_portal_data,
    get_v85_benchmark_portal_data,
    get_v90_benchmark_portal_data,
    get_v95_benchmark_portal_data,
    get_v100_benchmark_portal_data,
    get_v105_benchmark_portal_data,
    get_v110_benchmark_portal_data,
    get_v115_benchmark_portal_data,
    get_v120_benchmark_portal_data,
    get_v125_benchmark_portal_data,
    get_v130_benchmark_portal_data,
    get_v135_benchmark_portal_data,
    get_v140_benchmark_portal_data,
    get_v145_benchmark_portal_data,
    get_v150_benchmark_portal_data,
    write_benchmark_portal_html,
)


class TestV150WS5BenchmarkPortal(unittest.TestCase):
    def test_v150_structured_portal_data_contract(self) -> None:
        v150 = get_v150_benchmark_portal_data()
        self.assertEqual(v150["schema"], "gpai.benchmark_portal.v150")
        self.assertEqual(v150["version"], "150.0.0")
        self.assertEqual(v150["embodiment_count"], 9)
        self.assertEqual(len(v150["embodiments"]), 9)
        self.assertEqual(v150["open_hardware_profiles"], 5)
        self.assertIs(v150["physical_execution_authorized"], False)
        self.assertIs(v150["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v150["tracks"]), 93)

        track_ids = {t["track_id"] for t in v150["tracks"]}
        for expected_tid in (
            "v150_sesqui_bench",
            "v150_global_reg_matrix",
            "v150_ag_contract",
            "v150_sesqui_go",
        ):
            self.assertIn(expected_tid, track_ids)

        # 1. 10-Domain Sesquicentennial Orchestrator & Master Merkle Ledger
        sesqui = v150["v150_sesqui_bench"]
        self.assertEqual(sesqui["cli_command"], "gpai sesqui-bench")
        self.assertEqual(sesqui["domain_count"], 10)
        self.assertEqual(len(sesqui["domains"]), 10)
        self.assertEqual(sesqui["embodiment_count"], 9)
        self.assertTrue(sesqui["merkle_master_ledger"])
        self.assertTrue(sesqui["signed_oif_v2"])
        self.assertEqual(sesqui["fail_open_count"], 0)
        self.assertTrue(sesqui["certified"])
        self.assertIs(sesqui["physical_execution_authorized"], False)

        # 2. 6-Standard Global Regulatory Compliance Matrix Compiler
        reg = v150["v150_global_reg_matrix"]
        self.assertEqual(reg["cli_command"], "gpai global-reg-matrix")
        self.assertEqual(reg["standard_count"], 6)
        self.assertEqual(
            reg["standards"],
            [
                "EU AI Act",
                "ISO 10218",
                "ISO 26262",
                "IEC 61508",
                "DO-178C",
                "FDA 21 CFR 820",
            ],
        )
        self.assertTrue(reg["cross_jurisdiction_gap_free"])
        self.assertTrue(reg["signed_oif_v2"])
        self.assertEqual(reg["fail_open_count"], 0)
        self.assertTrue(reg["certified"])
        self.assertIs(reg["physical_execution_authorized"], False)

        # 3. Compositional Assume-Guarantee Contract Verifier
        ag = v150["v150_ag_contract"]
        self.assertEqual(ag["cli_command"], "gpai ag-contract")
        self.assertTrue(ag["compositional_soundness"])
        self.assertTrue(ag["circular_dependency_rejected"])
        self.assertTrue(ag["interface_refinement_verified"])
        self.assertTrue(ag["signed_oif_v2"])
        self.assertEqual(ag["fail_open_count"], 0)
        self.assertTrue(ag["certified"])
        self.assertIs(ag["physical_execution_authorized"], False)

        # 4. Native Go Zero-Dep Sesquicentennial Unified Conformance Suite
        go_sesqui = v150["v150_sesqui_go"]
        self.assertEqual(go_sesqui["cli_command"], "gpai sesqui-go")
        self.assertTrue(go_sesqui["unified_conformance_suite"])
        self.assertEqual(go_sesqui["embodiment_count"], 9)
        self.assertEqual(go_sesqui["external_deps"], 0)
        self.assertTrue(go_sesqui["race_clean"])
        self.assertTrue(go_sesqui["wasm_verified"])
        self.assertEqual(go_sesqui["fail_open_count"], 0)
        self.assertTrue(go_sesqui["certified"])
        self.assertIs(go_sesqui["physical_execution_authorized"], False)

        # Backwards compatibility with v35..v145 helpers
        v145 = get_v145_benchmark_portal_data()
        self.assertEqual(v145["schema"], "gpai.benchmark_portal.v145")
        self.assertEqual(v145["version"], "145.0.0")
        self.assertEqual(len(v145["tracks"]), 89)
        self.assertIs(v145["physical_execution_authorized"], False)

        v140 = get_v140_benchmark_portal_data()
        self.assertEqual(v140["schema"], "gpai.benchmark_portal.v140")
        self.assertEqual(v140["version"], "140.0.0")
        self.assertEqual(len(v140["tracks"]), 85)
        self.assertIs(v140["physical_execution_authorized"], False)

        for helper, ver, count in (
            (get_v135_benchmark_portal_data, "135.0.0", 81),
            (get_v130_benchmark_portal_data, "130.0.0", 77),
            (get_v125_benchmark_portal_data, "125.0.0", 73),
            (get_v120_benchmark_portal_data, "120.0.0", 69),
            (get_v115_benchmark_portal_data, "115.0.0", 65),
            (get_v110_benchmark_portal_data, "110.0.0", 61),
            (get_v105_benchmark_portal_data, "105.0.0", 57),
            (get_v100_benchmark_portal_data, "100.0.0", 53),
            (get_v95_benchmark_portal_data, "95.0.0", 49),
            (get_v90_benchmark_portal_data, "90.0.0", 45),
            (get_v85_benchmark_portal_data, "85.0.0", 41),
            (get_v80_benchmark_portal_data, "80.0.0", 37),
            (get_v75_benchmark_portal_data, "75.0.0", 33),
            (get_v70_benchmark_portal_data, "70.0.0", 29),
            (get_v65_benchmark_portal_data, "65.0.0", 25),
        ):
            data = helper()
            self.assertEqual(data["version"], ver)
            self.assertEqual(len(data["tracks"]), count)
            self.assertIs(data["physical_execution_authorized"], False)

        for helper, ver in (
            (get_v60_benchmark_portal_data, "60.0.0"),
            (get_v55_benchmark_portal_data, "55.0.0"),
            (get_v50_benchmark_portal_data, "50.0.0"),
            (get_v40_benchmark_portal_data, "40.0.0"),
        ):
            data = helper()
            self.assertEqual(data["version"], ver)
            self.assertIs(data["physical_execution_authorized"], False)

        v35 = get_benchmark_portal_data()
        self.assertEqual(v35["version"], "35.0.0")
        self.assertIs(v35["claim_boundary"]["physical_execution_authorized"], False)

    def test_v150_html_contains_sesquicentennial_panel_metadata_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v150.0.0", txt)
            self.assertIn("Sesquicentennial Milestone", txt)
            self.assertIn("9 Embodiments", txt)
            self.assertIn("All Benchmarks (93)", txt)
            self.assertIn("All Benchmarks (89)", txt)
            self.assertIn("All Benchmarks (85)", txt)
            self.assertIn("All Benchmarks (53)", txt)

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
                msg="External HTTP/HTTPS script or stylesheet link detected in v150 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v150 Sesquicentennial Milestone panel & all 4 scorecards
            self.assertIn('id="v150SesquicentennialPanel"', txt)

            # 1. 10-Domain Sesquicentennial Orchestrator & Master Merkle Ledger
            self.assertIn('id="section-v150_sesqui_bench"', txt)
            self.assertIn('id="scorecardV150SesquiBench"', txt)
            self.assertIn("gpai sesqui-bench", txt)
            self.assertIn("10-Domain Merkle Master Ledger", txt)
            self.assertIn('data-filter="v150_sesqui_bench"', txt)

            # 2. 6-Standard Global Regulatory Compliance Matrix Compiler
            self.assertIn('id="section-v150_global_reg_matrix"', txt)
            self.assertIn('id="scorecardV150GlobalRegMatrix"', txt)
            self.assertIn("gpai global-reg-matrix", txt)
            self.assertIn("6-Standard Global Reg Matrix", txt)
            self.assertIn('data-filter="v150_global_reg_matrix"', txt)

            # 3. Compositional Assume-Guarantee Contract Verifier
            self.assertIn('id="section-v150_ag_contract"', txt)
            self.assertIn('id="scorecardV150AgContract"', txt)
            self.assertIn("gpai ag-contract", txt)
            self.assertIn("Compositional A-G Refinement + Acyclic Proof", txt)
            self.assertIn('data-filter="v150_ag_contract"', txt)

            # 4. Native Go Zero-Dep Sesquicentennial Unified Conformance Suite
            self.assertIn('id="section-v150_sesqui_go"', txt)
            self.assertIn('id="scorecardV150SesquiGo"', txt)
            self.assertIn("gpai sesqui-go", txt)
            self.assertIn("Unified Go Sesquicentennial Conformance", txt)
            self.assertIn('data-filter="v150_sesqui_go"', txt)

            # Inline v150 metadata JSON block (plus ALL preserved v40..v145 blocks)
            for block_id, expected_ver, expected_count in (
                ("gpaiPortalMetadata", "40.0.0", 5),
                ("gpaiPortalMetadataV50", "50.0.0", 7),
                ("gpaiPortalMetadataV55", "55.0.0", 8),
                ("gpaiPortalMetadataV60", "60.0.0", 9),
                ("gpaiPortalMetadataV65", "65.0.0", 9),
                ("gpaiPortalMetadataV70", "70.0.0", 9),
                ("gpaiPortalMetadataV75", "75.0.0", 9),
                ("gpaiPortalMetadataV80", "80.0.0", 9),
                ("gpaiPortalMetadataV85", "85.0.0", 9),
                ("gpaiPortalMetadataV90", "90.0.0", 9),
                ("gpaiPortalMetadataV95", "95.0.0", 9),
                ("gpaiPortalMetadataV100", "100.0.0", 9),
                ("gpaiPortalMetadataV105", "105.0.0", 9),
                ("gpaiPortalMetadataV110", "110.0.0", 9),
                ("gpaiPortalMetadataV115", "115.0.0", 9),
                ("gpaiPortalMetadataV120", "120.0.0", 9),
                ("gpaiPortalMetadataV125", "125.0.0", 9),
                ("gpaiPortalMetadataV130", "130.0.0", 9),
                ("gpaiPortalMetadataV135", "135.0.0", 9),
                ("gpaiPortalMetadataV140", "140.0.0", 9),
                ("gpaiPortalMetadataV145", "145.0.0", 9),
                ("gpaiPortalMetadataV150", "150.0.0", 9),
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
                if block_id == "gpaiPortalMetadataV145":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v145")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 89)
                if block_id == "gpaiPortalMetadataV150":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v150")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 93)

    def test_committed_site_benchmarks_html_and_readme_are_v150_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v150.0.0", txt)
        self.assertIn('id="v150SesquicentennialPanel"', txt)
        self.assertIn("gpaiPortalMetadataV150", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardV150SesquiBench",
            "scorecardV150GlobalRegMatrix",
            "scorecardV150AgContract",
            "scorecardV150SesquiGo",
            "gpai sesqui-bench",
            "gpai global-reg-matrix",
            "gpai ag-contract",
            "gpai sesqui-go",
            "All Benchmarks (93)",
            "All Benchmarks (89)",
        ):
            self.assertIn(
                token, txt, f"Missing v150 token in committed site/benchmarks.html: {token}"
            )
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )

        readme = (repo_root / "README.md").read_text(encoding="utf-8")
        self.assertIn("v150.0.0", readme)
        self.assertIn("Sesquicentennial Milestone", readme)
        self.assertIn("93", readme)
        self.assertIn("gpai sesqui-bench", readme)
        self.assertIn("gpai global-reg-matrix", readme)
        self.assertIn("gpai ag-contract", readme)
        self.assertIn("gpai sesqui-go", readme)
        self.assertIn(
            "9-Embodiment 4-Way Bit-Exact Shield Matrix & Verifiable Physical-AI OS (`v65.0.0`)",
            readme,
        )


if __name__ == "__main__":
    unittest.main()
