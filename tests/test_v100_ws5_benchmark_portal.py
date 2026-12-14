"""v100.0.0 Workstream 5 Tests: Century Milestone — Unified Layer [06] Verifiable Physical-AI OS Portal."""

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
    write_benchmark_portal_html,
)


class TestV100WS5BenchmarkPortal(unittest.TestCase):
    def test_v100_structured_portal_data_contract(self) -> None:
        v100 = get_v100_benchmark_portal_data()
        self.assertEqual(v100["schema"], "gpai.benchmark_portal.v100")
        self.assertEqual(v100["version"], "100.0.0")
        self.assertEqual(v100["embodiment_count"], 9)
        self.assertEqual(len(v100["embodiments"]), 9)
        self.assertEqual(v100["open_hardware_profiles"], 5)
        self.assertIs(v100["physical_execution_authorized"], False)
        self.assertIs(v100["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v100["tracks"]), 53)

        track_ids = {t["track_id"] for t in v100["tracks"]}
        for expected_tid in (
            "v100_century_stack",
            "v100_regulator_export",
            "v100_parity_ledger",
            "v100_century_go",
        ):
            self.assertIn(expected_tid, track_ids)

        # 1. End-to-End 6-Layer Open-Robotics Stack Century Orchestrator
        stack = v100["v100_century_stack"]
        self.assertEqual(stack["cli_command"], "gpai century-bench")
        self.assertEqual(stack["stack_layers"], ["[01]", "[02]", "[03]", "[04]", "[05]", "[06]"])
        self.assertEqual(stack["gpai_layer"], "[06]")
        self.assertTrue(stack["merkle_master_ledger"])
        self.assertTrue(stack["signed_oif_v2"])
        self.assertEqual(stack["fail_open_count"], 0)
        self.assertTrue(stack["certified"])
        self.assertIs(stack["physical_execution_authorized"], False)

        # 2. Multi-Region Regulator Safety-Case Compiler
        regulator = v100["v100_regulator_export"]
        self.assertEqual(regulator["cli_command"], "gpai regulator-export")
        self.assertTrue(regulator["gsn_safety_case"])
        self.assertEqual(
            regulator["standards"],
            ["EU AI Act Annex IV", "ISO 10218", "ISO 26262", "IEC 61508", "DO-178C"],
        )
        self.assertTrue(regulator["signed_oif_v2"])
        self.assertEqual(regulator["fail_open_count"], 0)
        self.assertTrue(regulator["certified"])
        self.assertIs(regulator["physical_execution_authorized"], False)

        # 3. 9-Embodiment Cross-Language Bit-Exact Parity & Formal Proof Ledger
        parity = v100["v100_parity_ledger"]
        self.assertEqual(parity["cli_command"], "gpai parity-ledger")
        self.assertEqual(parity["embodiments_sealed"], 9)
        self.assertEqual(parity["embodiments_total"], 9)
        self.assertEqual(parity["languages"], ["Python", "C99", "Rust", "Go"])
        self.assertTrue(parity["merkle_root_sealed"])
        self.assertTrue(parity["formal_proofs_linked"])
        self.assertEqual(parity["fail_open_count"], 0)
        self.assertTrue(parity["certified"])
        self.assertIs(parity["physical_execution_authorized"], False)

        # 4. Native Go Century Unified Conformance Suite
        go_suite = v100["v100_century_go"]
        self.assertEqual(go_suite["cli_command"], "gpai century-go")
        self.assertEqual(go_suite["external_deps"], 0)
        self.assertTrue(go_suite["http_daemon_verified"])
        self.assertTrue(go_suite["ndjson_stream_verified"])
        self.assertTrue(go_suite["wasm_verified"])
        self.assertEqual(go_suite["embodiments_verified"], 9)
        self.assertEqual(go_suite["embodiments_total"], 9)
        self.assertTrue(go_suite["race_clean"])
        self.assertEqual(go_suite["fail_open_count"], 0)
        self.assertTrue(go_suite["certified"])
        self.assertIs(go_suite["physical_execution_authorized"], False)

        # Backwards compatibility with v35..v95 helpers
        v95 = get_v95_benchmark_portal_data()
        self.assertEqual(v95["schema"], "gpai.benchmark_portal.v95")
        self.assertEqual(v95["version"], "95.0.0")
        self.assertEqual(len(v95["tracks"]), 49)
        self.assertIs(v95["physical_execution_authorized"], False)

        v90 = get_v90_benchmark_portal_data()
        self.assertEqual(v90["schema"], "gpai.benchmark_portal.v90")
        self.assertEqual(v90["version"], "90.0.0")
        self.assertEqual(len(v90["tracks"]), 45)
        self.assertIs(v90["physical_execution_authorized"], False)

        v85 = get_v85_benchmark_portal_data()
        self.assertEqual(v85["schema"], "gpai.benchmark_portal.v85")
        self.assertEqual(v85["version"], "85.0.0")
        self.assertEqual(len(v85["tracks"]), 41)
        self.assertIs(v85["physical_execution_authorized"], False)

        v80 = get_v80_benchmark_portal_data()
        self.assertEqual(v80["version"], "80.0.0")
        self.assertEqual(len(v80["tracks"]), 37)
        self.assertIs(v80["physical_execution_authorized"], False)

        v75 = get_v75_benchmark_portal_data()
        self.assertEqual(v75["version"], "75.0.0")
        self.assertEqual(len(v75["tracks"]), 33)
        self.assertIs(v75["physical_execution_authorized"], False)

        v70 = get_v70_benchmark_portal_data()
        self.assertEqual(v70["version"], "70.0.0")
        self.assertEqual(len(v70["tracks"]), 29)
        self.assertIs(v70["physical_execution_authorized"], False)

        v65 = get_v65_benchmark_portal_data()
        self.assertEqual(v65["version"], "65.0.0")
        self.assertEqual(len(v65["tracks"]), 25)
        self.assertIs(v65["physical_execution_authorized"], False)

        v60 = get_v60_benchmark_portal_data()
        self.assertEqual(v60["version"], "60.0.0")
        self.assertIs(v60["physical_execution_authorized"], False)

        v55 = get_v55_benchmark_portal_data()
        self.assertEqual(v55["version"], "55.0.0")
        self.assertIs(v55["physical_execution_authorized"], False)

        v50 = get_v50_benchmark_portal_data()
        self.assertEqual(v50["version"], "50.0.0")
        self.assertIs(v50["physical_execution_authorized"], False)

        v40 = get_v40_benchmark_portal_data()
        self.assertEqual(v40["version"], "40.0.0")
        self.assertIs(v40["physical_execution_authorized"], False)

        v35 = get_benchmark_portal_data()
        self.assertEqual(v35["version"], "35.0.0")
        self.assertIs(v35["claim_boundary"]["physical_execution_authorized"], False)

    def test_v100_html_contains_century_os_panel_metadata_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v100.0.0", txt)
            self.assertIn(
                "Century Milestone: Unified Layer [06] Verifiable Physical-AI OS",
                txt,
            )
            self.assertIn("9 Embodiments", txt)
            self.assertIn("All Benchmarks (53)", txt)
            self.assertIn("All Benchmarks (49)", txt)
            self.assertIn("All Benchmarks (45)", txt)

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
                msg="External HTTP/HTTPS script or stylesheet link detected in v100 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v100 Century OS panel & all 4 scorecards
            self.assertIn('id="v100CenturyOSPanel"', txt)

            # 1. 6-Layer Century Orchestrator
            self.assertIn('id="section-v100_century_stack"', txt)
            self.assertIn('id="scorecardV100CenturyStack"', txt)
            self.assertIn("gpai century-bench", txt)
            self.assertIn("Layers [01]–[06]", txt)
            self.assertIn('data-filter="v100_century_stack"', txt)

            # 2. Multi-Region Regulator Safety-Case Compiler
            self.assertIn('id="section-v100_regulator_export"', txt)
            self.assertIn('id="scorecardV100RegulatorExport"', txt)
            self.assertIn("gpai regulator-export", txt)
            self.assertIn("EU AI Act Annex IV", txt)
            self.assertIn("DO-178C", txt)
            self.assertIn('data-filter="v100_regulator_export"', txt)

            # 3. 9-Embodiment Parity & Formal Proof Ledger
            self.assertIn('id="section-v100_parity_ledger"', txt)
            self.assertIn('id="scorecardV100ParityLedger"', txt)
            self.assertIn("gpai parity-ledger", txt)
            self.assertIn("9/9 Embodiments Sealed", txt)
            self.assertIn('data-filter="v100_parity_ledger"', txt)

            # 4. Native Go Century Unified Conformance Suite
            self.assertIn('id="section-v100_century_go"', txt)
            self.assertIn('id="scorecardV100CenturyGo"', txt)
            self.assertIn("gpai century-go", txt)
            self.assertIn("0 External Deps", txt)
            self.assertIn('data-filter="v100_century_go"', txt)

            # Inline v100 metadata JSON block (plus ALL preserved v40..v95 blocks)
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
                if block_id == "gpaiPortalMetadataV90":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v90")
                    self.assertEqual(meta["track_count"], 45)
                if block_id == "gpaiPortalMetadataV95":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v95")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 49)
                if block_id == "gpaiPortalMetadataV100":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v100")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 53)

    def test_committed_site_benchmarks_html_is_up_to_date_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v100.0.0", txt)
        self.assertIn('id="v100CenturyOSPanel"', txt)
        self.assertIn("gpaiPortalMetadataV100", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardV100CenturyStack",
            "scorecardV100RegulatorExport",
            "scorecardV100ParityLedger",
            "scorecardV100CenturyGo",
            "gpai century-bench",
            "gpai regulator-export",
            "gpai parity-ledger",
            "gpai century-go",
            "All Benchmarks (53)",
            "EU AI Act Annex IV",
        ):
            self.assertIn(token, txt, f"Missing v100 token in committed site/benchmarks.html: {token}")
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
