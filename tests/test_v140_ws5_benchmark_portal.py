"""v140.0.0 Workstream 5 Tests: Sovereign Telemetry & Safety Assurance — Data Residency Redactor, Acoustic Noise Shield, Fault-Tree SIL Verifier & Go Residency Scanner Portal."""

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
    write_benchmark_portal_html,
)


class TestV140WS5BenchmarkPortal(unittest.TestCase):
    def test_v140_structured_portal_data_contract(self) -> None:
        v140 = get_v140_benchmark_portal_data()
        self.assertEqual(v140["schema"], "gpai.benchmark_portal.v140")
        self.assertEqual(v140["version"], "140.0.0")
        self.assertEqual(v140["embodiment_count"], 9)
        self.assertEqual(len(v140["embodiments"]), 9)
        self.assertEqual(v140["open_hardware_profiles"], 5)
        self.assertIs(v140["physical_execution_authorized"], False)
        self.assertIs(v140["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v140["tracks"]), 85)

        track_ids = {t["track_id"] for t in v140["tracks"]}
        for expected_tid in (
            "v140_residency_redactor",
            "v140_acoustic_shield",
            "v140_fault_tree",
            "v140_go_residency",
        ):
            self.assertIn(expected_tid, track_ids)

        # 1. Cross-Border Data Residency & PII Redactor
        residency = v140["v140_residency_redactor"]
        self.assertEqual(residency["cli_command"], "gpai residency-redactor")
        self.assertEqual(residency["jurisdictions"], ["EU", "US", "JP"])
        self.assertTrue(residency["cross_border_routing_guard"])
        self.assertTrue(residency["biometric_token_scrubbing"])
        self.assertTrue(residency["signed_oif_v2"])
        self.assertEqual(residency["fail_open_count"], 0)
        self.assertTrue(residency["certified"])
        self.assertIs(residency["physical_execution_authorized"], False)

        # 2. Acoustic / Ultrasonic & OSHA Noise-Exposure Shield
        acoustic = v140["v140_acoustic_shield"]
        self.assertEqual(acoustic["cli_command"], "gpai acoustic-shield")
        self.assertEqual(acoustic["zones"], ["hospital", "office", "industrial"])
        self.assertEqual(acoustic["hard_cutoff_dba"], 100.0)
        self.assertTrue(acoustic["ultrasonic_emission_guard"])
        self.assertTrue(acoustic["osha_twa_enforced"])
        self.assertTrue(acoustic["signed_oif_v2"])
        self.assertEqual(acoustic["fail_open_count"], 0)
        self.assertTrue(acoustic["certified"])
        self.assertIs(acoustic["physical_execution_authorized"], False)

        # 3. Deterministic Fault-Tree & Minimal Cut-Set SIL Verifier
        fta = v140["v140_fault_tree"]
        self.assertEqual(fta["cli_command"], "gpai fault-tree")
        self.assertTrue(fta["mocus_minimal_cut_sets"])
        self.assertTrue(fta["spof_blocker"])
        self.assertEqual(fta["sil_targets"], ["SIL-3", "SIL-4"])
        self.assertTrue(fta["pfh_proof_verified"])
        self.assertTrue(fta["signed_oif_v2"])
        self.assertEqual(fta["fail_open_count"], 0)
        self.assertTrue(fta["certified"])
        self.assertIs(fta["physical_execution_authorized"], False)

        # 4. Native Go Zero-Dep Telemetry PII & Residency Scanner
        go_res = v140["v140_go_residency"]
        self.assertEqual(go_res["cli_command"], "gpai go-residency")
        self.assertTrue(go_res["single_pass_linear_scan"])
        self.assertTrue(go_res["pii_secret_residency_audit"])
        self.assertEqual(go_res["embodiment_count"], 9)
        self.assertEqual(go_res["external_deps"], 0)
        self.assertTrue(go_res["race_clean"])
        self.assertTrue(go_res["wasm_verified"])
        self.assertEqual(go_res["fail_open_count"], 0)
        self.assertTrue(go_res["certified"])
        self.assertIs(go_res["physical_execution_authorized"], False)

        # Backwards compatibility with v35..v135 helpers
        v135 = get_v135_benchmark_portal_data()
        self.assertEqual(v135["schema"], "gpai.benchmark_portal.v135")
        self.assertEqual(v135["version"], "135.0.0")
        self.assertEqual(len(v135["tracks"]), 81)
        self.assertIs(v135["physical_execution_authorized"], False)

        v130 = get_v130_benchmark_portal_data()
        self.assertEqual(v130["schema"], "gpai.benchmark_portal.v130")
        self.assertEqual(v130["version"], "130.0.0")
        self.assertEqual(len(v130["tracks"]), 77)
        self.assertIs(v130["physical_execution_authorized"], False)

        v125 = get_v125_benchmark_portal_data()
        self.assertEqual(v125["schema"], "gpai.benchmark_portal.v125")
        self.assertEqual(v125["version"], "125.0.0")
        self.assertEqual(len(v125["tracks"]), 73)
        self.assertIs(v125["physical_execution_authorized"], False)

        v120 = get_v120_benchmark_portal_data()
        self.assertEqual(v120["schema"], "gpai.benchmark_portal.v120")
        self.assertEqual(v120["version"], "120.0.0")
        self.assertEqual(len(v120["tracks"]), 69)
        self.assertIs(v120["physical_execution_authorized"], False)

        v115 = get_v115_benchmark_portal_data()
        self.assertEqual(v115["version"], "115.0.0")
        self.assertEqual(len(v115["tracks"]), 65)
        self.assertIs(v115["physical_execution_authorized"], False)

        v110 = get_v110_benchmark_portal_data()
        self.assertEqual(v110["version"], "110.0.0")
        self.assertEqual(len(v110["tracks"]), 61)
        self.assertIs(v110["physical_execution_authorized"], False)

        v105 = get_v105_benchmark_portal_data()
        self.assertEqual(v105["version"], "105.0.0")
        self.assertEqual(len(v105["tracks"]), 57)
        self.assertIs(v105["physical_execution_authorized"], False)

        v100 = get_v100_benchmark_portal_data()
        self.assertEqual(v100["version"], "100.0.0")
        self.assertEqual(len(v100["tracks"]), 53)
        self.assertIs(v100["physical_execution_authorized"], False)

        v95 = get_v95_benchmark_portal_data()
        self.assertEqual(v95["version"], "95.0.0")
        self.assertEqual(len(v95["tracks"]), 49)
        self.assertIs(v95["physical_execution_authorized"], False)

        v90 = get_v90_benchmark_portal_data()
        self.assertEqual(v90["version"], "90.0.0")
        self.assertEqual(len(v90["tracks"]), 45)
        self.assertIs(v90["physical_execution_authorized"], False)

        v85 = get_v85_benchmark_portal_data()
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

    def test_v140_html_contains_sovereign_telemetry_panel_metadata_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v140.0.0", txt)
            self.assertIn(
                "Sovereign Telemetry &amp; Safety Assurance: Data Residency Redactor, Acoustic Noise Shield, Fault-Tree SIL Verifier &amp; Go Residency Scanner",
                txt,
            )
            self.assertIn("9 Embodiments", txt)
            self.assertIn("All Benchmarks (85)", txt)
            self.assertIn("All Benchmarks (81)", txt)
            self.assertIn("All Benchmarks (77)", txt)
            self.assertIn("All Benchmarks (73)", txt)
            self.assertIn("All Benchmarks (69)", txt)
            self.assertIn("All Benchmarks (65)", txt)
            self.assertIn("All Benchmarks (61)", txt)
            self.assertIn("All Benchmarks (57)", txt)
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
                msg="External HTTP/HTTPS script or stylesheet link detected in v140 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v140 Sovereign Telemetry & Safety Assurance panel & all 4 scorecards
            self.assertIn('id="v140SovereignTelemetryPanel"', txt)

            # 1. Cross-Border Data Residency & PII Redactor
            self.assertIn('id="section-v140_residency_redactor"', txt)
            self.assertIn('id="scorecardV140ResidencyRedactor"', txt)
            self.assertIn("gpai residency-redactor", txt)
            self.assertIn("EU/US/JP Routing + Biometric/Token Scrubbing", txt)
            self.assertIn('data-filter="v140_residency_redactor"', txt)

            # 2. Acoustic / Ultrasonic & OSHA Noise-Exposure Shield
            self.assertIn('id="section-v140_acoustic_shield"', txt)
            self.assertIn('id="scorecardV140AcousticShield"', txt)
            self.assertIn("gpai acoustic-shield", txt)
            self.assertIn("Hospital/Office/Industrial SPL + 100 dBA Cutoff", txt)
            self.assertIn('data-filter="v140_acoustic_shield"', txt)

            # 3. Deterministic Fault-Tree & Minimal Cut-Set SIL Verifier
            self.assertIn('id="section-v140_fault_tree"', txt)
            self.assertIn('id="scorecardV140FaultTree"', txt)
            self.assertIn("gpai fault-tree", txt)
            self.assertIn("MOCUS SPOF Blocker + SIL-3/SIL-4 PFH Proof", txt)
            self.assertIn('data-filter="v140_fault_tree"', txt)

            # 4. Native Go Zero-Dep Telemetry PII & Residency Scanner
            self.assertIn('id="section-v140_go_residency"', txt)
            self.assertIn('id="scorecardV140GoResidency"', txt)
            self.assertIn("gpai go-residency", txt)
            self.assertIn("Single-Pass O(N) PII/Secret/Residency Audit", txt)
            self.assertIn('data-filter="v140_go_residency"', txt)

            # Inline v140 metadata JSON block (plus ALL preserved v40..v135 blocks)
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
                if block_id == "gpaiPortalMetadataV135":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v135")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 81)
                if block_id == "gpaiPortalMetadataV140":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v140")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 85)

    def test_committed_site_benchmarks_html_is_up_to_date_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v140.0.0", txt)
        self.assertIn('id="v140SovereignTelemetryPanel"', txt)
        self.assertIn("gpaiPortalMetadataV140", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardV140ResidencyRedactor",
            "scorecardV140AcousticShield",
            "scorecardV140FaultTree",
            "scorecardV140GoResidency",
            "gpai residency-redactor",
            "gpai acoustic-shield",
            "gpai fault-tree",
            "gpai go-residency",
            "All Benchmarks (85)",
            "All Benchmarks (81)",
        ):
            self.assertIn(token, txt, f"Missing v140 token in committed site/benchmarks.html: {token}")
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
