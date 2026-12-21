"""v155.0.0 Workstream 5 Tests: Universal Critical-Infrastructure Physical-AI North Star — Agri/Forestry, HV Grid Substation, Underground Mining & Maritime COLREGs & Go Domain Verifier Portal."""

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
    get_v155_benchmark_portal_data,
    write_benchmark_portal_html,
)


class TestV155WS5BenchmarkPortal(unittest.TestCase):
    def test_v155_structured_portal_data_contract(self) -> None:
        v155 = get_v155_benchmark_portal_data()
        self.assertEqual(v155["schema"], "gpai.benchmark_portal.v155")
        self.assertEqual(v155["version"], "155.0.0")
        self.assertEqual(v155["embodiment_count"], 9)
        self.assertEqual(len(v155["embodiments"]), 9)
        self.assertEqual(v155["open_hardware_profiles"], 5)
        self.assertIs(v155["physical_execution_authorized"], False)
        self.assertIs(v155["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v155["tracks"]), 97)

        track_ids = {t["track_id"] for t in v155["tracks"]}
        for expected_tid in (
            "v155_agri_forestry",
            "v155_grid_hv",
            "v155_mining_maritime",
            "v155_go_domains",
        ):
            self.assertIn(expected_tid, track_ids)

        # 1. Precision Agriculture & Autonomous Forestry Shield
        agri = v155["v155_agri_forestry"]
        self.assertEqual(agri["cli_command"], "gpai agri-shield")
        self.assertTrue(agri["iso_18497_rollover_verified"])
        self.assertEqual(agri["max_slope_deg"], 18.0)
        self.assertEqual(agri["spray_drift_buffer_m"], 25.0)
        self.assertTrue(agri["pto_bystander_cutoff_verified"])
        self.assertTrue(agri["signed_oif_v2"])
        self.assertEqual(agri["fail_open_count"], 0)
        self.assertTrue(agri["certified"])
        self.assertIs(agri["physical_execution_authorized"], False)

        # 2. High-Voltage Grid Substation & Live-Line Robotics Shield
        grid = v155["v155_grid_hv"]
        self.assertEqual(grid["cli_command"], "gpai grid-hv-shield")
        self.assertTrue(grid["ieee_516_mad_enforced"])
        self.assertEqual(grid["voltage_kv_class"], 230)
        self.assertEqual(grid["min_approach_distance_m"], 2.13)
        self.assertTrue(grid["arc_flash_lockout_verified"])
        self.assertTrue(grid["signed_oif_v2"])
        self.assertEqual(grid["fail_open_count"], 0)
        self.assertTrue(grid["certified"])
        self.assertIs(grid["physical_execution_authorized"], False)

        # 3. Underground Mining Haulage & Autonomous Maritime COLREGs Shield
        mm = v155["v155_mining_maritime"]
        self.assertEqual(mm["mining_cli_command"], "gpai mining-shield")
        self.assertEqual(mm["maritime_cli_command"], "gpai maritime-shield")
        self.assertEqual(mm["methane_lel_cutoff_pct"], 1.0)
        self.assertEqual(
            mm["colregs_rules_verified"],
            ["Rule 13", "Rule 14", "Rule 15", "Rule 16", "Rule 17"],
        )
        self.assertEqual(mm["cpa_min_nm"], 0.5)
        self.assertTrue(mm["signed_oif_v2"])
        self.assertEqual(mm["fail_open_count"], 0)
        self.assertTrue(mm["certified"])
        self.assertIs(mm["physical_execution_authorized"], False)

        # 4. Native Go Zero-Dep Critical-Infrastructure Domain Verifier
        go_dom = v155["v155_go_domains"]
        self.assertEqual(go_dom["cli_command"], "gpai go-domains")
        self.assertEqual(go_dom["critical_infra_domain_count"], 4)
        self.assertEqual(
            go_dom["domains"],
            ["agri_forestry", "grid_hv", "mining", "maritime"],
        )
        self.assertEqual(go_dom["embodiment_count"], 9)
        self.assertEqual(go_dom["external_deps"], 0)
        self.assertTrue(go_dom["race_clean"])
        self.assertTrue(go_dom["wasm_verified"])
        self.assertEqual(go_dom["fail_open_count"], 0)
        self.assertTrue(go_dom["certified"])
        self.assertIs(go_dom["physical_execution_authorized"], False)

        # Backwards compatibility with v35..v150 helpers
        for helper, ver, count in (
            (get_v150_benchmark_portal_data, "150.0.0", 93),
            (get_v145_benchmark_portal_data, "145.0.0", 89),
            (get_v140_benchmark_portal_data, "140.0.0", 85),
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

    def test_v155_html_contains_critical_infra_panel_metadata_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v155.0.0", txt)
            self.assertIn("Universal Critical-Infrastructure Physical-AI North Star", txt)
            self.assertIn("9 Embodiments", txt)
            self.assertIn("All Benchmarks (97)", txt)
            self.assertIn("All Benchmarks (93)", txt)
            self.assertIn("All Benchmarks (89)", txt)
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
                msg="External HTTP/HTTPS script or stylesheet link detected in v155 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v155 Critical-Infrastructure panel & all 4 scorecards
            self.assertIn('id="v155CriticalInfraPanel"', txt)

            # 1. Precision Agriculture & Autonomous Forestry Shield
            self.assertIn('id="section-v155_agri_forestry"', txt)
            self.assertIn('id="scorecardV155AgriShield"', txt)
            self.assertIn("gpai agri-shield", txt)
            self.assertIn('data-filter="v155_agri_forestry"', txt)

            # 2. High-Voltage Grid Substation & Live-Line Robotics Shield
            self.assertIn('id="section-v155_grid_hv"', txt)
            self.assertIn('id="scorecardV155GridHvShield"', txt)
            self.assertIn("gpai grid-hv-shield", txt)
            self.assertIn('data-filter="v155_grid_hv"', txt)

            # 3. Underground Mining Haulage & Autonomous Maritime COLREGs Shield
            self.assertIn('id="section-v155_mining_maritime"', txt)
            self.assertIn('id="scorecardV155MiningMaritime"', txt)
            self.assertIn("gpai mining-shield", txt)
            self.assertIn("gpai maritime-shield", txt)
            self.assertIn('data-filter="v155_mining_maritime"', txt)

            # 4. Native Go Zero-Dep Critical-Infrastructure Domain Verifier
            self.assertIn('id="section-v155_go_domains"', txt)
            self.assertIn('id="scorecardV155GoDomains"', txt)
            self.assertIn("gpai go-domains", txt)
            self.assertIn('data-filter="v155_go_domains"', txt)

            # Inline v155 metadata JSON block (plus ALL preserved v40..v150 blocks)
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
                ("gpaiPortalMetadataV155", "155.0.0", 9),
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
                if block_id == "gpaiPortalMetadataV150":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v150")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 93)
                if block_id == "gpaiPortalMetadataV155":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v155")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 97)

    def test_committed_site_benchmarks_html_is_v155_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v155.0.0", txt)
        self.assertIn('id="v155CriticalInfraPanel"', txt)
        self.assertIn("gpaiPortalMetadataV155", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardV155AgriShield",
            "scorecardV155GridHvShield",
            "scorecardV155MiningMaritime",
            "scorecardV155GoDomains",
            "gpai agri-shield",
            "gpai grid-hv-shield",
            "gpai mining-shield",
            "gpai maritime-shield",
            "gpai go-domains",
            "All Benchmarks (97)",
            "All Benchmarks (93)",
        ):
            self.assertIn(
                token, txt, f"Missing v155 token in committed site/benchmarks.html: {token}"
            )
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
