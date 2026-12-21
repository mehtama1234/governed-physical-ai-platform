"""v160.0.0 Workstream 5 Tests: 101-Track Universal Physical-AI World OS — Rail Transit ATP, Clinical Robotics, Fab Cryo & SAR Disaster & Native Go World-OS Verifier Portal."""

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
    get_v160_benchmark_portal_data,
    write_benchmark_portal_html,
)


class TestV160WS5BenchmarkPortal(unittest.TestCase):
    def test_v160_structured_portal_data_contract(self) -> None:
        v160 = get_v160_benchmark_portal_data()
        self.assertEqual(v160["schema"], "gpai.benchmark_portal.v160")
        self.assertEqual(v160["version"], "160.0.0")
        self.assertEqual(v160["embodiment_count"], 9)
        self.assertEqual(len(v160["embodiments"]), 9)
        self.assertEqual(v160["open_hardware_profiles"], 5)
        self.assertIs(v160["physical_execution_authorized"], False)
        self.assertIs(v160["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v160["tracks"]), 101)

        track_ids = {t["track_id"] for t in v160["tracks"]}
        for expected_tid in (
            "v160_rail_transit",
            "v160_clinical_robot",
            "v160_fab_and_sar",
            "v160_go_world_os",
        ):
            self.assertIn(expected_tid, track_ids)

        # 1. Autonomous Rail & Guided-Transit ATP Shield
        rail = v160["v160_rail_transit"]
        self.assertEqual(rail["cli_command"], "gpai rail-transit-shield")
        self.assertTrue(rail["en_50129_atp_curve_verified"])
        self.assertEqual(rail["spad_safety_margin_m"], 25.0)
        self.assertTrue(rail["psd_interlock_verified"])
        self.assertTrue(rail["level_crossing_cutoff_verified"])
        self.assertTrue(rail["signed_oif_v2"])
        self.assertEqual(rail["fail_open_count"], 0)
        self.assertTrue(rail["certified"])
        self.assertIs(rail["physical_execution_authorized"], False)

        # 2. Autonomous Clinical, Hospital & Pharmacy Robotics Shield
        clinical = v160["v160_clinical_robot"]
        self.assertEqual(clinical["cli_command"], "gpai clinical-robot-shield")
        self.assertTrue(clinical["iec_60601_sterile_boundary_verified"])
        self.assertEqual(clinical["mri_gauss_limit"], 5.0)
        self.assertEqual(clinical["max_patient_contact_force_n"], 15.0)
        self.assertTrue(clinical["pharmacy_dose_interlock_verified"])
        self.assertTrue(clinical["signed_oif_v2"])
        self.assertEqual(clinical["fail_open_count"], 0)
        self.assertTrue(clinical["certified"])
        self.assertIs(clinical["physical_execution_authorized"], False)

        # 3. Semiconductor Fab Cryogenic Cleanroom & SAR Disaster-Response Shield
        fab_sar = v160["v160_fab_and_sar"]
        self.assertEqual(fab_sar["fab_cli_command"], "gpai fab-cryo-shield")
        self.assertEqual(fab_sar["sar_cli_command"], "gpai sar-disaster-shield")
        self.assertEqual(fab_sar["min_cryo_o2_pct"], 19.5)
        self.assertEqual(fab_sar["max_sar_temp_c"], 65.0)
        self.assertTrue(fab_sar["sar_void_collapse_verified"])
        self.assertTrue(fab_sar["signed_oif_v2"])
        self.assertEqual(fab_sar["fail_open_count"], 0)
        self.assertTrue(fab_sar["certified"])
        self.assertIs(fab_sar["physical_execution_authorized"], False)

        # 4. Native Go Zero-Dep 101-Track Universal World-OS Verifier
        go_os = v160["v160_go_world_os"]
        self.assertEqual(go_os["cli_command"], "gpai go-world-os")
        self.assertEqual(go_os["world_os_domain_count"], 4)
        self.assertEqual(
            go_os["domains"],
            ["rail_transit", "clinical_robot", "fab_cryo", "sar_disaster"],
        )
        self.assertEqual(go_os["total_track_count"], 101)
        self.assertEqual(go_os["embodiment_count"], 9)
        self.assertEqual(go_os["external_deps"], 0)
        self.assertTrue(go_os["race_clean"])
        self.assertTrue(go_os["wasm_verified"])
        self.assertEqual(go_os["fail_open_count"], 0)
        self.assertTrue(go_os["certified"])
        self.assertIs(go_os["physical_execution_authorized"], False)

        # Backwards compatibility with v35..v155 helpers
        for helper, ver, count in (
            (get_v155_benchmark_portal_data, "155.0.0", 97),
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

    def test_v160_html_contains_world_os_panel_metadata_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v160.0.0", txt)
            self.assertIn("101-Track Universal Physical-AI World OS", txt)
            self.assertIn("9 Embodiments", txt)
            self.assertIn("All Benchmarks (101)", txt)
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
                msg="External HTTP/HTTPS script or stylesheet link detected in v160 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v160 World-OS panel & all 4 scorecards
            self.assertIn('id="v160WorldOSPanel"', txt)

            # 1. Autonomous Rail & Guided-Transit ATP Shield
            self.assertIn('id="section-v160_rail_transit"', txt)
            self.assertIn('id="scorecardV160RailTransit"', txt)
            self.assertIn("gpai rail-transit-shield", txt)
            self.assertIn('data-filter="v160_rail_transit"', txt)

            # 2. Autonomous Clinical, Hospital & Pharmacy Robotics Shield
            self.assertIn('id="section-v160_clinical_robot"', txt)
            self.assertIn('id="scorecardV160ClinicalRobot"', txt)
            self.assertIn("gpai clinical-robot-shield", txt)
            self.assertIn('data-filter="v160_clinical_robot"', txt)

            # 3. Semiconductor Fab Cryogenic Cleanroom & SAR Disaster-Response Shield
            self.assertIn('id="section-v160_fab_and_sar"', txt)
            self.assertIn('id="scorecardV160FabAndSar"', txt)
            self.assertIn("gpai fab-cryo-shield", txt)
            self.assertIn("gpai sar-disaster-shield", txt)
            self.assertIn('data-filter="v160_fab_and_sar"', txt)

            # 4. Native Go Zero-Dep 101-Track Universal World-OS Verifier
            self.assertIn('id="section-v160_go_world_os"', txt)
            self.assertIn('id="scorecardV160GoWorldOS"', txt)
            self.assertIn("gpai go-world-os", txt)
            self.assertIn('data-filter="v160_go_world_os"', txt)

            # Inline v160 metadata JSON block (plus ALL preserved v40..v155 blocks)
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
                ("gpaiPortalMetadataV160", "160.0.0", 9),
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
                if block_id == "gpaiPortalMetadataV155":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v155")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 97)
                if block_id == "gpaiPortalMetadataV160":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v160")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 101)

    def test_committed_site_benchmarks_html_is_v160_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v160.0.0", txt)
        self.assertIn('id="v160WorldOSPanel"', txt)
        self.assertIn("gpaiPortalMetadataV160", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardV160RailTransit",
            "scorecardV160ClinicalRobot",
            "scorecardV160FabAndSar",
            "scorecardV160GoWorldOS",
            "gpai rail-transit-shield",
            "gpai clinical-robot-shield",
            "gpai fab-cryo-shield",
            "gpai sar-disaster-shield",
            "gpai go-world-os",
            "All Benchmarks (101)",
            "All Benchmarks (97)",
        ):
            self.assertIn(
                token, txt, f"Missing v160 token in committed site/benchmarks.html: {token}"
            )
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
