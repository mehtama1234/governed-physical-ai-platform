"""v145.0.0 Workstream 5 Tests: Hazmat, Intersection & Formal Hardware Assurance — ATEX Hazmat Shield, Intersection Right-of-Way, FMEDA Diagnostic Coverage & Go Envelope Verifier Portal."""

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
    write_benchmark_portal_html,
)


class TestV145WS5BenchmarkPortal(unittest.TestCase):
    def test_v145_structured_portal_data_contract(self) -> None:
        v145 = get_v145_benchmark_portal_data()
        self.assertEqual(v145["schema"], "gpai.benchmark_portal.v145")
        self.assertEqual(v145["version"], "145.0.0")
        self.assertEqual(v145["embodiment_count"], 9)
        self.assertEqual(len(v145["embodiments"]), 9)
        self.assertEqual(v145["open_hardware_profiles"], 5)
        self.assertIs(v145["physical_execution_authorized"], False)
        self.assertIs(v145["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v145["tracks"]), 89)

        track_ids = {t["track_id"] for t in v145["tracks"]}
        for expected_tid in (
            "v145_atex_hazmat",
            "v145_intersection_row",
            "v145_fmeda_dc",
            "v145_go_envelope",
        ):
            self.assertIn(expected_tid, track_ids)

        # 1. ATEX / Hazmat Explosive-Atmosphere Shield
        atex = v145["v145_atex_hazmat"]
        self.assertEqual(atex["cli_command"], "gpai atex-shield")
        self.assertEqual(atex["atex_zones"], ["Zone 0", "Zone 1", "Zone 2"])
        self.assertEqual(atex["temp_classes"], ["T1", "T2", "T3", "T4", "T5", "T6"])
        self.assertEqual(atex["lel_hard_cutoff_pct"], 25.0)
        self.assertTrue(atex["intrinsic_safety_enforced"])
        self.assertTrue(atex["signed_oif_v2"])
        self.assertEqual(atex["fail_open_count"], 0)
        self.assertTrue(atex["certified"])
        self.assertIs(atex["physical_execution_authorized"], False)

        # 2. Multi-Agent Urban Intersection Right-of-Way & Crosswalk Shield
        inter = v145["v145_intersection_row"]
        self.assertEqual(inter["cli_command"], "gpai intersection-row")
        self.assertTrue(inter["vru_crosswalk_priority"])
        self.assertTrue(inter["emergency_vehicle_preemption"])
        self.assertTrue(inter["deadlock_free_reservation"])
        self.assertTrue(inter["rss_stopping_margin_enforced"])
        self.assertTrue(inter["signed_oif_v2"])
        self.assertEqual(inter["fail_open_count"], 0)
        self.assertTrue(inter["certified"])
        self.assertIs(inter["physical_execution_authorized"], False)

        # 3. Deterministic Hardware FMEDA & Diagnostic Coverage Verifier
        fmeda = v145["v145_fmeda_dc"]
        self.assertEqual(fmeda["cli_command"], "gpai fmeda-dc")
        self.assertEqual(fmeda["standards"], ["ISO 26262 ASIL-D", "IEC 61508 SIL-3"])
        self.assertEqual(fmeda["spfm_target_pct"], 99.0)
        self.assertEqual(fmeda["lfm_target_pct"], 90.0)
        self.assertEqual(fmeda["pmhf_limit_per_hr"], 1.0e-8)
        self.assertTrue(fmeda["diagnostic_coverage_verified"])
        self.assertTrue(fmeda["signed_oif_v2"])
        self.assertEqual(fmeda["fail_open_count"], 0)
        self.assertTrue(fmeda["certified"])
        self.assertIs(fmeda["physical_execution_authorized"], False)

        # 4. Native Go Zero-Dep Multi-Axis Safety Envelope & Rate-Limiter Verifier
        go_env = v145["v145_go_envelope"]
        self.assertEqual(go_env["cli_command"], "gpai go-envelope")
        self.assertTrue(go_env["single_pass_linear_scan"])
        self.assertTrue(go_env["multi_axis_rate_limiter_audit"])
        self.assertEqual(
            go_env["axes_checked"], ["position", "velocity", "acceleration", "jerk"]
        )
        self.assertEqual(go_env["embodiment_count"], 9)
        self.assertEqual(go_env["external_deps"], 0)
        self.assertTrue(go_env["race_clean"])
        self.assertTrue(go_env["wasm_verified"])
        self.assertEqual(go_env["fail_open_count"], 0)
        self.assertTrue(go_env["certified"])
        self.assertIs(go_env["physical_execution_authorized"], False)

        # Backwards compatibility with v35..v140 helpers
        v140 = get_v140_benchmark_portal_data()
        self.assertEqual(v140["schema"], "gpai.benchmark_portal.v140")
        self.assertEqual(v140["version"], "140.0.0")
        self.assertEqual(len(v140["tracks"]), 85)
        self.assertIs(v140["physical_execution_authorized"], False)

        v135 = get_v135_benchmark_portal_data()
        self.assertEqual(v135["schema"], "gpai.benchmark_portal.v135")
        self.assertEqual(v135["version"], "135.0.0")
        self.assertEqual(len(v135["tracks"]), 81)
        self.assertIs(v135["physical_execution_authorized"], False)

        v130 = get_v130_benchmark_portal_data()
        self.assertEqual(v130["version"], "130.0.0")
        self.assertEqual(len(v130["tracks"]), 77)
        self.assertIs(v130["physical_execution_authorized"], False)

        v125 = get_v125_benchmark_portal_data()
        self.assertEqual(v125["version"], "125.0.0")
        self.assertEqual(len(v125["tracks"]), 73)
        self.assertIs(v125["physical_execution_authorized"], False)

        v120 = get_v120_benchmark_portal_data()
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

    def test_v145_html_contains_hazmat_formal_panel_metadata_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v145.0.0", txt)
            self.assertIn(
                "Hazmat, Intersection &amp; Formal Hardware Assurance: ATEX Hazmat Shield, Intersection Right-of-Way, FMEDA Diagnostic Coverage &amp; Go Envelope Verifier",
                txt,
            )
            self.assertIn("9 Embodiments", txt)
            self.assertIn("All Benchmarks (89)", txt)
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
                msg="External HTTP/HTTPS script or stylesheet link detected in v145 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v145 Hazmat, Intersection & Formal Hardware Assurance panel & all 4 scorecards
            self.assertIn('id="v145HazmatFormalPanel"', txt)

            # 1. ATEX / Hazmat Explosive-Atmosphere Shield
            self.assertIn('id="section-v145_atex_hazmat"', txt)
            self.assertIn('id="scorecardV145AtexShield"', txt)
            self.assertIn("gpai atex-shield", txt)
            self.assertIn("Zone 0/1/2 LEL + T1–T6 Surface Cutoff", txt)
            self.assertIn('data-filter="v145_atex_hazmat"', txt)

            # 2. Multi-Agent Urban Intersection Right-of-Way & Crosswalk Shield
            self.assertIn('id="section-v145_intersection_row"', txt)
            self.assertIn('id="scorecardV145IntersectionRow"', txt)
            self.assertIn("gpai intersection-row", txt)
            self.assertIn("VRU/EMS Priority + Deadlock-Free Reservation", txt)
            self.assertIn('data-filter="v145_intersection_row"', txt)

            # 3. Deterministic Hardware FMEDA & Diagnostic Coverage Verifier
            self.assertIn('id="section-v145_fmeda_dc"', txt)
            self.assertIn('id="scorecardV145FmedaDc"', txt)
            self.assertIn("gpai fmeda-dc", txt)
            self.assertIn("ISO 26262 ASIL-D SPFM/LFM/PMHF Proof", txt)
            self.assertIn('data-filter="v145_fmeda_dc"', txt)

            # 4. Native Go Zero-Dep Multi-Axis Safety Envelope & Rate-Limiter Verifier
            self.assertIn('id="section-v145_go_envelope"', txt)
            self.assertIn('id="scorecardV145GoEnvelope"', txt)
            self.assertIn("gpai go-envelope", txt)
            self.assertIn("Single-Pass O(N) Multi-Axis Pos/Vel/Acc/Jerk", txt)
            self.assertIn('data-filter="v145_go_envelope"', txt)

            # Inline v145 metadata JSON block (plus ALL preserved v40..v140 blocks)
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
                if block_id == "gpaiPortalMetadataV140":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v140")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 85)
                if block_id == "gpaiPortalMetadataV145":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v145")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 89)

    def test_committed_site_benchmarks_html_is_up_to_date_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v145.0.0", txt)
        self.assertIn('id="v145HazmatFormalPanel"', txt)
        self.assertIn("gpaiPortalMetadataV145", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardV145AtexShield",
            "scorecardV145IntersectionRow",
            "scorecardV145FmedaDc",
            "scorecardV145GoEnvelope",
            "gpai atex-shield",
            "gpai intersection-row",
            "gpai fmeda-dc",
            "gpai go-envelope",
            "All Benchmarks (89)",
            "All Benchmarks (85)",
        ):
            self.assertIn(
                token, txt, f"Missing v145 token in committed site/benchmarks.html: {token}"
            )
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
