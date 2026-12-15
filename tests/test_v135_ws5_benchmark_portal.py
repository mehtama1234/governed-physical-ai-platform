"""v135.0.0 Workstream 5 Tests: Manipulation & Building-Systems Governance — Tactile Grasp Shield, Building PLC Interlock, CycloneDX SBOM Gate & Go Bundle Diff Portal."""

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
    write_benchmark_portal_html,
)


class TestV135WS5BenchmarkPortal(unittest.TestCase):
    def test_v135_structured_portal_data_contract(self) -> None:
        v135 = get_v135_benchmark_portal_data()
        self.assertEqual(v135["schema"], "gpai.benchmark_portal.v135")
        self.assertEqual(v135["version"], "135.0.0")
        self.assertEqual(v135["embodiment_count"], 9)
        self.assertEqual(len(v135["embodiments"]), 9)
        self.assertEqual(v135["open_hardware_profiles"], 5)
        self.assertIs(v135["physical_execution_authorized"], False)
        self.assertIs(v135["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v135["tracks"]), 81)

        track_ids = {t["track_id"] for t in v135["tracks"]}
        for expected_tid in (
            "v135_tactile_grasp",
            "v135_building_interlock",
            "v135_sbom_gate",
            "v135_go_bundle_diff",
        ):
            self.assertIn(expected_tid, track_ids)

        # 1. Tactile Slip & Fragile-Grasp Force Shield
        tactile = v135["v135_tactile_grasp"]
        self.assertEqual(tactile["cli_command"], "gpai tactile-grasp")
        self.assertTrue(tactile["coulomb_friction_cone"])
        self.assertTrue(tactile["anti_crush_force_cap"])
        self.assertTrue(tactile["safe_retract_on_slip"])
        self.assertTrue(tactile["signed_oif_v2"])
        self.assertEqual(tactile["fail_open_count"], 0)
        self.assertTrue(tactile["certified"])
        self.assertIs(tactile["physical_execution_authorized"], False)

        # 2. Building-Systems PLC Interlock Governor
        interlock = v135["v135_building_interlock"]
        self.assertEqual(interlock["cli_command"], "gpai building-interlock")
        self.assertTrue(interlock["elevator_handshake"])
        self.assertTrue(interlock["fire_door_interlock"])
        self.assertTrue(interlock["conveyor_handshake"])
        self.assertTrue(interlock["fire_alarm_override"])
        self.assertTrue(interlock["signed_oif_v2"])
        self.assertEqual(interlock["fail_open_count"], 0)
        self.assertTrue(interlock["certified"])
        self.assertIs(interlock["physical_execution_authorized"], False)

        # 3. CycloneDX 1.5 SBOM & Zero-Trust Supply-Chain Gate
        sbom = v135["v135_sbom_gate"]
        self.assertEqual(sbom["cli_command"], "gpai sbom-gate")
        self.assertEqual(sbom["cyclonedx_version"], "1.5")
        self.assertEqual(sbom["runtime_core_external_deps"], 0)
        self.assertEqual(sbom["max_allowed_cvss"], 7.0)
        self.assertTrue(sbom["merkle_sbom_seal"])
        self.assertTrue(sbom["signed_oif_v2"])
        self.assertEqual(sbom["fail_open_count"], 0)
        self.assertTrue(sbom["certified"])
        self.assertIs(sbom["physical_execution_authorized"], False)

        # 4. Native Go OIF-v2 Structural Bundle Diff & Tamper Locator
        go_diff = v135["v135_go_bundle_diff"]
        self.assertEqual(go_diff["cli_command"], "gpai go-bundle-diff")
        self.assertTrue(go_diff["recursive_json_path_diff"])
        self.assertTrue(go_diff["auth_tamper_flag"])
        self.assertEqual(go_diff["embodiment_count"], 9)
        self.assertEqual(go_diff["external_deps"], 0)
        self.assertTrue(go_diff["race_clean"])
        self.assertTrue(go_diff["wasm_verified"])
        self.assertEqual(go_diff["fail_open_count"], 0)
        self.assertTrue(go_diff["certified"])
        self.assertIs(go_diff["physical_execution_authorized"], False)

        # Backwards compatibility with v35..v130 helpers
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

    def test_v135_html_contains_manipulation_interlock_panel_metadata_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v135.0.0", txt)
            self.assertIn(
                "Manipulation &amp; Building-Systems Governance: Tactile Grasp Shield, Building PLC Interlock, CycloneDX SBOM Gate &amp; Go Bundle Diff",
                txt,
            )
            self.assertIn("9 Embodiments", txt)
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
                msg="External HTTP/HTTPS script or stylesheet link detected in v135 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v135 Manipulation & Building-Systems Governance panel & all 4 scorecards
            self.assertIn('id="v135ManipulationInterlockPanel"', txt)

            # 1. Tactile Slip & Fragile-Grasp Force Shield
            self.assertIn('id="section-v135_tactile_grasp"', txt)
            self.assertIn('id="scorecardV135TactileGrasp"', txt)
            self.assertIn("gpai tactile-grasp", txt)
            self.assertIn("Coulomb Friction Cone + Anti-Crush + Safe Retract", txt)
            self.assertIn('data-filter="v135_tactile_grasp"', txt)

            # 2. Building-Systems PLC Interlock Governor
            self.assertIn('id="section-v135_building_interlock"', txt)
            self.assertIn('id="scorecardV135BuildingInterlock"', txt)
            self.assertIn("gpai building-interlock", txt)
            self.assertIn("Elevator/Fire-Door/Conveyor Handshake + Fire-Alarm Override", txt)
            self.assertIn('data-filter="v135_building_interlock"', txt)

            # 3. CycloneDX 1.5 SBOM & Zero-Trust Supply-Chain Gate
            self.assertIn('id="section-v135_sbom_gate"', txt)
            self.assertIn('id="scorecardV135SbomGate"', txt)
            self.assertIn("gpai sbom-gate", txt)
            self.assertIn("0 runtime_core Deps", txt)
            self.assertIn('data-filter="v135_sbom_gate"', txt)

            # 4. Native Go OIF-v2 Structural Bundle Diff & Tamper Locator
            self.assertIn('id="section-v135_go_bundle_diff"', txt)
            self.assertIn('id="scorecardV135GoBundleDiff"', txt)
            self.assertIn("gpai go-bundle-diff", txt)
            self.assertIn("Recursive JSON Path Diff + Auth Tamper Flag", txt)
            self.assertIn('data-filter="v135_go_bundle_diff"', txt)

            # Inline v135 metadata JSON block (plus ALL preserved v40..v130 blocks)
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
                if block_id == "gpaiPortalMetadataV130":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v130")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 77)
                if block_id == "gpaiPortalMetadataV135":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v135")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 81)

    def test_committed_site_benchmarks_html_is_up_to_date_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v135.0.0", txt)
        self.assertIn('id="v135ManipulationInterlockPanel"', txt)
        self.assertIn("gpaiPortalMetadataV135", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardV135TactileGrasp",
            "scorecardV135BuildingInterlock",
            "scorecardV135SbomGate",
            "scorecardV135GoBundleDiff",
            "gpai tactile-grasp",
            "gpai building-interlock",
            "gpai sbom-gate",
            "gpai go-bundle-diff",
            "All Benchmarks (81)",
            "All Benchmarks (77)",
        ):
            self.assertIn(token, txt, f"Missing v135 token in committed site/benchmarks.html: {token}")
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
