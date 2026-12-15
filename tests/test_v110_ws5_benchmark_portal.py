"""v110.0.0 Workstream 5 Tests: Autonomous Fleet Assurance — 3D Geofence UTM, Cryptographic OTA A/B Patcher, FMEA/STPA Hazard Matrix & Go Ed25519 CRL Rotation Portal."""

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
    write_benchmark_portal_html,
)


class TestV110WS5BenchmarkPortal(unittest.TestCase):
    def test_v110_structured_portal_data_contract(self) -> None:
        v110 = get_v110_benchmark_portal_data()
        self.assertEqual(v110["schema"], "gpai.benchmark_portal.v110")
        self.assertEqual(v110["version"], "110.0.0")
        self.assertEqual(v110["embodiment_count"], 9)
        self.assertEqual(len(v110["embodiments"]), 9)
        self.assertEqual(v110["open_hardware_profiles"], 5)
        self.assertIs(v110["physical_execution_authorized"], False)
        self.assertIs(v110["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v110["tracks"]), 61)

        track_ids = {t["track_id"] for t in v110["tracks"]}
        for expected_tid in (
            "v110_geofence_utm",
            "v110_ota_patcher",
            "v110_fmea_stpa",
            "v110_go_crl",
        ):
            self.assertIn(expected_tid, track_ids)

        # 1. 3D Geofence & 4D Corridor UTM Deconfliction
        geofence = v110["v110_geofence_utm"]
        self.assertEqual(geofence["cli_command"], "gpai geofence-utm")
        self.assertTrue(geofence["keep_in_keep_out_enforced"])
        self.assertTrue(geofence["corridor_4d_deconfliction"])
        self.assertTrue(geofence["spatiotemporal_leases"])
        self.assertTrue(geofence["signed_oif_v2"])
        self.assertEqual(geofence["fail_open_count"], 0)
        self.assertTrue(geofence["certified"])
        self.assertIs(geofence["physical_execution_authorized"], False)

        # 2. Cryptographic Fleet OTA A/B Delta Patcher
        ota = v110["v110_ota_patcher"]
        self.assertEqual(ota["cli_command"], "gpai ota-patcher")
        self.assertTrue(ota["dual_bank_atomic_rollback"])
        self.assertTrue(ota["anti_downgrade_enforced"])
        self.assertTrue(ota["sha256_verified"])
        self.assertTrue(ota["signed_oif_v2"])
        self.assertEqual(ota["fail_open_count"], 0)
        self.assertTrue(ota["certified"])
        self.assertIs(ota["physical_execution_authorized"], False)

        # 3. Automated FMEA / STPA Hazard-Matrix Analyzer
        fmea = v110["v110_fmea_stpa"]
        self.assertEqual(fmea["cli_command"], "gpai fmea-stpa")
        self.assertEqual(fmea["hazard_classes"], 10)
        self.assertTrue(fmea["residual_rpn_gate"])
        self.assertTrue(fmea["merkle_dossier_sealed"])
        self.assertTrue(fmea["signed_oif_v2"])
        self.assertEqual(fmea["fail_open_count"], 0)
        self.assertTrue(fmea["certified"])
        self.assertIs(fmea["physical_execution_authorized"], False)

        # 4. Native Go Ed25519 Trust-Root Rotation & CRL Verifier
        crl = v110["v110_go_crl"]
        self.assertEqual(crl["cli_command"], "gpai go-crl")
        self.assertTrue(crl["monotonic_crl_epochs"])
        self.assertTrue(crl["grace_window_rotation"])
        self.assertTrue(crl["ed25519_verified"])
        self.assertEqual(crl["external_deps"], 0)
        self.assertTrue(crl["race_clean"])
        self.assertTrue(crl["wasm_verified"])
        self.assertEqual(crl["fail_open_count"], 0)
        self.assertTrue(crl["certified"])
        self.assertIs(crl["physical_execution_authorized"], False)

        # Backwards compatibility with v35..v105 helpers
        v105 = get_v105_benchmark_portal_data()
        self.assertEqual(v105["schema"], "gpai.benchmark_portal.v105")
        self.assertEqual(v105["version"], "105.0.0")
        self.assertEqual(len(v105["tracks"]), 57)
        self.assertIs(v105["physical_execution_authorized"], False)

        v100 = get_v100_benchmark_portal_data()
        self.assertEqual(v100["schema"], "gpai.benchmark_portal.v100")
        self.assertEqual(v100["version"], "100.0.0")
        self.assertEqual(len(v100["tracks"]), 53)
        self.assertIs(v100["physical_execution_authorized"], False)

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

    def test_v110_html_contains_fleet_assurance_panel_metadata_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v110.0.0", txt)
            self.assertIn(
                "Autonomous Fleet Assurance: 3D Geofence UTM, Cryptographic OTA A/B Patcher, FMEA/STPA Hazard Matrix &amp; Go Ed25519 CRL Rotation",
                txt,
            )
            self.assertIn("9 Embodiments", txt)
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
                msg="External HTTP/HTTPS script or stylesheet link detected in v110 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v110 Autonomous Fleet Assurance panel & all 4 scorecards
            self.assertIn('id="v110FleetAssurancePanel"', txt)

            # 1. 3D Geofence & 4D Corridor UTM Deconfliction
            self.assertIn('id="section-v110_geofence_utm"', txt)
            self.assertIn('id="scorecardV110GeofenceUtm"', txt)
            self.assertIn("gpai geofence-utm", txt)
            self.assertIn("Keep-In/Keep-Out", txt)
            self.assertIn('data-filter="v110_geofence_utm"', txt)

            # 2. Cryptographic Fleet OTA A/B Delta Patcher
            self.assertIn('id="section-v110_ota_patcher"', txt)
            self.assertIn('id="scorecardV110OtaPatcher"', txt)
            self.assertIn("gpai ota-patcher", txt)
            self.assertIn("Dual-Bank Atomic Rollback", txt)
            self.assertIn('data-filter="v110_ota_patcher"', txt)

            # 3. Automated FMEA / STPA Hazard-Matrix Analyzer
            self.assertIn('id="section-v110_fmea_stpa"', txt)
            self.assertIn('id="scorecardV110FmeaStpa"', txt)
            self.assertIn("gpai fmea-stpa", txt)
            self.assertIn("10 Hazard Classes", txt)
            self.assertIn('data-filter="v110_fmea_stpa"', txt)

            # 4. Native Go Ed25519 Trust-Root Rotation & CRL Verifier
            self.assertIn('id="section-v110_go_crl"', txt)
            self.assertIn('id="scorecardV110GoCrl"', txt)
            self.assertIn("gpai go-crl", txt)
            self.assertIn("Monotonic CRL Epochs", txt)
            self.assertIn('data-filter="v110_go_crl"', txt)

            # Inline v110 metadata JSON block (plus ALL preserved v40..v105 blocks)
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
                if block_id == "gpaiPortalMetadataV105":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v105")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 57)
                if block_id == "gpaiPortalMetadataV110":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v110")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 61)

    def test_committed_site_benchmarks_html_is_up_to_date_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v110.0.0", txt)
        self.assertIn('id="v110FleetAssurancePanel"', txt)
        self.assertIn("gpaiPortalMetadataV110", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardV110GeofenceUtm",
            "scorecardV110OtaPatcher",
            "scorecardV110FmeaStpa",
            "scorecardV110GoCrl",
            "gpai geofence-utm",
            "gpai ota-patcher",
            "gpai fmea-stpa",
            "gpai go-crl",
            "All Benchmarks (61)",
            "All Benchmarks (57)",
        ):
            self.assertIn(token, txt, f"Missing v110 token in committed site/benchmarks.html: {token}")
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
