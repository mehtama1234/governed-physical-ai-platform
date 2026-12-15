"""v120.0.0 Workstream 5 Tests: Sovereign Autonomy & Auditability — Black-Box Flight Recorder, Multi-Tenant Isolation, Predictive Wear LOTO & Go Timeline Reconstructor Portal."""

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
    write_benchmark_portal_html,
)


class TestV120WS5BenchmarkPortal(unittest.TestCase):
    def test_v120_structured_portal_data_contract(self) -> None:
        v120 = get_v120_benchmark_portal_data()
        self.assertEqual(v120["schema"], "gpai.benchmark_portal.v120")
        self.assertEqual(v120["version"], "120.0.0")
        self.assertEqual(v120["embodiment_count"], 9)
        self.assertEqual(len(v120["embodiments"]), 9)
        self.assertEqual(v120["open_hardware_profiles"], 5)
        self.assertIs(v120["physical_execution_authorized"], False)
        self.assertIs(v120["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v120["tracks"]), 69)

        track_ids = {t["track_id"] for t in v120["tracks"]}
        for expected_tid in (
            "v120_blackbox_recorder",
            "v120_tenant_isolation",
            "v120_wear_governor",
            "v120_go_timeline",
        ):
            self.assertIn(expected_tid, track_ids)

        # 1. Cryptographic Tamper-Proof Black-Box Flight Recorder
        bb = v120["v120_blackbox_recorder"]
        self.assertEqual(bb["cli_command"], "gpai blackbox-recorder")
        self.assertTrue(bb["ring_buffer_crash_freeze"])
        self.assertTrue(bb["hash_chain_gap_detection"])
        self.assertTrue(bb["tamper_proof_blackbox"])
        self.assertTrue(bb["signed_oif_v2"])
        self.assertEqual(bb["fail_open_count"], 0)
        self.assertTrue(bb["certified"])
        self.assertIs(bb["physical_execution_authorized"], False)

        # 2. Multi-Tenant Workcell Isolation & Capability RBAC
        tenant = v120["v120_tenant_isolation"]
        self.assertEqual(tenant["cli_command"], "gpai tenant-isolation")
        self.assertTrue(tenant["cross_tenant_denial"])
        self.assertTrue(tenant["shared_zone_estop"])
        self.assertTrue(tenant["capability_rbac"])
        self.assertTrue(tenant["signed_oif_v2"])
        self.assertEqual(tenant["fail_open_count"], 0)
        self.assertTrue(tenant["certified"])
        self.assertIs(tenant["physical_execution_authorized"], False)

        # 3. Predictive Actuator Wear & Maintenance LOTO Governor
        wear = v120["v120_wear_governor"]
        self.assertEqual(wear["cli_command"], "gpai wear-governor")
        self.assertTrue(wear["palmgren_miner_fatigue"])
        self.assertTrue(wear["backlash_loto"])
        self.assertTrue(wear["technician_hmac_clear"])
        self.assertTrue(wear["signed_oif_v2"])
        self.assertEqual(wear["fail_open_count"], 0)
        self.assertTrue(wear["certified"])
        self.assertIs(wear["physical_execution_authorized"], False)

        # 4. Native Go Multi-Robot OIF-v2 Timeline Reconstructor
        timeline = v120["v120_go_timeline"]
        self.assertEqual(timeline["cli_command"], "gpai go-timeline")
        self.assertTrue(timeline["gap_clock_rollback_fork_detection"])
        self.assertTrue(timeline["multi_robot_oif_v2_timeline"])
        self.assertEqual(timeline["embodiment_count"], 9)
        self.assertEqual(timeline["external_deps"], 0)
        self.assertTrue(timeline["race_clean"])
        self.assertTrue(timeline["wasm_verified"])
        self.assertEqual(timeline["fail_open_count"], 0)
        self.assertTrue(timeline["certified"])
        self.assertIs(timeline["physical_execution_authorized"], False)

        # Backwards compatibility with v35..v115 helpers
        v115 = get_v115_benchmark_portal_data()
        self.assertEqual(v115["schema"], "gpai.benchmark_portal.v115")
        self.assertEqual(v115["version"], "115.0.0")
        self.assertEqual(len(v115["tracks"]), 65)
        self.assertIs(v115["physical_execution_authorized"], False)

        v110 = get_v110_benchmark_portal_data()
        self.assertEqual(v110["schema"], "gpai.benchmark_portal.v110")
        self.assertEqual(v110["version"], "110.0.0")
        self.assertEqual(len(v110["tracks"]), 61)
        self.assertIs(v110["physical_execution_authorized"], False)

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

    def test_v120_html_contains_sovereign_autonomy_panel_metadata_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v120.0.0", txt)
            self.assertIn(
                "Sovereign Autonomy &amp; Auditability: Black-Box Flight Recorder, Multi-Tenant Isolation, Predictive Wear LOTO &amp; Go Timeline Reconstructor",
                txt,
            )
            self.assertIn("9 Embodiments", txt)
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
                msg="External HTTP/HTTPS script or stylesheet link detected in v120 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v120 Sovereign Autonomy & Auditability panel & all 4 scorecards
            self.assertIn('id="v120SovereignAutonomyPanel"', txt)

            # 1. Cryptographic Tamper-Proof Black-Box Flight Recorder
            self.assertIn('id="section-v120_blackbox_recorder"', txt)
            self.assertIn('id="scorecardV120BlackboxRecorder"', txt)
            self.assertIn("gpai blackbox-recorder", txt)
            self.assertIn("Ring-Buffer Crash Freeze", txt)
            self.assertIn('data-filter="v120_blackbox_recorder"', txt)

            # 2. Multi-Tenant Workcell Isolation & Capability RBAC
            self.assertIn('id="section-v120_tenant_isolation"', txt)
            self.assertIn('id="scorecardV120TenantIsolation"', txt)
            self.assertIn("gpai tenant-isolation", txt)
            self.assertIn("Cross-Tenant Denial", txt)
            self.assertIn('data-filter="v120_tenant_isolation"', txt)

            # 3. Predictive Actuator Wear & Maintenance LOTO Governor
            self.assertIn('id="section-v120_wear_governor"', txt)
            self.assertIn('id="scorecardV120WearGovernor"', txt)
            self.assertIn("gpai wear-governor", txt)
            self.assertIn("Palmgren-Miner Fatigue", txt)
            self.assertIn('data-filter="v120_wear_governor"', txt)

            # 4. Native Go Multi-Robot OIF-v2 Timeline Reconstructor
            self.assertIn('id="section-v120_go_timeline"', txt)
            self.assertIn('id="scorecardV120GoTimeline"', txt)
            self.assertIn("gpai go-timeline", txt)
            self.assertIn("Gap/Clock-Rollback/Fork Detection", txt)
            self.assertIn('data-filter="v120_go_timeline"', txt)

            # Inline v120 metadata JSON block (plus ALL preserved v40..v115 blocks)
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
                if block_id == "gpaiPortalMetadataV115":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v115")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 65)
                if block_id == "gpaiPortalMetadataV120":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v120")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 69)

    def test_committed_site_benchmarks_html_is_up_to_date_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v120.0.0", txt)
        self.assertIn('id="v120SovereignAutonomyPanel"', txt)
        self.assertIn("gpaiPortalMetadataV120", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardV120BlackboxRecorder",
            "scorecardV120TenantIsolation",
            "scorecardV120WearGovernor",
            "scorecardV120GoTimeline",
            "gpai blackbox-recorder",
            "gpai tenant-isolation",
            "gpai wear-governor",
            "gpai go-timeline",
            "All Benchmarks (69)",
            "All Benchmarks (65)",
        ):
            self.assertIn(token, txt, f"Missing v120 token in committed site/benchmarks.html: {token}")
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
