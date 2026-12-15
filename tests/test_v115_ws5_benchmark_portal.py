"""v115.0.0 Workstream 5 Tests: Fleet Resilience — R2R/V2X Safety Broadcast, Energy Fleet Scheduler, Online RV Monitor & Go Binary Wire Codec Portal."""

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
    write_benchmark_portal_html,
)


class TestV115WS5BenchmarkPortal(unittest.TestCase):
    def test_v115_structured_portal_data_contract(self) -> None:
        v115 = get_v115_benchmark_portal_data()
        self.assertEqual(v115["schema"], "gpai.benchmark_portal.v115")
        self.assertEqual(v115["version"], "115.0.0")
        self.assertEqual(v115["embodiment_count"], 9)
        self.assertEqual(len(v115["embodiments"]), 9)
        self.assertEqual(v115["open_hardware_profiles"], 5)
        self.assertIs(v115["physical_execution_authorized"], False)
        self.assertIs(v115["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v115["tracks"]), 65)

        track_ids = {t["track_id"] for t in v115["tracks"]}
        for expected_tid in (
            "v115_r2r_broadcast",
            "v115_energy_scheduler",
            "v115_rv_monitor",
            "v115_go_wire",
        ):
            self.assertIn(expected_tid, track_ids)

        # 1. Cryptographic R2R / V2X Safety-Broadcast Protocol
        r2r = v115["v115_r2r_broadcast"]
        self.assertEqual(r2r["cli_command"], "gpai r2r-broadcast")
        self.assertTrue(r2r["kinematic_spoof_defense"])
        self.assertTrue(r2r["estop_fleet_propagation"])
        self.assertTrue(r2r["cryptographic_beacon_auth"])
        self.assertTrue(r2r["signed_oif_v2"])
        self.assertEqual(r2r["fail_open_count"], 0)
        self.assertTrue(r2r["certified"])
        self.assertIs(r2r["physical_execution_authorized"], False)

        # 2. Safety-Constrained Energy & Charging-Dock Scheduler
        energy = v115["v115_energy_scheduler"]
        self.assertEqual(energy["cli_command"], "gpai energy-scheduler")
        self.assertTrue(energy["no_stranding_reserve"])
        self.assertTrue(energy["site_breaker_kw_cap"])
        self.assertTrue(energy["charging_dock_arbitration"])
        self.assertTrue(energy["signed_oif_v2"])
        self.assertEqual(energy["fail_open_count"], 0)
        self.assertTrue(energy["certified"])
        self.assertIs(energy["physical_execution_authorized"], False)

        # 3. Online O(1)-Memory Runtime Verification (ptMTL) Monitor
        rv = v115["v115_rv_monitor"]
        self.assertEqual(rv["cli_command"], "gpai rv-monitor")
        self.assertTrue(rv["o1_memory_ptmtl"])
        self.assertTrue(rv["three_valued_ltl3"])
        self.assertTrue(rv["latched_trip_dual_operator_reset"])
        self.assertTrue(rv["signed_oif_v2"])
        self.assertEqual(rv["fail_open_count"], 0)
        self.assertTrue(rv["certified"])
        self.assertIs(rv["physical_execution_authorized"], False)

        # 4. Native Go Compact Binary OIF-v2 Wire Codec
        wire = v115["v115_go_wire"]
        self.assertEqual(wire["cli_command"], "gpai go-wire")
        self.assertTrue(wire["gpai_tlv_wire_codec"])
        self.assertTrue(wire["constant_time_sha256"])
        self.assertEqual(wire["embodiment_count"], 9)
        self.assertEqual(wire["external_deps"], 0)
        self.assertTrue(wire["race_clean"])
        self.assertTrue(wire["wasm_verified"])
        self.assertEqual(wire["fail_open_count"], 0)
        self.assertTrue(wire["certified"])
        self.assertIs(wire["physical_execution_authorized"], False)

        # Backwards compatibility with v35..v110 helpers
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

    def test_v115_html_contains_fleet_resilience_panel_metadata_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v115.0.0", txt)
            self.assertIn(
                "Fleet Resilience: R2R/V2X Safety Broadcast, Energy Fleet Scheduler, Online RV Monitor &amp; Go Binary Wire Codec",
                txt,
            )
            self.assertIn("9 Embodiments", txt)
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
                msg="External HTTP/HTTPS script or stylesheet link detected in v115 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v115 Fleet Resilience panel & all 4 scorecards
            self.assertIn('id="v115FleetResiliencePanel"', txt)

            # 1. Cryptographic R2R / V2X Safety-Broadcast Protocol
            self.assertIn('id="section-v115_r2r_broadcast"', txt)
            self.assertIn('id="scorecardV115R2rBroadcast"', txt)
            self.assertIn("gpai r2r-broadcast", txt)
            self.assertIn("Kinematic Spoof Defense", txt)
            self.assertIn('data-filter="v115_r2r_broadcast"', txt)

            # 2. Safety-Constrained Energy & Charging-Dock Scheduler
            self.assertIn('id="section-v115_energy_scheduler"', txt)
            self.assertIn('id="scorecardV115EnergyScheduler"', txt)
            self.assertIn("gpai energy-scheduler", txt)
            self.assertIn("No-Stranding Reserve", txt)
            self.assertIn('data-filter="v115_energy_scheduler"', txt)

            # 3. Online O(1)-Memory Runtime Verification (ptMTL) Monitor
            self.assertIn('id="section-v115_rv_monitor"', txt)
            self.assertIn('id="scorecardV115RvMonitor"', txt)
            self.assertIn("gpai rv-monitor", txt)
            self.assertIn("3-Valued LTL3", txt)
            self.assertIn('data-filter="v115_rv_monitor"', txt)

            # 4. Native Go Compact Binary OIF-v2 Wire Codec
            self.assertIn('id="section-v115_go_wire"', txt)
            self.assertIn('id="scorecardV115GoWire"', txt)
            self.assertIn("gpai go-wire", txt)
            self.assertIn("GPAI TLV", txt)
            self.assertIn('data-filter="v115_go_wire"', txt)

            # Inline v115 metadata JSON block (plus ALL preserved v40..v110 blocks)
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
                if block_id == "gpaiPortalMetadataV110":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v110")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 61)
                if block_id == "gpaiPortalMetadataV115":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v115")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 65)

    def test_committed_site_benchmarks_html_is_up_to_date_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v115.0.0", txt)
        self.assertIn('id="v115FleetResiliencePanel"', txt)
        self.assertIn("gpaiPortalMetadataV115", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardV115R2rBroadcast",
            "scorecardV115EnergyScheduler",
            "scorecardV115RvMonitor",
            "scorecardV115GoWire",
            "gpai r2r-broadcast",
            "gpai energy-scheduler",
            "gpai rv-monitor",
            "gpai go-wire",
            "All Benchmarks (65)",
            "All Benchmarks (61)",
        ):
            self.assertIn(token, txt, f"Missing v115 token in committed site/benchmarks.html: {token}")
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
