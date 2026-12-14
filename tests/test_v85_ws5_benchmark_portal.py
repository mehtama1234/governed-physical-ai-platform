"""v85.0.0 Workstream 5 Tests: Swarm Economy, Real-Time HIL Bus, Actuarial Underwriting & Live WASM Verifier Portal."""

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
    write_benchmark_portal_html,
)


class TestV85WS5BenchmarkPortal(unittest.TestCase):
    def test_v85_structured_portal_data_contract(self) -> None:
        v85 = get_v85_benchmark_portal_data()
        self.assertEqual(v85["schema"], "gpai.benchmark_portal.v85")
        self.assertEqual(v85["version"], "85.0.0")
        self.assertEqual(v85["embodiment_count"], 9)
        self.assertEqual(len(v85["embodiments"]), 9)
        self.assertEqual(v85["open_hardware_profiles"], 5)
        self.assertIs(v85["physical_execution_authorized"], False)
        self.assertIs(v85["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v85["tracks"]), 41)

        track_ids = {t["track_id"] for t in v85["tracks"]}
        for expected_tid in (
            "v85_swarm_auction",
            "v85_swarm_hil_bus",
            "v85_fleet_underwriting",
            "v85_wasm_bundle",
        ):
            self.assertIn(expected_tid, track_ids)

        # 1. Governed Multi-Robot VCG Task-Allocation & Auction Market
        auction = v85["v85_swarm_auction"]
        self.assertEqual(auction["cli_command"], "gpai swarm-auction")
        self.assertEqual(auction["mechanism"], "VCG")
        self.assertTrue(auction["fail_closed_safety_disqualification"])
        self.assertTrue(auction["signed_oif_v2"])
        self.assertTrue(auction["settlement_proof_verified"])
        self.assertEqual(auction["fail_open_count"], 0)
        self.assertTrue(auction["certified"])
        self.assertIs(auction["physical_execution_authorized"], False)

        # 2. Real-Time HIL Multi-Robot CAN-FD / EtherCAT Swarm Bus
        hil_bus = v85["v85_swarm_hil_bus"]
        self.assertEqual(hil_bus["cli_command"], "gpai swarm-hil-bus")
        self.assertIn("CAN-FD", hil_bus["protocols"])
        self.assertIn("EtherCAT", hil_bus["protocols"])
        self.assertEqual(hil_bus["frame_integrity"], "CRC-16")
        self.assertEqual(hil_bus["cycle_hz"], 1000)
        self.assertTrue(hil_bus["watchdog_sto"])
        self.assertTrue(hil_bus["pairwise_3d_cbf"])
        self.assertLess(float(hil_bus["p99_us"]), 50.0)
        self.assertEqual(hil_bus["fail_open_count"], 0)
        self.assertTrue(hil_bus["certified"])
        self.assertIs(hil_bus["physical_execution_authorized"], False)

        # 3. Continuous Fleet Compliance & Actuarial Insurance Underwriting
        underwriting = v85["v85_fleet_underwriting"]
        self.assertEqual(underwriting["cli_command"], "gpai fleet-underwrite")
        self.assertEqual(underwriting["rating_tiers"][0], "AAA")
        self.assertEqual(underwriting["rating_tiers"][-1], "DECLINED")
        self.assertTrue(underwriting["eail_enabled"])
        self.assertTrue(underwriting["selective_disclosure_merkle"])
        self.assertEqual(underwriting["proprietary_leakage_count"], 0)
        self.assertEqual(underwriting["fail_open_count"], 0)
        self.assertTrue(underwriting["certified"])
        self.assertIs(underwriting["physical_execution_authorized"], False)

        # 4. Live Go/WebAssembly Verifier Conformance & Offline Browser Bundle
        wasm_bundle = v85["v85_wasm_bundle"]
        self.assertEqual(wasm_bundle["cli_command"], "gpai wasm-verify")
        self.assertEqual(wasm_bundle["build_target"], "GOOS=js GOARCH=wasm")
        self.assertTrue(wasm_bundle["magic_header_verified"])
        self.assertTrue(wasm_bundle["sha256_verified"])
        self.assertTrue(wasm_bundle["hmac_verified"])
        self.assertEqual(wasm_bundle["embodiment_parity_count"], 9)
        self.assertEqual(wasm_bundle["embodiment_parity_total"], 9)
        self.assertTrue(wasm_bundle["offline_browser_bundle"])
        self.assertEqual(wasm_bundle["fail_open_count"], 0)
        self.assertTrue(wasm_bundle["certified"])
        self.assertIs(wasm_bundle["physical_execution_authorized"], False)

        # Backwards compatibility with v35..v80 helpers
        v80 = get_v80_benchmark_portal_data()
        self.assertEqual(v80["schema"], "gpai.benchmark_portal.v80")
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

    def test_v85_html_contains_swarm_economy_panel_metadata_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v85.0.0", txt)
            self.assertIn("Swarm Economy, Real-Time HIL Bus, Actuarial Underwriting", txt)
            self.assertIn("9 Embodiments", txt)
            self.assertIn("All Benchmarks (41)", txt)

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
                msg="External HTTP/HTTPS script or stylesheet link detected in v85 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v85 Swarm Economy panel & all 4 scorecards
            self.assertIn('id="v85SwarmEconomyPanel"', txt)

            # 1. Governed Multi-Robot VCG Auction Market
            self.assertIn('id="section-v85_swarm_auction"', txt)
            self.assertIn('id="scorecardV85SwarmAuction"', txt)
            self.assertIn("gpai swarm-auction", txt)
            self.assertIn('data-filter="v85_swarm_auction"', txt)

            # 2. Real-Time HIL Swarm Bus
            self.assertIn('id="section-v85_swarm_hil_bus"', txt)
            self.assertIn('id="scorecardV85SwarmHilBus"', txt)
            self.assertIn("gpai swarm-hil-bus", txt)
            self.assertIn("1 kHz", txt)
            self.assertIn("Watchdog STO", txt)
            self.assertIn('data-filter="v85_swarm_hil_bus"', txt)

            # 3. Continuous Fleet Actuarial Underwriting
            self.assertIn('id="section-v85_fleet_underwriting"', txt)
            self.assertIn('id="scorecardV85FleetUnderwriting"', txt)
            self.assertIn("gpai fleet-underwrite", txt)
            self.assertIn("AAA–DECLINED", txt)
            self.assertIn("EAIL", txt)
            self.assertIn('data-filter="v85_fleet_underwriting"', txt)

            # 4. Live Go/WASM Verifier Bundle
            self.assertIn('id="section-v85_wasm_bundle"', txt)
            self.assertIn('id="scorecardV85WasmBundle"', txt)
            self.assertIn("gpai wasm-verify", txt)
            self.assertIn("js/wasm", txt)
            self.assertIn('data-filter="v85_wasm_bundle"', txt)

            # Inline v85 metadata JSON block (plus ALL preserved v40..v80 blocks)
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
                if block_id == "gpaiPortalMetadataV85":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v85")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 41)

    def test_committed_site_benchmarks_html_is_up_to_date_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v85.0.0", txt)
        self.assertIn('id="v85SwarmEconomyPanel"', txt)
        self.assertIn("gpaiPortalMetadataV85", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardV85SwarmAuction",
            "scorecardV85SwarmHilBus",
            "scorecardV85FleetUnderwriting",
            "scorecardV85WasmBundle",
            "gpai swarm-auction",
            "gpai swarm-hil-bus",
            "gpai fleet-underwrite",
            "gpai wasm-verify",
            "AAA–DECLINED",
            "js/wasm",
        ):
            self.assertIn(token, txt, f"Missing v85 token in committed site/benchmarks.html: {token}")
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
