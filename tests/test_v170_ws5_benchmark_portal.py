"""v170.0.0 Workstream 5 Tests: 109-Track Zero-Trust Sensor CoC, ISO/IEC 42001 AIMS & Compositional CBF Arbiter OS Portal."""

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
    get_v165_benchmark_portal_data,
    get_v170_benchmark_portal_data,
    write_benchmark_portal_html,
)


class TestV170WS5BenchmarkPortal(unittest.TestCase):
    def test_v170_structured_portal_data_contract(self) -> None:
        v170 = get_v170_benchmark_portal_data()
        self.assertEqual(v170["schema"], "gpai.benchmark_portal.v170")
        self.assertEqual(v170["version"], "170.0.0")
        self.assertEqual(v170["embodiment_count"], 9)
        self.assertEqual(len(v170["embodiments"]), 9)
        self.assertEqual(v170["open_hardware_profiles"], 5)
        self.assertIs(v170["physical_execution_authorized"], False)
        self.assertIs(v170["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v170["tracks"]), 109)

        track_ids = {t["track_id"] for t in v170["tracks"]}
        for expected_tid in (
            "v170_sensor_coc",
            "v170_iso42001_gate",
            "v170_cbf_arbiter",
            "v170_go_coc_cbf",
        ):
            self.assertIn(expected_tid, track_ids)

        # 1. Zero-Trust Sensor Chain-of-Custody Gate
        coc = v170["v170_sensor_coc"]
        self.assertEqual(coc["cli_command"], "gpai sensor-coc")
        self.assertEqual(coc["sensor_modalities_count"], 4)
        self.assertTrue(coc["hardware_signature_verified"])
        self.assertTrue(coc["tampered_frame_blocked"])
        self.assertTrue(coc["replay_nonce_verified"])
        self.assertTrue(coc["signed_oif_v2"])
        self.assertEqual(coc["fail_open_count"], 0)
        self.assertTrue(coc["certified"])
        self.assertIs(coc["physical_execution_authorized"], False)

        # 2. ISO/IEC 42001 AIMS Conformance Gate
        iso = v170["v170_iso42001_gate"]
        self.assertEqual(iso["cli_command"], "gpai iso42001-gate")
        self.assertEqual(iso["standard"], "ISO/IEC 42001:2023")
        self.assertEqual(iso["annex_a_controls_verified"], 38)
        self.assertEqual(iso["clauses_covered_count"], 7)
        self.assertTrue(iso["risk_treatment_verified"])
        self.assertTrue(iso["human_oversight_gate_verified"])
        self.assertTrue(iso["signed_oif_v2"])
        self.assertEqual(iso["fail_open_count"], 0)
        self.assertTrue(iso["certified"])
        self.assertIs(iso["physical_execution_authorized"], False)

        # 3. Compositional CBF Multi-Constraint Safety Arbiter
        cbf = v170["v170_cbf_arbiter"]
        self.assertEqual(cbf["cli_command"], "gpai cbf-arbiter")
        self.assertEqual(cbf["active_barriers_count"], 6)
        self.assertTrue(cbf["qp_feasibility_guaranteed"])
        self.assertTrue(cbf["forward_invariance_verified"])
        self.assertTrue(cbf["cbf_fallback_passivation_verified"])
        self.assertEqual(cbf["max_solve_latency_us"], 42.0)
        self.assertTrue(cbf["signed_oif_v2"])
        self.assertEqual(cbf["fail_open_count"], 0)
        self.assertTrue(cbf["certified"])
        self.assertIs(cbf["physical_execution_authorized"], False)

        # 4. Native Go Zero-Dep 109-Track Zero-Trust CoC, ISO 42001 & CBF Verifier
        go_v170 = v170["v170_go_coc_cbf"]
        self.assertEqual(go_v170["cli_command"], "gpai go-coc-cbf")
        self.assertEqual(go_v170["pillars_count"], 3)
        self.assertEqual(
            go_v170["pillars"],
            ["sensor_coc", "iso42001_gate", "cbf_arbiter"],
        )
        self.assertEqual(go_v170["total_track_count"], 109)
        self.assertEqual(go_v170["embodiment_count"], 9)
        self.assertEqual(go_v170["external_deps"], 0)
        self.assertTrue(go_v170["race_clean"])
        self.assertTrue(go_v170["wasm_verified"])
        self.assertEqual(go_v170["fail_open_count"], 0)
        self.assertTrue(go_v170["certified"])
        self.assertIs(go_v170["physical_execution_authorized"], False)

        # Backwards compatibility with v35..v165 helpers
        for helper, ver, count in (
            (get_v165_benchmark_portal_data, "165.0.0", 105),
            (get_v160_benchmark_portal_data, "160.0.0", 101),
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

    def test_v170_html_contains_zero_trust_cbf_panel_metadata_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v170.0.0", txt)
            self.assertIn("Zero-Trust Sensor CoC, ISO/IEC 42001 AIMS", txt)
            self.assertIn("9 Embodiments", txt)
            self.assertIn("All Benchmarks (109)", txt)
            self.assertIn("All Benchmarks (105)", txt)
            self.assertIn("All Benchmarks (101)", txt)
            self.assertIn("All Benchmarks (97)", txt)
            self.assertIn("All Benchmarks (93)", txt)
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
                msg="External HTTP/HTTPS script or stylesheet link detected in v170 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v170 Zero-Trust CoC & CBF panel & all 4 scorecards
            self.assertIn('id="v170ZeroTrustCbfPanel"', txt)

            # 1. Zero-Trust Sensor Chain-of-Custody Gate
            self.assertIn('id="section-v170_sensor_coc"', txt)
            self.assertIn('id="scorecardV170SensorCoc"', txt)
            self.assertIn("gpai sensor-coc", txt)
            self.assertIn('data-filter="v170_sensor_coc"', txt)

            # 2. ISO/IEC 42001 AIMS Conformance Gate
            self.assertIn('id="section-v170_iso42001_gate"', txt)
            self.assertIn('id="scorecardV170Iso42001Gate"', txt)
            self.assertIn("gpai iso42001-gate", txt)
            self.assertIn('data-filter="v170_iso42001_gate"', txt)

            # 3. Compositional CBF Multi-Constraint Safety Arbiter
            self.assertIn('id="section-v170_cbf_arbiter"', txt)
            self.assertIn('id="scorecardV170CbfArbiter"', txt)
            self.assertIn("gpai cbf-arbiter", txt)
            self.assertIn('data-filter="v170_cbf_arbiter"', txt)

            # 4. Native Go Zero-Dep 109-Track Zero-Trust CoC, ISO 42001 & CBF Verifier
            self.assertIn('id="section-v170_go_coc_cbf"', txt)
            self.assertIn('id="scorecardV170GoCocCbf"', txt)
            self.assertIn("gpai go-coc-cbf", txt)
            self.assertIn('data-filter="v170_go_coc_cbf"', txt)

            # Inline v170 metadata JSON block (plus ALL preserved v40..v165 blocks)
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
                ("gpaiPortalMetadataV165", "165.0.0", 9),
                ("gpaiPortalMetadataV170", "170.0.0", 9),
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
                if block_id == "gpaiPortalMetadataV165":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v165")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 105)
                if block_id == "gpaiPortalMetadataV170":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v170")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 109)

    def test_committed_site_benchmarks_html_is_v170_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v170.0.0", txt)
        self.assertIn('id="v170ZeroTrustCbfPanel"', txt)
        self.assertIn("gpaiPortalMetadataV170", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardV170SensorCoc",
            "scorecardV170Iso42001Gate",
            "scorecardV170CbfArbiter",
            "scorecardV170GoCocCbf",
            "gpai sensor-coc",
            "gpai iso42001-gate",
            "gpai cbf-arbiter",
            "gpai go-coc-cbf",
            "All Benchmarks (109)",
            "All Benchmarks (105)",
        ):
            self.assertIn(
                token, txt, f"Missing v170 token in committed site/benchmarks.html: {token}"
            )
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
