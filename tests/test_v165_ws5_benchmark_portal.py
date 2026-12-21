"""v165.0.0 Workstream 5 Tests: 105-Track Autonomous Fleet Federation, Parametric Insurance & Continuous Safety-Loop OS Portal."""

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
    write_benchmark_portal_html,
)


class TestV165WS5BenchmarkPortal(unittest.TestCase):
    def test_v165_structured_portal_data_contract(self) -> None:
        v165 = get_v165_benchmark_portal_data()
        self.assertEqual(v165["schema"], "gpai.benchmark_portal.v165")
        self.assertEqual(v165["version"], "165.0.0")
        self.assertEqual(v165["embodiment_count"], 9)
        self.assertEqual(len(v165["embodiments"]), 9)
        self.assertEqual(v165["open_hardware_profiles"], 5)
        self.assertIs(v165["physical_execution_authorized"], False)
        self.assertIs(v165["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v165["tracks"]), 105)

        track_ids = {t["track_id"] for t in v165["tracks"]}
        for expected_tid in (
            "v165_incident_exchange",
            "v165_insurance_oracle",
            "v165_invariant_compiler",
            "v165_go_federation",
        ):
            self.assertIn(expected_tid, track_ids)

        # 1. Cross-Operator Federated Safety Incident Exchange
        exchange = v165["v165_incident_exchange"]
        self.assertEqual(exchange["cli_command"], "gpai incident-exchange")
        self.assertEqual(exchange["federated_operators_count"], 4)
        self.assertEqual(exchange["pii_leakage_count"], 0)
        self.assertTrue(exchange["merkle_advisory_verified"])
        self.assertTrue(exchange["replay_dedup_verified"])
        self.assertTrue(exchange["signed_oif_v2"])
        self.assertEqual(exchange["fail_open_count"], 0)
        self.assertTrue(exchange["certified"])
        self.assertIs(exchange["physical_execution_authorized"], False)

        # 2. Cryptographic Parametric Insurance & Actuarial Telemetry Oracle
        oracle = v165["v165_insurance_oracle"]
        self.assertEqual(oracle["cli_command"], "gpai insurance-oracle")
        self.assertTrue(oracle["parametric_trigger_verified"])
        self.assertEqual(oracle["payout_settlement_sla_ms"], 250.0)
        self.assertTrue(oracle["tampered_claim_blocked"])
        self.assertTrue(oracle["actuarial_merkle_proof_verified"])
        self.assertTrue(oracle["signed_oif_v2"])
        self.assertEqual(oracle["fail_open_count"], 0)
        self.assertTrue(oracle["certified"])
        self.assertIs(oracle["physical_execution_authorized"], False)

        # 3. Continuous Safety-Loop Incident-to-Invariant Regression Compiler
        compiler = v165["v165_invariant_compiler"]
        self.assertEqual(compiler["cli_command"], "gpai invariant-compiler")
        self.assertEqual(compiler["compiled_invariants_count"], 12)
        self.assertEqual(compiler["regression_escape_count"], 0)
        self.assertTrue(compiler["ci_policy_gate_exported"])
        self.assertTrue(compiler["monotonic_safety_verified"])
        self.assertTrue(compiler["signed_oif_v2"])
        self.assertEqual(compiler["fail_open_count"], 0)
        self.assertTrue(compiler["certified"])
        self.assertIs(compiler["physical_execution_authorized"], False)

        # 4. Native Go Zero-Dep 105-Track Fleet Federation & Insurance Verifier
        go_fed = v165["v165_go_federation"]
        self.assertEqual(go_fed["cli_command"], "gpai go-federation")
        self.assertEqual(go_fed["federation_pillars_count"], 3)
        self.assertEqual(
            go_fed["pillars"],
            ["incident_exchange", "insurance_oracle", "invariant_compiler"],
        )
        self.assertEqual(go_fed["total_track_count"], 105)
        self.assertEqual(go_fed["embodiment_count"], 9)
        self.assertEqual(go_fed["external_deps"], 0)
        self.assertTrue(go_fed["race_clean"])
        self.assertTrue(go_fed["wasm_verified"])
        self.assertEqual(go_fed["fail_open_count"], 0)
        self.assertTrue(go_fed["certified"])
        self.assertIs(go_fed["physical_execution_authorized"], False)

        # Backwards compatibility with v35..v160 helpers
        for helper, ver, count in (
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

    def test_v165_html_contains_federation_panel_metadata_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v165.0.0", txt)
            self.assertIn("Autonomous Fleet Federation, Parametric Insurance", txt)
            self.assertIn("9 Embodiments", txt)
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
                msg="External HTTP/HTTPS script or stylesheet link detected in v165 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v165 Federation & Insurance panel & all 4 scorecards
            self.assertIn('id="v165FederationInsurancePanel"', txt)

            # 1. Cross-Operator Federated Safety Incident Exchange
            self.assertIn('id="section-v165_incident_exchange"', txt)
            self.assertIn('id="scorecardV165IncidentExchange"', txt)
            self.assertIn("gpai incident-exchange", txt)
            self.assertIn('data-filter="v165_incident_exchange"', txt)

            # 2. Cryptographic Parametric Insurance & Actuarial Telemetry Oracle
            self.assertIn('id="section-v165_insurance_oracle"', txt)
            self.assertIn('id="scorecardV165InsuranceOracle"', txt)
            self.assertIn("gpai insurance-oracle", txt)
            self.assertIn('data-filter="v165_insurance_oracle"', txt)

            # 3. Continuous Safety-Loop Incident-to-Invariant Regression Compiler
            self.assertIn('id="section-v165_invariant_compiler"', txt)
            self.assertIn('id="scorecardV165InvariantCompiler"', txt)
            self.assertIn("gpai invariant-compiler", txt)
            self.assertIn('data-filter="v165_invariant_compiler"', txt)

            # 4. Native Go Zero-Dep 105-Track Fleet Federation & Insurance Verifier
            self.assertIn('id="section-v165_go_federation"', txt)
            self.assertIn('id="scorecardV165GoFederation"', txt)
            self.assertIn("gpai go-federation", txt)
            self.assertIn('data-filter="v165_go_federation"', txt)

            # Inline v165 metadata JSON block (plus ALL preserved v40..v160 blocks)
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
                if block_id == "gpaiPortalMetadataV160":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v160")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 101)
                if block_id == "gpaiPortalMetadataV165":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v165")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 105)

    def test_committed_site_benchmarks_html_is_v165_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v165.0.0", txt)
        self.assertIn('id="v165FederationInsurancePanel"', txt)
        self.assertIn("gpaiPortalMetadataV165", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardV165IncidentExchange",
            "scorecardV165InsuranceOracle",
            "scorecardV165InvariantCompiler",
            "scorecardV165GoFederation",
            "gpai incident-exchange",
            "gpai insurance-oracle",
            "gpai invariant-compiler",
            "gpai go-federation",
            "All Benchmarks (105)",
            "All Benchmarks (101)",
        ):
            self.assertIn(
                token, txt, f"Missing v165 token in committed site/benchmarks.html: {token}"
            )
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
