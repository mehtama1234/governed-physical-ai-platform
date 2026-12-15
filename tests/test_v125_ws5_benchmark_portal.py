"""v125.0.0 Workstream 5 Tests: Post-Quantum & Field-Ops Resilience — WOTS+/XMSS Signatures, RF Comms-Blackout Governor, Safety-Case Delta Diff & Go Fuzz/Property Suite Portal."""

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
    write_benchmark_portal_html,
)


class TestV125WS5BenchmarkPortal(unittest.TestCase):
    def test_v125_structured_portal_data_contract(self) -> None:
        v125 = get_v125_benchmark_portal_data()
        self.assertEqual(v125["schema"], "gpai.benchmark_portal.v125")
        self.assertEqual(v125["version"], "125.0.0")
        self.assertEqual(v125["embodiment_count"], 9)
        self.assertEqual(len(v125["embodiments"]), 9)
        self.assertEqual(v125["open_hardware_profiles"], 5)
        self.assertIs(v125["physical_execution_authorized"], False)
        self.assertIs(v125["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v125["tracks"]), 73)

        track_ids = {t["track_id"] for t in v125["tracks"]}
        for expected_tid in (
            "v125_pqc_signatures",
            "v125_comms_blackout",
            "v125_safety_case_diff",
            "v125_go_fuzz",
        ):
            self.assertIn(expected_tid, track_ids)

        # 1. Post-Quantum WOTS+/XMSS Hybrid Signature Engine
        pqc = v125["v125_pqc_signatures"]
        self.assertEqual(pqc["cli_command"], "gpai pqc-verify")
        self.assertTrue(pqc["wots_plus_xmss_sha256"])
        self.assertTrue(pqc["anti_reuse_state_guard"])
        self.assertTrue(pqc["hybrid_hmac_dual_verify"])
        self.assertTrue(pqc["signed_oif_v2"])
        self.assertEqual(pqc["fail_open_count"], 0)
        self.assertTrue(pqc["certified"])
        self.assertIs(pqc["physical_execution_authorized"], False)

        # 2. RF Jamming & Comms-Blackout Autonomous Safe-Return
        blackout = v125["v125_comms_blackout"]
        self.assertEqual(blackout["cli_command"], "gpai comms-blackout")
        self.assertTrue(blackout["rf_jamming_detection"])
        self.assertTrue(blackout["four_state_rth_escalation"])
        self.assertTrue(blackout["safe_stop_fallback"])
        self.assertTrue(blackout["signed_oif_v2"])
        self.assertEqual(blackout["fail_open_count"], 0)
        self.assertTrue(blackout["certified"])
        self.assertIs(blackout["physical_execution_authorized"], False)

        # 3. Deterministic Safety-Case Delta & Regression Diff Compiler
        diff = v125["v125_safety_case_diff"]
        self.assertEqual(diff["cli_command"], "gpai safety-case-diff")
        self.assertTrue(diff["envelope_regression_blocker"])
        self.assertTrue(diff["rpn_gsn_delta_audit"])
        self.assertTrue(diff["deterministic_diff_compiler"])
        self.assertTrue(diff["signed_oif_v2"])
        self.assertEqual(diff["fail_open_count"], 0)
        self.assertTrue(diff["certified"])
        self.assertIs(diff["physical_execution_authorized"], False)

        # 4. Native Go 2,400-Input Property & Fuzz Conformance Suite
        fuzz = v125["v125_go_fuzz"]
        self.assertEqual(fuzz["cli_command"], "gpai go-fuzz")
        self.assertEqual(fuzz["fuzz_inputs_executed"], 2400)
        self.assertEqual(fuzz["panic_count"], 0)
        self.assertEqual(fuzz["embodiment_count"], 9)
        self.assertEqual(fuzz["external_deps"], 0)
        self.assertTrue(fuzz["race_clean"])
        self.assertTrue(fuzz["wasm_verified"])
        self.assertEqual(fuzz["fail_open_count"], 0)
        self.assertTrue(fuzz["certified"])
        self.assertIs(fuzz["physical_execution_authorized"], False)

        # Backwards compatibility with v35..v120 helpers
        v120 = get_v120_benchmark_portal_data()
        self.assertEqual(v120["schema"], "gpai.benchmark_portal.v120")
        self.assertEqual(v120["version"], "120.0.0")
        self.assertEqual(len(v120["tracks"]), 69)
        self.assertIs(v120["physical_execution_authorized"], False)

        v115 = get_v115_benchmark_portal_data()
        self.assertEqual(v115["schema"], "gpai.benchmark_portal.v115")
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

    def test_v125_html_contains_post_quantum_field_ops_panel_metadata_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v125.0.0", txt)
            self.assertIn(
                "Post-Quantum &amp; Field-Ops Resilience: WOTS+/XMSS Signatures, RF Comms-Blackout Governor, Safety-Case Delta Diff &amp; Go Fuzz/Property Suite",
                txt,
            )
            self.assertIn("9 Embodiments", txt)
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
                msg="External HTTP/HTTPS script or stylesheet link detected in v125 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v125 Post-Quantum & Field-Ops Resilience panel & all 4 scorecards
            self.assertIn('id="v125PostQuantumFieldOpsPanel"', txt)

            # 1. Post-Quantum WOTS+/XMSS Hybrid Signature Engine
            self.assertIn('id="section-v125_pqc_signatures"', txt)
            self.assertIn('id="scorecardV125PqcSignatures"', txt)
            self.assertIn("gpai pqc-verify", txt)
            self.assertIn("SHA-256 Winternitz + Anti-Reuse", txt)
            self.assertIn('data-filter="v125_pqc_signatures"', txt)

            # 2. RF Jamming & Comms-Blackout Autonomous Safe-Return
            self.assertIn('id="section-v125_comms_blackout"', txt)
            self.assertIn('id="scorecardV125CommsBlackout"', txt)
            self.assertIn("gpai comms-blackout", txt)
            self.assertIn("4-State RTH / Safe-Stop Escalation", txt)
            self.assertIn('data-filter="v125_comms_blackout"', txt)

            # 3. Deterministic Safety-Case Delta & Regression Diff Compiler
            self.assertIn('id="section-v125_safety_case_diff"', txt)
            self.assertIn('id="scorecardV125SafetyCaseDiff"', txt)
            self.assertIn("gpai safety-case-diff", txt)
            self.assertIn("Envelope / RPN / GSN Regression Blocker", txt)
            self.assertIn('data-filter="v125_safety_case_diff"', txt)

            # 4. Native Go 2,400-Input Property & Fuzz Conformance Suite
            self.assertIn('id="section-v125_go_fuzz"', txt)
            self.assertIn('id="scorecardV125GoFuzz"', txt)
            self.assertIn("gpai go-fuzz", txt)
            self.assertIn("2,400 Inputs", txt)
            self.assertIn('data-filter="v125_go_fuzz"', txt)

            # Inline v125 metadata JSON block (plus ALL preserved v40..v120 blocks)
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
                if block_id == "gpaiPortalMetadataV120":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v120")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 69)
                if block_id == "gpaiPortalMetadataV125":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v125")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 73)

    def test_committed_site_benchmarks_html_is_up_to_date_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v125.0.0", txt)
        self.assertIn('id="v125PostQuantumFieldOpsPanel"', txt)
        self.assertIn("gpaiPortalMetadataV125", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardV125PqcSignatures",
            "scorecardV125CommsBlackout",
            "scorecardV125SafetyCaseDiff",
            "scorecardV125GoFuzz",
            "gpai pqc-verify",
            "gpai comms-blackout",
            "gpai safety-case-diff",
            "gpai go-fuzz",
            "All Benchmarks (73)",
            "All Benchmarks (69)",
        ):
            self.assertIn(token, txt, f"Missing v125 token in committed site/benchmarks.html: {token}")
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
