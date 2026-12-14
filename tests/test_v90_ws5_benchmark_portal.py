"""v90.0.0 Workstream 5 Tests: Autonomous Swarm OS — Teleop Governor, STL Mission Verifier, Digital-Twin Drift & Native Go HTTP Verifier Daemon Portal."""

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
    write_benchmark_portal_html,
)


class TestV90WS5BenchmarkPortal(unittest.TestCase):
    def test_v90_structured_portal_data_contract(self) -> None:
        v90 = get_v90_benchmark_portal_data()
        self.assertEqual(v90["schema"], "gpai.benchmark_portal.v90")
        self.assertEqual(v90["version"], "90.0.0")
        self.assertEqual(v90["embodiment_count"], 9)
        self.assertEqual(len(v90["embodiments"]), 9)
        self.assertEqual(v90["open_hardware_profiles"], 5)
        self.assertIs(v90["physical_execution_authorized"], False)
        self.assertIs(v90["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v90["tracks"]), 45)

        track_ids = {t["track_id"] for t in v90["tracks"]}
        for expected_tid in (
            "v90_teleop_governor",
            "v90_stl_mission",
            "v90_twin_drift",
            "v90_go_daemon",
        ):
            self.assertIn(expected_tid, track_ids)

        # 1. Human-in-the-Loop Teleoperation & Shared-Autonomy Governor
        teleop = v90["v90_teleop_governor"]
        self.assertEqual(teleop["cli_command"], "gpai teleop-governor")
        self.assertTrue(teleop["deadman_enforced"])
        self.assertEqual(teleop["rtt_watchdog_ms"], 120)
        self.assertTrue(teleop["cbf_haptic_override"])
        self.assertTrue(teleop["signed_oif_v2"])
        self.assertEqual(teleop["fail_open_count"], 0)
        self.assertTrue(teleop["certified"])
        self.assertIs(teleop["physical_execution_authorized"], False)

        # 2. Quantitative Signal Temporal Logic (STL) Multi-Robot Mission Gate
        stl = v90["v90_stl_mission"]
        self.assertEqual(stl["cli_command"], "gpai stl-mission")
        self.assertEqual(stl["temporal_operators"], ["G", "F", "U"])
        self.assertTrue(stl["quantitative_robustness_rho"])
        self.assertTrue(stl["counterexample_tick_localization"])
        self.assertTrue(stl["signed_oif_v2"])
        self.assertEqual(stl["fail_open_count"], 0)
        self.assertTrue(stl["certified"])
        self.assertIs(stl["physical_execution_authorized"], False)

        # 3. Continuous Sim-to-Real Digital-Twin Drift & OOD Detector
        drift = v90["v90_twin_drift"]
        self.assertEqual(drift["cli_command"], "gpai twin-drift")
        self.assertIn("Wasserstein-1", drift["drift_metrics"])
        self.assertIn("Page-Hinkley", drift["drift_metrics"])
        self.assertEqual(drift["escalation_tiers"], ["NOMINAL", "DERATE", "SAFE_HALT"])
        self.assertTrue(drift["signed_oif_v2"])
        self.assertEqual(drift["fail_open_count"], 0)
        self.assertTrue(drift["certified"])
        self.assertIs(drift["physical_execution_authorized"], False)

        # 4. Native Go Zero-Dep OIF-v2 HTTP Verification Daemon
        daemon = v90["v90_go_daemon"]
        self.assertEqual(daemon["cli_command"], "gpai go-daemon")
        for endpoint in ("/healthz", "/metrics", "/v1/verify-oif-v2"):
            self.assertIn(endpoint, daemon["endpoints"])
        self.assertTrue(daemon["race_clean"])
        self.assertTrue(daemon["wasm_compatible"])
        self.assertTrue(daemon["zero_dep_go"])
        self.assertEqual(daemon["fail_open_count"], 0)
        self.assertTrue(daemon["certified"])
        self.assertIs(daemon["physical_execution_authorized"], False)

        # Backwards compatibility with v35..v85 helpers
        v85 = get_v85_benchmark_portal_data()
        self.assertEqual(v85["schema"], "gpai.benchmark_portal.v85")
        self.assertEqual(v85["version"], "85.0.0")
        self.assertEqual(len(v85["tracks"]), 41)
        self.assertIs(v85["physical_execution_authorized"], False)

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

    def test_v90_html_contains_swarm_autonomy_os_panel_metadata_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v90.0.0", txt)
            self.assertIn(
                "Autonomous Swarm OS: Teleop Governor, STL Mission Verifier, Digital-Twin Drift",
                txt,
            )
            self.assertIn("9 Embodiments", txt)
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
                msg="External HTTP/HTTPS script or stylesheet link detected in v90 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v90 Autonomous Swarm OS panel & all 4 scorecards
            self.assertIn('id="v90SwarmAutonomyOSPanel"', txt)

            # 1. Teleop Governor
            self.assertIn('id="section-v90_teleop_governor"', txt)
            self.assertIn('id="scorecardV90TeleopGovernor"', txt)
            self.assertIn("gpai teleop-governor", txt)
            self.assertIn("120 ms RTT", txt)
            self.assertIn('data-filter="v90_teleop_governor"', txt)

            # 2. STL Mission Verifier
            self.assertIn('id="section-v90_stl_mission"', txt)
            self.assertIn('id="scorecardV90StlMission"', txt)
            self.assertIn("gpai stl-mission", txt)
            self.assertIn("Counterexample Tick Localization", txt)
            self.assertIn('data-filter="v90_stl_mission"', txt)

            # 3. Digital-Twin Drift Detector
            self.assertIn('id="section-v90_twin_drift"', txt)
            self.assertIn('id="scorecardV90TwinDrift"', txt)
            self.assertIn("gpai twin-drift", txt)
            self.assertIn("Wasserstein-1 + Page-Hinkley", txt)
            self.assertIn('data-filter="v90_twin_drift"', txt)

            # 4. Native Go HTTP Verifier Daemon
            self.assertIn('id="section-v90_go_daemon"', txt)
            self.assertIn('id="scorecardV90GoDaemon"', txt)
            self.assertIn("gpai go-daemon", txt)
            self.assertIn("/v1/verify-oif-v2", txt)
            self.assertIn("-race", txt)
            self.assertIn('data-filter="v90_go_daemon"', txt)

            # Inline v90 metadata JSON block (plus ALL preserved v40..v85 blocks)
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
                    self.assertEqual(meta["track_count"], 41)
                if block_id == "gpaiPortalMetadataV90":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v90")
                    self.assertEqual(meta["open_hardware_profiles"], 5)
                    self.assertEqual(meta["track_count"], 45)

    def test_committed_site_benchmarks_html_is_up_to_date_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v90.0.0", txt)
        self.assertIn('id="v90SwarmAutonomyOSPanel"', txt)
        self.assertIn("gpaiPortalMetadataV90", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardV90TeleopGovernor",
            "scorecardV90StlMission",
            "scorecardV90TwinDrift",
            "scorecardV90GoDaemon",
            "gpai teleop-governor",
            "gpai stl-mission",
            "gpai twin-drift",
            "gpai go-daemon",
            "Wasserstein-1 + Page-Hinkley",
            "/v1/verify-oif-v2",
        ):
            self.assertIn(token, txt, f"Missing v90 token in committed site/benchmarks.html: {token}")
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
