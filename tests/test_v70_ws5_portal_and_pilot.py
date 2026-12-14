"""v70.0.0 Workstream 5 Tests: Open-Robotics Stack & Under-$700 Robot Blueprint Portal & External Pilot."""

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
    write_benchmark_portal_html,
)


class TestV70WS5PortalAndPilot(unittest.TestCase):
    def test_v70_structured_portal_data_contract(self) -> None:
        v70 = get_v70_benchmark_portal_data()
        self.assertEqual(v70["schema"], "gpai.benchmark_portal.v70")
        self.assertEqual(v70["version"], "70.0.0")
        self.assertEqual(v70["embodiment_count"], 9)
        self.assertEqual(len(v70["embodiments"]), 9)
        self.assertEqual(v70["open_hardware_profiles"], 5)
        self.assertIs(v70["physical_execution_authorized"], False)
        self.assertIs(v70["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v70["tracks"]), 29)

        # 1. Governed Physical-AI MCP Server (gpai-mcp)
        mcp = v70["mcp_server"]
        self.assertEqual(mcp["server_name"], "gpai-mcp")
        self.assertEqual(mcp["protocol"], "JSON-RPC 2.0")
        self.assertEqual(mcp["governed_tools_count"], 6)
        self.assertTrue(mcp["hash_chained_audit_log"])
        self.assertEqual(mcp["fail_open_count"], 0)
        self.assertTrue(mcp["certified"])
        self.assertIs(mcp["physical_execution_authorized"], False)

        # 2. Open-Hardware Envelope Registry & UMI Ingestor
        hw = v70["open_hardware_registry"]
        self.assertEqual(hw["profiles_count"], 5)
        self.assertTrue(hw["under_700_blueprint"])
        self.assertTrue(hw["umi_ingestor_enabled"])
        profile_names = {p["name"] for p in hw["profiles"]}
        for expected_hw in (
            "SO-ARM100",
            "XLeRobot",
            "Mobile ALOHA",
            "Berkeley Humanoid Lite",
            "Unitree G1/Go2",
        ):
            self.assertIn(expected_hw, profile_names)
        self.assertTrue(hw["certified"])
        self.assertIs(hw["physical_execution_authorized"], False)

        # 3. Foundation-Brain & LeRobot Checkpoint Gate
        fg = v70["foundation_checkpoint_gate"]
        self.assertEqual(fg["models_gated_count"], 5)
        self.assertTrue(fg["lerobot_checkpoint_gate"])
        self.assertEqual(fg["fail_open_count"], 0)
        models_joined = " ".join(fg["supported_models"])
        for expected_model in ("openpi", "GR00T", "OpenVLA", "Diffusion Policy", "ACT++"):
            self.assertIn(expected_model, models_joined)
        self.assertTrue(fg["certified"])
        self.assertIs(fg["physical_execution_authorized"], False)

        # 4. Unified Open-Sim Pre-Hardware Bridge
        osim = v70["open_sim_bridge"]
        self.assertEqual(osim["simulators_count"], 3)
        for expected_sim in ("Genesis", "MuJoCo Menagerie", "Isaac Lab"):
            self.assertIn(expected_sim, osim["simulators"])
        self.assertTrue(osim["signed_oif_v2"])
        self.assertTrue(osim["root_cause_attribution"])
        self.assertEqual(osim["fail_open_count"], 0)
        self.assertTrue(osim["certified"])
        self.assertIs(osim["physical_execution_authorized"], False)

        # Backwards compatibility with v35, v40, v50, v55, v60, v65 helpers
        v65 = get_v65_benchmark_portal_data()
        self.assertEqual(v65["schema"], "gpai.benchmark_portal.v65")
        self.assertEqual(v65["version"], "65.0.0")
        self.assertEqual(v65["embodiment_count"], 9)
        self.assertEqual(len(v65["tracks"]), 25)
        self.assertIs(v65["physical_execution_authorized"], False)

        v60 = get_v60_benchmark_portal_data()
        self.assertEqual(v60["schema"], "gpai.benchmark_portal.v60")
        self.assertEqual(v60["version"], "60.0.0")
        self.assertEqual(v60["embodiment_count"], 9)
        self.assertIs(v60["physical_execution_authorized"], False)

        v55 = get_v55_benchmark_portal_data()
        self.assertEqual(v55["schema"], "gpai.benchmark_portal.v55")
        self.assertEqual(v55["version"], "55.0.0")
        self.assertEqual(v55["embodiment_count"], 8)
        self.assertIs(v55["physical_execution_authorized"], False)

        v50 = get_v50_benchmark_portal_data()
        self.assertEqual(v50["schema"], "gpai.benchmark_portal.v50")
        self.assertEqual(v50["version"], "50.0.0")
        self.assertEqual(v50["embodiment_count"], 7)
        self.assertIs(v50["physical_execution_authorized"], False)

        v40 = get_v40_benchmark_portal_data()
        self.assertEqual(v40["version"], "40.0.0")
        self.assertEqual(v40["embodiment_count"], 5)
        self.assertIs(v40["physical_execution_authorized"], False)

        v35 = get_benchmark_portal_data()
        self.assertEqual(v35["version"], "35.0.0")
        self.assertIs(v35["claim_boundary"]["physical_execution_authorized"], False)

    def test_v70_html_contains_layer06_open_robotics_scorecards_nav_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v70.0.0", txt)
            self.assertIn("9 Embodiments", txt)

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
                msg="External HTTP/HTTPS script or stylesheet link detected in v70 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # Layer [06] Open-Robotics Stack & Under-$700 Governed Blueprint panel
            self.assertIn('id="v70OpenRoboticsPanel"', txt)
            self.assertIn("Layer [06]", txt)

            # 1. Governed Physical-AI MCP Server (gpai-mcp)
            self.assertIn('id="section-gpai-mcp-server"', txt)
            self.assertIn('id="scorecardGpaiMcp"', txt)
            self.assertIn("gpai-mcp", txt)
            self.assertIn("JSON-RPC 2.0", txt)
            self.assertIn('data-filter="mcp"', txt)

            # 2. Open-Hardware Envelope Registry & UMI Ingestor
            self.assertIn('id="section-open-hardware-registry"', txt)
            self.assertIn('id="scorecardOpenHardware"', txt)
            self.assertIn("SO-ARM100", txt)
            self.assertIn("$230", txt)
            self.assertIn("XLeRobot", txt)
            self.assertIn("$660", txt)
            self.assertIn("Mobile ALOHA", txt)
            self.assertIn("Berkeley Humanoid Lite", txt)
            self.assertIn("Unitree G1/Go2", txt)
            self.assertIn('data-filter="open-hw"', txt)

            # 3. Foundation-Brain & LeRobot Checkpoint Gate
            self.assertIn('id="section-foundation-checkpoint-gate"', txt)
            self.assertIn('id="scorecardFoundationGate"', txt)
            self.assertIn("openpi", txt)
            self.assertIn("GR00T", txt)
            self.assertIn("OpenVLA", txt)
            self.assertIn("Diffusion Policy", txt)
            self.assertIn("ACT++", txt)
            self.assertIn('data-filter="foundation-gate"', txt)

            # 4. Unified Open-Sim Pre-Hardware Bridge
            self.assertIn('id="section-open-sim-bridge"', txt)
            self.assertIn('id="scorecardOpenSimBridge"', txt)
            self.assertIn("Genesis", txt)
            self.assertIn("MuJoCo Menagerie", txt)
            self.assertIn("Isaac Lab", txt)
            self.assertIn("Signed OIF-v2", txt)
            self.assertIn('data-filter="open-sim"', txt)

            # Inline v70 metadata JSON block (plus preserved v40, v50, v55, v60, v65 blocks)
            for block_id, expected_ver, expected_count in (
                ("gpaiPortalMetadata", "40.0.0", 5),
                ("gpaiPortalMetadataV50", "50.0.0", 7),
                ("gpaiPortalMetadataV55", "55.0.0", 8),
                ("gpaiPortalMetadataV60", "60.0.0", 9),
                ("gpaiPortalMetadataV65", "65.0.0", 9),
                ("gpaiPortalMetadataV70", "70.0.0", 9),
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
                if block_id == "gpaiPortalMetadataV70":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v70")
                    self.assertEqual(meta["open_hardware_profiles"], 5)

    def test_committed_site_benchmarks_html_is_up_to_date_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v70.0.0", txt)
        self.assertIn('id="v70OpenRoboticsPanel"', txt)
        self.assertIn("gpaiPortalMetadataV70", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "gpai-mcp",
            "SO-ARM100",
            "XLeRobot",
            "openpi",
            "GR00T",
            "Genesis",
            "MuJoCo Menagerie",
            "Isaac Lab",
        ):
            self.assertIn(token, txt, f"Missing v70 token in committed site/benchmarks.html: {token}")
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
