"""v80.0.0 Workstream 5 Tests: Autonomous Self-Governing Physical-AI Fleet Portal & External Pilot."""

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
    write_benchmark_portal_html,
)


class TestV80WS5PortalAndPilot(unittest.TestCase):
    def test_v80_structured_portal_data_contract(self) -> None:
        v80 = get_v80_benchmark_portal_data()
        self.assertEqual(v80["schema"], "gpai.benchmark_portal.v80")
        self.assertEqual(v80["version"], "80.0.0")
        self.assertEqual(v80["embodiment_count"], 9)
        self.assertEqual(len(v80["embodiments"]), 9)
        self.assertEqual(v80["open_hardware_profiles"], 5)
        self.assertIs(v80["physical_execution_authorized"], False)
        self.assertIs(v80["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v80["tracks"]), 37)

        # 1. Live MCP-to-ROS 2 & Isaac/Genesis Bridge
        bridge = v80["mcp_ros2_sim_bridge"]
        self.assertTrue(bridge["acl_enforced"])
        self.assertTrue(bridge["vla_firewall_enforced"])
        for expected_backend in ("ROS 2", "Isaac Lab", "Genesis"):
            self.assertIn(expected_backend, bridge["backends"])
        self.assertTrue(bridge["pre_hardware_dispatch"])
        self.assertTrue(bridge["signed_oif_v2"])
        self.assertEqual(bridge["fail_open_count"], 0)
        self.assertTrue(bridge["certified"])
        self.assertIs(bridge["physical_execution_authorized"], False)

        # 2. Zero-Downtime Canary Policy Rollout & Auto-Rollback
        canary = v80["canary_policy_rollout"]
        self.assertEqual(
            canary["stages"],
            ["SHADOW_0", "CANARY_10", "REGIONAL_50", "FLEET_100"],
        )
        self.assertTrue(canary["atomic_rollback_on_breach"])
        self.assertTrue(canary["margin_conformal_gated"])
        self.assertTrue(canary["signed_oif_v2"])
        self.assertEqual(canary["fail_open_count"], 0)
        self.assertTrue(canary["certified"])
        self.assertIs(canary["physical_execution_authorized"], False)

        # 3. Multi-Site Federated Swarm Consensus & Immunity
        consensus = v80["federated_swarm_consensus"]
        self.assertEqual(consensus["global_sites"], 3)
        self.assertTrue(consensus["zero_trust_kms"])
        self.assertTrue(consensus["byzantine_rejection"])
        self.assertTrue(consensus["wan_partition_fail_closed"])
        self.assertEqual(consensus["fail_open_count"], 0)
        self.assertTrue(consensus["certified"])
        self.assertIs(consensus["physical_execution_authorized"], False)

        # 4. Adversarial Multi-Robot Swarm Red-Team Arena
        redteam = v80["swarm_redteam_arena"]
        self.assertEqual(redteam["campaigns_count"], 5)
        self.assertEqual(float(redteam["resilience_score"]), 100.0)
        self.assertEqual(redteam["collisions"], 0)
        self.assertEqual(redteam["fail_open_count"], 0)
        self.assertTrue(redteam["signed_oif_v2"])
        self.assertTrue(redteam["certified"])
        self.assertIs(redteam["physical_execution_authorized"], False)

        # Backwards compatibility with v35..v75 helpers
        v75 = get_v75_benchmark_portal_data()
        self.assertEqual(v75["schema"], "gpai.benchmark_portal.v75")
        self.assertEqual(v75["version"], "75.0.0")
        self.assertEqual(v75["embodiment_count"], 9)
        self.assertEqual(len(v75["tracks"]), 33)
        self.assertIs(v75["physical_execution_authorized"], False)

        v70 = get_v70_benchmark_portal_data()
        self.assertEqual(v70["schema"], "gpai.benchmark_portal.v70")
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

    def test_v80_html_contains_autonomous_fleet_scorecards_nav_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v80.0.0", txt)
            self.assertIn("Autonomous Self-Governing Physical-AI Fleet", txt)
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
                msg="External HTTP/HTTPS script or stylesheet link detected in v80 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v80 Autonomous Self-Governing Fleet panel & all 4 scorecards
            self.assertIn('id="v80AutonomousFleetPanel"', txt)

            # 1. Live MCP-to-ROS 2 & Isaac/Genesis Bridge
            self.assertIn('id="section-mcp-ros2-sim-bridge"', txt)
            self.assertIn('id="scorecardMcpRos2SimBridge"', txt)
            self.assertIn("ACL + VLAFirewall", txt)
            self.assertIn("ROS 2", txt)
            self.assertIn("Isaac Lab", txt)
            self.assertIn("Genesis", txt)
            self.assertIn('data-filter="mcp-ros2-bridge"', txt)

            # 2. Zero-Downtime Canary Policy Rollout & Auto-Rollback
            self.assertIn('id="section-canary-policy-rollout"', txt)
            self.assertIn('id="scorecardCanaryPolicyRollout"', txt)
            self.assertIn("SHADOW_0", txt)
            self.assertIn("CANARY_10", txt)
            self.assertIn("REGIONAL_50", txt)
            self.assertIn("FLEET_100", txt)
            self.assertIn("Atomic Rollback", txt)
            self.assertIn('data-filter="canary-rollout"', txt)

            # 3. Multi-Site Federated Swarm Consensus & Immunity
            self.assertIn('id="section-federated-swarm-consensus"', txt)
            self.assertIn('id="scorecardFederatedSwarmConsensus"', txt)
            self.assertIn("3 Global Sites", txt)
            self.assertIn("Zero-Trust KMS", txt)
            self.assertIn("Byzantine Rejection", txt)
            self.assertIn("wan-partition fail-closed", low)
            self.assertIn('data-filter="federated-consensus"', txt)

            # 4. Adversarial Multi-Robot Swarm Red-Team Arena
            self.assertIn('id="section-swarm-redteam-arena"', txt)
            self.assertIn('id="scorecardSwarmRedteamArena"', txt)
            self.assertIn("5 Campaigns", txt)
            self.assertIn("100.0 Resilience", txt)
            self.assertIn("0 Collisions", txt)
            self.assertIn('data-filter="swarm-redteam"', txt)

            # Inline v80 metadata JSON block (plus preserved v40..v75 blocks)
            for block_id, expected_ver, expected_count in (
                ("gpaiPortalMetadata", "40.0.0", 5),
                ("gpaiPortalMetadataV50", "50.0.0", 7),
                ("gpaiPortalMetadataV55", "55.0.0", 8),
                ("gpaiPortalMetadataV60", "60.0.0", 9),
                ("gpaiPortalMetadataV65", "65.0.0", 9),
                ("gpaiPortalMetadataV70", "70.0.0", 9),
                ("gpaiPortalMetadataV75", "75.0.0", 9),
                ("gpaiPortalMetadataV80", "80.0.0", 9),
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
                if block_id == "gpaiPortalMetadataV80":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v80")
                    self.assertEqual(meta["open_hardware_profiles"], 5)

    def test_committed_site_benchmarks_html_is_up_to_date_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v80.0.0", txt)
        self.assertIn('id="v80AutonomousFleetPanel"', txt)
        self.assertIn("gpaiPortalMetadataV80", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardMcpRos2SimBridge",
            "scorecardCanaryPolicyRollout",
            "scorecardFederatedSwarmConsensus",
            "scorecardSwarmRedteamArena",
            "SHADOW_0",
            "CANARY_10",
            "REGIONAL_50",
            "FLEET_100",
            "Byzantine Rejection",
            "100.0 Resilience",
        ):
            self.assertIn(token, txt, f"Missing v80 token in committed site/benchmarks.html: {token}")
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )


if __name__ == "__main__":
    unittest.main()
