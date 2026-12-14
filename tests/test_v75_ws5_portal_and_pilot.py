"""v75.0.0 Workstream 5 Tests: Governed Multi-Robot Swarm OS Portal, External Pilot & Portfolio Examples."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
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
    write_benchmark_portal_html,
)


class TestV75WS5PortalAndPilot(unittest.TestCase):
    def test_v75_structured_portal_data_contract(self) -> None:
        v75 = get_v75_benchmark_portal_data()
        self.assertEqual(v75["schema"], "gpai.benchmark_portal.v75")
        self.assertEqual(v75["version"], "75.0.0")
        self.assertEqual(v75["embodiment_count"], 9)
        self.assertEqual(len(v75["embodiments"]), 9)
        self.assertEqual(v75["open_hardware_profiles"], 5)
        self.assertIs(v75["physical_execution_authorized"], False)
        self.assertIs(v75["claim_boundary"]["physical_execution_authorized"], False)
        self.assertEqual(len(v75["tracks"]), 33)

        # 1. Multi-Agent Governed MCP Swarm Coordinator
        mcp_swarm = v75["mcp_swarm_coordinator"]
        self.assertTrue(mcp_swarm["capability_scoped_acl"])
        self.assertTrue(mcp_swarm["signed_tokens"])
        self.assertTrue(mcp_swarm["pairwise_deconfliction"])
        self.assertTrue(mcp_swarm["tamper_evident_ledger"])
        self.assertEqual(mcp_swarm["fail_open_count"], 0)
        self.assertTrue(mcp_swarm["certified"])
        self.assertIs(mcp_swarm["physical_execution_authorized"], False)

        # 2. Heterogeneous Open-Robotics Swarm Engine
        hetero = v75["heterogeneous_swarm_engine"]
        for expected_platform in (
            "XLeRobot",
            "SO-ARM100",
            "Berkeley Humanoid Lite",
            "Quadrotor 3D",
        ):
            self.assertIn(expected_platform, hetero["platforms"])
        self.assertTrue(hetero["dead_robot_fail_closed_inflation"])
        self.assertEqual(hetero["collisions"], 0)
        self.assertTrue(hetero["signed_oif_v2"])
        self.assertEqual(hetero["fail_open_count"], 0)
        self.assertTrue(hetero["certified"])
        self.assertIs(hetero["physical_execution_authorized"], False)

        # 3. Cross-Embodiment Zero-Shot Transfer Gate
        transfer = v75["cross_embodiment_transfer_gate"]
        self.assertTrue(transfer["kinematic_dof_check"])
        self.assertTrue(transfer["mass_scale_check"])
        self.assertTrue(transfer["conformal_gate"])
        self.assertTrue(transfer["vla_firewall_gate"])
        self.assertEqual(transfer["fail_open_count"], 0)
        self.assertTrue(transfer["certified"])
        self.assertIs(transfer["physical_execution_authorized"], False)

        # 4. Live Telemetry Streamer & Dual-Operator Circuit-Breaker
        telemetry = v75["telemetry_circuit_breaker"]
        self.assertIn("SSE", telemetry["streaming_protocols"])
        self.assertIn("NDJSON", telemetry["streaming_protocols"])
        self.assertTrue(telemetry["latched_fail_closed"])
        self.assertTrue(telemetry["dual_operator_reset"])
        self.assertTrue(telemetry["signed_oif_v2"])
        self.assertEqual(telemetry["fail_open_count"], 0)
        self.assertTrue(telemetry["certified"])
        self.assertIs(telemetry["physical_execution_authorized"], False)

        # Backwards compatibility with v35, v40, v50, v55, v60, v65, v70 helpers
        v70 = get_v70_benchmark_portal_data()
        self.assertEqual(v70["schema"], "gpai.benchmark_portal.v70")
        self.assertEqual(v70["version"], "70.0.0")
        self.assertEqual(v70["embodiment_count"], 9)
        self.assertEqual(len(v70["tracks"]), 29)
        self.assertIs(v70["physical_execution_authorized"], False)

        v65 = get_v65_benchmark_portal_data()
        self.assertEqual(v65["schema"], "gpai.benchmark_portal.v65")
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

    def test_v75_html_contains_swarm_os_scorecards_nav_and_zero_cdn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            write_benchmark_portal_html(out_path)
            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Version & HTML5 hygiene
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn("v75.0.0", txt)
            self.assertIn("Governed Multi-Robot Swarm OS", txt)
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
                msg="External HTTP/HTTPS script or stylesheet link detected in v75 portal HTML",
            )
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

            # Explicit physical_execution_authorized: false
            self.assertIn("physical_execution_authorized: false", txt)

            # v75 Governed Multi-Robot Swarm OS panel & all 4 scorecards
            self.assertIn('id="v75SwarmOSPanel"', txt)

            # 1. Multi-Agent Governed MCP Swarm Coordinator
            self.assertIn('id="section-mcp-swarm-coordinator"', txt)
            self.assertIn('id="scorecardMcpSwarmCoordinator"', txt)
            self.assertIn("Capability-Scoped ACL", txt)
            self.assertIn("Signed Tokens", txt)
            self.assertIn("pairwise deconfliction", low)
            self.assertIn("tamper-evident ledger", low)
            self.assertIn('data-filter="mcp-swarm"', txt)

            # 2. Heterogeneous Open-Robotics Swarm Engine
            self.assertIn('id="section-heterogeneous-swarm-engine"', txt)
            self.assertIn('id="scorecardHeterogeneousSwarm"', txt)
            self.assertIn("XLeRobot", txt)
            self.assertIn("SO-ARM100", txt)
            self.assertIn("Berkeley Humanoid Lite", txt)
            self.assertIn("Quadrotor 3D", txt)
            self.assertIn("dead-robot fail-closed", low)
            self.assertIn('data-filter="hetero-swarm"', txt)

            # 3. Cross-Embodiment Zero-Shot Transfer Gate
            self.assertIn('id="section-cross-embodiment-transfer-gate"', txt)
            self.assertIn('id="scorecardCrossEmbodimentTransfer"', txt)
            self.assertIn("Kinematic/DOF", txt)
            self.assertIn("Mass-Scale", txt)
            self.assertIn("Conformal", txt)
            self.assertIn("VLA Firewall", txt)
            self.assertIn('data-filter="transfer-gate"', txt)

            # 4. Live Telemetry Streamer & Dual-Operator Circuit-Breaker
            self.assertIn('id="section-telemetry-circuit-breaker"', txt)
            self.assertIn('id="scorecardTelemetryCircuitBreaker"', txt)
            self.assertIn("SSE/NDJSON", txt)
            self.assertIn("Latched Fail-Closed", txt)
            self.assertIn("Dual-Operator Reset", txt)
            self.assertIn('data-filter="telemetry-cb"', txt)

            # Inline v75 metadata JSON block (plus preserved v40..v70 blocks)
            for block_id, expected_ver, expected_count in (
                ("gpaiPortalMetadata", "40.0.0", 5),
                ("gpaiPortalMetadataV50", "50.0.0", 7),
                ("gpaiPortalMetadataV55", "55.0.0", 8),
                ("gpaiPortalMetadataV60", "60.0.0", 9),
                ("gpaiPortalMetadataV65", "65.0.0", 9),
                ("gpaiPortalMetadataV70", "70.0.0", 9),
                ("gpaiPortalMetadataV75", "75.0.0", 9),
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
                if block_id == "gpaiPortalMetadataV75":
                    self.assertEqual(meta["schema"], "gpai.benchmark_portal.v75")
                    self.assertEqual(meta["open_hardware_profiles"], 5)

    def test_committed_site_benchmarks_html_is_up_to_date_and_zero_cdn(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        site_html = repo_root / "site" / "benchmarks.html"
        self.assertTrue(site_html.is_file(), "site/benchmarks.html must exist")
        txt = site_html.read_text(encoding="utf-8")
        self.assertIn("v75.0.0", txt)
        self.assertIn('id="v75SwarmOSPanel"', txt)
        self.assertIn("gpaiPortalMetadataV75", txt)
        self.assertIn("physical_execution_authorized: false", txt)
        for token in (
            "scorecardMcpSwarmCoordinator",
            "scorecardHeterogeneousSwarm",
            "scorecardCrossEmbodimentTransfer",
            "scorecardTelemetryCircuitBreaker",
            "Capability-Scoped ACL",
            "SSE/NDJSON",
            "Dual-Operator Reset",
        ):
            self.assertIn(token, txt, f"Missing v75 token in committed site/benchmarks.html: {token}")
        self.assertIsNone(
            re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
            msg="External CDN link found in committed site/benchmarks.html",
        )

    def test_cross_portfolio_v75_lab_examples_execute_cleanly(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        workspace_root = repo_root.parent
        env = dict(os.environ)
        env["PYTHONPATH"] = str(repo_root / "src")

        example_specs = [
            (
                "physical-ai-lab",
                workspace_root / "physical-ai-lab" / "examples" / "gpai_v75_governed_open_robotics_mcp.py",
            ),
            (
                "robot-autonomy-lab",
                workspace_root / "robot-autonomy-lab" / "examples" / "gpai_v75_governed_open_robotics_mcp.py",
            ),
        ]

        executed = 0
        for repo_name, script_path in example_specs:
            if not script_path.is_file():
                continue
            executed += 1
            proc = subprocess.run(
                [sys.executable, str(script_path)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"{repo_name} v75 example failed (rc={proc.returncode}): {proc.stderr}",
            )
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["schema"], "gpai.v75.governed_open_robotics_mcp.v1")
            self.assertEqual(payload["source_repo"], repo_name)
            self.assertEqual(payload["version"], "75.0.0")
            self.assertIs(payload["physical_execution_authorized"], False)
            self.assertTrue(payload["mcp_server"]["all_checks_passed"])
            self.assertEqual(payload["mcp_server"]["fail_open_count"], 0)
            self.assertEqual(payload["open_hardware_registry"]["profile_count"], 5)
            self.assertTrue(payload["open_hardware_registry"]["all_profiles_verified"])
            self.assertTrue(payload["open_vla_adapters"]["all_checks_passed"])
            self.assertEqual(payload["open_vla_adapters"]["fail_open_count"], 0)
            self.assertEqual(payload["benchmark_portal"]["schema"], "gpai.benchmark_portal.v75")
            self.assertEqual(payload["benchmark_portal"]["version"], "75.0.0")
            self.assertIs(payload["benchmark_portal"]["physical_execution_authorized"], False)

        # In multi-repo local workspace, both sibling examples must be present and executed.
        if (workspace_root / "physical-ai-lab").is_dir() and (workspace_root / "robot-autonomy-lab").is_dir():
            self.assertEqual(executed, 2)


if __name__ == "__main__":
    unittest.main()
