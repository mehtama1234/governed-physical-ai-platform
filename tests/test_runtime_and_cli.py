"""Integration tests for unified GovernedAutonomyRuntime and gpai CLI."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from gpai.backends import ModbusHILBackend, ModbusTCPServer, PhysicsTwinBackend
from gpai.cli import main as cli_main
from gpai.policy import ReferenceLQRPolicy
from gpai.runtime import GovernedAutonomyRuntime, RuntimeConfig


class TestRuntimeAndCLI(unittest.TestCase):
    def test_governed_runtime_on_physics_twin_and_live_modbus_hil(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Physics twin episode
            twin = PhysicsTwinBackend(asset_id="cell-conveyor-01", initial_position=-1.0)
            rt_twin = GovernedAutonomyRuntime(
                config=RuntimeConfig(asset_id="cell-conveyor-01"),
                backend=twin,
                policy=ReferenceLQRPolicy(version="baseline-v1"),
                ledger_path=Path(tmp) / "twin_ledger.jsonl",
            )
            sum_twin = rt_twin.run_episode(session_id="rt-twin", steps=25, target_position=0.8)
            self.assertEqual(sum_twin.steps_executed, 25)
            self.assertEqual(sum_twin.accepted_count, 25)
            self.assertEqual(sum_twin.ledger_entries, 25)
            self.assertEqual(len(sum_twin.merkle_root), 64)
            self.assertEqual(sum_twin.ring_total_pushed, 25)
            self.assertGreater(sum_twin.prometheus_metrics_lines, 5)
            self.assertTrue(sum_twin.wcet_passed)

            # 2. Live threaded Modbus TCP HIL episode
            server = ModbusTCPServer(
                host="127.0.0.1",
                port=0,
                twin=PhysicsTwinBackend(asset_id="hil-modbus-conveyor-01", initial_position=-1.0),
            )
            client = ModbusHILBackend(host="127.0.0.1", port=server.port, asset_id="hil-modbus-conveyor-01")
            try:
                rt_hil = GovernedAutonomyRuntime(
                    config=RuntimeConfig(asset_id="hil-modbus-conveyor-01"),
                    backend=client,
                    policy=ReferenceLQRPolicy(version="baseline-v1"),
                    ledger_path=Path(tmp) / "hil_ledger.jsonl",
                )
                sum_hil = rt_hil.run_episode(session_id="rt-hil", steps=15, target_position=0.5)
                self.assertEqual(sum_hil.steps_executed, 15)
                self.assertEqual(sum_hil.accepted_count, 15)
                self.assertEqual(sum_hil.ledger_entries, 15)
                self.assertGreater(sum_hil.p95_latency_ms, 0.0)
            finally:
                server.close()

    def test_unified_cli_subcommands(self) -> None:
        for argv in (
            ["info"],
            ["security"],
            ["sbom"],
            ["compliance"],
            ["drills"],
            ["soak", "--steps", "200"],
            ["chaos", "--storm-steps", "10"],
        ):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(argv)
            self.assertEqual(rc, 0, f"CLI command {argv} failed with rc={rc}: {buf.getvalue()}")
            payload = json.loads(buf.getvalue())
            self.assertIsInstance(payload, dict)
