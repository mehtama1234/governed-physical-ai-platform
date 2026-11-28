"""Tests for live Threaded Modbus TCP HIL bench and full end-to-end qualification."""

from __future__ import annotations

from pathlib import Path
import tempfile
import time
import unittest

from gpai.backends.modbus_hil import ModbusHILBackend, ModbusTCPServer
from gpai.contracts import make_envelope, verify_acknowledgement
from gpai.qualification.runner import run_qualification
from gpai.qualification.verify_site import verify_outputs


class TestModbusAndE2E(unittest.TestCase):
    def test_modbus_hil_real_tcp_loopback_and_drop_detection(self) -> None:
        server = ModbusTCPServer(host="127.0.0.1", port=0)
        client = ModbusHILBackend(host="127.0.0.1", port=server.port)
        try:
            obs = client.observe(observation_id="o1", target_position=0.5)
            now_ms = time.monotonic() * 1000.0
            env = make_envelope(
                session_id="s1",
                sequence=0,
                observation_id=obs.observation_id,
                asset_id=obs.asset_id,
                action=(0.75,),
                deadline_ms=now_ms + 500.0,
            )
            ack = client.apply(env)
            verify_acknowledgement(env, ack)
            self.assertGreaterEqual(ack.transport_rtt_ms, 0.0)

            server.inject_drop_next_write()
            ack_drop = client.apply(env)
            self.assertEqual(ack_drop.status, "timeout")
        finally:
            server.close()

    def test_end_to_end_qualification_and_cockpit_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            art_dir = Path(tmp) / "artifacts"
            site_dir = Path(tmp) / "site"
            packet = run_qualification(output_dir=art_dir, site_dir=site_dir, steps=80)

            self.assertTrue(packet["overall_passed"])
            self.assertFalse(packet["claim_boundary"]["physical_execution_authorized"])
            self.assertTrue(packet["claim_boundary"]["hil_loopback_verified"])
            self.assertEqual(packet["fault_matrix"]["passed"], 8)
            self.assertEqual(packet["fault_matrix"]["total"], 8)
            self.assertTrue(packet["lifecycle"]["unsafe_candidate_blocked"])
            self.assertTrue(packet["lifecycle"]["verified_candidate_promoted"])
            self.assertEqual(packet["lifecycle"]["audited_rollback_target"], "baseline-v1")
            self.assertGreater(packet["episodes"]["modbus_hil_baseline"]["latency"]["p95_ms"], 0.0)

            verify_outputs(site_dir=site_dir, artifacts_dir=art_dir)
