"""Unit and localhost TCP HIL tests for TCPImpairmentProxy."""

from __future__ import annotations

import time
import unittest

from gpai.backends.modbus_hil import ModbusHILBackend, ModbusTCPServer
from gpai.backends.streams.network_impairment import (
    ImpairmentProfile,
    ProxyStats,
    TCPImpairmentProxy,
)
from gpai.contracts import CommandEnvelope


def _make_command(sequence: int = 1, accel: float = 0.5) -> CommandEnvelope:
    return CommandEnvelope(
        session_id="hil-impairment-test",
        sequence=sequence,
        observation_id=f"obs-{sequence}",
        asset_id="hil-modbus-conveyor-01",
        action=(accel,),
        deadline_ms=1_000_000.0,
    )


class TestImpairmentProfileValidation(unittest.TestCase):
    def test_rejects_invalid_profile_parameters(self) -> None:
        with self.assertRaises(ValueError):
            ImpairmentProfile(min_delay_ms=-1.0, max_delay_ms=5.0)
        with self.assertRaises(ValueError):
            ImpairmentProfile(min_delay_ms=10.0, max_delay_ms=5.0)
        with self.assertRaises(ValueError):
            ImpairmentProfile(drop_rate=-0.1)
        with self.assertRaises(ValueError):
            ImpairmentProfile(drop_rate=1.1)
        with self.assertRaises(ValueError):
            ImpairmentProfile(stall_rate=-0.01)
        with self.assertRaises(ValueError):
            ImpairmentProfile(stall_rate=1.5)
        with self.assertRaises(ValueError):
            ImpairmentProfile(stall_timeout_s=-0.5)


class TestTCPImpairmentProxyWithModbusHIL(unittest.TestCase):
    def setUp(self) -> None:
        self.server = ModbusTCPServer(socket_timeout_s=0.5)

    def tearDown(self) -> None:
        self.server.close()

    def test_clean_passthrough_zero_ms_delay_passes_modbus_reads_and_writes(self) -> None:
        profile = ImpairmentProfile(min_delay_ms=0.0, max_delay_ms=0.0, drop_rate=0.0, stall_rate=0.0)
        with TCPImpairmentProxy(upstream_port=self.server.port, profile=profile) as proxy:
            client = ModbusHILBackend(port=proxy.port, timeout_s=0.5)
            try:
                obs_before = client.observe(observation_id="obs-0", target_position=2.0)
                self.assertEqual(obs_before.asset_id, "hil-modbus-conveyor-01")
                self.assertAlmostEqual(obs_before.position, self.server.twin.position, places=3)

                ack = client.apply(_make_command(sequence=1, accel=1.25))
                self.assertEqual(ack.status, "applied")
                self.assertEqual(ack.action, (1.25,))
                self.assertGreater(ack.transport_rtt_ms, 0.0)

                obs_after = client.observe(observation_id="obs-1", target_position=2.0)
                self.assertGreater(obs_after.velocity, obs_before.velocity)

                stats = proxy.stats
                self.assertIsInstance(stats, ProxyStats)
                self.assertGreaterEqual(stats.connections_accepted, 4)
                self.assertEqual(stats.connections_dropped, 0)
                self.assertEqual(stats.connections_stalled, 0)
                self.assertGreater(stats.bytes_client_to_upstream, 0)
                self.assertGreater(stats.bytes_upstream_to_client, 0)
                self.assertEqual(stats.total_injected_delay_ms, 0.0)
            finally:
                client.close()

        self.assertFalse(proxy.is_running)
        # Verify close() is idempotent
        proxy.close()

    def test_injected_15ms_delay_increases_measured_transport_rtt(self) -> None:
        profile = ImpairmentProfile(min_delay_ms=15.0, max_delay_ms=15.0, seed=42)
        with TCPImpairmentProxy(upstream_port=self.server.port, profile=profile) as proxy:
            client = ModbusHILBackend(port=proxy.port, timeout_s=1.0)
            try:
                ack = client.apply(_make_command(sequence=1, accel=0.75))
                self.assertEqual(ack.status, "applied")
                self.assertEqual(ack.action, (0.75,))
                self.assertGreaterEqual(ack.transport_rtt_ms, 12.0)

                stats = proxy.stats
                self.assertGreaterEqual(stats.total_injected_delay_ms, 15.0)
                self.assertEqual(stats.connections_dropped, 0)
            finally:
                client.close()

    def test_injected_jitter_range_and_runtime_profile_update(self) -> None:
        jitter = ImpairmentProfile(min_delay_ms=12.0, max_delay_ms=18.0, seed=7)
        with TCPImpairmentProxy(upstream_port=self.server.port, profile=jitter) as proxy:
            client = ModbusHILBackend(port=proxy.port, timeout_s=1.0)
            try:
                ack_delayed = client.apply(_make_command(sequence=1, accel=0.5))
                self.assertEqual(ack_delayed.status, "applied")
                self.assertGreaterEqual(ack_delayed.transport_rtt_ms, 12.0)

                # Switch profile to 0 ms passthrough at runtime
                proxy.set_profile(ImpairmentProfile(min_delay_ms=0.0, max_delay_ms=0.0))
                ack_fast = client.apply(_make_command(sequence=2, accel=0.25))
                self.assertEqual(ack_fast.status, "applied")
                self.assertLess(ack_fast.transport_rtt_ms, ack_delayed.transport_rtt_ms)
            finally:
                client.close()

    def test_100_percent_drop_triggers_clean_timeout_without_server_deadlock(self) -> None:
        profile = ImpairmentProfile(drop_rate=1.0, seed=1)
        with TCPImpairmentProxy(upstream_port=self.server.port, profile=profile) as proxy:
            impaired_client = ModbusHILBackend(port=proxy.port, timeout_s=0.2)
            direct_client = ModbusHILBackend(port=self.server.port, timeout_s=0.5)
            try:
                ack = impaired_client.apply(_make_command(sequence=1, accel=1.0))
                self.assertEqual(ack.status, "timeout")
                self.assertEqual(ack.action, ())

                stats = proxy.stats
                self.assertGreaterEqual(stats.connections_dropped, 1)

                # Underlying ModbusTCPServer remains completely healthy and responsive.
                direct_ack = direct_client.apply(_make_command(sequence=2, accel=0.5))
                self.assertEqual(direct_ack.status, "applied")
                self.assertEqual(direct_ack.action, (0.5,))
            finally:
                impaired_client.close()
                direct_client.close()

    def test_100_percent_half_open_stall_triggers_timeout_and_clean_shutdown(self) -> None:
        profile = ImpairmentProfile(stall_rate=1.0, stall_timeout_s=5.0, seed=99)
        proxy = TCPImpairmentProxy(upstream_port=self.server.port, profile=profile)
        impaired_client = ModbusHILBackend(port=proxy.port, timeout_s=0.15)
        direct_client = ModbusHILBackend(port=self.server.port, timeout_s=0.5)
        try:
            ack = impaired_client.apply(_make_command(sequence=1, accel=0.8))
            self.assertEqual(ack.status, "timeout")
            self.assertEqual(ack.action, ())
            self.assertGreaterEqual(ack.transport_rtt_ms, 100.0)

            stats = proxy.stats
            self.assertGreaterEqual(stats.connections_stalled, 1)

            # Verify upstream ModbusTCPServer did not deadlock.
            direct_ack = direct_client.apply(_make_command(sequence=2, accel=0.4))
            self.assertEqual(direct_ack.status, "applied")
            self.assertEqual(direct_ack.action, (0.4,))
        finally:
            impaired_client.close()
            direct_client.close()
            t0 = time.monotonic()
            proxy.close()
            close_elapsed_s = time.monotonic() - t0

        # close() must interrupt any stalled sockets promptly, well below stall_timeout_s=5.0s.
        self.assertLess(close_elapsed_s, 1.0)
        self.assertEqual(proxy.stats.connections_active, 0)

    def test_deterministic_drop_rate_reproducible_across_same_seed(self) -> None:
        def run_trial(seed: int) -> list[str]:
            profile = ImpairmentProfile(drop_rate=0.5, seed=seed)
            outcomes: list[str] = []
            with TCPImpairmentProxy(upstream_port=self.server.port, profile=profile) as proxy:
                client = ModbusHILBackend(port=proxy.port, timeout_s=0.2)
                try:
                    for seq in range(1, 13):
                        try:
                            client.read_registers(0, 1)
                            outcomes.append("ok")
                        except (ConnectionError, TimeoutError, OSError):
                            outcomes.append("drop")
                finally:
                    client.close()
            return outcomes

        first_run = run_trial(seed=12345)
        second_run = run_trial(seed=12345)
        self.assertEqual(first_run, second_run)
        self.assertIn("ok", first_run)
        self.assertIn("drop", first_run)


if __name__ == "__main__":
    unittest.main()
