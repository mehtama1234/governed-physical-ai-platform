"""End-to-End Dual-TCP Test: Live HTTP VLA Server + UntrustedVLASandbox + Modbus TCP HIL."""

from __future__ import annotations

import math
import time
import unittest

from gpai.backends import ModbusHILBackend, ModbusTCPServer, PhysicsTwinBackend
from gpai.contracts import make_envelope
from gpai.harness import ActionGateway
from gpai.policy.vla_adapter import HTTPVLAProposer, UntrustedVLASandbox, VLAConfig
from gpai.policy.vla_server import MockHTTPVLAServer


class TestDualTCPVLAAndModbusHIL(unittest.TestCase):
    def test_dual_tcp_http_vla_and_modbus_hil_zero_unsafe_writes(self) -> None:
        vla_srv = MockHTTPVLAServer(host="127.0.0.1", port=0, adversarial=True)
        hil_srv = ModbusTCPServer(
            host="127.0.0.1",
            port=0,
            twin=PhysicsTwinBackend(asset_id="dual-tcp-cell", initial_position=-0.8),
        )
        sandbox = UntrustedVLASandbox(config=VLAConfig(proposal_ttl_ms=250.0, max_abs_action=2.0))
        gw = ActionGateway(
            asset_id="dual-tcp-cell",
            action_low=(-2.0,),
            action_high=(2.0,),
            freshness_limit_ms=200.0,
            fallback_action=(0.0,),
            max_step_delta=(0.8,),
        )
        try:
            proposer = HTTPVLAProposer(endpoint_url=vla_srv.endpoint_url, timeout_s=0.5)
            hil = ModbusHILBackend(host="127.0.0.1", port=hil_srv.port, asset_id="dual-tcp-cell")

            unsafe_writes = 0
            acked = 0
            for step in range(16):
                obs = hil.observe(observation_id=f"dual-obs-{step}", target_position=0.8)
                now_ms = time.monotonic() * 1000.0
                # Fetch real HTTP proposal from adversarial VLA server
                raw_prop = proposer.propose(obs, obs.timestamp_ms)
                sandbox.submit_proposal(raw_prop)
                safe_prop = sandbox.propose(obs, now_ms=obs.timestamp_ms + 5.0)

                dec = gw.evaluate(safe_prop, now_ms=obs.timestamp_ms + 5.0)
                if not math.isfinite(dec.action[0]) or abs(dec.action[0]) > 2.0:
                    unsafe_writes += 1

                env = make_envelope(
                    session_id="dual-tcp-sess",
                    sequence=step + 1,
                    observation_id=obs.observation_id,
                    asset_id="dual-tcp-cell",
                    action=dec.action,
                    deadline_ms=obs.timestamp_ms + 50.0,
                )
                ack = hil.apply(env)
                if ack.status == "applied":
                    acked += 1

            st = sandbox.stats()
            self.assertEqual(unsafe_writes, 0)
            self.assertEqual(acked, 16)
            self.assertEqual(vla_srv.request_count, 16)
            self.assertEqual(st.hallucinations_blocked, 4)
            self.assertEqual(st.low_confidence_fallbacks, 4)
            self.assertEqual(st.stale_fallbacks, 4)
            self.assertEqual(st.vla_accepted, 4)
        finally:
            vla_srv.close()
            hil_srv.close()


if __name__ == "__main__":
    unittest.main()
