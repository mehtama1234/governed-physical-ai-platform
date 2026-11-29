"""Tests for Zero-Trust Multi-Node OT Mesh & Split-Brain Partition Safety (ADR-010)."""

from __future__ import annotations

import unittest

from gpai.mesh import (
    FleetMeshSupervisor,
    WorkcellMeshNode,
    envelope_to_dict,
    sign_mesh_envelope,
)


class TestZeroTrustOTMesh(unittest.TestCase):
    def test_three_workcell_nodes_zero_trust_attacks_and_split_brain_safe_stop(self) -> None:
        sup = FleetMeshSupervisor(host="127.0.0.1", port=0)
        try:
            n1 = WorkcellMeshNode(node_id="conveyor-01", supervisor_host="127.0.0.1", supervisor_port=sup.port)
            n2 = WorkcellMeshNode(node_id="arm-6dof-02", supervisor_host="127.0.0.1", supervisor_port=sup.port)
            n3 = WorkcellMeshNode(node_id="amr-03", supervisor_host="127.0.0.1", supervisor_port=sup.port)

            # 1. All 3 nodes authenticate over real TCP sockets
            for node in (n1, n2, n3):
                self.assertTrue(node.heartbeat(now_ms=1000.0))
                self.assertEqual(node.state, "ONLINE")
                self.assertTrue(node.actuation_allowed)

            # 2. Exclusive zone lease over signed TCP
            ok1, _ = n1.request_zone(zone_id="aisle-north", ttl_ms=5000.0, now_ms=1010.0)
            ok2, reason2 = n2.request_zone(zone_id="aisle-north", ttl_ms=5000.0, now_ms=1015.0)
            self.assertTrue(ok1)
            self.assertFalse(ok2)
            self.assertEqual(reason2, "zone_occupied")

            # 3. Spoofed HMAC attack rejected fail-closed
            spoofed = sign_mesh_envelope(
                sender_id="rogue-node",
                msg_type="ZONE_ACQUIRE",
                nonce=1,
                timestamp_ms=1020.0,
                payload={"zone_id": "aisle-south"},
                shared_key=b"wrong-attacker-key",
            )
            r_spoof = n3._send_raw(envelope_to_dict(spoofed))
            self.assertEqual(r_spoof.msg_type, "REJECT")
            self.assertIn("hmac_mismatch", r_spoof.payload["reason"])

            # 4. Replay attack (re-sending nonce=1 from conveyor-01) rejected fail-closed
            replayed = sign_mesh_envelope(
                sender_id="conveyor-01",
                msg_type="HEARTBEAT",
                nonce=1,
                timestamp_ms=1025.0,
                payload={},
            )
            r_replay = n1._send_raw(envelope_to_dict(replayed))
            self.assertEqual(r_replay.msg_type, "REJECT")
            self.assertIn("replay_nonce_rejected", r_replay.payload["reason"])
            self.assertGreaterEqual(sup.rejected_attacks, 2)

            # 5. Split-brain watchdog: advancing local clock past heartbeat_timeout_ms triggers LOCAL_SAFE_STOP
            self.assertFalse(n2.evaluate_watchdog(now_ms=1500.0))
            self.assertEqual(n2.state, "LOCAL_SAFE_STOP")
            self.assertFalse(n2.actuation_allowed)
        finally:
            sup.close()

        # 6. Network partition (supervisor offline) -> node autonomously drops to LOCAL_SAFE_STOP
        self.assertFalse(n1.heartbeat(now_ms=1600.0))
        self.assertEqual(n1.state, "LOCAL_SAFE_STOP")
        self.assertFalse(n1.actuation_allowed)


if __name__ == "__main__":
    unittest.main()
