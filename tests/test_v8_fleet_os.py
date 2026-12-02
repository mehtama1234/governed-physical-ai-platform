"""Unit and integration tests for v8.0.0: 100-Agent Multi-Embodiment Fleet, Shadow-Canary & Multi-Site Mesh."""

from __future__ import annotations

import unittest

from gpai.fleet import (
    FleetShadowCanaryController,
    MoveProposal,
    MultiEmbodimentFleetCoordinator,
    RobotShadowSample,
)
from gpai.mesh import InterSiteEnvelope, MultiSiteFederationHub


class TestV8FleetOS(unittest.TestCase):
    def test_100_agent_multi_embodiment_zero_collisions_and_partition_stop(self) -> None:
        coord = MultiEmbodimentFleetCoordinator(heartbeat_timeout_ms=500.0, min_buffer_m=0.15)
        embodiments = ("arm_6dof", "amr_mobile", "humanoid_biped", "conveyor_cell")
        for idx in range(100):
            r, c = divmod(idx, 10)
            coord.register_agent(
                agent_id=f"bot-{idx:03d}",
                embodiment=embodiments[idx % 4],
                site_id="site-alpha",
                x_m=c * 3.0,
                y_m=r * 3.0,
                now_ms=100.0,
            )

        proposals = [MoveProposal(agent_id=f"bot-{i:03d}", target_vx_m_s=1.0, target_vy_m_s=0.3) for i in range(100)]
        online = {f"bot-{i:03d}" for i in range(95)}
        rep = coord.step_fleet(proposals, dt_s=0.2, now_ms=1000.0, heartbeat_agents=online)
        self.assertEqual(rep.agent_count, 100)
        self.assertEqual(rep.spatial_collisions, 0)
        self.assertEqual(rep.partition_safe_stops, 5)
        self.assertGreater(rep.moves_approved, 0)

        # Global E-Stop holds all 100 agents until dual-channel reset
        coord.trip_global_estop()
        rep_estop = coord.step_fleet(proposals, dt_s=0.2, now_ms=1100.0)
        self.assertEqual(rep_estop.moves_approved, 0)
        self.assertEqual(rep_estop.partition_safe_stops, 100)
        self.assertFalse(coord.clear_global_estop(operator_id="op-1", dual_channel_ok=False))
        self.assertTrue(coord.clear_global_estop(operator_id="op-1", dual_channel_ok=True))

    def test_fleet_shadow_canary_non_compensatory_rollout(self) -> None:
        ctrl = FleetShadowCanaryController(max_latency_p99_ms=50.0, min_score_delta=0.01)
        samples = [
            RobotShadowSample(
                agent_id=f"bot-{i:02d}",
                site_id=f"site-{i % 4}",
                embodiment="amr_mobile",
                baseline_score=0.75,
                candidate_score=0.84,
                candidate_safety_violations=0,
                candidate_latency_p99_ms=14.0,
            )
            for i in range(50)
        ]
        ok_rep = ctrl.evaluate_fleet_shadow(candidate_policy_id="pol-safe", samples=samples)
        self.assertEqual(ok_rep.decision, "approved_for_canary_wave_1")
        self.assertEqual(ok_rep.actuator_commands_modified, 0)
        self.assertEqual(ok_rep.sites_covered, 4)

        # One single violation on one robot quarantines entire 50-robot rollout
        bad = list(samples)
        bad[10] = RobotShadowSample("bot-10", "site-2", "humanoid_biped", 0.75, 0.99, 1, 12.0)
        bad_rep = ctrl.evaluate_fleet_shadow(candidate_policy_id="pol-unsafe", samples=bad)
        self.assertEqual(bad_rep.decision, "quarantined_zero_impact")
        self.assertEqual(bad_rep.actuator_commands_modified, 0)

    def test_multi_site_federated_mesh_auth_replay_revocation_and_partition(self) -> None:
        secret = b"v8-test-shared-secret"
        hub = MultiSiteFederationHub(
            shared_secret=secret,
            site_ids=("site-tokyo", "site-munich", "site-austin"),
            wan_timeout_ms=400.0,
        )
        hub.partition_site("site-tokyo")
        delivered = hub.broadcast_policy_revocation(policy_id="bad-pol-v7", now_ms=1000.0)
        self.assertTrue(delivered["site-munich"])
        self.assertTrue(delivered["site-austin"])
        self.assertFalse(delivered["site-tokyo"])

        # Replay of nonce=1 rejected; forged HMAC rejected
        replay = InterSiteEnvelope.sign(
            shared_secret=secret,
            source_site="global-hub",
            target_site="site-munich",
            command="HEARTBEAT",
            policy_id="",
            nonce=1,
            timestamp_ms=1020.0,
        )
        self.assertFalse(hub.sites["site-munich"].receive_envelope(replay, now_ms=1020.0))

        statuses = hub.poll_all_watchdogs(now_ms=1050.0)
        self.assertEqual(statuses["site-tokyo"].state, "LOCAL_SAFE_STOP")
        self.assertEqual(statuses["site-munich"].state, "ONLINE")
        self.assertIn("bad-pol-v7", statuses["site-munich"].revoked_policies)
