"""Unit tests for Wave 3 Stream 27: industrial MQTT Sparkplug-B telemetry/command adapter."""

from __future__ import annotations

import math
import unittest

from gpai.backends.streams.mqtt_sparkplug import (
    SPARKPLUG_NAMESPACE,
    LeaseRevocationEvent,
    SparkplugAdapter,
    SparkplugBroker,
    SparkplugMessage,
    SparkplugMessageType,
    SparkplugOfflineError,
    SparkplugSequenceError,
    SparkplugTopic,
    SparkplugTopicError,
    mqtt_topic_matches,
)
from gpai.contracts import (
    ActionProposal,
    Observation,
    make_envelope,
    verify_acknowledgement,
)
from gpai.harness.action_gateway import ActionGateway


class _FakeClock:
    def __init__(self, start_ms: float = 10_000.0) -> None:
        self.now_ms = start_ms

    def __call__(self) -> float:
        return self.now_ms

    def advance(self, delta_ms: float) -> float:
        self.now_ms += delta_ms
        return self.now_ms


class TestSparkplugTopicParsing(unittest.TestCase):
    def test_parse_valid_node_and_device_topics(self) -> None:
        node_types = (
            SparkplugMessageType.NBIRTH,
            SparkplugMessageType.NDEATH,
            SparkplugMessageType.NDATA,
            SparkplugMessageType.NCMD,
        )
        for mtype in node_types:
            raw = f"spBv1.0/plant-east/{mtype.value}/edge-plc-01"
            parsed = SparkplugTopic.parse(raw)
            self.assertEqual(parsed.namespace, SPARKPLUG_NAMESPACE)
            self.assertEqual(parsed.group_id, "plant-east")
            self.assertIs(parsed.message_type, mtype)
            self.assertEqual(parsed.edge_node_id, "edge-plc-01")
            self.assertIsNone(parsed.device_id)
            self.assertEqual(parsed.to_topic_str(), raw)
            self.assertEqual(str(parsed), raw)

        device_types = (
            SparkplugMessageType.DBIRTH,
            SparkplugMessageType.DDEATH,
            SparkplugMessageType.DDATA,
            SparkplugMessageType.DCMD,
        )
        for mtype in device_types:
            raw = f"spBv1.0/plant-east/{mtype.value}/edge-plc-01/servo-axis-1"
            parsed = SparkplugTopic.parse(raw)
            self.assertEqual(parsed.namespace, SPARKPLUG_NAMESPACE)
            self.assertEqual(parsed.group_id, "plant-east")
            self.assertIs(parsed.message_type, mtype)
            self.assertEqual(parsed.edge_node_id, "edge-plc-01")
            self.assertEqual(parsed.device_id, "servo-axis-1")
            self.assertEqual(parsed.to_topic_str(), raw)

    def test_reject_invalid_topics(self) -> None:
        invalid_topics = [
            "",
            "spBv1.0/group/NBIRTH",  # too few segments
            "spBv1.0/group/NBIRTH/node/extra-dev",  # node-level must not have device_id
            "spBv1.0/group/DBIRTH/node",  # device-level requires device_id
            "spBv1.0/group/DDATA/node/dev/extra",  # too many segments
            "spAv1.0/group/NBIRTH/node",  # wrong namespace
            "spBv1.0/group/UNKNOWN/node",  # unknown message type
            "spBv1.0//NBIRTH/node",  # empty group_id
            "spBv1.0/group/NBIRTH/ ",  # whitespace edge_node_id
            "spBv1.0/group+/NBIRTH/node",  # wildcard '+' in topic
            "spBv1.0/group/NBIRTH/node#",  # wildcard '#' in topic
            "spBv1.0/group/DBIRTH/node/dev+1",  # wildcard '+' in device_id
        ]
        for bad in invalid_topics:
            with self.subTest(topic=bad):
                with self.assertRaises(SparkplugTopicError):
                    SparkplugTopic.parse(bad)

    def test_mqtt_wildcard_matching(self) -> None:
        self.assertTrue(
            mqtt_topic_matches(
                "spBv1.0/plant/+/edge-01",
                "spBv1.0/plant/NBIRTH/edge-01",
            )
        )
        self.assertFalse(
            mqtt_topic_matches(
                "spBv1.0/plant/+/edge-01",
                "spBv1.0/plant/DBIRTH/edge-01/dev-1",
            )
        )
        self.assertTrue(
            mqtt_topic_matches(
                "spBv1.0/plant/+/edge-01/#",
                "spBv1.0/plant/DBIRTH/edge-01/dev-1",
            )
        )
        with self.assertRaises(SparkplugTopicError):
            mqtt_topic_matches("spBv1.0/#/edge-01", "spBv1.0/plant/NBIRTH/edge-01")

    def test_message_seq_and_bd_seq_validation(self) -> None:
        topic = SparkplugTopic.parse("spBv1.0/g1/NDATA/n1")
        with self.assertRaises(SparkplugSequenceError):
            SparkplugMessage(topic=topic, seq=-1)
        with self.assertRaises(SparkplugSequenceError):
            SparkplugMessage(topic=topic, seq=256)
        with self.assertRaises(SparkplugSequenceError):
            SparkplugMessage(topic=topic, bd_seq=-1)
        with self.assertRaises(SparkplugSequenceError):
            SparkplugMessage(topic=topic, bd_seq=2, metrics={"bdSeq": 3})


class TestSparkplugTelemetryAndCommandFlow(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = _FakeClock(start_ms=20_000.0)
        self.broker = SparkplugBroker(clock_ms=self.clock)
        self.adapter = SparkplugAdapter(
            broker=self.broker,
            group_id="factory-a",
            edge_node_id="eon-01",
            asset_id="servo-asset-01",
            clock_ms=self.clock,
        )

    def tearDown(self) -> None:
        self.adapter.close()

    def _publish_nbirth(
        self,
        *,
        bd_seq: int,
        seq: int = 0,
        position: float = 0.0,
        velocity: float = 0.0,
        temperature_c: float = 36.5,
        safety_ok: bool = True,
    ) -> None:
        self.broker.publish(
            SparkplugMessage(
                topic=SparkplugTopic.parse("spBv1.0/factory-a/NBIRTH/eon-01"),
                metrics={
                    "bdSeq": bd_seq,
                    "position": position,
                    "velocity": velocity,
                    "temperature_c": temperature_c,
                    "safety_ok": safety_ok,
                },
                timestamp_ms=self.clock(),
                seq=seq,
                bd_seq=bd_seq,
            )
        )

    def _publish_ndata(self, *, seq: int, metrics: dict[str, object]) -> None:
        self.broker.publish(
            SparkplugMessage(
                topic=SparkplugTopic.parse("spBv1.0/factory-a/NDATA/eon-01"),
                metrics=metrics,
                timestamp_ms=self.clock(),
                seq=seq,
            )
        )

    def _publish_ndeath(self, *, bd_seq: int | None) -> None:
        metrics = {"bdSeq": bd_seq} if bd_seq is not None else {}
        self.broker.publish(
            SparkplugMessage(
                topic=SparkplugTopic.parse("spBv1.0/factory-a/NDEATH/eon-01"),
                metrics=metrics,
                timestamp_ms=self.clock(),
                bd_seq=bd_seq,
            )
        )

    def test_nbirth_ndata_to_observation_and_command_flow(self) -> None:
        # Initially offline before NBIRTH
        self.assertFalse(self.adapter.is_online())
        self.assertFalse(self.adapter.has_active_lease())
        with self.assertRaises(SparkplugOfflineError):
            self.adapter.observe(observation_id="obs-0", target_position=1.0)

        # NBIRTH brings node online with bdSeq=0, seq=0
        self._publish_nbirth(bd_seq=0, seq=0, position=0.1, velocity=0.0, temperature_c=37.0)
        self.assertTrue(self.adapter.is_online())
        self.assertTrue(self.adapter.has_active_lease())

        # NDATA (seq=1) updates position & velocity
        self.clock.advance(50.0)
        self._publish_ndata(seq=1, metrics={"position": 1.25, "velocity": 0.45})

        obs = self.adapter.observe(observation_id="obs-1", target_position=2.0)
        self.assertIsInstance(obs, Observation)
        self.assertEqual(obs.observation_id, "obs-1")
        self.assertEqual(obs.asset_id, "servo-asset-01")
        self.assertAlmostEqual(obs.position, 1.25)
        self.assertAlmostEqual(obs.velocity, 0.45)
        self.assertAlmostEqual(obs.target_position, 2.0)
        self.assertAlmostEqual(obs.temperature_c, 37.0)
        self.assertAlmostEqual(obs.timestamp_ms, 20_050.0)
        self.assertEqual(obs.metadata["backend"], "mqtt_sparkplug")
        self.assertEqual(obs.metadata["bd_seq"], 0)
        self.assertEqual(obs.metadata["seq"], 1)
        self.assertTrue(obs.metadata["online"])
        self.assertTrue(obs.metadata["lease_active"])

        # Actuation command succeeds while online and publishes NCMD
        cmd = make_envelope(
            session_id="sess-01",
            sequence=1,
            observation_id="obs-1",
            asset_id="servo-asset-01",
            action=(0.75,),
            deadline_ms=self.clock() + 500.0,
        )
        ack = self.adapter.apply(cmd)
        verify_acknowledgement(cmd, ack)

        ncmds = self.broker.history("spBv1.0/factory-a/NCMD/eon-01")
        self.assertEqual(len(ncmds), 1)
        self.assertEqual(ncmds[0].metrics["action"], [0.75])
        self.assertEqual(ncmds[0].bd_seq, 0)

    def test_seq_wraparound_0_to_255_and_out_of_order_rejection(self) -> None:
        self._publish_nbirth(bd_seq=0, seq=0, position=0.0, velocity=0.0)

        # Advance seq from 1..255, then wrap around to 0 and 1
        for expected_seq in range(1, 256):
            self.clock.advance(1.0)
            self._publish_ndata(seq=expected_seq, metrics={"position": float(expected_seq)})

        self.assertEqual(self.adapter.node_state.last_seq, 255)
        self.assertEqual(self.adapter.node_state.seq_wraparounds, 0)

        # Wraparound 255 -> 0
        self.clock.advance(1.0)
        self._publish_ndata(seq=0, metrics={"position": 256.0})
        self.assertEqual(self.adapter.node_state.last_seq, 0)
        self.assertEqual(self.adapter.node_state.seq_wraparounds, 1)

        # Out-of-order seq (skipping 1 -> sending 3) is rejected
        self._publish_ndata(seq=3, metrics={"position": 999.0})
        self.assertEqual(self.adapter.node_state.last_seq, 0)
        self.assertEqual(self.adapter.node_state.rejected_messages, 1)
        self.assertAlmostEqual(
            self.adapter.observe(observation_id="obs-wrap", target_position=0.0).position,
            256.0,
        )

        # Next valid seq=1 is accepted
        self._publish_ndata(seq=1, metrics={"position": 257.0})
        self.assertEqual(self.adapter.node_state.last_seq, 1)

    def test_ndeath_immediately_revokes_online_status_and_blocks_commands(self) -> None:
        revocations: list[LeaseRevocationEvent] = []
        self.adapter.on_lease_revoked(revocations.append)

        self.broker.register_will("factory-a", "eon-01", bd_seq=5)
        self._publish_nbirth(bd_seq=5, seq=0, position=1.0, velocity=0.2)
        self.assertTrue(self.adapter.is_online())
        self.assertTrue(self.adapter.has_active_lease())

        # Trigger LWT NDEATH
        self.clock.advance(100.0)
        ndeath_msg = self.broker.trigger_will("factory-a", "eon-01")
        self.assertIsNotNone(ndeath_msg)
        self.assertFalse(self.adapter.is_online())
        self.assertFalse(self.adapter.has_active_lease())
        self.assertEqual(self.adapter.node_state.revoked_reason, "ndeath_received")
        self.assertEqual(len(revocations), 1)
        self.assertEqual(revocations[0].reason, "ndeath_received")
        self.assertEqual(revocations[0].bd_seq, 5)

        # Direct send_command is blocked fail-closed
        with self.assertRaises(SparkplugOfflineError):
            self.adapter.send_command({"setpoint": 1.5})

        # apply() returns rejected CommandAck and emits no NCMD
        cmd = make_envelope(
            session_id="sess-01",
            sequence=2,
            observation_id="obs-2",
            asset_id="servo-asset-01",
            action=(0.5,),
            deadline_ms=self.clock() + 500.0,
        )
        ack = self.adapter.apply(cmd)
        self.assertEqual(ack.status, "rejected")
        self.assertEqual(len(self.broker.history("spBv1.0/factory-a/NCMD/eon-01")), 0)

        # observe() fails closed
        with self.assertRaises(SparkplugOfflineError):
            self.adapter.observe(observation_id="obs-dead", target_position=1.0)

        # NDATA arriving while dead is rejected
        self._publish_ndata(seq=1, metrics={"position": 42.0})
        self.assertFalse(self.adapter.is_online())
        self.assertGreaterEqual(self.adapter.node_state.rejected_messages, 1)

    def test_stale_bd_seq_rebirth_rejected_and_incremented_bd_seq_restores_online(self) -> None:
        self._publish_nbirth(bd_seq=10, seq=0, position=1.0, velocity=0.0)
        self._publish_ndata(seq=1, metrics={"position": 1.5, "velocity": 0.1})
        self._publish_ndeath(bd_seq=10)
        self.assertFalse(self.adapter.is_online())
        self.assertFalse(self.adapter.has_active_lease())

        # Stale rebirth with lower bdSeq (9) MUST be rejected
        self._publish_nbirth(bd_seq=9, seq=0, position=2.0, velocity=0.0)
        self.assertFalse(self.adapter.is_online())
        self.assertFalse(self.adapter.has_active_lease())
        with self.assertRaises(SparkplugOfflineError):
            self.adapter.send_command({"setpoint": 2.0})

        # Duplicate rebirth with equal bdSeq (10) MUST be rejected
        self._publish_nbirth(bd_seq=10, seq=0, position=2.0, velocity=0.0)
        self.assertFalse(self.adapter.is_online())
        self.assertFalse(self.adapter.has_active_lease())
        self.assertEqual(self.adapter.node_state.rejected_messages, 2)
        self.assertEqual(self.adapter.rejection_log[-1][1], "stale_bd_seq")

        # Fresh rebirth with strictly incremented bdSeq (11) restores online & lease
        self.clock.advance(250.0)
        self._publish_nbirth(bd_seq=11, seq=0, position=2.5, velocity=-0.1)
        self.assertTrue(self.adapter.is_online())
        self.assertTrue(self.adapter.has_active_lease())
        self.assertEqual(self.adapter.node_state.active_bd_seq, 11)
        self.assertEqual(self.adapter.node_state.last_seq, 0)

        # Stale late NDEATH from old bdSeq=10 must NOT kill the fresh bdSeq=11 session
        self._publish_ndeath(bd_seq=10)
        self.assertTrue(self.adapter.is_online())
        self.assertTrue(self.adapter.has_active_lease())

        # Subsequent NDATA (seq=1) and command succeed on fresh session
        self._publish_ndata(seq=1, metrics={"position": 3.0, "velocity": 0.25})
        obs = self.adapter.observe(observation_id="obs-reborn", target_position=3.5)
        self.assertAlmostEqual(obs.position, 3.0)
        self.assertEqual(obs.metadata["bd_seq"], 11)

        cmd_msg = self.adapter.send_command({"setpoint": 3.5})
        self.assertEqual(cmd_msg.topic.message_type, SparkplugMessageType.NCMD)
        self.assertEqual(cmd_msg.bd_seq, 11)

    def test_device_ddeath_revocation_and_incremented_dbirth_recovery(self) -> None:
        dev_adapter = SparkplugAdapter(
            broker=self.broker,
            group_id="factory-a",
            edge_node_id="eon-01",
            device_id="axis-1",
            asset_id="axis-1-asset",
            clock_ms=self.clock,
        )
        try:
            self._publish_nbirth(bd_seq=1, seq=0)
            self.assertFalse(dev_adapter.is_online())

            # DBIRTH (seq=1, bdSeq=1) brings device online
            self.broker.publish(
                SparkplugMessage(
                    topic=SparkplugTopic.parse("spBv1.0/factory-a/DBIRTH/eon-01/axis-1"),
                    metrics={"position": 0.5, "velocity": 0.1, "bdSeq": 1},
                    timestamp_ms=self.clock(),
                    seq=1,
                )
            )
            self.assertTrue(dev_adapter.is_online())
            self.assertTrue(dev_adapter.has_active_lease())

            # DDATA (seq=2) flows into Observation
            self.broker.publish(
                SparkplugMessage(
                    topic=SparkplugTopic.parse("spBv1.0/factory-a/DDATA/eon-01/axis-1"),
                    metrics={"position": 0.8, "velocity": 0.2},
                    timestamp_ms=self.clock(),
                    seq=2,
                )
            )
            obs = dev_adapter.observe(observation_id="dev-obs-1", target_position=1.0)
            self.assertAlmostEqual(obs.position, 0.8)
            self.assertEqual(obs.metadata["device_id"], "axis-1")

            # DDEATH revokes device lease & blocks DCMD while parent EoN stays online
            self.broker.publish(
                SparkplugMessage(
                    topic=SparkplugTopic.parse("spBv1.0/factory-a/DDEATH/eon-01/axis-1"),
                    metrics={"bdSeq": 1},
                    timestamp_ms=self.clock(),
                    seq=3,
                )
            )
            self.assertFalse(dev_adapter.is_online())
            self.assertTrue(self.adapter.is_online())
            with self.assertRaises(SparkplugOfflineError):
                dev_adapter.send_command({"torque": 0.5})

            # Stale DBIRTH with bdSeq=1 is rejected
            self.broker.publish(
                SparkplugMessage(
                    topic=SparkplugTopic.parse("spBv1.0/factory-a/DBIRTH/eon-01/axis-1"),
                    metrics={"position": 0.8, "velocity": 0.0, "bdSeq": 1},
                    timestamp_ms=self.clock(),
                    seq=4,
                )
            )
            self.assertFalse(dev_adapter.is_online())

            # Fresh DBIRTH with incremented bdSeq=2 restores device online & DCMD
            self.broker.publish(
                SparkplugMessage(
                    topic=SparkplugTopic.parse("spBv1.0/factory-a/DBIRTH/eon-01/axis-1"),
                    metrics={"position": 0.9, "velocity": 0.0, "bdSeq": 2},
                    timestamp_ms=self.clock(),
                    seq=4,
                )
            )
            self.assertTrue(dev_adapter.is_online())
            dcmd = dev_adapter.send_command({"torque": 0.4})
            self.assertEqual(dcmd.topic.message_type, SparkplugMessageType.DCMD)
            self.assertEqual(dcmd.topic.device_id, "axis-1")
        finally:
            dev_adapter.close()

    def test_sentinel_mode_triggers_action_gateway_fallback_on_ndeath(self) -> None:
        sentinel_adapter = SparkplugAdapter(
            broker=self.broker,
            group_id="factory-a",
            edge_node_id="eon-01",
            asset_id="servo-asset-01",
            fail_closed_mode="sentinel",
            clock_ms=self.clock,
        )
        gateway = ActionGateway(
            asset_id="servo-asset-01",
            action_low=(-1.0,),
            action_high=(1.0,),
            freshness_limit_ms=200.0,
            fallback_action=(0.0,),
        )
        try:
            self._publish_nbirth(bd_seq=1, seq=0, position=0.5, velocity=0.0)
            self._publish_ndeath(bd_seq=1)

            obs = sentinel_adapter.observe(observation_id="obs-sent", target_position=1.0)
            self.assertTrue(math.isnan(obs.timestamp_ms))
            self.assertTrue(obs.metadata["fail_closed"])
            self.assertFalse(obs.metadata["online"])

            proposal = ActionProposal(
                proposal_id="prop-1",
                policy_version="v1",
                asset_id="servo-asset-01",
                action=(0.6,),
                observation_id=obs.observation_id,
                observation_time_ms=obs.timestamp_ms,
                deadline_ms=self.clock() + 100.0,
            )
            decision = gateway.evaluate(proposal, now_ms=self.clock())
            self.assertEqual(decision.status, "fallback")
            self.assertEqual(decision.action, (0.0,))
        finally:
            sentinel_adapter.close()


if __name__ == "__main__":
    unittest.main()
