"""Unit tests for Wave 7 Stream 32: ROS 2 Jazzy contract bridge & rosbag2 validator."""

from __future__ import annotations

import json
import math
import unittest

from gpai.backends.streams.ros2_bridge import (
    HAS_RCLPY,
    InMemoryROS2Transport,
    QoSDurability,
    QoSHistory,
    QoSLiveliness,
    QoSProfile,
    QoSReliability,
    ROS2BridgeContract,
    ROS2BridgeError,
    ROS2JointStateMsg,
    ROS2QoSCompatibilityError,
    ROS2SchemaError,
    ROS2TopicSpec,
    ROS2TwistCmdMsg,
    Rosbag2ValidationError,
    check_qos_compatibility,
    validate_rosbag2_metadata,
)
from gpai.contracts import make_envelope, verify_acknowledgement


def _valid_rosbag2_dict() -> dict:
    return {
        "rosbag2_bagfile_information": {
            "version": 9,
            "storage_identifier": "mcap",
            "duration": {"nanoseconds": 5_000_000_000},
            "starting_time": {"nanoseconds_since_epoch": 1_700_000_000_000_000_000},
            "message_count": 300,
            "topics_with_message_count": [
                {
                    "topic_metadata": {
                        "name": "/joint_states",
                        "type": "sensor_msgs/msg/JointState",
                        "serialization_format": "cdr",
                    },
                    "message_count": 200,
                },
                {
                    "topic_metadata": {
                        "name": "/cmd_vel",
                        "type": "geometry_msgs/msg/Twist",
                        "serialization_format": "cdr",
                    },
                    "message_count": 100,
                },
            ],
            "files": [
                {
                    "path": "run_0.mcap",
                    "starting_time": {
                        "nanoseconds_since_epoch": 1_700_000_000_000_000_000
                    },
                    "duration": {"nanoseconds": 2_500_000_000},
                    "message_count": 150,
                },
                {
                    "path": "run_1.mcap",
                    "starting_time": {
                        "nanoseconds_since_epoch": 1_700_000_002_500_000_000
                    },
                    "duration": {"nanoseconds": 2_500_000_000},
                    "message_count": 150,
                },
            ],
            "timestamps_ns": [
                1_700_000_000_000_000_000,
                1_700_000_001_000_000_000,
                1_700_000_002_500_000_000,
                1_700_000_005_000_000_000,
            ],
        }
    }


class TestROS2BridgeValidRoundTrips(unittest.TestCase):
    """(1) Verify valid QoS compatibility, message round-trips, and pure-Python adapter."""

    def test_valid_qos_compatibility_and_rclpy_kwargs(self) -> None:
        pub = QoSProfile(
            reliability=QoSReliability.RELIABLE,
            durability=QoSDurability.TRANSIENT_LOCAL,
            history=QoSHistory.KEEP_LAST,
            depth=10,
            deadline_ms=10.0,
            lifespan_ms=100.0,
            liveliness=QoSLiveliness.MANUAL_BY_TOPIC,
            liveliness_lease_duration_ms=50.0,
        )
        sub = QoSProfile(
            reliability=QoSReliability.RELIABLE,
            durability=QoSDurability.VOLATILE,
            history=QoSHistory.KEEP_LAST,
            depth=10,
            deadline_ms=20.0,
            liveliness=QoSLiveliness.AUTOMATIC,
        )
        ok, reasons = pub.is_compatible_with(sub, control_period_ms=20.0)
        self.assertTrue(ok)
        self.assertEqual(reasons, ())

        kwargs = pub.to_rclpy_kwargs()
        self.assertEqual(kwargs["reliability"], "RELIABLE")
        self.assertEqual(kwargs["deadline_ns"], 10_000_000)
        self.assertEqual(kwargs["lifespan_ns"], 100_000_000)
        self.assertEqual(kwargs["liveliness_lease_duration_ns"], 50_000_000)

    def test_joint_state_round_trip_and_observation_conversion(self) -> None:
        msg = ROS2JointStateMsg.from_timestamp_ms(
            timestamp_ms=1234.5,
            frame_id="arm_base",
            name=("shoulder_pan", "elbow_flex"),
            position=(0.45, -1.2),
            velocity=(0.15, -0.3),
            effort=(2.5, 1.1),
        )
        round_tripped = ROS2JointStateMsg.from_dict(msg.to_dict())
        self.assertEqual(round_tripped, msg)
        self.assertAlmostEqual(round_tripped.timestamp_ms, 1234.5, places=6)

        bridge = ROS2BridgeContract(
            asset_id="arm-01",
            control_period_ms=20.0,
            primary_joint="elbow_flex",
        )
        obs = bridge.joint_state_to_observation(
            round_tripped,
            observation_id="obs-42",
            target_position=-1.0,
            temperature_c=41.5,
        )
        self.assertEqual(obs.observation_id, "obs-42")
        self.assertEqual(obs.asset_id, "arm-01")
        self.assertAlmostEqual(obs.timestamp_ms, 1234.5, places=6)
        self.assertAlmostEqual(obs.position, -1.2)
        self.assertAlmostEqual(obs.velocity, -0.3)
        self.assertAlmostEqual(obs.target_position, -1.0)
        self.assertAlmostEqual(obs.temperature_c, 41.5)
        self.assertEqual(obs.metadata["joint_name"], "elbow_flex")
        self.assertEqual(obs.metadata["frame_id"], "arm_base")
        self.assertEqual(obs.metadata["ros_distro"], "jazzy")
        self.assertEqual(
            obs.metadata["transport_mode"],
            "rclpy" if HAS_RCLPY else "pure_python_adapter",
        )
        bridge.close()

    def test_command_envelope_to_twist_round_trips(self) -> None:
        bridge = ROS2BridgeContract(
            asset_id="rover-07",
            control_period_ms=20.0,
            clock_ms=lambda: 500.0,
        )
        # 2-DoF mobile base command -> (linear_x, angular_z)
        cmd_2d = make_envelope(
            session_id="sess-1",
            sequence=7,
            observation_id="obs-7",
            asset_id="rover-07",
            action=(0.8, -0.25),
            deadline_ms=520.0,
        )
        twist = bridge.command_to_twist(cmd_2d, stamp_ms=500.0)
        self.assertAlmostEqual(twist.linear_x, 0.8)
        self.assertAlmostEqual(twist.angular_z, -0.25)
        self.assertAlmostEqual(twist.linear_y, 0.0)

        twist_rt = ROS2TwistCmdMsg.from_dict(twist.to_dict())
        self.assertEqual(twist_rt, twist)

        cmd_rt = bridge.twist_to_command(twist_rt, action_dims=2)
        self.assertEqual(cmd_rt, cmd_2d)

        # 6-DoF full spatial twist round-trip
        cmd_6d = make_envelope(
            session_id="sess-1",
            sequence=8,
            observation_id="obs-8",
            asset_id="rover-07",
            action=(0.1, 0.2, 0.3, 0.4, 0.5, 0.6),
            deadline_ms=520.0,
        )
        twist_6d = bridge.command_to_twist(cmd_6d, stamp_ms=505.0)
        self.assertEqual(bridge.twist_to_command(twist_6d, action_dims=6), cmd_6d)
        bridge.close()

    def test_pure_python_transport_observe_and_apply_loopback(self) -> None:
        now = [100.0]
        transport = InMemoryROS2Transport(control_period_ms=20.0)
        bridge = ROS2BridgeContract(
            asset_id="axis-01",
            control_period_ms=20.0,
            transport=transport,
            clock_ms=lambda: now[0],
        )
        # Register peer endpoints with compatible QoS
        peer_js_pub = ROS2TopicSpec(
            name="/joint_states",
            msg_type="sensor_msgs/msg/JointState",
            qos=QoSProfile(reliability=QoSReliability.RELIABLE, deadline_ms=10.0),
            direction="publish",
            control_period_ms=20.0,
        )
        peer_cmd_sub = ROS2TopicSpec(
            name="/cmd_vel",
            msg_type="geometry_msgs/msg/Twist",
            qos=QoSProfile(reliability=QoSReliability.RELIABLE, deadline_ms=20.0),
            direction="subscribe",
            control_period_ms=20.0,
        )
        transport.register_publisher(peer_js_pub)
        transport.register_subscriber(peer_cmd_sub)

        js_msg = ROS2JointStateMsg.from_timestamp_ms(
            timestamp_ms=100.0,
            frame_id="world",
            name=("joint_0",),
            position=(0.25,),
            velocity=(0.05,),
        )
        transport.publish("/joint_states", js_msg)

        obs = bridge.observe(observation_id="obs-1", target_position=1.0)
        self.assertAlmostEqual(obs.position, 0.25)
        self.assertAlmostEqual(obs.velocity, 0.05)

        cmd = make_envelope(
            session_id="hil-sess",
            sequence=1,
            observation_id=obs.observation_id,
            asset_id="axis-01",
            action=(0.5,),
            deadline_ms=120.0,
        )
        ack = bridge.apply(cmd)
        verify_acknowledgement(cmd, ack)
        received_twist = transport.take("/cmd_vel")
        self.assertIsInstance(received_twist, ROS2TwistCmdMsg)
        self.assertAlmostEqual(received_twist.linear_x, 0.5)
        self.assertEqual(received_twist.sequence, 1)
        bridge.close()


class TestROS2QoSAndSchemaFailClosed(unittest.TestCase):
    """(2) Verify QoS reliability/deadline mismatches and schema errors fail closed."""

    def test_reliable_vs_best_effort_mismatch_rejected_both_directions(self) -> None:
        reliable = QoSProfile(reliability=QoSReliability.RELIABLE, deadline_ms=10.0)
        best_effort = QoSProfile(reliability=QoSReliability.BEST_EFFORT, deadline_ms=10.0)

        ok1, reasons1 = check_qos_compatibility(reliable, best_effort, control_period_ms=20.0)
        self.assertFalse(ok1)
        self.assertTrue(any("reliability mismatch" in r for r in reasons1))

        ok2, reasons2 = check_qos_compatibility(best_effort, reliable, control_period_ms=20.0)
        self.assertFalse(ok2)
        self.assertTrue(any("reliability mismatch" in r for r in reasons2))

        bridge = ROS2BridgeContract(asset_id="axis-02", control_period_ms=20.0)
        with self.assertRaises(ROS2QoSCompatibilityError):
            bridge.verify_qos(
                local_spec=bridge.twist_cmd_topic,
                remote_qos=best_effort,
                remote_role="subscriber",
            )
        with self.assertRaises(ROS2QoSCompatibilityError):
            bridge.verify_qos(
                local_spec=bridge.joint_state_topic,
                remote_qos=best_effort,
                remote_role="publisher",
            )
        bridge.close()

    def test_deadline_exceeding_control_period_fails_closed(self) -> None:
        slow_qos = QoSProfile(reliability=QoSReliability.RELIABLE, deadline_ms=25.0)
        fast_qos = QoSProfile(reliability=QoSReliability.RELIABLE, deadline_ms=10.0)

        # Direct check_qos_compatibility fails when deadline > control_period_ms
        ok, reasons = check_qos_compatibility(slow_qos, slow_qos, control_period_ms=20.0)
        self.assertFalse(ok)
        self.assertTrue(any("exceeds control period" in r for r in reasons))

        # Publisher deadline > subscriber deadline fails RxO
        ok_rxo, reasons_rxo = check_qos_compatibility(
            QoSProfile(deadline_ms=15.0),
            fast_qos,
            control_period_ms=20.0,
        )
        self.assertFalse(ok_rxo)
        self.assertTrue(any("deadline RxO mismatch" in r for r in reasons_rxo))

        # ROS2TopicSpec rejects deadline > topic control_period_ms
        with self.assertRaises(ROS2QoSCompatibilityError):
            ROS2TopicSpec(
                name="/cmd_vel",
                msg_type="geometry_msgs/msg/Twist",
                qos=slow_qos,
                control_period_ms=20.0,
            )

        # ROS2BridgeContract rejects topic deadline > bridge control_period_ms
        topic_without_period = ROS2TopicSpec(
            name="/cmd_vel",
            msg_type="geometry_msgs/msg/Twist",
            qos=slow_qos,
        )
        with self.assertRaises(ROS2QoSCompatibilityError):
            ROS2BridgeContract(
                asset_id="axis-03",
                control_period_ms=20.0,
                twist_cmd_topic=topic_without_period,
            )

    def test_transport_rejects_mismatched_qos_on_registration(self) -> None:
        transport = InMemoryROS2Transport(control_period_ms=20.0)
        bridge = ROS2BridgeContract(
            asset_id="axis-04",
            control_period_ms=20.0,
            transport=transport,
        )
        bad_sub = ROS2TopicSpec(
            name="/cmd_vel",
            msg_type="geometry_msgs/msg/Twist",
            qos=QoSProfile(reliability=QoSReliability.BEST_EFFORT, deadline_ms=10.0),
            direction="subscribe",
        )
        with self.assertRaises(ROS2QoSCompatibilityError):
            transport.register_subscriber(bad_sub)
        bridge.close()

    def test_durability_and_liveliness_rxo_mismatch_rejected(self) -> None:
        pub = QoSProfile(
            durability=QoSDurability.VOLATILE,
            liveliness=QoSLiveliness.AUTOMATIC,
            deadline_ms=10.0,
        )
        sub = QoSProfile(
            durability=QoSDurability.TRANSIENT_LOCAL,
            liveliness=QoSLiveliness.MANUAL_BY_TOPIC,
            deadline_ms=10.0,
        )
        ok, reasons = check_qos_compatibility(pub, sub, control_period_ms=20.0)
        self.assertFalse(ok)
        self.assertEqual(len(reasons), 2)

    def test_schema_and_contract_guards(self) -> None:
        with self.assertRaises(ROS2SchemaError):
            ROS2TopicSpec(
                name="no_leading_slash",
                msg_type="geometry_msgs/msg/Twist",
                qos=QoSProfile(),
            )
        with self.assertRaises(ROS2SchemaError):
            ROS2JointStateMsg(
                stamp_sec=1,
                stamp_nanosec=0,
                frame_id="base",
                name=("j1",),
                position=(math.nan,),
            )

        bridge = ROS2BridgeContract(
            asset_id="axis-05",
            control_period_ms=20.0,
            clock_ms=lambda: 200.0,
        )
        # Asset mismatch fails closed
        wrong_asset_cmd = make_envelope(
            session_id="s1",
            sequence=0,
            observation_id="o1",
            asset_id="other-asset",
            action=(0.1,),
            deadline_ms=250.0,
        )
        with self.assertRaises(ROS2SchemaError):
            bridge.command_to_twist(wrong_asset_cmd)

        # Missing joint fails closed
        js = ROS2JointStateMsg(
            stamp_sec=0,
            stamp_nanosec=100,
            frame_id="world",
            name=("joint_a",),
            position=(0.0,),
        )
        with self.assertRaises(ROS2SchemaError):
            bridge.joint_state_to_observation(
                js, observation_id="o1", joint_name="missing_joint"
            )

        # Expired command deadline returns timeout ack
        expired_cmd = make_envelope(
            session_id="s1",
            sequence=2,
            observation_id="o2",
            asset_id="axis-05",
            action=(0.2,),
            deadline_ms=150.0,
        )
        ack = bridge.apply(expired_cmd)
        self.assertEqual(ack.status, "timeout")

        bridge.close()
        with self.assertRaises(ROS2BridgeError):
            bridge.apply(expired_cmd)


class TestRosbag2MetadataValidation(unittest.TestCase):
    """(3) Verify rosbag2 metadata validator passes valid bags and catches defects."""

    def test_valid_dict_and_json_metadata_pass(self) -> None:
        meta = _valid_rosbag2_dict()
        report = validate_rosbag2_metadata(
            meta, required_topics=("/joint_states", "/cmd_vel"), strict=True
        )
        self.assertTrue(report.valid)
        self.assertEqual(report.errors, ())
        self.assertEqual(report.topics, ("/cmd_vel", "/joint_states"))
        self.assertEqual(report.total_messages, 300)
        self.assertEqual(report.duration_ns, 5_000_000_000)
        self.assertEqual(report.storage_identifier, "mcap")

        # Also accepts JSON string directly
        json_report = validate_rosbag2_metadata(
            json.dumps(meta), required_topics=("/joint_states",)
        )
        self.assertTrue(json_report.valid)

    def test_valid_yaml_metadata_string_passes(self) -> None:
        yaml_text = """
rosbag2_bagfile_information:
  version: 9
  storage_identifier: mcap
  duration:
    nanoseconds: 2000000000
  starting_time:
    nanoseconds_since_epoch: 1700000000000000000
  message_count: 15
  topics_with_message_count:
    - topic_metadata:
        name: /joint_states
        type: sensor_msgs/msg/JointState
        serialization_format: cdr
      message_count: 10
    - topic_metadata:
        name: /cmd_vel
        type: geometry_msgs/msg/Twist
        serialization_format: cdr
      message_count: 5
"""
        report = validate_rosbag2_metadata(
            yaml_text, required_topics=("/joint_states", "/cmd_vel"), strict=True
        )
        self.assertTrue(report.valid)
        self.assertEqual(report.total_messages, 15)
        self.assertEqual(report.topic_message_counts["/joint_states"], 10)
        self.assertEqual(report.topic_message_counts["/cmd_vel"], 5)

    def test_missing_required_topic_and_empty_topics_caught(self) -> None:
        meta = _valid_rosbag2_dict()
        report = validate_rosbag2_metadata(
            meta, required_topics=("/joint_states", "/diagnostics")
        )
        self.assertFalse(report.valid)
        self.assertTrue(
            any("missing required topic: '/diagnostics'" in e for e in report.errors)
        )
        with self.assertRaises(Rosbag2ValidationError):
            validate_rosbag2_metadata(
                meta, required_topics=("/diagnostics",), strict=True
            )

        empty_topics_meta = _valid_rosbag2_dict()
        empty_topics_meta["rosbag2_bagfile_information"]["topics_with_message_count"] = []
        empty_report = validate_rosbag2_metadata(empty_topics_meta)
        self.assertFalse(empty_report.valid)
        self.assertTrue(any("empty" in e for e in empty_report.errors))

    def test_negative_duration_caught(self) -> None:
        meta = _valid_rosbag2_dict()
        meta["rosbag2_bagfile_information"]["duration"]["nanoseconds"] = -100
        report = validate_rosbag2_metadata(meta)
        self.assertFalse(report.valid)
        self.assertTrue(
            any("duration.nanoseconds must be >= 0" in e for e in report.errors)
        )
        with self.assertRaises(Rosbag2ValidationError):
            validate_rosbag2_metadata(meta, strict=True)

    def test_non_monotonic_timestamps_and_message_count_mismatch_caught(self) -> None:
        meta = _valid_rosbag2_dict()
        meta["rosbag2_bagfile_information"]["timestamps_ns"] = [
            1_700_000_000_000_000_000,
            1_700_000_002_000_000_000,
            1_700_000_001_000_000_000,  # backwards!
        ]
        meta["rosbag2_bagfile_information"]["message_count"] = 999  # != 200 + 100
        report = validate_rosbag2_metadata(meta)
        self.assertFalse(report.valid)
        self.assertTrue(any("non-monotonic" in e for e in report.errors))
        self.assertTrue(any("does not match sum" in e for e in report.errors))


if __name__ == "__main__":
    unittest.main()
