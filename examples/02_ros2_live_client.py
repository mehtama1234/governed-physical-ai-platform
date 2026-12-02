"""Example 02 (Controls / ROS 2 Engineer): Live ROS 2 Bridge Server & Client with QoS Watchdog."""

from __future__ import annotations

from gpai.backends import ROS2BridgeClient, ROS2BridgeServer, ROS2RuntimeConfig


def main() -> None:
    server = ROS2BridgeServer(host="127.0.0.1", port=0, config=ROS2RuntimeConfig(max_joint_state_age_ms=100.0))
    try:
        client = ROS2BridgeClient(host="127.0.0.1", port=server.port)
        now_ns = 1_700_000_000_000_000_000
        client.publish_joint_state(position=[0.1, 0.2, -0.1, 0.0, 0.0, 0.0], velocity=[0.0] * 6, stamp_ns=now_ns)

        ok = client.send_cmd_vel(linear_x=0.5, angular_z=0.3, now_ns=now_ns + 20_000_000)
        clamped = client.send_cmd_vel(linear_x=9.0, angular_z=-9.0, now_ns=now_ns + 40_000_000)
        stale = client.send_cmd_vel(linear_x=0.5, angular_z=0.3, now_ns=now_ns + 500_000_000)
        meta = server.export_rosbag2_metadata()

        print("Normal Twist: ", ok)
        print("Clamped Twist:", clamped)
        print("Stale Twist:  ", stale)
        print("rosbag2 msgs: ", meta["rosbag2_bagfile_information"]["message_count"])
        assert ok.accepted and clamped.intervened and (not stale.accepted) and stale.safe_linear_x == 0.0
    finally:
        server.close()


if __name__ == "__main__":
    main()
