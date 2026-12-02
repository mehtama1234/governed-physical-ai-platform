# ADR-017: Live Threaded ROS 2 Bridge Runtime & Fail-Closed QoS Watchdog

- **Status:** Accepted (`v5.0.0`)
- **Context:** Contract-only ROS 2 message validation must be paired with a live network bridge so external ROS 2 nodes and simulators can stream `/joint_states` and `/cmd_vel` through the safety envelope.
- **Decision:** Add `ROS2BridgeServer` and `ROS2BridgeClient` (`src/gpai/backends/ros2_runtime.py`) speaking NDJSON over TCP with automatic `rclpy` detection, fail-closed staleness and E-Stop zero-twist enforcement, and validated `rosbag2` metadata export.
- **Consequences:** Verified live over real sockets in `Mission Y` without requiring a full ROS 2 Jazzy installation on CI runners.
