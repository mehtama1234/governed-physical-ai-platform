"""Live Threaded ROS 2 Bridge Runtime (TCP/NDJSON Topic Router + QoS Watchdog + rosbag2 Capture, ADR-017).

Extends the pure-Python ROS 2 Jazzy contract layer (`gpai.backends.streams.ros2_bridge`)
with a live threaded localhost TCP/NDJSON ROS 2 bridge server & client:
  - Auto-detects `rclpy` when deployed inside a ROS 2 Jazzy workspace.
  - Routes `/joint_states` (`sensor_msgs/msg/JointState`), `/cmd_vel` (`geometry_msgs/msg/Twist`),
    and `/gpai/estop` (`std_msgs/msg/Bool`) over real TCP sockets.
  - Enforces fail-closed staleness watchdog, velocity envelope clamping, and E-Stop latching
    (returning zero Twist on stale telemetry, non-finite inputs, or latched E-Stop).
  - Emits rosbag2-compatible `metadata` validated by `validate_rosbag2_metadata`.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
import socket
import socketserver
import threading
import time
from typing import Any

from gpai.backends.streams.ros2_bridge import HAS_RCLPY, validate_rosbag2_metadata


@dataclass(frozen=True)
class ROS2RuntimeConfig:
    max_joint_state_age_ms: float = 200.0
    max_linear_vel_m_s: float = 1.0
    max_angular_vel_rad_s: float = 1.5
    control_period_ms: float = 50.0


@dataclass(frozen=True)
class ROS2CmdVerdict:
    accepted: bool
    safe_linear_x: float
    safe_angular_z: float
    intervened: bool
    reason: str
    joint_state_age_ms: float


class _ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class ROS2BridgeServer:
    """Live threaded TCP/NDJSON ROS 2 topic router with fail-closed safety watchdog."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        config: ROS2RuntimeConfig | None = None,
    ) -> None:
        self.host = host
        self.config = config or ROS2RuntimeConfig()
        self.rclpy_available = HAS_RCLPY
        self._lock = threading.Lock()
        self._estop_latched = False
        self._last_joint_state: dict[str, Any] | None = None
        self._last_joint_ts_ns: int = 0
        self._start_ts_ns: int = time.time_ns()
        self._topic_counts: dict[str, int] = {
            "/joint_states": 0,
            "/cmd_vel": 0,
            "/gpai/estop": 0,
        }
        self._interventions = 0
        self._stale_blocks = 0

        parent = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                for raw in self.rfile:
                    line = raw.strip()
                    if not line:
                        continue
                    try:
                        req = json.loads(line.decode("utf-8"))
                        resp = parent._handle_message(req)
                    except Exception as exc:
                        resp = {"ok": False, "error": f"malformed_ros2_frame: {exc}"}
                    self.wfile.write((json.dumps(resp) + "\n").encode("utf-8"))
                    self.wfile.flush()

        self._server = _ThreadedTCPServer((host, port), Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True, name="gpai-ros2-bridge")
        self._thread.start()

    def _handle_message(self, req: dict[str, Any]) -> dict[str, Any]:
        topic = str(req.get("topic", ""))
        now_ns = int(req.get("now_ns", time.time_ns()))
        with self._lock:
            if topic == "/joint_states":
                pos = req.get("position", [])
                vel = req.get("velocity", [])
                if not isinstance(pos, list) or not all(
                    isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(float(x)) for x in pos
                ):
                    return {"ok": False, "reason": "non_finite_joint_state"}
                ts_ns = int(req.get("stamp_ns", now_ns))
                self._last_joint_state = {"position": pos, "velocity": vel, "stamp_ns": ts_ns}
                self._last_joint_ts_ns = ts_ns
                self._topic_counts["/joint_states"] += 1
                return {"ok": True, "topic": "/joint_states", "stamp_ns": ts_ns}

            if topic == "/gpai/estop":
                latch = bool(req.get("data", True))
                self._estop_latched = latch
                self._topic_counts["/gpai/estop"] += 1
                return {"ok": True, "topic": "/gpai/estop", "estop_latched": self._estop_latched}

            if topic == "/cmd_vel":
                self._topic_counts["/cmd_vel"] += 1
                lin_x = req.get("linear_x", 0.0)
                ang_z = req.get("angular_z", 0.0)
                if (
                    not isinstance(lin_x, (int, float))
                    or isinstance(lin_x, bool)
                    or not math.isfinite(float(lin_x))
                    or not isinstance(ang_z, (int, float))
                    or isinstance(ang_z, bool)
                    or not math.isfinite(float(ang_z))
                ):
                    self._interventions += 1
                    return {
                        "ok": True,
                        "accepted": False,
                        "safe_linear_x": 0.0,
                        "safe_angular_z": 0.0,
                        "intervened": True,
                        "reason": "non_finite_twist_fail_closed",
                        "joint_state_age_ms": 0.0,
                    }

                if self._estop_latched:
                    self._interventions += 1
                    return {
                        "ok": True,
                        "accepted": False,
                        "safe_linear_x": 0.0,
                        "safe_angular_z": 0.0,
                        "intervened": True,
                        "reason": "estop_latched_zero_twist",
                        "joint_state_age_ms": 0.0,
                    }

                if self._last_joint_state is None:
                    self._interventions += 1
                    self._stale_blocks += 1
                    return {
                        "ok": True,
                        "accepted": False,
                        "safe_linear_x": 0.0,
                        "safe_angular_z": 0.0,
                        "intervened": True,
                        "reason": "missing_joint_state_fail_closed",
                        "joint_state_age_ms": float("inf"),
                    }

                age_ms = max(0.0, (now_ns - self._last_joint_ts_ns) / 1_000_000.0)
                if age_ms > self.config.max_joint_state_age_ms:
                    self._interventions += 1
                    self._stale_blocks += 1
                    return {
                        "ok": True,
                        "accepted": False,
                        "safe_linear_x": 0.0,
                        "safe_angular_z": 0.0,
                        "intervened": True,
                        "reason": "stale_joint_state_fail_closed",
                        "joint_state_age_ms": round(age_ms, 3),
                    }

                safe_lin = max(-self.config.max_linear_vel_m_s, min(self.config.max_linear_vel_m_s, float(lin_x)))
                safe_ang = max(-self.config.max_angular_vel_rad_s, min(self.config.max_angular_vel_rad_s, float(ang_z)))
                intervened = (safe_lin != float(lin_x)) or (safe_ang != float(ang_z))
                if intervened:
                    self._interventions += 1
                return {
                    "ok": True,
                    "accepted": True,
                    "safe_linear_x": round(safe_lin, 6),
                    "safe_angular_z": round(safe_ang, 6),
                    "intervened": intervened,
                    "reason": "clamped_to_safety_envelope" if intervened else "accepted",
                    "joint_state_age_ms": round(age_ms, 3),
                }

            if topic == "/gpai/status":
                return {
                    "ok": True,
                    "rclpy_available": self.rclpy_available,
                    "estop_latched": self._estop_latched,
                    "topic_counts": dict(self._topic_counts),
                    "interventions": self._interventions,
                    "stale_blocks": self._stale_blocks,
                }

            return {"ok": False, "reason": f"unknown_topic:{topic}"}

    def export_rosbag2_metadata(self) -> dict[str, Any]:
        """Export rosbag2 metadata validated against `validate_rosbag2_metadata`."""
        with self._lock:
            now_ns = max(self._start_ts_ns + 1_000_000, time.time_ns())
            duration_ns = now_ns - self._start_ts_ns
            topics = [
                {
                    "topic_metadata": {
                        "name": "/joint_states",
                        "type": "sensor_msgs/msg/JointState",
                        "serialization_format": "cdr",
                    },
                    "message_count": self._topic_counts["/joint_states"],
                },
                {
                    "topic_metadata": {
                        "name": "/cmd_vel",
                        "type": "geometry_msgs/msg/Twist",
                        "serialization_format": "cdr",
                    },
                    "message_count": self._topic_counts["/cmd_vel"],
                },
                {
                    "topic_metadata": {
                        "name": "/gpai/estop",
                        "type": "std_msgs/msg/Bool",
                        "serialization_format": "cdr",
                    },
                    "message_count": self._topic_counts["/gpai/estop"],
                },
            ]
            total_msgs = sum(self._topic_counts.values())
            meta = {
                "rosbag2_bagfile_information": {
                    "version": 8,
                    "storage_identifier": "mcap",
                    "duration": {"nanoseconds": duration_ns},
                    "starting_time": {"nanoseconds_since_epoch": self._start_ts_ns},
                    "message_count": total_msgs,
                    "topics_with_message_count": topics,
                }
            }
        validate_rosbag2_metadata(meta)
        return meta

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


class ROS2BridgeClient:
    """TCP/NDJSON client speaking ROS 2 topic frames to `ROS2BridgeServer`."""

    def __init__(self, *, host: str = "127.0.0.1", port: int, timeout_s: float = 2.0) -> None:
        self.host = host
        self.port = port
        self.timeout_s = timeout_s

    def _request(self, payload: dict[str, Any]) -> dict[str, Any]:
        with socket.create_connection((self.host, self.port), timeout=self.timeout_s) as sock:
            sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            data = b""
            while not data.endswith(b"\n"):
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
        return json.loads(data.decode("utf-8"))

    def publish_joint_state(
        self,
        *,
        position: list[float],
        velocity: list[float],
        stamp_ns: int | None = None,
    ) -> dict[str, Any]:
        msg: dict[str, Any] = {"topic": "/joint_states", "position": position, "velocity": velocity}
        if stamp_ns is not None:
            msg["stamp_ns"] = stamp_ns
        return self._request(msg)

    def send_cmd_vel(
        self,
        *,
        linear_x: float,
        angular_z: float,
        now_ns: int | None = None,
    ) -> ROS2CmdVerdict:
        msg: dict[str, Any] = {"topic": "/cmd_vel", "linear_x": linear_x, "angular_z": angular_z}
        if now_ns is not None:
            msg["now_ns"] = now_ns
        resp = self._request(msg)
        return ROS2CmdVerdict(
            accepted=bool(resp.get("accepted", False)),
            safe_linear_x=float(resp.get("safe_linear_x", 0.0)),
            safe_angular_z=float(resp.get("safe_angular_z", 0.0)),
            intervened=bool(resp.get("intervened", True)),
            reason=str(resp.get("reason", "unknown")),
            joint_state_age_ms=float(resp.get("joint_state_age_ms", 0.0)),
        )

    def set_estop(self, latched: bool) -> dict[str, Any]:
        return self._request({"topic": "/gpai/estop", "data": bool(latched)})

    def status(self) -> dict[str, Any]:
        return self._request({"topic": "/gpai/status"})
