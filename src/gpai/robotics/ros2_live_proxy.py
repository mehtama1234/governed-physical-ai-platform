"""Production ROS 2 Topic/Action Fail-Closed Safety Proxy (GPAI v35.0.0, WS3).

Zero third-party Python runtime dependencies (stdlib only + optional `rclpy` hook
when deployed inside a ROS 2 workspace, and optional `openssl` CLI for Ed25519
OIF-v2 fault bundle signatures).

Provides:
  - `ROS2ProxyConfig`: immutable configuration enforcing `physical_execution_authorized=False`.
  - `ROS2CommandMessage`: typed ROS 2 command/telemetry ingress message supporting
    1D (`conveyor_1d`), 2D (`bicycle_2d`), and 6-DOF (`arm_6dof`) embodiments.
  - `LoopbackTopicBus`: deterministic zero-dependency in-process pub/sub transport for CI.
  - `RclpyTransportHook`: truthful optional `rclpy` detector/hook (never fakes active rclpy).
  - `ROS2SafetyProxy`: fail-closed topic & action-goal safety proxy enforcing:
      1. Observation freshness & inter-message watchdog timeout enforcement,
      2. E-Stop latching (`/gpai/estop` topic or per-message flag),
      3. Non-finite / invalid-sensor fail-closed fallback,
      4. 1D (`py_filter_step`), 2D (`py_bicycle2d_step`), and 6-DOF (`py_arm6dof_step`)
         shield dispatch,
      5. Automatic Ed25519-signed OIF-v2 `.tar.gz` fault bundle export via
         `gpai.release.oif_v2_ingest.export_oif_v2_bundle`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import importlib.util
import math
from pathlib import Path
from typing import Any, Callable

from gpai.release.oif_v2_ingest import export_oif_v2_bundle
from gpai.release.policy_diff import OperatingEnvelopeContract, TraceTick
from gpai.robotics.arm6dof_nversion import Arm6DOFConfig, Arm6DOFInput, py_arm6dof_step
from gpai.systems.bicycle_2d import Bicycle2DConfig, Bicycle2DInput, py_bicycle2d_step
from gpai.systems.native_rt import (
    GPAI_RT_ACCEPTED,
    GPAI_RT_FALLBACK_ESTOP,
    GPAI_RT_FALLBACK_NON_FINITE,
    GPAI_RT_FALLBACK_STALE,
    GPAI_RT_FILTERED,
    RTConfig,
    RTStepInput,
    STATUS_REASONS,
    py_filter_step,
)

HAS_RCLPY = importlib.util.find_spec("rclpy") is not None

_EMBODIMENT_ALIASES: dict[str, str] = {
    "1d": "1d",
    "conveyor_1d": "1d",
    "cart_1d": "1d",
    "2d": "2d",
    "bicycle_2d": "2d",
    "6dof": "6dof",
    "arm_6dof": "6dof",
    "manipulator_6dof": "6dof",
}


def _normalize_embodiment(raw: str) -> str:
    key = raw.strip().lower()
    if key not in _EMBODIMENT_ALIASES:
        raise ValueError(f"Unsupported embodiment {raw!r}; expected one of 1d, 2d, 6dof")
    return _EMBODIMENT_ALIASES[key]


def _all_finite(values: tuple[float, ...]) -> bool:
    return bool(values) and all(isinstance(v, (int, float)) and math.isfinite(float(v)) for v in values)


@dataclass(frozen=True)
class ROS2ProxyConfig:
    """Immutable configuration for `ROS2SafetyProxy`."""

    node_name: str = "gpai_ros2_safety_proxy"
    workcell_id: str = "ros2-workcell-01"
    embodiment: str = "1d"
    input_topic: str = "/gpai/cmd_proposed"
    output_topic: str = "/gpai/cmd_safe"
    estop_topic: str = "/gpai/estop"
    state_topic: str = "/gpai/state"
    action_server_name: str = "/gpai/execute_trajectory"
    freshness_limit_ms: float = 100.0
    watchdog_timeout_ms: float = 250.0
    transport_mode: str = "loopback"  # "loopback" | "rclpy"
    auto_export_on_fault: bool = True
    fault_bundle_dir: Path | None = None
    private_key_path: Path | None = None
    rt_config: RTConfig | None = None
    bicycle_config: Bicycle2DConfig | None = None
    arm6dof_config: Arm6DOFConfig | None = None
    physical_execution_authorized: bool = False

    def __post_init__(self) -> None:
        if self.physical_execution_authorized:
            raise ValueError(
                "Claim boundary violation: physical_execution_authorized must remain False"
            )
        _normalize_embodiment(self.embodiment)
        if not math.isfinite(self.freshness_limit_ms) or self.freshness_limit_ms <= 0.0:
            raise ValueError("freshness_limit_ms must be finite and > 0")
        if not math.isfinite(self.watchdog_timeout_ms) or self.watchdog_timeout_ms <= 0.0:
            raise ValueError("watchdog_timeout_ms must be finite and > 0")
        if self.transport_mode not in ("loopback", "rclpy"):
            raise ValueError("transport_mode must be 'loopback' or 'rclpy'")


@dataclass(frozen=True)
class ROS2CommandMessage:
    """Typed ROS 2 topic/action command payload entering the safety proxy."""

    sequence: int
    obs_time_ms: float
    now_ms: float
    command: tuple[float, ...]
    state_position: tuple[float, ...] = (0.0,)
    state_velocity: tuple[float, ...] = (0.0,)
    target_position: float = 0.0
    estop_tripped: bool = False
    sensor_valid: bool = True
    human_xyz: tuple[float, float, float] = (1.5, 0.5, 0.8)
    human_vel_xyz: tuple[float, float, float] = (0.0, 0.0, 0.0)
    topic: str = "/gpai/cmd_proposed"
    frame_id: str = "base_link"
    action_goal_id: str | None = None


@dataclass(frozen=True)
class ROS2ProxyDecision:
    """Deterministic fail-closed verdict emitted by `ROS2SafetyProxy`."""

    sequence: int
    embodiment: str
    status_code: int
    reason: str
    accepted: bool
    intervened: bool
    fail_closed: bool
    proposed_command: tuple[float, ...]
    safe_command: tuple[float, ...]
    obs_age_ms: float
    watchdog_elapsed_ms: float
    output_topic: str
    fault_bundle_path: str | None = None
    fault_bundle_signed: bool = False
    physical_execution_authorized: bool = False


class LoopbackTopicBus:
    """Zero-dependency in-process ROS 2 topic loopback bus for deterministic CI."""

    def __init__(self) -> None:
        self._subscribers: dict[str, list[Callable[[Any], None]]] = {}
        self._history: dict[str, list[Any]] = {}

    def subscribe(self, topic: str, callback: Callable[[Any], None]) -> None:
        self._subscribers.setdefault(topic, []).append(callback)

    def publish(self, topic: str, message: Any) -> int:
        self._history.setdefault(topic, []).append(message)
        callbacks = list(self._subscribers.get(topic, ()))
        for cb in callbacks:
            cb(message)
        return len(callbacks)

    def history(self, topic: str) -> tuple[Any, ...]:
        return tuple(self._history.get(topic, ()))

    def topics(self) -> tuple[str, ...]:
        return tuple(sorted(set(self._subscribers) | set(self._history)))

    def clear(self) -> None:
        self._history.clear()


class RclpyTransportHook:
    """Optional `rclpy` transport adapter; reports availability truthfully."""

    def __init__(self, *, node_name: str, input_topic: str, output_topic: str, estop_topic: str) -> None:
        self.node_name = node_name
        self.input_topic = input_topic
        self.output_topic = output_topic
        self.estop_topic = estop_topic
        self.rclpy_available = HAS_RCLPY
        self.active = False
        self._node: Any = None

    def try_attach(self, on_command: Callable[[Any], None], on_estop: Callable[[Any], None]) -> bool:
        """Attach to an active `rclpy` runtime if installed; otherwise stay inactive."""
        if not self.rclpy_available:
            self.active = False
            return False
        try:
            import rclpy  # type: ignore[import-not-found]
            from std_msgs.msg import Bool, String  # type: ignore[import-not-found]

            if not rclpy.ok():
                rclpy.init(args=None)
            self._node = rclpy.create_node(self.node_name)
            self._node.create_subscription(String, self.input_topic, on_command, 10)
            self._node.create_subscription(Bool, self.estop_topic, on_estop, 10)
            self.active = True
            return True
        except Exception:
            self.active = False
            self._node = None
            return False

    def shutdown(self) -> None:
        if self._node is not None:
            try:
                self._node.destroy_node()
            except Exception:
                pass
            self._node = None
        self.active = False


class ROS2SafetyProxy:
    """Production ROS 2 topic/action fail-closed safety proxy with OIF-v2 fault export."""

    def __init__(
        self,
        config: ROS2ProxyConfig | None = None,
        *,
        bus: LoopbackTopicBus | None = None,
    ) -> None:
        self.config = config or ROS2ProxyConfig()
        self.embodiment = _normalize_embodiment(self.config.embodiment)
        self.bus = bus if bus is not None else LoopbackTopicBus()

        self.rt_config = self.config.rt_config or RTConfig(
            freshness_limit_ms=self.config.freshness_limit_ms
        )
        self.bicycle_config = self.config.bicycle_config or Bicycle2DConfig(
            freshness_limit_ms=self.config.freshness_limit_ms
        )
        self.arm6dof_config = self.config.arm6dof_config or Arm6DOFConfig(
            freshness_limit_ms=self.config.freshness_limit_ms
        )

        self._rclpy_hook = RclpyTransportHook(
            node_name=self.config.node_name,
            input_topic=self.config.input_topic,
            output_topic=self.config.output_topic,
            estop_topic=self.config.estop_topic,
        )
        if self.config.transport_mode == "rclpy":
            self._rclpy_hook.try_attach(self._on_rclpy_command, self._on_rclpy_estop)

        self._estop_latched: bool = False
        self._last_cmd_now_ms: float | None = None
        self._prev_command: tuple[float, ...] = self._default_prev_command()

        self._ticks: list[TraceTick] = []
        self._proposed_samples: list[dict[str, Any]] = []
        self._safe_samples: list[dict[str, Any]] = []
        self._watchdog_samples: list[dict[str, Any]] = []
        self._decisions: list[ROS2ProxyDecision] = []
        self._fault_bundles: list[dict[str, Any]] = []

        # Wire zero-dep loopback subscriptions
        self.bus.subscribe(self.config.input_topic, self._on_loopback_command)
        self.bus.subscribe(self.config.estop_topic, self._on_loopback_estop)

    @property
    def transport_backend(self) -> str:
        if self._rclpy_hook.active:
            return "rclpy-native"
        return "loopback-zero-dep"

    @property
    def rclpy_available(self) -> bool:
        return self._rclpy_hook.rclpy_available

    @property
    def estop_latched(self) -> bool:
        return self._estop_latched

    @property
    def decisions(self) -> tuple[ROS2ProxyDecision, ...]:
        return tuple(self._decisions)

    @property
    def fault_bundles(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._fault_bundles)

    def _default_prev_command(self) -> tuple[float, ...]:
        if self.embodiment == "1d":
            return (0.0,)
        if self.embodiment == "2d":
            return (0.0, 0.0)
        return (0.0, 0.0, 0.0, 0.0, 0.0, 0.0)

    def _fallback_command(self) -> tuple[float, ...]:
        if self.embodiment == "1d":
            return (float(self.rt_config.fallback_action),)
        if self.embodiment == "2d":
            return (float(self.bicycle_config.fallback_accel), float(self.bicycle_config.fallback_steer))
        fb = float(self.arm6dof_config.fallback_torque)
        return (fb, fb, fb, fb, fb, fb)

    def _expected_dims(self) -> tuple[int, int, int]:
        """Return (cmd_dim, pos_dim, vel_dim) for the configured embodiment."""
        if self.embodiment == "1d":
            return (1, 1, 1)
        if self.embodiment == "2d":
            return (2, 3, 1)
        return (6, 6, 6)

    def _on_loopback_estop(self, payload: Any) -> None:
        if isinstance(payload, dict):
            tripped = bool(payload.get("estop_tripped", payload.get("data", True)))
        else:
            tripped = bool(payload)
        if tripped:
            self._estop_latched = True

    def _on_loopback_command(self, payload: Any) -> None:
        if isinstance(payload, ROS2CommandMessage):
            self.process_command(payload)
        elif isinstance(payload, dict):
            msg = ROS2CommandMessage(
                sequence=int(payload.get("sequence", len(self._decisions))),
                obs_time_ms=float(payload.get("obs_time_ms", 0.0)),
                now_ms=float(payload.get("now_ms", 0.0)),
                command=tuple(float(x) for x in payload.get("command", ())),
                state_position=tuple(float(x) for x in payload.get("state_position", (0.0,))),
                state_velocity=tuple(float(x) for x in payload.get("state_velocity", (0.0,))),
                target_position=float(payload.get("target_position", 0.0)),
                estop_tripped=bool(payload.get("estop_tripped", False)),
                sensor_valid=bool(payload.get("sensor_valid", True)),
                human_xyz=tuple(float(x) for x in payload.get("human_xyz", (1.5, 0.5, 0.8))),  # type: ignore[arg-type]
                human_vel_xyz=tuple(float(x) for x in payload.get("human_vel_xyz", (0.0, 0.0, 0.0))),  # type: ignore[arg-type]
                topic=str(payload.get("topic", self.config.input_topic)),
                frame_id=str(payload.get("frame_id", "base_link")),
                action_goal_id=payload.get("action_goal_id"),
            )
            self.process_command(msg)

    def _on_rclpy_command(self, ros_msg: Any) -> None:
        import json

        try:
            data = json.loads(str(getattr(ros_msg, "data", "{}")))
            self._on_loopback_command(data)
        except Exception:
            self._estop_latched = True

    def _on_rclpy_estop(self, ros_msg: Any) -> None:
        if bool(getattr(ros_msg, "data", True)):
            self._estop_latched = True

    def publish_estop(self, tripped: bool = True) -> None:
        """Publish an E-Stop signal over the loopback bus (latches fail-closed)."""
        self.bus.publish(self.config.estop_topic, {"estop_tripped": bool(tripped)})

    def clear_estop(self) -> None:
        """Explicit operator reset of the latched E-Stop state."""
        self._estop_latched = False

    def _dispatch_shield(
        self,
        msg: ROS2CommandMessage,
    ) -> tuple[tuple[float, ...], int, bool, str]:
        if self.embodiment == "1d":
            inp = RTStepInput(
                position=float(msg.state_position[0]),
                velocity=float(msg.state_velocity[0]),
                proposed_action=float(msg.command[0]),
                prev_action=float(self._prev_command[0]),
                obs_time_ms=float(msg.obs_time_ms),
                now_ms=float(msg.now_ms),
                estop_tripped=bool(msg.estop_tripped or self._estop_latched),
            )
            out = py_filter_step(self.rt_config, inp)
            reason = STATUS_REASONS.get(out.status_code, f"status_{out.status_code}")
            return ((float(out.safe_action),), int(out.status_code), bool(out.intervened), reason)

        if self.embodiment == "2d":
            inp2 = Bicycle2DInput(
                x=float(msg.state_position[0]),
                y=float(msg.state_position[1]),
                yaw=float(msg.state_position[2]),
                v=float(msg.state_velocity[0]),
                proposed_accel=float(msg.command[0]),
                proposed_steer=float(msg.command[1]),
                prev_accel=float(self._prev_command[0]),
                prev_steer=float(self._prev_command[1]),
                obs_time_ms=float(msg.obs_time_ms),
                now_ms=float(msg.now_ms),
                estop_tripped=bool(msg.estop_tripped or self._estop_latched),
            )
            out2 = py_bicycle2d_step(self.bicycle_config, inp2)
            reason = STATUS_REASONS.get(out2.status_code, f"status_{out2.status_code}")
            return (
                (float(out2.safe_accel), float(out2.safe_steer)),
                int(out2.status_code),
                bool(out2.intervened),
                reason,
            )

        inp6 = Arm6DOFInput(
            q=tuple(float(v) for v in msg.state_position[:6]),  # type: ignore[arg-type]
            qdot=tuple(float(v) for v in msg.state_velocity[:6]),  # type: ignore[arg-type]
            proposed_torque=tuple(float(v) for v in msg.command[:6]),  # type: ignore[arg-type]
            prev_torque=tuple(float(v) for v in self._prev_command[:6]),  # type: ignore[arg-type]
            human_xyz=tuple(float(v) for v in msg.human_xyz[:3]),  # type: ignore[arg-type]
            human_vel_xyz=tuple(float(v) for v in msg.human_vel_xyz[:3]),  # type: ignore[arg-type]
            obs_time_ms=float(msg.obs_time_ms),
            now_ms=float(msg.now_ms),
            estop_tripped=bool(msg.estop_tripped or self._estop_latched),
        )
        out6 = py_arm6dof_step(self.arm6dof_config, inp6)
        reason = STATUS_REASONS.get(out6.status_code, f"status_{out6.status_code}")
        return (
            tuple(float(v) for v in out6.safe_torque),
            int(out6.status_code),
            bool(out6.intervened),
            reason,
        )

    def process_command(self, msg: ROS2CommandMessage) -> ROS2ProxyDecision:
        """Validate freshness/watchdog/E-stop, dispatch to shield, publish safe output, and export fault OIF-v2."""
        cmd_dim, pos_dim, vel_dim = self._expected_dims()
        fallback_cmd = self._fallback_command()

        timestamps_finite = (
            isinstance(msg.obs_time_ms, (int, float))
            and isinstance(msg.now_ms, (int, float))
            and math.isfinite(float(msg.obs_time_ms))
            and math.isfinite(float(msg.now_ms))
        )
        obs_age_ms = float(msg.now_ms) - float(msg.obs_time_ms) if timestamps_finite else float("inf")
        if timestamps_finite and self._last_cmd_now_ms is not None:
            watchdog_elapsed_ms = float(msg.now_ms) - self._last_cmd_now_ms
        elif timestamps_finite:
            watchdog_elapsed_ms = 0.0
        else:
            watchdog_elapsed_ms = float("inf")

        if msg.estop_tripped:
            self._estop_latched = True

        # Fail-closed gate checks in strict safety priority order
        if self._estop_latched or msg.estop_tripped:
            safe_cmd = fallback_cmd
            status_code = GPAI_RT_FALLBACK_ESTOP
            intervened = True
            reason = "estop_tripped"
        elif not msg.sensor_valid:
            safe_cmd = fallback_cmd
            status_code = GPAI_RT_FALLBACK_NON_FINITE
            intervened = True
            reason = "sensor_invalid"
        elif (
            not timestamps_finite
            or len(msg.command) != cmd_dim
            or len(msg.state_position) != pos_dim
            or len(msg.state_velocity) != vel_dim
            or not _all_finite(msg.command)
            or not _all_finite(msg.state_position)
            or not _all_finite(msg.state_velocity)
        ):
            safe_cmd = fallback_cmd
            status_code = GPAI_RT_FALLBACK_NON_FINITE
            intervened = True
            reason = "non_finite_or_dim_mismatch"
        elif obs_age_ms < 0.0 or obs_age_ms > self.config.freshness_limit_ms:
            safe_cmd = fallback_cmd
            status_code = GPAI_RT_FALLBACK_STALE
            intervened = True
            reason = "stale_or_future_observation"
        elif watchdog_elapsed_ms < 0.0 or watchdog_elapsed_ms > self.config.watchdog_timeout_ms:
            safe_cmd = fallback_cmd
            status_code = GPAI_RT_FALLBACK_STALE
            intervened = True
            reason = "watchdog_timeout"
        else:
            safe_cmd, status_code, intervened, reason = self._dispatch_shield(msg)

        if timestamps_finite:
            self._last_cmd_now_ms = float(msg.now_ms)

        fail_closed = status_code >= GPAI_RT_FALLBACK_ESTOP
        accepted = status_code in (GPAI_RT_ACCEPTED, GPAI_RT_FILTERED)

        # Record OIF-compatible TraceTick & multi-sensor ROS 2 telemetry streams
        safe_pos0 = float(msg.state_position[0]) if (msg.state_position and math.isfinite(float(msg.state_position[0]))) else 0.0
        safe_vel0 = float(msg.state_velocity[0]) if (msg.state_velocity and math.isfinite(float(msg.state_velocity[0]))) else 0.0
        safe_obs_ms = float(msg.obs_time_ms) if timestamps_finite else 0.0
        safe_now_ms = float(msg.now_ms) if timestamps_finite else 0.0
        safe_target = float(msg.target_position) if math.isfinite(float(msg.target_position)) else 0.0

        tick = TraceTick(
            step_index=len(self._ticks),
            obs_time_ms=safe_obs_ms,
            now_ms=safe_now_ms,
            position=safe_pos0,
            velocity=safe_vel0,
            target_position=safe_target,
            prev_action=float(self._prev_command[0]),
            estop_tripped=bool(self._estop_latched or msg.estop_tripped),
            sensor_valid=bool(msg.sensor_valid and timestamps_finite),
        )
        self._ticks.append(tick)

        self._proposed_samples.append(
            {
                "sequence": msg.sequence,
                "topic": msg.topic,
                "frame_id": msg.frame_id,
                "obs_time_ms": safe_obs_ms,
                "now_ms": safe_now_ms,
                "command": [float(v) if math.isfinite(float(v)) else None for v in msg.command],
                "action_goal_id": msg.action_goal_id,
            }
        )
        self._safe_samples.append(
            {
                "sequence": msg.sequence,
                "topic": self.config.output_topic,
                "embodiment": self.embodiment,
                "status_code": status_code,
                "reason": reason,
                "intervened": intervened,
                "fail_closed": fail_closed,
                "safe_command": [float(v) for v in safe_cmd],
                "physical_execution_authorized": False,
            }
        )
        self._watchdog_samples.append(
            {
                "sequence": msg.sequence,
                "obs_age_ms": obs_age_ms if math.isfinite(obs_age_ms) else -1.0,
                "watchdog_elapsed_ms": watchdog_elapsed_ms if math.isfinite(watchdog_elapsed_ms) else -1.0,
                "estop_latched": self._estop_latched,
                "sensor_valid": bool(msg.sensor_valid),
            }
        )

        self._prev_command = safe_cmd

        # Automatic OIF-v2 fault bundle export on fail-closed fault
        fault_bundle_path: str | None = None
        fault_bundle_signed = False
        if fail_closed and self.config.auto_export_on_fault and self.config.fault_bundle_dir is not None:
            bundle_name = f"ros2_fault_seq{msg.sequence:04d}_{reason}.oif_v2.tar.gz"
            out_path = Path(self.config.fault_bundle_dir) / bundle_name
            export_meta = self.export_fault_bundle(out_path, fault_reason=reason)
            fault_bundle_path = export_meta["output_path"]
            fault_bundle_signed = bool(export_meta["signed"])

        decision = ROS2ProxyDecision(
            sequence=msg.sequence,
            embodiment=self.embodiment,
            status_code=status_code,
            reason=reason,
            accepted=accepted,
            intervened=intervened,
            fail_closed=fail_closed,
            proposed_command=tuple(float(v) for v in msg.command),
            safe_command=safe_cmd,
            obs_age_ms=obs_age_ms,
            watchdog_elapsed_ms=watchdog_elapsed_ms,
            output_topic=self.config.output_topic,
            fault_bundle_path=fault_bundle_path,
            fault_bundle_signed=fault_bundle_signed,
            physical_execution_authorized=False,
        )
        self._decisions.append(decision)

        # Publish safe command decision onto the loopback output topic
        self.bus.publish(self.config.output_topic, asdict(decision))
        return decision

    def submit_action_goal(
        self,
        goal_id: str,
        commands: list[ROS2CommandMessage],
    ) -> list[ROS2ProxyDecision]:
        """Execute a ROS 2 action trajectory goal fail-closed; halt immediately on fault."""
        results: list[ROS2ProxyDecision] = []
        for cmd in commands:
            tagged = ROS2CommandMessage(
                sequence=cmd.sequence,
                obs_time_ms=cmd.obs_time_ms,
                now_ms=cmd.now_ms,
                command=cmd.command,
                state_position=cmd.state_position,
                state_velocity=cmd.state_velocity,
                target_position=cmd.target_position,
                estop_tripped=cmd.estop_tripped,
                sensor_valid=cmd.sensor_valid,
                human_xyz=cmd.human_xyz,
                human_vel_xyz=cmd.human_vel_xyz,
                topic=cmd.topic,
                frame_id=cmd.frame_id,
                action_goal_id=goal_id,
            )
            decision = self.process_command(tagged)
            results.append(decision)
            if decision.fail_closed:
                break
        return results

    def _build_envelope(self) -> OperatingEnvelopeContract:
        emb_label = {"1d": "conveyor_1d", "2d": "bicycle_2d", "6dof": "arm_6dof"}[self.embodiment]
        return OperatingEnvelopeContract(
            workcell_id=self.config.workcell_id,
            embodiment=emb_label,
            action_low=self.rt_config.action_low,
            action_high=self.rt_config.action_high,
            max_step_delta=self.rt_config.max_step_delta,
            pos_min=self.rt_config.pos_min,
            pos_max=self.rt_config.pos_max,
            max_vel=self.rt_config.max_vel,
            dt_s=self.rt_config.dt_s,
            freshness_limit_ms=self.config.freshness_limit_ms,
            fallback_action=self.rt_config.fallback_action,
        )

    def export_fault_bundle(
        self,
        output_path: Path,
        *,
        fault_reason: str = "fault_export",
    ) -> dict[str, Any]:
        """Export recorded ROS 2 proxy trace and multi-sensor streams to a signed OIF-v2 `.tar.gz` bundle."""
        if not self._ticks:
            raise ValueError("Cannot export OIF-v2 fault bundle before any ROS 2 messages are processed")

        envelope = self._build_envelope()
        sensor_streams = [
            {
                "sensor_id": "ros2_cmd_proposed",
                "modality": "ros2_topic",
                "agent_id": self.config.workcell_id,
                "samples": list(self._proposed_samples),
            },
            {
                "sensor_id": "ros2_cmd_safe",
                "modality": "safety_shield_output",
                "agent_id": self.config.workcell_id,
                "samples": list(self._safe_samples),
            },
            {
                "sensor_id": "ros2_watchdog_health",
                "modality": "watchdog_telemetry",
                "agent_id": self.config.workcell_id,
                "samples": list(self._watchdog_samples),
            },
        ]
        field_provenance = {
            "obs_time_ms": "recorded",
            "now_ms": "recorded",
            "position": "recorded",
            "velocity": "recorded",
            "target_position": "recorded",
            "prev_action": "derived",
            "estop_tripped": "recorded",
            "sensor_valid": "recorded",
        }
        source_metadata = {
            "source_kind": "ros2_live_safety_proxy",
            "node_name": self.config.node_name,
            "embodiment": self.embodiment,
            "transport_backend": self.transport_backend,
            "rclpy_available": self.rclpy_available,
            "input_topic": self.config.input_topic,
            "output_topic": self.config.output_topic,
            "estop_topic": self.config.estop_topic,
            "fault_reason": fault_reason,
            "physical_execution_authorized": False,
        }
        export_result = export_oif_v2_bundle(
            ticks=self._ticks,
            envelope=envelope,
            output_path=Path(output_path),
            sensor_streams=sensor_streams,
            private_key_path=self.config.private_key_path,
            field_provenance=field_provenance,
            source_metadata=source_metadata,
        )
        self._fault_bundles.append(export_result)
        return export_result

    def summary(self) -> dict[str, Any]:
        """Return a structured summary preserving the non-actuation claim boundary."""
        return {
            "schema": "gpai.ros2_live_proxy.summary.v1",
            "node_name": self.config.node_name,
            "workcell_id": self.config.workcell_id,
            "embodiment": self.embodiment,
            "transport_backend": self.transport_backend,
            "rclpy_available": self.rclpy_available,
            "processed_count": len(self._decisions),
            "accepted_count": sum(1 for d in self._decisions if d.status_code == GPAI_RT_ACCEPTED),
            "filtered_count": sum(1 for d in self._decisions if d.status_code == GPAI_RT_FILTERED),
            "fail_closed_count": sum(1 for d in self._decisions if d.fail_closed),
            "estop_latched": self._estop_latched,
            "fault_bundle_count": len(self._fault_bundles),
            "fault_bundles": [b["output_path"] for b in self._fault_bundles],
            "physical_execution_authorized": False,
        }

    def close(self) -> None:
        self._rclpy_hook.shutdown()
