"""ROS 2 Jazzy contract bridge & offline rosbag2 metadata validator.

Provides a zero-dependency pure-Python ROS 2 Jazzy contract layer that works
with or without ``rclpy`` installed:

- ``QoSProfile`` and ``check_qos_compatibility``: enforces fail-closed DDS/ROS 2
  QoS compatibility (rejects ``RELIABLE`` vs ``BEST_EFFORT`` mismatches and
  enforces ``deadline_ms <= control_period_ms``).
- ``ROS2TopicSpec``: validates ROS 2 topic naming, ``pkg/msg/Type`` schemas,
  and topic-level QoS deadline budgets.
- ``ROS2JointStateMsg`` and ``ROS2TwistCmdMsg``: immutable, validated pure-Python
  representations of ``sensor_msgs/msg/JointState`` and
  ``geometry_msgs/msg/Twist`` (with Jazzy audit/header fields for round-trip
  traceability).
- ``InMemoryROS2Transport`` & ``ROS2BridgeContract``: graceful pure-Python
  transport adapter + schema/QoS verifier when ``rclpy`` is absent, converting
  ``ROS2JointStateMsg -> gpai.contracts.Observation`` and
  ``CommandEnvelope -> ROS2TwistCmdMsg``.
- ``validate_rosbag2_metadata``: offline validator for rosbag2 ``metadata.yaml``
  or JSON-like metadata mappings (topic names, message counts, non-negative
  durations, and monotonic timestamps).
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from enum import Enum
import importlib.util
import json
import math
import re
import time
from typing import Any, Mapping, Sequence

from gpai.contracts import (
    CommandAck,
    CommandEnvelope,
    Observation,
    make_envelope,
)

HAS_RCLPY: bool = importlib.util.find_spec("rclpy") is not None

_TOPIC_RE = re.compile(r"^/[A-Za-z_][A-Za-z0-9_]*(?:/[A-Za-z_][A-Za-z0-9_]*)*$")
_MSG_TYPE_RE = re.compile(r"^[a-z][a-z0-9_]*/msg/[A-Z][A-Za-z0-9_]*$")
_NS_PER_SEC = 1_000_000_000
_NS_PER_MS = 1_000_000


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


class ROS2BridgeError(RuntimeError):
    """Base error for ROS 2 Jazzy contract bridge operations."""


class ROS2QoSCompatibilityError(ROS2BridgeError):
    """Raised when a QoS profile violates compatibility or deadline budgets."""

    def __init__(
        self,
        message: str,
        *,
        topic: str = "",
        reasons: tuple[str, ...] = (),
        publisher_qos: QoSProfile | None = None,
        subscriber_qos: QoSProfile | None = None,
    ) -> None:
        super().__init__(message)
        self.topic = topic
        self.reasons = reasons
        self.publisher_qos = publisher_qos
        self.subscriber_qos = subscriber_qos


class ROS2SchemaError(ROS2BridgeError):
    """Raised when a ROS 2 topic spec or message violates schema invariants."""


class Rosbag2ValidationError(ROS2BridgeError):
    """Raised when offline rosbag2 metadata validation fails in strict mode."""

    def __init__(self, message: str, *, errors: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.errors = errors


class QoSReliability(str, Enum):
    """DDS/ROS 2 reliability policy."""

    RELIABLE = "RELIABLE"
    BEST_EFFORT = "BEST_EFFORT"


class QoSDurability(str, Enum):
    """DDS/ROS 2 durability policy."""

    VOLATILE = "VOLATILE"
    TRANSIENT_LOCAL = "TRANSIENT_LOCAL"


class QoSHistory(str, Enum):
    """DDS/ROS 2 history policy."""

    KEEP_LAST = "KEEP_LAST"
    KEEP_ALL = "KEEP_ALL"


class QoSLiveliness(str, Enum):
    """DDS/ROS 2 liveliness policy."""

    AUTOMATIC = "AUTOMATIC"
    MANUAL_BY_TOPIC = "MANUAL_BY_TOPIC"


def _coerce_enum(value: Any, enum_cls: type[Enum], field_name: str) -> Any:
    if isinstance(value, enum_cls):
        return value
    if isinstance(value, str):
        normalized = value.strip().upper()
        for member in enum_cls:
            if member.value == normalized or member.name == normalized:
                return member
    raise ROS2QoSCompatibilityError(
        f"invalid {field_name}: {value!r}",
        reasons=(f"invalid {field_name}: {value!r}",),
    )


@dataclass(frozen=True)
class QoSProfile:
    """Immutable ROS 2 Jazzy QoS profile with strict numeric validation."""

    reliability: QoSReliability = QoSReliability.RELIABLE
    durability: QoSDurability = QoSDurability.VOLATILE
    history: QoSHistory = QoSHistory.KEEP_LAST
    depth: int = 10
    deadline_ms: float = 20.0
    lifespan_ms: float | None = None
    liveliness: QoSLiveliness = QoSLiveliness.AUTOMATIC
    liveliness_lease_duration_ms: float | None = None

    def __post_init__(self) -> None:
        reliability = _coerce_enum(self.reliability, QoSReliability, "reliability")
        durability = _coerce_enum(self.durability, QoSDurability, "durability")
        history = _coerce_enum(self.history, QoSHistory, "history")
        liveliness = _coerce_enum(self.liveliness, QoSLiveliness, "liveliness")
        object.__setattr__(self, "reliability", reliability)
        object.__setattr__(self, "durability", durability)
        object.__setattr__(self, "history", history)
        object.__setattr__(self, "liveliness", liveliness)

        if not _is_int(self.depth) or self.depth < 0:
            raise ROS2QoSCompatibilityError(
                f"QoS depth must be a non-negative integer, got {self.depth!r}",
                reasons=("invalid QoS depth",),
            )
        if history is QoSHistory.KEEP_LAST and self.depth < 1:
            raise ROS2QoSCompatibilityError(
                "QoS KEEP_LAST requires depth >= 1",
                reasons=("KEEP_LAST requires depth >= 1",),
            )
        if not _is_finite_number(self.deadline_ms) or float(self.deadline_ms) <= 0.0:
            raise ROS2QoSCompatibilityError(
                f"QoS deadline_ms must be finite and > 0, got {self.deadline_ms!r}",
                reasons=("deadline_ms must be finite and > 0",),
            )
        object.__setattr__(self, "deadline_ms", float(self.deadline_ms))

        if self.lifespan_ms is not None:
            if not _is_finite_number(self.lifespan_ms) or float(self.lifespan_ms) <= 0.0:
                raise ROS2QoSCompatibilityError(
                    f"QoS lifespan_ms must be finite and > 0, got {self.lifespan_ms!r}",
                    reasons=("lifespan_ms must be finite and > 0",),
                )
            object.__setattr__(self, "lifespan_ms", float(self.lifespan_ms))

        if self.liveliness_lease_duration_ms is not None:
            if (
                not _is_finite_number(self.liveliness_lease_duration_ms)
                or float(self.liveliness_lease_duration_ms) <= 0.0
            ):
                raise ROS2QoSCompatibilityError(
                    "QoS liveliness_lease_duration_ms must be finite and > 0",
                    reasons=("liveliness_lease_duration_ms must be finite and > 0",),
                )
            object.__setattr__(
                self,
                "liveliness_lease_duration_ms",
                float(self.liveliness_lease_duration_ms),
            )

    def to_rclpy_kwargs(self) -> dict[str, Any]:
        """Serialize QoS settings to rclpy-compatible dict without importing rclpy."""
        return {
            "reliability": self.reliability.value,
            "durability": self.durability.value,
            "history": self.history.value,
            "depth": self.depth,
            "deadline_ns": int(round(self.deadline_ms * _NS_PER_MS)),
            "lifespan_ns": (
                int(round(self.lifespan_ms * _NS_PER_MS))
                if self.lifespan_ms is not None
                else None
            ),
            "liveliness": self.liveliness.value,
            "liveliness_lease_duration_ns": (
                int(round(self.liveliness_lease_duration_ms * _NS_PER_MS))
                if self.liveliness_lease_duration_ms is not None
                else None
            ),
        }

    def is_compatible_with(
        self,
        subscriber: QoSProfile,
        *,
        control_period_ms: float | None = None,
        strict_reliability_match: bool = True,
    ) -> tuple[bool, tuple[str, ...]]:
        """Check whether ``self`` (publisher) is compatible with ``subscriber``."""
        return check_qos_compatibility(
            self,
            subscriber,
            control_period_ms=control_period_ms,
            strict_reliability_match=strict_reliability_match,
        )


def check_qos_compatibility(
    publisher_qos: QoSProfile,
    subscriber_qos: QoSProfile,
    *,
    control_period_ms: float | None = None,
    strict_reliability_match: bool = True,
) -> tuple[bool, tuple[str, ...]]:
    """Verify ROS 2 Jazzy QoS compatibility and control-period deadline budgets.

    Fail-closed rules enforced:
    1. Reliability: when ``strict_reliability_match=True`` (default), any
       ``RELIABLE`` vs ``BEST_EFFORT`` mismatch in either direction is rejected.
       Even when ``strict_reliability_match=False``, a ``BEST_EFFORT`` publisher
       cannot satisfy a ``RELIABLE`` subscriber (standard DDS RxO).
    2. Durability: a ``VOLATILE`` publisher cannot satisfy a ``TRANSIENT_LOCAL``
       subscriber.
    3. Liveliness: an ``AUTOMATIC`` publisher cannot satisfy a
       ``MANUAL_BY_TOPIC`` subscriber.
    4. Deadline RxO: ``publisher_qos.deadline_ms <= subscriber_qos.deadline_ms``.
    5. Control period budget: when ``control_period_ms`` is supplied, both
       publisher and subscriber deadlines must satisfy
       ``deadline_ms <= control_period_ms``.
    """
    reasons: list[str] = []

    if strict_reliability_match:
        if publisher_qos.reliability is not subscriber_qos.reliability:
            reasons.append(
                f"reliability mismatch: publisher={publisher_qos.reliability.value} "
                f"vs subscriber={subscriber_qos.reliability.value}"
            )
    elif (
        publisher_qos.reliability is QoSReliability.BEST_EFFORT
        and subscriber_qos.reliability is QoSReliability.RELIABLE
    ):
        reasons.append(
            "reliability RxO mismatch: BEST_EFFORT publisher cannot satisfy "
            "RELIABLE subscriber"
        )

    if (
        publisher_qos.durability is QoSDurability.VOLATILE
        and subscriber_qos.durability is QoSDurability.TRANSIENT_LOCAL
    ):
        reasons.append(
            "durability RxO mismatch: VOLATILE publisher cannot satisfy "
            "TRANSIENT_LOCAL subscriber"
        )

    if (
        publisher_qos.liveliness is QoSLiveliness.AUTOMATIC
        and subscriber_qos.liveliness is QoSLiveliness.MANUAL_BY_TOPIC
    ):
        reasons.append(
            "liveliness RxO mismatch: AUTOMATIC publisher cannot satisfy "
            "MANUAL_BY_TOPIC subscriber"
        )

    if publisher_qos.deadline_ms > subscriber_qos.deadline_ms:
        reasons.append(
            f"deadline RxO mismatch: publisher deadline {publisher_qos.deadline_ms}ms "
            f"exceeds subscriber deadline {subscriber_qos.deadline_ms}ms"
        )

    if control_period_ms is not None:
        if not _is_finite_number(control_period_ms) or float(control_period_ms) <= 0.0:
            reasons.append(
                f"control_period_ms must be finite and > 0, got {control_period_ms!r}"
            )
        else:
            period = float(control_period_ms)
            if publisher_qos.deadline_ms > period:
                reasons.append(
                    f"publisher deadline {publisher_qos.deadline_ms}ms exceeds "
                    f"control period {period}ms"
                )
            if subscriber_qos.deadline_ms > period:
                reasons.append(
                    f"subscriber deadline {subscriber_qos.deadline_ms}ms exceeds "
                    f"control period {period}ms"
                )

    return (len(reasons) == 0, tuple(reasons))


def _validate_topic_name(name: str) -> None:
    if not isinstance(name, str) or not _TOPIC_RE.match(name):
        raise ROS2SchemaError(
            f"invalid ROS 2 topic name {name!r}; expected absolute '/namespace/topic'"
        )


def _validate_msg_type(msg_type: str) -> None:
    if not isinstance(msg_type, str) or not _MSG_TYPE_RE.match(msg_type):
        raise ROS2SchemaError(
            f"invalid ROS 2 message type {msg_type!r}; expected '<pkg>/msg/<Type>'"
        )


@dataclass(frozen=True)
class ROS2TopicSpec:
    """Contract specification for a ROS 2 Jazzy topic endpoint."""

    name: str
    msg_type: str
    qos: QoSProfile
    direction: str = "bidirectional"
    control_period_ms: float | None = None

    def __post_init__(self) -> None:
        _validate_topic_name(self.name)
        _validate_msg_type(self.msg_type)
        if not isinstance(self.qos, QoSProfile):
            raise ROS2SchemaError("ROS2TopicSpec.qos must be a QoSProfile instance")
        if self.direction not in ("publish", "subscribe", "bidirectional"):
            raise ROS2SchemaError(
                f"invalid direction {self.direction!r}; "
                "expected 'publish', 'subscribe', or 'bidirectional'"
            )
        if self.control_period_ms is not None:
            if (
                not _is_finite_number(self.control_period_ms)
                or float(self.control_period_ms) <= 0.0
            ):
                raise ROS2QoSCompatibilityError(
                    f"control_period_ms must be finite and > 0, got {self.control_period_ms!r}",
                    topic=self.name,
                    reasons=("control_period_ms must be finite and > 0",),
                )
            period = float(self.control_period_ms)
            object.__setattr__(self, "control_period_ms", period)
            if self.qos.deadline_ms > period:
                reason = (
                    f"topic {self.name} deadline {self.qos.deadline_ms}ms exceeds "
                    f"control period {period}ms"
                )
                raise ROS2QoSCompatibilityError(
                    reason,
                    topic=self.name,
                    reasons=(reason,),
                    publisher_qos=self.qos,
                )


@dataclass(frozen=True)
class ROS2JointStateMsg:
    """Immutable pure-Python contract for ``sensor_msgs/msg/JointState``."""

    stamp_sec: int
    stamp_nanosec: int
    frame_id: str
    name: tuple[str, ...]
    position: tuple[float, ...]
    velocity: tuple[float, ...] = ()
    effort: tuple[float, ...] = ()

    def __post_init__(self) -> None:
        if not _is_int(self.stamp_sec) or self.stamp_sec < 0:
            raise ROS2SchemaError(
                f"stamp_sec must be a non-negative integer, got {self.stamp_sec!r}"
            )
        if (
            not _is_int(self.stamp_nanosec)
            or self.stamp_nanosec < 0
            or self.stamp_nanosec >= _NS_PER_SEC
        ):
            raise ROS2SchemaError(
                f"stamp_nanosec must be in [0, {_NS_PER_SEC}), got {self.stamp_nanosec!r}"
            )
        if not isinstance(self.frame_id, str):
            raise ROS2SchemaError("frame_id must be a string")

        names = tuple(self.name)
        if not names or not all(isinstance(n, str) and n.strip() for n in names):
            raise ROS2SchemaError("JointState.name must be a non-empty tuple of joint names")
        if len(set(names)) != len(names):
            raise ROS2SchemaError("JointState.name contains duplicate joint names")

        positions = tuple(self.position)
        if len(positions) != len(names) or not all(
            _is_finite_number(v) for v in positions
        ):
            raise ROS2SchemaError(
                "JointState.position must contain finite numbers matching len(name)"
            )

        velocities = tuple(self.velocity)
        if velocities and (
            len(velocities) != len(names)
            or not all(_is_finite_number(v) for v in velocities)
        ):
            raise ROS2SchemaError(
                "JointState.velocity must be empty or finite numbers matching len(name)"
            )

        efforts = tuple(self.effort)
        if efforts and (
            len(efforts) != len(names)
            or not all(_is_finite_number(v) for v in efforts)
        ):
            raise ROS2SchemaError(
                "JointState.effort must be empty or finite numbers matching len(name)"
            )

        object.__setattr__(self, "name", names)
        object.__setattr__(self, "position", tuple(float(v) for v in positions))
        object.__setattr__(self, "velocity", tuple(float(v) for v in velocities))
        object.__setattr__(self, "effort", tuple(float(v) for v in efforts))

    @property
    def timestamp_ns(self) -> int:
        return self.stamp_sec * _NS_PER_SEC + self.stamp_nanosec

    @property
    def timestamp_ms(self) -> float:
        return self.timestamp_ns / float(_NS_PER_MS)

    @classmethod
    def from_timestamp_ms(
        cls,
        *,
        timestamp_ms: float,
        frame_id: str,
        name: Sequence[str],
        position: Sequence[float],
        velocity: Sequence[float] = (),
        effort: Sequence[float] = (),
    ) -> ROS2JointStateMsg:
        if not _is_finite_number(timestamp_ms) or float(timestamp_ms) < 0.0:
            raise ROS2SchemaError("timestamp_ms must be finite and >= 0")
        total_ns = int(round(float(timestamp_ms) * _NS_PER_MS))
        sec, nsec = divmod(total_ns, _NS_PER_SEC)
        return cls(
            stamp_sec=sec,
            stamp_nanosec=nsec,
            frame_id=frame_id,
            name=tuple(name),
            position=tuple(float(v) for v in position),
            velocity=tuple(float(v) for v in velocity),
            effort=tuple(float(v) for v in effort),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "header": {
                "stamp": {"sec": self.stamp_sec, "nanosec": self.stamp_nanosec},
                "frame_id": self.frame_id,
            },
            "name": list(self.name),
            "position": list(self.position),
            "velocity": list(self.velocity),
            "effort": list(self.effort),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ROS2JointStateMsg:
        if not isinstance(data, Mapping):
            raise ROS2SchemaError("JointState payload must be a mapping")
        header = data.get("header", {})
        if not isinstance(header, Mapping):
            raise ROS2SchemaError("JointState.header must be a mapping")
        stamp = header.get("stamp", {})
        if not isinstance(stamp, Mapping):
            raise ROS2SchemaError("JointState.header.stamp must be a mapping")
        return cls(
            stamp_sec=stamp.get("sec", 0),
            stamp_nanosec=stamp.get("nanosec", 0),
            frame_id=str(header.get("frame_id", "")),
            name=tuple(data.get("name", ())),
            position=tuple(data.get("position", ())),
            velocity=tuple(data.get("velocity", ())),
            effort=tuple(data.get("effort", ())),
        )


@dataclass(frozen=True)
class ROS2TwistCmdMsg:
    """Immutable pure-Python contract for ``geometry_msgs/msg/Twist`` (+ Jazzy audit header)."""

    linear_x: float = 0.0
    linear_y: float = 0.0
    linear_z: float = 0.0
    angular_x: float = 0.0
    angular_y: float = 0.0
    angular_z: float = 0.0
    stamp_sec: int = 0
    stamp_nanosec: int = 0
    frame_id: str = "base_link"
    session_id: str = ""
    sequence: int = 0
    observation_id: str = ""
    asset_id: str = ""
    deadline_ms: float = 0.0

    def __post_init__(self) -> None:
        for attr in (
            "linear_x",
            "linear_y",
            "linear_z",
            "angular_x",
            "angular_y",
            "angular_z",
            "deadline_ms",
        ):
            val = getattr(self, attr)
            if not _is_finite_number(val):
                raise ROS2SchemaError(f"Twist.{attr} must be a finite number, got {val!r}")
            object.__setattr__(self, attr, float(val))

        if not _is_int(self.stamp_sec) or self.stamp_sec < 0:
            raise ROS2SchemaError(
                f"stamp_sec must be a non-negative integer, got {self.stamp_sec!r}"
            )
        if (
            not _is_int(self.stamp_nanosec)
            or self.stamp_nanosec < 0
            or self.stamp_nanosec >= _NS_PER_SEC
        ):
            raise ROS2SchemaError(
                f"stamp_nanosec must be in [0, {_NS_PER_SEC}), got {self.stamp_nanosec!r}"
            )
        if not _is_int(self.sequence) or self.sequence < 0:
            raise ROS2SchemaError(
                f"sequence must be a non-negative integer, got {self.sequence!r}"
            )
        if not isinstance(self.frame_id, str):
            raise ROS2SchemaError("frame_id must be a string")

    @property
    def timestamp_ns(self) -> int:
        return self.stamp_sec * _NS_PER_SEC + self.stamp_nanosec

    @property
    def timestamp_ms(self) -> float:
        return self.timestamp_ns / float(_NS_PER_MS)

    def as_action_tuple(self, dims: int = 1) -> tuple[float, ...]:
        """Project Twist components back to a GPAI action tuple of length ``dims``."""
        if not _is_int(dims) or dims < 1 or dims > 6:
            raise ROS2SchemaError(f"dims must be in [1, 6], got {dims!r}")
        if dims == 1:
            return (self.linear_x,)
        if dims == 2:
            return (self.linear_x, self.angular_z)
        if dims == 3:
            return (self.linear_x, self.linear_y, self.angular_z)
        full = (
            self.linear_x,
            self.linear_y,
            self.linear_z,
            self.angular_x,
            self.angular_y,
            self.angular_z,
        )
        return full[:dims]

    def to_dict(self) -> dict[str, Any]:
        return {
            "header": {
                "stamp": {"sec": self.stamp_sec, "nanosec": self.stamp_nanosec},
                "frame_id": self.frame_id,
            },
            "twist": {
                "linear": {"x": self.linear_x, "y": self.linear_y, "z": self.linear_z},
                "angular": {"x": self.angular_x, "y": self.angular_y, "z": self.angular_z},
            },
            "envelope": {
                "session_id": self.session_id,
                "sequence": self.sequence,
                "observation_id": self.observation_id,
                "asset_id": self.asset_id,
                "deadline_ms": self.deadline_ms,
            },
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ROS2TwistCmdMsg:
        if not isinstance(data, Mapping):
            raise ROS2SchemaError("Twist payload must be a mapping")
        header = data.get("header", {})
        stamp = header.get("stamp", {}) if isinstance(header, Mapping) else {}
        twist = data.get("twist", data)
        linear = twist.get("linear", {}) if isinstance(twist, Mapping) else {}
        angular = twist.get("angular", {}) if isinstance(twist, Mapping) else {}
        envelope = data.get("envelope", {})
        if not isinstance(linear, Mapping) or not isinstance(angular, Mapping):
            raise ROS2SchemaError("Twist.linear and Twist.angular must be mappings")
        if not isinstance(envelope, Mapping):
            raise ROS2SchemaError("Twist.envelope must be a mapping")
        return cls(
            linear_x=linear.get("x", 0.0),
            linear_y=linear.get("y", 0.0),
            linear_z=linear.get("z", 0.0),
            angular_x=angular.get("x", 0.0),
            angular_y=angular.get("y", 0.0),
            angular_z=angular.get("z", 0.0),
            stamp_sec=stamp.get("sec", 0),
            stamp_nanosec=stamp.get("nanosec", 0),
            frame_id=str(header.get("frame_id", "base_link")),
            session_id=str(envelope.get("session_id", "")),
            sequence=envelope.get("sequence", 0),
            observation_id=str(envelope.get("observation_id", "")),
            asset_id=str(envelope.get("asset_id", "")),
            deadline_ms=envelope.get("deadline_ms", 0.0),
        )


class InMemoryROS2Transport:
    """Pure-Python in-memory ROS 2 transport adapter used when ``rclpy`` is absent.

    Enforces topic registration, message-type parity, and QoS compatibility on
    every publish/subscribe binding so offline HIL and unit tests run with the
    exact same fail-closed contract as a live Jazzy DDS graph.
    """

    def __init__(self, *, control_period_ms: float | None = None) -> None:
        self._control_period_ms = control_period_ms
        self._publishers: dict[str, ROS2TopicSpec] = {}
        self._subscribers: dict[str, ROS2TopicSpec] = {}
        self._queues: dict[str, deque[Any]] = {}
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def register_publisher(self, spec: ROS2TopicSpec) -> None:
        self._ensure_open()
        if spec.name in self._subscribers:
            sub_spec = self._subscribers[spec.name]
            self._verify_pair(spec, sub_spec)
        self._publishers[spec.name] = spec
        self._queues.setdefault(
            spec.name,
            deque(
                maxlen=(
                    spec.qos.depth
                    if spec.qos.history is QoSHistory.KEEP_LAST
                    else None
                )
            ),
        )

    def register_subscriber(self, spec: ROS2TopicSpec) -> None:
        self._ensure_open()
        if spec.name in self._publishers:
            pub_spec = self._publishers[spec.name]
            self._verify_pair(pub_spec, spec)
        self._subscribers[spec.name] = spec
        self._queues.setdefault(
            spec.name,
            deque(
                maxlen=(
                    spec.qos.depth
                    if spec.qos.history is QoSHistory.KEEP_LAST
                    else None
                )
            ),
        )

    def _verify_pair(self, pub_spec: ROS2TopicSpec, sub_spec: ROS2TopicSpec) -> None:
        if pub_spec.msg_type != sub_spec.msg_type:
            raise ROS2SchemaError(
                f"topic {pub_spec.name} message type mismatch: "
                f"publisher={pub_spec.msg_type} vs subscriber={sub_spec.msg_type}"
            )
        period = (
            self._control_period_ms
            if self._control_period_ms is not None
            else (pub_spec.control_period_ms or sub_spec.control_period_ms)
        )
        ok, reasons = check_qos_compatibility(
            pub_spec.qos,
            sub_spec.qos,
            control_period_ms=period,
            strict_reliability_match=True,
        )
        if not ok:
            raise ROS2QoSCompatibilityError(
                f"QoS incompatibility on topic {pub_spec.name}: {'; '.join(reasons)}",
                topic=pub_spec.name,
                reasons=reasons,
                publisher_qos=pub_spec.qos,
                subscriber_qos=sub_spec.qos,
            )

    def publish(self, topic_name: str, message: Any) -> None:
        self._ensure_open()
        if topic_name not in self._publishers:
            raise ROS2SchemaError(f"no publisher registered for topic {topic_name!r}")
        self._queues[topic_name].append(message)

    def take(self, topic_name: str) -> Any | None:
        self._ensure_open()
        if topic_name not in self._subscribers:
            raise ROS2SchemaError(f"no subscriber registered for topic {topic_name!r}")
        queue = self._queues.get(topic_name)
        if not queue:
            return None
        return queue.popleft()

    def peek_latest(self, topic_name: str) -> Any | None:
        self._ensure_open()
        queue = self._queues.get(topic_name)
        if not queue:
            return None
        return queue[-1]

    def close(self) -> None:
        self._closed = True
        self._queues.clear()

    def _ensure_open(self) -> None:
        if self._closed:
            raise ROS2BridgeError("ROS 2 transport is closed")


class ROS2BridgeContract:
    """ROS 2 Jazzy contract bridge & ExecutionBackend-compatible HIL adapter.

    Works with zero hard ``rclpy`` dependency by binding to
    ``InMemoryROS2Transport`` when ``rclpy`` is absent while enforcing strict
    topic schemas, QoS compatibility, deadline budgets, and GPAI contract
    conversions.
    """

    def __init__(
        self,
        *,
        asset_id: str,
        control_period_ms: float = 20.0,
        joint_state_topic: ROS2TopicSpec | None = None,
        twist_cmd_topic: ROS2TopicSpec | None = None,
        primary_joint: str | None = None,
        transport: InMemoryROS2Transport | None = None,
        ros_distro: str = "jazzy",
        clock_ms: Any = None,
    ) -> None:
        if not isinstance(asset_id, str) or not asset_id.strip():
            raise ROS2SchemaError("asset_id must be a non-empty string")
        if not _is_finite_number(control_period_ms) or float(control_period_ms) <= 0.0:
            raise ROS2QoSCompatibilityError(
                f"control_period_ms must be finite and > 0, got {control_period_ms!r}",
                reasons=("control_period_ms must be finite and > 0",),
            )

        self.asset_id = asset_id
        self.control_period_ms = float(control_period_ms)
        self.primary_joint = primary_joint
        self.ros_distro = ros_distro
        self._clock_ms = clock_ms or (lambda: time.monotonic() * 1000.0)

        default_qos = QoSProfile(
            reliability=QoSReliability.RELIABLE,
            durability=QoSDurability.VOLATILE,
            history=QoSHistory.KEEP_LAST,
            depth=10,
            deadline_ms=self.control_period_ms,
        )
        self.joint_state_topic = joint_state_topic or ROS2TopicSpec(
            name="/joint_states",
            msg_type="sensor_msgs/msg/JointState",
            qos=default_qos,
            direction="subscribe",
            control_period_ms=self.control_period_ms,
        )
        self.twist_cmd_topic = twist_cmd_topic or ROS2TopicSpec(
            name="/cmd_vel",
            msg_type="geometry_msgs/msg/Twist",
            qos=default_qos,
            direction="publish",
            control_period_ms=self.control_period_ms,
        )

        # Enforce bridge-level control period budget on both topics.
        for spec in (self.joint_state_topic, self.twist_cmd_topic):
            if spec.qos.deadline_ms > self.control_period_ms:
                reason = (
                    f"topic {spec.name} deadline {spec.qos.deadline_ms}ms exceeds "
                    f"bridge control period {self.control_period_ms}ms"
                )
                raise ROS2QoSCompatibilityError(
                    reason,
                    topic=spec.name,
                    reasons=(reason,),
                    publisher_qos=spec.qos,
                )

        self.transport = transport or InMemoryROS2Transport(
            control_period_ms=self.control_period_ms
        )
        self.transport.register_subscriber(self.joint_state_topic)
        self.transport.register_publisher(self.twist_cmd_topic)
        self._latest_joint_state: ROS2JointStateMsg | None = None
        self._closed = False

    @property
    def backend_mode(self) -> str:
        """Report whether live rclpy or the pure-Python contract adapter is active."""
        return "rclpy" if HAS_RCLPY else "pure_python_adapter"

    def verify_qos(
        self,
        *,
        local_spec: ROS2TopicSpec,
        remote_qos: QoSProfile,
        remote_role: str = "subscriber",
        strict_reliability_match: bool = True,
    ) -> None:
        """Verify QoS compatibility between ``local_spec`` and a remote endpoint.

        Raises ``ROS2QoSCompatibilityError`` (fail-closed) on any reliability,
        durability, liveliness, or deadline/control-period violation.
        """
        if remote_role == "subscriber":
            pub_qos, sub_qos = local_spec.qos, remote_qos
        elif remote_role == "publisher":
            pub_qos, sub_qos = remote_qos, local_spec.qos
        else:
            raise ROS2SchemaError(
                f"remote_role must be 'publisher' or 'subscriber', got {remote_role!r}"
            )

        ok, reasons = check_qos_compatibility(
            pub_qos,
            sub_qos,
            control_period_ms=self.control_period_ms,
            strict_reliability_match=strict_reliability_match,
        )
        if not ok:
            raise ROS2QoSCompatibilityError(
                f"QoS incompatibility on topic {local_spec.name}: {'; '.join(reasons)}",
                topic=local_spec.name,
                reasons=reasons,
                publisher_qos=pub_qos,
                subscriber_qos=sub_qos,
            )

    def joint_state_to_observation(
        self,
        msg: ROS2JointStateMsg,
        *,
        observation_id: str,
        target_position: float = 0.0,
        temperature_c: float = 35.0,
        joint_name: str | None = None,
    ) -> Observation:
        """Convert ``ROS2JointStateMsg`` into a canonical ``gpai.contracts.Observation``."""
        if not isinstance(msg, ROS2JointStateMsg):
            raise ROS2SchemaError("msg must be a ROS2JointStateMsg instance")
        if not isinstance(observation_id, str) or not observation_id.strip():
            raise ROS2SchemaError("observation_id must be a non-empty string")
        if not _is_finite_number(target_position):
            raise ROS2SchemaError("target_position must be finite")
        if not _is_finite_number(temperature_c):
            raise ROS2SchemaError("temperature_c must be finite")

        selected_joint = joint_name or self.primary_joint or msg.name[0]
        try:
            idx = msg.name.index(selected_joint)
        except ValueError as exc:
            raise ROS2SchemaError(
                f"joint {selected_joint!r} not found in JointState.name={msg.name!r}"
            ) from exc

        velocity = msg.velocity[idx] if msg.velocity else 0.0
        metadata: dict[str, Any] = {
            "ros2_topic": self.joint_state_topic.name,
            "ros2_msg_type": self.joint_state_topic.msg_type,
            "ros_distro": self.ros_distro,
            "transport_mode": self.backend_mode,
            "frame_id": msg.frame_id,
            "joint_name": selected_joint,
            "stamp_ns": msg.timestamp_ns,
            "joint_positions": dict(zip(msg.name, msg.position)),
        }
        if msg.effort:
            metadata["joint_efforts"] = dict(zip(msg.name, msg.effort))

        return Observation(
            observation_id=observation_id,
            asset_id=self.asset_id,
            timestamp_ms=msg.timestamp_ms,
            position=msg.position[idx],
            velocity=velocity,
            target_position=float(target_position),
            temperature_c=float(temperature_c),
            metadata=metadata,
        )

    def command_to_twist(
        self,
        command: CommandEnvelope,
        *,
        stamp_ms: float | None = None,
        frame_id: str = "base_link",
    ) -> ROS2TwistCmdMsg:
        """Convert ``gpai.contracts.CommandEnvelope`` into ``ROS2TwistCmdMsg``."""
        if not isinstance(command, CommandEnvelope):
            raise ROS2SchemaError("command must be a CommandEnvelope instance")
        if command.asset_id != self.asset_id:
            raise ROS2SchemaError(
                f"command asset_id {command.asset_id!r} does not match "
                f"bridge asset_id {self.asset_id!r}"
            )
        if not command.action or len(command.action) > 6:
            raise ROS2SchemaError(
                f"command action must have 1..6 elements, got {len(command.action)}"
            )
        if not all(_is_finite_number(v) for v in command.action):
            raise ROS2SchemaError("command action values must be finite")

        now_ms = float(self._clock_ms()) if stamp_ms is None else float(stamp_ms)
        if not _is_finite_number(now_ms) or now_ms < 0.0:
            raise ROS2SchemaError("stamp_ms must be finite and >= 0")
        total_ns = int(round(now_ms * _NS_PER_MS))
        sec, nsec = divmod(total_ns, _NS_PER_SEC)

        action = tuple(float(v) for v in command.action)
        lx = ly = lz = ax = ay = az = 0.0
        if len(action) == 1:
            lx = action[0]
        elif len(action) == 2:
            lx, az = action
        elif len(action) == 3:
            lx, ly, az = action
        else:
            padded = action + (0.0,) * (6 - len(action))
            lx, ly, lz, ax, ay, az = padded

        return ROS2TwistCmdMsg(
            linear_x=lx,
            linear_y=ly,
            linear_z=lz,
            angular_x=ax,
            angular_y=ay,
            angular_z=az,
            stamp_sec=sec,
            stamp_nanosec=nsec,
            frame_id=frame_id,
            session_id=command.session_id,
            sequence=command.sequence,
            observation_id=command.observation_id,
            asset_id=command.asset_id,
            deadline_ms=command.deadline_ms,
        )

    def twist_to_command(
        self,
        msg: ROS2TwistCmdMsg,
        *,
        action_dims: int = 1,
    ) -> CommandEnvelope:
        """Inverse round-trip conversion from ``ROS2TwistCmdMsg`` to ``CommandEnvelope``."""
        if not isinstance(msg, ROS2TwistCmdMsg):
            raise ROS2SchemaError("msg must be a ROS2TwistCmdMsg instance")
        return make_envelope(
            session_id=msg.session_id,
            sequence=msg.sequence,
            observation_id=msg.observation_id,
            asset_id=msg.asset_id or self.asset_id,
            action=msg.as_action_tuple(action_dims),
            deadline_ms=msg.deadline_ms,
        )

    def ingest_joint_state(self, msg: ROS2JointStateMsg) -> None:
        """Store a joint state message on the local bridge (pure-Python loopback)."""
        if not isinstance(msg, ROS2JointStateMsg):
            raise ROS2SchemaError("msg must be a ROS2JointStateMsg instance")
        self._latest_joint_state = msg

    def observe(self, *, observation_id: str, target_position: float) -> Observation:
        """Read the next ``ROS2JointStateMsg`` from transport and convert to ``Observation``."""
        if self._closed:
            raise ROS2BridgeError("ROS2BridgeContract is closed")
        msg = self.transport.take(self.joint_state_topic.name)
        if msg is not None:
            self._latest_joint_state = msg
        if self._latest_joint_state is None:
            raise ROS2BridgeError(
                f"no JointState message available on {self.joint_state_topic.name}"
            )
        return self.joint_state_to_observation(
            self._latest_joint_state,
            observation_id=observation_id,
            target_position=target_position,
        )

    def apply(self, command: CommandEnvelope) -> CommandAck:
        """Publish ``CommandEnvelope`` as ``ROS2TwistCmdMsg`` and return a ``CommandAck``."""
        if self._closed:
            raise ROS2BridgeError("ROS2BridgeContract is closed")
        start_ms = float(self._clock_ms())
        if start_ms > command.deadline_ms:
            return CommandAck(
                session_id=command.session_id,
                sequence=command.sequence,
                observation_id=command.observation_id,
                asset_id=command.asset_id,
                status="timeout",
                action=command.action,
                applied_at_ms=start_ms,
                transport_rtt_ms=0.0,
            )
        twist_msg = self.command_to_twist(command, stamp_ms=start_ms)
        self.transport.publish(self.twist_cmd_topic.name, twist_msg)
        applied_ms = float(self._clock_ms())
        rtt_ms = max(0.0, applied_ms - start_ms)
        return CommandAck(
            session_id=command.session_id,
            sequence=command.sequence,
            observation_id=command.observation_id,
            asset_id=command.asset_id,
            status="applied",
            action=command.action,
            applied_at_ms=applied_ms,
            transport_rtt_ms=rtt_ms,
        )

    def close(self) -> None:
        self._closed = True
        self.transport.close()


@dataclass(frozen=True)
class Rosbag2ValidationReport:
    """Result of offline rosbag2 metadata validation."""

    valid: bool
    errors: tuple[str, ...]
    topics: tuple[str, ...]
    total_messages: int
    duration_ns: int | None
    starting_time_ns: int | None
    storage_identifier: str = ""
    topic_message_counts: Mapping[str, int] = field(default_factory=dict)


def _parse_yaml_scalar(raw: str) -> Any:
    text = raw.strip()
    if not text:
        return ""
    if (text.startswith('"') and text.endswith('"')) or (
        text.startswith("'") and text.endswith("'")
    ):
        return text[1:-1]
    lowered = text.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    if lowered in ("null", "~"):
        return None
    if text.startswith("[") and text.endswith("]"):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            inner = text[1:-1].strip()
            if not inner:
                return []
            return [_parse_yaml_scalar(part) for part in inner.split(",")]
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        return text


def parse_rosbag2_metadata_yaml(text: str) -> dict[str, Any]:
    """Parse a JSON string or standard rosbag2 ``metadata.yaml`` using stdlib only."""
    stripped = text.strip()
    if not stripped:
        raise Rosbag2ValidationError("rosbag2 metadata text is empty")
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise Rosbag2ValidationError(f"invalid JSON metadata: {exc}") from exc
        if not isinstance(parsed, dict):
            raise Rosbag2ValidationError("JSON metadata root must be an object")
        return parsed

    lines: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        without_comment = raw_line.split("#", 1)[0].rstrip()
        if not without_comment.strip():
            continue
        indent = len(without_comment) - len(without_comment.lstrip(" "))
        lines.append((indent, without_comment.lstrip(" ")))

    if not lines:
        raise Rosbag2ValidationError("rosbag2 YAML metadata has no content")

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(lines):
            return {}, idx
        indent, content = lines[idx]
        if content.startswith("- "):
            return parse_list(idx, indent)
        return parse_dict(idx, indent)

    def parse_list(idx: int, list_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while idx < len(lines):
            indent, content = lines[idx]
            if indent < list_indent or not content.startswith("- "):
                break
            if indent > list_indent:
                break
            rest = content[2:].strip()
            if not rest:
                idx += 1
                if idx < len(lines) and lines[idx][0] > list_indent:
                    val, idx = parse_block(idx, lines[idx][0])
                    items.append(val)
                else:
                    items.append(None)
            elif ":" in rest and not rest.startswith(('"', "'")):
                key, raw_val = rest.split(":", 1)
                key = key.strip()
                raw_val = raw_val.strip()
                item_dict: dict[str, Any] = {}
                idx += 1
                if raw_val:
                    item_dict[key] = _parse_yaml_scalar(raw_val)
                elif idx < len(lines) and lines[idx][0] > list_indent + 2:
                    val, idx = parse_block(idx, lines[idx][0])
                    item_dict[key] = val
                else:
                    item_dict[key] = {}
                # Merge sibling keys indented under this list item.
                if idx < len(lines) and lines[idx][0] > list_indent:
                    extra, idx = parse_dict(idx, lines[idx][0])
                    if isinstance(extra, dict):
                        item_dict.update(extra)
                items.append(item_dict)
            else:
                items.append(_parse_yaml_scalar(rest))
                idx += 1
        return items, idx

    def parse_dict(idx: int, dict_indent: int) -> tuple[dict[str, Any], int]:
        result: dict[str, Any] = {}
        while idx < len(lines):
            indent, content = lines[idx]
            if indent < dict_indent:
                break
            if indent > dict_indent or content.startswith("- "):
                break
            if ":" not in content:
                raise Rosbag2ValidationError(f"malformed YAML line: {content!r}")
            key, raw_val = content.split(":", 1)
            key = key.strip()
            raw_val = raw_val.strip()
            idx += 1
            if raw_val:
                result[key] = _parse_yaml_scalar(raw_val)
            elif idx < len(lines) and lines[idx][0] > dict_indent:
                val, idx = parse_block(idx, lines[idx][0])
                result[key] = val
            else:
                result[key] = None
        return result, idx

    parsed, _ = parse_block(0, lines[0][0])
    if not isinstance(parsed, dict):
        raise Rosbag2ValidationError("rosbag2 YAML metadata root must be a mapping")
    return parsed


def _extract_ns(value: Any, nested_key: str) -> int | None:
    if _is_int(value):
        return int(value)
    if isinstance(value, Mapping):
        inner = value.get(nested_key)
        if _is_int(inner):
            return int(inner)
    return None


def validate_rosbag2_metadata(
    metadata: Mapping[str, Any] | str,
    *,
    required_topics: Sequence[str] | None = None,
    strict: bool = False,
) -> Rosbag2ValidationReport:
    """Validate offline rosbag2 metadata (YAML/JSON string or dict).

    Checks:
    - Non-empty ``storage_identifier``
    - Non-negative ``duration.nanoseconds`` and ``starting_time.nanoseconds_since_epoch``
    - Non-empty ``topics_with_message_count`` with valid ROS 2 topic names,
      ``pkg/msg/Type`` schemas, non-negative counts, and no duplicates
    - ``required_topics`` (when given) are all present
    - Top-level ``message_count`` equals sum of per-topic counts
    - Optional ``files`` entries have non-negative durations and monotonic start times
    - Optional ``timestamps_ns`` / ``message_timestamps_ns`` / ``timestamps_by_topic``
      are monotonically non-decreasing and fall within ``[starting_time, starting_time + duration]``
    """
    errors: list[str] = []

    if isinstance(metadata, str):
        try:
            root: Mapping[str, Any] = parse_rosbag2_metadata_yaml(metadata)
        except Rosbag2ValidationError as exc:
            report = Rosbag2ValidationReport(
                valid=False,
                errors=(str(exc),),
                topics=(),
                total_messages=0,
                duration_ns=None,
                starting_time_ns=None,
            )
            if strict:
                raise Rosbag2ValidationError(str(exc), errors=report.errors) from exc
            return report
    elif isinstance(metadata, Mapping):
        root = metadata
    else:
        err = "metadata must be a mapping or YAML/JSON string"
        report = Rosbag2ValidationReport(
            valid=False,
            errors=(err,),
            topics=(),
            total_messages=0,
            duration_ns=None,
            starting_time_ns=None,
        )
        if strict:
            raise Rosbag2ValidationError(err, errors=report.errors)
        return report

    info = root.get("rosbag2_bagfile_information", root)
    if not isinstance(info, Mapping):
        err = "rosbag2_bagfile_information must be a mapping"
        report = Rosbag2ValidationReport(
            valid=False,
            errors=(err,),
            topics=(),
            total_messages=0,
            duration_ns=None,
            starting_time_ns=None,
        )
        if strict:
            raise Rosbag2ValidationError(err, errors=report.errors)
        return report

    storage_id = info.get("storage_identifier", "")
    if not isinstance(storage_id, str) or not storage_id.strip():
        errors.append("storage_identifier must be a non-empty string")
        storage_id = ""

    duration_ns = _extract_ns(info.get("duration"), "nanoseconds")
    if duration_ns is None:
        errors.append("duration.nanoseconds must be an integer")
    elif duration_ns < 0:
        errors.append(f"duration.nanoseconds must be >= 0, got {duration_ns}")

    starting_time_ns = _extract_ns(info.get("starting_time"), "nanoseconds_since_epoch")
    if starting_time_ns is None:
        errors.append("starting_time.nanoseconds_since_epoch must be an integer")
    elif starting_time_ns < 0:
        errors.append(
            f"starting_time.nanoseconds_since_epoch must be >= 0, got {starting_time_ns}"
        )

    raw_topics = info.get("topics_with_message_count")
    topic_counts: dict[str, int] = {}
    seen_topics: set[str] = set()
    sum_topic_messages = 0

    if not isinstance(raw_topics, Sequence) or isinstance(raw_topics, (str, bytes)):
        errors.append("topics_with_message_count must be a non-empty list")
    elif len(raw_topics) == 0:
        errors.append("topics_with_message_count is empty; at least one topic is required")
    else:
        for idx, entry in enumerate(raw_topics):
            if not isinstance(entry, Mapping):
                errors.append(f"topics_with_message_count[{idx}] must be a mapping")
                continue
            tmeta = entry.get("topic_metadata")
            if not isinstance(tmeta, Mapping):
                errors.append(
                    f"topics_with_message_count[{idx}].topic_metadata must be a mapping"
                )
                continue
            tname = tmeta.get("name")
            ttype = tmeta.get("type")
            ser_fmt = tmeta.get("serialization_format", "")
            count = entry.get("message_count")

            if not isinstance(tname, str) or not _TOPIC_RE.match(tname):
                errors.append(
                    f"topics_with_message_count[{idx}] has invalid topic name {tname!r}"
                )
            elif tname in seen_topics:
                errors.append(f"duplicate topic in metadata: {tname!r}")
            else:
                seen_topics.add(tname)

            if not isinstance(ttype, str) or not _MSG_TYPE_RE.match(ttype):
                errors.append(
                    f"topic {tname!r} has invalid message type {ttype!r}"
                )
            if not isinstance(ser_fmt, str) or not ser_fmt.strip():
                errors.append(
                    f"topic {tname!r} has missing or empty serialization_format"
                )
            if not _is_int(count) or count < 0:
                errors.append(
                    f"topic {tname!r} message_count must be a non-negative integer, got {count!r}"
                )
            elif isinstance(tname, str) and tname in seen_topics:
                topic_counts[tname] = int(count)
                sum_topic_messages += int(count)

    top_msg_count = info.get("message_count")
    if not _is_int(top_msg_count) or top_msg_count < 0:
        errors.append(
            f"message_count must be a non-negative integer, got {top_msg_count!r}"
        )
        total_messages = sum_topic_messages
    else:
        total_messages = int(top_msg_count)
        if topic_counts and total_messages != sum_topic_messages:
            errors.append(
                f"message_count ({total_messages}) does not match sum of "
                f"topic message counts ({sum_topic_messages})"
            )

    if required_topics:
        for req in required_topics:
            if req not in seen_topics:
                errors.append(f"missing required topic: {req!r}")

    # Validate optional file segments (non-negative duration, monotonic start times).
    files = info.get("files")
    if files is not None:
        if not isinstance(files, Sequence) or isinstance(files, (str, bytes)):
            errors.append("files must be a list of file metadata entries")
        else:
            prev_file_start: int | None = None
            for idx, fentry in enumerate(files):
                if not isinstance(fentry, Mapping):
                    errors.append(f"files[{idx}] must be a mapping")
                    continue
                fstart = _extract_ns(
                    fentry.get("starting_time"), "nanoseconds_since_epoch"
                )
                fdur = _extract_ns(fentry.get("duration"), "nanoseconds")
                if fstart is None or fstart < 0:
                    errors.append(
                        f"files[{idx}].starting_time must be a non-negative integer"
                    )
                else:
                    if prev_file_start is not None and fstart < prev_file_start:
                        errors.append(
                            f"files[{idx}].starting_time ({fstart}) is not monotonic "
                            f"with previous file ({prev_file_start})"
                        )
                    prev_file_start = fstart
                if fdur is None or fdur < 0:
                    errors.append(
                        f"files[{idx}].duration must be a non-negative integer"
                    )

    # Validate optional timestamp sequences for monotonicity and bag bounds.
    def _check_timestamps(label: str, seq: Any) -> None:
        if not isinstance(seq, Sequence) or isinstance(seq, (str, bytes)):
            errors.append(f"{label} must be a sequence of nanosecond integers")
            return
        prev_ts: int | None = None
        end_ns = (
            starting_time_ns + duration_ns
            if starting_time_ns is not None
            and duration_ns is not None
            and starting_time_ns >= 0
            and duration_ns >= 0
            else None
        )
        for idx, ts in enumerate(seq):
            if not _is_int(ts) or ts < 0:
                errors.append(
                    f"{label}[{idx}] must be a non-negative integer, got {ts!r}"
                )
                continue
            if prev_ts is not None and ts < prev_ts:
                errors.append(
                    f"{label}[{idx}] timestamp {ts} is non-monotonic (previous {prev_ts})"
                )
            if starting_time_ns is not None and starting_time_ns >= 0 and ts < starting_time_ns:
                errors.append(
                    f"{label}[{idx}] timestamp {ts} precedes bag starting_time {starting_time_ns}"
                )
            if end_ns is not None and ts > end_ns:
                errors.append(
                    f"{label}[{idx}] timestamp {ts} exceeds bag end time {end_ns}"
                )
            prev_ts = int(ts)

    for ts_key in ("timestamps_ns", "message_timestamps_ns"):
        if ts_key in info and info[ts_key] is not None:
            _check_timestamps(ts_key, info[ts_key])

    ts_by_topic = info.get("timestamps_by_topic")
    if ts_by_topic is not None:
        if not isinstance(ts_by_topic, Mapping):
            errors.append("timestamps_by_topic must be a mapping")
        else:
            for tname, tseq in ts_by_topic.items():
                _check_timestamps(f"timestamps_by_topic[{tname!r}]", tseq)

    report = Rosbag2ValidationReport(
        valid=len(errors) == 0,
        errors=tuple(errors),
        topics=tuple(sorted(seen_topics)),
        total_messages=total_messages,
        duration_ns=duration_ns,
        starting_time_ns=starting_time_ns,
        storage_identifier=storage_id,
        topic_message_counts=topic_counts,
    )
    if strict and not report.valid:
        raise Rosbag2ValidationError(
            f"rosbag2 metadata validation failed: {'; '.join(report.errors)}",
            errors=report.errors,
        )
    return report
