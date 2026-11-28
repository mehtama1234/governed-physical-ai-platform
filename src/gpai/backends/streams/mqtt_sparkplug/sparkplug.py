"""Industrial MQTT Sparkplug-B telemetry/command adapter with fail-closed death revocation.

Implements the Sparkplug B v1.0 topic namespace and session lifecycle:
- Topic grammar: ``spBv1.0/<group_id>/<message_type>/<edge_node_id>[/<device_id>]``
- Message types: ``NBIRTH``, ``NDEATH``, ``NDATA``, ``NCMD``, ``DBIRTH``,
  ``DDEATH``, ``DDATA``, ``DCMD``.
- Monotonic ``bdSeq`` enforcement across rebirths (stale or duplicate ``bdSeq``
  rebirths are rejected) and modulo-256 ``seq`` tracking (``0..255`` wraparound).
- Automatic fail-closed lease and online revocation on ``NDEATH``/``DDEATH``:
  all actuation commands are immediately blocked until a fresh ``NBIRTH``/``DBIRTH``
  with a strictly incremented ``bdSeq`` restores online state.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import math
import threading
import time
from types import MappingProxyType
from typing import Any, Callable, Mapping

from gpai.contracts import CommandAck, CommandEnvelope, Observation

SPARKPLUG_NAMESPACE = "spBv1.0"
SEQ_MODULUS = 256
_FORBIDDEN_TOPIC_CHARS = frozenset("/+#\x00")


class SparkplugMessageType(str, Enum):
    """Canonical Sparkplug B v1.0 message types."""

    NBIRTH = "NBIRTH"
    NDEATH = "NDEATH"
    NDATA = "NDATA"
    NCMD = "NCMD"
    DBIRTH = "DBIRTH"
    DDEATH = "DDEATH"
    DDATA = "DDATA"
    DCMD = "DCMD"

    @property
    def is_node_level(self) -> bool:
        return self in _NODE_MESSAGE_TYPES

    @property
    def is_device_level(self) -> bool:
        return self in _DEVICE_MESSAGE_TYPES

    @property
    def is_birth(self) -> bool:
        return self in (SparkplugMessageType.NBIRTH, SparkplugMessageType.DBIRTH)

    @property
    def is_death(self) -> bool:
        return self in (SparkplugMessageType.NDEATH, SparkplugMessageType.DDEATH)

    @property
    def is_data(self) -> bool:
        return self in (SparkplugMessageType.NDATA, SparkplugMessageType.DDATA)

    @property
    def is_command(self) -> bool:
        return self in (SparkplugMessageType.NCMD, SparkplugMessageType.DCMD)


_NODE_MESSAGE_TYPES = frozenset(
    {
        SparkplugMessageType.NBIRTH,
        SparkplugMessageType.NDEATH,
        SparkplugMessageType.NDATA,
        SparkplugMessageType.NCMD,
    }
)
_DEVICE_MESSAGE_TYPES = frozenset(
    {
        SparkplugMessageType.DBIRTH,
        SparkplugMessageType.DDEATH,
        SparkplugMessageType.DDATA,
        SparkplugMessageType.DCMD,
    }
)


class SparkplugError(RuntimeError):
    """Base exception for MQTT Sparkplug-B adapter errors."""


class SparkplugTopicError(SparkplugError, ValueError):
    """Raised when a Sparkplug B topic string or component is invalid."""


class SparkplugSequenceError(SparkplugError):
    """Raised when a Sparkplug B message violates seq or bdSeq invariants."""


class SparkplugOfflineError(SparkplugError):
    """Raised when attempting to observe or actuate an offline or lease-revoked target."""

    def __init__(
        self,
        message: str,
        *,
        edge_node_id: str,
        device_id: str | None = None,
        reason: str = "offline",
    ) -> None:
        super().__init__(message)
        self.edge_node_id = edge_node_id
        self.device_id = device_id
        self.reason = reason


def _validate_topic_segment(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not value or value.strip() != value:
        raise SparkplugTopicError(
            f"{field_name} must be a non-empty string without leading/trailing whitespace"
        )
    if any(ch in _FORBIDDEN_TOPIC_CHARS for ch in value):
        raise SparkplugTopicError(
            f"{field_name} contains forbidden MQTT topic characters: {value!r}"
        )
    return value


def _validate_int_non_bool(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer, got {type(value).__name__}")
    return value


def _validate_mqtt_filter(topic_filter: str) -> tuple[str, ...]:
    if not isinstance(topic_filter, str) or not topic_filter:
        raise SparkplugTopicError("MQTT topic filter must be a non-empty string")
    if "\x00" in topic_filter:
        raise SparkplugTopicError("MQTT topic filter must not contain NUL bytes")
    levels = tuple(topic_filter.split("/"))
    for idx, level in enumerate(levels):
        if "#" in level:
            if level != "#" or idx != len(levels) - 1:
                raise SparkplugTopicError(
                    f"MQTT '#' wildcard must occupy the final level only: {topic_filter!r}"
                )
        if "+" in level and level != "+":
            raise SparkplugTopicError(
                f"MQTT '+' wildcard must occupy an entire level: {topic_filter!r}"
            )
    return levels


def mqtt_topic_matches(topic_filter: str, topic: str) -> bool:
    """Return True if an MQTT topic matches a subscription filter with '+' and '#'."""
    filter_levels = _validate_mqtt_filter(topic_filter)
    topic_levels = topic.split("/")

    f_idx = 0
    t_idx = 0
    while f_idx < len(filter_levels):
        f_lvl = filter_levels[f_idx]
        if f_lvl == "#":
            return True
        if t_idx >= len(topic_levels):
            return False
        if f_lvl != "+" and f_lvl != topic_levels[t_idx]:
            return False
        f_idx += 1
        t_idx += 1
    return t_idx == len(topic_levels)


@dataclass(frozen=True)
class SparkplugTopic:
    """Parsed and validated Sparkplug B v1.0 topic."""

    group_id: str
    message_type: SparkplugMessageType
    edge_node_id: str
    device_id: str | None = None
    namespace: str = SPARKPLUG_NAMESPACE

    def __post_init__(self) -> None:
        if self.namespace != SPARKPLUG_NAMESPACE:
            raise SparkplugTopicError(
                f"Unsupported Sparkplug namespace {self.namespace!r}; expected {SPARKPLUG_NAMESPACE!r}"
            )
        _validate_topic_segment(self.group_id, "group_id")
        _validate_topic_segment(self.edge_node_id, "edge_node_id")

        if isinstance(self.message_type, str) and not isinstance(
            self.message_type, SparkplugMessageType
        ):
            try:
                coerced = SparkplugMessageType(self.message_type)
            except ValueError as exc:
                raise SparkplugTopicError(
                    f"Unknown Sparkplug message_type: {self.message_type!r}"
                ) from exc
            object.__setattr__(self, "message_type", coerced)
        elif not isinstance(self.message_type, SparkplugMessageType):
            raise SparkplugTopicError(
                f"message_type must be SparkplugMessageType, got {type(self.message_type).__name__}"
            )

        if self.message_type.is_node_level and self.device_id is not None:
            raise SparkplugTopicError(
                f"Node-level message {self.message_type.value} must not include device_id"
            )
        if self.message_type.is_device_level:
            if self.device_id is None:
                raise SparkplugTopicError(
                    f"Device-level message {self.message_type.value} requires device_id"
                )
            _validate_topic_segment(self.device_id, "device_id")

    @classmethod
    def parse(cls, topic: str) -> SparkplugTopic:
        """Parse and validate a Sparkplug B topic string."""
        if not isinstance(topic, str) or not topic:
            raise SparkplugTopicError("Topic must be a non-empty string")
        parts = topic.split("/")
        if len(parts) not in (4, 5):
            raise SparkplugTopicError(
                f"Sparkplug topic must have 4 or 5 '/'-separated segments, got {len(parts)}: {topic!r}"
            )
        namespace, group_id, msg_type_raw, edge_node_id = parts[:4]
        device_id = parts[4] if len(parts) == 5 else None
        try:
            msg_type = SparkplugMessageType(msg_type_raw)
        except ValueError as exc:
            raise SparkplugTopicError(
                f"Invalid Sparkplug message_type {msg_type_raw!r} in topic {topic!r}"
            ) from exc
        return cls(
            namespace=namespace,
            group_id=group_id,
            message_type=msg_type,
            edge_node_id=edge_node_id,
            device_id=device_id,
        )

    def to_topic_str(self) -> str:
        """Serialize back into canonical Sparkplug B topic string form."""
        base = f"{self.namespace}/{self.group_id}/{self.message_type.value}/{self.edge_node_id}"
        if self.device_id is not None:
            return f"{base}/{self.device_id}"
        return base

    def __str__(self) -> str:
        return self.to_topic_str()


@dataclass(frozen=True)
class SparkplugMessage:
    """Immutable Sparkplug B payload envelope with validated seq and bdSeq."""

    topic: SparkplugTopic
    metrics: Mapping[str, Any] = field(default_factory=dict)
    timestamp_ms: float = 0.0
    seq: int | None = None
    bd_seq: int | None = None

    def __post_init__(self) -> None:
        if isinstance(self.topic, str):
            object.__setattr__(self, "topic", SparkplugTopic.parse(self.topic))
        elif not isinstance(self.topic, SparkplugTopic):
            raise SparkplugTopicError(
                f"topic must be SparkplugTopic or str, got {type(self.topic).__name__}"
            )

        if isinstance(self.timestamp_ms, bool) or not isinstance(
            self.timestamp_ms, (int, float)
        ):
            raise ValueError("timestamp_ms must be a finite number")
        ts = float(self.timestamp_ms)
        if not math.isfinite(ts):
            raise ValueError("timestamp_ms must be finite")
        object.__setattr__(self, "timestamp_ms", ts)

        metrics_copy = dict(self.metrics)

        if self.seq is not None:
            seq_val = _validate_int_non_bool(self.seq, "seq")
            if seq_val < 0 or seq_val >= SEQ_MODULUS:
                raise SparkplugSequenceError(
                    f"seq must be in 0..{SEQ_MODULUS - 1}, got {seq_val}"
                )
            object.__setattr__(self, "seq", seq_val)

        metric_bd_seq = metrics_copy.get("bdSeq")
        resolved_bd_seq = self.bd_seq
        if metric_bd_seq is not None:
            metric_bd_seq_int = _validate_int_non_bool(metric_bd_seq, "metrics['bdSeq']")
            if metric_bd_seq_int < 0:
                raise SparkplugSequenceError(
                    f"bdSeq must be non-negative, got {metric_bd_seq_int}"
                )
            if resolved_bd_seq is None:
                resolved_bd_seq = metric_bd_seq_int
            else:
                resolved_bd_seq = _validate_int_non_bool(resolved_bd_seq, "bd_seq")
                if resolved_bd_seq != metric_bd_seq_int:
                    raise SparkplugSequenceError(
                        f"Conflicting bd_seq ({resolved_bd_seq}) and metrics['bdSeq'] ({metric_bd_seq_int})"
                    )
        elif resolved_bd_seq is not None:
            resolved_bd_seq = _validate_int_non_bool(resolved_bd_seq, "bd_seq")
            if resolved_bd_seq < 0:
                raise SparkplugSequenceError(
                    f"bdSeq must be non-negative, got {resolved_bd_seq}"
                )
            metrics_copy["bdSeq"] = resolved_bd_seq

        object.__setattr__(self, "bd_seq", resolved_bd_seq)
        object.__setattr__(self, "metrics", MappingProxyType(metrics_copy))


@dataclass(frozen=True)
class SparkplugNodeState:
    """Immutable snapshot of an Edge of Network (EoN) node's lifecycle & metrics."""

    group_id: str
    edge_node_id: str
    online: bool
    lease_active: bool
    active_bd_seq: int | None
    highest_bd_seq: int | None
    last_seq: int | None
    last_timestamp_ms: float | None
    revoked_reason: str | None
    metrics: Mapping[str, Any]
    seq_wraparounds: int = 0
    rejected_messages: int = 0


@dataclass(frozen=True)
class SparkplugDeviceState:
    """Immutable snapshot of a Sparkplug device's lifecycle & metrics."""

    group_id: str
    edge_node_id: str
    device_id: str
    online: bool
    lease_active: bool
    active_bd_seq: int | None
    highest_bd_seq: int | None
    last_timestamp_ms: float | None
    revoked_reason: str | None
    metrics: Mapping[str, Any]


@dataclass(frozen=True)
class LeaseRevocationEvent:
    """Event emitted when NDEATH or DDEATH revokes a node or device lease."""

    group_id: str
    edge_node_id: str
    device_id: str | None
    bd_seq: int | None
    reason: str
    timestamp_ms: float


@dataclass
class _MutableNodeState:
    group_id: str
    edge_node_id: str
    online: bool = False
    lease_active: bool = False
    active_bd_seq: int | None = None
    highest_bd_seq: int | None = None
    last_seq: int | None = None
    last_timestamp_ms: float | None = None
    revoked_reason: str | None = "awaiting_nbirth"
    metrics: dict[str, Any] = field(default_factory=dict)
    seq_wraparounds: int = 0
    rejected_messages: int = 0

    def snapshot(self) -> SparkplugNodeState:
        return SparkplugNodeState(
            group_id=self.group_id,
            edge_node_id=self.edge_node_id,
            online=self.online,
            lease_active=self.lease_active,
            active_bd_seq=self.active_bd_seq,
            highest_bd_seq=self.highest_bd_seq,
            last_seq=self.last_seq,
            last_timestamp_ms=self.last_timestamp_ms,
            revoked_reason=self.revoked_reason,
            metrics=MappingProxyType(dict(self.metrics)),
            seq_wraparounds=self.seq_wraparounds,
            rejected_messages=self.rejected_messages,
        )


@dataclass
class _MutableDeviceState:
    group_id: str
    edge_node_id: str
    device_id: str
    online: bool = False
    lease_active: bool = False
    active_bd_seq: int | None = None
    highest_bd_seq: int | None = None
    last_timestamp_ms: float | None = None
    revoked_reason: str | None = "awaiting_dbirth"
    metrics: dict[str, Any] = field(default_factory=dict)

    def snapshot(self) -> SparkplugDeviceState:
        return SparkplugDeviceState(
            group_id=self.group_id,
            edge_node_id=self.edge_node_id,
            device_id=self.device_id,
            online=self.online,
            lease_active=self.lease_active,
            active_bd_seq=self.active_bd_seq,
            highest_bd_seq=self.highest_bd_seq,
            last_timestamp_ms=self.last_timestamp_ms,
            revoked_reason=self.revoked_reason,
            metrics=MappingProxyType(dict(self.metrics)),
        )


@dataclass(frozen=True)
class _WillRegistration:
    topic: SparkplugTopic
    bd_seq: int
    metrics: Mapping[str, Any]


class SparkplugBroker:
    """Deterministic in-memory MQTT Sparkplug-B pub/sub broker with LWT support."""

    def __init__(self, *, clock_ms: Callable[[], float] | None = None) -> None:
        self._lock = threading.RLock()
        self._clock_ms = clock_ms or (lambda: time.time() * 1000.0)
        self._subscriptions: dict[str, tuple[str, Callable[[SparkplugMessage], None]]] = {}
        self._next_sub_id = 1
        self._history: list[SparkplugMessage] = []
        self._wills: dict[tuple[str, str], _WillRegistration] = {}

    def subscribe(
        self,
        topic_filter: str,
        callback: Callable[[SparkplugMessage], None],
    ) -> str:
        """Register a callback for messages matching an MQTT topic filter."""
        _validate_mqtt_filter(topic_filter)
        if not callable(callback):
            raise TypeError("callback must be callable")
        with self._lock:
            sub_id = f"sub-{self._next_sub_id:04d}"
            self._next_sub_id += 1
            self._subscriptions[sub_id] = (topic_filter, callback)
            return sub_id

    def unsubscribe(self, subscription_id: str) -> bool:
        """Remove a previously registered subscription."""
        with self._lock:
            return self._subscriptions.pop(subscription_id, None) is not None

    def register_will(
        self,
        group_id: str,
        edge_node_id: str,
        *,
        bd_seq: int,
        metrics: Mapping[str, Any] | None = None,
    ) -> None:
        """Register an MQTT Last Will and Testament (NDEATH) for an EoN node."""
        bd_seq_int = _validate_int_non_bool(bd_seq, "bd_seq")
        if bd_seq_int < 0:
            raise SparkplugSequenceError(f"bd_seq must be non-negative, got {bd_seq_int}")
        topic = SparkplugTopic(
            group_id=group_id,
            message_type=SparkplugMessageType.NDEATH,
            edge_node_id=edge_node_id,
        )
        will_metrics = dict(metrics or {})
        will_metrics["bdSeq"] = bd_seq_int
        with self._lock:
            self._wills[(group_id, edge_node_id)] = _WillRegistration(
                topic=topic,
                bd_seq=bd_seq_int,
                metrics=MappingProxyType(will_metrics),
            )

    def trigger_will(
        self,
        group_id: str,
        edge_node_id: str,
        *,
        timestamp_ms: float | None = None,
    ) -> SparkplugMessage | None:
        """Simulate abrupt EoN disconnect by publishing its registered NDEATH LWT."""
        with self._lock:
            will = self._wills.pop((group_id, edge_node_id), None)
        if will is None:
            return None
        ts = float(self._clock_ms()) if timestamp_ms is None else float(timestamp_ms)
        msg = SparkplugMessage(
            topic=will.topic,
            metrics=will.metrics,
            timestamp_ms=ts,
            bd_seq=will.bd_seq,
        )
        self.publish(msg)
        return msg

    def publish(self, message: SparkplugMessage) -> int:
        """Publish a SparkplugMessage to all matching subscribers."""
        if not isinstance(message, SparkplugMessage):
            raise TypeError(
                f"message must be SparkplugMessage, got {type(message).__name__}"
            )
        topic_str = message.topic.to_topic_str()
        with self._lock:
            self._history.append(message)
            matched = [
                cb
                for flt, cb in self._subscriptions.values()
                if mqtt_topic_matches(flt, topic_str)
            ]
        for callback in matched:
            callback(message)
        return len(matched)

    def history(self, topic_filter: str | None = None) -> tuple[SparkplugMessage, ...]:
        """Return published message history, optionally filtered by MQTT wildcard."""
        if topic_filter is not None:
            _validate_mqtt_filter(topic_filter)
        with self._lock:
            if topic_filter is None:
                return tuple(self._history)
            return tuple(
                msg
                for msg in self._history
                if mqtt_topic_matches(topic_filter, msg.topic.to_topic_str())
            )

    def clear_history(self) -> None:
        """Clear recorded message history."""
        with self._lock:
            self._history.clear()


def _extract_finite_float(metrics: Mapping[str, Any], key: str) -> float:
    if key not in metrics:
        raise SparkplugError(f"Required telemetry metric missing: {key!r}")
    val = metrics[key]
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise SparkplugError(
            f"Telemetry metric {key!r} must be numeric, got {type(val).__name__}"
        )
    fval = float(val)
    if not math.isfinite(fval):
        raise SparkplugError(f"Telemetry metric {key!r} is non-finite: {val!r}")
    return fval


class SparkplugAdapter:
    """Fail-closed MQTT Sparkplug-B telemetry/command adapter implementing ExecutionBackend."""

    def __init__(
        self,
        *,
        broker: SparkplugBroker,
        group_id: str,
        edge_node_id: str,
        asset_id: str,
        device_id: str | None = None,
        default_temperature_c: float = 35.0,
        fail_closed_mode: str = "raise",
        revoke_on_seq_error: bool = False,
        clock_ms: Callable[[], float] | None = None,
    ) -> None:
        _validate_topic_segment(group_id, "group_id")
        _validate_topic_segment(edge_node_id, "edge_node_id")
        if device_id is not None:
            _validate_topic_segment(device_id, "device_id")
        if not asset_id:
            raise ValueError("asset_id must be non-empty")
        if fail_closed_mode not in ("raise", "sentinel"):
            raise ValueError("fail_closed_mode must be 'raise' or 'sentinel'")

        self.broker = broker
        self.group_id = group_id
        self.edge_node_id = edge_node_id
        self.device_id = device_id
        self.asset_id = asset_id
        self.default_temperature_c = float(default_temperature_c)
        self.fail_closed_mode = fail_closed_mode
        self.revoke_on_seq_error = revoke_on_seq_error
        self._clock_ms = clock_ms or (lambda: time.time() * 1000.0)
        self._lock = threading.RLock()
        self._closed = False

        self._node = _MutableNodeState(group_id=group_id, edge_node_id=edge_node_id)
        self._devices: dict[str, _MutableDeviceState] = {}
        if device_id is not None:
            self._devices[device_id] = _MutableDeviceState(
                group_id=group_id,
                edge_node_id=edge_node_id,
                device_id=device_id,
            )

        self._rejection_log: list[tuple[str, str]] = []
        self._revocation_callbacks: list[Callable[[LeaseRevocationEvent], None]] = []

        node_filter = f"{SPARKPLUG_NAMESPACE}/{group_id}/+/{edge_node_id}"
        dev_filter = f"{SPARKPLUG_NAMESPACE}/{group_id}/+/{edge_node_id}/+"
        self._sub_ids: tuple[str, ...] = (
            broker.subscribe(node_filter, self._on_broker_message),
            broker.subscribe(dev_filter, self._on_broker_message),
        )

    @property
    def node_state(self) -> SparkplugNodeState:
        """Return an immutable snapshot of the tracked EoN node state."""
        with self._lock:
            return self._node.snapshot()

    @property
    def rejection_log(self) -> tuple[tuple[str, str], ...]:
        """Return tuple of ``(topic_str, reason)`` for rejected inbound messages."""
        with self._lock:
            return tuple(self._rejection_log)

    def device_state(self, device_id: str) -> SparkplugDeviceState | None:
        """Return an immutable snapshot of a tracked device's state, or None."""
        with self._lock:
            dev = self._devices.get(device_id)
            return dev.snapshot() if dev is not None else None

    def on_lease_revoked(
        self, callback: Callable[[LeaseRevocationEvent], None]
    ) -> None:
        """Register a listener invoked immediately upon NDEATH/DDEATH revocation."""
        if not callable(callback):
            raise TypeError("callback must be callable")
        with self._lock:
            self._revocation_callbacks.append(callback)

    def is_online(self, device_id: str | None = None) -> bool:
        """Return True if the EoN node (and optional device) is online."""
        target_dev = device_id if device_id is not None else self.device_id
        with self._lock:
            if self._closed or not self._node.online:
                return False
            if target_dev is None:
                return True
            dev = self._devices.get(target_dev)
            return dev is not None and dev.online

    def has_active_lease(self, device_id: str | None = None) -> bool:
        """Return True if the EoN node (and optional device) holds an active lease."""
        target_dev = device_id if device_id is not None else self.device_id
        with self._lock:
            if self._closed or not (self._node.online and self._node.lease_active):
                return False
            if target_dev is None:
                return True
            dev = self._devices.get(target_dev)
            return dev is not None and dev.online and dev.lease_active

    def _on_broker_message(self, message: SparkplugMessage) -> None:
        self.ingest(message)

    def _record_rejection(self, message: SparkplugMessage, reason: str) -> bool:
        self._node.rejected_messages += 1
        self._rejection_log.append((message.topic.to_topic_str(), reason))
        return False

    def _validate_and_advance_seq(self, message: SparkplugMessage) -> bool:
        if message.seq is None:
            return self._record_rejection(message, "missing_seq")
        if self._node.last_seq is None:
            return self._record_rejection(message, "no_birth_seq")
        expected = (self._node.last_seq + 1) % SEQ_MODULUS
        if message.seq != expected:
            self._record_rejection(
                message, f"seq_out_of_order:expected={expected}:got={message.seq}"
            )
            if self.revoke_on_seq_error:
                self._node.online = False
                self._node.lease_active = False
                self._node.revoked_reason = "seq_out_of_order"
                for dev in self._devices.values():
                    dev.online = False
                    dev.lease_active = False
                    dev.revoked_reason = "parent_seq_out_of_order"
            return False
        if self._node.last_seq == SEQ_MODULUS - 1 and message.seq == 0:
            self._node.seq_wraparounds += 1
        self._node.last_seq = message.seq
        return True

    def ingest(self, message: SparkplugMessage) -> bool:
        """Process a SparkplugMessage according to Sparkplug B lifecycle rules.

        Returns True if the message was accepted and applied to state, or False
        if it was rejected (e.g., stale bdSeq, out-of-order seq, offline node).
        """
        topic = message.topic
        if topic.group_id != self.group_id or topic.edge_node_id != self.edge_node_id:
            return False
        if topic.message_type.is_command:
            return True

        revocation_events: list[LeaseRevocationEvent] = []
        with self._lock:
            if self._closed:
                return False

            mtype = topic.message_type
            if mtype is SparkplugMessageType.NBIRTH:
                accepted = self._handle_nbirth(message)
            elif mtype is SparkplugMessageType.NDEATH:
                accepted = self._handle_ndeath(message, revocation_events)
            elif mtype is SparkplugMessageType.NDATA:
                accepted = self._handle_ndata(message)
            elif mtype is SparkplugMessageType.DBIRTH:
                accepted = self._handle_dbirth(message)
            elif mtype is SparkplugMessageType.DDEATH:
                accepted = self._handle_ddeath(message, revocation_events)
            elif mtype is SparkplugMessageType.DDATA:
                accepted = self._handle_ddata(message)
            else:
                accepted = False

            callbacks = tuple(self._revocation_callbacks)

        for event in revocation_events:
            for cb in callbacks:
                cb(event)
        return accepted

    def _handle_nbirth(self, message: SparkplugMessage) -> bool:
        if message.bd_seq is None:
            return self._record_rejection(message, "missing_nbirth_bd_seq")
        if (
            self._node.highest_bd_seq is not None
            and message.bd_seq <= self._node.highest_bd_seq
        ):
            return self._record_rejection(message, "stale_bd_seq")

        birth_seq = 0 if message.seq is None else message.seq
        if birth_seq != 0:
            return self._record_rejection(message, f"invalid_nbirth_seq:{birth_seq}")

        self._node.online = True
        self._node.lease_active = True
        self._node.active_bd_seq = message.bd_seq
        self._node.highest_bd_seq = message.bd_seq
        self._node.last_seq = 0
        self._node.last_timestamp_ms = message.timestamp_ms
        self._node.revoked_reason = None
        self._node.metrics = dict(message.metrics)

        # Devices must emit a fresh DBIRTH after an EoN node rebirth.
        for dev in self._devices.values():
            dev.online = False
            dev.lease_active = False
            dev.revoked_reason = "awaiting_dbirth_after_nbirth"
        return True

    def _handle_ndeath(
        self,
        message: SparkplugMessage,
        revocation_events: list[LeaseRevocationEvent],
    ) -> bool:
        if (
            message.bd_seq is not None
            and self._node.active_bd_seq is not None
            and message.bd_seq < self._node.active_bd_seq
        ):
            return self._record_rejection(message, "stale_ndeath_bd_seq")

        self._node.online = False
        self._node.lease_active = False
        self._node.revoked_reason = "ndeath_received"
        self._node.last_timestamp_ms = message.timestamp_ms
        if message.bd_seq is not None:
            if (
                self._node.highest_bd_seq is None
                or message.bd_seq > self._node.highest_bd_seq
            ):
                self._node.highest_bd_seq = message.bd_seq

        revocation_events.append(
            LeaseRevocationEvent(
                group_id=self.group_id,
                edge_node_id=self.edge_node_id,
                device_id=None,
                bd_seq=message.bd_seq,
                reason="ndeath_received",
                timestamp_ms=message.timestamp_ms,
            )
        )

        for dev in self._devices.values():
            dev.online = False
            dev.lease_active = False
            dev.revoked_reason = "parent_ndeath"
            revocation_events.append(
                LeaseRevocationEvent(
                    group_id=self.group_id,
                    edge_node_id=self.edge_node_id,
                    device_id=dev.device_id,
                    bd_seq=message.bd_seq,
                    reason="parent_ndeath",
                    timestamp_ms=message.timestamp_ms,
                )
            )
        return True

    def _handle_ndata(self, message: SparkplugMessage) -> bool:
        if not (self._node.online and self._node.lease_active):
            return self._record_rejection(message, "node_offline")
        if not self._validate_and_advance_seq(message):
            return False
        self._node.last_timestamp_ms = message.timestamp_ms
        self._node.metrics.update(message.metrics)
        return True

    def _handle_dbirth(self, message: SparkplugMessage) -> bool:
        if not (self._node.online and self._node.lease_active):
            return self._record_rejection(message, "node_offline")
        device_id = message.topic.device_id
        assert device_id is not None

        dev = self._devices.get(device_id)
        effective_bd_seq = (
            message.bd_seq
            if message.bd_seq is not None
            else self._node.active_bd_seq
        )
        if effective_bd_seq is None:
            return self._record_rejection(message, "missing_dbirth_bd_seq")

        if (
            dev is not None
            and dev.highest_bd_seq is not None
            and effective_bd_seq <= dev.highest_bd_seq
        ):
            return self._record_rejection(message, "stale_device_bd_seq")

        if not self._validate_and_advance_seq(message):
            return False

        if dev is None:
            dev = _MutableDeviceState(
                group_id=self.group_id,
                edge_node_id=self.edge_node_id,
                device_id=device_id,
            )
            self._devices[device_id] = dev

        dev.online = True
        dev.lease_active = True
        dev.active_bd_seq = effective_bd_seq
        dev.highest_bd_seq = effective_bd_seq
        dev.last_timestamp_ms = message.timestamp_ms
        dev.revoked_reason = None
        dev.metrics = dict(message.metrics)
        return True

    def _handle_ddeath(
        self,
        message: SparkplugMessage,
        revocation_events: list[LeaseRevocationEvent],
    ) -> bool:
        device_id = message.topic.device_id
        assert device_id is not None

        dev = self._devices.get(device_id)
        if dev is None:
            dev = _MutableDeviceState(
                group_id=self.group_id,
                edge_node_id=self.edge_node_id,
                device_id=device_id,
            )
            self._devices[device_id] = dev

        if (
            message.bd_seq is not None
            and dev.active_bd_seq is not None
            and message.bd_seq < dev.active_bd_seq
        ):
            return self._record_rejection(message, "stale_ddeath_bd_seq")

        if self._node.online and message.seq is not None:
            expected = (
                (self._node.last_seq + 1) % SEQ_MODULUS
                if self._node.last_seq is not None
                else None
            )
            if message.seq == expected:
                if self._node.last_seq == SEQ_MODULUS - 1 and message.seq == 0:
                    self._node.seq_wraparounds += 1
                self._node.last_seq = message.seq

        dev.online = False
        dev.lease_active = False
        dev.revoked_reason = "ddeath_received"
        dev.last_timestamp_ms = message.timestamp_ms
        if message.bd_seq is not None:
            if dev.highest_bd_seq is None or message.bd_seq > dev.highest_bd_seq:
                dev.highest_bd_seq = message.bd_seq

        revocation_events.append(
            LeaseRevocationEvent(
                group_id=self.group_id,
                edge_node_id=self.edge_node_id,
                device_id=device_id,
                bd_seq=message.bd_seq,
                reason="ddeath_received",
                timestamp_ms=message.timestamp_ms,
            )
        )
        return True

    def _handle_ddata(self, message: SparkplugMessage) -> bool:
        if not (self._node.online and self._node.lease_active):
            return self._record_rejection(message, "node_offline")
        device_id = message.topic.device_id
        assert device_id is not None
        dev = self._devices.get(device_id)
        if dev is None or not (dev.online and dev.lease_active):
            return self._record_rejection(message, "device_offline")
        if not self._validate_and_advance_seq(message):
            return False
        dev.last_timestamp_ms = message.timestamp_ms
        dev.metrics.update(message.metrics)
        return True

    def _require_online_lease(self, device_id: str | None = None) -> tuple[str | None, int | None]:
        target_dev = device_id if device_id is not None else self.device_id
        with self._lock:
            if self._closed:
                raise SparkplugOfflineError(
                    f"SparkplugAdapter for {self.edge_node_id} is closed",
                    edge_node_id=self.edge_node_id,
                    device_id=target_dev,
                    reason="adapter_closed",
                )
            if not (self._node.online and self._node.lease_active):
                reason = self._node.revoked_reason or "node_offline"
                raise SparkplugOfflineError(
                    f"EoN node {self.edge_node_id} is offline/revoked ({reason})",
                    edge_node_id=self.edge_node_id,
                    device_id=target_dev,
                    reason=reason,
                )
            if target_dev is not None:
                dev = self._devices.get(target_dev)
                if dev is None or not (dev.online and dev.lease_active):
                    reason = (
                        dev.revoked_reason
                        if dev is not None and dev.revoked_reason
                        else "device_offline"
                    )
                    raise SparkplugOfflineError(
                        f"Device {self.edge_node_id}/{target_dev} is offline/revoked ({reason})",
                        edge_node_id=self.edge_node_id,
                        device_id=target_dev,
                        reason=reason,
                    )
                return target_dev, dev.active_bd_seq
            return None, self._node.active_bd_seq

    def send_command(
        self,
        metrics: Mapping[str, Any],
        *,
        device_id: str | None = None,
    ) -> SparkplugMessage:
        """Publish an NCMD or DCMD to the broker; fail closed if offline or revoked."""
        target_dev, active_bd_seq = self._require_online_lease(device_id)
        if target_dev is None:
            topic = SparkplugTopic(
                group_id=self.group_id,
                message_type=SparkplugMessageType.NCMD,
                edge_node_id=self.edge_node_id,
            )
        else:
            topic = SparkplugTopic(
                group_id=self.group_id,
                message_type=SparkplugMessageType.DCMD,
                edge_node_id=self.edge_node_id,
                device_id=target_dev,
            )
        cmd_msg = SparkplugMessage(
            topic=topic,
            metrics=dict(metrics),
            timestamp_ms=float(self._clock_ms()),
            bd_seq=active_bd_seq,
        )
        self.broker.publish(cmd_msg)
        return cmd_msg

    def _make_sentinel_observation(
        self,
        *,
        observation_id: str,
        target_position: float,
        reason: str,
    ) -> Observation:
        return Observation(
            observation_id=observation_id,
            asset_id=self.asset_id,
            timestamp_ms=float("nan"),
            position=0.0,
            velocity=0.0,
            target_position=float(target_position),
            temperature_c=self.default_temperature_c,
            metadata={
                "backend": "mqtt_sparkplug",
                "group_id": self.group_id,
                "edge_node_id": self.edge_node_id,
                "device_id": self.device_id,
                "online": False,
                "lease_active": False,
                "fail_closed": True,
                "fault_reason": reason,
            },
        )

    def observe(self, *, observation_id: str, target_position: float) -> Observation:
        """Translate latest Sparkplug B node/device telemetry into an Observation."""
        try:
            target_dev, active_bd_seq = self._require_online_lease(self.device_id)
            with self._lock:
                if target_dev is not None:
                    dev = self._devices[target_dev]
                    metrics = dict(dev.metrics)
                    ts_ms = dev.last_timestamp_ms
                else:
                    metrics = dict(self._node.metrics)
                    ts_ms = self._node.last_timestamp_ms
                last_seq = self._node.last_seq

            if "safety_ok" in metrics:
                safety_val = metrics["safety_ok"]
                if not isinstance(safety_val, bool) or not safety_val:
                    raise SparkplugOfflineError(
                        f"Safety interlock tripped on {self.edge_node_id}",
                        edge_node_id=self.edge_node_id,
                        device_id=target_dev,
                        reason="safety_interlock_tripped",
                    )

            position = _extract_finite_float(metrics, "position")
            velocity = _extract_finite_float(metrics, "velocity")
            temperature_c = (
                _extract_finite_float(metrics, "temperature_c")
                if "temperature_c" in metrics
                else self.default_temperature_c
            )
            timestamp_ms = (
                float(ts_ms) if ts_ms is not None else float(self._clock_ms())
            )
            return Observation(
                observation_id=observation_id,
                asset_id=self.asset_id,
                timestamp_ms=timestamp_ms,
                position=position,
                velocity=velocity,
                target_position=float(target_position),
                temperature_c=temperature_c,
                metadata={
                    "backend": "mqtt_sparkplug",
                    "group_id": self.group_id,
                    "edge_node_id": self.edge_node_id,
                    "device_id": target_dev,
                    "bd_seq": active_bd_seq,
                    "seq": last_seq,
                    "online": True,
                    "lease_active": True,
                    "fail_closed": False,
                },
            )
        except SparkplugError as err:
            if self.fail_closed_mode == "sentinel":
                reason = getattr(err, "reason", str(err))
                return self._make_sentinel_observation(
                    observation_id=observation_id,
                    target_position=target_position,
                    reason=reason,
                )
            raise

    def apply(self, command: CommandEnvelope) -> CommandAck:
        """Apply a CommandEnvelope over NCMD/DCMD with fail-closed lease enforcement."""
        t0_ns = time.monotonic_ns()
        now_ms = float(self._clock_ms())

        def _reject() -> CommandAck:
            return CommandAck(
                session_id=command.session_id,
                sequence=command.sequence,
                observation_id=command.observation_id,
                asset_id=command.asset_id,
                status="rejected",
                action=command.action,
                applied_at_ms=float(self._clock_ms()),
                transport_rtt_ms=round((time.monotonic_ns() - t0_ns) / 1_000_000.0, 4),
            )

        if command.asset_id != self.asset_id:
            return _reject()
        if not math.isfinite(command.deadline_ms) or now_ms > command.deadline_ms:
            return _reject()

        try:
            self.send_command(
                {
                    "session_id": command.session_id,
                    "command_sequence": command.sequence,
                    "observation_id": command.observation_id,
                    "asset_id": command.asset_id,
                    "action": list(command.action),
                    "deadline_ms": command.deadline_ms,
                },
                device_id=self.device_id,
            )
        except SparkplugOfflineError:
            return _reject()

        return CommandAck(
            session_id=command.session_id,
            sequence=command.sequence,
            observation_id=command.observation_id,
            asset_id=command.asset_id,
            status="applied",
            action=command.action,
            applied_at_ms=float(self._clock_ms()),
            transport_rtt_ms=round((time.monotonic_ns() - t0_ns) / 1_000_000.0, 4),
        )

    def close(self) -> None:
        """Unsubscribe from the broker and revoke local lease state."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._node.online = False
            self._node.lease_active = False
            self._node.revoked_reason = "adapter_closed"
            for dev in self._devices.values():
                dev.online = False
                dev.lease_active = False
                dev.revoked_reason = "adapter_closed"
            sub_ids = self._sub_ids
            self._sub_ids = ()
        for sub_id in sub_ids:
            self.broker.unsubscribe(sub_id)
