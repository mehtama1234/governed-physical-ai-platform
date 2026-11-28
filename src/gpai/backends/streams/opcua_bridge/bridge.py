"""Industrial OPC UA node, subscription, and quality-propagating state bridge.

Translates OPC UA node readings into canonical ``gpai.contracts.Observation``
objects while strictly enforcing IEC 62541 StatusCode quality semantics:
- ``GOOD`` (0x00000000): valid reading, propagated in observation metadata.
- ``UNCERTAIN`` (0x40000000): fails closed when ``strict_quality=True``;
  permitted with explicit quality propagation when ``strict_quality=False``.
- ``BAD`` (0x80000000, or any reserved severity): always fails closed on
  critical nodes (position, velocity, safety), either raising
  ``OPCUAQualityError`` or returning a safe-fallback sentinel ``Observation``
  whose non-finite timestamp deterministically triggers ``ActionGateway``
  fallback.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
import math
import threading
import time
from typing import Any, Callable, Sequence

from gpai.contracts import CommandAck, CommandEnvelope, Observation

_SEVERITY_MASK = 0xC0000000


class OPCUAQuality(IntEnum):
    """Top-two-bit OPC UA StatusCode severity classification (IEC 62541)."""

    GOOD = 0x00000000
    UNCERTAIN = 0x40000000
    BAD = 0x80000000

    @classmethod
    def from_status_code(cls, status_code: int) -> OPCUAQuality:
        """Classify any 32-bit OPC UA StatusCode; unknown/reserved fail closed as BAD."""
        if isinstance(status_code, bool) or not isinstance(status_code, int):
            return cls.BAD
        if status_code < 0 or status_code > 0xFFFFFFFF:
            return cls.BAD
        severity = status_code & _SEVERITY_MASK
        if severity == cls.GOOD:
            return cls.GOOD
        if severity == cls.UNCERTAIN:
            return cls.UNCERTAIN
        return cls.BAD

    @property
    def is_good(self) -> bool:
        return self is OPCUAQuality.GOOD

    @property
    def is_uncertain(self) -> bool:
        return self is OPCUAQuality.UNCERTAIN

    @property
    def is_bad(self) -> bool:
        return self is OPCUAQuality.BAD


class OPCUABridgeError(RuntimeError):
    """Base error for OPC UA state bridge operations."""


class OPCUAQualityError(OPCUABridgeError):
    """Raised when an OPC UA node violates fail-closed quality or safety policy."""

    def __init__(
        self,
        message: str,
        *,
        node_id: str,
        status_code: int,
        quality: OPCUAQuality,
        reason: str,
    ) -> None:
        super().__init__(message)
        self.node_id = node_id
        self.status_code = int(status_code)
        self.quality = quality
        self.reason = reason


class OPCUANodeNotFoundError(OPCUABridgeError):
    """Raised when a requested OPC UA node ID does not exist in the store."""

    def __init__(self, node_id: str) -> None:
        super().__init__(f"OPC UA node not found: {node_id}")
        self.node_id = node_id


class OPCUAWriteError(OPCUABridgeError):
    """Raised when an OPC UA write or read-back parity check fails."""

    def __init__(
        self,
        message: str,
        *,
        node_id: str,
        reason: str,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.node_id = node_id
        self.reason = reason
        self.status_code = status_code


@dataclass(frozen=True)
class OPCUANodeValue:
    """Immutable snapshot of an OPC UA node value and its quality/timestamps."""

    node_id: str
    value: Any
    status_code: int = int(OPCUAQuality.GOOD)
    source_timestamp_ms: float = 0.0
    server_timestamp_ms: float = 0.0
    browse_name: str = ""
    parent_id: str | None = None
    writable: bool = False

    @property
    def quality(self) -> OPCUAQuality:
        return OPCUAQuality.from_status_code(self.status_code)


@dataclass(frozen=True)
class OPCUABrowseResult:
    """Metadata entry returned when browsing the OPC UA node address space."""

    node_id: str
    browse_name: str
    parent_id: str | None
    writable: bool
    quality: OPCUAQuality
    has_children: bool


@dataclass(frozen=True)
class OPCUASubscriptionEvent:
    """Notification emitted to subscription callbacks on node data/quality change."""

    subscription_id: str
    node_id: str
    old_value: OPCUANodeValue | None
    new_value: OPCUANodeValue
    sequence: int
    published_at_ms: float


@dataclass(frozen=True)
class OPCUANodeMap:
    """Mapping from logical plant signals to OPC UA NodeIds."""

    position: str = "ns=2;s=Cell.Position"
    velocity: str = "ns=2;s=Cell.Velocity"
    safety_ok: str = "ns=2;s=Cell.SafetyOK"
    temperature_c: str = "ns=2;s=Cell.TemperatureC"
    command_action: str = "ns=2;s=Cell.CommandAction"
    command_sequence: str = "ns=2;s=Cell.CommandSequence"


SubscriptionCallback = Callable[[OPCUASubscriptionEvent], None]


@dataclass
class _SubscriptionRecord:
    subscription_id: str
    node_ids: frozenset[str]
    callback: SubscriptionCallback
    sequence: int = 0


def _default_clock_ms() -> float:
    return time.monotonic() * 1000.0


class OPCUANodeStore:
    """Thread-safe in-memory OPC UA address space with browsing and subscriptions."""

    ROOT_NODE_ID = "i=84"

    def __init__(self, *, clock_ms: Callable[[], float] | None = None) -> None:
        self._clock_ms = clock_ms or _default_clock_ms
        self._lock = threading.RLock()
        self._nodes: dict[str, OPCUANodeValue] = {}
        self._children: dict[str | None, set[str]] = {}
        self._subscriptions: dict[str, _SubscriptionRecord] = {}
        self._next_sub_num = 1

    def register_node(
        self,
        node_id: str,
        initial_value: Any,
        *,
        status_code: int = int(OPCUAQuality.GOOD),
        browse_name: str = "",
        parent_id: str | None = ROOT_NODE_ID,
        writable: bool = False,
        source_timestamp_ms: float | None = None,
    ) -> OPCUANodeValue:
        if not node_id or not isinstance(node_id, str):
            raise ValueError("node_id must be a non-empty string")
        now_ms = float(self._clock_ms())
        src_ms = now_ms if source_timestamp_ms is None else float(source_timestamp_ms)
        node = OPCUANodeValue(
            node_id=node_id,
            value=initial_value,
            status_code=int(status_code),
            source_timestamp_ms=src_ms,
            server_timestamp_ms=now_ms,
            browse_name=browse_name or node_id,
            parent_id=parent_id,
            writable=bool(writable),
        )
        with self._lock:
            old = self._nodes.get(node_id)
            if old is not None and old.parent_id != parent_id:
                old_siblings = self._children.get(old.parent_id)
                if old_siblings is not None:
                    old_siblings.discard(node_id)
            self._nodes[node_id] = node
            self._children.setdefault(parent_id, set()).add(node_id)
            notifications = self._collect_notifications_locked(node_id, old, node, now_ms)
        self._dispatch(notifications)
        return node

    def has_node(self, node_id: str) -> bool:
        with self._lock:
            return node_id in self._nodes

    def node_ids(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._nodes))

    def read(self, node_id: str) -> OPCUANodeValue:
        with self._lock:
            node = self._nodes.get(node_id)
            if node is None:
                raise OPCUANodeNotFoundError(node_id)
            return node

    def read_many(self, node_ids: Sequence[str]) -> dict[str, OPCUANodeValue]:
        """Atomically snapshot multiple nodes under a single lock acquisition."""
        with self._lock:
            result: dict[str, OPCUANodeValue] = {}
            for node_id in node_ids:
                node = self._nodes.get(node_id)
                if node is None:
                    raise OPCUANodeNotFoundError(node_id)
                result[node_id] = node
            return result

    def write(
        self,
        node_id: str,
        value: Any,
        *,
        status_code: int | None = None,
        source_timestamp_ms: float | None = None,
        bypass_writable: bool = False,
    ) -> OPCUANodeValue:
        now_ms = float(self._clock_ms())
        with self._lock:
            old = self._nodes.get(node_id)
            if old is None:
                raise OPCUANodeNotFoundError(node_id)
            if not bypass_writable and not old.writable:
                raise OPCUAWriteError(
                    f"OPC UA node is read-only: {node_id}",
                    node_id=node_id,
                    reason="node_not_writable",
                    status_code=old.status_code,
                )
            new_status = old.status_code if status_code is None else int(status_code)
            src_ms = now_ms if source_timestamp_ms is None else float(source_timestamp_ms)
            updated = OPCUANodeValue(
                node_id=old.node_id,
                value=value,
                status_code=new_status,
                source_timestamp_ms=src_ms,
                server_timestamp_ms=now_ms,
                browse_name=old.browse_name,
                parent_id=old.parent_id,
                writable=old.writable,
            )
            self._nodes[node_id] = updated
            notifications = self._collect_notifications_locked(node_id, old, updated, now_ms)
        self._dispatch(notifications)
        return updated

    def set_quality(
        self,
        node_id: str,
        status_code: int,
        *,
        source_timestamp_ms: float | None = None,
    ) -> OPCUANodeValue:
        """Update only a node's OPC UA StatusCode (e.g., sensor quality fault)."""
        now_ms = float(self._clock_ms())
        with self._lock:
            old = self._nodes.get(node_id)
            if old is None:
                raise OPCUANodeNotFoundError(node_id)
            src_ms = now_ms if source_timestamp_ms is None else float(source_timestamp_ms)
            updated = OPCUANodeValue(
                node_id=old.node_id,
                value=old.value,
                status_code=int(status_code),
                source_timestamp_ms=src_ms,
                server_timestamp_ms=now_ms,
                browse_name=old.browse_name,
                parent_id=old.parent_id,
                writable=old.writable,
            )
            self._nodes[node_id] = updated
            notifications = self._collect_notifications_locked(node_id, old, updated, now_ms)
        self._dispatch(notifications)
        return updated

    def browse(
        self,
        parent_id: str = ROOT_NODE_ID,
        *,
        recursive: bool = False,
    ) -> list[OPCUABrowseResult]:
        """Browse child nodes under ``parent_id`` in deterministic sorted order."""
        with self._lock:
            results: list[OPCUABrowseResult] = []
            visited: set[str] = set()

            def _visit(pid: str) -> None:
                child_ids = sorted(self._children.get(pid, ()))
                for cid in child_ids:
                    if cid in visited:
                        continue
                    visited.add(cid)
                    node = self._nodes[cid]
                    has_children = bool(self._children.get(cid))
                    results.append(
                        OPCUABrowseResult(
                            node_id=node.node_id,
                            browse_name=node.browse_name,
                            parent_id=node.parent_id,
                            writable=node.writable,
                            quality=node.quality,
                            has_children=has_children,
                        )
                    )
                    if recursive and has_children:
                        _visit(cid)

            _visit(parent_id)
            return results

    def subscribe(
        self,
        node_ids: str | Sequence[str],
        callback: SubscriptionCallback,
        *,
        include_initial: bool = False,
    ) -> str:
        """Subscribe to data/quality changes on one or more nodes (or '*' wildcard)."""
        if isinstance(node_ids, str):
            targets = frozenset((node_ids,))
        else:
            targets = frozenset(node_ids)
        if not targets:
            raise ValueError("node_ids must be non-empty")
        if not callable(callback):
            raise TypeError("callback must be callable")

        initial_events: list[tuple[SubscriptionCallback, OPCUASubscriptionEvent]] = []
        now_ms = float(self._clock_ms())
        with self._lock:
            sub_id = f"sub-{self._next_sub_num:04d}"
            self._next_sub_num += 1
            record = _SubscriptionRecord(
                subscription_id=sub_id,
                node_ids=targets,
                callback=callback,
            )
            self._subscriptions[sub_id] = record
            if include_initial:
                matched = (
                    sorted(self._nodes)
                    if "*" in targets
                    else sorted(nid for nid in targets if nid in self._nodes)
                )
                for nid in matched:
                    record.sequence += 1
                    initial_events.append(
                        (
                            callback,
                            OPCUASubscriptionEvent(
                                subscription_id=sub_id,
                                node_id=nid,
                                old_value=None,
                                new_value=self._nodes[nid],
                                sequence=record.sequence,
                                published_at_ms=now_ms,
                            ),
                        )
                    )
        self._dispatch(initial_events)
        return sub_id

    def unsubscribe(self, subscription_id: str) -> bool:
        with self._lock:
            return self._subscriptions.pop(subscription_id, None) is not None

    def _collect_notifications_locked(
        self,
        node_id: str,
        old_value: OPCUANodeValue | None,
        new_value: OPCUANodeValue,
        now_ms: float,
    ) -> list[tuple[SubscriptionCallback, OPCUASubscriptionEvent]]:
        events: list[tuple[SubscriptionCallback, OPCUASubscriptionEvent]] = []
        for record in self._subscriptions.values():
            if "*" in record.node_ids or node_id in record.node_ids:
                record.sequence += 1
                events.append(
                    (
                        record.callback,
                        OPCUASubscriptionEvent(
                            subscription_id=record.subscription_id,
                            node_id=node_id,
                            old_value=old_value,
                            new_value=new_value,
                            sequence=record.sequence,
                            published_at_ms=now_ms,
                        ),
                    )
                )
        return events

    @staticmethod
    def _dispatch(
        events: Sequence[tuple[SubscriptionCallback, OPCUASubscriptionEvent]],
    ) -> None:
        for callback, event in events:
            callback(event)


def _extract_finite_float(node: OPCUANodeValue) -> float:
    val = node.value
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise OPCUAQualityError(
            f"OPC UA node {node.node_id} has non-numeric value: {val!r}",
            node_id=node.node_id,
            status_code=node.status_code,
            quality=node.quality,
            reason="non_numeric_value",
        )
    fval = float(val)
    if not math.isfinite(fval):
        raise OPCUAQualityError(
            f"OPC UA node {node.node_id} has non-finite value: {val!r}",
            node_id=node.node_id,
            status_code=node.status_code,
            quality=node.quality,
            reason="non_finite_value",
        )
    return fval


def _values_match(expected: Any, actual: Any, *, tolerance: float) -> bool:
    if isinstance(expected, bool) or isinstance(actual, bool):
        return isinstance(expected, bool) and isinstance(actual, bool) and expected == actual
    if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
        ef, af = float(expected), float(actual)
        if not (math.isfinite(ef) and math.isfinite(af)):
            return False
        return abs(ef - af) <= tolerance
    return expected == actual


class OPCUABridge:
    """Quality-enforcing OPC UA state bridge producing ``gpai.contracts.Observation``."""

    def __init__(
        self,
        store: OPCUANodeStore | None = None,
        *,
        asset_id: str = "hil-opcua-cell-01",
        node_map: OPCUANodeMap | None = None,
        strict_quality: bool = True,
        fail_closed_mode: str = "raise",
        default_temperature_c: float = 35.0,
        clock_ms: Callable[[], float] | None = None,
    ) -> None:
        if not asset_id:
            raise ValueError("asset_id must be non-empty")
        if fail_closed_mode not in ("raise", "sentinel"):
            raise ValueError("fail_closed_mode must be 'raise' or 'sentinel'")
        if not math.isfinite(default_temperature_c):
            raise ValueError("default_temperature_c must be finite")

        self.asset_id = asset_id
        self.node_map = node_map or OPCUANodeMap()
        self.strict_quality = bool(strict_quality)
        self.fail_closed_mode = fail_closed_mode
        self.default_temperature_c = float(default_temperature_c)
        self._clock_ms = clock_ms or _default_clock_ms
        self._owned_subscriptions: set[str] = set()

        if store is None:
            self.store = OPCUANodeStore(clock_ms=self._clock_ms)
            self._populate_default_nodes()
        else:
            self.store = store

    def _populate_default_nodes(self) -> None:
        folder_id = "ns=2;s=Cell"
        self.store.register_node(
            folder_id,
            None,
            browse_name="Cell",
            parent_id=OPCUANodeStore.ROOT_NODE_ID,
            writable=False,
        )
        self.store.register_node(
            self.node_map.position,
            0.0,
            browse_name="Position",
            parent_id=folder_id,
            writable=False,
        )
        self.store.register_node(
            self.node_map.velocity,
            0.0,
            browse_name="Velocity",
            parent_id=folder_id,
            writable=False,
        )
        self.store.register_node(
            self.node_map.safety_ok,
            True,
            browse_name="SafetyOK",
            parent_id=folder_id,
            writable=False,
        )
        self.store.register_node(
            self.node_map.temperature_c,
            self.default_temperature_c,
            browse_name="TemperatureC",
            parent_id=folder_id,
            writable=False,
        )
        self.store.register_node(
            self.node_map.command_action,
            0.0,
            browse_name="CommandAction",
            parent_id=folder_id,
            writable=True,
        )
        self.store.register_node(
            self.node_map.command_sequence,
            0,
            browse_name="CommandSequence",
            parent_id=folder_id,
            writable=True,
        )

    def check_quality(
        self,
        node_value: OPCUANodeValue,
        *,
        strict: bool | None = None,
    ) -> OPCUAQuality:
        """Validate node StatusCode under fail-closed quality policy."""
        strict_mode = self.strict_quality if strict is None else bool(strict)
        quality = node_value.quality
        if quality is OPCUAQuality.BAD:
            raise OPCUAQualityError(
                f"BAD quality (0x{node_value.status_code:08X}) on node {node_value.node_id}",
                node_id=node_value.node_id,
                status_code=node_value.status_code,
                quality=quality,
                reason="bad_quality",
            )
        if quality is OPCUAQuality.UNCERTAIN and strict_mode:
            raise OPCUAQualityError(
                f"UNCERTAIN quality (0x{node_value.status_code:08X}) rejected in strict mode "
                f"on node {node_value.node_id}",
                node_id=node_value.node_id,
                status_code=node_value.status_code,
                quality=quality,
                reason="uncertain_quality_strict",
            )
        return quality

    def _make_sentinel_observation(
        self,
        *,
        observation_id: str,
        target_position: float,
        err: OPCUAQualityError,
    ) -> Observation:
        """Build a fail-closed sentinel Observation that triggers ActionGateway fallback."""
        return Observation(
            observation_id=observation_id,
            asset_id=self.asset_id,
            timestamp_ms=float("nan"),
            position=0.0,
            velocity=0.0,
            target_position=float(target_position),
            temperature_c=self.default_temperature_c,
            metadata={
                "backend": "opcua_bridge",
                "fail_closed": True,
                "quality_fault": True,
                "opcua_quality": err.quality,
                "opcua_quality_name": err.quality.name,
                "fault_node_id": err.node_id,
                "fault_status_code": err.status_code,
                "fault_reason": err.reason,
                "strict_quality": self.strict_quality,
            },
        )

    def observe(self, *, observation_id: str, target_position: float) -> Observation:
        """Read OPC UA plant nodes and translate into a quality-verified Observation."""
        try:
            return self._observe_strict(
                observation_id=observation_id,
                target_position=target_position,
            )
        except OPCUAQualityError as err:
            if self.fail_closed_mode == "sentinel":
                return self._make_sentinel_observation(
                    observation_id=observation_id,
                    target_position=target_position,
                    err=err,
                )
            raise

    def _observe_strict(self, *, observation_id: str, target_position: float) -> Observation:
        critical_ids = (
            self.node_map.position,
            self.node_map.velocity,
            self.node_map.safety_ok,
        )
        has_temp = self.store.has_node(self.node_map.temperature_c)
        read_ids = critical_ids + ((self.node_map.temperature_c,) if has_temp else ())

        try:
            snapshot = self.store.read_many(read_ids)
        except OPCUANodeNotFoundError as exc:
            raise OPCUAQualityError(
                f"Critical OPC UA node missing: {exc.node_id}",
                node_id=exc.node_id,
                status_code=int(OPCUAQuality.BAD),
                quality=OPCUAQuality.BAD,
                reason="missing_node",
            ) from exc

        pos_node = snapshot[self.node_map.position]
        vel_node = snapshot[self.node_map.velocity]
        safety_node = snapshot[self.node_map.safety_ok]
        temp_node = snapshot.get(self.node_map.temperature_c)

        qualities: list[OPCUAQuality] = [
            self.check_quality(pos_node),
            self.check_quality(vel_node),
            self.check_quality(safety_node),
        ]
        if temp_node is not None:
            qualities.append(self.check_quality(temp_node))

        if not isinstance(safety_node.value, bool) or not safety_node.value:
            raise OPCUAQualityError(
                f"Safety interlock fault on node {safety_node.node_id}: {safety_node.value!r}",
                node_id=safety_node.node_id,
                status_code=safety_node.status_code,
                quality=safety_node.quality,
                reason="safety_interlock_tripped",
            )

        position = _extract_finite_float(pos_node)
        velocity = _extract_finite_float(vel_node)
        temperature_c = (
            _extract_finite_float(temp_node)
            if temp_node is not None
            else self.default_temperature_c
        )

        # Conservative timestamp: earliest critical source timestamp so stale sensors
        # cannot be masked by fresher sibling nodes.
        critical_timestamps = (
            pos_node.source_timestamp_ms,
            vel_node.source_timestamp_ms,
            safety_node.source_timestamp_ms,
        )
        if not all(math.isfinite(ts) for ts in critical_timestamps):
            raise OPCUAQualityError(
                "Non-finite source timestamp on critical OPC UA node",
                node_id=pos_node.node_id,
                status_code=int(OPCUAQuality.BAD),
                quality=OPCUAQuality.BAD,
                reason="non_finite_timestamp",
            )
        timestamp_ms = min(critical_timestamps)

        aggregate_quality = (
            OPCUAQuality.UNCERTAIN
            if any(q is OPCUAQuality.UNCERTAIN for q in qualities)
            else OPCUAQuality.GOOD
        )
        status_codes = {nid: int(nv.status_code) for nid, nv in snapshot.items()}

        return Observation(
            observation_id=observation_id,
            asset_id=self.asset_id,
            timestamp_ms=timestamp_ms,
            position=position,
            velocity=velocity,
            target_position=float(target_position),
            temperature_c=temperature_c,
            metadata={
                "backend": "opcua_bridge",
                "fail_closed": False,
                "quality_fault": False,
                "opcua_quality": aggregate_quality,
                "opcua_quality_name": aggregate_quality.name,
                "strict_quality": self.strict_quality,
                "safety_ok": True,
                "node_status_codes": status_codes,
            },
        )

    def write_back(
        self,
        node_id: str,
        value: Any,
        *,
        verify_quality: bool = True,
        tolerance: float = 1e-6,
        strict: bool | None = None,
    ) -> OPCUANodeValue:
        """Write to a writable OPC UA node and verify read-back quality and parity."""
        self.store.write(node_id, value)
        readback = self.store.read(node_id)
        if verify_quality:
            self.check_quality(readback, strict=strict)
        if not _values_match(value, readback.value, tolerance=tolerance):
            raise OPCUAWriteError(
                f"Write-back parity mismatch on {node_id}: wrote {value!r}, read {readback.value!r}",
                node_id=node_id,
                reason="write_back_parity_mismatch",
                status_code=readback.status_code,
            )
        return readback

    def apply(self, command: CommandEnvelope) -> CommandAck:
        """Apply a CommandEnvelope to OPC UA command nodes with quality & parity verification."""
        t0_ns = time.monotonic_ns()
        if command.asset_id != self.asset_id:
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

        try:
            safety_node = self.store.read(self.node_map.safety_ok)
            self.check_quality(safety_node)
            if not isinstance(safety_node.value, bool) or not safety_node.value:
                raise OPCUAQualityError(
                    f"Safety interlock fault on {safety_node.node_id}",
                    node_id=safety_node.node_id,
                    status_code=safety_node.status_code,
                    quality=safety_node.quality,
                    reason="safety_interlock_tripped",
                )
            cmd_val = float(command.action[0])
            action_rb = self.write_back(self.node_map.command_action, cmd_val, verify_quality=True)
            self.write_back(self.node_map.command_sequence, int(command.sequence), verify_quality=True)
        except OPCUABridgeError:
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

        applied_ms = float(self._clock_ms())
        rtt_ms = (time.monotonic_ns() - t0_ns) / 1_000_000.0
        return CommandAck(
            session_id=command.session_id,
            sequence=command.sequence,
            observation_id=command.observation_id,
            asset_id=command.asset_id,
            status="applied",
            action=(float(action_rb.value),),
            applied_at_ms=applied_ms,
            transport_rtt_ms=round(rtt_ms, 4),
        )

    def browse(
        self,
        parent_id: str = OPCUANodeStore.ROOT_NODE_ID,
        *,
        recursive: bool = False,
    ) -> list[OPCUABrowseResult]:
        return self.store.browse(parent_id, recursive=recursive)

    def subscribe(
        self,
        node_ids: str | Sequence[str],
        callback: SubscriptionCallback,
        *,
        include_initial: bool = False,
    ) -> str:
        sub_id = self.store.subscribe(node_ids, callback, include_initial=include_initial)
        self._owned_subscriptions.add(sub_id)
        return sub_id

    def unsubscribe(self, subscription_id: str) -> bool:
        self._owned_subscriptions.discard(subscription_id)
        return self.store.unsubscribe(subscription_id)

    def close(self) -> None:
        for sub_id in list(self._owned_subscriptions):
            self.store.unsubscribe(sub_id)
        self._owned_subscriptions.clear()
