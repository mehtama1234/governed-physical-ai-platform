"""Stream 42 (sys-memory-pool-zeroalloc): Pre-allocated zero-allocation telemetry ring buffer.

Provides a fixed-capacity Struct-of-Arrays (SoA) ring buffer backed by Python
``array.array`` contiguous C buffers (``'q'`` for signed 64-bit integers and
``'d'`` for IEEE-754 float64 values) so hot-loop control telemetry writes
incur zero per-step list, dict, or object heap growth.
"""

from __future__ import annotations

from array import array
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class TelemetrySample:
    """Single decoded control-loop telemetry record (allocated only on read paths)."""

    timestamp_ns: int
    position: float
    velocity: float
    action: float
    status_code: int


class TelemetryRingBuffer:
    """Fixed-capacity, pre-allocated ring buffer for hot-loop control telemetry.

    Storage is allocated once at initialization across five contiguous
    ``array.array`` buffers (``timestamp_ns``, ``position``, ``velocity``,
    ``action``, ``status_code``). Subsequent ``push()`` calls overwrite slots
    in place without growing Python containers or allocating per-step objects.
    """

    __slots__ = (
        "_capacity",
        "_timestamps",
        "_positions",
        "_velocities",
        "_actions",
        "_status_codes",
        "_head",
        "_size",
        "_total_pushed",
        "_overwrite_count",
    )

    def __init__(self, capacity: int) -> None:
        if isinstance(capacity, bool) or not isinstance(capacity, int) or capacity <= 0:
            raise ValueError(f"capacity must be a positive integer, got {capacity!r}")

        self._capacity: int = capacity
        self._timestamps: array = array("q", [0]) * capacity
        self._positions: array = array("d", [0.0]) * capacity
        self._velocities: array = array("d", [0.0]) * capacity
        self._actions: array = array("d", [0.0]) * capacity
        self._status_codes: array = array("q", [0]) * capacity

        self._head: int = 0
        self._size: int = 0
        self._total_pushed: int = 0
        self._overwrite_count: int = 0

    @property
    def capacity(self) -> int:
        """Maximum number of telemetry records retained before wraparound."""
        return self._capacity

    @property
    def is_empty(self) -> bool:
        """Return True if no unread telemetry records are currently stored."""
        return self._size == 0

    @property
    def is_full(self) -> bool:
        """Return True if the buffer is at capacity and the next push overwrites."""
        return self._size == self._capacity

    @property
    def total_pushed(self) -> int:
        """Total number of ``push()`` calls recorded since creation."""
        return self._total_pushed

    @property
    def overwrite_count(self) -> int:
        """Total number of oldest records overwritten due to wraparound."""
        return self._overwrite_count

    @property
    def allocated_bytes(self) -> int:
        """Total contiguous backing-store bytes across all five typed arrays."""
        return (
            len(self._timestamps) * self._timestamps.itemsize
            + len(self._positions) * self._positions.itemsize
            + len(self._velocities) * self._velocities.itemsize
            + len(self._actions) * self._actions.itemsize
            + len(self._status_codes) * self._status_codes.itemsize
        )

    def __len__(self) -> int:
        return self._size

    def push(
        self,
        timestamp_ns: int,
        position: float,
        velocity: float,
        action: float,
        status_code: int = 0,
    ) -> None:
        """Write one telemetry sample into the next pre-allocated slot in O(1)."""
        idx = self._head
        self._timestamps[idx] = timestamp_ns
        self._positions[idx] = position
        self._velocities[idx] = velocity
        self._actions[idx] = action
        self._status_codes[idx] = status_code

        next_head = idx + 1
        if next_head == self._capacity:
            next_head = 0
        self._head = next_head

        if self._size < self._capacity:
            self._size += 1
        else:
            self._overwrite_count += 1
        self._total_pushed += 1

    def _read_slot(self, idx: int) -> TelemetrySample:
        return TelemetrySample(
            timestamp_ns=self._timestamps[idx],
            position=self._positions[idx],
            velocity=self._velocities[idx],
            action=self._actions[idx],
            status_code=self._status_codes[idx],
        )

    def latest(self) -> TelemetrySample | None:
        """Return the most recently pushed sample, or ``None`` if empty."""
        if self._size == 0:
            return None
        idx = self._head - 1
        if idx < 0:
            idx = self._capacity - 1
        return self._read_slot(idx)

    def window(self, n: int) -> list[TelemetrySample]:
        """Return up to the most recent ``n`` samples in chronological (FIFO) order."""
        if isinstance(n, bool) or not isinstance(n, int) or n < 0:
            raise ValueError(f"window size n must be a non-negative integer, got {n!r}")
        if n == 0 or self._size == 0:
            return []

        count = n if n < self._size else self._size
        cap = self._capacity
        start = (self._head - count) % cap
        out: list[TelemetrySample] = []
        idx = start
        for _ in range(count):
            out.append(self._read_slot(idx))
            idx += 1
            if idx == cap:
                idx = 0
        return out

    def drain(self) -> list[TelemetrySample]:
        """Return all buffered samples in chronological (FIFO) order and clear the ring.

        The pre-allocated backing arrays remain intact with unchanged capacity,
        and cumulative counters (``overwrite_count``, ``total_pushed``) are preserved.
        """
        if self._size == 0:
            return []
        samples = self.window(self._size)
        self._head = 0
        self._size = 0
        return samples
