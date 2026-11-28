"""Thread-safe idempotency and payload-drift store keyed by (tenant_id, idempotency_key).

Provides canonical SHA-256 payload hashing, monotonic TTL expiry, tenant isolation,
in-flight single-flight coalescing for concurrent retries, and fail-closed
``PayloadDriftError`` detection when an idempotency key is replayed with an
altered payload.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
import hashlib
import json
import math
import threading
import time
from typing import Any, Callable, TypeVar

T = TypeVar("T")


class PayloadDriftError(ValueError):
    """Raised when an existing idempotency key is replayed with a different payload."""

    def __init__(
        self,
        tenant_id: str,
        idempotency_key: str,
        expected_hash: str,
        actual_hash: str,
    ) -> None:
        self.tenant_id = tenant_id
        self.idempotency_key = idempotency_key
        self.expected_hash = expected_hash
        self.actual_hash = actual_hash
        super().__init__(
            f"Payload drift detected for tenant={tenant_id!r}, "
            f"key={idempotency_key!r}: expected sha256={expected_hash}, "
            f"got sha256={actual_hash}"
        )


def canonical_payload_hash(payload: Any) -> str:
    """Return the canonical SHA-256 hex digest of a JSON-serializable payload.

    Keys are sorted recursively and insignificant whitespace is stripped so
    semantically equivalent mappings produce identical hashes. Non-finite
    floats (NaN, Infinity) are rejected fail-closed.
    """
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class IdempotencyRecord:
    """Immutable snapshot of a committed idempotent execution."""

    tenant_id: str
    idempotency_key: str
    payload_hash: str
    result: Any
    created_at: float
    expires_at: float
    replay_count: int = 0

    def is_expired(self, now: float) -> bool:
        """Return True fail-closed if ``now`` is non-finite or at/past expiry."""
        if not math.isfinite(now):
            return True
        return now >= self.expires_at


@dataclass
class _InFlight:
    """Coordination state for an in-progress execution of a composite key."""

    payload_hash: str
    done: threading.Event = field(default_factory=threading.Event)
    result: Any = None
    error: BaseException | None = None


def _validate_identifier(name: str, value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _validate_ttl(ttl_seconds: float) -> float:
    if not isinstance(ttl_seconds, (int, float)) or isinstance(ttl_seconds, bool):
        raise ValueError("ttl_seconds must be a finite positive number")
    if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be a finite positive number")
    return float(ttl_seconds)


class IdempotencyStore:
    """Thread-safe idempotency & payload-drift store keyed by ``(tenant_id, key)``.

    Invariants:
    - All entries are strictly isolated by ``(tenant_id, idempotency_key)``.
    - Identical retries within the TTL window return the cached result without
      re-executing ``fn``.
    - Concurrent duplicate calls for the same ``(tenant_id, key)`` coalesce onto
      a single in-flight execution so ``fn`` runs at most once; calls for
      different keys or tenants execute concurrently without blocking each other.
    - Replaying an active or in-flight key with a payload whose canonical
      SHA-256 hash differs raises ``PayloadDriftError`` (hard error).
    - Failed executions (where ``fn`` raises) are not cached, allowing safe
      subsequent retries.
    """

    def __init__(
        self,
        default_ttl_seconds: float = 3600.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._default_ttl_seconds = _validate_ttl(default_ttl_seconds)
        self._clock = clock
        self._lock = threading.Lock()
        self._records: dict[tuple[str, str], IdempotencyRecord] = {}
        self._inflight: dict[tuple[str, str], _InFlight] = {}

    @property
    def default_ttl_seconds(self) -> float:
        """Return the store's default TTL in seconds."""
        return self._default_ttl_seconds

    def execute_once(
        self,
        tenant_id: str,
        key: str,
        payload: Any,
        fn: Callable[[], T],
        *,
        ttl_seconds: float | None = None,
    ) -> T:
        """Atomically execute ``fn`` once per ``(tenant_id, key)`` within TTL.

        - If an unexpired record exists with a matching canonical payload hash,
          returns the cached result without invoking ``fn``.
        - If an unexpired record or in-flight call exists with a different
          payload hash, raises ``PayloadDriftError``.
        - If an identical call is currently in-flight, waits for it to finish
          and returns its result (or re-raises its exception).
        - Otherwise executes ``fn()``, caches the result for ``ttl_seconds``
          (or ``default_ttl_seconds``), and returns it.
        """
        _validate_identifier("tenant_id", tenant_id)
        _validate_identifier("key", key)
        effective_ttl = (
            self._default_ttl_seconds
            if ttl_seconds is None
            else _validate_ttl(ttl_seconds)
        )
        payload_hash = canonical_payload_hash(payload)
        composite_key = (tenant_id, key)

        wait_target: _InFlight | None = None
        leader_flight: _InFlight | None = None

        with self._lock:
            now = self._clock()
            existing = self._records.get(composite_key)
            if existing is not None:
                if existing.is_expired(now):
                    del self._records[composite_key]
                else:
                    if existing.payload_hash != payload_hash:
                        raise PayloadDriftError(
                            tenant_id=tenant_id,
                            idempotency_key=key,
                            expected_hash=existing.payload_hash,
                            actual_hash=payload_hash,
                        )
                    self._records[composite_key] = replace(
                        existing,
                        replay_count=existing.replay_count + 1,
                    )
                    return existing.result

            inflight = self._inflight.get(composite_key)
            if inflight is not None:
                if inflight.payload_hash != payload_hash:
                    raise PayloadDriftError(
                        tenant_id=tenant_id,
                        idempotency_key=key,
                        expected_hash=inflight.payload_hash,
                        actual_hash=payload_hash,
                    )
                wait_target = inflight
            else:
                leader_flight = _InFlight(payload_hash=payload_hash)
                self._inflight[composite_key] = leader_flight

        if wait_target is not None:
            wait_target.done.wait()
            if wait_target.error is not None:
                raise wait_target.error
            with self._lock:
                committed = self._records.get(composite_key)
                if committed is not None and committed.payload_hash == payload_hash:
                    self._records[composite_key] = replace(
                        committed,
                        replay_count=committed.replay_count + 1,
                    )
            return wait_target.result

        assert leader_flight is not None
        try:
            result = fn()
        except BaseException as exc:
            with self._lock:
                leader_flight.error = exc
                self._inflight.pop(composite_key, None)
                leader_flight.done.set()
            raise

        with self._lock:
            completed_at = self._clock()
            record = IdempotencyRecord(
                tenant_id=tenant_id,
                idempotency_key=key,
                payload_hash=payload_hash,
                result=result,
                created_at=completed_at,
                expires_at=completed_at + effective_ttl,
                replay_count=0,
            )
            self._records[composite_key] = record
            leader_flight.result = result
            self._inflight.pop(composite_key, None)
            leader_flight.done.set()

        return result

    def get(self, tenant_id: str, key: str) -> IdempotencyRecord | None:
        """Return the active ``IdempotencyRecord`` for ``(tenant_id, key)``, or None."""
        _validate_identifier("tenant_id", tenant_id)
        _validate_identifier("key", key)
        composite_key = (tenant_id, key)
        with self._lock:
            now = self._clock()
            record = self._records.get(composite_key)
            if record is None:
                return None
            if record.is_expired(now):
                del self._records[composite_key]
                return None
            return record

    def delete(self, tenant_id: str, key: str) -> bool:
        """Delete a stored record for ``(tenant_id, key)``. Return True if removed."""
        _validate_identifier("tenant_id", tenant_id)
        _validate_identifier("key", key)
        with self._lock:
            return self._records.pop((tenant_id, key), None) is not None

    def purge_expired(self) -> int:
        """Remove all expired records and return the number of purged entries."""
        with self._lock:
            now = self._clock()
            expired_keys = [
                k for k, rec in self._records.items() if rec.is_expired(now)
            ]
            for k in expired_keys:
                del self._records[k]
            return len(expired_keys)

    def size(self) -> int:
        """Return the count of currently active (non-expired) records."""
        with self._lock:
            now = self._clock()
            return sum(
                1 for rec in self._records.values() if not rec.is_expired(now)
            )
