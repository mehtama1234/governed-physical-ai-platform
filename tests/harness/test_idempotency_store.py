"""Unit tests for Wave 5 Stream 21: harness-idempotency-store."""

from __future__ import annotations

import threading
import unittest

from gpai.harness.streams.idempotency_store import (
    IdempotencyRecord,
    IdempotencyStore,
    PayloadDriftError,
    canonical_payload_hash,
)


class _FakeClock:
    """Deterministic monotonic clock for TTL testing."""

    def __init__(self, initial: float = 1000.0) -> None:
        self._now = initial

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now += seconds


class TestIdempotencyStore(unittest.TestCase):
    """Tests for thread-safe IdempotencyStore and payload-drift enforcement."""

    def test_identical_retry_executes_once_and_returns_cached_result(self) -> None:
        clock = _FakeClock()
        store = IdempotencyStore(default_ttl_seconds=60.0, clock=clock)
        call_count = 0

        def handler() -> dict[str, object]:
            nonlocal call_count
            call_count += 1
            return {"order_id": "ord-001", "attempt": call_count}

        payload_a = {"asset": "arm-1", "target": {"x": 1.5, "y": 2.0}}
        # Semantically identical payload with different dict key order
        payload_b = {"target": {"y": 2.0, "x": 1.5}, "asset": "arm-1"}

        first = store.execute_once("tenant-alpha", "req-1", payload_a, handler)
        second = store.execute_once("tenant-alpha", "req-1", payload_b, handler)

        self.assertEqual(call_count, 1)
        self.assertEqual(first, {"order_id": "ord-001", "attempt": 1})
        self.assertEqual(second, first)

        record = store.get("tenant-alpha", "req-1")
        self.assertIsInstance(record, IdempotencyRecord)
        assert record is not None
        self.assertEqual(record.payload_hash, canonical_payload_hash(payload_a))
        self.assertEqual(record.replay_count, 1)

    def test_cached_none_result_does_not_reexecute(self) -> None:
        clock = _FakeClock()
        store = IdempotencyStore(default_ttl_seconds=60.0, clock=clock)
        call_count = 0

        def handler() -> None:
            nonlocal call_count
            call_count += 1
            return None

        r1 = store.execute_once("tenant-a", "noop-key", {"op": "noop"}, handler)
        r2 = store.execute_once("tenant-a", "noop-key", {"op": "noop"}, handler)

        self.assertIsNone(r1)
        self.assertIsNone(r2)
        self.assertEqual(call_count, 1)

    def test_duplicate_key_with_altered_payload_raises_payload_drift_error(self) -> None:
        clock = _FakeClock()
        store = IdempotencyStore(default_ttl_seconds=60.0, clock=clock)
        call_count = 0

        def handler() -> str:
            nonlocal call_count
            call_count += 1
            return f"exec-{call_count}"

        original_payload = {"action": "move", "torque_nm": 12.0}
        altered_payload = {"action": "move", "torque_nm": 99.0}

        result = store.execute_once("tenant-a", "cmd-42", original_payload, handler)
        self.assertEqual(result, "exec-1")
        self.assertEqual(call_count, 1)

        with self.assertRaises(PayloadDriftError) as ctx:
            store.execute_once("tenant-a", "cmd-42", altered_payload, handler)

        err = ctx.exception
        self.assertEqual(err.tenant_id, "tenant-a")
        self.assertEqual(err.idempotency_key, "cmd-42")
        self.assertEqual(err.expected_hash, canonical_payload_hash(original_payload))
        self.assertEqual(err.actual_hash, canonical_payload_hash(altered_payload))
        self.assertNotEqual(err.expected_hash, err.actual_hash)
        # Handler must NOT have been invoked on drift
        self.assertEqual(call_count, 1)

    def test_tenant_isolation_same_key_different_tenants_do_not_collide(self) -> None:
        clock = _FakeClock()
        store = IdempotencyStore(default_ttl_seconds=60.0, clock=clock)
        calls: list[str] = []

        def make_handler(label: str):
            def _fn() -> str:
                calls.append(label)
                return f"result-{label}"

            return _fn

        res_a = store.execute_once(
            "tenant-a", "shared-key", {"speed": 1}, make_handler("A")
        )
        # Same idempotency key in a different tenant with a DIFFERENT payload
        res_b = store.execute_once(
            "tenant-b", "shared-key", {"speed": 99}, make_handler("B")
        )

        self.assertEqual(res_a, "result-A")
        self.assertEqual(res_b, "result-B")
        self.assertEqual(calls, ["A", "B"])
        self.assertEqual(store.size(), 2)

        # Replaying tenant-a with tenant-b's payload still triggers drift
        with self.assertRaises(PayloadDriftError):
            store.execute_once(
                "tenant-a", "shared-key", {"speed": 99}, make_handler("A2")
            )

        # Deleting tenant-a's record does not affect tenant-b
        self.assertTrue(store.delete("tenant-a", "shared-key"))
        self.assertIsNone(store.get("tenant-a", "shared-key"))
        self.assertIsNotNone(store.get("tenant-b", "shared-key"))

    def test_concurrent_duplicate_calls_execute_handler_only_once(self) -> None:
        store = IdempotencyStore(default_ttl_seconds=60.0)
        num_threads = 16
        barrier = threading.Barrier(num_threads)
        started = threading.Event()
        release_handler = threading.Event()

        count_lock = threading.Lock()
        call_count = 0

        def slow_handler() -> dict[str, int]:
            nonlocal call_count
            with count_lock:
                call_count += 1
                current = call_count
            started.set()
            release_handler.wait(timeout=5.0)
            return {"execution": current}

        results: list[dict[str, int] | None] = [None] * num_threads
        errors: list[BaseException] = []

        def worker(idx: int) -> None:
            try:
                barrier.wait(timeout=5.0)
                results[idx] = store.execute_once(
                    "tenant-concurrent",
                    "same-key",
                    {"command": "actuate", "joint": 3},
                    slow_handler,
                )
            except BaseException as exc:  # pragma: no cover - assertion path
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(num_threads)]
        for t in threads:
            t.start()

        self.assertTrue(started.wait(timeout=5.0))
        # Give follower threads a moment to enter the in-flight wait path
        release_handler.set()

        for t in threads:
            t.join(timeout=5.0)
            self.assertFalse(t.is_alive())

        self.assertEqual(errors, [])
        self.assertEqual(call_count, 1)
        for res in results:
            self.assertEqual(res, {"execution": 1})

    def test_concurrent_inflight_payload_drift_raises_immediately(self) -> None:
        store = IdempotencyStore(default_ttl_seconds=60.0)
        leader_entered = threading.Event()
        release_leader = threading.Event()
        leader_result: list[str] = []

        def leader_fn() -> str:
            leader_entered.set()
            release_leader.wait(timeout=5.0)
            return "leader-ok"

        t = threading.Thread(
            target=lambda: leader_result.append(
                store.execute_once("tenant-x", "inflight-k", {"v": 1}, leader_fn)
            )
        )
        t.start()
        self.assertTrue(leader_entered.wait(timeout=5.0))

        # Altered payload while leader is still running must fail immediately
        with self.assertRaises(PayloadDriftError):
            store.execute_once(
                "tenant-x",
                "inflight-k",
                {"v": 2},
                lambda: "should-not-run",
            )

        release_leader.set()
        t.join(timeout=5.0)
        self.assertEqual(leader_result, ["leader-ok"])

    def test_ttl_expiry_allows_fresh_execution_and_purge(self) -> None:
        clock = _FakeClock(initial=100.0)
        store = IdempotencyStore(default_ttl_seconds=10.0, clock=clock)
        executions = 0

        def handler() -> int:
            nonlocal executions
            executions += 1
            return executions

        self.assertEqual(store.execute_once("t1", "k1", {"v": 1}, handler), 1)
        clock.advance(9.99)
        self.assertEqual(store.execute_once("t1", "k1", {"v": 1}, handler), 1)
        self.assertEqual(executions, 1)

        # At exact expiry boundary (now >= expires_at), record expires fail-closed
        clock.advance(0.01)
        self.assertIsNone(store.get("t1", "k1"))
        self.assertEqual(store.size(), 0)

        # New payload is now accepted because old record expired
        self.assertEqual(
            store.execute_once("t1", "k1", {"v": 2}, handler, ttl_seconds=5.0),
            2,
        )
        self.assertEqual(executions, 2)

        clock.advance(5.0)
        self.assertEqual(store.purge_expired(), 1)
        self.assertEqual(store.purge_expired(), 0)

    def test_failed_execution_is_not_cached_and_unblocks_waiters(self) -> None:
        store = IdempotencyStore(default_ttl_seconds=60.0)
        attempts = 0

        def flaky() -> str:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise RuntimeError("transient actuator timeout")
            return "recovered"

        with self.assertRaises(RuntimeError):
            store.execute_once("t1", "retry-after-err", {"cmd": "go"}, flaky)

        self.assertIsNone(store.get("t1", "retry-after-err"))
        self.assertEqual(
            store.execute_once("t1", "retry-after-err", {"cmd": "go"}, flaky),
            "recovered",
        )
        self.assertEqual(attempts, 2)

    def test_validation_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            IdempotencyStore(default_ttl_seconds=0)
        with self.assertRaises(ValueError):
            IdempotencyStore(default_ttl_seconds=-5.0)
        with self.assertRaises(ValueError):
            IdempotencyStore(default_ttl_seconds=float("nan"))

        store = IdempotencyStore(default_ttl_seconds=30.0)
        with self.assertRaises(ValueError):
            store.execute_once("", "k", {}, lambda: 1)
        with self.assertRaises(ValueError):
            store.execute_once("t", "   ", {}, lambda: 1)
        with self.assertRaises(ValueError):
            store.execute_once("t", "k", {"bad": float("nan")}, lambda: 1)
        with self.assertRaises(ValueError):
            store.execute_once("t", "k", {}, lambda: 1, ttl_seconds=-1.0)


if __name__ == "__main__":
    unittest.main()
