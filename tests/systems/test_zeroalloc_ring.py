"""Unit tests for Stream 42 (sys-memory-pool-zeroalloc)."""

from __future__ import annotations

import gc
import tracemalloc
import unittest

from gpai.systems.streams.zeroalloc_ring import (
    TelemetryRingBuffer,
    TelemetrySample,
)


class TestTelemetryRingBufferOrdering(unittest.TestCase):
    """Verify exact FIFO ordering, wraparound semantics, and overwrite counting."""

    def test_empty_ring_state(self) -> None:
        ring = TelemetryRingBuffer(capacity=4)
        self.assertEqual(ring.capacity, 4)
        self.assertEqual(len(ring), 0)
        self.assertTrue(ring.is_empty)
        self.assertFalse(ring.is_full)
        self.assertEqual(ring.total_pushed, 0)
        self.assertEqual(ring.overwrite_count, 0)
        self.assertIsNone(ring.latest())
        self.assertEqual(ring.window(0), [])
        self.assertEqual(ring.window(4), [])
        self.assertEqual(ring.drain(), [])

    def test_fifo_before_wraparound(self) -> None:
        ring = TelemetryRingBuffer(capacity=4)
        ring.push(1_000, 0.1, 1.1, -0.5, 0)
        ring.push(2_000, 0.2, 1.2, -0.4, 1)
        ring.push(3_000, 0.3, 1.3, -0.3, 2)

        self.assertEqual(len(ring), 3)
        self.assertFalse(ring.is_empty)
        self.assertFalse(ring.is_full)
        self.assertEqual(ring.total_pushed, 3)
        self.assertEqual(ring.overwrite_count, 0)

        self.assertEqual(
            ring.latest(),
            TelemetrySample(3_000, 0.3, 1.3, -0.3, 2),
        )
        self.assertEqual(
            ring.window(2),
            [
                TelemetrySample(2_000, 0.2, 1.2, -0.4, 1),
                TelemetrySample(3_000, 0.3, 1.3, -0.3, 2),
            ],
        )
        # Asking for more than current size returns all stored samples in FIFO order
        self.assertEqual(
            ring.window(10),
            [
                TelemetrySample(1_000, 0.1, 1.1, -0.5, 0),
                TelemetrySample(2_000, 0.2, 1.2, -0.4, 1),
                TelemetrySample(3_000, 0.3, 1.3, -0.3, 2),
            ],
        )
        self.assertEqual(ring.window(0), [])

    def test_wraparound_fifo_and_overwrite_count(self) -> None:
        ring = TelemetryRingBuffer(capacity=4)
        for i in range(10):
            ring.push(
                timestamp_ns=1_000_000 + i * 500,
                position=float(i) * 0.25,
                velocity=float(i) * -0.5,
                action=float(i) * 0.1,
                status_code=i % 3,
            )

        self.assertEqual(len(ring), 4)
        self.assertTrue(ring.is_full)
        self.assertEqual(ring.total_pushed, 10)
        self.assertEqual(ring.overwrite_count, 6)

        expected_last_4 = [
            TelemetrySample(
                timestamp_ns=1_000_000 + i * 500,
                position=float(i) * 0.25,
                velocity=float(i) * -0.5,
                action=float(i) * 0.1,
                status_code=i % 3,
            )
            for i in range(6, 10)
        ]

        self.assertEqual(ring.latest(), expected_last_4[-1])
        self.assertEqual(ring.window(2), expected_last_4[-2:])
        self.assertEqual(ring.window(4), expected_last_4)
        self.assertEqual(ring.window(99), expected_last_4)

        drained = ring.drain()
        self.assertEqual(drained, expected_last_4)
        self.assertEqual(len(ring), 0)
        self.assertTrue(ring.is_empty)
        self.assertFalse(ring.is_full)
        self.assertIsNone(ring.latest())
        # Cumulative counters are preserved across drain()
        self.assertEqual(ring.total_pushed, 10)
        self.assertEqual(ring.overwrite_count, 6)

        # Subsequent pushes reuse the same pre-allocated buffer cleanly
        ring.push(9_000_000, 4.5, -1.5, 0.75, 7)
        ring.push(9_000_500, 5.5, -2.5, 0.85, 8)
        self.assertEqual(len(ring), 2)
        self.assertEqual(ring.total_pushed, 12)
        self.assertEqual(ring.overwrite_count, 6)
        self.assertEqual(
            ring.drain(),
            [
                TelemetrySample(9_000_000, 4.5, -1.5, 0.75, 7),
                TelemetrySample(9_000_500, 5.5, -2.5, 0.85, 8),
            ],
        )

    def test_capacity_one_wraparound(self) -> None:
        ring = TelemetryRingBuffer(capacity=1)
        ring.push(100, 1.0, 2.0, 3.0, 0)
        self.assertEqual(len(ring), 1)
        self.assertTrue(ring.is_full)
        self.assertEqual(ring.overwrite_count, 0)
        self.assertEqual(ring.latest(), TelemetrySample(100, 1.0, 2.0, 3.0, 0))

        ring.push(200, 4.0, 5.0, 6.0, 1)
        self.assertEqual(len(ring), 1)
        self.assertEqual(ring.overwrite_count, 1)
        self.assertEqual(ring.latest(), TelemetrySample(200, 4.0, 5.0, 6.0, 1))
        self.assertEqual(ring.window(5), [TelemetrySample(200, 4.0, 5.0, 6.0, 1)])
        self.assertEqual(ring.drain(), [TelemetrySample(200, 4.0, 5.0, 6.0, 1)])
        self.assertIsNone(ring.latest())


class TestTelemetryRingBufferZeroAlloc(unittest.TestCase):
    """Verify bounded/near-zero net heap growth under hot-loop push() workload."""

    def test_10000_hot_loop_pushes_near_zero_heap_growth(self) -> None:
        ring = TelemetryRingBuffer(capacity=256)
        initial_bytes = ring.allocated_bytes
        self.assertGreater(initial_bytes, 0)

        # Warmup: fill and wrap the buffer twice so interpreter specialization
        # and internal integer/slot structures are settled.
        for i in range(512):
            ring.push(1_000_000_000 + i, 0.5, -0.25, 0.125, i & 7)

        gc.collect()
        was_tracing = tracemalloc.is_tracing()
        if not was_tracing:
            tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            current_before, _ = tracemalloc.get_traced_memory()

            push = ring.push
            for i in range(10_000):
                push(2_000_000_000 + i, 1.25, -0.75, 0.5, i & 3)

            current_after, peak_after = tracemalloc.get_traced_memory()
        finally:
            if not was_tracing:
                tracemalloc.stop()

        net_growth_bytes = current_after - current_before
        peak_growth_bytes = peak_after - current_before

        self.assertLess(
            net_growth_bytes,
            4096,
            f"Expected < 4096 bytes net heap growth over 10,000 pushes, got {net_growth_bytes}",
        )
        self.assertLess(
            peak_growth_bytes,
            4096,
            f"Expected < 4096 bytes peak heap growth over 10,000 pushes, got {peak_growth_bytes}",
        )
        self.assertEqual(ring.allocated_bytes, initial_bytes)
        self.assertEqual(len(ring), 256)
        self.assertEqual(ring.total_pushed, 10_512)
        self.assertEqual(ring.overwrite_count, 10_512 - 256)
        self.assertEqual(
            ring.latest(),
            TelemetrySample(2_000_009_999, 1.25, -0.75, 0.5, 9_999 & 3),
        )


class TestTelemetryRingBufferValidation(unittest.TestCase):
    """Verify invalid capacities and window sizes are rejected cleanly."""

    def test_invalid_capacity_rejected(self) -> None:
        invalid_capacities = [0, -1, -1024, False, True, 3.5, "16", None]
        for bad in invalid_capacities:
            with self.subTest(capacity=bad):
                with self.assertRaises(ValueError):
                    TelemetryRingBuffer(bad)  # type: ignore[arg-type]

    def test_invalid_window_size_rejected(self) -> None:
        ring = TelemetryRingBuffer(capacity=4)
        for bad in [-1, -10, True, False, 1.5, "2"]:
            with self.subTest(window_n=bad):
                with self.assertRaises(ValueError):
                    ring.window(bad)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
