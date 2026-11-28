"""Unit tests for Stream 45 (sys-async-command-pipeline)."""

from __future__ import annotations

import threading
import time
import unittest

from gpai.systems.streams.async_pipeline import (
    DoubleBufferedPlanSlot,
    DualRatePipeline,
    FastTickResult,
    PipelineStats,
    SlowPlan,
)


class TestDoubleBufferedPlanSlot(unittest.TestCase):
    """Verify wait-free reads and atomic double-buffered flips."""

    def test_empty_and_atomic_flip(self) -> None:
        slot = DoubleBufferedPlanSlot()
        self.assertIsNone(slot.read())
        self.assertEqual(slot.publish_count, 0)

        p1 = SlowPlan(plan_id=1, target=(1.0, 2.0), created_at_ns=1_000)
        slot.publish(p1)
        self.assertEqual(slot.read(), p1)
        self.assertEqual(slot.publish_count, 1)

        p2 = SlowPlan(plan_id=2, target=(3.0, 4.0), created_at_ns=2_000)
        slot.publish(p2)
        self.assertEqual(slot.read(), p2)
        self.assertEqual(slot.publish_count, 2)


class TestDualRatePipelineDeterministic(unittest.TestCase):
    """Verify exact TTL boundary transitions using deterministic step_fast()."""

    def test_no_plan_to_nominal_to_stale_and_recovery(self) -> None:
        now_ns = 1_000_000_000

        def fake_clock() -> int:
            return now_ns

        pipe = DualRatePipeline(
            planner_fn=lambda state, seq: (10.0, -10.0),
            initial_state=(0.0, 0.0),
            slow_hz=10.0,
            fast_hz=200.0,
            plan_ttl_ms=50.0,
            clock_ns=fake_clock,
        )

        # Before any plan is published -> no_plan_fallback (safe hold)
        t1 = pipe.step_fast(now_ns=now_ns)
        self.assertEqual(t1.status, "no_plan_fallback")
        self.assertIsNone(t1.plan_id)
        self.assertIsNone(t1.plan_age_ms)
        self.assertEqual(t1.command, (0.0, 0.0))
        self.assertEqual(t1.state, (0.0, 0.0))

        # Publish a plan at t = 0 ms
        plan1 = pipe.publish_plan((10.0, -10.0), created_at_ns=now_ns)
        self.assertEqual(plan1.plan_id, 1)

        # At t = 25 ms (within 50 ms TTL) -> nominal tracking
        now_ns += 25_000_000
        t2 = pipe.step_fast(now_ns=now_ns)
        self.assertEqual(t2.status, "nominal")
        self.assertEqual(t2.plan_id, 1)
        self.assertAlmostEqual(t2.plan_age_ms or 0.0, 25.0, places=3)
        self.assertGreater(t2.state[0], 0.0)
        self.assertLess(t2.state[1], 0.0)
        held_state = t2.state

        # At t = 50 ms (exact boundary, <= TTL) -> still nominal
        now_ns += 25_000_000
        t3 = pipe.step_fast(now_ns=now_ns)
        self.assertEqual(t3.status, "nominal")
        held_state = t3.state

        # At t = 51 ms (> 50 ms TTL) -> stale_plan_fallback (safe hold)
        now_ns += 1_000_000
        t4 = pipe.step_fast(now_ns=now_ns)
        self.assertEqual(t4.status, "stale_plan_fallback")
        self.assertEqual(t4.plan_id, 1)
        self.assertAlmostEqual(t4.plan_age_ms or 0.0, 51.0, places=3)
        self.assertEqual(t4.command, (0.0, 0.0))
        self.assertEqual(t4.state, held_state)

        # Fresh plan published -> immediate recovery to nominal
        plan2 = pipe.publish_plan((5.0, 5.0), created_at_ns=now_ns)
        self.assertEqual(plan2.plan_id, 2)
        now_ns += 5_000_000
        t5 = pipe.step_fast(now_ns=now_ns)
        self.assertEqual(t5.status, "nominal")
        self.assertEqual(t5.plan_id, 2)
        self.assertAlmostEqual(t5.plan_age_ms or 0.0, 5.0, places=3)


class TestDualRatePipelineAsync(unittest.TestCase):
    """Verify threaded dual-rate operation, stall resilience, and clean shutdown."""

    def test_nominal_dual_rate_updates_targets_smoothly_without_blocking(self) -> None:
        # Slow planner advances target by +1.0 each cycle at 25 Hz (40 ms period);
        # fast loop runs at 200 Hz (5 ms period) with 150 ms TTL.
        def slow_planner(state: tuple[float, ...], seq: int) -> tuple[float, ...]:
            return (float(seq),)

        pipe = DualRatePipeline(
            planner_fn=slow_planner,
            initial_state=(0.0,),
            slow_hz=25.0,
            fast_hz=200.0,
            plan_ttl_ms=150.0,
        )

        with pipe:
            time.sleep(0.18)

        ticks = pipe.history()
        stats = pipe.stats()

        self.assertIsInstance(stats, PipelineStats)
        self.assertGreaterEqual(stats.plans_published, 3)
        self.assertGreaterEqual(stats.fast_ticks, 20)
        self.assertGreaterEqual(stats.nominal_ticks, 15)
        self.assertEqual(stats.stale_fallback_ticks, 0)
        self.assertEqual(stats.deadline_misses, 0)
        self.assertEqual(stats.planner_errors, 0)

        # Verify multiple slow plan IDs were observed by the fast loop and state moved smoothly
        observed_plan_ids = {t.plan_id for t in ticks if t.status == "nominal" and t.plan_id is not None}
        self.assertGreaterEqual(len(observed_plan_ids), 2)
        self.assertGreater(pipe.current_state[0], 0.5)

        # Fast tick compute duration must stay well under the 5 ms period
        self.assertLess(stats.max_fast_tick_ms, 5.0)

    def test_slow_planner_100ms_stall_does_not_block_fast_loop_and_triggers_stale_fallback(self) -> None:
        stall_entered = threading.Event()
        stall_exited = threading.Event()
        stall_start_ns: list[int] = []
        stall_end_ns: list[int] = []

        def stalling_planner(state: tuple[float, ...], seq: int) -> tuple[float, ...]:
            if seq == 2:
                stall_start_ns.append(time.monotonic_ns())
                stall_entered.set()
                # Simulate a 110 ms VLA/planner freeze (> 100 ms)
                time.sleep(0.11)
                stall_end_ns.append(time.monotonic_ns())
                stall_exited.set()
            return (5.0,)

        pipe = DualRatePipeline(
            planner_fn=stalling_planner,
            initial_state=(0.0,),
            slow_hz=40.0,       # 25 ms nominal slow period
            fast_hz=200.0,      # 5 ms deterministic fast period
            plan_ttl_ms=45.0,   # expires cleanly halfway through the 110 ms stall
        )

        pipe.start()
        try:
            self.assertTrue(stall_entered.wait(timeout=1.0), "slow planner did not reach stall")
            self.assertTrue(stall_exited.wait(timeout=1.0), "slow planner did not exit stall")
            # Let fast loop observe the recovered fresh plan for a few ticks
            time.sleep(0.05)
        finally:
            self.assertTrue(pipe.stop(timeout_s=2.0))

        ticks = pipe.history()
        stats = pipe.stats()
        self.assertEqual(len(stall_start_ns), 1)
        self.assertEqual(len(stall_end_ns), 1)

        t_stall_start = stall_start_ns[0]
        t_stall_end = stall_end_ns[0]
        self.assertGreaterEqual((t_stall_end - t_stall_start) / 1_000_000.0, 100.0)

        # Fast loop MUST keep ticking throughout the 100+ ms stall window without blocking
        ticks_during_stall = [
            t for t in ticks if t_stall_start <= t.timestamp_ns <= t_stall_end
        ]
        self.assertGreaterEqual(
            len(ticks_during_stall),
            12,
            f"fast loop stalled during slow planner freeze: only {len(ticks_during_stall)} ticks",
        )

        # Compute time of every fast tick stayed within deadline
        self.assertEqual(stats.deadline_misses, 0)
        self.assertLess(stats.max_fast_tick_ms, 5.0)

        # Fast loop MUST switch to stale_plan_fallback after TTL and output safe hold (0.0,)
        stale_ticks = [t for t in ticks_during_stall if t.status == "stale_plan_fallback"]
        self.assertGreaterEqual(len(stale_ticks), 5)
        for st in stale_ticks:
            self.assertEqual(st.command, (0.0,))
            self.assertIsNotNone(st.plan_age_ms)
            self.assertGreater(st.plan_age_ms or 0.0, pipe.plan_ttl_ms)

        # Verify state remained held constant across consecutive stale ticks
        for prev_tick, curr_tick in zip(stale_ticks, stale_ticks[1:]):
            self.assertEqual(prev_tick.state, curr_tick.state)

        # After the stall ended, a fresh plan restored nominal operation
        ticks_after_stall = [t for t in ticks if t.timestamp_ns > t_stall_end]
        self.assertTrue(
            any(t.status == "nominal" for t in ticks_after_stall),
            "fast loop did not recover to nominal after slow planner unblocked",
        )

    def test_clean_thread_shutdown_zero_leaked_threads(self) -> None:
        baseline_names = {t.name for t in threading.enumerate()}
        baseline_count = threading.active_count()

        pipe = DualRatePipeline(
            planner_fn=lambda state, seq: (1.0,),
            initial_state=(0.0,),
            slow_hz=10.0,
            fast_hz=200.0,
            plan_ttl_ms=250.0,
        )

        # Run two full start/stop lifecycles to verify clean restart & zero leaks
        for _ in range(2):
            pipe.start()
            self.assertTrue(pipe.is_running)
            active_names = {t.name for t in threading.enumerate()}
            self.assertIn("gpai-slow-planner", active_names)
            self.assertIn("gpai-fast-controller", active_names)

            time.sleep(0.03)
            clean = pipe.stop(timeout_s=2.0)
            self.assertTrue(clean)
            self.assertFalse(pipe.is_running)

            after_names = {t.name for t in threading.enumerate()}
            self.assertNotIn("gpai-slow-planner", after_names)
            self.assertNotIn("gpai-fast-controller", after_names)
            self.assertEqual(threading.active_count(), baseline_count)
            self.assertEqual(after_names, baseline_names)

    def test_planner_exception_does_not_crash_fast_loop(self) -> None:
        def flaky_planner(state: tuple[float, ...], seq: int) -> tuple[float, ...]:
            if seq == 1:
                return (2.0,)
            raise RuntimeError("transient VLA inference error")

        pipe = DualRatePipeline(
            planner_fn=flaky_planner,
            initial_state=(0.0,),
            slow_hz=50.0,
            fast_hz=200.0,
            plan_ttl_ms=30.0,
        )

        with pipe:
            time.sleep(0.09)

        stats = pipe.stats()
        self.assertGreaterEqual(stats.planner_errors, 1)
        self.assertGreaterEqual(stats.nominal_ticks, 1)
        self.assertGreaterEqual(stats.stale_fallback_ticks, 1)
        self.assertEqual(stats.deadline_misses, 0)


class TestDualRatePipelineValidation(unittest.TestCase):
    """Verify constructor and lifecycle error handling."""

    def test_invalid_parameters_raise(self) -> None:
        with self.assertRaises(TypeError):
            DualRatePipeline(planner_fn="not-callable")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            DualRatePipeline(planner_fn=lambda s, i: (0.0,), initial_state=())
        with self.assertRaises(ValueError):
            DualRatePipeline(planner_fn=lambda s, i: (0.0,), slow_hz=0.0)
        with self.assertRaises(ValueError):
            DualRatePipeline(planner_fn=lambda s, i: (0.0,), fast_hz=-10.0)
        with self.assertRaises(ValueError):
            DualRatePipeline(planner_fn=lambda s, i: (0.0,), plan_ttl_ms=0.0)
        with self.assertRaises(ValueError):
            DualRatePipeline(planner_fn=lambda s, i: (0.0,), max_history=0)

    def test_double_start_raises(self) -> None:
        pipe = DualRatePipeline(
            planner_fn=lambda state, seq: (0.0,),
            slow_hz=10.0,
            fast_hz=100.0,
            plan_ttl_ms=200.0,
        )
        pipe.start()
        try:
            with self.assertRaises(RuntimeError):
                pipe.start()
        finally:
            self.assertTrue(pipe.stop(timeout_s=2.0))


if __name__ == "__main__":
    unittest.main()
