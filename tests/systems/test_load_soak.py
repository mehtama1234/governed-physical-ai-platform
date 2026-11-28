"""Unit tests for Stream 47 (sys-load-soak-harness)."""

from __future__ import annotations

import os
import threading
import unittest

from gpai.contracts import ActionProposal, Observation
from gpai.policy.baseline import CandidatePolicy, ReferenceLQRPolicy
from gpai.systems.streams.load_soak import (
    STATUS_FAULT,
    SoakConfig,
    SoakReport,
    run_load_soak,
)
from gpai.systems.streams.zeroalloc_ring import TelemetryRingBuffer


class _FaultyPolicy:
    """Policy that raises an unhandled exception on configured step indices."""

    def __init__(self, fail_steps: set[int]) -> None:
        self._base = ReferenceLQRPolicy()
        self._fail_steps = fail_steps

    def propose(
        self,
        obs: Observation,
        *,
        proposal_id: str,
        mode: str = "autonomous",
    ) -> ActionProposal:
        if "-warm-" not in proposal_id:
            step = int(proposal_id.rsplit("-", 1)[-1])
            if step in self._fail_steps:
                raise RuntimeError(f"injected fault at step {step}")
        return self._base.propose(obs, proposal_id=proposal_id, mode=mode)


class _HeapLeakyPolicy:
    """Policy that intentionally retains heap allocations on every measured step."""

    def __init__(self, chunk_bytes: int = 16_384) -> None:
        self._base = ReferenceLQRPolicy()
        self._chunk_bytes = chunk_bytes
        self.retained: list[bytearray] = []

    def propose(
        self,
        obs: Observation,
        *,
        proposal_id: str,
        mode: str = "autonomous",
    ) -> ActionProposal:
        if "-warm-" not in proposal_id:
            self.retained.append(bytearray(self._chunk_bytes))
        return self._base.propose(obs, proposal_id=proposal_id, mode=mode)


class _FDLeakyPolicy:
    """Policy that intentionally leaks a pipe FD pair once during the measured soak."""

    def __init__(self) -> None:
        self._base = ReferenceLQRPolicy()
        self.leaked_fds: list[int] = []

    def propose(
        self,
        obs: Observation,
        *,
        proposal_id: str,
        mode: str = "autonomous",
    ) -> ActionProposal:
        if "-warm-" not in proposal_id and not self.leaked_fds:
            r_fd, w_fd = os.pipe()
            self.leaked_fds.extend([r_fd, w_fd])
        return self._base.propose(obs, proposal_id=proposal_id, mode=mode)

    def cleanup(self) -> None:
        for fd in self.leaked_fds:
            try:
                os.close(fd)
            except OSError:
                pass
        self.leaked_fds.clear()


class _ThreadLeakyPolicy:
    """Policy that intentionally spawns a lingering thread during the measured soak."""

    def __init__(self) -> None:
        self._base = ReferenceLQRPolicy()
        self._stop_event = threading.Event()
        self.threads: list[threading.Thread] = []

    def propose(
        self,
        obs: Observation,
        *,
        proposal_id: str,
        mode: str = "autonomous",
    ) -> ActionProposal:
        if "-warm-" not in proposal_id and not self.threads:
            t = threading.Thread(target=self._stop_event.wait, daemon=True)
            t.start()
            self.threads.append(t)
        return self._base.propose(obs, proposal_id=proposal_id, mode=mode)

    def cleanup(self) -> None:
        self._stop_event.set()
        for t in self.threads:
            t.join(timeout=2.0)
        self.threads.clear()


class TestLoadSoak10k(unittest.TestCase):
    """Run the full 10,000-step continuous closed-loop load/soak test."""

    def test_10000_step_continuous_soak_passes_all_invariants(self) -> None:
        cfg = SoakConfig(steps=10_000, warmup_steps=256, ring_capacity=1024)
        report = run_load_soak(cfg)

        self.assertIsInstance(report, SoakReport)
        self.assertTrue(
            report.passed,
            f"Expected 10,000-step soak to pass, got failures: {report.failure_reasons}",
        )
        self.assertEqual(report.failure_reasons, ())
        self.assertEqual(report.steps_requested, 10_000)
        self.assertEqual(report.steps_completed, 10_000)
        self.assertEqual(report.fd_delta, 0)
        if os.path.isdir("/proc/self/fd"):
            self.assertTrue(report.fd_monitoring_available)
            self.assertIsNotNone(report.fd_before)
            self.assertEqual(report.fd_before, report.fd_after)
        self.assertEqual(report.thread_delta, 0)
        self.assertEqual(report.threads_before, report.threads_after)
        self.assertEqual(report.unhandled_faults, 0)
        self.assertEqual(report.fault_messages, ())
        self.assertEqual(report.invariant_breaches, 0)
        self.assertEqual(report.accepted_count, 10_000)
        self.assertEqual(report.rejected_count, 0)

        # Bounded heap growth under tracemalloc
        self.assertTrue(report.tracemalloc_enabled)
        self.assertLessEqual(report.heap_growth_bytes, cfg.max_heap_growth_bytes)
        self.assertLessEqual(report.heap_peak_delta_bytes, cfg.max_peak_heap_delta_bytes)

        # Real monotonic timing and percentiles
        self.assertGreater(report.elapsed_seconds, 0.0)
        self.assertGreater(report.throughput_steps_per_sec, 0.0)
        self.assertGreaterEqual(report.min_ms, 0.0)
        self.assertLessEqual(report.min_ms, report.p50_ms)
        self.assertLessEqual(report.p50_ms, report.p95_ms)
        self.assertLessEqual(report.p95_ms, report.p99_ms)
        self.assertLessEqual(report.p99_ms, report.max_ms)
        self.assertLessEqual(report.p99_ms, cfg.max_p99_ms)

        # Fixed-capacity ring buffer exercised across many wraparounds
        self.assertEqual(report.ring_capacity, 1024)
        self.assertEqual(report.ring_total_pushed, 10_256)
        self.assertEqual(report.ring_overwrite_count, 10_256 - 1024)
        self.assertGreater(report.ring_allocated_bytes, 0)

    def test_aggressive_candidate_policy_guarded_by_safety_filter(self) -> None:
        cfg = SoakConfig(steps=1_000, warmup_steps=64, ring_capacity=256)
        aggressive = CandidatePolicy(version="aggressive-v1", kp=8.0, kd=0.25)
        report = run_load_soak(cfg, policy=aggressive)

        self.assertTrue(
            report.passed,
            f"Safety filter should keep aggressive policy safe; failures={report.failure_reasons}",
        )
        self.assertEqual(report.steps_completed, 1_000)
        self.assertGreater(report.filter_interventions, 0)
        self.assertEqual(report.invariant_breaches, 0)
        self.assertEqual(report.unhandled_faults, 0)
        self.assertEqual(report.fd_delta, 0)
        self.assertEqual(report.thread_delta, 0)


class TestLoadSoakFailureDetection(unittest.TestCase):
    """Verify the soak harness catches faults, heap leaks, FD leaks, and thread leaks."""

    def test_unhandled_fault_fails_soak_and_logs_ring_status(self) -> None:
        ring = TelemetryRingBuffer(capacity=128)
        cfg = SoakConfig(steps=100, warmup_steps=8, ring_capacity=128)
        report = run_load_soak(
            cfg,
            policy=_FaultyPolicy(fail_steps={10, 42, 99}),
            ring_buffer=ring,
        )

        self.assertFalse(report.passed)
        self.assertEqual(report.steps_completed, 100)
        self.assertEqual(report.unhandled_faults, 3)
        self.assertEqual(len(report.fault_messages), 3)
        self.assertTrue(any("unhandled_faults" in r for r in report.failure_reasons))
        latest = ring.latest()
        self.assertIsNotNone(latest)
        assert latest is not None
        self.assertEqual(latest.status_code, STATUS_FAULT)

    def test_heap_leak_fails_soak_budget(self) -> None:
        leaky = _HeapLeakyPolicy(chunk_bytes=16_384)
        cfg = SoakConfig(
            steps=64,
            warmup_steps=4,
            ring_capacity=64,
            max_heap_growth_bytes=64 * 1024,
            max_peak_heap_delta_bytes=256 * 1024,
        )
        report = run_load_soak(cfg, policy=leaky)

        self.assertFalse(report.passed)
        self.assertGreater(report.heap_growth_bytes, cfg.max_heap_growth_bytes)
        self.assertTrue(any("heap_growth_bytes" in r for r in report.failure_reasons))

    def test_fd_leak_fails_soak(self) -> None:
        if not os.path.isdir("/proc/self/fd"):
            self.skipTest("/proc/self/fd not available on this platform")
        leaky_fd = _FDLeakyPolicy()
        cfg = SoakConfig(steps=32, warmup_steps=4, ring_capacity=32, max_fd_delta=0)
        try:
            report = run_load_soak(cfg, policy=leaky_fd)
        finally:
            leaky_fd.cleanup()

        self.assertFalse(report.passed)
        self.assertGreaterEqual(report.fd_delta, 2)
        self.assertTrue(any("fd_delta" in r for r in report.failure_reasons))

    def test_thread_leak_fails_soak(self) -> None:
        leaky_thread = _ThreadLeakyPolicy()
        cfg = SoakConfig(steps=32, warmup_steps=4, ring_capacity=32, max_thread_delta=0)
        try:
            report = run_load_soak(cfg, policy=leaky_thread)
        finally:
            leaky_thread.cleanup()

        self.assertFalse(report.passed)
        self.assertGreaterEqual(report.thread_delta, 1)
        self.assertTrue(any("thread_delta" in r for r in report.failure_reasons))


class TestSoakConfigValidation(unittest.TestCase):
    """Verify invalid SoakConfig parameters raise ValueError."""

    def test_invalid_configs_rejected(self) -> None:
        invalid_kwargs = [
            {"steps": 0},
            {"steps": -10},
            {"steps": True},
            {"warmup_steps": -1},
            {"ring_capacity": 0},
            {"asset_id": ""},
            {"session_id": ""},
            {"dt": 0.0},
            {"damping": -0.1},
            {"target_positions": ()},
            {"target_positions": (float("nan"),)},
            {"setpoint_period_steps": 0},
            {"freshness_limit_ms": -1.0},
            {"max_heap_growth_bytes": -1},
            {"max_p99_ms": 0.0},
            {"max_fd_delta": -1},
            {"max_thread_delta": -1},
        ]
        for kwargs in invalid_kwargs:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    SoakConfig(**kwargs)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
