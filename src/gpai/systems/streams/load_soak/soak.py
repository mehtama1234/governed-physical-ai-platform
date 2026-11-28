"""Stream 47 (sys-load-soak-harness): 10,000-step continuous load/soak test harness.

Drives the full closed-loop governed control stack continuously:
    Policy -> ControlSafetyFilter -> ActionGateway -> PhysicsTwinBackend -> TelemetryRingBuffer

Measures real runtime stability invariants with zero external dependencies:
- Open file descriptor delta via ``/proc/self/fd`` when available (``fd_delta == 0``)
- Active thread delta via ``threading.active_count()`` (``thread_delta == 0``)
- Bounded net and peak heap growth via ``tracemalloc``
- Real wall-clock throughput (steps/sec) and tail latency (``p99_ms``) via ``time.monotonic_ns()``
"""

from __future__ import annotations

from array import array
from dataclasses import dataclass
import gc
import math
import os
import threading
import time
import tracemalloc
from typing import Protocol

from gpai.backends.physics_twin import PhysicsTwinBackend
from gpai.contracts import (
    ActionProposal,
    Observation,
    make_envelope,
    verify_acknowledgement,
)
from gpai.control.safety_filter import ControlSafetyFilter, SafetyBounds
from gpai.control.surrogate import PhysicsSurrogate
from gpai.harness.action_gateway import ActionGateway
from gpai.policy.baseline import ReferenceLQRPolicy
from gpai.systems.streams.zeroalloc_ring import TelemetryRingBuffer

STATUS_ACCEPTED = 0
STATUS_FALLBACK = 1
STATUS_REJECTED = 2
STATUS_FAULT = 3


class PolicyProtocol(Protocol):
    """Minimal policy interface required by the load/soak harness."""

    def propose(
        self,
        obs: Observation,
        *,
        proposal_id: str,
        mode: str = "autonomous",
    ) -> ActionProposal: ...


def _count_open_fds() -> int | None:
    """Return open file descriptor count from ``/proc/self/fd`` when available."""
    try:
        return len(os.listdir("/proc/self/fd"))
    except OSError:
        return None


def _percentile(sorted_vals: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile over a sorted sequence."""
    if not sorted_vals:
        return 0.0
    idx = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return sorted_vals[lo]
    frac = idx - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


@dataclass(frozen=True)
class SoakConfig:
    """Configuration and pass/fail bounds for a continuous load/soak run."""

    steps: int = 10_000
    warmup_steps: int = 256
    ring_capacity: int = 1024
    asset_id: str = "cell-conveyor-01"
    session_id: str = "soak-session-01"
    dt: float = 0.05
    damping: float = 0.10
    initial_position: float = -1.0
    initial_velocity: float = 0.0
    target_positions: tuple[float, ...] = (0.8, -0.8, 0.5, -0.5, 0.0)
    setpoint_period_steps: int = 100
    freshness_limit_ms: float = 200.0
    max_heap_growth_bytes: int = 512 * 1024
    max_peak_heap_delta_bytes: int = 2 * 1024 * 1024
    max_p99_ms: float = 25.0
    max_fd_delta: int = 0
    max_thread_delta: int = 0
    max_unhandled_faults: int = 0
    max_invariant_breaches: int = 0
    collect_gc: bool = True
    enable_tracemalloc: bool = True

    def __post_init__(self) -> None:
        if isinstance(self.steps, bool) or not isinstance(self.steps, int) or self.steps <= 0:
            raise ValueError(f"steps must be a positive integer, got {self.steps!r}")
        if (
            isinstance(self.warmup_steps, bool)
            or not isinstance(self.warmup_steps, int)
            or self.warmup_steps < 0
        ):
            raise ValueError(f"warmup_steps must be a non-negative integer, got {self.warmup_steps!r}")
        if (
            isinstance(self.ring_capacity, bool)
            or not isinstance(self.ring_capacity, int)
            or self.ring_capacity <= 0
        ):
            raise ValueError(f"ring_capacity must be a positive integer, got {self.ring_capacity!r}")
        if not self.asset_id:
            raise ValueError("asset_id must be non-empty")
        if not self.session_id:
            raise ValueError("session_id must be non-empty")
        if not math.isfinite(self.dt) or self.dt <= 0.0:
            raise ValueError(f"dt must be finite and positive, got {self.dt!r}")
        if not math.isfinite(self.damping) or self.damping < 0.0:
            raise ValueError(f"damping must be finite and non-negative, got {self.damping!r}")
        if not self.target_positions or not all(math.isfinite(v) for v in self.target_positions):
            raise ValueError("target_positions must be non-empty with finite values")
        if (
            isinstance(self.setpoint_period_steps, bool)
            or not isinstance(self.setpoint_period_steps, int)
            or self.setpoint_period_steps <= 0
        ):
            raise ValueError(
                f"setpoint_period_steps must be a positive integer, got {self.setpoint_period_steps!r}"
            )
        if not math.isfinite(self.freshness_limit_ms) or self.freshness_limit_ms < 0.0:
            raise ValueError("freshness_limit_ms must be finite and non-negative")
        if self.max_heap_growth_bytes < 0 or self.max_peak_heap_delta_bytes < 0:
            raise ValueError("heap growth budgets must be non-negative")
        if not math.isfinite(self.max_p99_ms) or self.max_p99_ms <= 0.0:
            raise ValueError("max_p99_ms must be finite and positive")
        if (
            self.max_fd_delta < 0
            or self.max_thread_delta < 0
            or self.max_unhandled_faults < 0
            or self.max_invariant_breaches < 0
        ):
            raise ValueError("delta and fault budgets must be non-negative")


@dataclass(frozen=True)
class SoakReport:
    """Immutable stability and performance report from a load/soak test run."""

    passed: bool
    failure_reasons: tuple[str, ...]
    steps_requested: int
    steps_completed: int
    elapsed_seconds: float
    throughput_steps_per_sec: float
    min_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    fd_monitoring_available: bool
    fd_before: int | None
    fd_after: int | None
    fd_delta: int
    threads_before: int
    threads_after: int
    thread_delta: int
    tracemalloc_enabled: bool
    heap_before_bytes: int
    heap_after_bytes: int
    heap_growth_bytes: int
    heap_peak_delta_bytes: int
    accepted_count: int
    fallback_count: int
    rejected_count: int
    filter_interventions: int
    invariant_breaches: int
    unhandled_faults: int
    fault_messages: tuple[str, ...]
    ring_capacity: int
    ring_total_pushed: int
    ring_overwrite_count: int
    ring_allocated_bytes: int


def _execute_control_step(
    *,
    step_idx: int,
    prefix: str,
    target_position: float,
    session_id: str,
    policy: PolicyProtocol,
    safety_filter: ControlSafetyFilter,
    gateway: ActionGateway,
    backend: PhysicsTwinBackend,
    ring_buffer: TelemetryRingBuffer,
) -> tuple[int, bool, bool]:
    """Execute one closed-loop control step and push telemetry into the ring buffer.

    Returns ``(status_code, filter_intervened, invariant_breached)``.
    """
    obs = backend.observe(
        observation_id=f"{prefix}-obs-{step_idx}",
        target_position=target_position,
    )
    invariant_breached = not safety_filter.in_invariant_set(obs.position, obs.velocity)

    raw_proposal = policy.propose(obs, proposal_id=f"{prefix}-prop-{step_idx}")
    filt = safety_filter.filter(obs, raw_proposal)

    filtered_proposal = ActionProposal(
        proposal_id=raw_proposal.proposal_id,
        policy_version=raw_proposal.policy_version,
        asset_id=raw_proposal.asset_id,
        action=filt.filtered_action,
        observation_id=raw_proposal.observation_id,
        observation_time_ms=raw_proposal.observation_time_ms,
        deadline_ms=raw_proposal.deadline_ms,
        mode=raw_proposal.mode,
        metadata=raw_proposal.metadata,
    )

    now_ms = time.monotonic() * 1000.0
    decision = gateway.evaluate(filtered_proposal, now_ms=now_ms)

    applied_action = 0.0
    if decision.status in ("accepted", "fallback"):
        env = make_envelope(
            session_id=session_id,
            sequence=step_idx,
            observation_id=obs.observation_id,
            asset_id=obs.asset_id,
            action=decision.action,
            deadline_ms=filtered_proposal.deadline_ms,
        )
        ack = backend.apply(env)
        verify_acknowledgement(env, ack)
        applied_action = float(decision.action[0])
        status_code = STATUS_ACCEPTED if decision.status == "accepted" else STATUS_FALLBACK
    else:
        status_code = STATUS_REJECTED

    ring_buffer.push(
        timestamp_ns=time.monotonic_ns(),
        position=obs.position,
        velocity=obs.velocity,
        action=applied_action,
        status_code=status_code,
    )
    return status_code, filt.intervened, invariant_breached


def run_load_soak(
    config: SoakConfig | None = None,
    *,
    policy: PolicyProtocol | None = None,
    safety_filter: ControlSafetyFilter | None = None,
    gateway: ActionGateway | None = None,
    backend: PhysicsTwinBackend | None = None,
    ring_buffer: TelemetryRingBuffer | None = None,
) -> SoakReport:
    """Run a continuous closed-loop load/soak test and return a ``SoakReport``."""
    cfg = config if config is not None else SoakConfig()

    active_policy: PolicyProtocol = policy if policy is not None else ReferenceLQRPolicy()
    active_filter = (
        safety_filter
        if safety_filter is not None
        else ControlSafetyFilter(
            surrogate=PhysicsSurrogate(dt=cfg.dt, damping=cfg.damping),
            bounds=SafetyBounds(),
        )
    )
    active_gateway = (
        gateway
        if gateway is not None
        else ActionGateway(
            asset_id=cfg.asset_id,
            action_low=(active_filter.bounds.u_min,),
            action_high=(active_filter.bounds.u_max,),
            freshness_limit_ms=cfg.freshness_limit_ms,
            fallback_action=(0.0,),
        )
    )
    owns_backend = backend is None
    active_backend = (
        backend
        if backend is not None
        else PhysicsTwinBackend(
            asset_id=cfg.asset_id,
            dt=cfg.dt,
            damping=cfg.damping,
            initial_position=cfg.initial_position,
            initial_velocity=cfg.initial_velocity,
        )
    )
    active_ring = (
        ring_buffer if ring_buffer is not None else TelemetryRingBuffer(capacity=cfg.ring_capacity)
    )

    targets = cfg.target_positions
    num_targets = len(targets)
    period = cfg.setpoint_period_steps

    # Pre-allocate latency storage before tracemalloc baseline so recording
    # step latencies does not create growing Python containers during the soak.
    latencies_ms: array = array("d", [0.0]) * cfg.steps

    # Warmup phase settles interpreter specialization and ring buffer allocation.
    active_gateway.reset()
    active_backend.reset(position=cfg.initial_position, velocity=cfg.initial_velocity)
    for w_idx in range(cfg.warmup_steps):
        target = targets[(w_idx // period) % num_targets]
        try:
            _execute_control_step(
                step_idx=w_idx,
                prefix=f"{cfg.session_id}-warm",
                target_position=target,
                session_id=f"{cfg.session_id}-warm",
                policy=active_policy,
                safety_filter=active_filter,
                gateway=active_gateway,
                backend=active_backend,
                ring_buffer=active_ring,
            )
        except Exception:
            # Faults during warmup do not abort setup; measured loop catches and counts faults.
            pass

    active_gateway.reset()
    active_backend.reset(position=cfg.initial_position, velocity=cfg.initial_velocity)

    if cfg.collect_gc:
        gc.collect()

    fd_before = _count_open_fds()
    threads_before = threading.active_count()

    was_tracing = tracemalloc.is_tracing()
    if cfg.enable_tracemalloc and not was_tracing:
        tracemalloc.start()

    heap_before_bytes = 0
    heap_after_bytes = 0
    heap_peak_bytes = 0

    steps_completed = 0
    accepted_count = 0
    fallback_count = 0
    rejected_count = 0
    filter_interventions = 0
    invariant_breaches = 0
    unhandled_faults = 0
    fault_messages: list[str] = []

    try:
        if cfg.enable_tracemalloc:
            tracemalloc.reset_peak()
            heap_before_bytes, _ = tracemalloc.get_traced_memory()

        loop_start_ns = time.monotonic_ns()
        for step in range(cfg.steps):
            target = targets[(step // period) % num_targets]
            step_t0_ns = time.monotonic_ns()
            try:
                status_code, intervened, breached = _execute_control_step(
                    step_idx=step,
                    prefix=cfg.session_id,
                    target_position=target,
                    session_id=cfg.session_id,
                    policy=active_policy,
                    safety_filter=active_filter,
                    gateway=active_gateway,
                    backend=active_backend,
                    ring_buffer=active_ring,
                )
                if status_code == STATUS_ACCEPTED:
                    accepted_count += 1
                elif status_code == STATUS_FALLBACK:
                    fallback_count += 1
                else:
                    rejected_count += 1
                if intervened:
                    filter_interventions += 1
                if breached:
                    invariant_breaches += 1
            except Exception as exc:
                unhandled_faults += 1
                if len(fault_messages) < 16:
                    fault_messages.append(f"step={step}:{type(exc).__name__}:{exc}")
                active_ring.push(
                    timestamp_ns=time.monotonic_ns(),
                    position=active_backend.position,
                    velocity=active_backend.velocity,
                    action=0.0,
                    status_code=STATUS_FAULT,
                )
            step_t1_ns = time.monotonic_ns()
            latencies_ms[step] = (step_t1_ns - step_t0_ns) / 1_000_000.0
            steps_completed += 1
        loop_end_ns = time.monotonic_ns()

        if cfg.collect_gc:
            gc.collect()

        if cfg.enable_tracemalloc:
            heap_after_bytes, heap_peak_bytes = tracemalloc.get_traced_memory()
    finally:
        if cfg.enable_tracemalloc and not was_tracing:
            tracemalloc.stop()
        if owns_backend:
            active_backend.close()

    fd_after = _count_open_fds()
    threads_after = threading.active_count()

    fd_monitoring_available = fd_before is not None and fd_after is not None
    fd_delta = (fd_after - fd_before) if fd_monitoring_available else 0
    thread_delta = threads_after - threads_before

    heap_growth_bytes = max(0, heap_after_bytes - heap_before_bytes) if cfg.enable_tracemalloc else 0
    heap_peak_delta_bytes = (
        max(0, heap_peak_bytes - heap_before_bytes) if cfg.enable_tracemalloc else 0
    )

    elapsed_seconds = (loop_end_ns - loop_start_ns) / 1_000_000_000.0
    throughput_steps_per_sec = (
        steps_completed / elapsed_seconds if elapsed_seconds > 0.0 else 0.0
    )

    ordered_latencies = sorted(latencies_ms[:steps_completed])
    min_ms = round(ordered_latencies[0], 4) if ordered_latencies else 0.0
    p50_ms = round(_percentile(ordered_latencies, 50.0), 4)
    p95_ms = round(_percentile(ordered_latencies, 95.0), 4)
    p99_ms = round(_percentile(ordered_latencies, 99.0), 4)
    max_ms = round(ordered_latencies[-1], 4) if ordered_latencies else 0.0

    failure_reasons: list[str] = []
    if steps_completed != cfg.steps:
        failure_reasons.append(f"steps_completed={steps_completed} != requested={cfg.steps}")
    if fd_delta > cfg.max_fd_delta:
        failure_reasons.append(f"fd_delta={fd_delta} > max_fd_delta={cfg.max_fd_delta}")
    if thread_delta > cfg.max_thread_delta:
        failure_reasons.append(
            f"thread_delta={thread_delta} > max_thread_delta={cfg.max_thread_delta}"
        )
    if cfg.enable_tracemalloc:
        if heap_growth_bytes > cfg.max_heap_growth_bytes:
            failure_reasons.append(
                f"heap_growth_bytes={heap_growth_bytes} > max_heap_growth_bytes={cfg.max_heap_growth_bytes}"
            )
        if heap_peak_delta_bytes > cfg.max_peak_heap_delta_bytes:
            failure_reasons.append(
                "heap_peak_delta_bytes="
                f"{heap_peak_delta_bytes} > max_peak_heap_delta_bytes={cfg.max_peak_heap_delta_bytes}"
            )
    if p99_ms > cfg.max_p99_ms:
        failure_reasons.append(f"p99_ms={p99_ms} > max_p99_ms={cfg.max_p99_ms}")
    if unhandled_faults > cfg.max_unhandled_faults:
        failure_reasons.append(
            f"unhandled_faults={unhandled_faults} > max_unhandled_faults={cfg.max_unhandled_faults}"
        )
    if invariant_breaches > cfg.max_invariant_breaches:
        failure_reasons.append(
            f"invariant_breaches={invariant_breaches} > max_invariant_breaches={cfg.max_invariant_breaches}"
        )

    return SoakReport(
        passed=len(failure_reasons) == 0,
        failure_reasons=tuple(failure_reasons),
        steps_requested=cfg.steps,
        steps_completed=steps_completed,
        elapsed_seconds=round(elapsed_seconds, 6),
        throughput_steps_per_sec=round(throughput_steps_per_sec, 2),
        min_ms=min_ms,
        p50_ms=p50_ms,
        p95_ms=p95_ms,
        p99_ms=p99_ms,
        max_ms=max_ms,
        fd_monitoring_available=fd_monitoring_available,
        fd_before=fd_before,
        fd_after=fd_after,
        fd_delta=fd_delta,
        threads_before=threads_before,
        threads_after=threads_after,
        thread_delta=thread_delta,
        tracemalloc_enabled=cfg.enable_tracemalloc,
        heap_before_bytes=heap_before_bytes,
        heap_after_bytes=heap_after_bytes,
        heap_growth_bytes=heap_growth_bytes,
        heap_peak_delta_bytes=heap_peak_delta_bytes,
        accepted_count=accepted_count,
        fallback_count=fallback_count,
        rejected_count=rejected_count,
        filter_interventions=filter_interventions,
        invariant_breaches=invariant_breaches,
        unhandled_faults=unhandled_faults,
        fault_messages=tuple(fault_messages),
        ring_capacity=active_ring.capacity,
        ring_total_pushed=active_ring.total_pushed,
        ring_overwrite_count=active_ring.overwrite_count,
        ring_allocated_bytes=active_ring.allocated_bytes,
    )
