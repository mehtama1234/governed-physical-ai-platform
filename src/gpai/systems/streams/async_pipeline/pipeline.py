"""Stream 45 (sys-async-command-pipeline): Double-buffered dual-rate async command pipeline.

Decouples a slow, variable-latency high-level planner (e.g., 5-10 Hz VLA / task
planner) from a fast, deterministic low-level control loop (e.g., 200 Hz MPC /
safety controller) using a wait-free double-buffered plan slot with staleness
expiry.

Key real-time guarantees:
- The fast control loop performs wait-free reads from the double-buffered slot
  and NEVER blocks on the slow planner thread.
- If the slow planner stalls, freezes, or errors, the fast loop continues
  ticking on schedule and transitions cleanly to ``stale_plan_fallback`` (safe
  hold) once the active plan's age exceeds ``plan_ttl_ms``.
- Clean thread lifecycle management guarantees zero leaked threads on shutdown.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import threading
import time
from typing import Callable, Literal, Sequence

TickStatus = Literal["nominal", "stale_plan_fallback", "no_plan_fallback"]
PlannerFn = Callable[[tuple[float, ...], int], Sequence[float]]
ControllerFn = Callable[[tuple[float, ...], tuple[float, ...], bool], Sequence[float]]


@dataclass(frozen=True, slots=True)
class SlowPlan:
    """Immutable high-level target plan produced by the slow planner thread."""

    plan_id: int
    target: tuple[float, ...]
    created_at_ns: int
    source: str = "slow_planner"


@dataclass(frozen=True, slots=True)
class FastTickResult:
    """Telemetry record emitted on each tick of the fast deterministic control loop."""

    tick_index: int
    timestamp_ns: int
    state: tuple[float, ...]
    command: tuple[float, ...]
    target: tuple[float, ...]
    plan_id: int | None
    plan_age_ms: float | None
    status: TickStatus
    tick_duration_ms: float
    deadline_missed: bool


@dataclass(frozen=True, slots=True)
class PipelineStats:
    """Point-in-time summary of dual-rate pipeline execution metrics."""

    fast_ticks: int
    nominal_ticks: int
    stale_fallback_ticks: int
    no_plan_fallback_ticks: int
    deadline_misses: int
    plans_published: int
    planner_errors: int
    max_fast_tick_ms: float


class DoubleBufferedPlanSlot:
    """Wait-free reader, single-swap writer double buffer for ``SlowPlan``.

    The slow writer populates the inactive buffer slot and atomically flips the
    active index. Readers read ``_buffers[_active_idx]`` without acquiring any
    lock, ensuring the fast control loop can never block on the slow planner.
    """

    __slots__ = ("_buffers", "_active_idx", "_write_lock", "_publish_count")

    def __init__(self) -> None:
        self._buffers: list[SlowPlan | None] = [None, None]
        self._active_idx: int = 0
        self._write_lock = threading.Lock()
        self._publish_count: int = 0

    def publish(self, plan: SlowPlan) -> None:
        """Write ``plan`` into the back buffer and atomically flip the active slot."""
        with self._write_lock:
            inactive_idx = 1 - self._active_idx
            self._buffers[inactive_idx] = plan
            self._active_idx = inactive_idx
            self._publish_count += 1

    def read(self) -> SlowPlan | None:
        """Wait-free read of the currently active ``SlowPlan`` (or ``None``)."""
        return self._buffers[self._active_idx]

    @property
    def publish_count(self) -> int:
        """Total number of plans published into this slot."""
        return self._publish_count


def _default_controller(
    current_state: tuple[float, ...],
    target: tuple[float, ...],
    is_fallback: bool,
    gain: float = 0.2,
    max_step: float = 0.5,
) -> tuple[float, ...]:
    """Bounded proportional tracking controller with zero-velocity safe hold."""
    if is_fallback:
        return tuple(0.0 for _ in current_state)

    commands: list[float] = []
    for pos, tgt in zip(current_state, target):
        delta = (tgt - pos) * gain
        if delta > max_step:
            delta = max_step
        elif delta < -max_step:
            delta = -max_step
        commands.append(delta)
    return tuple(commands)


def _validate_positive_float(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0.0:
        raise ValueError(f"{name} must be a positive number, got {value!r}")
    return float(value)


class DualRatePipeline:
    """Dual-rate asynchronous command pipeline with double-buffered plan handoff.

    Runs two coordinated worker threads:
    1. A slow planner thread (typically 5-10 Hz) invoking ``planner_fn`` and
       publishing immutable ``SlowPlan`` snapshots into a double-buffered slot.
    2. A fast deterministic control loop (typically 200 Hz) performing wait-free
       reads of the active plan, enforcing ``plan_ttl_ms`` staleness expiry, and
       falling back to safe hold (``stale_plan_fallback`` / ``no_plan_fallback``)
       whenever a fresh plan is unavailable.
    """

    def __init__(
        self,
        planner_fn: PlannerFn,
        controller_fn: ControllerFn | None = None,
        *,
        initial_state: Sequence[float] = (0.0,),
        slow_hz: float = 10.0,
        fast_hz: float = 200.0,
        plan_ttl_ms: float = 250.0,
        max_history: int = 4096,
        clock_ns: Callable[[], int] = time.monotonic_ns,
    ) -> None:
        if not callable(planner_fn):
            raise TypeError("planner_fn must be callable")
        if controller_fn is not None and not callable(controller_fn):
            raise TypeError("controller_fn must be callable or None")

        state_tuple = tuple(float(v) for v in initial_state)
        if not state_tuple:
            raise ValueError("initial_state must contain at least one dimension")

        self._slow_hz: float = _validate_positive_float("slow_hz", slow_hz)
        self._fast_hz: float = _validate_positive_float("fast_hz", fast_hz)
        self._plan_ttl_ms: float = _validate_positive_float("plan_ttl_ms", plan_ttl_ms)
        if isinstance(max_history, bool) or not isinstance(max_history, int) or max_history <= 0:
            raise ValueError(f"max_history must be a positive integer, got {max_history!r}")

        self._planner_fn: PlannerFn = planner_fn
        self._controller_fn: ControllerFn = controller_fn or _default_controller
        self._clock_ns: Callable[[], int] = clock_ns

        self._slow_period_ns: int = int(round(1_000_000_000.0 / self._slow_hz))
        self._fast_period_ns: int = int(round(1_000_000_000.0 / self._fast_hz))
        self._fast_period_ms: float = 1000.0 / self._fast_hz

        self._slot = DoubleBufferedPlanSlot()
        self._state: tuple[float, ...] = state_tuple
        self._dof: int = len(state_tuple)
        self._history: deque[FastTickResult] = deque(maxlen=max_history)

        self._stop_event = threading.Event()
        self._lifecycle_lock = threading.Lock()
        self._slow_thread: threading.Thread | None = None
        self._fast_thread: threading.Thread | None = None

        # Telemetry counters (fast counters updated only by fast thread;
        # planner_errors updated only by slow thread).
        self._fast_ticks: int = 0
        self._nominal_ticks: int = 0
        self._stale_fallback_ticks: int = 0
        self._no_plan_fallback_ticks: int = 0
        self._deadline_misses: int = 0
        self._planner_errors: int = 0
        self._max_fast_tick_ms: float = 0.0
        self._next_plan_id: int = 1

    @property
    def slow_hz(self) -> float:
        """Configured slow planner loop frequency in Hz."""
        return self._slow_hz

    @property
    def fast_hz(self) -> float:
        """Configured fast control loop frequency in Hz."""
        return self._fast_hz

    @property
    def plan_ttl_ms(self) -> float:
        """Maximum age (in ms) before a slow plan expires into safe hold."""
        return self._plan_ttl_ms

    @property
    def current_state(self) -> tuple[float, ...]:
        """Wait-free snapshot of the current controlled state vector."""
        return self._state

    @property
    def is_running(self) -> bool:
        """Return True if either pipeline worker thread is currently alive."""
        slow_alive = self._slow_thread is not None and self._slow_thread.is_alive()
        fast_alive = self._fast_thread is not None and self._fast_thread.is_alive()
        return slow_alive or fast_alive

    def latest_plan(self) -> SlowPlan | None:
        """Wait-free read of the most recently published slow plan."""
        return self._slot.read()

    def latest_tick(self) -> FastTickResult | None:
        """Return the most recent fast-loop tick result, or None if not yet ticked."""
        if not self._history:
            return None
        return self._history[-1]

    def history(self) -> list[FastTickResult]:
        """Return a snapshot list of recorded fast-loop tick results."""
        return list(self._history)

    def stats(self) -> PipelineStats:
        """Return a point-in-time snapshot of pipeline execution metrics."""
        return PipelineStats(
            fast_ticks=self._fast_ticks,
            nominal_ticks=self._nominal_ticks,
            stale_fallback_ticks=self._stale_fallback_ticks,
            no_plan_fallback_ticks=self._no_plan_fallback_ticks,
            deadline_misses=self._deadline_misses,
            plans_published=self._slot.publish_count,
            planner_errors=self._planner_errors,
            max_fast_tick_ms=self._max_fast_tick_ms,
        )

    def start(self) -> None:
        """Spawn the slow planner and fast control worker threads."""
        with self._lifecycle_lock:
            if self.is_running:
                raise RuntimeError("DualRatePipeline is already running")
            self._stop_event.clear()
            self._slow_thread = threading.Thread(
                target=self._slow_loop,
                name="gpai-slow-planner",
                daemon=False,
            )
            self._fast_thread = threading.Thread(
                target=self._fast_loop,
                name="gpai-fast-controller",
                daemon=False,
            )
            self._slow_thread.start()
            self._fast_thread.start()

    def stop(self, timeout_s: float = 2.0) -> bool:
        """Signal both worker threads to exit and join them cleanly.

        Returns True if both worker threads have exited before ``timeout_s``.
        """
        with self._lifecycle_lock:
            self._stop_event.set()
            slow_t = self._slow_thread
            fast_t = self._fast_thread

        deadline = time.monotonic() + timeout_s
        for thread in (fast_t, slow_t):
            if thread is not None and thread.is_alive():
                remaining = max(0.0, deadline - time.monotonic())
                thread.join(timeout=remaining)

        clean = True
        with self._lifecycle_lock:
            if self._fast_thread is not None:
                if self._fast_thread.is_alive():
                    clean = False
                else:
                    self._fast_thread = None
            if self._slow_thread is not None:
                if self._slow_thread.is_alive():
                    clean = False
                else:
                    self._slow_thread = None
        return clean

    def __enter__(self) -> DualRatePipeline:
        self.start()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.stop()

    def step_fast(self, now_ns: int | None = None) -> FastTickResult:
        """Execute a single deterministic fast-loop tick (wait-free plan read).

        Can be called directly in deterministic unit tests or automatically by
        the background fast-controller thread.
        """
        tick_start_ns = self._clock_ns() if now_ns is None else now_ns
        plan = self._slot.read()
        current_state = self._state

        status: TickStatus
        plan_id: int | None
        plan_age_ms: float | None
        active_target: tuple[float, ...]

        if plan is None:
            status = "no_plan_fallback"
            plan_id = None
            plan_age_ms = None
            active_target = current_state
            self._no_plan_fallback_ticks += 1
        else:
            plan_id = plan.plan_id
            plan_age_ms = max(0.0, (tick_start_ns - plan.created_at_ns) / 1_000_000.0)
            if plan_age_ms > self._plan_ttl_ms:
                status = "stale_plan_fallback"
                active_target = current_state
                self._stale_fallback_ticks += 1
            else:
                status = "nominal"
                active_target = plan.target
                self._nominal_ticks += 1

        is_fallback = status != "nominal"
        raw_cmd = self._controller_fn(current_state, active_target, is_fallback)
        command = tuple(float(c) for c in raw_cmd)
        if len(command) != self._dof:
            raise ValueError(
                f"controller_fn returned {len(command)} dims, expected {self._dof}"
            )

        next_state = tuple(s + c for s, c in zip(current_state, command))
        self._state = next_state

        tick_end_ns = self._clock_ns() if now_ns is None else tick_start_ns
        tick_duration_ms = max(0.0, (tick_end_ns - tick_start_ns) / 1_000_000.0)
        deadline_missed = tick_duration_ms > self._fast_period_ms
        if deadline_missed:
            self._deadline_misses += 1
        if tick_duration_ms > self._max_fast_tick_ms:
            self._max_fast_tick_ms = tick_duration_ms

        self._fast_ticks += 1
        result = FastTickResult(
            tick_index=self._fast_ticks,
            timestamp_ns=tick_start_ns,
            state=next_state,
            command=command,
            target=active_target,
            plan_id=plan_id,
            plan_age_ms=plan_age_ms,
            status=status,
            tick_duration_ms=tick_duration_ms,
            deadline_missed=deadline_missed,
        )
        self._history.append(result)
        return result

    def publish_plan(
        self,
        target: Sequence[float],
        *,
        created_at_ns: int | None = None,
        source: str = "external",
    ) -> SlowPlan:
        """Manually publish a ``SlowPlan`` into the double-buffered slot."""
        target_tuple = tuple(float(v) for v in target)
        if len(target_tuple) != self._dof:
            raise ValueError(
                f"plan target has {len(target_tuple)} dims, expected {self._dof}"
            )
        plan = SlowPlan(
            plan_id=self._next_plan_id,
            target=target_tuple,
            created_at_ns=self._clock_ns() if created_at_ns is None else created_at_ns,
            source=source,
        )
        self._next_plan_id += 1
        self._slot.publish(plan)
        return plan

    def _slow_loop(self) -> None:
        next_wake_ns = self._clock_ns()
        while not self._stop_event.is_set():
            state_snapshot = self._state
            plan_seq = self._next_plan_id
            try:
                raw_target = self._planner_fn(state_snapshot, plan_seq)
                target_tuple = tuple(float(v) for v in raw_target)
                if len(target_tuple) != self._dof:
                    raise ValueError(
                        f"planner_fn returned {len(target_tuple)} dims, expected {self._dof}"
                    )
                if self._stop_event.is_set():
                    break
                plan = SlowPlan(
                    plan_id=plan_seq,
                    target=target_tuple,
                    created_at_ns=self._clock_ns(),
                    source="slow_planner",
                )
                self._next_plan_id = plan_seq + 1
                self._slot.publish(plan)
            except Exception:
                self._planner_errors += 1

            now_ns = self._clock_ns()
            next_wake_ns += self._slow_period_ns
            if next_wake_ns < now_ns:
                next_wake_ns = now_ns + self._slow_period_ns
            sleep_s = (next_wake_ns - now_ns) / 1_000_000_000.0
            if sleep_s > 0.0:
                self._stop_event.wait(timeout=sleep_s)

    def _fast_loop(self) -> None:
        next_wake_ns = self._clock_ns()
        while not self._stop_event.is_set():
            self.step_fast()
            now_ns = self._clock_ns()
            next_wake_ns += self._fast_period_ns
            if next_wake_ns < now_ns:
                next_wake_ns = now_ns + self._fast_period_ns
            sleep_s = (next_wake_ns - now_ns) / 1_000_000_000.0
            if sleep_s > 0.0:
                self._stop_event.wait(timeout=sleep_s)
