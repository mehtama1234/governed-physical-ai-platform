"""Dual-channel software E-stop and watchdog state machine.

Enforces fail-closed physical safety invariants:
- Staying in ``RUN`` requires BOTH independent safety channels
  (``channel_a_ok`` and ``channel_b_ok``) to be healthy AND a fresh monotonic
  watchdog heartbeat within ``watchdog_timeout_ms``.
- Any single-channel fault or dual-channel discrepancy
  (``channel_a_ok != channel_b_ok``) immediately latches ``LOCKED``
  (``actuation_allowed == False``).
- A clean dual-channel E-stop trip or missed watchdog deadline immediately
  latches ``SAFE_STOP`` (``actuation_allowed == False``).
- Once in ``SAFE_STOP`` or ``LOCKED``, actuation is permanently blocked and
  automatic self-recovery is impossible; returning to ``RUN`` requires an
  explicit dual-channel operator ``reset(...)`` after fault clearance.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
import math
from typing import Iterable


class SafetyState(StrEnum):
    """Fail-closed safety states for the dual-channel E-stop state machine."""

    RUN = "run"
    DEGRADED = "degraded"
    SAFE_STOP = "safe_stop"
    LOCKED = "locked"


@dataclass(frozen=True)
class ChannelStatus:
    """Immutable reading of the two independent safety channels."""

    channel_a_ok: bool
    channel_b_ok: bool
    timestamp_ms: float | None = None
    source: str = "controller"

    def __post_init__(self) -> None:
        if not isinstance(self.channel_a_ok, bool):
            raise TypeError("channel_a_ok must be a bool")
        if not isinstance(self.channel_b_ok, bool):
            raise TypeError("channel_b_ok must be a bool")
        if self.timestamp_ms is not None and not math.isfinite(self.timestamp_ms):
            raise ValueError("timestamp_ms must be finite when provided")

    @property
    def both_ok(self) -> bool:
        """Return True iff both independent safety channels report healthy."""
        return self.channel_a_ok and self.channel_b_ok

    @property
    def discrepancy(self) -> bool:
        """Return True iff the two safety channels disagree."""
        return self.channel_a_ok != self.channel_b_ok

    @property
    def both_tripped(self) -> bool:
        """Return True iff both safety channels are simultaneously tripped."""
        return (not self.channel_a_ok) and (not self.channel_b_ok)


@dataclass(frozen=True)
class EStopTransition:
    """Immutable audit record of a safety state transition or reset attempt."""

    timestamp_ms: float
    from_state: SafetyState
    to_state: SafetyState
    reason: str
    channel_a_ok: bool
    channel_b_ok: bool
    actuation_allowed: bool
    operator_id: str | None = None


@dataclass(frozen=True)
class ResetDecision:
    """Outcome of an explicit dual-channel operator reset request."""

    accepted: bool
    state: SafetyState
    reason: str
    operator_id: str
    timestamp_ms: float
    actuation_allowed: bool

    def __bool__(self) -> bool:
        return self.accepted


@dataclass(frozen=True)
class EStopSnapshot:
    """Point-in-time read-only view of the E-stop and watchdog state."""

    state: SafetyState
    actuation_allowed: bool
    latched: bool
    channel_status: ChannelStatus
    last_heartbeat_ms: float
    last_seen_ms: float
    watchdog_timeout_ms: float
    watchdog_age_ms: float
    watchdog_alive: bool
    last_fault_reason: str | None


class DualChannelEStop:
    """Fail-closed dual-channel software E-stop and monotonic watchdog.

    Invariants:
    - ``actuation_allowed`` is ``False`` in ``SAFE_STOP`` and ``LOCKED`` and
      whenever either safety channel is not OK.
    - Single-channel fault or channel discrepancy (``channel_a_ok != channel_b_ok``)
      immediately transitions to ``LOCKED``.
    - Dual-channel trip (``channel_a_ok == False`` and ``channel_b_ok == False``)
      or missed watchdog deadline transitions to ``SAFE_STOP``.
    - Non-finite timestamps or monotonic clock regressions transition fail-closed
      to ``LOCKED``.
    - Latched states (``SAFE_STOP``, ``LOCKED``) never auto-recover on healthy
      heartbeats; only a verified dual-channel operator ``reset(...)`` restores
      ``RUN``.
    """

    def __init__(
        self,
        *,
        watchdog_timeout_ms: float = 500.0,
        degraded_warning_ms: float | None = None,
        initial_now_ms: float = 0.0,
        channel_a_ok: bool = True,
        channel_b_ok: bool = True,
        authorized_operators: Iterable[str] | None = None,
        require_prior_clear_observation: bool = False,
    ) -> None:
        if not math.isfinite(watchdog_timeout_ms) or watchdog_timeout_ms <= 0.0:
            raise ValueError("watchdog_timeout_ms must be finite and positive")
        if degraded_warning_ms is not None:
            if not math.isfinite(degraded_warning_ms) or degraded_warning_ms <= 0.0:
                raise ValueError("degraded_warning_ms must be finite and positive")
            if degraded_warning_ms >= watchdog_timeout_ms:
                raise ValueError(
                    "degraded_warning_ms must be strictly less than watchdog_timeout_ms"
                )
        if not math.isfinite(initial_now_ms):
            raise ValueError("initial_now_ms must be finite")

        initial_channels = ChannelStatus(
            channel_a_ok=channel_a_ok,
            channel_b_ok=channel_b_ok,
            timestamp_ms=float(initial_now_ms),
            source="init",
        )

        self.watchdog_timeout_ms = float(watchdog_timeout_ms)
        self.degraded_warning_ms = (
            float(degraded_warning_ms) if degraded_warning_ms is not None else None
        )
        self._authorized_operators: frozenset[str] | None = (
            frozenset(op.strip() for op in authorized_operators if op and op.strip())
            if authorized_operators is not None
            else None
        )
        self._require_prior_clear_observation = bool(require_prior_clear_observation)

        self._channel_status: ChannelStatus = initial_channels
        self._last_heartbeat_ms: float = float(initial_now_ms)
        self._last_seen_ms: float = float(initial_now_ms)
        self._last_fault_reason: str | None = None
        self._history: list[EStopTransition] = []

        if initial_channels.discrepancy:
            self._state = SafetyState.LOCKED
            self._latched = True
            self._last_fault_reason = self._discrepancy_reason(initial_channels)
        elif initial_channels.both_tripped:
            self._state = SafetyState.SAFE_STOP
            self._latched = True
            self._last_fault_reason = "init_dual_channel_tripped"
        else:
            self._state = SafetyState.RUN
            self._latched = False

    @property
    def state(self) -> SafetyState:
        """Current safety state."""
        return self._state

    @property
    def actuation_allowed(self) -> bool:
        """Return True iff actuation is currently permitted (fail-closed)."""
        if self._latched:
            return False
        if self._state not in (SafetyState.RUN, SafetyState.DEGRADED):
            return False
        return self._channel_status.both_ok

    @property
    def is_latched(self) -> bool:
        """Return True when the state machine is latched in SAFE_STOP or LOCKED."""
        return self._latched or self._state in (
            SafetyState.SAFE_STOP,
            SafetyState.LOCKED,
        )

    @property
    def channel_status(self) -> ChannelStatus:
        """Most recently observed dual-channel status."""
        return self._channel_status

    @property
    def last_heartbeat_ms(self) -> float:
        """Monotonic timestamp of the last accepted watchdog heartbeat."""
        return self._last_heartbeat_ms

    @property
    def last_seen_ms(self) -> float:
        """Latest monotonic timestamp observed by the state machine."""
        return self._last_seen_ms

    @property
    def last_fault_reason(self) -> str | None:
        """Reason for the most recent fault transition, or None if never faulted."""
        return self._last_fault_reason

    @property
    def history(self) -> tuple[EStopTransition, ...]:
        """Immutable audit trail of state transitions and reset attempts."""
        return tuple(self._history)

    def snapshot(self, now_ms: float | None = None) -> EStopSnapshot:
        """Return an immutable snapshot of current safety and watchdog state.

        If ``now_ms`` is provided, the watchdog is evaluated at ``now_ms`` first.
        """
        if now_ms is not None:
            self.check_watchdog(now_ms)
        age = max(0.0, self._last_seen_ms - self._last_heartbeat_ms)
        alive = (age <= self.watchdog_timeout_ms) and (not self.is_latched)
        return EStopSnapshot(
            state=self._state,
            actuation_allowed=self.actuation_allowed,
            latched=self.is_latched,
            channel_status=self._channel_status,
            last_heartbeat_ms=self._last_heartbeat_ms,
            last_seen_ms=self._last_seen_ms,
            watchdog_timeout_ms=self.watchdog_timeout_ms,
            watchdog_age_ms=age,
            watchdog_alive=alive,
            last_fault_reason=self._last_fault_reason,
        )

    def is_actuation_allowed(self, now_ms: float) -> bool:
        """Evaluate watchdog at ``now_ms`` and return whether actuation is allowed."""
        self.check_watchdog(now_ms)
        return self.actuation_allowed

    def check_watchdog(self, now_ms: float) -> SafetyState:
        """Evaluate watchdog freshness at monotonic time ``now_ms`` without refreshing it."""
        if not self._validate_monotonic_clock(now_ms):
            return self._state

        self._last_seen_ms = float(now_ms)

        if self.is_latched:
            return self._state

        elapsed = self._last_seen_ms - self._last_heartbeat_ms
        if elapsed > self.watchdog_timeout_ms:
            self._transition(
                SafetyState.SAFE_STOP,
                reason="watchdog_timeout",
                timestamp_ms=self._last_seen_ms,
                latch=True,
            )
            return self._state

        if (
            self.degraded_warning_ms is not None
            and elapsed >= self.degraded_warning_ms
            and self._state == SafetyState.RUN
        ):
            self._transition(
                SafetyState.DEGRADED,
                reason="watchdog_degraded_latency",
                timestamp_ms=self._last_seen_ms,
                latch=False,
            )

        return self._state

    def heartbeat(
        self,
        *,
        channel_a_ok: bool,
        channel_b_ok: bool,
        now_ms: float,
        degraded: bool = False,
        source: str = "heartbeat",
    ) -> SafetyState:
        """Process a dual-channel watchdog heartbeat at monotonic time ``now_ms``.

        Rules:
        - Clock anomalies (non-finite or regression) immediately latch ``LOCKED``.
        - Channel discrepancy (``channel_a_ok != channel_b_ok``) immediately
          latches ``LOCKED``.
        - Dual-channel trip (both ``False``) immediately latches ``SAFE_STOP``.
        - If the watchdog deadline was already missed prior to this heartbeat,
          the machine latches ``SAFE_STOP`` and rejects implicit recovery.
        - Once latched in ``SAFE_STOP`` or ``LOCKED``, healthy heartbeats update
          observed channel status but NEVER restore ``RUN`` or ``DEGRADED``.
        """
        status = ChannelStatus(
            channel_a_ok=channel_a_ok,
            channel_b_ok=channel_b_ok,
            timestamp_ms=float(now_ms) if math.isfinite(now_ms) else None,
            source=source,
        )
        return self.update(status, now_ms=now_ms, degraded=degraded)

    def update(
        self,
        status: ChannelStatus,
        *,
        now_ms: float | None = None,
        degraded: bool = False,
    ) -> SafetyState:
        """Process a ``ChannelStatus`` sample and watchdog pulse.

        If ``now_ms`` is omitted, ``status.timestamp_ms`` is used.
        """
        if not isinstance(status, ChannelStatus):
            raise TypeError("status must be a ChannelStatus instance")

        ts = status.timestamp_ms if now_ms is None else now_ms
        if ts is None:
            self._transition(
                SafetyState.LOCKED,
                reason="clock_missing_timestamp",
                timestamp_ms=self._last_seen_ms,
                latch=True,
            )
            return self._state

        if not self._validate_monotonic_clock(ts):
            return self._state

        now = float(ts)
        self._last_seen_ms = now
        self._channel_status = ChannelStatus(
            channel_a_ok=status.channel_a_ok,
            channel_b_ok=status.channel_b_ok,
            timestamp_ms=now,
            source=status.source,
        )

        # Evaluate channel integrity first (discrepancy always escalates to LOCKED).
        if self._channel_status.discrepancy:
            self._transition(
                SafetyState.LOCKED,
                reason=self._discrepancy_reason(self._channel_status),
                timestamp_ms=now,
                latch=True,
            )
            return self._state

        if self._channel_status.both_tripped:
            if self._state != SafetyState.LOCKED:
                self._transition(
                    SafetyState.SAFE_STOP,
                    reason="dual_channel_estop_tripped",
                    timestamp_ms=now,
                    latch=True,
                )
            return self._state

        # Both channels are OK here. If already latched, NEVER auto-recover.
        if self.is_latched:
            return self._state

        # Check whether the watchdog deadline elapsed before this heartbeat arrived.
        elapsed = now - self._last_heartbeat_ms
        if elapsed > self.watchdog_timeout_ms:
            self._transition(
                SafetyState.SAFE_STOP,
                reason="watchdog_timeout",
                timestamp_ms=now,
                latch=True,
            )
            return self._state

        # Fresh heartbeat with both channels healthy.
        self._last_heartbeat_ms = now

        if degraded:
            if self._state != SafetyState.DEGRADED:
                self._transition(
                    SafetyState.DEGRADED,
                    reason="degraded_advisory",
                    timestamp_ms=now,
                    latch=False,
                )
        elif self._state == SafetyState.DEGRADED:
            self._transition(
                SafetyState.RUN,
                reason="degraded_cleared",
                timestamp_ms=now,
                latch=False,
            )

        return self._state

    def trigger_estop(
        self,
        *,
        reason: str,
        now_ms: float | None = None,
        lock: bool = False,
        operator_id: str | None = None,
    ) -> SafetyState:
        """Immediately assert a software E-stop (``SAFE_STOP`` or ``LOCKED``)."""
        ts = self._last_seen_ms if now_ms is None else now_ms
        if not self._validate_monotonic_clock(ts):
            return self._state

        now = float(ts)
        self._last_seen_ms = now
        self._channel_status = ChannelStatus(
            channel_a_ok=False,
            channel_b_ok=False,
            timestamp_ms=now,
            source="software_estop",
        )
        clean_reason = reason.strip() if isinstance(reason, str) and reason.strip() else "manual_estop"
        target = SafetyState.LOCKED if (lock or self._state == SafetyState.LOCKED) else SafetyState.SAFE_STOP
        self._transition(
            target,
            reason=clean_reason,
            timestamp_ms=now,
            latch=True,
            operator_id=operator_id,
        )
        return self._state

    def reset(
        self,
        operator_id: str,
        *,
        channel_a_ok: bool = True,
        channel_b_ok: bool = True,
        reason: str = "operator_reset",
        now_ms: float | None = None,
    ) -> ResetDecision:
        """Attempt an explicit dual-channel operator reset back to ``RUN``.

        A reset is accepted ONLY when:
        1. ``operator_id`` is a non-empty string (and authorized, if an allowlist
           was configured).
        2. ``reason`` is a non-empty string.
        3. Both ``channel_a_ok`` and ``channel_b_ok`` are explicitly ``True``.
        4. If ``require_prior_clear_observation`` is enabled, the last observed
           hardware ``channel_status`` must already have both channels OK.
        5. ``now_ms`` (when provided) is finite and monotonic.
        """
        ts = self._last_seen_ms if now_ms is None else now_ms
        if not math.isfinite(ts):
            self._transition(
                SafetyState.LOCKED,
                reason="reset_rejected:clock_non_finite",
                timestamp_ms=self._last_seen_ms,
                latch=True,
                operator_id=operator_id if isinstance(operator_id, str) else None,
            )
            return ResetDecision(
                accepted=False,
                state=self._state,
                reason="clock_non_finite",
                operator_id=str(operator_id),
                timestamp_ms=self._last_seen_ms,
                actuation_allowed=self.actuation_allowed,
            )

        now = float(ts)
        if now < self._last_seen_ms:
            self._transition(
                SafetyState.LOCKED,
                reason="reset_rejected:clock_regression",
                timestamp_ms=self._last_seen_ms,
                latch=True,
                operator_id=operator_id if isinstance(operator_id, str) else None,
            )
            return ResetDecision(
                accepted=False,
                state=self._state,
                reason="clock_regression",
                operator_id=str(operator_id),
                timestamp_ms=self._last_seen_ms,
                actuation_allowed=self.actuation_allowed,
            )

        self._last_seen_ms = now

        if not isinstance(channel_a_ok, bool) or not isinstance(channel_b_ok, bool):
            self._transition(
                SafetyState.LOCKED,
                reason="reset_rejected:invalid_channel_type",
                timestamp_ms=now,
                latch=True,
                operator_id=operator_id if isinstance(operator_id, str) else None,
            )
            return ResetDecision(
                accepted=False,
                state=self._state,
                reason="invalid_channel_type",
                operator_id=str(operator_id),
                timestamp_ms=now,
                actuation_allowed=self.actuation_allowed,
            )

        if not isinstance(operator_id, str) or not operator_id.strip():
            self._record_rejected_reset(
                "missing_operator_id", now, operator_id=None
            )
            return ResetDecision(
                accepted=False,
                state=self._state,
                reason="missing_operator_id",
                operator_id="",
                timestamp_ms=now,
                actuation_allowed=self.actuation_allowed,
            )

        clean_operator = operator_id.strip()
        if (
            self._authorized_operators is not None
            and clean_operator not in self._authorized_operators
        ):
            self._record_rejected_reset(
                "unauthorized_operator", now, operator_id=clean_operator
            )
            return ResetDecision(
                accepted=False,
                state=self._state,
                reason="unauthorized_operator",
                operator_id=clean_operator,
                timestamp_ms=now,
                actuation_allowed=self.actuation_allowed,
            )

        if not isinstance(reason, str) or not reason.strip():
            self._record_rejected_reset(
                "missing_reset_reason", now, operator_id=clean_operator
            )
            return ResetDecision(
                accepted=False,
                state=self._state,
                reason="missing_reset_reason",
                operator_id=clean_operator,
                timestamp_ms=now,
                actuation_allowed=self.actuation_allowed,
            )

        clean_reason = reason.strip()

        # Verify both channels on the reset request itself.
        if channel_a_ok != channel_b_ok:
            self._channel_status = ChannelStatus(
                channel_a_ok=channel_a_ok,
                channel_b_ok=channel_b_ok,
                timestamp_ms=now,
                source="operator_reset",
            )
            self._transition(
                SafetyState.LOCKED,
                reason="reset_rejected:channel_discrepancy",
                timestamp_ms=now,
                latch=True,
                operator_id=clean_operator,
            )
            return ResetDecision(
                accepted=False,
                state=self._state,
                reason="channel_discrepancy",
                operator_id=clean_operator,
                timestamp_ms=now,
                actuation_allowed=self.actuation_allowed,
            )

        if not (channel_a_ok and channel_b_ok):
            self._channel_status = ChannelStatus(
                channel_a_ok=False,
                channel_b_ok=False,
                timestamp_ms=now,
                source="operator_reset",
            )
            target = (
                SafetyState.LOCKED
                if self._state == SafetyState.LOCKED
                else SafetyState.SAFE_STOP
            )
            self._transition(
                target,
                reason="reset_rejected:channels_not_cleared",
                timestamp_ms=now,
                latch=True,
                operator_id=clean_operator,
            )
            return ResetDecision(
                accepted=False,
                state=self._state,
                reason="channels_not_cleared",
                operator_id=clean_operator,
                timestamp_ms=now,
                actuation_allowed=self.actuation_allowed,
            )

        if (
            self._require_prior_clear_observation
            and self.is_latched
            and not self._channel_status.both_ok
        ):
            self._record_rejected_reset(
                "fault_not_yet_observed_clear", now, operator_id=clean_operator
            )
            return ResetDecision(
                accepted=False,
                state=self._state,
                reason="fault_not_yet_observed_clear",
                operator_id=clean_operator,
                timestamp_ms=now,
                actuation_allowed=self.actuation_allowed,
            )

        # Dual-channel operator reset verified: restore RUN and refresh watchdog.
        self._channel_status = ChannelStatus(
            channel_a_ok=True,
            channel_b_ok=True,
            timestamp_ms=now,
            source="operator_reset",
        )
        self._last_heartbeat_ms = now
        self._latched = False
        self._transition(
            SafetyState.RUN,
            reason=f"operator_reset:{clean_reason}",
            timestamp_ms=now,
            latch=False,
            operator_id=clean_operator,
        )
        return ResetDecision(
            accepted=True,
            state=self._state,
            reason=clean_reason,
            operator_id=clean_operator,
            timestamp_ms=now,
            actuation_allowed=self.actuation_allowed,
        )

    def _validate_monotonic_clock(self, now_ms: float) -> bool:
        if not isinstance(now_ms, (int, float)) or isinstance(now_ms, bool) or not math.isfinite(now_ms):
            self._transition(
                SafetyState.LOCKED,
                reason="clock_non_finite",
                timestamp_ms=self._last_seen_ms,
                latch=True,
            )
            return False
        if float(now_ms) < self._last_seen_ms:
            self._transition(
                SafetyState.LOCKED,
                reason="clock_regression",
                timestamp_ms=self._last_seen_ms,
                latch=True,
            )
            return False
        return True

    @staticmethod
    def _discrepancy_reason(status: ChannelStatus) -> str:
        if not status.channel_a_ok and status.channel_b_ok:
            return "channel_discrepancy:channel_a_fault"
        return "channel_discrepancy:channel_b_fault"

    def _transition(
        self,
        new_state: SafetyState,
        *,
        reason: str,
        timestamp_ms: float,
        latch: bool,
        operator_id: str | None = None,
    ) -> None:
        prev_state = self._state
        self._state = new_state
        if latch or new_state in (SafetyState.SAFE_STOP, SafetyState.LOCKED):
            self._latched = True
            self._last_fault_reason = reason
        self._history.append(
            EStopTransition(
                timestamp_ms=timestamp_ms,
                from_state=prev_state,
                to_state=new_state,
                reason=reason,
                channel_a_ok=self._channel_status.channel_a_ok,
                channel_b_ok=self._channel_status.channel_b_ok,
                actuation_allowed=self.actuation_allowed,
                operator_id=operator_id,
            )
        )

    def _record_rejected_reset(
        self, reason: str, timestamp_ms: float, *, operator_id: str | None
    ) -> None:
        self._history.append(
            EStopTransition(
                timestamp_ms=timestamp_ms,
                from_state=self._state,
                to_state=self._state,
                reason=f"reset_rejected:{reason}",
                channel_a_ok=self._channel_status.channel_a_ok,
                channel_b_ok=self._channel_status.channel_b_ok,
                actuation_allowed=self.actuation_allowed,
                operator_id=operator_id,
            )
        )
