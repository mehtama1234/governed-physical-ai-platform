"""Hardened deterministic fail-closed ActionGateway.

Guards against stale observations, future-dated clocks, NaN/Inf timestamps or
actions, out-of-bounds actions, rate-limit spikes, and asset/mode mismatches.
"""

from __future__ import annotations

import math
from typing import Sequence

from gpai.contracts import ActionProposal, GatewayDecision


class ActionGateway:
    """Apply deterministic fail-closed safety checks before actuation."""

    def __init__(
        self,
        *,
        asset_id: str,
        action_low: Sequence[float],
        action_high: Sequence[float],
        freshness_limit_ms: float,
        fallback_action: Sequence[float],
        allowed_modes: Sequence[str] = ("autonomous", "supervised"),
        max_step_delta: Sequence[float] | None = None,
        require_explicit_ack: bool = False,
    ) -> None:
        if not asset_id:
            raise ValueError("asset_id must be non-empty")
        if not math.isfinite(freshness_limit_ms) or freshness_limit_ms < 0.0:
            raise ValueError("freshness_limit_ms must be finite and non-negative")

        self.asset_id = asset_id
        self.action_low = tuple(float(v) for v in action_low)
        self.action_high = tuple(float(v) for v in action_high)
        self.fallback_action = tuple(float(v) for v in fallback_action)
        self.freshness_limit_ms = float(freshness_limit_ms)
        self.allowed_modes = frozenset(allowed_modes)
        self.max_step_delta = (
            None if max_step_delta is None else tuple(float(v) for v in max_step_delta)
        )
        self.require_explicit_ack = bool(require_explicit_ack)
        self._last_action: tuple[float, ...] | None = None
        self._pending_action: tuple[float, ...] | None = None

        if not self.action_low or not (
            len(self.action_low) == len(self.action_high) == len(self.fallback_action)
        ):
            raise ValueError("action bounds and fallback must be non-empty with equal dimensions")
        if not all(
            math.isfinite(lo) and math.isfinite(hi) and math.isfinite(fb)
            for lo, hi, fb in zip(self.action_low, self.action_high, self.fallback_action)
        ):
            raise ValueError("action bounds and fallback must be finite")
        if any(lo > hi for lo, hi in zip(self.action_low, self.action_high)):
            raise ValueError("lower action bound exceeds upper bound")
        if any(
            fb < lo or fb > hi
            for lo, hi, fb in zip(self.action_low, self.action_high, self.fallback_action)
        ):
            raise ValueError("fallback_action must lie within [action_low, action_high]")
        if self.max_step_delta is not None:
            if len(self.max_step_delta) != len(self.action_low) or any(
                v < 0.0 or not math.isfinite(v) for v in self.max_step_delta
            ):
                raise ValueError("max_step_delta values must be finite and non-negative")

    @property
    def last_acknowledged_action(self) -> tuple[float, ...] | None:
        return self._last_action

    @property
    def pending_action(self) -> tuple[float, ...] | None:
        return self._pending_action

    def confirm_actuation(self, applied_action: Sequence[float] | None = None) -> tuple[float, ...] | None:
        """Commit the downstream-acknowledged actuator command to slew-rate history."""
        if applied_action is not None:
            act = tuple(float(v) for v in applied_action)
            if len(act) != len(self.action_low) or not all(math.isfinite(v) for v in act):
                raise ValueError("applied_action must match dimension and be finite")
            self._last_action = act
        elif self._pending_action is not None:
            self._last_action = self._pending_action
        self._pending_action = None
        return self._last_action

    def rollback_pending_actuation(self) -> None:
        """Discard unacknowledged pending command on downstream transport failure."""
        self._pending_action = None

    def reset(self) -> None:
        self._last_action = None
        self._pending_action = None

    def evaluate(self, proposal: ActionProposal, *, now_ms: float) -> GatewayDecision:
        def _decide(status: str, action: tuple[float, ...], reason: str) -> GatewayDecision:
            if status in ("accepted", "fallback"):
                if self.require_explicit_ack:
                    self._pending_action = action
                else:
                    self._last_action = action
            return GatewayDecision(
                proposal_id=proposal.proposal_id,
                status=status,
                action=action,
                reason=reason,
                decided_at_ms=now_ms if math.isfinite(now_ms) else -1.0,
                policy_version=proposal.policy_version,
                asset_id=proposal.asset_id,
            )

        if proposal.asset_id != self.asset_id:
            return _decide("rejected", (), "asset_mismatch")
        if proposal.mode not in self.allowed_modes:
            return _decide("rejected", (), "mode_unauthorized")
        if len(proposal.action) != len(self.action_low):
            return _decide("rejected", (), "action_dimension_mismatch")

        if not math.isfinite(now_ms):
            return _decide("fallback", self.fallback_action, "non_finite_clock")
        if not math.isfinite(proposal.observation_time_ms):
            return _decide("fallback", self.fallback_action, "non_finite_observation_time")
        if proposal.observation_time_ms > now_ms:
            return _decide("fallback", self.fallback_action, "future_observation")
        if now_ms - proposal.observation_time_ms > self.freshness_limit_ms:
            return _decide("fallback", self.fallback_action, "stale_observation")
        if not math.isfinite(proposal.deadline_ms) or now_ms > proposal.deadline_ms:
            return _decide("fallback", self.fallback_action, "missed_deadline")

        if not all(math.isfinite(v) for v in proposal.action):
            return _decide("fallback", self.fallback_action, "non_finite_action")
        if any(
            v < lo or v > hi
            for v, lo, hi in zip(proposal.action, self.action_low, self.action_high)
        ):
            return _decide("fallback", self.fallback_action, "action_out_of_bounds")
        if self.max_step_delta is not None and self._last_action is not None:
            if any(
                abs(v - prev) > limit
                for v, prev, limit in zip(proposal.action, self._last_action, self.max_step_delta)
            ):
                return _decide("fallback", self.fallback_action, "action_rate_exceeded")

        return _decide("accepted", tuple(float(v) for v in proposal.action), "accepted")
