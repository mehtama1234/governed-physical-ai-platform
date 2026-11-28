"""Unit tests for the dual-channel software E-stop and watchdog state machine."""

from __future__ import annotations

import math
import unittest

from gpai.harness.streams.dual_channel_estop import (
    ChannelStatus,
    DualChannelEStop,
    EStopSnapshot,
    ResetDecision,
    SafetyState,
)


class TestDualChannelEStop(unittest.TestCase):
    def test_normal_run_requires_both_channels_and_fresh_watchdog(self) -> None:
        estop = DualChannelEStop(
            watchdog_timeout_ms=500.0,
            degraded_warning_ms=350.0,
            initial_now_ms=100.0,
        )
        self.assertEqual(estop.state, SafetyState.RUN)
        self.assertTrue(estop.actuation_allowed)
        self.assertFalse(estop.is_latched)
        self.assertTrue(estop.is_actuation_allowed(300.0))

        # Fresh dual-channel heartbeat keeps state in RUN and resets watchdog age.
        state = estop.heartbeat(channel_a_ok=True, channel_b_ok=True, now_ms=400.0)
        self.assertEqual(state, SafetyState.RUN)
        self.assertTrue(estop.actuation_allowed)
        self.assertEqual(estop.last_heartbeat_ms, 400.0)

        # Crossing degraded_warning_ms without exceeding timeout enters DEGRADED.
        state = estop.check_watchdog(760.0)
        self.assertEqual(state, SafetyState.DEGRADED)
        self.assertTrue(estop.actuation_allowed)
        self.assertFalse(estop.is_latched)

        # Fresh clean heartbeat before timeout restores RUN from DEGRADED.
        state = estop.heartbeat(channel_a_ok=True, channel_b_ok=True, now_ms=850.0)
        self.assertEqual(state, SafetyState.RUN)
        self.assertTrue(estop.actuation_allowed)

        # Exact timeout boundary (elapsed == 500.0) is still alive.
        self.assertTrue(estop.is_actuation_allowed(1_350.0))

        # Exceeding watchdog_timeout_ms immediately latches SAFE_STOP.
        self.assertFalse(estop.is_actuation_allowed(1_350.1))
        self.assertEqual(estop.state, SafetyState.SAFE_STOP)
        self.assertFalse(estop.actuation_allowed)
        self.assertTrue(estop.is_latched)
        self.assertEqual(estop.last_fault_reason, "watchdog_timeout")

    def test_single_channel_fault_and_discrepancy_force_locked(self) -> None:
        # Channel A fault while Channel B OK -> LOCKED.
        estop_a = DualChannelEStop(watchdog_timeout_ms=500.0, initial_now_ms=0.0)
        state_a = estop_a.heartbeat(channel_a_ok=False, channel_b_ok=True, now_ms=100.0)
        self.assertEqual(state_a, SafetyState.LOCKED)
        self.assertFalse(estop_a.actuation_allowed)
        self.assertTrue(estop_a.is_latched)
        self.assertTrue(estop_a.channel_status.discrepancy)
        self.assertEqual(estop_a.last_fault_reason, "channel_discrepancy:channel_a_fault")

        # Channel B fault while Channel A OK -> LOCKED.
        estop_b = DualChannelEStop(watchdog_timeout_ms=500.0, initial_now_ms=0.0)
        state_b = estop_b.update(
            ChannelStatus(channel_a_ok=True, channel_b_ok=False, timestamp_ms=50.0)
        )
        self.assertEqual(state_b, SafetyState.LOCKED)
        self.assertFalse(estop_b.actuation_allowed)
        self.assertTrue(estop_b.is_latched)
        self.assertEqual(estop_b.last_fault_reason, "channel_discrepancy:channel_b_fault")

        # Simultaneous dual-channel trip -> SAFE_STOP, then discrepancy escalates to LOCKED.
        estop_both = DualChannelEStop(watchdog_timeout_ms=500.0, initial_now_ms=0.0)
        self.assertEqual(
            estop_both.heartbeat(channel_a_ok=False, channel_b_ok=False, now_ms=50.0),
            SafetyState.SAFE_STOP,
        )
        self.assertFalse(estop_both.actuation_allowed)
        self.assertEqual(
            estop_both.heartbeat(channel_a_ok=True, channel_b_ok=False, now_ms=100.0),
            SafetyState.LOCKED,
        )
        self.assertFalse(estop_both.actuation_allowed)

    def test_automatic_self_recovery_without_operator_reset_is_rejected(self) -> None:
        # Case 1: Recovery attempt after single-channel discrepancy (LOCKED).
        estop_locked = DualChannelEStop(watchdog_timeout_ms=500.0, initial_now_ms=0.0)
        estop_locked.heartbeat(channel_a_ok=False, channel_b_ok=True, now_ms=100.0)
        self.assertEqual(estop_locked.state, SafetyState.LOCKED)
        self.assertFalse(estop_locked.actuation_allowed)

        # Repeated healthy dual-channel heartbeats MUST NOT restore RUN.
        for t in (150.0, 200.0, 300.0, 400.0):
            state = estop_locked.heartbeat(channel_a_ok=True, channel_b_ok=True, now_ms=t)
            self.assertEqual(state, SafetyState.LOCKED)
            self.assertFalse(estop_locked.actuation_allowed)
            self.assertFalse(estop_locked.is_actuation_allowed(t))

        # Case 2: Recovery attempt after missed watchdog (SAFE_STOP).
        estop_wd = DualChannelEStop(watchdog_timeout_ms=200.0, initial_now_ms=0.0)
        # Late heartbeat arrives after timeout -> latches SAFE_STOP immediately.
        state = estop_wd.heartbeat(channel_a_ok=True, channel_b_ok=True, now_ms=250.0)
        self.assertEqual(state, SafetyState.SAFE_STOP)
        self.assertFalse(estop_wd.actuation_allowed)

        # Subsequent timely heartbeats still cannot auto-recover.
        for t in (300.0, 350.0, 400.0):
            state = estop_wd.heartbeat(channel_a_ok=True, channel_b_ok=True, now_ms=t)
            self.assertEqual(state, SafetyState.SAFE_STOP)
            self.assertFalse(estop_wd.actuation_allowed)

    def test_invalid_operator_reset_requests_are_rejected_fail_closed(self) -> None:
        estop = DualChannelEStop(
            watchdog_timeout_ms=500.0,
            initial_now_ms=0.0,
            authorized_operators=["op-alice", "op-bob"],
        )
        estop.trigger_estop(reason="cell_door_opened", now_ms=100.0)
        self.assertEqual(estop.state, SafetyState.SAFE_STOP)
        self.assertFalse(estop.actuation_allowed)

        # Empty operator ID rejected.
        res_empty_op = estop.reset(
            "   ",
            channel_a_ok=True,
            channel_b_ok=True,
            reason="door closed",
            now_ms=150.0,
        )
        self.assertIsInstance(res_empty_op, ResetDecision)
        self.assertFalse(res_empty_op)
        self.assertFalse(res_empty_op.accepted)
        self.assertEqual(res_empty_op.reason, "missing_operator_id")
        self.assertEqual(estop.state, SafetyState.SAFE_STOP)
        self.assertFalse(estop.actuation_allowed)

        # Unauthorized operator rejected.
        res_unauth = estop.reset(
            "op-mallory",
            channel_a_ok=True,
            channel_b_ok=True,
            reason="bypass",
            now_ms=160.0,
        )
        self.assertFalse(res_unauth.accepted)
        self.assertEqual(res_unauth.reason, "unauthorized_operator")
        self.assertFalse(estop.actuation_allowed)

        # Empty reason rejected.
        res_no_reason = estop.reset(
            "op-alice",
            channel_a_ok=True,
            channel_b_ok=True,
            reason="  ",
            now_ms=170.0,
        )
        self.assertFalse(res_no_reason.accepted)
        self.assertEqual(res_no_reason.reason, "missing_reset_reason")
        self.assertFalse(estop.actuation_allowed)

        # Both channels still False rejected.
        res_not_clear = estop.reset(
            "op-alice",
            channel_a_ok=False,
            channel_b_ok=False,
            reason="still tripped",
            now_ms=180.0,
        )
        self.assertFalse(res_not_clear.accepted)
        self.assertEqual(res_not_clear.reason, "channels_not_cleared")
        self.assertEqual(estop.state, SafetyState.SAFE_STOP)
        self.assertFalse(estop.actuation_allowed)

        # Partial channel confirmation (discrepancy) rejected and escalates to LOCKED.
        res_partial = estop.reset(
            "op-alice",
            channel_a_ok=True,
            channel_b_ok=False,
            reason="only channel A cleared",
            now_ms=190.0,
        )
        self.assertFalse(res_partial.accepted)
        self.assertEqual(res_partial.reason, "channel_discrepancy")
        self.assertEqual(estop.state, SafetyState.LOCKED)
        self.assertFalse(estop.actuation_allowed)

    def test_valid_operator_reset_after_fault_clearance_restores_run(self) -> None:
        estop = DualChannelEStop(
            watchdog_timeout_ms=500.0,
            initial_now_ms=0.0,
            authorized_operators=["safety-eng-01"],
            require_prior_clear_observation=True,
        )
        # Fault via single-channel discrepancy -> LOCKED.
        estop.heartbeat(channel_a_ok=True, channel_b_ok=False, now_ms=100.0)
        self.assertEqual(estop.state, SafetyState.LOCKED)
        self.assertFalse(estop.actuation_allowed)

        # With require_prior_clear_observation=True, reset before hardware reads clear fails.
        premature = estop.reset(
            "safety-eng-01",
            channel_a_ok=True,
            channel_b_ok=True,
            reason="attempted before hardware clear",
            now_ms=150.0,
        )
        self.assertFalse(premature.accepted)
        self.assertEqual(premature.reason, "fault_not_yet_observed_clear")
        self.assertEqual(estop.state, SafetyState.LOCKED)
        self.assertFalse(estop.actuation_allowed)

        # Hardware reports both channels clear, yet machine stays LOCKED until explicit reset.
        estop.heartbeat(channel_a_ok=True, channel_b_ok=True, now_ms=200.0)
        self.assertEqual(estop.state, SafetyState.LOCKED)
        self.assertFalse(estop.actuation_allowed)

        # Valid explicit dual-channel operator reset restores RUN and refreshes watchdog.
        decision = estop.reset(
            "safety-eng-01",
            channel_a_ok=True,
            channel_b_ok=True,
            reason="relay replaced and dual-channel loop verified",
            now_ms=250.0,
        )
        self.assertTrue(decision)
        self.assertTrue(decision.accepted)
        self.assertEqual(decision.state, SafetyState.RUN)
        self.assertTrue(decision.actuation_allowed)
        self.assertEqual(decision.operator_id, "safety-eng-01")
        self.assertEqual(estop.state, SafetyState.RUN)
        self.assertTrue(estop.actuation_allowed)
        self.assertFalse(estop.is_latched)
        self.assertEqual(estop.last_heartbeat_ms, 250.0)

        # Subsequent normal operation continues cleanly within watchdog timeout.
        self.assertTrue(estop.is_actuation_allowed(600.0))
        snap = estop.snapshot(650.0)
        self.assertIsInstance(snap, EStopSnapshot)
        self.assertEqual(snap.state, SafetyState.RUN)
        self.assertTrue(snap.actuation_allowed)
        self.assertTrue(snap.watchdog_alive)
        self.assertEqual(snap.watchdog_age_ms, 400.0)
        self.assertGreaterEqual(len(estop.history), 3)
        self.assertEqual(estop.history[-1].operator_id, "safety-eng-01")
        self.assertEqual(estop.history[-1].to_state, SafetyState.RUN)

    def test_clock_anomalies_and_initial_fault_fail_closed(self) -> None:
        # Initial channel discrepancy starts LOCKED.
        estop_init_disc = DualChannelEStop(
            watchdog_timeout_ms=500.0,
            channel_a_ok=True,
            channel_b_ok=False,
        )
        self.assertEqual(estop_init_disc.state, SafetyState.LOCKED)
        self.assertFalse(estop_init_disc.actuation_allowed)

        # Initial dual-channel trip starts SAFE_STOP.
        estop_init_trip = DualChannelEStop(
            watchdog_timeout_ms=500.0,
            channel_a_ok=False,
            channel_b_ok=False,
        )
        self.assertEqual(estop_init_trip.state, SafetyState.SAFE_STOP)
        self.assertFalse(estop_init_trip.actuation_allowed)

        # Clock regression immediately locks fail-closed.
        estop = DualChannelEStop(watchdog_timeout_ms=500.0, initial_now_ms=100.0)
        estop.heartbeat(channel_a_ok=True, channel_b_ok=True, now_ms=200.0)
        self.assertEqual(estop.check_watchdog(199.0), SafetyState.LOCKED)
        self.assertFalse(estop.actuation_allowed)
        self.assertEqual(estop.last_fault_reason, "clock_regression")

        # Non-finite timestamp immediately locks fail-closed.
        estop_nan = DualChannelEStop(watchdog_timeout_ms=500.0, initial_now_ms=0.0)
        self.assertEqual(estop_nan.check_watchdog(math.nan), SafetyState.LOCKED)
        self.assertFalse(estop_nan.actuation_allowed)
        self.assertEqual(estop_nan.last_fault_reason, "clock_non_finite")

        # ChannelStatus rejects non-boolean channel values.
        with self.assertRaises(TypeError):
            ChannelStatus(channel_a_ok=1, channel_b_ok=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            DualChannelEStop(watchdog_timeout_ms=0.0)
        with self.assertRaises(ValueError):
            DualChannelEStop(watchdog_timeout_ms=100.0, degraded_warning_ms=100.0)


if __name__ == "__main__":
    unittest.main()
