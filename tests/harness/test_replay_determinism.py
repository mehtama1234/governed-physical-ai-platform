"""Unit tests for the bit-exact offline replay determinism engine."""

from __future__ import annotations

import math
import unittest

from gpai.contracts import Observation
from gpai.control.safety_filter import ControlSafetyFilter, SafetyBounds
from gpai.harness.action_gateway import ActionGateway
from gpai.harness.streams.replay_determinism import (
    ReplayDiff,
    ReplayFrame,
    ReplayRunResult,
    run_deterministic_replay,
    verify_replay_parity,
)
from gpai.policy.baseline import CandidatePolicy


def _build_100_step_trace(
    *,
    asset_id: str = "cell-01",
    spike_age_step: int | None = None,
    spike_age_ms: float = 25.0,
    equilibrium_prefix: int = 0,
) -> list[ReplayFrame]:
    """Build a deterministic 100-step recorded trace of Observation + now_ms frames."""
    frames: list[ReplayFrame] = []
    pos = 0.0
    vel = 0.0
    dt = 0.05

    for step in range(100):
        obs_time_ms = 10_000.0 + step * 50.0
        age_ms = spike_age_ms if step == spike_age_step else 5.0
        now_ms = obs_time_ms + age_ms

        if step < equilibrium_prefix:
            target = 0.0
            cur_pos = 0.0
            cur_vel = 0.0
        else:
            # Smoothly varying deterministic trajectory exercising nominal & boundary regions
            target = 0.8 if step < 60 else -0.6
            cur_pos = round(pos, 6)
            cur_vel = round(vel, 6)
            accel = max(-1.8, min(1.8, 1.5 * (target - pos) - 1.2 * vel))
            vel = vel + accel * dt - 0.1 * vel * dt
            pos = pos + vel * dt

        obs = Observation(
            observation_id=f"rec-obs-{step:03d}",
            asset_id=asset_id,
            timestamp_ms=obs_time_ms,
            position=cur_pos,
            velocity=cur_vel,
            target_position=target,
            temperature_c=36.5 + 0.01 * step,
        )
        frames.append(ReplayFrame(step=step, observation=obs, now_ms=now_ms))
    return frames


def _make_gateway(
    *,
    asset_id: str = "cell-01",
    freshness_limit_ms: float = 50.0,
    max_step_delta: tuple[float, ...] | None = (2.0,),
) -> ActionGateway:
    return ActionGateway(
        asset_id=asset_id,
        action_low=(-2.0,),
        action_high=(2.0,),
        freshness_limit_ms=freshness_limit_ms,
        fallback_action=(0.0,),
        allowed_modes=("autonomous", "supervised"),
        max_step_delta=max_step_delta,
    )


class TestReplayDeterminism(unittest.TestCase):
    def test_repeated_100_step_replays_produce_100_percent_parity(self) -> None:
        frames = _build_100_step_trace()
        policy = CandidatePolicy(version="candidate-v2", kp=2.1, kd=1.95)
        safety_filter = ControlSafetyFilter(bounds=SafetyBounds())
        gateway = _make_gateway()

        run_a = run_deterministic_replay(
            frames,
            policy=policy,
            safety_filter=safety_filter,
            gateway=gateway,
        )
        # Re-run using the exact same gateway instance to verify automatic reset & isolation
        run_b = run_deterministic_replay(
            frames,
            policy=policy,
            safety_filter=safety_filter,
            gateway=gateway,
        )
        # Re-run using completely fresh component instances
        run_c = run_deterministic_replay(
            frames,
            policy=CandidatePolicy(version="candidate-v2", kp=2.1, kd=1.95),
            safety_filter=ControlSafetyFilter(bounds=SafetyBounds()),
            gateway=_make_gateway(),
        )

        self.assertIsInstance(run_a, ReplayRunResult)
        self.assertEqual(run_a.total_steps, 100)
        self.assertEqual(len(run_a.steps), 100)
        self.assertEqual(len(run_a.trace_sha256), 64)
        self.assertEqual(run_a.trace_sha256, run_b.trace_sha256)
        self.assertEqual(run_a.trace_sha256, run_c.trace_sha256)

        diff_ab = verify_replay_parity(run_a, run_b)
        diff_ac = verify_replay_parity(run_a, run_c)

        for diff in (diff_ab, diff_ac):
            self.assertIsInstance(diff, ReplayDiff)
            self.assertTrue(diff.exact_match)
            self.assertEqual(diff.parity_ratio, 1.0)
            self.assertEqual(diff.matching_steps, 100)
            self.assertEqual(diff.diverging_steps, 0)
            self.assertIsNone(diff.first_divergence_step)
            self.assertEqual(diff.changed_fields, ())
            self.assertEqual(diff.baseline_sha256, diff.candidate_sha256)

    def test_single_policy_gain_change_pinpoints_exact_first_divergence_step(self) -> None:
        # First 37 steps are at zero error (pos=0, vel=0, target=0), so kp changes
        # must remain bit-identical through step 36 and diverge at exact step 37.
        frames = _build_100_step_trace(equilibrium_prefix=37)
        safety_filter = ControlSafetyFilter(bounds=SafetyBounds())

        base_run = run_deterministic_replay(
            frames,
            policy=CandidatePolicy(version="candidate-v2", kp=2.1, kd=1.95),
            safety_filter=safety_filter,
            gateway=_make_gateway(),
        )
        tweaked_run = run_deterministic_replay(
            frames,
            policy=CandidatePolicy(version="candidate-v2", kp=2.15, kd=1.95),
            safety_filter=safety_filter,
            gateway=_make_gateway(),
        )

        self.assertNotEqual(base_run.trace_sha256, tweaked_run.trace_sha256)

        diff = verify_replay_parity(base_run, tweaked_run)
        self.assertFalse(diff.exact_match)
        self.assertEqual(diff.first_divergence_step, 37)
        self.assertEqual(diff.matching_steps, 37)
        self.assertEqual(diff.diverging_steps, 63)
        self.assertAlmostEqual(diff.parity_ratio, 0.37, places=6)
        self.assertIn("proposed_action", diff.changed_fields)
        self.assertIn("filtered_action", diff.changed_fields)
        self.assertIn("final_action", diff.changed_fields)

    def test_gateway_freshness_threshold_change_pinpoints_exact_divergence_step(self) -> None:
        # Step 42 has observation age 25ms (all other steps have age 5ms).
        # Tightening freshness_limit_ms from 50ms to 20ms must diverge at exact step 42.
        frames = _build_100_step_trace(spike_age_step=42, spike_age_ms=25.0)
        policy = CandidatePolicy(version="candidate-v2", kp=1.8, kd=1.7)
        safety_filter = ControlSafetyFilter(bounds=SafetyBounds())

        loose_gw_run = run_deterministic_replay(
            frames,
            policy=policy,
            safety_filter=safety_filter,
            gateway=_make_gateway(freshness_limit_ms=50.0, max_step_delta=None),
        )
        tight_gw_run = run_deterministic_replay(
            frames,
            policy=policy,
            safety_filter=safety_filter,
            gateway=_make_gateway(freshness_limit_ms=20.0, max_step_delta=None),
        )

        self.assertEqual(loose_gw_run.fallback_count, 0)
        self.assertEqual(tight_gw_run.fallback_count, 1)
        self.assertEqual(tight_gw_run.steps[42].gateway_status, "fallback")
        self.assertEqual(tight_gw_run.steps[42].gateway_reason, "stale_observation")
        self.assertNotEqual(loose_gw_run.trace_sha256, tight_gw_run.trace_sha256)

        diff = verify_replay_parity(loose_gw_run, tight_gw_run)
        self.assertFalse(diff.exact_match)
        self.assertEqual(diff.first_divergence_step, 42)
        self.assertEqual(diff.matching_steps, 99)
        self.assertEqual(diff.diverging_steps, 1)
        self.assertAlmostEqual(diff.parity_ratio, 0.99, places=6)
        self.assertIn("gateway_status", diff.changed_fields)
        self.assertIn("gateway_reason", diff.changed_fields)
        self.assertIn("final_action", diff.changed_fields)

    def test_gateway_rate_limit_threshold_change_pinpoints_divergence(self) -> None:
        frames = _build_100_step_trace(equilibrium_prefix=10)
        policy = CandidatePolicy(version="candidate-v2", kp=2.5, kd=1.0)
        safety_filter = ControlSafetyFilter(bounds=SafetyBounds())

        relaxed = run_deterministic_replay(
            frames,
            policy=policy,
            safety_filter=safety_filter,
            gateway=_make_gateway(max_step_delta=(4.0,)),
        )
        strict = run_deterministic_replay(
            frames,
            policy=policy,
            safety_filter=safety_filter,
            gateway=_make_gateway(max_step_delta=(0.5,)),
        )

        self.assertNotEqual(relaxed.trace_sha256, strict.trace_sha256)
        diff = verify_replay_parity(relaxed, strict)
        self.assertFalse(diff.exact_match)
        # Step 10 is the first non-zero action jump after equilibrium at 0.0
        self.assertEqual(diff.first_divergence_step, 10)
        self.assertEqual(strict.steps[10].gateway_reason, "action_rate_exceeded")

    def test_non_finite_clock_frame_hashing_is_deterministic_and_fail_closed(self) -> None:
        obs = Observation(
            observation_id="obs-nan",
            asset_id="cell-01",
            timestamp_ms=1000.0,
            position=0.1,
            velocity=0.0,
            target_position=0.5,
        )
        frames = [
            ReplayFrame(step=0, observation=obs, now_ms=1005.0),
            ReplayFrame(step=1, observation=obs, now_ms=float("nan")),
            ReplayFrame(step=2, observation=obs, now_ms=float("inf")),
        ]
        policy = CandidatePolicy()
        sf = ControlSafetyFilter()

        r1 = run_deterministic_replay(frames, policy=policy, safety_filter=sf, gateway=_make_gateway())
        r2 = run_deterministic_replay(frames, policy=policy, safety_filter=sf, gateway=_make_gateway())

        self.assertEqual(r1.trace_sha256, r2.trace_sha256)
        self.assertEqual(r1.fallback_count, 2)
        self.assertEqual(r1.steps[1].gateway_reason, "non_finite_clock")
        self.assertTrue(math.isnan(r1.steps[1].now_ms))

        diff = verify_replay_parity(r1, r2)
        self.assertTrue(diff.exact_match)
        self.assertEqual(diff.parity_ratio, 1.0)
        self.assertIsNone(diff.first_divergence_step)

    def test_empty_and_mismatched_length_traces(self) -> None:
        policy = CandidatePolicy()
        sf = ControlSafetyFilter()

        empty_a = run_deterministic_replay([], policy=policy, safety_filter=sf, gateway=_make_gateway())
        empty_b = run_deterministic_replay([], policy=policy, safety_filter=sf, gateway=_make_gateway())
        empty_diff = verify_replay_parity(empty_a, empty_b)
        self.assertTrue(empty_diff.exact_match)
        self.assertEqual(empty_diff.parity_ratio, 1.0)
        self.assertIsNone(empty_diff.first_divergence_step)

        frames = _build_100_step_trace()
        full_run = run_deterministic_replay(frames, policy=policy, safety_filter=sf, gateway=_make_gateway())
        prefix_run = run_deterministic_replay(frames[:25], policy=policy, safety_filter=sf, gateway=_make_gateway())
        len_diff = verify_replay_parity(full_run, prefix_run)
        self.assertFalse(len_diff.exact_match)
        self.assertEqual(len_diff.first_divergence_step, 25)
        self.assertEqual(len_diff.matching_steps, 25)
        self.assertEqual(len_diff.diverging_steps, 75)
        self.assertEqual(len_diff.changed_fields, ("trace_length",))

    def test_negative_frame_step_raises_value_error(self) -> None:
        obs = Observation("o0", "cell-01", 1000.0, 0.0, 0.0, 0.5)
        with self.assertRaises(ValueError):
            ReplayFrame(step=-1, observation=obs, now_ms=1005.0)


if __name__ == "__main__":
    unittest.main()
