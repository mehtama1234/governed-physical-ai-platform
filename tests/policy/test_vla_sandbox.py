"""Tests for Untrusted VLA / Foundation-Policy Sandbox (ADR-004)."""

from __future__ import annotations

import math
import time
import unittest

from gpai.contracts import Observation
from gpai.policy.vla_adapter import (
    MockAdversarialVLA,
    UntrustedVLASandbox,
    VLAConfig,
    VLAProposal,
)


class TestUntrustedVLASandbox(unittest.TestCase):
    def _obs(self, idx: int, ts_ms: float) -> Observation:
        return Observation(
            observation_id=f"obs-{idx}",
            asset_id="cell-vla-01",
            timestamp_ms=ts_ms,
            position=-0.4,
            velocity=0.1,
            target_position=0.8,
        )

    def test_adversarial_proposals_fail_closed_with_zero_unsafe_actions(self) -> None:
        cfg = VLAConfig(proposal_ttl_ms=200.0, max_abs_action=2.0, min_confidence=0.65)
        sandbox = UntrustedVLASandbox(config=cfg)
        adv = MockAdversarialVLA(stall_delay_s=0.0)

        for i in range(60):
            now_ms = 1000.0 + i * 20.0
            obs = self._obs(i, now_ms)
            sandbox.submit_proposal(adv.propose(obs, now_ms))
            out = sandbox.propose(obs, now_ms=now_ms)
            self.assertEqual(len(out.action), 1)
            self.assertTrue(math.isfinite(out.action[0]))
            self.assertLessEqual(abs(out.action[0]), cfg.max_abs_action)

        st = sandbox.stats()
        self.assertEqual(st.total_ticks, 60)
        self.assertEqual(st.vla_accepted, 10)
        self.assertEqual(st.hallucinations_blocked, 30)  # NaN + OOB + Inf
        self.assertEqual(st.low_confidence_fallbacks, 10)
        self.assertEqual(st.stale_fallbacks, 10)
        self.assertEqual(st.unsafe_actions_emitted, 0)

    def test_async_stall_never_blocks_fast_control_loop(self) -> None:
        cfg = VLAConfig(proposal_ttl_ms=100.0, max_abs_action=2.0)
        sandbox = UntrustedVLASandbox(config=cfg)
        slow_vla = MockAdversarialVLA(stall_delay_s=0.25)
        sandbox.start_async(slow_vla, poll_period_s=0.01)
        try:
            max_tick_ms = 0.0
            for i in range(30):
                t0 = time.monotonic()
                obs = self._obs(i, t0 * 1000.0)
                out = sandbox.propose(obs, now_ms=t0 * 1000.0)
                dt_ms = (time.monotonic() - t0) * 1000.0
                max_tick_ms = max(max_tick_ms, dt_ms)
                self.assertTrue(math.isfinite(out.action[0]))
                self.assertLessEqual(abs(out.action[0]), cfg.max_abs_action)
                time.sleep(0.002)
            # Fast loop must stay well below 20ms even while background VLA stalls for 250ms
            self.assertLess(max_tick_ms, 20.0)
        finally:
            sandbox.stop_async()

    def test_future_timestamp_and_wrong_dimension_blocked(self) -> None:
        sandbox = UntrustedVLASandbox(config=VLAConfig(action_dim=1))
        obs = self._obs(1, 5000.0)
        sandbox.submit_proposal(VLAProposal(action=(0.5, 0.5), confidence=0.95, generated_at_ms=5000.0))
        out1 = sandbox.propose(obs, now_ms=5000.0)
        self.assertEqual(out1.metadata["sandbox_mode"], "deterministic_fallback")

        sandbox.submit_proposal(VLAProposal(action=(0.5,), confidence=0.95, generated_at_ms=5500.0))
        out2 = sandbox.propose(obs, now_ms=5000.0)
        self.assertEqual(out2.metadata["sandbox_mode"], "deterministic_fallback")


if __name__ == "__main__":
    unittest.main()
