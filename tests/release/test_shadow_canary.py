"""Unit tests for Stream 52: Live Shadow-Mode & Traffic-Splitting Canary Controller."""

from __future__ import annotations

import math
import unittest

from gpai.release.streams.shadow_canary import (
    CanaryConfig,
    CanaryState,
    CanaryStepResult,
    ShadowCanaryController,
)


def _baseline_policy(obs: tuple[float, float]) -> tuple[float, float]:
    return (0.5 * obs[0], -0.25 * obs[1])


def _healthy_candidate_policy(obs: tuple[float, float]) -> tuple[float, float]:
    # Small benign divergence well below drift thresholds.
    return (0.5 * obs[0] + 0.02, -0.25 * obs[1] - 0.01)


class TestShadowCanaryController(unittest.TestCase):
    def test_shadow_mode_never_actuates_candidate_while_measuring_divergence(
        self,
    ) -> None:
        config = CanaryConfig(
            initial_traffic_fraction=0.0,
            drift_window=5,
            action_drift_threshold=0.5,
            tracking_drift_threshold=0.5,
        )
        controller = ShadowCanaryController(
            baseline=_baseline_policy,
            candidate=_healthy_candidate_policy,
            config=config,
        )

        expected_l2 = math.hypot(0.02, -0.01)
        for i in range(25):
            obs = (float(i) * 0.1, float(i) * 0.2)
            ref = _baseline_policy(obs)
            res = controller.step(obs, reference_action=ref)
            self.assertIsInstance(res, CanaryStepResult)
            self.assertEqual(res.state, CanaryState.SHADOW)
            self.assertEqual(res.traffic_fraction, 0.0)
            self.assertEqual(res.actuated_source, "baseline")
            self.assertEqual(res.actuated_action, res.baseline_action)
            self.assertIsNotNone(res.candidate_action)
            self.assertAlmostEqual(res.action_drift, expected_l2, places=9)
            self.assertAlmostEqual(res.rolling_action_drift, expected_l2, places=9)
            self.assertAlmostEqual(res.tracking_drift, expected_l2, places=9)
            self.assertFalse(res.rollback_triggered)
            self.assertFalse(res.hard_safety_violation)

        summary = controller.summary()
        self.assertEqual(summary.total_steps, 25)
        self.assertEqual(summary.baseline_actuations, 25)
        self.assertEqual(summary.candidate_actuations, 0)
        self.assertFalse(summary.rolled_back)
        self.assertAlmostEqual(summary.rolling_action_drift, expected_l2, places=9)

    def test_gradual_ramp_succeeds_on_healthy_candidate(self) -> None:
        config = CanaryConfig(
            initial_traffic_fraction=0.0,
            drift_window=5,
            action_drift_threshold=0.25,
            tracking_drift_threshold=0.25,
            max_sustained_drift_steps=3,
            ramp_schedule=(0.0, 0.25, 0.50, 1.0),
            traffic_split_mode="deterministic",
        )
        controller = ShadowCanaryController(
            baseline=_baseline_policy,
            candidate=_healthy_candidate_policy,
            config=config,
            safety_checker=lambda _obs, act: all(abs(v) <= 5.0 for v in act),
        )

        expected_stages = [
            (0.0, CanaryState.SHADOW, 0),
            (0.25, CanaryState.CANARY, 5),
            (0.50, CanaryState.CANARY, 10),
            (1.0, CanaryState.PROMOTED, 20),
        ]

        for stage_idx, (expected_frac, expected_state, expected_cand_hits) in enumerate(
            expected_stages
        ):
            if stage_idx > 0:
                new_frac = controller.advance_ramp()
                self.assertAlmostEqual(new_frac, expected_frac, places=9)
            self.assertEqual(controller.state, expected_state)
            self.assertAlmostEqual(controller.traffic_fraction, expected_frac, places=9)

            cand_hits = 0
            for step in range(20):
                obs = (0.5 + step * 0.05, -0.3 + step * 0.02)
                res = controller.step(obs, reference_action=_baseline_policy(obs))
                self.assertFalse(res.rollback_triggered)
                self.assertEqual(res.state, expected_state)
                if res.actuated_source == "candidate":
                    cand_hits += 1
                    self.assertEqual(res.actuated_action, res.candidate_action)
                else:
                    self.assertEqual(res.actuated_action, res.baseline_action)

            self.assertEqual(cand_hits, expected_cand_hits)

        summary = controller.summary()
        self.assertEqual(summary.total_steps, 80)
        self.assertEqual(summary.candidate_actuations, 35)
        self.assertEqual(summary.baseline_actuations, 45)
        self.assertEqual(summary.state, CanaryState.PROMOTED)
        self.assertAlmostEqual(summary.current_traffic_fraction, 1.0, places=9)
        self.assertFalse(summary.rolled_back)
        self.assertEqual(summary.safety_violation_count, 0)

    def test_injected_action_drift_triggers_rollback_within_five_steps(self) -> None:
        drift_active = False

        def drifting_candidate(obs: tuple[float, float]) -> tuple[float, float]:
            base = _baseline_policy(obs)
            if drift_active:
                return (base[0] + 0.60, base[1] - 0.40)
            return (base[0] + 0.01, base[1] + 0.01)

        config = CanaryConfig(
            initial_traffic_fraction=0.50,
            drift_window=5,
            action_drift_threshold=0.25,
            tracking_drift_threshold=0.25,
            max_sustained_drift_steps=3,
        )
        controller = ShadowCanaryController(
            baseline=_baseline_policy,
            candidate=drifting_candidate,
            config=config,
        )

        # Warm up 10 healthy steps at 50% canary traffic.
        for i in range(10):
            res = controller.step((1.0, float(i) * 0.1))
            self.assertFalse(res.rollback_triggered)
            self.assertEqual(res.state, CanaryState.CANARY)

        # Inject sustained drift and verify rollback happens within <= 5 steps.
        drift_active = True
        drift_start_step = 11
        rollback_step: int | None = None
        for i in range(10):
            res = controller.step((1.0, float(i) * 0.1))
            if res.rollback_triggered:
                rollback_step = res.step_index
                self.assertEqual(res.state, CanaryState.ROLLED_BACK)
                self.assertEqual(res.traffic_fraction, 0.0)
                self.assertEqual(res.actuated_source, "baseline")
                self.assertEqual(res.actuated_action, res.baseline_action)
                self.assertIsNotNone(res.rollback_reason)
                self.assertIn("sustained_drift", res.rollback_reason or "")
            elif rollback_step is not None:
                # Post-rollback: remain fail-closed at 0% canary.
                self.assertEqual(res.state, CanaryState.ROLLED_BACK)
                self.assertEqual(res.traffic_fraction, 0.0)
                self.assertEqual(res.actuated_source, "baseline")
                self.assertEqual(res.actuated_action, res.baseline_action)

        self.assertIsNotNone(rollback_step)
        steps_to_rollback = (rollback_step or 0) - drift_start_step + 1
        self.assertLessEqual(steps_to_rollback, 5)
        self.assertEqual(steps_to_rollback, config.max_sustained_drift_steps)

        # Fail-closed: cannot ramp back up after rollback.
        with self.assertRaises(RuntimeError):
            controller.advance_ramp()
        with self.assertRaises(RuntimeError):
            controller.set_traffic_fraction(0.25)

    def test_injected_tracking_drift_triggers_rollback_within_five_steps(self) -> None:
        config = CanaryConfig(
            initial_traffic_fraction=0.50,
            drift_window=5,
            action_drift_threshold=1.0,
            tracking_drift_threshold=0.20,
            max_sustained_drift_steps=4,
        )
        controller = ShadowCanaryController(
            baseline=_baseline_policy,
            candidate=_healthy_candidate_policy,
            config=config,
        )

        # 5 healthy steps with low tracking error.
        for _ in range(5):
            res = controller.step(
                (0.5, 0.5),
                baseline_tracking_error=0.05,
                candidate_tracking_error=0.06,
            )
            self.assertFalse(res.rollback_triggered)

        # Inject tracking drift (candidate tracking error exceeds baseline by 0.35 > 0.20).
        rollback_step: int | None = None
        for step_offset in range(1, 6):
            res = controller.step(
                (0.5, 0.5),
                baseline_tracking_error=0.05,
                candidate_tracking_error=0.40,
            )
            if res.rollback_triggered:
                rollback_step = step_offset
                self.assertEqual(res.traffic_fraction, 0.0)
                self.assertEqual(res.state, CanaryState.ROLLED_BACK)
                self.assertIn("tracking", res.rollback_reason or "")
                break

        self.assertEqual(rollback_step, 4)
        self.assertLessEqual(rollback_step or 99, 5)

    def test_transient_single_step_drift_spike_does_not_rollback(self) -> None:
        spike = False

        def spiky_candidate(obs: tuple[float, float]) -> tuple[float, float]:
            base = _baseline_policy(obs)
            if spike:
                return (base[0] + 0.40, base[1])
            return (base[0] + 0.01, base[1])

        config = CanaryConfig(
            initial_traffic_fraction=0.25,
            drift_window=5,
            action_drift_threshold=0.25,
            max_sustained_drift_steps=3,
        )
        controller = ShadowCanaryController(
            baseline=_baseline_policy,
            candidate=spiky_candidate,
            config=config,
        )

        for _ in range(5):
            self.assertFalse(controller.step((1.0, 1.0)).rollback_triggered)

        spike = True
        spike_res = controller.step((1.0, 1.0))
        self.assertFalse(spike_res.rollback_triggered)
        self.assertEqual(spike_res.sustained_drift_steps, 1)

        spike = False
        recover_res = controller.step((1.0, 1.0))
        self.assertFalse(recover_res.rollback_triggered)
        self.assertEqual(recover_res.sustained_drift_steps, 0)
        self.assertEqual(recover_res.state, CanaryState.CANARY)

    def test_single_hard_safety_violation_rolls_back_on_exact_step(self) -> None:
        violate_now = False

        def unsafe_candidate(obs: tuple[float, float]) -> tuple[float, float]:
            if violate_now:
                return (99.0, 0.0)
            return _healthy_candidate_policy(obs)

        config = CanaryConfig(
            initial_traffic_fraction=1.0,
            action_abs_limit=10.0,
            max_hard_safety_violations=1,
        )
        controller = ShadowCanaryController(
            baseline=_baseline_policy,
            candidate=unsafe_candidate,
            config=config,
        )

        # Healthy promoted steps actuate candidate.
        for _ in range(4):
            res = controller.step((1.0, 1.0))
            self.assertEqual(res.actuated_source, "candidate")
            self.assertFalse(res.rollback_triggered)

        # Exact step 5: hard safety violation occurs.
        violate_now = True
        res5 = controller.step((1.0, 1.0))
        self.assertEqual(res5.step_index, 5)
        self.assertTrue(res5.hard_safety_violation)
        self.assertEqual(res5.safety_violation_count, 1)
        self.assertTrue(res5.rollback_triggered)
        self.assertEqual(res5.state, CanaryState.ROLLED_BACK)
        self.assertEqual(res5.traffic_fraction, 0.0)
        # Fail-closed on the exact violation step: baseline MUST actuate, not unsafe candidate!
        self.assertEqual(res5.actuated_source, "baseline")
        self.assertEqual(res5.actuated_action, res5.baseline_action)
        self.assertIn("hard_safety_violation", res5.rollback_reason or "")

        # Subsequent steps remain locked to baseline even if candidate recovers.
        violate_now = False
        res6 = controller.step((1.0, 1.0))
        self.assertFalse(res6.rollback_triggered)
        self.assertEqual(res6.state, CanaryState.ROLLED_BACK)
        self.assertEqual(res6.traffic_fraction, 0.0)
        self.assertEqual(res6.actuated_source, "baseline")
        self.assertEqual(controller.rollback_step, 5)

    def test_safety_checker_nan_and_candidate_exception_all_fail_closed(self) -> None:
        # 1. Custom safety_checker rejection.
        ctrl_checker = ShadowCanaryController(
            baseline=lambda x: x,
            candidate=lambda x: x,
            config=CanaryConfig(initial_traffic_fraction=1.0),
            safety_checker=lambda _obs, _act: False,
        )
        res = ctrl_checker.step(1.0)
        self.assertTrue(res.hard_safety_violation)
        self.assertTrue(res.rollback_triggered)
        self.assertEqual(res.actuated_source, "baseline")
        self.assertEqual(res.traffic_fraction, 0.0)

        # 2. Non-finite candidate output (NaN).
        ctrl_nan = ShadowCanaryController(
            baseline=lambda x: x,
            candidate=lambda _x: float("nan"),
            config=CanaryConfig(initial_traffic_fraction=1.0),
        )
        res_nan = ctrl_nan.step(1.0)
        self.assertTrue(res_nan.hard_safety_violation)
        self.assertTrue(res_nan.rollback_triggered)
        self.assertEqual(res_nan.actuated_source, "baseline")
        self.assertEqual(res_nan.traffic_fraction, 0.0)

        # 3. Candidate raises an exception.
        def broken_candidate(_x: float) -> float:
            raise RuntimeError("inference timeout")

        ctrl_exc = ShadowCanaryController(
            baseline=lambda x: x,
            candidate=broken_candidate,
            config=CanaryConfig(initial_traffic_fraction=1.0),
        )
        res_exc = ctrl_exc.step(2.0)
        self.assertTrue(res_exc.hard_safety_violation)
        self.assertTrue(res_exc.rollback_triggered)
        self.assertIsNone(res_exc.candidate_action)
        self.assertEqual(res_exc.actuated_source, "baseline")
        self.assertEqual(res_exc.actuated_action, (2.0,))
        self.assertEqual(res_exc.traffic_fraction, 0.0)

        # 4. Explicit candidate_safety_violation flag.
        ctrl_explicit = ShadowCanaryController(
            baseline=lambda x: x,
            candidate=lambda x: x,
            config=CanaryConfig(initial_traffic_fraction=0.5),
        )
        res_exp = ctrl_explicit.step(1.0, candidate_safety_violation=True)
        self.assertTrue(res_exp.hard_safety_violation)
        self.assertTrue(res_exp.rollback_triggered)
        self.assertEqual(res_exp.actuated_source, "baseline")
        self.assertEqual(res_exp.traffic_fraction, 0.0)

    def test_seeded_random_split_mode_and_config_validation(self) -> None:
        cfg = CanaryConfig(
            initial_traffic_fraction=0.5,
            traffic_split_mode="seeded_random",
            seed=42,
        )
        ctrl_a = ShadowCanaryController(
            baseline=lambda x: x,
            candidate=lambda x: x,
            config=cfg,
        )
        ctrl_b = ShadowCanaryController(
            baseline=lambda x: x,
            candidate=lambda x: x,
            config=cfg,
        )
        sources_a = [ctrl_a.step(1.0).actuated_source for _ in range(40)]
        sources_b = [ctrl_b.step(1.0).actuated_source for _ in range(40)]
        self.assertEqual(sources_a, sources_b)
        self.assertIn("baseline", sources_a)
        self.assertIn("candidate", sources_a)

        with self.assertRaises(ValueError):
            CanaryConfig(initial_traffic_fraction=1.5)
        with self.assertRaises(ValueError):
            CanaryConfig(max_sustained_drift_steps=6)
        with self.assertRaises(ValueError):
            CanaryConfig(drift_window=0)
        with self.assertRaises(ValueError):
            CanaryConfig(traffic_split_mode="invalid")


if __name__ == "__main__":
    unittest.main()
