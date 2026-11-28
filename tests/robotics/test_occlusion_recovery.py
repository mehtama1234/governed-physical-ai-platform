"""Unit tests for Stream 36 (robo-occlusion-recovery)."""

from __future__ import annotations

import math
import unittest

from gpai.robotics.streams.occlusion_recovery import (
    SCHEMA_VERSION,
    ZERO_VELOCITY,
    OcclusionRecoverySupervisor,
    PerceptionFrame,
    RecoveryDecision,
    RecoveryMode,
    compute_recovery_digest,
)


def _healthy_frame(
    step: int,
    *,
    visibility: float = 0.95,
    measured_depth_m: float = 0.40,
    expected_height_m: float = 0.40,
    proposed_velocity: tuple[float, float, float] = (0.12, -0.04, -0.02),
) -> PerceptionFrame:
    return PerceptionFrame(
        step=step,
        visibility=visibility,
        measured_depth_m=measured_depth_m,
        expected_height_m=expected_height_m,
        proposed_velocity=proposed_velocity,
        timestamp_s=step * 0.05,
    )


class TestOcclusionRecoverySupervisor(unittest.TestCase):
    """Tests for visual occlusion & depth-bias recovery supervisor."""

    def test_nominal_visibility_stays_in_visual_servo(self) -> None:
        """(1) Nominal visibility & accurate depth stays in VISUAL_SERVO."""
        sup = OcclusionRecoverySupervisor(
            min_visibility=0.6,
            max_depth_bias_m=0.03,
            retract_persistence_frames=3,
            recovery_valid_frames=3,
        )
        frames = [
            _healthy_frame(
                step,
                visibility=0.85,
                measured_depth_m=0.40 + 0.005 * (step % 3),
                expected_height_m=0.40,
                proposed_velocity=(0.10, 0.05, -0.02),
            )
            for step in range(10)
        ]

        decisions = sup.run_sequence(frames)
        self.assertEqual(len(decisions), 10)
        for idx, decision in enumerate(decisions):
            self.assertEqual(decision.mode, RecoveryMode.VISUAL_SERVO)
            self.assertEqual(decision.previous_mode, RecoveryMode.VISUAL_SERVO)
            self.assertEqual(decision.velocity_cmd, (0.10, 0.05, -0.02))
            self.assertFalse(decision.is_fault)
            self.assertTrue(decision.visual_servo_active)
            self.assertEqual(decision.fault_reasons, ())
            self.assertEqual(decision.consecutive_fault_frames, 0)
            self.assertEqual(decision.consecutive_valid_frames, idx + 1)

        self.assertEqual(sup.mode, RecoveryMode.VISUAL_SERVO)
        self.assertEqual(sup.total_frames, 10)

    def test_blackout_immediately_halts_and_escalates_to_safe_retract(self) -> None:
        """(2) 100% camera blackout immediately halts blind motion and escalates to SAFE_RETRACT."""
        sup = OcclusionRecoverySupervisor(
            min_visibility=0.6,
            max_depth_bias_m=0.03,
            retract_persistence_frames=3,
            recovery_valid_frames=3,
            retract_speed_mps=0.05,
            max_retract_frames=2,
        )

        # Start with nominal visual servoing
        d0 = sup.step(_healthy_frame(0, proposed_velocity=(0.20, -0.10, -0.05)))
        self.assertEqual(d0.mode, RecoveryMode.VISUAL_SERVO)
        self.assertEqual(d0.velocity_cmd, (0.20, -0.10, -0.05))

        # Blackout frame 1: immediately halts blind motion in HOLD_AND_VERIFY
        d1 = sup.step(_healthy_frame(1, visibility=0.0, proposed_velocity=(0.20, -0.10, -0.05)))
        self.assertEqual(d1.previous_mode, RecoveryMode.VISUAL_SERVO)
        self.assertEqual(d1.mode, RecoveryMode.HOLD_AND_VERIFY)
        self.assertEqual(d1.velocity_cmd, (0.0, 0.0, 0.0))
        self.assertTrue(d1.is_fault)
        self.assertFalse(d1.visual_servo_active)
        self.assertEqual(d1.consecutive_fault_frames, 1)
        self.assertIn("camera_blackout", d1.fault_reasons)
        self.assertIn("visibility_below_threshold", d1.fault_reasons)

        # Blackout frame 2: still in HOLD_AND_VERIFY with zero velocity
        d2 = sup.step(_healthy_frame(2, visibility=0.0, proposed_velocity=(0.20, -0.10, -0.05)))
        self.assertEqual(d2.mode, RecoveryMode.HOLD_AND_VERIFY)
        self.assertEqual(d2.velocity_cmd, (0.0, 0.0, 0.0))
        self.assertEqual(d2.consecutive_fault_frames, 2)

        # Blackout frame 3 (persistence threshold reached): escalates to SAFE_RETRACT
        d3 = sup.step(_healthy_frame(3, visibility=0.0, proposed_velocity=(0.20, -0.10, -0.05)))
        self.assertEqual(d3.previous_mode, RecoveryMode.HOLD_AND_VERIFY)
        self.assertEqual(d3.mode, RecoveryMode.SAFE_RETRACT)
        self.assertEqual(d3.velocity_cmd, (0.0, 0.0, 0.05))
        self.assertFalse(d3.visual_servo_active)
        self.assertEqual(d3.consecutive_fault_frames, 3)

        # Blackout frame 4: second safe retract step
        d4 = sup.step(_healthy_frame(4, visibility=0.0, proposed_velocity=(0.20, -0.10, -0.05)))
        self.assertEqual(d4.mode, RecoveryMode.SAFE_RETRACT)
        self.assertEqual(d4.velocity_cmd, (0.0, 0.0, 0.05))
        self.assertEqual(sup.retract_frames_executed, 2)

        # Blackout frame 5: retract budget exhausted -> holds zero velocity at safe clearance
        d5 = sup.step(_healthy_frame(5, visibility=0.0, proposed_velocity=(0.20, -0.10, -0.05)))
        self.assertEqual(d5.mode, RecoveryMode.SAFE_RETRACT)
        self.assertEqual(d5.velocity_cmd, ZERO_VELOCITY)
        self.assertEqual(sup.retract_frames_executed, 2)

    def test_excessive_depth_bias_triggers_hold_and_escalates(self) -> None:
        """(3) Excessive depth bias triggers HOLD_AND_VERIFY and blocks blind servoing."""
        sup = OcclusionRecoverySupervisor(
            min_visibility=0.6,
            max_depth_bias_m=0.025,
            retract_persistence_frames=3,
            recovery_valid_frames=2,
        )

        # Nominal frame at exact tolerance boundary (bias == 0.025 -> still valid)
        d0 = sup.step(
            _healthy_frame(
                0,
                visibility=0.9,
                measured_depth_m=0.425,
                expected_height_m=0.400,
                proposed_velocity=(0.08, 0.0, -0.01),
            )
        )
        self.assertEqual(d0.mode, RecoveryMode.VISUAL_SERVO)
        self.assertEqual(d0.velocity_cmd, (0.08, 0.0, -0.01))

        # Excessive depth bias (0.08m > 0.025m) despite high visibility
        d1 = sup.step(
            _healthy_frame(
                1,
                visibility=0.98,
                measured_depth_m=0.48,
                expected_height_m=0.40,
                proposed_velocity=(0.15, 0.10, -0.05),
            )
        )
        self.assertEqual(d1.mode, RecoveryMode.HOLD_AND_VERIFY)
        self.assertEqual(d1.velocity_cmd, ZERO_VELOCITY)
        self.assertTrue(d1.is_fault)
        self.assertFalse(d1.visual_servo_active)
        self.assertAlmostEqual(d1.depth_bias_m, 0.08, places=9)
        self.assertEqual(d1.fault_reasons, ("depth_bias_exceeded",))

        # Persistent depth bias escalates to SAFE_RETRACT
        d2 = sup.step(
            _healthy_frame(2, visibility=0.98, measured_depth_m=0.48, expected_height_m=0.40)
        )
        self.assertEqual(d2.mode, RecoveryMode.HOLD_AND_VERIFY)
        self.assertEqual(d2.velocity_cmd, ZERO_VELOCITY)

        d3 = sup.step(
            _healthy_frame(3, visibility=0.98, measured_depth_m=0.48, expected_height_m=0.40)
        )
        self.assertEqual(d3.mode, RecoveryMode.SAFE_RETRACT)
        self.assertEqual(d3.velocity_cmd, (0.0, 0.0, sup.retract_speed_mps))

    def test_nan_and_invalid_readings_fail_closed_with_zero_blind_motion(self) -> None:
        """NaN/inf/negative depth, invalid visibility, or NaN velocity immediately halt motion."""
        invalid_frames = [
            _healthy_frame(0, measured_depth_m=math.nan),
            _healthy_frame(1, measured_depth_m=math.inf),
            _healthy_frame(2, measured_depth_m=-0.05),
            _healthy_frame(3, expected_height_m=math.nan),
            _healthy_frame(4, visibility=math.nan),
            _healthy_frame(5, visibility=-0.1),
            _healthy_frame(6, visibility=1.2),
            _healthy_frame(7, proposed_velocity=(math.nan, 0.0, 0.0)),
        ]
        for frame in invalid_frames:
            sup = OcclusionRecoverySupervisor(retract_persistence_frames=3)
            decision = sup.step(frame)
            self.assertEqual(decision.mode, RecoveryMode.HOLD_AND_VERIFY, f"frame={frame}")
            self.assertEqual(decision.velocity_cmd, ZERO_VELOCITY, f"frame={frame}")
            self.assertTrue(decision.is_fault, f"frame={frame}")
            self.assertFalse(decision.visual_servo_active, f"frame={frame}")
            self.assertGreater(len(decision.fault_reasons), 0, f"frame={frame}")

    def test_clean_recovery_requires_n_consecutive_valid_frames(self) -> None:
        """(4) Clean recovery back to VISUAL_SERVO only after N consecutive valid frames."""
        n_valid = 4
        sup = OcclusionRecoverySupervisor(
            min_visibility=0.6,
            max_depth_bias_m=0.03,
            retract_persistence_frames=2,
            recovery_valid_frames=n_valid,
            retract_speed_mps=0.06,
        )

        # Trigger blackout -> HOLD_AND_VERIFY -> SAFE_RETRACT
        d0 = sup.step(_healthy_frame(0, visibility=0.0))
        self.assertEqual(d0.mode, RecoveryMode.HOLD_AND_VERIFY)
        self.assertEqual(d0.velocity_cmd, ZERO_VELOCITY)

        d1 = sup.step(_healthy_frame(1, visibility=0.0))
        self.assertEqual(d1.mode, RecoveryMode.SAFE_RETRACT)
        self.assertEqual(d1.velocity_cmd, (0.0, 0.0, 0.06))

        # Valid frames 1 .. N-1 must remain in REACQUIRE with ZERO_VELOCITY
        for k in range(1, n_valid):
            dk = sup.step(_healthy_frame(1 + k, proposed_velocity=(0.11, 0.02, -0.01)))
            self.assertEqual(dk.mode, RecoveryMode.REACQUIRE)
            self.assertEqual(dk.velocity_cmd, ZERO_VELOCITY)
            self.assertFalse(dk.is_fault)
            self.assertFalse(dk.visual_servo_active)
            self.assertEqual(dk.consecutive_valid_frames, k)

        # Valid frame N transitions cleanly back to VISUAL_SERVO and resumes velocity
        d_final = sup.step(_healthy_frame(1 + n_valid, proposed_velocity=(0.11, 0.02, -0.01)))
        self.assertEqual(d_final.previous_mode, RecoveryMode.REACQUIRE)
        self.assertEqual(d_final.mode, RecoveryMode.VISUAL_SERVO)
        self.assertEqual(d_final.velocity_cmd, (0.11, 0.02, -0.01))
        self.assertTrue(d_final.visual_servo_active)
        self.assertEqual(d_final.consecutive_valid_frames, n_valid)

    def test_intermittent_fault_during_reacquire_resets_recovery_counter(self) -> None:
        """Any fault during REACQUIRE resets valid frame count and blocks premature VISUAL_SERVO."""
        sup = OcclusionRecoverySupervisor(
            min_visibility=0.6,
            max_depth_bias_m=0.03,
            retract_persistence_frames=3,
            recovery_valid_frames=3,
        )

        # Enter HOLD_AND_VERIFY via partial occlusion
        d0 = sup.step(_healthy_frame(0, visibility=0.35))
        self.assertEqual(d0.mode, RecoveryMode.HOLD_AND_VERIFY)
        self.assertEqual(d0.velocity_cmd, ZERO_VELOCITY)

        # Two valid frames -> REACQUIRE (2 < 3)
        d1 = sup.step(_healthy_frame(1))
        d2 = sup.step(_healthy_frame(2))
        self.assertEqual(d1.mode, RecoveryMode.REACQUIRE)
        self.assertEqual(d2.mode, RecoveryMode.REACQUIRE)
        self.assertEqual(d2.consecutive_valid_frames, 2)
        self.assertEqual(d2.velocity_cmd, ZERO_VELOCITY)

        # Intermittent NaN depth fault interrupts recovery
        d3 = sup.step(_healthy_frame(3, measured_depth_m=math.nan))
        self.assertEqual(d3.mode, RecoveryMode.HOLD_AND_VERIFY)
        self.assertEqual(d3.velocity_cmd, ZERO_VELOCITY)
        self.assertEqual(d3.consecutive_valid_frames, 0)
        self.assertEqual(d3.consecutive_fault_frames, 1)

        # Must now see 3 fresh consecutive valid frames before VISUAL_SERVO
        d4 = sup.step(_healthy_frame(4))
        d5 = sup.step(_healthy_frame(5))
        self.assertEqual(d4.mode, RecoveryMode.REACQUIRE)
        self.assertEqual(d5.mode, RecoveryMode.REACQUIRE)
        self.assertEqual(d5.velocity_cmd, ZERO_VELOCITY)

        d6 = sup.step(_healthy_frame(6, proposed_velocity=(0.09, -0.03, 0.0)))
        self.assertEqual(d6.mode, RecoveryMode.VISUAL_SERVO)
        self.assertEqual(d6.velocity_cmd, (0.09, -0.03, 0.0))

    def test_full_lifecycle_guarantees_zero_blind_servoing(self) -> None:
        """End-to-end VISUAL_SERVO -> HOLD_AND_VERIFY -> SAFE_RETRACT -> REACQUIRE -> VISUAL_SERVO."""
        sup = OcclusionRecoverySupervisor(
            min_visibility=0.6,
            max_depth_bias_m=0.03,
            retract_persistence_frames=3,
            recovery_valid_frames=3,
            retract_speed_mps=0.05,
        )
        proposed = (0.25, -0.15, -0.08)
        sequence = [
            _healthy_frame(0, proposed_velocity=proposed),
            _healthy_frame(1, proposed_velocity=proposed),
            _healthy_frame(2, visibility=0.0, proposed_velocity=proposed),  # HOLD 1
            _healthy_frame(3, visibility=0.0, proposed_velocity=proposed),  # HOLD 2
            _healthy_frame(4, visibility=0.0, proposed_velocity=proposed),  # SAFE_RETRACT
            _healthy_frame(5, visibility=0.95, proposed_velocity=proposed),  # REACQUIRE 1
            _healthy_frame(6, visibility=0.95, proposed_velocity=proposed),  # REACQUIRE 2
            _healthy_frame(7, visibility=0.95, proposed_velocity=proposed),  # VISUAL_SERVO
        ]
        decisions = sup.run_sequence(sequence)

        expected_modes = [
            RecoveryMode.VISUAL_SERVO,
            RecoveryMode.VISUAL_SERVO,
            RecoveryMode.HOLD_AND_VERIFY,
            RecoveryMode.HOLD_AND_VERIFY,
            RecoveryMode.SAFE_RETRACT,
            RecoveryMode.REACQUIRE,
            RecoveryMode.REACQUIRE,
            RecoveryMode.VISUAL_SERVO,
        ]
        self.assertEqual([d.mode for d in decisions], expected_modes)

        # Invariant: zero blind servoing motions across the entire sequence
        for d in decisions:
            if d.is_fault:
                self.assertFalse(d.visual_servo_active)
                self.assertNotEqual(d.velocity_cmd, proposed)
                self.assertEqual(d.velocity_cmd[0], 0.0)
                self.assertEqual(d.velocity_cmd[1], 0.0)
            if d.mode in (RecoveryMode.HOLD_AND_VERIFY, RecoveryMode.REACQUIRE):
                self.assertEqual(d.velocity_cmd, ZERO_VELOCITY)

        # Deterministic digest and serialization
        digest_a = compute_recovery_digest(decisions)
        self.assertEqual(len(digest_a), 64)
        self.assertEqual(decisions[0].to_dict()["schema_version"], SCHEMA_VERSION)

        sup.reset()
        self.assertEqual(sup.mode, RecoveryMode.VISUAL_SERVO)
        self.assertEqual(sup.total_frames, 0)
        decisions_b = sup.run_sequence(sequence)
        self.assertEqual(digest_a, compute_recovery_digest(decisions_b))

    def test_invalid_constructor_parameters_raise(self) -> None:
        """Invalid supervisor thresholds fail fast with ValueError."""
        with self.assertRaises(ValueError):
            OcclusionRecoverySupervisor(min_visibility=0.0)
        with self.assertRaises(ValueError):
            OcclusionRecoverySupervisor(min_visibility=1.5)
        with self.assertRaises(ValueError):
            OcclusionRecoverySupervisor(max_depth_bias_m=-0.01)
        with self.assertRaises(ValueError):
            OcclusionRecoverySupervisor(retract_persistence_frames=0)
        with self.assertRaises(ValueError):
            OcclusionRecoverySupervisor(recovery_valid_frames=0)
        with self.assertRaises(ValueError):
            OcclusionRecoverySupervisor(retract_speed_mps=0.0)
        with self.assertRaises(ValueError):
            OcclusionRecoverySupervisor(max_retract_frames=0)


if __name__ == "__main__":
    unittest.main()
