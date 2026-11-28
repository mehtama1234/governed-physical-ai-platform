"""Unit tests for Stream 35 (robo-placement-oracle)."""

from __future__ import annotations

import math
import unittest

from gpai.robotics.streams.placement_oracle import (
    CRITERION_NAMES,
    PlacementFrame,
    PlacementSpec,
    PlacementVerdict,
    compute_placement_digest,
    evaluate_placement,
)


def _default_spec() -> PlacementSpec:
    return PlacementSpec(
        target_xy=(0.50, 0.20),
        support_z=0.05,
        min_lift_z=0.18,
        xy_tolerance_m=0.03,
        z_tolerance_m=0.015,
        min_release_clearance_m=0.05,
        max_settle_speed=0.01,
        min_settled_steps=20,
    )


def _make_clean_40_frame_trajectory(
    spec: PlacementSpec,
    *,
    peak_lift_z: float = 0.24,
    final_xy: tuple[float, float] | None = None,
    final_z: float | None = None,
    release_open: bool = True,
    retreat_clearance_z: float = 0.12,
    settled_steps: int = 20,
) -> list[PlacementFrame]:
    """Build a physically realistic 40-frame pick-and-place trajectory.

    Phases (default 40 frames, steps 0..39):
      - Approach & grasp: steps 0..4 (gripper closes at step 3)
      - Lift & transport: steps 5..14 (reaches peak_lift_z while grasped)
      - Lower & release: steps 15..(40 - settled_steps - 1) (gripper opens on release)
      - Retreat & settle: final ``settled_steps`` frames stationary at placement pose
    """
    if not (1 <= settled_steps <= 25):
        raise ValueError("settled_steps must be in [1, 25] for 40-frame helper")

    tx, ty = final_xy if final_xy is not None else spec.target_xy
    tz = final_z if final_z is not None else spec.support_z
    start_x, start_y, start_z = 0.10, -0.10, spec.support_z

    total_frames = 40
    settle_start = total_frames - settled_steps  # default 20 -> steps 20..39 (20 frames)
    release_step = settle_start - 1  # default 19 -> gripper opens at step 19

    frames: list[PlacementFrame] = []
    for step in range(total_frames):
        if step < 3:
            # Approach object with open gripper
            obj_pos = (start_x, start_y, start_z)
            obj_vel = (0.0, 0.0, 0.0)
            grip_z = start_z + 0.08 * (3 - step) / 3.0
            grip_pos = (start_x, start_y, grip_z)
            grip_open = True
        elif step < 5:
            # Close gripper on object
            obj_pos = (start_x, start_y, start_z)
            obj_vel = (0.0, 0.0, 0.0)
            grip_pos = (start_x, start_y, start_z)
            grip_open = False
        elif step < 10:
            # Lift straight up to peak_lift_z
            alpha = (step - 4) / 5.0
            z = start_z + alpha * (peak_lift_z - start_z)
            obj_pos = (start_x, start_y, z)
            obj_vel = (0.0, 0.0, (peak_lift_z - start_z) / (5 * 0.05))
            grip_pos = obj_pos
            grip_open = False
        elif step < 15:
            # Transport horizontally to target XY at peak_lift_z
            alpha = (step - 9) / 5.0
            x = start_x + alpha * (tx - start_x)
            y = start_y + alpha * (ty - start_y)
            obj_pos = (x, y, peak_lift_z)
            obj_vel = ((tx - start_x) / 0.25, (ty - start_y) / 0.25, 0.0)
            grip_pos = obj_pos
            grip_open = False
        elif step < release_step:
            # Lower toward target placement pose while still grasped
            denom = max(1, release_step - 14)
            alpha = (step - 14) / denom
            z = peak_lift_z + alpha * (tz - peak_lift_z)
            obj_pos = (tx, ty, z)
            obj_vel = (0.0, 0.0, -0.25)
            grip_pos = obj_pos
            grip_open = False
        elif step == release_step:
            # Release moment: object has small residual velocity so settle starts next frame
            obj_pos = (tx, ty, tz)
            obj_vel = (0.0, 0.0, -0.05)
            grip_pos = (tx, ty, tz + 0.02)
            grip_open = release_open
        else:
            # Settled phase (steps settle_start .. 39): stationary object, retreated gripper
            obj_pos = (tx, ty, tz)
            obj_vel = (0.0, 0.0, 0.0)
            grip_pos = (tx, ty, tz + retreat_clearance_z)
            grip_open = release_open

        frames.append(
            PlacementFrame(
                step=step,
                object_pos=obj_pos,
                object_vel=obj_vel,
                gripper_pos=grip_pos,
                gripper_open=grip_open,
            )
        )

    return frames


class TestPlacementOracle(unittest.TestCase):
    def test_clean_40_frame_pick_and_place_passes_all_criteria(self) -> None:
        spec = _default_spec()
        frames = _make_clean_40_frame_trajectory(spec)
        self.assertEqual(len(frames), 40)

        verdict = evaluate_placement(frames, spec)

        self.assertIsInstance(verdict, PlacementVerdict)
        self.assertTrue(verdict.passed)
        self.assertTrue(verdict.lifted)
        self.assertTrue(verdict.xy_aligned)
        self.assertTrue(verdict.support_height_ok)
        self.assertTrue(verdict.release_clearance_ok)
        self.assertTrue(verdict.settled)
        self.assertEqual(verdict.failure_reasons, ())
        self.assertEqual(verdict.frame_count, 40)
        self.assertEqual(verdict.consecutive_settled_steps, 20)
        self.assertIsNotNone(verdict.max_pre_release_z)
        assert verdict.max_pre_release_z is not None
        self.assertGreaterEqual(verdict.max_pre_release_z, spec.min_lift_z)
        self.assertEqual(verdict.final_xy_error_m, 0.0)
        self.assertEqual(verdict.final_z_error_m, 0.0)
        self.assertAlmostEqual(verdict.final_gripper_clearance_m or 0.0, 0.12, places=9)
        self.assertTrue(verdict.final_gripper_open)
        self.assertEqual(len(verdict.sha256_digest), 64)
        self.assertEqual(
            verdict.criteria_map(),
            {name: True for name in CRITERION_NAMES},
        )

    def test_fail_never_lifted(self) -> None:
        spec = _default_spec()
        # Object slid across table at z = 0.09 < min_lift_z (0.18)
        frames = _make_clean_40_frame_trajectory(spec, peak_lift_z=0.09)

        verdict = evaluate_placement(frames, spec)

        self.assertFalse(verdict.passed)
        self.assertFalse(verdict.lifted)
        self.assertTrue(verdict.xy_aligned)
        self.assertTrue(verdict.support_height_ok)
        self.assertTrue(verdict.release_clearance_ok)
        self.assertTrue(verdict.settled)
        self.assertEqual(verdict.failure_reasons, ("lifted",))
        self.assertAlmostEqual(verdict.max_pre_release_z or 0.0, 0.09, places=9)

    def test_fail_lifted_only_after_release(self) -> None:
        spec = _default_spec()
        # Never lifted before release, then artificially spikes above min_lift_z after release
        frames = _make_clean_40_frame_trajectory(spec, peak_lift_z=0.10)
        # Modify frame 19 (release frame itself, not prior to release) to have high z
        f19 = frames[19]
        frames[19] = PlacementFrame(
            step=f19.step,
            object_pos=(f19.object_pos[0], f19.object_pos[1], 0.30),
            object_vel=f19.object_vel,
            gripper_pos=f19.gripper_pos,
            gripper_open=True,
        )

        verdict = evaluate_placement(frames, spec)

        self.assertFalse(verdict.passed)
        self.assertFalse(verdict.lifted)
        self.assertEqual(verdict.failure_reasons, ("lifted",))

    def test_fail_19_settled_steps_instead_of_20(self) -> None:
        spec = _default_spec()
        frames = _make_clean_40_frame_trajectory(spec, settled_steps=19)

        verdict = evaluate_placement(frames, spec)

        self.assertFalse(verdict.passed)
        self.assertTrue(verdict.lifted)
        self.assertTrue(verdict.xy_aligned)
        self.assertTrue(verdict.support_height_ok)
        self.assertTrue(verdict.release_clearance_ok)
        self.assertFalse(verdict.settled)
        self.assertEqual(verdict.consecutive_settled_steps, 19)
        self.assertEqual(verdict.failure_reasons, ("settled",))

    def test_fail_gripper_still_touching_insufficient_clearance(self) -> None:
        spec = _default_spec()
        # Gripper opens, but stays 0.01 m from object (< min_release_clearance_m = 0.05)
        frames = _make_clean_40_frame_trajectory(spec, retreat_clearance_z=0.01)

        verdict = evaluate_placement(frames, spec)

        self.assertFalse(verdict.passed)
        self.assertTrue(verdict.lifted)
        self.assertTrue(verdict.xy_aligned)
        self.assertTrue(verdict.support_height_ok)
        self.assertFalse(verdict.release_clearance_ok)
        self.assertTrue(verdict.settled)
        self.assertEqual(verdict.failure_reasons, ("release_clearance_ok",))
        self.assertAlmostEqual(verdict.final_gripper_clearance_m or 0.0, 0.01, places=9)

    def test_fail_gripper_still_closed(self) -> None:
        spec = _default_spec()
        # Gripper never opens even though it retreats in position
        frames = _make_clean_40_frame_trajectory(spec, release_open=False)

        verdict = evaluate_placement(frames, spec)

        self.assertFalse(verdict.passed)
        self.assertTrue(verdict.lifted)
        self.assertTrue(verdict.xy_aligned)
        self.assertTrue(verdict.support_height_ok)
        self.assertFalse(verdict.release_clearance_ok)
        self.assertTrue(verdict.settled)
        self.assertFalse(verdict.final_gripper_open)
        self.assertEqual(verdict.failure_reasons, ("release_clearance_ok",))

    def test_fail_dropped_off_target_xy(self) -> None:
        spec = _default_spec()
        # Placed 0.08 m away from target_xy (tolerance is 0.03 m)
        frames = _make_clean_40_frame_trajectory(spec, final_xy=(0.58, 0.20))

        verdict = evaluate_placement(frames, spec)

        self.assertFalse(verdict.passed)
        self.assertTrue(verdict.lifted)
        self.assertFalse(verdict.xy_aligned)
        self.assertTrue(verdict.support_height_ok)
        self.assertTrue(verdict.release_clearance_ok)
        self.assertFalse(verdict.settled)
        self.assertEqual(verdict.consecutive_settled_steps, 0)
        self.assertEqual(verdict.failure_reasons, ("xy_aligned", "settled"))
        self.assertAlmostEqual(verdict.final_xy_error_m or 0.0, 0.08, places=9)

    def test_fail_wrong_support_height_too_high_and_too_low(self) -> None:
        spec = _default_spec()

        # Too high (e.g., perched on rim at z = 0.09, tolerance [0.035, 0.065])
        frames_high = _make_clean_40_frame_trajectory(spec, final_z=0.09)
        verdict_high = evaluate_placement(frames_high, spec)
        self.assertFalse(verdict_high.passed)
        self.assertTrue(verdict_high.lifted)
        self.assertTrue(verdict_high.xy_aligned)
        self.assertFalse(verdict_high.support_height_ok)
        self.assertTrue(verdict_high.release_clearance_ok)
        self.assertFalse(verdict_high.settled)
        self.assertEqual(verdict_high.failure_reasons, ("support_height_ok", "settled"))
        self.assertAlmostEqual(verdict_high.final_z_error_m or 0.0, 0.04, places=9)

        # Too low (e.g., fallen off support at z = 0.01)
        frames_low = _make_clean_40_frame_trajectory(spec, final_z=0.01)
        verdict_low = evaluate_placement(frames_low, spec)
        self.assertFalse(verdict_low.passed)
        self.assertFalse(verdict_low.support_height_ok)
        self.assertEqual(verdict_low.failure_reasons, ("support_height_ok", "settled"))
        self.assertAlmostEqual(verdict_low.final_z_error_m or 0.0, 0.04, places=9)

    def test_deterministic_sha256_digest(self) -> None:
        spec = _default_spec()
        frames_a = _make_clean_40_frame_trajectory(spec)
        frames_b = _make_clean_40_frame_trajectory(spec)

        verdict_a = evaluate_placement(frames_a, spec)
        verdict_b = evaluate_placement(frames_b, spec)

        self.assertEqual(verdict_a.sha256_digest, verdict_b.sha256_digest)
        self.assertEqual(len(verdict_a.sha256_digest), 64)
        self.assertRegex(verdict_a.sha256_digest, r"^[0-9a-f]{64}$")
        self.assertEqual(
            compute_placement_digest(spec, frames_a, verdict_a),
            verdict_a.sha256_digest,
        )

        # Negative zero canonicalization preserves digest determinism
        f0 = frames_a[0]
        frames_neg_zero = list(frames_a)
        frames_neg_zero[0] = PlacementFrame(
            step=f0.step,
            object_pos=f0.object_pos,
            object_vel=(-0.0, -0.0, -0.0),
            gripper_pos=f0.gripper_pos,
            gripper_open=f0.gripper_open,
        )
        verdict_neg_zero = evaluate_placement(frames_neg_zero, spec)
        self.assertEqual(verdict_neg_zero.sha256_digest, verdict_a.sha256_digest)

        # Small perturbation to trajectory changes digest
        frames_perturbed = list(frames_a)
        last = frames_perturbed[-1]
        frames_perturbed[-1] = PlacementFrame(
            step=last.step,
            object_pos=(last.object_pos[0] + 1e-6, last.object_pos[1], last.object_pos[2]),
            object_vel=last.object_vel,
            gripper_pos=last.gripper_pos,
            gripper_open=last.gripper_open,
        )
        verdict_perturbed = evaluate_placement(frames_perturbed, spec)
        self.assertNotEqual(verdict_perturbed.sha256_digest, verdict_a.sha256_digest)

        # Perturbation to spec changes digest
        spec_other = PlacementSpec(
            target_xy=spec.target_xy,
            support_z=spec.support_z,
            min_lift_z=spec.min_lift_z + 0.001,
            xy_tolerance_m=spec.xy_tolerance_m,
            z_tolerance_m=spec.z_tolerance_m,
            min_release_clearance_m=spec.min_release_clearance_m,
            max_settle_speed=spec.max_settle_speed,
            min_settled_steps=spec.min_settled_steps,
        )
        verdict_spec_other = evaluate_placement(frames_a, spec_other)
        self.assertNotEqual(verdict_spec_other.sha256_digest, verdict_a.sha256_digest)

    def test_exact_boundary_thresholds_pass(self) -> None:
        spec = _default_spec()
        frames = _make_clean_40_frame_trajectory(
            spec,
            peak_lift_z=spec.min_lift_z,
            final_xy=(spec.target_xy[0] + spec.xy_tolerance_m, spec.target_xy[1]),
            final_z=spec.support_z + spec.z_tolerance_m,
            retreat_clearance_z=spec.min_release_clearance_m,
            settled_steps=20,
        )
        # Set settled frames' velocity magnitude to exact max_settle_speed
        for idx in range(20, 40):
            f = frames[idx]
            frames[idx] = PlacementFrame(
                step=f.step,
                object_pos=f.object_pos,
                object_vel=(spec.max_settle_speed, 0.0, 0.0),
                gripper_pos=f.gripper_pos,
                gripper_open=f.gripper_open,
            )

        verdict = evaluate_placement(frames, spec)
        self.assertTrue(verdict.passed)
        self.assertEqual(verdict.failure_reasons, ())
        self.assertEqual(verdict.consecutive_settled_steps, 20)

    def test_empty_trajectory_fails_cleanly_with_digest(self) -> None:
        spec = _default_spec()
        verdict = evaluate_placement([], spec)

        self.assertFalse(verdict.passed)
        self.assertEqual(verdict.frame_count, 0)
        self.assertEqual(verdict.consecutive_settled_steps, 0)
        self.assertEqual(
            verdict.failure_reasons,
            ("empty_trajectory",) + CRITERION_NAMES,
        )
        self.assertRegex(verdict.sha256_digest, r"^[0-9a-f]{64}$")
        self.assertEqual(
            verdict.sha256_digest,
            evaluate_placement([], spec).sha256_digest,
        )

    def test_validation_errors(self) -> None:
        with self.assertRaises(ValueError):
            PlacementSpec(
                target_xy=(0.0, 0.0),
                support_z=0.05,
                min_lift_z=0.15,
                xy_tolerance_m=-0.01,
            )
        with self.assertRaises(ValueError):
            PlacementSpec(
                target_xy=(math.nan, 0.0),
                support_z=0.05,
                min_lift_z=0.15,
            )
        with self.assertRaises(ValueError):
            PlacementSpec(
                target_xy=(0.0, 0.0),
                support_z=0.05,
                min_lift_z=0.15,
                min_settled_steps=0,
            )
        with self.assertRaises(ValueError):
            PlacementFrame(
                step=-1,
                object_pos=(0.0, 0.0, 0.0),
                object_vel=(0.0, 0.0, 0.0),
                gripper_pos=(0.0, 0.0, 0.1),
                gripper_open=True,
            )
        with self.assertRaises(ValueError):
            PlacementFrame(
                step=0,
                object_pos=(0.0, 0.0, 0.0),
                object_vel=(0.0, 0.0, 0.0),
                gripper_pos=(0.0, 0.0, 0.1),
                gripper_open=True,
                dt=0.0,
            )

        spec = _default_spec()
        frames = [
            PlacementFrame(
                step=5,
                object_pos=(0.5, 0.2, 0.05),
                object_vel=(0.0, 0.0, 0.0),
                gripper_pos=(0.5, 0.2, 0.2),
                gripper_open=True,
            ),
            PlacementFrame(
                step=4,
                object_pos=(0.5, 0.2, 0.05),
                object_vel=(0.0, 0.0, 0.0),
                gripper_pos=(0.5, 0.2, 0.2),
                gripper_open=True,
            ),
        ]
        with self.assertRaises(ValueError):
            evaluate_placement(frames, spec)


if __name__ == "__main__":
    unittest.main()
