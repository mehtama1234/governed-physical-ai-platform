"""Unit tests for Stream 33 (robo-kinematics-ik): FK, Jacobian, manipulability,
singularity proximity velocity-scaling guard, and DLS inverse kinematics.
"""

from __future__ import annotations

import math
import unittest

from gpai.robotics.streams.kinematics_ik import (
    DHJoint,
    compute_jacobian,
    dls_step,
    forward_kinematics,
    manipulability,
    planar_3dof_arm,
    singularity_scale,
    solve_ik_dls,
    spatial_6dof_arm,
)


class TestForwardKinematics(unittest.TestCase):
    def test_planar_3dof_exact_known_configurations(self) -> None:
        l1, l2, l3 = 0.5, 0.4, 0.2
        arm = planar_3dof_arm(l1=l1, l2=l2, l3=l3)

        # Fully stretched along +X
        pose0 = forward_kinematics(arm, (0.0, 0.0, 0.0))
        self.assertAlmostEqual(pose0.position[0], l1 + l2 + l3, places=12)
        self.assertAlmostEqual(pose0.position[1], 0.0, places=12)
        self.assertAlmostEqual(pose0.position[2], 0.0, places=12)
        self.assertAlmostEqual(pose0.rpy[2], 0.0, places=12)
        self.assertEqual(len(pose0.joint_positions), 4)
        self.assertAlmostEqual(pose0.joint_positions[1][0], l1, places=12)
        self.assertAlmostEqual(pose0.joint_positions[2][0], l1 + l2, places=12)

        # Base rotated +90 deg -> fully stretched along +Y
        pose90 = forward_kinematics(arm, (math.pi / 2.0, 0.0, 0.0))
        self.assertAlmostEqual(pose90.position[0], 0.0, places=12)
        self.assertAlmostEqual(pose90.position[1], l1 + l2 + l3, places=12)
        self.assertAlmostEqual(pose90.rpy[2], math.pi / 2.0, places=12)

        # Elbow bent +90 deg -> (l1, l2 + l3, 0)
        pose_elbow = forward_kinematics(arm, (0.0, math.pi / 2.0, 0.0))
        self.assertAlmostEqual(pose_elbow.position[0], l1, places=12)
        self.assertAlmostEqual(pose_elbow.position[1], l2 + l3, places=12)
        self.assertAlmostEqual(pose_elbow.rpy[2], math.pi / 2.0, places=12)

        # Arbitrary angles compared against analytical closed-form trigonometry
        q = (0.35, -0.72, 0.48)
        pose = forward_kinematics(arm, q)
        expected_x = (
            l1 * math.cos(q[0])
            + l2 * math.cos(q[0] + q[1])
            + l3 * math.cos(q[0] + q[1] + q[2])
        )
        expected_y = (
            l1 * math.sin(q[0])
            + l2 * math.sin(q[0] + q[1])
            + l3 * math.sin(q[0] + q[1] + q[2])
        )
        self.assertAlmostEqual(pose.position[0], expected_x, places=12)
        self.assertAlmostEqual(pose.position[1], expected_y, places=12)
        self.assertAlmostEqual(pose.position[2], 0.0, places=12)
        self.assertAlmostEqual(pose.rpy[2], sum(q), places=12)

    def test_spatial_6dof_exact_known_configurations_and_orthogonality(self) -> None:
        d1, a2, a3, d4, d6 = 0.35, 0.45, 0.40, 0.15, 0.10
        arm = spatial_6dof_arm(d1=d1, a2=a2, a3=a3, d4=d4, d6=d6)

        # At q = 0: X = a2 + a3, Y = -(d4 + d6), Z = d1
        pose0 = forward_kinematics(arm, (0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
        self.assertAlmostEqual(pose0.position[0], a2 + a3, places=12)
        self.assertAlmostEqual(pose0.position[1], -(d4 + d6), places=12)
        self.assertAlmostEqual(pose0.position[2], d1, places=12)

        # Base yaw rotated +90 deg: (X, Y) -> (-Y, X) = (d4 + d6, a2 + a3, d1)
        pose_yaw = forward_kinematics(arm, (math.pi / 2.0, 0.0, 0.0, 0.0, 0.0, 0.0))
        self.assertAlmostEqual(pose_yaw.position[0], d4 + d6, places=12)
        self.assertAlmostEqual(pose_yaw.position[1], a2 + a3, places=12)
        self.assertAlmostEqual(pose_yaw.position[2], d1, places=12)

        # Check R^T R == I for an arbitrary spatial pose
        pose_arb = forward_kinematics(arm, (0.4, 0.6, -0.9, 0.3, 0.8, -0.5))
        r = pose_arb.rotation
        for i in range(3):
            for j in range(3):
                dot = r[0][i] * r[0][j] + r[1][i] * r[1][j] + r[2][i] * r[2][j]
                expected = 1.0 if i == j else 0.0
                self.assertAlmostEqual(dot, expected, places=12)

    def test_prismatic_joint_forward_kinematics(self) -> None:
        chain = (
            DHJoint(a=0.0, alpha=0.0, d=0.2, joint_type="prismatic", q_min=0.0, q_max=1.0, name="z_lift"),
            DHJoint(a=0.5, alpha=0.0, d=0.0, joint_type="revolute", name="yaw"),
        )
        pose = forward_kinematics(chain, (0.35, math.pi / 2.0))
        self.assertAlmostEqual(pose.position[0], 0.0, places=12)
        self.assertAlmostEqual(pose.position[1], 0.5, places=12)
        self.assertAlmostEqual(pose.position[2], 0.55, places=12)


class TestJacobianAndManipulability(unittest.TestCase):
    def test_planar_jacobian_matches_closed_form_and_yoshikawa_formula(self) -> None:
        l1, l2, l3 = 0.5, 0.4, 0.2
        arm = planar_3dof_arm(l1=l1, l2=l2, l3=l3)
        q = (0.4, 0.75, -0.3)

        jac = compute_jacobian(arm, q, mode="planar")
        s1 = math.sin(q[0])
        c1 = math.cos(q[0])
        s12 = math.sin(q[0] + q[1])
        c12 = math.cos(q[0] + q[1])
        s123 = math.sin(q[0] + q[1] + q[2])
        c123 = math.cos(q[0] + q[1] + q[2])

        expected = [
            [-l1 * s1 - l2 * s12 - l3 * s123, -l2 * s12 - l3 * s123, -l3 * s123],
            [l1 * c1 + l2 * c12 + l3 * c123, l2 * c12 + l3 * c123, l3 * c123],
            [1.0, 1.0, 1.0],
        ]
        for r in range(3):
            for c in range(3):
                self.assertAlmostEqual(jac[r][c], expected[r][c], places=8)

        # For planar 3-DOF (x, y, yaw), |det(J)| = l1 * l2 * |sin(q2)|
        w = manipulability(jac)
        expected_w = l1 * l2 * abs(math.sin(q[1]))
        self.assertAlmostEqual(w, expected_w, places=8)


class TestDLSInverseKinematics(unittest.TestCase):
    def test_planar_3dof_ik_converges_within_1mm_and_respects_joint_limits(self) -> None:
        limits = ((-2.0, 2.0), (-2.2, 2.2), (-2.0, 2.0))
        arm = planar_3dof_arm(l1=0.5, l2=0.4, l3=0.2, limits=limits)

        targets = [
            (0.65, 0.45, 0.0),
            (0.20, 0.75, 0.0),
            (-0.35, 0.55, 0.0),
            (0.80, -0.25, 0.0),
        ]
        for target in targets:
            res = solve_ik_dls(arm, target, q_init=(0.2, 0.6, -0.3))
            self.assertTrue(res.converged, f"Failed to converge for target {target}: {res}")
            self.assertLess(res.position_error, 1e-3)
            for idx, (angle, (lo, hi)) in enumerate(zip(res.joint_angles, limits)):
                self.assertGreaterEqual(angle, lo, f"Joint {idx} below lower limit")
                self.assertLessEqual(angle, hi, f"Joint {idx} above upper limit")

    def test_planar_3dof_full_pose_ik_with_yaw(self) -> None:
        arm = planar_3dof_arm(l1=0.5, l2=0.4, l3=0.2)
        q_true = (0.45, 0.65, -0.35)
        target_pose = forward_kinematics(arm, q_true)

        res = solve_ik_dls(
            arm,
            target_pose.position,
            q_init=(0.1, 0.3, 0.1),
            target_yaw=target_pose.rpy[2],
            pos_tol=1e-4,
            ori_tol=1e-3,
        )
        self.assertTrue(res.converged)
        self.assertLess(res.position_error, 1e-3)
        self.assertLess(res.orientation_error, 1e-3)

    def test_spatial_6dof_position_and_full_pose_ik(self) -> None:
        arm = spatial_6dof_arm()
        q_true = (0.55, 0.45, -0.85, 0.30, 0.70, -0.40)
        target_pose = forward_kinematics(arm, q_true)

        # Position-only 6-DOF IK
        res_pos = solve_ik_dls(
            arm,
            target_pose.position,
            q_init=(0.2, 0.2, -0.4, 0.1, 0.4, 0.0),
        )
        self.assertTrue(res_pos.converged)
        self.assertLess(res_pos.position_error, 1e-3)
        for joint, angle in zip(arm, res_pos.joint_angles):
            self.assertGreaterEqual(angle, joint.q_min)
            self.assertLessEqual(angle, joint.q_max)

        # Full 6-DOF spatial pose (position + rotation matrix) IK
        res_pose = solve_ik_dls(
            arm,
            target_pose.position,
            q_init=(0.35, 0.30, -0.60, 0.15, 0.50, -0.20),
            target_rotation=target_pose.rotation,
            pos_tol=5e-4,
            ori_tol=1e-3,
            max_iters=400,
        )
        self.assertTrue(res_pose.converged)
        self.assertLess(res_pose.position_error, 1e-3)
        self.assertLess(res_pose.orientation_error, 1e-3)
        for joint, angle in zip(arm, res_pose.joint_angles):
            self.assertGreaterEqual(angle, joint.q_min)
            self.assertLessEqual(angle, joint.q_max)

    def test_strict_joint_limit_clamping_on_constrained_target(self) -> None:
        tight_limits = ((-0.4, 0.4), (0.1, 0.8), (-0.5, 0.5))
        arm = planar_3dof_arm(l1=0.5, l2=0.4, l3=0.2, limits=tight_limits)

        # Target behind the robot requires angles well outside [-0.4, 0.4]
        res = solve_ik_dls(arm, (-0.8, 0.6, 0.0), q_init=(0.0, 0.4, 0.0), max_iters=120)
        self.assertFalse(res.converged)
        self.assertTrue(len(res.clamped_joints) > 0)
        for angle, (lo, hi) in zip(res.joint_angles, tight_limits):
            self.assertTrue(math.isfinite(angle))
            self.assertGreaterEqual(angle, lo)
            self.assertLessEqual(angle, hi)


class TestSingularityGuardAndStability(unittest.TestCase):
    def test_near_singular_stretched_arm_drops_manipulability_and_scales_smoothly(self) -> None:
        arm = planar_3dof_arm(l1=0.5, l2=0.4, l3=0.2)
        w_threshold = 0.08

        # Sweep q2 from well-conditioned (pi/2) down to fully stretched (0.0)
        q2_values = [math.pi / 2.0, 0.8, 0.3, 0.1, 0.02, 1e-4, 0.0]
        w_values = []
        scale_values = []
        for q2 in q2_values:
            jac = compute_jacobian(arm, (0.3, q2, 0.0), mode="planar")
            w = manipulability(jac)
            s = singularity_scale(w, w_threshold=w_threshold)
            w_values.append(w)
            scale_values.append(s)

        # Manipulability strictly decreases as q2 -> 0
        for earlier, later in zip(w_values, w_values[1:]):
            self.assertGreaterEqual(earlier, later)
        self.assertGreater(w_values[0], 0.15)
        self.assertEqual(scale_values[0], 1.0)

        # Near-singular configurations (q2 <= 0.1) trigger singularity_scale < 1.0 smoothly
        self.assertLess(scale_values[-3], 1.0)
        self.assertGreater(scale_values[-3], 0.0)
        self.assertLess(scale_values[-2], scale_values[-3])
        self.assertAlmostEqual(w_values[-1], 0.0, places=10)
        self.assertAlmostEqual(scale_values[-1], 0.0, places=10)

        # Velocity step via DLS at exact singularity never divides by zero or explodes
        jac_sing = compute_jacobian(arm, (0.0, 0.0, 0.0), mode="planar")
        dq = dls_step(jac_sing, [0.1, 0.1, 0.0], damping=0.1)
        self.assertTrue(all(math.isfinite(v) for v in dq))
        self.assertLess(max(abs(v) for v in dq), 2.0)

    def test_ik_started_at_exact_stretched_singularity_escapes_without_exploding(self) -> None:
        arm = planar_3dof_arm(l1=0.5, l2=0.4, l3=0.2)
        max_step = 0.20

        # Start exactly at stretched singularity q = (0, 0, 0)
        res = solve_ik_dls(
            arm,
            (0.55, 0.45, 0.0),
            q_init=(0.0, 0.0, 0.0),
            max_step=max_step,
            w_threshold=0.08,
        )
        self.assertTrue(res.converged)
        self.assertLess(res.position_error, 1e-3)
        self.assertLessEqual(res.max_joint_step, max_step + 1e-12)
        self.assertTrue(all(math.isfinite(a) for a in res.joint_angles))

        # Determinism check: identical call yields bit-for-bit identical joint angles
        res_repeat = solve_ik_dls(
            arm,
            (0.55, 0.45, 0.0),
            q_init=(0.0, 0.0, 0.0),
            max_step=max_step,
            w_threshold=0.08,
        )
        self.assertEqual(res.joint_angles, res_repeat.joint_angles)

    def test_spatial_6dof_wrist_singularity_triggers_guard(self) -> None:
        arm = spatial_6dof_arm()
        jac_ok = compute_jacobian(arm, (0.3, 0.5, -0.8, 0.4, 0.9, -0.2), mode="spatial")
        jac_wrist_sing = compute_jacobian(arm, (0.3, 0.5, -0.8, 0.4, 0.0, -0.2), mode="spatial")

        w_ok = manipulability(jac_ok)
        w_sing = manipulability(jac_wrist_sing)
        self.assertGreater(w_ok, 1e-3)
        self.assertAlmostEqual(w_sing, 0.0, places=8)
        self.assertLess(singularity_scale(w_sing, w_threshold=0.01), 1.0)
        self.assertAlmostEqual(singularity_scale(w_sing, w_threshold=0.01), 0.0, places=12)
        self.assertEqual(singularity_scale(0.0, w_threshold=0.01), 0.0)


if __name__ == "__main__":
    unittest.main()
