"""Unit tests for Stream 34 (robo-collision-capsule): exact 3D segment-segment distance,
capsule clearance, AABB workspace fence, multi-link self-collision, swept-motion checking,
and 1,000-pose randomized brute-force verification.
"""

from __future__ import annotations

import math
import random
import unittest

from gpai.robotics.streams.collision_capsule import (
    AABB,
    Capsule,
    CollisionScene,
    capsule_aabb_clearance,
    capsule_clearance,
    capsule_within_aabb,
    capsules_collide,
    check_scene_collision,
    check_swept_joint_path,
    check_swept_motion,
    links_from_joint_positions,
    segment_segment_closest_points,
    segment_segment_distance,
)


def _brute_force_segment_distance(
    p1: tuple[float, float, float],
    q1: tuple[float, float, float],
    p2: tuple[float, float, float],
    q2: tuple[float, float, float],
    samples: int = 25,
) -> float:
    """Upper-bound segment-segment distance via uniform point-pair grid sampling."""
    inv = 1.0 / (samples - 1)
    pts1 = [
        (
            p1[0] + (i * inv) * (q1[0] - p1[0]),
            p1[1] + (i * inv) * (q1[1] - p1[1]),
            p1[2] + (i * inv) * (q1[2] - p1[2]),
        )
        for i in range(samples)
    ]
    pts2 = [
        (
            p2[0] + (j * inv) * (q2[0] - p2[0]),
            p2[1] + (j * inv) * (q2[1] - p2[1]),
            p2[2] + (j * inv) * (q2[2] - p2[2]),
        )
        for j in range(samples)
    ]
    best_d2 = math.inf
    for a0, a1, a2 in pts1:
        for b0, b1, b2 in pts2:
            dx = a0 - b0
            dy = a1 - b1
            dz = a2 - b2
            d2 = dx * dx + dy * dy + dz * dz
            if d2 < best_d2:
                best_d2 = d2
    return math.sqrt(best_d2)


class TestSegmentSegmentDistance(unittest.TestCase):
    def test_parallel_segments(self) -> None:
        # Laterally overlapping parallel segments separated by 3 along Y and 4 along Z -> dist 5
        d = segment_segment_distance((0.0, 0.0, 0.0), (2.0, 0.0, 0.0), (1.0, 3.0, 4.0), (4.0, 3.0, 4.0))
        self.assertAlmostEqual(d, 5.0, places=12)

        # Anti-parallel segments
        d_anti = segment_segment_distance((0.0, 0.0, 0.0), (2.0, 0.0, 0.0), (4.0, 3.0, 4.0), (1.0, 3.0, 4.0))
        self.assertAlmostEqual(d_anti, 5.0, places=12)

        # Parallel non-overlapping shifted along X (closest endpoints: (2,0,0) and (5,4,0) -> dist 5)
        d_shift = segment_segment_distance((0.0, 0.0, 0.0), (2.0, 0.0, 0.0), (5.0, 4.0, 0.0), (8.0, 4.0, 0.0))
        self.assertAlmostEqual(d_shift, 5.0, places=12)

        # Collinear separated
        d_col = segment_segment_distance((0.0, 0.0, 0.0), (1.0, 0.0, 0.0), (3.5, 0.0, 0.0), (5.0, 0.0, 0.0))
        self.assertAlmostEqual(d_col, 2.5, places=12)

        # Collinear overlapping
        d_ov = segment_segment_distance((0.0, 0.0, 0.0), (3.0, 0.0, 0.0), (2.0, 0.0, 0.0), (5.0, 0.0, 0.0))
        self.assertAlmostEqual(d_ov, 0.0, places=12)

    def test_skew_segments(self) -> None:
        # Orthogonal skew segments: along X at z=0 and along Y at z=2.5
        dist, c1, c2, s, t = segment_segment_closest_points(
            (-1.0, 0.0, 0.0), (1.0, 0.0, 0.0),
            (0.0, -1.0, 2.5), (0.0, 1.0, 2.5),
        )
        self.assertAlmostEqual(dist, 2.5, places=12)
        self.assertAlmostEqual(s, 0.5, places=12)
        self.assertAlmostEqual(t, 0.5, places=12)
        self.assertEqual(c1, (0.0, 0.0, 0.0))
        self.assertEqual(c2, (0.0, 0.0, 2.5))

        # General 3D skew segments:
        # S1(s) = (s, s, 0) for s in [-1, 1], S2(t) = (t, -t, 3) for t in [-1, 1]
        # Closest at (0,0,0) and (0,0,3) -> exact distance 3.0
        d_gen = segment_segment_distance(
            (-1.0, -1.0, 0.0), (1.0, 1.0, 0.0),
            (-1.0, 1.0, 3.0), (1.0, -1.0, 3.0),
        )
        self.assertAlmostEqual(d_gen, 3.0, places=12)

    def test_intersecting_segments(self) -> None:
        # X-shaped intersection at (0.5, 0.5, 0.5)
        d_cross = segment_segment_distance(
            (0.0, 0.0, 0.5), (1.0, 1.0, 0.5),
            (0.0, 1.0, 0.5), (1.0, 0.0, 0.5),
        )
        self.assertAlmostEqual(d_cross, 0.0, places=12)

        # T-junction intersection
        d_t = segment_segment_distance(
            (0.0, 0.0, 0.0), (2.0, 0.0, 0.0),
            (1.0, 0.0, 0.0), (1.0, 3.0, 0.0),
        )
        self.assertAlmostEqual(d_t, 0.0, places=12)

    def test_endpoint_closest_and_degenerate_segments(self) -> None:
        # Endpoint-to-endpoint closest: (1, 0, 0) to (1, 3, 4) -> dist 5
        d_ep = segment_segment_distance(
            (0.0, 0.0, 0.0), (1.0, 0.0, 0.0),
            (1.0, 3.0, 4.0), (1.0, 6.0, 8.0),
        )
        self.assertAlmostEqual(d_ep, 5.0, places=12)

        # Endpoint-to-interior closest: (0, 2, 0) to midpoint (0, 0, 0) of [-1, 1] along X -> dist 2
        d_ei = segment_segment_distance(
            (-1.0, 0.0, 0.0), (1.0, 0.0, 0.0),
            (0.0, 2.0, 0.0), (0.0, 5.0, 0.0),
        )
        self.assertAlmostEqual(d_ei, 2.0, places=12)

        # Degenerate point-to-point
        d_pp = segment_segment_distance((1.0, 2.0, 3.0), (1.0, 2.0, 3.0), (4.0, 6.0, 3.0), (4.0, 6.0, 3.0))
        self.assertAlmostEqual(d_pp, 5.0, places=12)

        # Degenerate point-to-segment and segment-to-point
        d_ps = segment_segment_distance((0.5, 2.0, 0.0), (0.5, 2.0, 0.0), (0.0, 0.0, 0.0), (2.0, 0.0, 0.0))
        self.assertAlmostEqual(d_ps, 2.0, places=12)
        d_sp = segment_segment_distance((0.0, 0.0, 0.0), (2.0, 0.0, 0.0), (0.5, 2.0, 0.0), (0.5, 2.0, 0.0))
        self.assertAlmostEqual(d_sp, 2.0, places=12)

        # Nearly parallel segments (1e-8 rad tilt)
        d_np = segment_segment_distance(
            (0.0, 0.0, 0.0), (1.0, 0.0, 0.0),
            (0.0, 1.0, 0.0), (1.0, 1.0 + 1e-8, 0.0),
        )
        self.assertAlmostEqual(d_np, 1.0, places=12)


class TestCapsuleClearanceAndAABB(unittest.TestCase):
    def test_capsule_overlap_negative_clearance(self) -> None:
        c1 = Capsule(p0=(0.0, 0.0, 0.0), p1=(1.0, 0.0, 0.0), radius=0.15, name="link_a")
        c2 = Capsule(p0=(0.5, 0.2, 0.0), p1=(0.5, 0.2, 1.0), radius=0.10, name="link_b")

        # Segment distance is 0.20, sum of radii is 0.25 -> clearance = -0.05
        clr = capsule_clearance(c1, c2)
        self.assertAlmostEqual(clr, -0.05, places=12)
        self.assertTrue(capsules_collide(c1, c2))

        # Tangent capsules -> clearance = 0.0, not colliding at margin=0.0
        c_tangent = Capsule(p0=(0.5, 0.25, 0.0), p1=(0.5, 0.25, 1.0), radius=0.10)
        self.assertAlmostEqual(capsule_clearance(c1, c_tangent), 0.0, places=12)
        self.assertFalse(capsules_collide(c1, c_tangent, margin=0.0))
        self.assertTrue(capsules_collide(c1, c_tangent, margin=0.01))

        # Separated capsules -> positive clearance
        c_far = Capsule(p0=(0.5, 0.5, 0.0), p1=(0.5, 0.5, 1.0), radius=0.10)
        self.assertAlmostEqual(capsule_clearance(c1, c_far), 0.25, places=12)
        self.assertFalse(capsules_collide(c1, c_far))

        with self.assertRaises(ValueError):
            Capsule(p0=(0.0, 0.0, 0.0), p1=(1.0, 0.0, 0.0), radius=-0.01)

    def test_aabb_workspace_fence_violation(self) -> None:
        fence = AABB(min_corner=(-1.0, -1.0, 0.0), max_corner=(1.0, 1.0, 2.0))

        # Safely inside: closest wall is z=0 (0.2 - 0.1 = 0.1)
        inside = Capsule(p0=(0.0, 0.0, 0.2), p1=(0.5, 0.5, 1.5), radius=0.1)
        self.assertAlmostEqual(capsule_aabb_clearance(inside, fence), 0.1, places=12)
        self.assertTrue(capsule_within_aabb(inside, fence))
        self.assertTrue(capsule_within_aabb(inside, fence, margin=0.05))
        self.assertFalse(capsule_within_aabb(inside, fence, margin=0.15))

        # Radius overhang violates +X wall: 0.95 + 0.10 = 1.05 > 1.0 -> clearance = -0.05
        overhang = Capsule(p0=(0.0, 0.0, 0.5), p1=(0.95, 0.0, 0.5), radius=0.10)
        self.assertAlmostEqual(capsule_aabb_clearance(overhang, fence), -0.05, places=12)
        self.assertFalse(capsule_within_aabb(overhang, fence))

        # Endpoint outside -Z floor
        below_floor = Capsule(p0=(0.0, 0.0, 0.5), p1=(0.0, 0.0, -0.05), radius=0.05)
        self.assertAlmostEqual(capsule_aabb_clearance(below_floor, fence), -0.10, places=12)
        self.assertFalse(capsule_within_aabb(below_floor, fence))

        with self.assertRaises(ValueError):
            AABB(min_corner=(1.0, 0.0, 0.0), max_corner=(0.0, 1.0, 1.0))


class TestMultiLinkSceneAndSweptMotion(unittest.TestCase):
    def test_multi_link_self_collision_and_workspace_scene(self) -> None:
        # 3-link arm folded back so link_0 and link_2 overlap, while adjacent pairs are ignored
        joints = [
            (0.0, 0.0, 0.0),
            (0.5, 0.0, 0.0),
            (0.5, 0.1, 0.0),
            (0.0, 0.1, 0.0),
        ]
        links = links_from_joint_positions(joints, radii=0.08)
        fence = AABB(min_corner=(-0.2, -0.5, -0.2), max_corner=(0.8, 0.5, 0.5))

        scene = CollisionScene(links=links, workspace=fence)
        res = check_scene_collision(scene)
        self.assertTrue(res.collided)
        self.assertEqual(len(res.self_collisions), 1)
        self.assertEqual((res.self_collisions[0].index_a, res.self_collisions[0].index_b), (0, 2))
        # Distance between y=0 and y=0.1 is 0.10; radii sum is 0.16 -> clearance = -0.06
        self.assertAlmostEqual(res.self_collisions[0].clearance, -0.06, places=12)
        self.assertEqual(len(res.fence_violations), 0)

        # Unfolded arm clear of self-collision, but obstacle and fence violations caught
        unfolded_joints = [
            (0.0, 0.0, 0.0),
            (0.5, 0.0, 0.0),
            (1.0, 0.0, 0.0),
            (1.5, 0.0, 0.0),
        ]
        unfolded_links = links_from_joint_positions(unfolded_joints, radii=0.05)
        pillar = Capsule(p0=(0.75, 0.0, -0.5), p1=(0.75, 0.0, 0.5), radius=0.05, name="pillar")
        scene2 = CollisionScene(links=unfolded_links, obstacles=(pillar,), workspace=fence)
        res2 = check_scene_collision(scene2)
        self.assertTrue(res2.collided)
        self.assertEqual(len(res2.self_collisions), 0)
        self.assertEqual(len(res2.obstacle_collisions), 1)
        self.assertEqual(res2.obstacle_collisions[0].name_b, "pillar")
        self.assertGreaterEqual(len(res2.fence_violations), 1)

    def test_swept_motion_catches_thin_obstacle_tunneling(self) -> None:
        # Link moves from y=-1.0 to y=+1.0; thin vertical wire obstacle at y=0.0, x=0.5.
        # Both start and end frames are far from the obstacle, so static endpoint checks miss it.
        start_frame = (Capsule(p0=(0.0, -1.0, 0.0), p1=(1.0, -1.0, 0.0), radius=0.04, name="arm"),)
        end_frame = (Capsule(p0=(0.0, 1.0, 0.0), p1=(1.0, 1.0, 0.0), radius=0.04, name="arm"),)
        wire = Capsule(p0=(0.5, 0.0, -0.5), p1=(0.5, 0.0, 0.5), radius=0.01, name="wire")

        swept = check_swept_motion(
            trajectory=(start_frame, end_frame),
            obstacles=(wire,),
            resolution=1e-3,
        )
        self.assertTrue(swept.collided)
        self.assertEqual(swept.reason, "obstacle_collision")
        self.assertEqual(swept.pair, ("arm", "wire"))
        self.assertEqual(swept.first_collision_step, 0)
        self.assertIsNotNone(swept.first_collision_alpha)
        assert swept.first_collision_alpha is not None
        self.assertAlmostEqual(swept.first_collision_alpha, 0.5, delta=0.05)

        # Obstacle shifted outside sweep path -> provably clear
        clear_wire = Capsule(p0=(1.5, 0.0, -0.5), p1=(1.5, 0.0, 0.5), radius=0.01, name="wire")
        swept_clear = check_swept_motion(
            trajectory=(start_frame, end_frame),
            obstacles=(clear_wire,),
        )
        self.assertFalse(swept_clear.collided)
        self.assertEqual(swept_clear.reason, "clear")
        self.assertGreater(swept_clear.min_clearance, 0.4)

    def test_swept_joint_path_planar_arm(self) -> None:
        def planar_2link_capsules(q: tuple[float, float]) -> tuple[Capsule, ...]:
            l1, l2 = 0.5, 0.5
            p0 = (0.0, 0.0, 0.0)
            p1 = (l1 * math.cos(q[0]), l1 * math.sin(q[0]), 0.0)
            p2 = (
                p1[0] + l2 * math.cos(q[0] + q[1]),
                p1[1] + l2 * math.sin(q[0] + q[1]),
                0.0,
            )
            return links_from_joint_positions((p0, p1, p2), radii=0.05)

        # Sweep from q=(0, 0) to q=(pi/2, 0) across an obstacle sitting at (0.6, 0.6, 0)
        obs = Capsule(p0=(0.6, 0.6, -0.2), p1=(0.6, 0.6, 0.2), radius=0.05, name="post")
        res = check_swept_joint_path(
            pose_fn=planar_2link_capsules,
            waypoints=((0.0, 0.0), (math.pi / 2.0, 0.0)),
            obstacles=(obs,),
            samples_per_segment=8,
        )
        self.assertTrue(res.collided)
        self.assertEqual(res.reason, "obstacle_collision")

        # Retracted elbow avoids the post at (0.6, 0.6, 0)
        res_safe = check_swept_joint_path(
            pose_fn=planar_2link_capsules,
            waypoints=((0.0, 2.2), (math.pi / 2.0, 2.2)),
            obstacles=(obs,),
            samples_per_segment=8,
        )
        self.assertFalse(res_safe.collided)


class TestRandomizedBruteForceVerification(unittest.TestCase):
    def test_1000_randomized_poses_zero_undetected_collisions(self) -> None:
        rng = random.Random(34)
        samples = 25
        undetected_collisions = 0
        detected_collisions = 0

        for idx in range(1000):
            p1 = (rng.uniform(-1.0, 1.0), rng.uniform(-1.0, 1.0), rng.uniform(-1.0, 1.0))
            if idx % 50 == 0:
                # Include degenerate zero-length segment (sphere)
                q1 = p1
            else:
                q1 = (rng.uniform(-1.0, 1.0), rng.uniform(-1.0, 1.0), rng.uniform(-1.0, 1.0))

            p2 = (rng.uniform(-1.0, 1.0), rng.uniform(-1.0, 1.0), rng.uniform(-1.0, 1.0))
            if idx % 25 == 1:
                # Include parallel segment pair
                scale = rng.uniform(-1.5, 1.5)
                q2 = (
                    p2[0] + scale * (q1[0] - p1[0]),
                    p2[1] + scale * (q1[1] - p1[1]),
                    p2[2] + scale * (q1[2] - p1[2]),
                )
            else:
                q2 = (rng.uniform(-1.0, 1.0), rng.uniform(-1.0, 1.0), rng.uniform(-1.0, 1.0))

            r1 = rng.uniform(0.02, 0.35)
            r2 = rng.uniform(0.02, 0.35)
            c1 = Capsule(p0=p1, p1=q1, radius=r1)
            c2 = Capsule(p0=p2, p1=q2, radius=r2)

            exact_dist = segment_segment_distance(p1, q1, p2, q2)
            bf_upper_dist = _brute_force_segment_distance(p1, q1, p2, q2, samples=samples)

            # Analytical distance must never exceed any sampled point-pair upper bound
            self.assertLessEqual(
                exact_dist,
                bf_upper_dist + 1e-12,
                msg=f"Pose {idx}: exact_dist={exact_dist} > bf_upper_dist={bf_upper_dist}",
            )

            # Analytical distance must also be within the grid discretization bound of bf_upper_dist
            grid_bound = 0.5 * (c1.length + c2.length) / (samples - 1) + 1e-12
            self.assertGreaterEqual(
                exact_dist,
                bf_upper_dist - grid_bound,
                msg=f"Pose {idx}: exact_dist={exact_dist} far below bf_upper_dist={bf_upper_dist}",
            )

            exact_clr = capsule_clearance(c1, c2)
            bf_clr = bf_upper_dist - (r1 + r2)
            if bf_clr < 0.0:
                if exact_clr >= 0.0:
                    undetected_collisions += 1
                else:
                    detected_collisions += 1

        self.assertEqual(undetected_collisions, 0)
        # Ensure the randomized suite actually exercised plenty of colliding poses
        self.assertGreater(detected_collisions, 100)


if __name__ == "__main__":
    unittest.main()
