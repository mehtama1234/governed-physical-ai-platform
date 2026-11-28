"""Exact 3D capsule collision checking, AABB workspace fence, swept motion, and multi-link scenes.

Stream 34 (robo-collision-capsule): pure Python 3.12 stdlib (math) implementation.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Callable, Sequence

Vec3 = tuple[float, float, float]

_EPS = 1e-15
_PARALLEL_EPS = 1e-12


def _sub(a: Vec3, b: Vec3) -> Vec3:
    return (a[0] - b[0], a[1] - b[1], a[2] - b[2])


def _add(a: Vec3, b: Vec3) -> Vec3:
    return (a[0] + b[0], a[1] + b[1], a[2] + b[2])


def _scale(v: Vec3, s: float) -> Vec3:
    return (v[0] * s, v[1] * s, v[2] * s)


def _dot(a: Vec3, b: Vec3) -> float:
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]


def _norm_sq(v: Vec3) -> float:
    return v[0] * v[0] + v[1] * v[1] + v[2] * v[2]


def _norm(v: Vec3) -> float:
    return math.sqrt(_norm_sq(v))


def _clamp(value: float, lo: float = 0.0, hi: float = 1.0) -> float:
    if value < lo:
        return lo
    if value > hi:
        return hi
    return value


def _lerp_vec3(a: Vec3, b: Vec3, alpha: float) -> Vec3:
    one_minus = 1.0 - alpha
    return (
        one_minus * a[0] + alpha * b[0],
        one_minus * a[1] + alpha * b[1],
        one_minus * a[2] + alpha * b[2],
    )


def segment_segment_closest_points(
    p1: Vec3,
    q1: Vec3,
    p2: Vec3,
    q2: Vec3,
) -> tuple[float, Vec3, Vec3, float, float]:
    """Compute exact shortest distance and closest points between two 3D line segments.

    Segments are S1(s) = p1 + s * (q1 - p1) and S2(t) = p2 + t * (q2 - p2)
    for s, t in [0, 1]. Uses Ericson's analytical closest-points algorithm with
    boundary-candidate fallback for parallel and near-parallel segments.

    Returns:
        (distance, closest_on_s1, closest_on_s2, s, t)
    """
    d1 = _sub(q1, p1)
    d2 = _sub(q2, p2)
    r = _sub(p1, p2)

    a = _dot(d1, d1)
    e = _dot(d2, d2)
    f = _dot(d2, r)

    if a <= _EPS and e <= _EPS:
        s, t = 0.0, 0.0
    elif a <= _EPS:
        s = 0.0
        t = _clamp(f / e)
    elif e <= _EPS:
        t = 0.0
        c = _dot(d1, r)
        s = _clamp(-c / a)
    else:
        c = _dot(d1, r)
        b = _dot(d1, d2)
        denom = a * e - b * b

        if denom > _PARALLEL_EPS * a * e:
            s = _clamp((b * f - c * e) / denom)
            t = (b * s + f) / e
            if t < 0.0:
                t = 0.0
                s = _clamp(-c / a)
            elif t > 1.0:
                t = 1.0
                s = _clamp((b - c) / a)
        else:
            # Parallel or nearly parallel: evaluate all four boundary-optimal candidates
            candidates = (
                (0.0, _clamp(f / e)),
                (1.0, _clamp((b + f) / e)),
                (_clamp(-c / a), 0.0),
                (_clamp((b - c) / a), 1.0),
            )
            best_s, best_t = candidates[0]
            best_d2 = math.inf
            for cand_s, cand_t in candidates:
                c1_cand = _add(p1, _scale(d1, cand_s))
                c2_cand = _add(p2, _scale(d2, cand_t))
                d2_val = _norm_sq(_sub(c1_cand, c2_cand))
                if d2_val < best_d2:
                    best_d2 = d2_val
                    best_s, best_t = cand_s, cand_t
            s, t = best_s, best_t

    c1 = _add(p1, _scale(d1, s))
    c2 = _add(p2, _scale(d2, t))
    dist = _norm(_sub(c1, c2))
    return dist, c1, c2, s, t


def segment_segment_distance(p1: Vec3, q1: Vec3, p2: Vec3, q2: Vec3) -> float:
    """Return exact Euclidean distance between 3D line segments [p1, q1] and [p2, q2]."""
    return segment_segment_closest_points(p1, q1, p2, q2)[0]


@dataclass(frozen=True)
class AABB:
    """Axis-aligned bounding box representing a 3D workspace fence."""

    min_corner: Vec3
    max_corner: Vec3

    def __post_init__(self) -> None:
        for axis in range(3):
            if self.min_corner[axis] > self.max_corner[axis]:
                raise ValueError(
                    f"AABB min_corner[{axis}]={self.min_corner[axis]} exceeds "
                    f"max_corner[{axis}]={self.max_corner[axis]}"
                )

    def contains_point(self, point: Vec3) -> bool:
        """Return True if point lies inside or on the boundary of the AABB."""
        return (
            self.min_corner[0] <= point[0] <= self.max_corner[0]
            and self.min_corner[1] <= point[1] <= self.max_corner[1]
            and self.min_corner[2] <= point[2] <= self.max_corner[2]
        )


@dataclass(frozen=True)
class Capsule:
    """3D capsule defined as the Minkowski sum of segment [p0, p1] and a sphere of radius."""

    p0: Vec3
    p1: Vec3
    radius: float
    name: str = ""

    def __post_init__(self) -> None:
        if self.radius < 0.0:
            raise ValueError(f"Capsule radius must be non-negative, got {self.radius}")

    @property
    def length(self) -> float:
        """Length of the capsule's medial line segment."""
        return _norm(_sub(self.p1, self.p0))

    def bounding_aabb(self) -> AABB:
        """Return the tightest AABB enclosing this capsule."""
        r = self.radius
        return AABB(
            min_corner=(
                min(self.p0[0], self.p1[0]) - r,
                min(self.p0[1], self.p1[1]) - r,
                min(self.p0[2], self.p1[2]) - r,
            ),
            max_corner=(
                max(self.p0[0], self.p1[0]) + r,
                max(self.p0[1], self.p1[1]) + r,
                max(self.p0[2], self.p1[2]) + r,
            ),
        )


def capsule_clearance(c1: Capsule, c2: Capsule) -> float:
    """Exact signed clearance between two capsules.

    Returns:
        Positive value when separated, 0.0 when tangent, negative value when overlapping
        (with penetration depth equal to -clearance).
    """
    return segment_segment_distance(c1.p0, c1.p1, c2.p0, c2.p1) - (c1.radius + c2.radius)


def capsules_collide(c1: Capsule, c2: Capsule, margin: float = 0.0) -> bool:
    """Return True if two capsules have clearance strictly less than margin."""
    return capsule_clearance(c1, c2) < margin


def capsule_aabb_clearance(capsule: Capsule, aabb: AABB) -> float:
    """Signed clearance of a capsule inside an AABB workspace fence.

    Since both the capsule and AABB are convex, the capsule is contained inside the AABB
    iff both spherical caps (p0, radius) and (p1, radius) lie inside the AABB.

    Returns:
        Minimum signed margin to the 6 AABB boundary planes.
        >= 0.0 means completely inside (or tangent to) the workspace fence.
        < 0.0 means the capsule violates the fence by -clearance.
    """
    r = capsule.radius
    min_margin = math.inf
    for axis in range(3):
        lo_margin = min(capsule.p0[axis], capsule.p1[axis]) - r - aabb.min_corner[axis]
        hi_margin = aabb.max_corner[axis] - (max(capsule.p0[axis], capsule.p1[axis]) + r)
        if lo_margin < min_margin:
            min_margin = lo_margin
        if hi_margin < min_margin:
            min_margin = hi_margin
    return min_margin


def capsule_within_aabb(capsule: Capsule, aabb: AABB, margin: float = 0.0) -> bool:
    """Return True if the entire capsule stays within the AABB workspace fence by at least margin."""
    return capsule_aabb_clearance(capsule, aabb) >= margin


def links_from_joint_positions(
    joint_positions: Sequence[Vec3],
    radii: float | Sequence[float],
    names: Sequence[str] | None = None,
) -> tuple[Capsule, ...]:
    """Construct a chain of link capsules from consecutive 3D joint positions."""
    if len(joint_positions) < 2:
        raise ValueError("At least 2 joint positions are required to form a link capsule.")
    num_links = len(joint_positions) - 1
    if isinstance(radii, (int, float)):
        radius_seq = tuple(float(radii) for _ in range(num_links))
    else:
        if len(radii) != num_links:
            raise ValueError(f"Expected {num_links} radii, got {len(radii)}.")
        radius_seq = tuple(float(r) for r in radii)

    if names is not None and len(names) != num_links:
        raise ValueError(f"Expected {num_links} link names, got {len(names)}.")

    return tuple(
        Capsule(
            p0=joint_positions[i],
            p1=joint_positions[i + 1],
            radius=radius_seq[i],
            name=names[i] if names is not None else f"link_{i}",
        )
        for i in range(num_links)
    )


@dataclass(frozen=True)
class CollisionPair:
    """A detected capsule-capsule collision or clearance violation."""

    index_a: int
    index_b: int
    name_a: str
    name_b: str
    clearance: float


@dataclass(frozen=True)
class FenceViolation:
    """A detected AABB workspace fence violation for a robot link."""

    link_index: int
    link_name: str
    clearance: float


@dataclass(frozen=True)
class CollisionScene:
    """Multi-link robot collision scene with optional obstacles and AABB workspace fence."""

    links: tuple[Capsule, ...]
    obstacles: tuple[Capsule, ...] = ()
    workspace: AABB | None = None
    ignored_self_pairs: frozenset[tuple[int, int]] | None = None
    margin: float = 0.0

    def active_ignored_pairs(self) -> frozenset[tuple[int, int]]:
        """Return normalized (min_i, max_j) pairs excluded from self-collision checks.

        When ignored_self_pairs is None, adjacent links (i, i + 1) sharing a joint are
        automatically ignored.
        """
        if self.ignored_self_pairs is None:
            return frozenset((i, i + 1) for i in range(len(self.links) - 1))
        return frozenset((min(i, j), max(i, j)) for i, j in self.ignored_self_pairs)


@dataclass(frozen=True)
class CollisionCheckResult:
    """Aggregated collision check result for a CollisionScene."""

    collided: bool
    min_clearance: float
    self_collisions: tuple[CollisionPair, ...]
    obstacle_collisions: tuple[CollisionPair, ...]
    fence_violations: tuple[FenceViolation, ...]


def check_scene_collision(scene: CollisionScene) -> CollisionCheckResult:
    """Evaluate self-collisions, obstacle collisions, and workspace fence violations."""
    ignored = scene.active_ignored_pairs()
    links = scene.links
    obstacles = scene.obstacles
    margin = scene.margin

    min_clearance = math.inf
    self_collisions: list[CollisionPair] = []
    obstacle_collisions: list[CollisionPair] = []
    fence_violations: list[FenceViolation] = []

    num_links = len(links)
    for i in range(num_links):
        name_i = links[i].name or f"link_{i}"
        for j in range(i + 1, num_links):
            if (i, j) in ignored:
                continue
            clr = capsule_clearance(links[i], links[j])
            if clr < min_clearance:
                min_clearance = clr
            if clr < margin:
                name_j = links[j].name or f"link_{j}"
                self_collisions.append(
                    CollisionPair(
                        index_a=i,
                        index_b=j,
                        name_a=name_i,
                        name_b=name_j,
                        clearance=clr,
                    )
                )

    for i, link in enumerate(links):
        name_i = link.name or f"link_{i}"
        for k, obs in enumerate(obstacles):
            clr = capsule_clearance(link, obs)
            if clr < min_clearance:
                min_clearance = clr
            if clr < margin:
                name_k = obs.name or f"obstacle_{k}"
                obstacle_collisions.append(
                    CollisionPair(
                        index_a=i,
                        index_b=k,
                        name_a=name_i,
                        name_b=name_k,
                        clearance=clr,
                    )
                )

    if scene.workspace is not None:
        for i, link in enumerate(links):
            clr = capsule_aabb_clearance(link, scene.workspace)
            if clr < min_clearance:
                min_clearance = clr
            if clr < margin:
                name_i = link.name or f"link_{i}"
                fence_violations.append(
                    FenceViolation(link_index=i, link_name=name_i, clearance=clr)
                )

    collided = bool(self_collisions or obstacle_collisions or fence_violations)
    return CollisionCheckResult(
        collided=collided,
        min_clearance=min_clearance,
        self_collisions=tuple(self_collisions),
        obstacle_collisions=tuple(obstacle_collisions),
        fence_violations=tuple(fence_violations),
    )


def interpolate_capsules(
    start: Sequence[Capsule],
    end: Sequence[Capsule],
    alpha: float,
) -> tuple[Capsule, ...]:
    """Linearly interpolate link capsules between start (alpha=0) and end (alpha=1)."""
    if len(start) != len(end):
        raise ValueError(f"Capsule frame size mismatch: {len(start)} vs {len(end)}.")
    one_minus = 1.0 - alpha
    return tuple(
        Capsule(
            p0=_lerp_vec3(a.p0, b.p0, alpha),
            p1=_lerp_vec3(a.p1, b.p1, alpha),
            radius=one_minus * a.radius + alpha * b.radius,
            name=a.name or b.name,
        )
        for a, b in zip(start, end)
    )


@dataclass(frozen=True)
class SweptCollisionResult:
    """Result of continuous/swept collision checking along a link or joint trajectory."""

    collided: bool
    min_clearance: float
    first_collision_step: int | None
    first_collision_alpha: float | None
    reason: str
    pair: tuple[str, str] | None


def _collision_reason_and_pair(result: CollisionCheckResult) -> tuple[str, tuple[str, str] | None]:
    if result.self_collisions:
        c = result.self_collisions[0]
        return "self_collision", (c.name_a, c.name_b)
    if result.obstacle_collisions:
        c = result.obstacle_collisions[0]
        return "obstacle_collision", (c.name_a, c.name_b)
    if result.fence_violations:
        v = result.fence_violations[0]
        return "workspace_fence_violation", (v.link_name, "workspace_fence")
    return "clear", None


def _segment_max_motion_bound(start: Sequence[Capsule], end: Sequence[Capsule]) -> tuple[float, ...]:
    """Per-link upper bound on point + radius displacement over alpha in [0, 1]."""
    return tuple(
        max(_norm(_sub(b.p0, a.p0)), _norm(_sub(b.p1, a.p1))) + abs(b.radius - a.radius)
        for a, b in zip(start, end)
    )


def _interval_provably_clear(
    mid_links: Sequence[Capsule],
    obstacles: Sequence[Capsule],
    workspace: AABB | None,
    ignored: frozenset[tuple[int, int]],
    margin: float,
    half_motion: Sequence[float],
) -> bool:
    """Return True if conservative Lipschitz clearance bounds certify no collision in the interval."""
    num_links = len(mid_links)
    for i in range(num_links):
        for j in range(i + 1, num_links):
            if (i, j) in ignored:
                continue
            clr = capsule_clearance(mid_links[i], mid_links[j])
            if clr - (half_motion[i] + half_motion[j]) < margin:
                return False

    for i, link in enumerate(mid_links):
        for obs in obstacles:
            clr = capsule_clearance(link, obs)
            if clr - half_motion[i] < margin:
                return False

    if workspace is not None:
        for i, link in enumerate(mid_links):
            clr = capsule_aabb_clearance(link, workspace)
            if clr - half_motion[i] < margin:
                return False

    return True


def check_swept_motion(
    trajectory: Sequence[Sequence[Capsule]],
    obstacles: Sequence[Capsule] = (),
    workspace: AABB | None = None,
    ignored_self_pairs: frozenset[tuple[int, int]] | None = None,
    margin: float = 0.0,
    resolution: float = 1e-3,
    max_subdivisions: int = 14,
) -> SweptCollisionResult:
    """Check swept collision along a sequence of link-capsule frames using conservative bisection.

    Uses exact Lipschitz displacement bounds on each sub-interval [a0, a1] so thin obstacles
    cannot be tunneled through while pruning provably clear intervals immediately.
    """
    if not trajectory:
        raise ValueError("trajectory must contain at least one capsule frame.")
    if resolution <= 0.0:
        raise ValueError(f"resolution must be positive, got {resolution}.")

    obs_tuple = tuple(obstacles)
    first_frame = tuple(trajectory[0])
    num_links = len(first_frame)
    for idx, frame in enumerate(trajectory):
        if len(frame) != num_links:
            raise ValueError(
                f"Frame {idx} has {len(frame)} links; expected {num_links}."
            )

    init_scene = CollisionScene(
        links=first_frame,
        obstacles=obs_tuple,
        workspace=workspace,
        ignored_self_pairs=ignored_self_pairs,
        margin=margin,
    )
    ignored = init_scene.active_ignored_pairs()
    init_res = check_scene_collision(init_scene)
    min_clearance = init_res.min_clearance
    if init_res.collided:
        reason, pair = _collision_reason_and_pair(init_res)
        return SweptCollisionResult(
            collided=True,
            min_clearance=min_clearance,
            first_collision_step=0,
            first_collision_alpha=0.0,
            reason=reason,
            pair=pair,
        )

    for step in range(len(trajectory) - 1):
        start = tuple(trajectory[step])
        end = tuple(trajectory[step + 1])
        full_motion = _segment_max_motion_bound(start, end)

        # Depth-first stack pushing right half first -> chronological left-to-right search
        stack: list[tuple[float, float, int]] = [(0.0, 1.0, 0)]
        while stack:
            a0, a1, depth = stack.pop()
            amid = 0.5 * (a0 + a1)
            mid_links = interpolate_capsules(start, end, amid)
            mid_scene = CollisionScene(
                links=mid_links,
                obstacles=obs_tuple,
                workspace=workspace,
                ignored_self_pairs=ignored,
                margin=margin,
            )
            mid_res = check_scene_collision(mid_scene)
            if mid_res.min_clearance < min_clearance:
                min_clearance = mid_res.min_clearance
            if mid_res.collided:
                reason, pair = _collision_reason_and_pair(mid_res)
                return SweptCollisionResult(
                    collided=True,
                    min_clearance=min_clearance,
                    first_collision_step=step,
                    first_collision_alpha=amid,
                    reason=reason,
                    pair=pair,
                )

            span = a1 - a0
            half_motion = tuple(0.5 * span * m for m in full_motion)
            if _interval_provably_clear(
                mid_links=mid_links,
                obstacles=obs_tuple,
                workspace=workspace,
                ignored=ignored,
                margin=margin,
                half_motion=half_motion,
            ):
                continue

            max_interval_disp = max((span * m for m in full_motion), default=0.0)
            if max_interval_disp > resolution and depth < max_subdivisions:
                stack.append((amid, a1, depth + 1))
                stack.append((a0, amid, depth + 1))

        # Explicitly check the exact segment endpoint alpha=1.0
        end_scene = CollisionScene(
            links=end,
            obstacles=obs_tuple,
            workspace=workspace,
            ignored_self_pairs=ignored,
            margin=margin,
        )
        end_res = check_scene_collision(end_scene)
        if end_res.min_clearance < min_clearance:
            min_clearance = end_res.min_clearance
        if end_res.collided:
            reason, pair = _collision_reason_and_pair(end_res)
            return SweptCollisionResult(
                collided=True,
                min_clearance=min_clearance,
                first_collision_step=step,
                first_collision_alpha=1.0,
                reason=reason,
                pair=pair,
            )

    return SweptCollisionResult(
        collided=False,
        min_clearance=min_clearance,
        first_collision_step=None,
        first_collision_alpha=None,
        reason="clear",
        pair=None,
    )


def check_swept_joint_path(
    pose_fn: Callable[[Sequence[float]], Sequence[Capsule]],
    waypoints: Sequence[Sequence[float]],
    obstacles: Sequence[Capsule] = (),
    workspace: AABB | None = None,
    ignored_self_pairs: frozenset[tuple[int, int]] | None = None,
    margin: float = 0.0,
    samples_per_segment: int = 8,
    resolution: float = 1e-3,
) -> SweptCollisionResult:
    """Check swept collision along a joint-space waypoint path via a forward-kinematics pose_fn.

    Samples each joint-space segment into `samples_per_segment` FK keyframes and runs
    conservative swept-capsule collision checking across the resulting link trajectory.
    """
    if not waypoints:
        raise ValueError("waypoints must contain at least one joint configuration.")
    if samples_per_segment < 1:
        raise ValueError(f"samples_per_segment must be >= 1, got {samples_per_segment}.")

    frames: list[tuple[Capsule, ...]] = [tuple(pose_fn(waypoints[0]))]
    for seg in range(len(waypoints) - 1):
        q0 = waypoints[seg]
        q1 = waypoints[seg + 1]
        if len(q0) != len(q1):
            raise ValueError(f"Joint waypoint length mismatch: {len(q0)} vs {len(q1)}.")
        for k in range(1, samples_per_segment + 1):
            alpha = k / samples_per_segment
            one_minus = 1.0 - alpha
            q_interp = tuple(one_minus * a + alpha * b for a, b in zip(q0, q1))
            frames.append(tuple(pose_fn(q_interp)))

    return check_swept_motion(
        trajectory=frames,
        obstacles=obstacles,
        workspace=workspace,
        ignored_self_pairs=ignored_self_pairs,
        margin=margin,
        resolution=resolution,
    )
