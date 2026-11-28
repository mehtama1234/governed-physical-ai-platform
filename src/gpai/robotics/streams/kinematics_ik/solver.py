"""Deterministic DH-parameter forward kinematics, numeric Jacobian, manipulability,
singularity proximity velocity-scaling guard, and Damped Least Squares (DLS) IK.

Pure Python 3.12 stdlib implementation (`math`, `dataclasses`, `typing`) supporting
planar 3-DOF, spatial 6-DOF, and arbitrary N-DOF serial manipulators.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Literal, Sequence

JointType = Literal["revolute", "prismatic"]
JacobianMode = Literal["planar_xy", "planar", "position", "spatial"]
Matrix3x3 = tuple[
    tuple[float, float, float],
    tuple[float, float, float],
    tuple[float, float, float],
]
Matrix4x4 = tuple[
    tuple[float, float, float, float],
    tuple[float, float, float, float],
    tuple[float, float, float, float],
    tuple[float, float, float, float],
]


@dataclass(frozen=True)
class DHJoint:
    """Standard Denavit-Hartenberg (DH) joint specification with hard joint limits."""

    a: float
    alpha: float
    d: float
    theta_offset: float = 0.0
    joint_type: JointType = "revolute"
    q_min: float = -math.pi
    q_max: float = math.pi
    name: str = ""

    def __post_init__(self) -> None:
        if self.joint_type not in ("revolute", "prismatic"):
            raise ValueError(f"Unsupported joint_type: {self.joint_type!r}")
        if self.q_min > self.q_max:
            raise ValueError(
                f"Joint {self.name!r} has invalid limits: q_min={self.q_min} > q_max={self.q_max}"
            )
        for field_name, val in (
            ("a", self.a),
            ("alpha", self.alpha),
            ("d", self.d),
            ("theta_offset", self.theta_offset),
            ("q_min", self.q_min),
            ("q_max", self.q_max),
        ):
            if not math.isfinite(val):
                raise ValueError(f"DHJoint.{field_name} must be finite, got {val!r}")

    def clamp(self, q_val: float) -> float:
        """Clamp a joint coordinate strictly into [q_min, q_max]."""
        if q_val < self.q_min:
            return self.q_min
        if q_val > self.q_max:
            return self.q_max
        return q_val


@dataclass(frozen=True)
class Pose:
    """End-effector Cartesian pose and intermediate frame origins."""

    position: tuple[float, float, float]
    rotation: Matrix3x3
    matrix: Matrix4x4
    rpy: tuple[float, float, float]
    joint_positions: tuple[tuple[float, float, float], ...]


@dataclass(frozen=True)
class IKResult:
    """Result of Damped Least Squares inverse kinematics."""

    joint_angles: tuple[float, ...]
    converged: bool
    iterations: int
    position_error: float
    orientation_error: float
    final_manipulability: float
    singularity_velocity_scale: float
    max_joint_step: float
    clamped_joints: tuple[int, ...]
    pose: Pose


def planar_3dof_arm(
    l1: float = 0.5,
    l2: float = 0.4,
    l3: float = 0.2,
    limits: Sequence[tuple[float, float]] | None = None,
) -> tuple[DHJoint, ...]:
    """Construct a standard planar 3-DOF RRR manipulator in the XY plane."""
    default_limits = (
        (-math.pi, math.pi),
        (-2.6, 2.6),
        (-2.6, 2.6),
    )
    use_limits = tuple(limits) if limits is not None else default_limits
    if len(use_limits) != 3:
        raise ValueError(f"Expected 3 joint limit pairs, got {len(use_limits)}")
    return (
        DHJoint(a=l1, alpha=0.0, d=0.0, q_min=use_limits[0][0], q_max=use_limits[0][1], name="j1"),
        DHJoint(a=l2, alpha=0.0, d=0.0, q_min=use_limits[1][0], q_max=use_limits[1][1], name="j2"),
        DHJoint(a=l3, alpha=0.0, d=0.0, q_min=use_limits[2][0], q_max=use_limits[2][1], name="j3"),
    )


def spatial_6dof_arm(
    d1: float = 0.35,
    a2: float = 0.45,
    a3: float = 0.40,
    d4: float = 0.15,
    d6: float = 0.10,
    limits: Sequence[tuple[float, float]] | None = None,
) -> tuple[DHJoint, ...]:
    """Construct a standard 6-DOF articulated spatial arm with a 3-DOF wrist."""
    default_limits = (
        (-math.pi, math.pi),
        (-2.2, 2.2),
        (-2.5, 2.5),
        (-math.pi, math.pi),
        (-2.2, 2.2),
        (-math.pi, math.pi),
    )
    use_limits = tuple(limits) if limits is not None else default_limits
    if len(use_limits) != 6:
        raise ValueError(f"Expected 6 joint limit pairs, got {len(use_limits)}")
    return (
        DHJoint(a=0.0, alpha=math.pi / 2.0, d=d1, q_min=use_limits[0][0], q_max=use_limits[0][1], name="base_yaw"),
        DHJoint(a=a2, alpha=0.0, d=0.0, q_min=use_limits[1][0], q_max=use_limits[1][1], name="shoulder_pitch"),
        DHJoint(a=a3, alpha=0.0, d=0.0, q_min=use_limits[2][0], q_max=use_limits[2][1], name="elbow_pitch"),
        DHJoint(a=0.0, alpha=math.pi / 2.0, d=d4, q_min=use_limits[3][0], q_max=use_limits[3][1], name="wrist_1"),
        DHJoint(a=0.0, alpha=-math.pi / 2.0, d=0.0, q_min=use_limits[4][0], q_max=use_limits[4][1], name="wrist_2"),
        DHJoint(a=0.0, alpha=0.0, d=d6, q_min=use_limits[5][0], q_max=use_limits[5][1], name="wrist_3"),
    )


def _wrap_angle(angle: float) -> float:
    """Wrap an angle in radians to (-pi, pi]."""
    wrapped = (angle + math.pi) % (2.0 * math.pi) - math.pi
    if wrapped <= -math.pi:
        return math.pi
    return wrapped


def _dh_transform(joint: DHJoint, q_val: float) -> list[list[float]]:
    """Compute the 4x4 standard DH homogeneous transformation matrix for one joint."""
    if joint.joint_type == "revolute":
        theta = q_val + joint.theta_offset
        d = joint.d
    else:
        theta = joint.theta_offset
        d = joint.d + q_val

    ct = math.cos(theta)
    st = math.sin(theta)
    ca = math.cos(joint.alpha)
    sa = math.sin(joint.alpha)
    a = joint.a

    return [
        [ct, -st * ca, st * sa, a * ct],
        [st, ct * ca, -ct * sa, a * st],
        [0.0, sa, ca, d],
        [0.0, 0.0, 0.0, 1.0],
    ]


def _mat_mul_4x4(a: list[list[float]], b: list[list[float]]) -> list[list[float]]:
    out = [[0.0, 0.0, 0.0, 0.0] for _ in range(4)]
    for i in range(4):
        ai = a[i]
        oi = out[i]
        for k in range(4):
            aik = ai[k]
            bk = b[k]
            oi[0] += aik * bk[0]
            oi[1] += aik * bk[1]
            oi[2] += aik * bk[2]
            oi[3] += aik * bk[3]
    return out


def _rotation_to_rpy(rot: Matrix3x3) -> tuple[float, float, float]:
    """Convert a 3x3 rotation matrix to ZYX (roll, pitch, yaw) Euler angles."""
    r20 = max(-1.0, min(1.0, rot[2][0]))
    pitch = math.asin(-r20)
    cos_pitch = math.cos(pitch)
    if abs(cos_pitch) > 1e-9:
        roll = math.atan2(rot[2][1], rot[2][2])
        yaw = math.atan2(rot[1][0], rot[0][0])
    else:
        # Gimbal lock: set roll = 0 and fold remaining rotation into yaw
        roll = 0.0
        yaw = math.atan2(-rot[0][1], rot[1][1])
    return (roll, pitch, yaw)


def rotation_error(target_rot: Matrix3x3, current_rot: Matrix3x3) -> tuple[float, float, float]:
    """Compute the 3D orientation error vector (axis * angle) from current_rot to target_rot."""
    # R_err = R_target * R_current^T
    r_err = [
        [
            target_rot[i][0] * current_rot[j][0]
            + target_rot[i][1] * current_rot[j][1]
            + target_rot[i][2] * current_rot[j][2]
            for j in range(3)
        ]
        for i in range(3)
    ]
    vx = 0.5 * (r_err[2][1] - r_err[1][2])
    vy = 0.5 * (r_err[0][2] - r_err[2][0])
    vz = 0.5 * (r_err[1][0] - r_err[0][1])
    sin_theta = math.sqrt(vx * vx + vy * vy + vz * vz)
    trace = r_err[0][0] + r_err[1][1] + r_err[2][2]
    cos_theta = max(-1.0, min(1.0, 0.5 * (trace - 1.0)))
    theta = math.atan2(sin_theta, cos_theta)

    if sin_theta > 1e-9:
        scale = theta / sin_theta
        return (vx * scale, vy * scale, vz * scale)
    if theta < 1e-9:
        return (vx, vy, vz)
    # Near pi rotation: extract unit axis from (R_err + I) / 2
    ax = math.sqrt(max(0.0, 0.5 * (r_err[0][0] + 1.0)))
    ay = math.sqrt(max(0.0, 0.5 * (r_err[1][1] + 1.0)))
    az = math.sqrt(max(0.0, 0.5 * (r_err[2][2] + 1.0)))
    if ax >= ay and ax >= az:
        ay = math.copysign(ay, r_err[0][1] + r_err[1][0])
        az = math.copysign(az, r_err[0][2] + r_err[2][0])
    elif ay >= ax and ay >= az:
        ax = math.copysign(ax, r_err[0][1] + r_err[1][0])
        az = math.copysign(az, r_err[1][2] + r_err[2][1])
    else:
        ax = math.copysign(ax, r_err[0][2] + r_err[2][0])
        ay = math.copysign(ay, r_err[1][2] + r_err[2][1])
    norm = math.sqrt(ax * ax + ay * ay + az * az) or 1.0
    return (theta * ax / norm, theta * ay / norm, theta * az / norm)


def forward_kinematics(joints: Sequence[DHJoint], q: Sequence[float]) -> Pose:
    """Compute forward kinematics for a serial DH chain.

    Args:
        joints: Ordered sequence of DHJoint specifications from base to end-effector.
        q: Joint coordinates matching ``len(joints)``.

    Returns:
        Pose containing end-effector position, rotation matrix, full 4x4 transform,
        ZYX roll-pitch-yaw angles, and all intermediate frame origins.
    """
    if len(joints) == 0:
        raise ValueError("joints must be non-empty")
    if len(q) != len(joints):
        raise ValueError(f"Expected {len(joints)} joint values, got {len(q)}")

    transform: list[list[float]] = [
        [1.0, 0.0, 0.0, 0.0],
        [0.0, 1.0, 0.0, 0.0],
        [0.0, 0.0, 1.0, 0.0],
        [0.0, 0.0, 0.0, 1.0],
    ]
    origins: list[tuple[float, float, float]] = [(0.0, 0.0, 0.0)]

    for joint, q_val in zip(joints, q):
        if not math.isfinite(q_val):
            raise ValueError(f"Joint value must be finite, got {q_val!r}")
        transform = _mat_mul_4x4(transform, _dh_transform(joint, q_val))
        origins.append((transform[0][3], transform[1][3], transform[2][3]))

    rotation: Matrix3x3 = (
        (transform[0][0], transform[0][1], transform[0][2]),
        (transform[1][0], transform[1][1], transform[1][2]),
        (transform[2][0], transform[2][1], transform[2][2]),
    )
    matrix: Matrix4x4 = (
        (transform[0][0], transform[0][1], transform[0][2], transform[0][3]),
        (transform[1][0], transform[1][1], transform[1][2], transform[1][3]),
        (transform[2][0], transform[2][1], transform[2][2], transform[2][3]),
        (transform[3][0], transform[3][1], transform[3][2], transform[3][3]),
    )
    position = (transform[0][3], transform[1][3], transform[2][3])
    rpy = _rotation_to_rpy(rotation)
    return Pose(
        position=position,
        rotation=rotation,
        matrix=matrix,
        rpy=rpy,
        joint_positions=tuple(origins),
    )


def compute_jacobian(
    joints: Sequence[DHJoint],
    q: Sequence[float],
    *,
    eps: float = 1e-6,
    mode: JacobianMode = "position",
) -> list[list[float]]:
    """Compute the numeric task-space Jacobian using central finite differences.

    Modes:
        - ``"planar_xy"``: 2 x N linear Jacobian for ``(x, y)``
        - ``"planar"``: 3 x N planar pose Jacobian for ``(x, y, yaw)``
        - ``"position"``: 3 x N linear position Jacobian for ``(x, y, z)``
        - ``"spatial"``: 6 x N geometric Jacobian ``[vx, vy, vz, wx, wy, wz]^T``
    """
    if eps <= 0.0 or not math.isfinite(eps):
        raise ValueError(f"eps must be positive and finite, got {eps!r}")
    if mode not in ("planar_xy", "planar", "position", "spatial"):
        raise ValueError(f"Unsupported Jacobian mode: {mode!r}")

    n = len(joints)
    if len(q) != n:
        raise ValueError(f"Expected {n} joint values, got {len(q)}")

    rows = {"planar_xy": 2, "planar": 3, "position": 3, "spatial": 6}[mode]
    jac = [[0.0] * n for _ in range(rows)]
    q_list = [float(v) for v in q]
    inv_2eps = 0.5 / eps

    for j in range(n):
        orig = q_list[j]
        q_list[j] = orig + eps
        pose_plus = forward_kinematics(joints, q_list)
        q_list[j] = orig - eps
        pose_minus = forward_kinematics(joints, q_list)
        q_list[j] = orig

        dx = (pose_plus.position[0] - pose_minus.position[0]) * inv_2eps
        dy = (pose_plus.position[1] - pose_minus.position[1]) * inv_2eps
        dz = (pose_plus.position[2] - pose_minus.position[2]) * inv_2eps

        if mode == "planar_xy":
            jac[0][j] = dx
            jac[1][j] = dy
        elif mode == "planar":
            dyaw = _wrap_angle(pose_plus.rpy[2] - pose_minus.rpy[2]) * inv_2eps
            jac[0][j] = dx
            jac[1][j] = dy
            jac[2][j] = dyaw
        elif mode == "position":
            jac[0][j] = dx
            jac[1][j] = dy
            jac[2][j] = dz
        else:
            wx, wy, wz = rotation_error(pose_plus.rotation, pose_minus.rotation)
            jac[0][j] = dx
            jac[1][j] = dy
            jac[2][j] = dz
            jac[3][j] = wx * inv_2eps
            jac[4][j] = wy * inv_2eps
            jac[5][j] = wz * inv_2eps

    return jac


def _mat_transpose(mat: Sequence[Sequence[float]]) -> list[list[float]]:
    if not mat:
        return []
    rows = len(mat)
    cols = len(mat[0])
    return [[float(mat[r][c]) for r in range(rows)] for c in range(cols)]


def _mat_mul(a: Sequence[Sequence[float]], b: Sequence[Sequence[float]]) -> list[list[float]]:
    rows = len(a)
    inner = len(b)
    cols = len(b[0]) if inner > 0 else 0
    out = [[0.0] * cols for _ in range(rows)]
    for i in range(rows):
        for k in range(inner):
            aik = a[i][k]
            if aik == 0.0:
                continue
            bk = b[k]
            oi = out[i]
            for j in range(cols):
                oi[j] += aik * bk[j]
    return out


def _determinant(matrix: Sequence[Sequence[float]]) -> float:
    """Compute matrix determinant via Gaussian elimination with partial pivoting."""
    n = len(matrix)
    if n == 0:
        return 0.0
    lu = [[float(v) for v in row] for row in matrix]
    sign = 1.0
    det = 1.0

    for col in range(n):
        pivot_row = col
        pivot_val = abs(lu[col][col])
        for r in range(col + 1, n):
            val = abs(lu[r][col])
            if val > pivot_val:
                pivot_val = val
                pivot_row = r
        if pivot_val <= 1e-18:
            return 0.0
        if pivot_row != col:
            lu[col], lu[pivot_row] = lu[pivot_row], lu[col]
            sign = -sign
        pivot = lu[col][col]
        det *= pivot
        for r in range(col + 1, n):
            factor = lu[r][col] / pivot
            for c in range(col + 1, n):
                lu[r][c] -= factor * lu[col][c]

    return sign * det


def _solve_linear(a: Sequence[Sequence[float]], b: Sequence[float]) -> list[float]:
    """Solve dense linear system A x = b via Gaussian elimination with partial pivoting."""
    n = len(a)
    if n == 0 or len(b) != n:
        raise ValueError("Incompatible linear system dimensions")

    aug = [list(map(float, a[i])) + [float(b[i])] for i in range(n)]
    for col in range(n):
        pivot_row = col
        pivot_val = abs(aug[col][col])
        for r in range(col + 1, n):
            val = abs(aug[r][col])
            if val > pivot_val:
                pivot_val = val
                pivot_row = r
        if pivot_val <= 1e-15:
            raise ValueError("Linear system is singular or numerically ill-conditioned")
        if pivot_row != col:
            aug[col], aug[pivot_row] = aug[pivot_row], aug[col]
        pivot = aug[col][col]
        for r in range(col + 1, n):
            factor = aug[r][col] / pivot
            for c in range(col + 1, n + 1):
                aug[r][c] -= factor * aug[col][c]

    x = [0.0] * n
    for i in range(n - 1, -1, -1):
        rhs = aug[i][n]
        for j in range(i + 1, n):
            rhs -= aug[i][j] * x[j]
        x[i] = rhs / aug[i][i]
    return x


def manipulability(jacobian: Sequence[Sequence[float]]) -> float:
    """Compute the Yoshikawa manipulability index: sqrt(max(0, det(J J^T))).

    For square Jacobians (rows == cols), evaluates ``abs(det(J))`` directly to
    avoid squaring the condition number. For tall Jacobians (rows > cols), uses
    ``sqrt(max(0, det(J^T J)))``.
    """
    if not jacobian or not jacobian[0]:
        return 0.0
    rows = len(jacobian)
    cols = len(jacobian[0])
    if rows == cols:
        return abs(_determinant(jacobian))
    jt = _mat_transpose(jacobian)
    gram = _mat_mul(jacobian, jt) if rows < cols else _mat_mul(jt, jacobian)
    det_val = _determinant(gram)
    if det_val <= 0.0:
        return 0.0
    return math.sqrt(det_val)


def singularity_scale(
    w: float,
    *,
    w_threshold: float = 0.05,
    w_critical: float = 0.0,
    min_scale: float = 0.0,
) -> float:
    """Smooth C1 singularity-proximity velocity-scaling guard in [min_scale, 1.0].

    Returns ``1.0`` when ``w >= w_threshold``, smoothly ramps down via cubic
    smoothstep as ``w`` approaches ``w_critical``, and clamps to ``min_scale``
    at or below ``w_critical`` without division-by-zero.
    """
    if not math.isfinite(w):
        raise ValueError(f"Manipulability w must be finite, got {w!r}")
    if w_threshold <= w_critical or not math.isfinite(w_threshold) or not math.isfinite(w_critical):
        raise ValueError(
            f"Expected finite w_threshold > w_critical, got {w_threshold!r} and {w_critical!r}"
        )
    if not (0.0 <= min_scale <= 1.0):
        raise ValueError(f"min_scale must be in [0.0, 1.0], got {min_scale!r}")

    if w >= w_threshold:
        return 1.0
    if w <= w_critical:
        return min_scale

    t = (w - w_critical) / (w_threshold - w_critical)
    smooth = t * t * (3.0 - 2.0 * t)
    return min_scale + (1.0 - min_scale) * smooth


def dls_step(
    jacobian: Sequence[Sequence[float]],
    error: Sequence[float],
    *,
    damping: float = 0.05,
) -> list[float]:
    """Compute a single Damped Least Squares step: dq = J^T (J J^T + lambda^2 I)^-1 e."""
    if damping <= 0.0 or not math.isfinite(damping):
        raise ValueError(f"damping must be positive and finite, got {damping!r}")
    rows = len(jacobian)
    if rows != len(error):
        raise ValueError(f"Jacobian rows ({rows}) must match error dimension ({len(error)})")

    jt = _mat_transpose(jacobian)
    jjt = _mat_mul(jacobian, jt)
    lam_sq = damping * damping
    for i in range(rows):
        jjt[i][i] += lam_sq

    y = _solve_linear(jjt, error)
    cols = len(jacobian[0])
    return [sum(jt[i][k] * y[k] for k in range(rows)) for i in range(cols)]


def _is_planar_chain(joints: Sequence[DHJoint]) -> bool:
    return all(abs(j.alpha) < 1e-12 and abs(j.d) < 1e-12 for j in joints)


def _clamp_joints(joints: Sequence[DHJoint], q: Sequence[float]) -> tuple[list[float], tuple[int, ...]]:
    clamped: list[float] = []
    clamped_indices: list[int] = []
    for idx, (joint, val) in enumerate(zip(joints, q)):
        c_val = joint.clamp(val)
        if c_val != val:
            clamped_indices.append(idx)
        clamped.append(c_val)
    return clamped, tuple(clamped_indices)


def _vec_norm(vec: Sequence[float]) -> float:
    return math.sqrt(sum(v * v for v in vec))


def solve_ik_dls(
    joints: Sequence[DHJoint],
    target_position: Sequence[float],
    q_init: Sequence[float] | None = None,
    *,
    target_rotation: Matrix3x3 | None = None,
    target_yaw: float | None = None,
    mode: JacobianMode | None = None,
    damping: float = 0.05,
    max_damping: float = 0.5,
    w_threshold: float = 0.05,
    pos_tol: float = 1e-4,
    ori_tol: float = 1e-3,
    max_iters: int = 300,
    max_step: float = 0.25,
    eps: float = 1e-6,
) -> IKResult:
    """Solve inverse kinematics via adaptive Damped Least Squares with joint-limit clamping.

    Args:
        joints: Ordered DHJoint chain.
        target_position: Target ``(x, y)`` or ``(x, y, z)`` position in meters.
        q_init: Optional initial joint guess (defaults to midpoint of each joint's limits).
        target_rotation: Optional 3x3 target rotation matrix (selects ``"spatial"`` mode).
        target_yaw: Optional planar target yaw in radians (selects ``"planar"`` mode).
        mode: Explicit Jacobian mode; inferred automatically if omitted.
        damping: Base DLS damping factor ``lambda_0 > 0``.
        max_damping: Additional damping added near singularities as ``w -> 0``.
        w_threshold: Manipulability threshold for singularity guard & adaptive damping.
        pos_tol: Convergence tolerance on position error norm (meters).
        ori_tol: Convergence tolerance on orientation error norm (radians).
        max_iters: Maximum DLS iterations.
        max_step: Maximum allowed joint-step infinity norm per iteration (radians/meters).
        eps: Central-difference step size for numeric Jacobian.

    Returns:
        IKResult with clamped joint angles, convergence metrics, manipulability,
        and singularity proximity velocity scale.
    """
    if len(joints) == 0:
        raise ValueError("joints must be non-empty")
    if len(target_position) == 2:
        tx, ty, tz = float(target_position[0]), float(target_position[1]), 0.0
    elif len(target_position) == 3:
        tx, ty, tz = float(target_position[0]), float(target_position[1]), float(target_position[2])
    else:
        raise ValueError(f"target_position must have length 2 or 3, got {len(target_position)}")
    if not (math.isfinite(tx) and math.isfinite(ty) and math.isfinite(tz)):
        raise ValueError("target_position must contain finite values")
    if damping <= 0.0 or max_damping < 0.0:
        raise ValueError("damping must be > 0 and max_damping must be >= 0")
    if max_iters < 1:
        raise ValueError("max_iters must be >= 1")
    if max_step <= 0.0:
        raise ValueError("max_step must be > 0")

    if mode is None:
        if target_rotation is not None:
            resolved_mode: JacobianMode = "spatial"
        elif target_yaw is not None:
            resolved_mode = "planar"
        elif _is_planar_chain(joints) and abs(tz) < 1e-12:
            resolved_mode = "planar_xy"
        else:
            resolved_mode = "position"
    else:
        resolved_mode = mode

    if q_init is None:
        q_start = [0.5 * (j.q_min + j.q_max) for j in joints]
    else:
        if len(q_init) != len(joints):
            raise ValueError(f"Expected {len(joints)} initial joint values, got {len(q_init)}")
        q_start = [float(v) for v in q_init]

    q, clamped_indices = _clamp_joints(joints, q_start)
    max_observed_step = 0.0
    converged = False
    iters_done = 0

    for it in range(1, max_iters + 1):
        iters_done = it
        pose = forward_kinematics(joints, q)
        ex = tx - pose.position[0]
        ey = ty - pose.position[1]
        ez = tz - pose.position[2]

        if resolved_mode == "planar_xy":
            pos_err = math.hypot(ex, ey)
            ori_err = 0.0
            err_vec = [ex, ey]
        elif resolved_mode == "planar":
            pos_err = math.hypot(ex, ey)
            eyaw = _wrap_angle((target_yaw if target_yaw is not None else 0.0) - pose.rpy[2])
            ori_err = abs(eyaw)
            err_vec = [ex, ey, eyaw]
        elif resolved_mode == "position":
            pos_err = math.sqrt(ex * ex + ey * ey + ez * ez)
            ori_err = 0.0
            err_vec = [ex, ey, ez]
        else:
            pos_err = math.sqrt(ex * ex + ey * ey + ez * ez)
            if target_rotation is not None:
                ewx, ewy, ewz = rotation_error(target_rotation, pose.rotation)
            else:
                ewx, ewy, ewz = 0.0, 0.0, 0.0
            ori_err = math.sqrt(ewx * ewx + ewy * ewy + ewz * ewz)
            err_vec = [ex, ey, ez, ewx, ewy, ewz]

        if pos_err <= pos_tol and ori_err <= ori_tol:
            converged = True
            iters_done = it - 1
            break

        jac = compute_jacobian(joints, q, eps=eps, mode=resolved_mode)
        w = manipulability(jac)
        s_scale = singularity_scale(w, w_threshold=w_threshold)

        # Adaptive damping: smoothly rises near singularities to prevent exploding steps
        eff_damping = math.sqrt(damping * damping + (max_damping * max_damping) * (1.0 - s_scale))
        dq = dls_step(jac, err_vec, damping=eff_damping)

        # Deterministic symmetry-breaking if stuck at an exact dead-center singularity
        if w < 1e-6 and _vec_norm(dq) < 1e-7 and (pos_err > pos_tol or ori_err > ori_tol):
            dq = [1e-3 if (idx % 2 == 1) else -1e-3 for idx in range(len(joints))]

        step_inf = max(abs(v) for v in dq)
        if step_inf > max_step:
            ratio = max_step / step_inf
            dq = [v * ratio for v in dq]
            step_inf = max_step

        if step_inf > max_observed_step:
            max_observed_step = step_inf

        q_next = [q[i] + dq[i] for i in range(len(joints))]
        q, clamped_indices = _clamp_joints(joints, q_next)

    final_pose = forward_kinematics(joints, q)
    ex = tx - final_pose.position[0]
    ey = ty - final_pose.position[1]
    ez = tz - final_pose.position[2]
    if resolved_mode in ("planar_xy", "planar"):
        final_pos_err = math.hypot(ex, ey)
    else:
        final_pos_err = math.sqrt(ex * ex + ey * ey + ez * ez)

    if resolved_mode == "planar":
        final_ori_err = abs(_wrap_angle((target_yaw if target_yaw is not None else 0.0) - final_pose.rpy[2]))
    elif resolved_mode == "spatial" and target_rotation is not None:
        ewx, ewy, ewz = rotation_error(target_rotation, final_pose.rotation)
        final_ori_err = math.sqrt(ewx * ewx + ewy * ewy + ewz * ewz)
    else:
        final_ori_err = 0.0

    if final_pos_err <= pos_tol and final_ori_err <= ori_tol:
        converged = True

    final_jac = compute_jacobian(joints, q, eps=eps, mode=resolved_mode)
    final_w = manipulability(final_jac)
    final_scale = singularity_scale(final_w, w_threshold=w_threshold)

    return IKResult(
        joint_angles=tuple(q),
        converged=converged,
        iterations=iters_done,
        position_error=final_pos_err,
        orientation_error=final_ori_err,
        final_manipulability=final_w,
        singularity_velocity_scale=final_scale,
        max_joint_step=max_observed_step,
        clamped_joints=clamped_indices,
        pose=final_pose,
    )
