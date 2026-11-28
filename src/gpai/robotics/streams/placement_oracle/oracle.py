"""Independent physical placement oracle decoupled from policy reward.

Stream 35 (robo-placement-oracle): pure Python 3.12 stdlib implementation.

Verifies 5 physical placement criteria over a discrete object/gripper trajectory:
  1. ``lifted``: object reached ``z >= min_lift_z`` at some point prior to release.
  2. ``xy_aligned``: final XY distance to target ``<= xy_tolerance_m``.
  3. ``support_height_ok``: final object Z within ``[support_z - z_tol, support_z + z_tol]``.
  4. ``release_clearance_ok``: gripper opened and retreated ``>= min_release_clearance_m``.
  5. ``settled``: object remained stationary (``|v| <= max_settle_speed``) inside target
     tolerances for ``>= min_settled_steps`` (default 20) consecutive final steps.

Emits a deterministic SHA-256 digest covering the spec, trajectory, and verdict.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from typing import Any, Sequence

Vec3 = tuple[float, float, float]

SCHEMA_VERSION = "gpai.placement_oracle.v1"
_FLOAT_EPS = 1e-12

CRITERION_NAMES: tuple[str, ...] = (
    "lifted",
    "xy_aligned",
    "support_height_ok",
    "release_clearance_ok",
    "settled",
)


def _clean_float(value: float) -> float:
    """Validate finiteness and canonicalize -0.0 to 0.0 for deterministic hashing."""
    val = float(value)
    if not math.isfinite(val):
        raise ValueError(f"Expected finite float, got {value!r}")
    return 0.0 if val == 0.0 else val


def _clean_vec3(v: Sequence[float], label: str) -> Vec3:
    if len(v) != 3:
        raise ValueError(f"{label} must have length 3, got {len(v)}")
    return (_clean_float(v[0]), _clean_float(v[1]), _clean_float(v[2]))


def _norm3(v: Vec3) -> float:
    return math.sqrt(v[0] * v[0] + v[1] * v[1] + v[2] * v[2])


def _dist3(a: Vec3, b: Vec3) -> float:
    dx = a[0] - b[0]
    dy = a[1] - b[1]
    dz = a[2] - b[2]
    return math.sqrt(dx * dx + dy * dy + dz * dz)


def _xy_dist(pos: Vec3, target_xy: tuple[float, float]) -> float:
    return math.hypot(pos[0] - target_xy[0], pos[1] - target_xy[1])


@dataclass(frozen=True)
class PlacementSpec:
    """Physical acceptance specification for a pick-and-place task.

    Completely independent of any learned or shaped policy reward function.
    """

    target_xy: tuple[float, float]
    support_z: float
    min_lift_z: float
    xy_tolerance_m: float = 0.03
    z_tolerance_m: float = 0.015
    min_release_clearance_m: float = 0.05
    max_settle_speed: float = 0.01
    min_settled_steps: int = 20

    def __post_init__(self) -> None:
        if len(self.target_xy) != 2:
            raise ValueError(f"target_xy must have length 2, got {len(self.target_xy)}")
        tx = _clean_float(self.target_xy[0])
        ty = _clean_float(self.target_xy[1])
        object.__setattr__(self, "target_xy", (tx, ty))
        object.__setattr__(self, "support_z", _clean_float(self.support_z))
        object.__setattr__(self, "min_lift_z", _clean_float(self.min_lift_z))
        object.__setattr__(self, "xy_tolerance_m", _clean_float(self.xy_tolerance_m))
        object.__setattr__(self, "z_tolerance_m", _clean_float(self.z_tolerance_m))
        object.__setattr__(
            self, "min_release_clearance_m", _clean_float(self.min_release_clearance_m)
        )
        object.__setattr__(self, "max_settle_speed", _clean_float(self.max_settle_speed))

        if self.xy_tolerance_m < 0.0:
            raise ValueError("xy_tolerance_m must be >= 0")
        if self.z_tolerance_m < 0.0:
            raise ValueError("z_tolerance_m must be >= 0")
        if self.min_release_clearance_m < 0.0:
            raise ValueError("min_release_clearance_m must be >= 0")
        if self.max_settle_speed < 0.0:
            raise ValueError("max_settle_speed must be >= 0")
        if not isinstance(self.min_settled_steps, int) or isinstance(
            self.min_settled_steps, bool
        ):
            raise ValueError("min_settled_steps must be an int")
        if self.min_settled_steps < 1:
            raise ValueError("min_settled_steps must be >= 1")

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_xy": [self.target_xy[0], self.target_xy[1]],
            "support_z": self.support_z,
            "min_lift_z": self.min_lift_z,
            "xy_tolerance_m": self.xy_tolerance_m,
            "z_tolerance_m": self.z_tolerance_m,
            "min_release_clearance_m": self.min_release_clearance_m,
            "max_settle_speed": self.max_settle_speed,
            "min_settled_steps": self.min_settled_steps,
        }


@dataclass(frozen=True)
class PlacementFrame:
    """Single physical state observation frame in a placement trajectory."""

    step: int
    object_pos: Vec3
    object_vel: Vec3
    gripper_pos: Vec3
    gripper_open: bool
    dt: float = 0.05

    def __post_init__(self) -> None:
        if not isinstance(self.step, int) or isinstance(self.step, bool) or self.step < 0:
            raise ValueError(f"step must be a non-negative int, got {self.step!r}")
        object.__setattr__(self, "object_pos", _clean_vec3(self.object_pos, "object_pos"))
        object.__setattr__(self, "object_vel", _clean_vec3(self.object_vel, "object_vel"))
        object.__setattr__(self, "gripper_pos", _clean_vec3(self.gripper_pos, "gripper_pos"))
        object.__setattr__(self, "gripper_open", bool(self.gripper_open))
        dt_val = _clean_float(self.dt)
        if dt_val <= 0.0:
            raise ValueError(f"dt must be > 0, got {dt_val}")
        object.__setattr__(self, "dt", dt_val)

    def to_dict(self) -> dict[str, Any]:
        return {
            "step": self.step,
            "object_pos": [self.object_pos[0], self.object_pos[1], self.object_pos[2]],
            "object_vel": [self.object_vel[0], self.object_vel[1], self.object_vel[2]],
            "gripper_pos": [self.gripper_pos[0], self.gripper_pos[1], self.gripper_pos[2]],
            "gripper_open": self.gripper_open,
            "dt": self.dt,
        }


@dataclass(frozen=True)
class PlacementVerdict:
    """Independent physical verdict and audit digest for a placement trajectory."""

    passed: bool
    lifted: bool
    xy_aligned: bool
    support_height_ok: bool
    release_clearance_ok: bool
    settled: bool
    failure_reasons: tuple[str, ...]
    max_pre_release_z: float | None
    final_xy_error_m: float | None
    final_z_error_m: float | None
    final_gripper_clearance_m: float | None
    final_gripper_open: bool
    consecutive_settled_steps: int
    frame_count: int
    sha256_digest: str

    def criteria_map(self) -> dict[str, bool]:
        """Return a mapping of all 5 criterion names to their pass/fail booleans."""
        return {
            "lifted": self.lifted,
            "xy_aligned": self.xy_aligned,
            "support_height_ok": self.support_height_ok,
            "release_clearance_ok": self.release_clearance_ok,
            "settled": self.settled,
        }

    def to_dict(self, *, include_digest: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "passed": self.passed,
            "lifted": self.lifted,
            "xy_aligned": self.xy_aligned,
            "support_height_ok": self.support_height_ok,
            "release_clearance_ok": self.release_clearance_ok,
            "settled": self.settled,
            "failure_reasons": list(self.failure_reasons),
            "max_pre_release_z": self.max_pre_release_z,
            "final_xy_error_m": self.final_xy_error_m,
            "final_z_error_m": self.final_z_error_m,
            "final_gripper_clearance_m": self.final_gripper_clearance_m,
            "final_gripper_open": self.final_gripper_open,
            "consecutive_settled_steps": self.consecutive_settled_steps,
            "frame_count": self.frame_count,
        }
        if include_digest:
            payload["sha256_digest"] = self.sha256_digest
        return payload


def _find_final_release_index(frames: Sequence[PlacementFrame]) -> int | None:
    """Return the index of the final closed->open gripper transition, or None."""
    release_idx: int | None = None
    for idx in range(1, len(frames)):
        if (not frames[idx - 1].gripper_open) and frames[idx].gripper_open:
            release_idx = idx
    return release_idx


def _is_frame_settled(frame: PlacementFrame, spec: PlacementSpec) -> bool:
    """Check whether a single frame is stationary and within XY and Z target tolerances."""
    speed = _norm3(frame.object_vel)
    if speed > spec.max_settle_speed + _FLOAT_EPS:
        return False
    if _xy_dist(frame.object_pos, spec.target_xy) > spec.xy_tolerance_m + _FLOAT_EPS:
        return False
    if abs(frame.object_pos[2] - spec.support_z) > spec.z_tolerance_m + _FLOAT_EPS:
        return False
    return True


def _compute_digest_from_verdict_dict(
    spec: PlacementSpec,
    frames: Sequence[PlacementFrame],
    verdict_body: dict[str, Any],
) -> str:
    canonical_payload = {
        "schema_version": SCHEMA_VERSION,
        "spec": spec.to_dict(),
        "trajectory": [frame.to_dict() for frame in frames],
        "verdict": verdict_body,
    }
    encoded = json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def compute_placement_digest(
    spec: PlacementSpec,
    frames: Sequence[PlacementFrame],
    verdict: PlacementVerdict,
) -> str:
    """Recompute the deterministic SHA-256 digest for a spec, trajectory, and verdict."""
    return _compute_digest_from_verdict_dict(
        spec,
        frames,
        verdict.to_dict(include_digest=False),
    )


def evaluate_placement(
    frames: Sequence[PlacementFrame],
    spec: PlacementSpec,
) -> PlacementVerdict:
    """Evaluate a trajectory against all 5 physical placement criteria.

    Args:
        frames: Ordered sequence of physical state frames.
        spec: Target physical placement specification.

    Returns:
        PlacementVerdict with per-criterion booleans, exact failure reasons,
        diagnostic measurements, and a deterministic SHA-256 audit digest.
    """
    frame_list = tuple(frames)
    frame_count = len(frame_list)

    if frame_count == 0:
        failure_reasons = ("empty_trajectory",) + CRITERION_NAMES
        verdict_body: dict[str, Any] = {
            "passed": False,
            "lifted": False,
            "xy_aligned": False,
            "support_height_ok": False,
            "release_clearance_ok": False,
            "settled": False,
            "failure_reasons": list(failure_reasons),
            "max_pre_release_z": None,
            "final_xy_error_m": None,
            "final_z_error_m": None,
            "final_gripper_clearance_m": None,
            "final_gripper_open": False,
            "consecutive_settled_steps": 0,
            "frame_count": 0,
        }
        digest = _compute_digest_from_verdict_dict(spec, frame_list, verdict_body)
        return PlacementVerdict(
            passed=False,
            lifted=False,
            xy_aligned=False,
            support_height_ok=False,
            release_clearance_ok=False,
            settled=False,
            failure_reasons=failure_reasons,
            max_pre_release_z=None,
            final_xy_error_m=None,
            final_z_error_m=None,
            final_gripper_clearance_m=None,
            final_gripper_open=False,
            consecutive_settled_steps=0,
            frame_count=0,
            sha256_digest=digest,
        )

    # Validate monotonically non-decreasing step indices
    for idx in range(1, frame_count):
        if frame_list[idx].step < frame_list[idx - 1].step:
            raise ValueError(
                f"Frame steps must be non-decreasing: step {frame_list[idx].step} "
                f"follows {frame_list[idx - 1].step} at index {idx}"
            )

    last = frame_list[-1]

    # 1. lifted: object reached z >= min_lift_z at some point prior to release.
    release_idx = _find_final_release_index(frame_list)
    if release_idx is not None:
        pre_release_frames = frame_list[:release_idx]
    elif not last.gripper_open:
        # Gripper never released; all observed frames are prior to release.
        pre_release_frames = frame_list
    else:
        # Gripper was open throughout with no grasp-release cycle.
        pre_release_frames = ()

    if pre_release_frames:
        max_pre_release_z: float | None = _clean_float(
            max(f.object_pos[2] for f in pre_release_frames)
        )
        lifted = max_pre_release_z >= spec.min_lift_z - _FLOAT_EPS
    else:
        max_pre_release_z = None
        lifted = False

    # 2. xy_aligned: final XY distance to target <= xy_tolerance_m.
    final_xy_error_m = _clean_float(_xy_dist(last.object_pos, spec.target_xy))
    xy_aligned = final_xy_error_m <= spec.xy_tolerance_m + _FLOAT_EPS

    # 3. support_height_ok: object rests within [support_z - z_tol, support_z + z_tol].
    final_z_error_m = _clean_float(abs(last.object_pos[2] - spec.support_z))
    support_height_ok = final_z_error_m <= spec.z_tolerance_m + _FLOAT_EPS

    # 4. release_clearance_ok: gripper opened & retreated >= min_release_clearance_m.
    final_gripper_clearance_m = _clean_float(_dist3(last.gripper_pos, last.object_pos))
    final_gripper_open = last.gripper_open
    release_clearance_ok = final_gripper_open and (
        final_gripper_clearance_m >= spec.min_release_clearance_m - _FLOAT_EPS
    )

    # 5. settled: object remained stationary (|v| <= max_settle_speed) inside target
    # tolerances for >= min_settled_steps consecutive final steps.
    consecutive_settled_steps = 0
    for frame in reversed(frame_list):
        if _is_frame_settled(frame, spec):
            consecutive_settled_steps += 1
        else:
            break
    settled = consecutive_settled_steps >= spec.min_settled_steps

    criteria_results = (
        ("lifted", lifted),
        ("xy_aligned", xy_aligned),
        ("support_height_ok", support_height_ok),
        ("release_clearance_ok", release_clearance_ok),
        ("settled", settled),
    )
    failure_reasons = tuple(name for name, ok in criteria_results if not ok)
    passed = len(failure_reasons) == 0

    verdict_body = {
        "passed": passed,
        "lifted": lifted,
        "xy_aligned": xy_aligned,
        "support_height_ok": support_height_ok,
        "release_clearance_ok": release_clearance_ok,
        "settled": settled,
        "failure_reasons": list(failure_reasons),
        "max_pre_release_z": max_pre_release_z,
        "final_xy_error_m": final_xy_error_m,
        "final_z_error_m": final_z_error_m,
        "final_gripper_clearance_m": final_gripper_clearance_m,
        "final_gripper_open": final_gripper_open,
        "consecutive_settled_steps": consecutive_settled_steps,
        "frame_count": frame_count,
    }
    digest = _compute_digest_from_verdict_dict(spec, frame_list, verdict_body)

    return PlacementVerdict(
        passed=passed,
        lifted=lifted,
        xy_aligned=xy_aligned,
        support_height_ok=support_height_ok,
        release_clearance_ok=release_clearance_ok,
        settled=settled,
        failure_reasons=failure_reasons,
        max_pre_release_z=max_pre_release_z,
        final_xy_error_m=final_xy_error_m,
        final_z_error_m=final_z_error_m,
        final_gripper_clearance_m=final_gripper_clearance_m,
        final_gripper_open=final_gripper_open,
        consecutive_settled_steps=consecutive_settled_steps,
        frame_count=frame_count,
        sha256_digest=digest,
    )
