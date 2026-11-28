"""Stream 36 (robo-occlusion-recovery): Visual occlusion & depth-bias recovery supervisor.

Monitors camera visibility fraction, depth-bias residual against proprioceptive
expected height, and consecutive occluded/fault frames through a deterministic
four-state safety supervisor:

    VISUAL_SERVO -> HOLD_AND_VERIFY -> SAFE_RETRACT -> REACQUIRE -> VISUAL_SERVO

Safety invariant:
    Zero blind servoing motions under camera blackout (``visibility < min_visibility``),
    excessive depth bias (``|measured_depth_m - expected_height_m| > max_depth_bias_m``),
    or ``NaN``/non-finite perception readings. ``proposed_velocity`` is forwarded to
    ``velocity_cmd`` if and only if the current frame has zero faults AND the
    supervisor is in ``RecoveryMode.VISUAL_SERVO``.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from enum import Enum
from typing import Iterable, Sequence

SCHEMA_VERSION = "gpai.robo-occlusion-recovery.v1"

Vec3 = tuple[float, float, float]
ZERO_VELOCITY: Vec3 = (0.0, 0.0, 0.0)


class RecoveryMode(str, Enum):
    """Supervisor operating modes for visual occlusion and depth-bias recovery."""

    VISUAL_SERVO = "VISUAL_SERVO"
    HOLD_AND_VERIFY = "HOLD_AND_VERIFY"
    SAFE_RETRACT = "SAFE_RETRACT"
    REACQUIRE = "REACQUIRE"


@dataclass(frozen=True)
class PerceptionFrame:
    """Single perception + proprioception snapshot for the recovery supervisor.

    Attributes:
        step: Discrete control step index.
        visibility: Observed target/camera visibility fraction in ``[0.0, 1.0]``.
        measured_depth_m: Camera-measured depth/height in meters.
        expected_height_m: Proprioceptive expected height/depth in meters from kinematics.
        proposed_velocity: Proposed visual-servoing end-effector velocity ``(vx, vy, vz)``
            in m/s that would be executed if perception is healthy.
        timestamp_s: Optional monotonic timestamp in seconds.
    """

    step: int
    visibility: float
    measured_depth_m: float
    expected_height_m: float
    proposed_velocity: Vec3 = ZERO_VELOCITY
    timestamp_s: float = 0.0


@dataclass(frozen=True)
class RecoveryDecision:
    """Immutable supervisor decision emitted for a single ``PerceptionFrame``."""

    step: int
    mode: RecoveryMode
    previous_mode: RecoveryMode
    velocity_cmd: Vec3
    visibility: float
    depth_bias_m: float
    consecutive_fault_frames: int
    consecutive_valid_frames: int
    fault_reasons: tuple[str, ...]
    is_fault: bool
    visual_servo_active: bool

    def to_dict(self) -> dict[str, object]:
        """Serialize to a JSON-safe dictionary with deterministic keys."""
        return {
            "schema_version": SCHEMA_VERSION,
            "step": self.step,
            "mode": self.mode.value,
            "previous_mode": self.previous_mode.value,
            "velocity_cmd": [round(v, 9) for v in self.velocity_cmd],
            "visibility": (
                round(self.visibility, 9) if math.isfinite(self.visibility) else str(self.visibility)
            ),
            "depth_bias_m": (
                round(self.depth_bias_m, 9)
                if math.isfinite(self.depth_bias_m)
                else str(self.depth_bias_m)
            ),
            "consecutive_fault_frames": self.consecutive_fault_frames,
            "consecutive_valid_frames": self.consecutive_valid_frames,
            "fault_reasons": list(self.fault_reasons),
            "is_fault": self.is_fault,
            "visual_servo_active": self.visual_servo_active,
        }


def _is_valid_vec3(vec: Vec3) -> bool:
    return len(vec) == 3 and all(isinstance(v, (int, float)) and math.isfinite(v) for v in vec)


class OcclusionRecoverySupervisor:
    """Fail-closed state machine guarding visual servoing against occlusion and depth bias.

    State transitions:
        - ``VISUAL_SERVO``:
            - Valid frame -> stays ``VISUAL_SERVO``, forwards ``proposed_velocity``.
            - Fault frame -> transitions to ``HOLD_AND_VERIFY`` (or ``SAFE_RETRACT`` if
              ``retract_persistence_frames == 1``), immediately halting blind motion.
        - ``HOLD_AND_VERIFY``:
            - Fault frame -> increments ``consecutive_fault_frames``; if
              ``consecutive_fault_frames >= retract_persistence_frames``, escalates to
              ``SAFE_RETRACT``; otherwise holds ``(0.0, 0.0, 0.0)``.
            - Valid frame -> resets fault counter, increments ``consecutive_valid_frames``;
              transitions to ``VISUAL_SERVO`` if ``consecutive_valid_frames >= recovery_valid_frames``,
              otherwise transitions to ``REACQUIRE`` with ``(0.0, 0.0, 0.0)``.
        - ``SAFE_RETRACT``:
            - Fault frame -> stays in ``SAFE_RETRACT``; commands safe proprioceptive
              upward retract ``(0.0, 0.0, retract_speed_mps)`` for up to
              ``max_retract_frames``, then holds ``(0.0, 0.0, 0.0)`` at safe clearance.
            - Valid frame -> resets fault counter, increments ``consecutive_valid_frames``;
              transitions to ``VISUAL_SERVO`` if ``consecutive_valid_frames >= recovery_valid_frames``,
              otherwise transitions to ``REACQUIRE`` with ``(0.0, 0.0, 0.0)``.
        - ``REACQUIRE``:
            - Valid frame -> increments ``consecutive_valid_frames``; returns to
              ``VISUAL_SERVO`` once ``consecutive_valid_frames >= recovery_valid_frames``,
              otherwise holds ``(0.0, 0.0, 0.0)``.
            - Fault frame -> resets ``consecutive_valid_frames`` to 0 and returns to
              ``HOLD_AND_VERIFY`` (or ``SAFE_RETRACT`` if ``retract_persistence_frames == 1``)
              with zero blind motion.
    """

    def __init__(
        self,
        *,
        min_visibility: float = 0.6,
        max_depth_bias_m: float = 0.03,
        retract_persistence_frames: int = 3,
        recovery_valid_frames: int = 3,
        retract_speed_mps: float = 0.05,
        max_retract_frames: int = 10,
    ) -> None:
        if not math.isfinite(min_visibility) or not (0.0 < min_visibility <= 1.0):
            raise ValueError("min_visibility must be finite and in (0.0, 1.0]")
        if not math.isfinite(max_depth_bias_m) or max_depth_bias_m < 0.0:
            raise ValueError("max_depth_bias_m must be finite and >= 0.0")
        if retract_persistence_frames < 1:
            raise ValueError("retract_persistence_frames must be >= 1")
        if recovery_valid_frames < 1:
            raise ValueError("recovery_valid_frames must be >= 1")
        if not math.isfinite(retract_speed_mps) or retract_speed_mps <= 0.0:
            raise ValueError("retract_speed_mps must be finite and > 0.0")
        if max_retract_frames < 1:
            raise ValueError("max_retract_frames must be >= 1")

        self.min_visibility = float(min_visibility)
        self.max_depth_bias_m = float(max_depth_bias_m)
        self.retract_persistence_frames = int(retract_persistence_frames)
        self.recovery_valid_frames = int(recovery_valid_frames)
        self.retract_speed_mps = float(retract_speed_mps)
        self.max_retract_frames = int(max_retract_frames)

        self._mode: RecoveryMode = RecoveryMode.VISUAL_SERVO
        self._consecutive_fault_frames: int = 0
        self._consecutive_valid_frames: int = 0
        self._retract_frames_executed: int = 0
        self._history: list[RecoveryDecision] = []

    @property
    def mode(self) -> RecoveryMode:
        return self._mode

    @property
    def consecutive_fault_frames(self) -> int:
        return self._consecutive_fault_frames

    @property
    def consecutive_valid_frames(self) -> int:
        return self._consecutive_valid_frames

    @property
    def retract_frames_executed(self) -> int:
        return self._retract_frames_executed

    @property
    def total_frames(self) -> int:
        return len(self._history)

    @property
    def history(self) -> tuple[RecoveryDecision, ...]:
        return tuple(self._history)

    def reset(self) -> None:
        """Reset supervisor state back to nominal ``VISUAL_SERVO``."""
        self._mode = RecoveryMode.VISUAL_SERVO
        self._consecutive_fault_frames = 0
        self._consecutive_valid_frames = 0
        self._retract_frames_executed = 0
        self._history.clear()

    def _inspect_frame(self, frame: PerceptionFrame) -> tuple[float, tuple[str, ...]]:
        """Evaluate perception health and return ``(depth_bias_m, fault_reasons)``."""
        reasons: list[str] = []

        # 1. Visibility check (fail closed on NaN, inf, or out-of-range)
        if not math.isfinite(frame.visibility) or frame.visibility < 0.0 or frame.visibility > 1.0:
            reasons.append("visibility_invalid")
        elif frame.visibility == 0.0:
            reasons.append("camera_blackout")
            reasons.append("visibility_below_threshold")
        elif frame.visibility < self.min_visibility:
            reasons.append("visibility_below_threshold")

        # 2. Depth & proprioceptive height check (fail closed on NaN, inf, or negative)
        measured_valid = math.isfinite(frame.measured_depth_m) and frame.measured_depth_m >= 0.0
        expected_valid = math.isfinite(frame.expected_height_m) and frame.expected_height_m >= 0.0

        if not measured_valid:
            reasons.append("depth_nan_or_invalid")
        if not expected_valid:
            reasons.append("expected_height_invalid")

        if measured_valid and expected_valid:
            depth_bias_m = abs(frame.measured_depth_m - frame.expected_height_m)
            if depth_bias_m > self.max_depth_bias_m:
                reasons.append("depth_bias_exceeded")
        else:
            depth_bias_m = math.nan

        # 3. Proposed velocity sanity check
        if not _is_valid_vec3(frame.proposed_velocity):
            reasons.append("proposed_velocity_invalid")

        return depth_bias_m, tuple(reasons)

    def step(self, frame: PerceptionFrame) -> RecoveryDecision:
        """Process one ``PerceptionFrame`` and emit a governed ``RecoveryDecision``."""
        previous_mode = self._mode
        depth_bias_m, fault_reasons = self._inspect_frame(frame)
        is_fault = len(fault_reasons) > 0

        if is_fault:
            self._consecutive_valid_frames = 0
            self._consecutive_fault_frames += 1

            if self._mode == RecoveryMode.SAFE_RETRACT:
                next_mode = RecoveryMode.SAFE_RETRACT
            elif self._consecutive_fault_frames >= self.retract_persistence_frames:
                next_mode = RecoveryMode.SAFE_RETRACT
            else:
                next_mode = RecoveryMode.HOLD_AND_VERIFY

            if next_mode == RecoveryMode.SAFE_RETRACT:
                if self._retract_frames_executed < self.max_retract_frames:
                    velocity_cmd: Vec3 = (0.0, 0.0, self.retract_speed_mps)
                    self._retract_frames_executed += 1
                else:
                    velocity_cmd = ZERO_VELOCITY
            else:
                velocity_cmd = ZERO_VELOCITY
        else:
            self._consecutive_fault_frames = 0
            self._retract_frames_executed = 0

            if self._mode == RecoveryMode.VISUAL_SERVO:
                self._consecutive_valid_frames += 1
                next_mode = RecoveryMode.VISUAL_SERVO
                velocity_cmd = (
                    float(frame.proposed_velocity[0]),
                    float(frame.proposed_velocity[1]),
                    float(frame.proposed_velocity[2]),
                )
            else:
                self._consecutive_valid_frames += 1
                if self._consecutive_valid_frames >= self.recovery_valid_frames:
                    next_mode = RecoveryMode.VISUAL_SERVO
                    velocity_cmd = (
                        float(frame.proposed_velocity[0]),
                        float(frame.proposed_velocity[1]),
                        float(frame.proposed_velocity[2]),
                    )
                else:
                    next_mode = RecoveryMode.REACQUIRE
                    velocity_cmd = ZERO_VELOCITY

        self._mode = next_mode
        visual_servo_active = (not is_fault) and (next_mode == RecoveryMode.VISUAL_SERVO)

        decision = RecoveryDecision(
            step=frame.step,
            mode=next_mode,
            previous_mode=previous_mode,
            velocity_cmd=velocity_cmd,
            visibility=frame.visibility,
            depth_bias_m=depth_bias_m,
            consecutive_fault_frames=self._consecutive_fault_frames,
            consecutive_valid_frames=self._consecutive_valid_frames,
            fault_reasons=fault_reasons,
            is_fault=is_fault,
            visual_servo_active=visual_servo_active,
        )
        self._history.append(decision)
        return decision

    def run_sequence(self, frames: Iterable[PerceptionFrame]) -> list[RecoveryDecision]:
        """Evaluate a sequence of perception frames in order."""
        return [self.step(frame) for frame in frames]


def compute_recovery_digest(decisions: Sequence[RecoveryDecision]) -> str:
    """Compute a deterministic SHA-256 hex digest over a sequence of decisions."""
    payload = [d.to_dict() for d in decisions]
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()
