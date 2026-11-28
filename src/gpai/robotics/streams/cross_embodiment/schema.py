"""Stream 40 (robo-cross-embodiment): Embodiment-agnostic normalized state/action schema.

Maps physical joint and actuator ranges symmetrically into [-1.0, 1.0], runs
heterogeneous embodiments (1D rail cart, 2D conveyor, 6-DOF arm) through the
same deterministic fail-closed ``gpai.harness.action_gateway.ActionGateway``
contract, and denormalizes governed actions safely back to physical units.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Sequence

from gpai.contracts import ActionProposal, GatewayDecision
from gpai.harness.action_gateway import ActionGateway

SCHEMA_VERSION = "1.0.0"
NORMALIZED_LOW = -1.0
NORMALIZED_HIGH = 1.0


def _as_finite_float(value: float, *, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a real finite number, got {type(value).__name__}")
    out = float(value)
    if not math.isfinite(out):
        raise ValueError(f"{label} must be finite, got {value!r}")
    return out


def _to_normalized(value: float, lo: float, hi: float) -> float:
    if value == lo:
        return NORMALIZED_LOW
    if value == hi:
        return NORMALIZED_HIGH
    mid = 0.5 * (lo + hi)
    half_span = 0.5 * (hi - lo)
    norm = (value - mid) / half_span
    if norm < NORMALIZED_LOW:
        return NORMALIZED_LOW
    if norm > NORMALIZED_HIGH:
        return NORMALIZED_HIGH
    return norm


def _from_normalized(value: float, lo: float, hi: float) -> float:
    if value == NORMALIZED_LOW:
        return lo
    if value == NORMALIZED_HIGH:
        return hi
    mid = 0.5 * (lo + hi)
    half_span = 0.5 * (hi - lo)
    phys = mid + value * half_span
    if phys < lo:
        return lo
    if phys > hi:
        return hi
    return phys


@dataclass(frozen=True)
class EmbodimentSpec:
    """Physical state/action specification for a robotic embodiment."""

    embodiment_id: str
    state_names: tuple[str, ...]
    state_low: tuple[float, ...]
    state_high: tuple[float, ...]
    state_units: tuple[str, ...]
    action_names: tuple[str, ...]
    action_low: tuple[float, ...]
    action_high: tuple[float, ...]
    action_units: tuple[str, ...]
    fallback_physical_action: tuple[float, ...]
    description: str = ""

    def __post_init__(self) -> None:
        if not self.embodiment_id or not isinstance(self.embodiment_id, str):
            raise ValueError("embodiment_id must be a non-empty string")

        state_dim = len(self.state_names)
        if state_dim == 0 or not (
            state_dim == len(self.state_low) == len(self.state_high) == len(self.state_units)
        ):
            raise ValueError(
                "state_names, state_low, state_high, and state_units must be non-empty with equal length"
            )
        if len(set(self.state_names)) != state_dim or any(not n for n in self.state_names):
            raise ValueError("state_names must be non-empty and unique")

        action_dim = len(self.action_names)
        if action_dim == 0 or not (
            action_dim
            == len(self.action_low)
            == len(self.action_high)
            == len(self.action_units)
            == len(self.fallback_physical_action)
        ):
            raise ValueError(
                "action_names, action_low, action_high, action_units, and "
                "fallback_physical_action must be non-empty with equal length"
            )
        if len(set(self.action_names)) != action_dim or any(not n for n in self.action_names):
            raise ValueError("action_names must be non-empty and unique")

        clean_state_low = tuple(
            _as_finite_float(v, label=f"state_low[{i}]") for i, v in enumerate(self.state_low)
        )
        clean_state_high = tuple(
            _as_finite_float(v, label=f"state_high[{i}]") for i, v in enumerate(self.state_high)
        )
        for i, (lo, hi) in enumerate(zip(clean_state_low, clean_state_high)):
            if lo >= hi:
                raise ValueError(f"state_low[{i}] ({lo}) must be strictly less than state_high[{i}] ({hi})")

        clean_action_low = tuple(
            _as_finite_float(v, label=f"action_low[{i}]") for i, v in enumerate(self.action_low)
        )
        clean_action_high = tuple(
            _as_finite_float(v, label=f"action_high[{i}]") for i, v in enumerate(self.action_high)
        )
        clean_fallback = tuple(
            _as_finite_float(v, label=f"fallback_physical_action[{i}]")
            for i, v in enumerate(self.fallback_physical_action)
        )
        for i, (lo, hi, fb) in enumerate(zip(clean_action_low, clean_action_high, clean_fallback)):
            if lo >= hi:
                raise ValueError(
                    f"action_low[{i}] ({lo}) must be strictly less than action_high[{i}] ({hi})"
                )
            if fb < lo or fb > hi:
                raise ValueError(
                    f"fallback_physical_action[{i}] ({fb}) must lie within [{lo}, {hi}]"
                )

        object.__setattr__(self, "state_low", clean_state_low)
        object.__setattr__(self, "state_high", clean_state_high)
        object.__setattr__(self, "action_low", clean_action_low)
        object.__setattr__(self, "action_high", clean_action_high)
        object.__setattr__(self, "fallback_physical_action", clean_fallback)

    @property
    def state_dim(self) -> int:
        return len(self.state_low)

    @property
    def action_dim(self) -> int:
        return len(self.action_low)


@dataclass(frozen=True)
class NormalizedState:
    """Embodiment-agnostic state vector normalized symmetrically into [-1.0, 1.0]."""

    embodiment_id: str
    observation_id: str
    timestamp_ms: float
    values: tuple[float, ...]
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.embodiment_id:
            raise ValueError("embodiment_id must be non-empty")
        if not self.observation_id:
            raise ValueError("observation_id must be non-empty")
        ts = _as_finite_float(self.timestamp_ms, label="timestamp_ms")
        if not self.values:
            raise ValueError("values must be non-empty")
        clean_values: list[float] = []
        for i, raw in enumerate(self.values):
            val = _as_finite_float(raw, label=f"state.values[{i}]")
            if val < NORMALIZED_LOW or val > NORMALIZED_HIGH:
                raise ValueError(
                    f"normalized state value[{i}] ({val}) outside [{NORMALIZED_LOW}, {NORMALIZED_HIGH}]"
                )
            clean_values.append(val)
        object.__setattr__(self, "timestamp_ms", ts)
        object.__setattr__(self, "values", tuple(clean_values))


@dataclass(frozen=True)
class NormalizedAction:
    """Embodiment-agnostic action vector normalized symmetrically into [-1.0, 1.0]."""

    embodiment_id: str
    values: tuple[float, ...]
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.embodiment_id:
            raise ValueError("embodiment_id must be non-empty")
        if not self.values:
            raise ValueError("values must be non-empty")
        clean_values: list[float] = []
        for i, raw in enumerate(self.values):
            val = _as_finite_float(raw, label=f"action.values[{i}]")
            if val < NORMALIZED_LOW or val > NORMALIZED_HIGH:
                raise ValueError(
                    f"normalized action value[{i}] ({val}) outside [{NORMALIZED_LOW}, {NORMALIZED_HIGH}]"
                )
            clean_values.append(val)
        object.__setattr__(self, "values", tuple(clean_values))


@dataclass(frozen=True)
class GovernedActionResult:
    """Outcome of running a normalized proposal through ActionGateway and denormalizing."""

    embodiment_id: str
    decision: GatewayDecision
    normalized_action: tuple[float, ...]
    physical_action: tuple[float, ...]
    accepted: bool
    used_fallback: bool


class EmbodimentAdapter:
    """Fail-closed adapter between physical units and normalized [-1.0, 1.0] space."""

    def __init__(self, spec: EmbodimentSpec) -> None:
        if not isinstance(spec, EmbodimentSpec):
            raise TypeError(f"spec must be an EmbodimentSpec, got {type(spec).__name__}")
        self._spec = spec
        self._normalized_fallback = tuple(
            _to_normalized(fb, lo, hi)
            for fb, lo, hi in zip(spec.fallback_physical_action, spec.action_low, spec.action_high)
        )

    @property
    def spec(self) -> EmbodimentSpec:
        return self._spec

    @property
    def normalized_fallback_action(self) -> tuple[float, ...]:
        return self._normalized_fallback

    def normalize_state(
        self,
        physical_state: Sequence[float],
        *,
        observation_id: str,
        timestamp_ms: float,
    ) -> NormalizedState:
        """Map a physical state vector symmetrically into [-1.0, 1.0] (fail-closed)."""
        if len(physical_state) != self._spec.state_dim:
            raise ValueError(
                f"state dimension mismatch for {self._spec.embodiment_id}: "
                f"expected {self._spec.state_dim}, got {len(physical_state)}"
            )
        normalized: list[float] = []
        for i, (raw, lo, hi) in enumerate(
            zip(physical_state, self._spec.state_low, self._spec.state_high)
        ):
            val = _as_finite_float(raw, label=f"physical_state[{i}]")
            if val < lo or val > hi:
                raise ValueError(
                    f"physical_state[{i}] ({val}) outside physical range [{lo}, {hi}] "
                    f"for {self._spec.embodiment_id}"
                )
            normalized.append(_to_normalized(val, lo, hi))
        return NormalizedState(
            embodiment_id=self._spec.embodiment_id,
            observation_id=observation_id,
            timestamp_ms=timestamp_ms,
            values=tuple(normalized),
        )

    def denormalize_state(self, normalized_state: NormalizedState) -> tuple[float, ...]:
        """Map a normalized state vector in [-1.0, 1.0] back to physical units."""
        if not isinstance(normalized_state, NormalizedState):
            raise TypeError(
                f"normalized_state must be NormalizedState, got {type(normalized_state).__name__}"
            )
        if normalized_state.embodiment_id != self._spec.embodiment_id:
            raise ValueError(
                f"embodiment mismatch: adapter is for {self._spec.embodiment_id}, "
                f"got {normalized_state.embodiment_id}"
            )
        if len(normalized_state.values) != self._spec.state_dim:
            raise ValueError(
                f"state dimension mismatch for {self._spec.embodiment_id}: "
                f"expected {self._spec.state_dim}, got {len(normalized_state.values)}"
            )
        return tuple(
            _from_normalized(val, lo, hi)
            for val, lo, hi in zip(
                normalized_state.values, self._spec.state_low, self._spec.state_high
            )
        )

    def normalize_action(self, physical_action: Sequence[float]) -> NormalizedAction:
        """Map a physical action vector symmetrically into [-1.0, 1.0] (fail-closed)."""
        if len(physical_action) != self._spec.action_dim:
            raise ValueError(
                f"action dimension mismatch for {self._spec.embodiment_id}: "
                f"expected {self._spec.action_dim}, got {len(physical_action)}"
            )
        normalized: list[float] = []
        for i, (raw, lo, hi) in enumerate(
            zip(physical_action, self._spec.action_low, self._spec.action_high)
        ):
            val = _as_finite_float(raw, label=f"physical_action[{i}]")
            if val < lo or val > hi:
                raise ValueError(
                    f"physical_action[{i}] ({val}) outside physical range [{lo}, {hi}] "
                    f"for {self._spec.embodiment_id}"
                )
            normalized.append(_to_normalized(val, lo, hi))
        return NormalizedAction(
            embodiment_id=self._spec.embodiment_id,
            values=tuple(normalized),
        )

    def denormalize_action(
        self, normalized_action: NormalizedAction | Sequence[float]
    ) -> tuple[float, ...]:
        """Map a normalized action in [-1.0, 1.0] back to physical actuator units (fail-closed)."""
        if isinstance(normalized_action, NormalizedAction):
            if normalized_action.embodiment_id != self._spec.embodiment_id:
                raise ValueError(
                    f"embodiment mismatch: adapter is for {self._spec.embodiment_id}, "
                    f"got {normalized_action.embodiment_id}"
                )
            values: Sequence[float] = normalized_action.values
        else:
            values = normalized_action

        if len(values) != self._spec.action_dim:
            raise ValueError(
                f"action dimension mismatch for {self._spec.embodiment_id}: "
                f"expected {self._spec.action_dim}, got {len(values)}"
            )

        physical: list[float] = []
        for i, (raw, lo, hi) in enumerate(
            zip(values, self._spec.action_low, self._spec.action_high)
        ):
            val = _as_finite_float(raw, label=f"normalized_action[{i}]")
            if val < NORMALIZED_LOW or val > NORMALIZED_HIGH:
                raise ValueError(
                    f"normalized_action[{i}] ({val}) outside [{NORMALIZED_LOW}, {NORMALIZED_HIGH}] "
                    f"for {self._spec.embodiment_id}"
                )
            physical.append(_from_normalized(val, lo, hi))
        return tuple(physical)

    def build_gateway(
        self,
        *,
        freshness_limit_ms: float,
        allowed_modes: Sequence[str] = ("autonomous", "supervised"),
        max_normalized_step_delta: float | Sequence[float] | None = None,
    ) -> ActionGateway:
        """Create a canonical normalized [-1.0, 1.0] ActionGateway for this embodiment."""
        step_delta: tuple[float, ...] | None
        if max_normalized_step_delta is None:
            step_delta = None
        elif isinstance(max_normalized_step_delta, (int, float)) and not isinstance(
            max_normalized_step_delta, bool
        ):
            delta = _as_finite_float(max_normalized_step_delta, label="max_normalized_step_delta")
            step_delta = (delta,) * self._spec.action_dim
        else:
            if len(max_normalized_step_delta) != self._spec.action_dim:
                raise ValueError(
                    f"max_normalized_step_delta dimension mismatch for {self._spec.embodiment_id}: "
                    f"expected {self._spec.action_dim}, got {len(max_normalized_step_delta)}"
                )
            step_delta = tuple(
                _as_finite_float(v, label=f"max_normalized_step_delta[{i}]")
                for i, v in enumerate(max_normalized_step_delta)
            )

        return ActionGateway(
            asset_id=self._spec.embodiment_id,
            action_low=(NORMALIZED_LOW,) * self._spec.action_dim,
            action_high=(NORMALIZED_HIGH,) * self._spec.action_dim,
            freshness_limit_ms=freshness_limit_ms,
            fallback_action=self._normalized_fallback,
            allowed_modes=allowed_modes,
            max_step_delta=step_delta,
        )

    def build_proposal(
        self,
        *,
        proposal_id: str,
        policy_version: str,
        normalized_action: NormalizedAction | Sequence[float],
        state: NormalizedState,
        deadline_ms: float,
        mode: str = "autonomous",
        strict_bounds: bool = True,
    ) -> ActionProposal:
        """Wrap a normalized action and state into an ActionProposal for ActionGateway."""
        if not isinstance(state, NormalizedState):
            raise TypeError(f"state must be NormalizedState, got {type(state).__name__}")
        if state.embodiment_id != self._spec.embodiment_id:
            raise ValueError(
                f"state embodiment mismatch: adapter is for {self._spec.embodiment_id}, "
                f"got {state.embodiment_id}"
            )
        if len(state.values) != self._spec.state_dim:
            raise ValueError(
                f"state dimension mismatch for {self._spec.embodiment_id}: "
                f"expected {self._spec.state_dim}, got {len(state.values)}"
            )

        if isinstance(normalized_action, NormalizedAction):
            if normalized_action.embodiment_id != self._spec.embodiment_id:
                raise ValueError(
                    f"action embodiment mismatch: adapter is for {self._spec.embodiment_id}, "
                    f"got {normalized_action.embodiment_id}"
                )
            raw_values: Sequence[float] = normalized_action.values
        else:
            raw_values = normalized_action

        if len(raw_values) != self._spec.action_dim:
            raise ValueError(
                f"action dimension mismatch for {self._spec.embodiment_id}: "
                f"expected {self._spec.action_dim}, got {len(raw_values)}"
            )

        action_tuple: list[float] = []
        for i, raw in enumerate(raw_values):
            if isinstance(raw, bool) or not isinstance(raw, (int, float)):
                raise ValueError(
                    f"normalized_action[{i}] must be a real number, got {type(raw).__name__}"
                )
            val = float(raw)
            if strict_bounds:
                if not math.isfinite(val):
                    raise ValueError(f"normalized_action[{i}] must be finite, got {raw!r}")
                if val < NORMALIZED_LOW or val > NORMALIZED_HIGH:
                    raise ValueError(
                        f"normalized_action[{i}] ({val}) outside [{NORMALIZED_LOW}, {NORMALIZED_HIGH}]"
                    )
            action_tuple.append(val)

        return ActionProposal(
            proposal_id=proposal_id,
            policy_version=policy_version,
            asset_id=self._spec.embodiment_id,
            action=tuple(action_tuple),
            observation_id=state.observation_id,
            observation_time_ms=state.timestamp_ms,
            deadline_ms=float(deadline_ms),
            mode=mode,
            metadata={"schema_version": SCHEMA_VERSION, "embodiment_id": self._spec.embodiment_id},
        )

    def evaluate_through_gateway(
        self,
        gateway: ActionGateway,
        proposal: ActionProposal,
        *,
        now_ms: float,
    ) -> GovernedActionResult:
        """Evaluate a normalized ActionProposal via ActionGateway and denormalize safely."""
        if not isinstance(gateway, ActionGateway):
            raise TypeError(f"gateway must be ActionGateway, got {type(gateway).__name__}")
        if gateway.asset_id != self._spec.embodiment_id:
            raise ValueError(
                f"gateway asset_id mismatch: expected {self._spec.embodiment_id}, "
                f"got {gateway.asset_id}"
            )
        expected_low = (NORMALIZED_LOW,) * self._spec.action_dim
        expected_high = (NORMALIZED_HIGH,) * self._spec.action_dim
        if gateway.action_low != expected_low or gateway.action_high != expected_high:
            raise ValueError(
                f"gateway bounds mismatch for {self._spec.embodiment_id}: "
                f"expected normalized [-1.0, 1.0]^{self._spec.action_dim}"
            )

        decision = gateway.evaluate(proposal, now_ms=now_ms)
        if decision.status == "rejected":
            return GovernedActionResult(
                embodiment_id=self._spec.embodiment_id,
                decision=decision,
                normalized_action=(),
                physical_action=(),
                accepted=False,
                used_fallback=False,
            )

        physical = self.denormalize_action(decision.action)
        return GovernedActionResult(
            embodiment_id=self._spec.embodiment_id,
            decision=decision,
            normalized_action=decision.action,
            physical_action=physical,
            accepted=decision.status == "accepted",
            used_fallback=decision.status == "fallback",
        )


CART_1D_SPEC = EmbodimentSpec(
    embodiment_id="cart_1d",
    state_names=("position_m", "velocity_mps"),
    state_low=(-2.0, -3.0),
    state_high=(2.0, 3.0),
    state_units=("m", "m/s"),
    action_names=("force_n",),
    action_low=(-10.0,),
    action_high=(10.0,),
    action_units=("N",),
    fallback_physical_action=(0.0,),
    description="1D rail cart with position/velocity state and bounded longitudinal force.",
)

CONVEYOR_2D_SPEC = EmbodimentSpec(
    embodiment_id="conveyor_2d",
    state_names=("x_m", "y_m", "vx_mps", "vy_mps"),
    state_low=(0.0, -0.5, -1.5, -1.5),
    state_high=(4.0, 0.5, 1.5, 1.5),
    state_units=("m", "m", "m/s", "m/s"),
    action_names=("belt_velocity_mps", "diverter_angle_rad"),
    action_low=(0.0, -math.pi / 4.0),
    action_high=(2.0, math.pi / 4.0),
    action_units=("m/s", "rad"),
    fallback_physical_action=(0.0, 0.0),
    description="2D planar conveyor with belt speed and diverter angle actuation.",
)

ARM_6DOF_SPEC = EmbodimentSpec(
    embodiment_id="arm_6dof",
    state_names=(
        "q1_rad",
        "q2_rad",
        "q3_rad",
        "q4_rad",
        "q5_rad",
        "q6_rad",
        "dq1_radps",
        "dq2_radps",
        "dq3_radps",
        "dq4_radps",
        "dq5_radps",
        "dq6_radps",
    ),
    state_low=(
        -math.pi,
        -2.0 * math.pi / 3.0,
        -5.0 * math.pi / 6.0,
        -math.pi,
        -2.0 * math.pi / 3.0,
        -math.pi,
        -2.0,
        -2.0,
        -2.5,
        -3.0,
        -3.0,
        -3.5,
    ),
    state_high=(
        math.pi,
        2.0 * math.pi / 3.0,
        5.0 * math.pi / 6.0,
        math.pi,
        2.0 * math.pi / 3.0,
        math.pi,
        2.0,
        2.0,
        2.5,
        3.0,
        3.0,
        3.5,
    ),
    state_units=(
        "rad",
        "rad",
        "rad",
        "rad",
        "rad",
        "rad",
        "rad/s",
        "rad/s",
        "rad/s",
        "rad/s",
        "rad/s",
        "rad/s",
    ),
    action_names=(
        "tau1_nm",
        "tau2_nm",
        "tau3_nm",
        "tau4_nm",
        "tau5_nm",
        "tau6_nm",
    ),
    action_low=(-80.0, -80.0, -50.0, -25.0, -25.0, -15.0),
    action_high=(80.0, 80.0, 50.0, 25.0, 25.0, 15.0),
    action_units=("Nm", "Nm", "Nm", "Nm", "Nm", "Nm"),
    fallback_physical_action=(0.0, 0.0, 0.0, 0.0, 0.0, 0.0),
    description="6-DOF manipulator with joint position/velocity state and torque actuation.",
)
