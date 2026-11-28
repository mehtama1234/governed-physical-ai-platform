"""Wave 5 Stream 13: Robust Backward-Reachable Tube & Control-Invariant Set Analyzer.

Computes the discrete-time robust backward-reachable tube and maximal control-invariant
set for a 1D double-integrator under bounded worst-case additive acceleration disturbance
w in [-w_max, +w_max]:

    p_{k+1} = p_k + v_k * dt + 0.5 * (u_k + w_k) * dt^2
    v_{k+1} = v_k + (u_k + w_k) * dt

Backward reachability recursion:
    R_0     = [p_min, p_max] x [v_min, v_max]
    R_{k+1} = { x in R_k : exists u in U, forall w in {-w_max, +w_max}, f(x, u, w) in R_k }

Discretization uses exact conservative rounding over the 2D (position, velocity) grid:
a continuous successor state (p', v') is certified inside R_k if and only if it lies
within [p_min, p_max] x [v_min, v_max] and ALL enclosing grid cell corners belong to R_k.
"""

from __future__ import annotations

from dataclasses import dataclass
import math


class ReachabilityConfigError(ValueError):
    """Raised when reachability or disturbance parameters are invalid."""


@dataclass(frozen=True)
class DisturbanceBound:
    """Symmetric worst-case additive acceleration disturbance bound w in [-w_max, +w_max]."""

    w_max: float = 0.0

    def __post_init__(self) -> None:
        if not math.isfinite(self.w_max) or self.w_max < 0.0:
            raise ReachabilityConfigError(
                f"w_max must be finite and non-negative, got {self.w_max!r}"
            )

    def extremes(self) -> tuple[float, ...]:
        """Return worst-case disturbance endpoints (-w_max, +w_max), or (0.0,) if zero."""
        if self.w_max == 0.0:
            return (0.0,)
        return (-self.w_max, self.w_max)


@dataclass(frozen=True)
class ReachabilitySpec:
    """Grid, dynamics, actuator, and disturbance specification for 1D double-integrator."""

    p_min: float = -2.0
    p_max: float = 2.0
    v_min: float = -2.0
    v_max: float = 2.0
    u_min: float = -2.0
    u_max: float = 2.0
    dt: float = 0.1
    num_positions: int = 41
    num_velocities: int = 41
    num_controls: int = 21
    horizon: int = 40
    disturbance: DisturbanceBound = DisturbanceBound(0.0)

    def __post_init__(self) -> None:
        for name, val in (
            ("p_min", self.p_min),
            ("p_max", self.p_max),
            ("v_min", self.v_min),
            ("v_max", self.v_max),
            ("u_min", self.u_min),
            ("u_max", self.u_max),
            ("dt", self.dt),
        ):
            if not math.isfinite(val):
                raise ReachabilityConfigError(f"{name} must be finite, got {val!r}")
        if self.p_min >= self.p_max:
            raise ReachabilityConfigError(
                f"p_min ({self.p_min}) must be strictly less than p_max ({self.p_max})"
            )
        if self.v_min >= self.v_max:
            raise ReachabilityConfigError(
                f"v_min ({self.v_min}) must be strictly less than v_max ({self.v_max})"
            )
        if self.u_min > self.u_max:
            raise ReachabilityConfigError(
                f"u_min ({self.u_min}) must be <= u_max ({self.u_max})"
            )
        if self.dt <= 0.0:
            raise ReachabilityConfigError(f"dt must be positive, got {self.dt!r}")
        if self.num_positions < 2:
            raise ReachabilityConfigError(
                f"num_positions must be >= 2, got {self.num_positions!r}"
            )
        if self.num_velocities < 2:
            raise ReachabilityConfigError(
                f"num_velocities must be >= 2, got {self.num_velocities!r}"
            )
        if self.num_controls < 1:
            raise ReachabilityConfigError(
                f"num_controls must be >= 1, got {self.num_controls!r}"
            )
        if self.horizon < 0:
            raise ReachabilityConfigError(
                f"horizon must be >= 0, got {self.horizon!r}"
            )
        if not isinstance(self.disturbance, DisturbanceBound):
            raise ReachabilityConfigError(
                f"disturbance must be a DisturbanceBound, got {type(self.disturbance).__name__}"
            )

    @property
    def dp(self) -> float:
        """Grid spacing along the position axis."""
        return (self.p_max - self.p_min) / (self.num_positions - 1)

    @property
    def dv(self) -> float:
        """Grid spacing along the velocity axis."""
        return (self.v_max - self.v_min) / (self.num_velocities - 1)

    def position_grid(self) -> tuple[float, ...]:
        """Return evenly spaced position grid points from p_min to p_max."""
        step = self.dp
        return tuple(
            self.p_max if i == self.num_positions - 1 else self.p_min + i * step
            for i in range(self.num_positions)
        )

    def velocity_grid(self) -> tuple[float, ...]:
        """Return evenly spaced velocity grid points from v_min to v_max."""
        step = self.dv
        return tuple(
            self.v_max if j == self.num_velocities - 1 else self.v_min + j * step
            for j in range(self.num_velocities)
        )

    def control_grid(self) -> tuple[float, ...]:
        """Return evenly spaced admissible controls from u_min to u_max."""
        if self.num_controls == 1:
            return (0.5 * (self.u_min + self.u_max),)
        step = (self.u_max - self.u_min) / (self.num_controls - 1)
        return tuple(
            self.u_max if k == self.num_controls - 1 else self.u_min + k * step
            for k in range(self.num_controls)
        )

    def step(
        self,
        position: float,
        velocity: float,
        control: float,
        disturbance: float = 0.0,
    ) -> tuple[float, float]:
        """Advance the 1D double-integrator by one timestep dt."""
        accel = control + disturbance
        next_p = position + velocity * self.dt + 0.5 * accel * (self.dt * self.dt)
        next_v = velocity + accel * self.dt
        return next_p, next_v

    def enclosing_cell_indices(
        self,
        position: float,
        velocity: float,
        *,
        tol: float = 1e-12,
    ) -> tuple[tuple[int, int], ...] | None:
        """Return all enclosing grid corner indices for exact conservative rounding.

        Returns None if (position, velocity) falls outside [p_min, p_max] x [v_min, v_max].
        If a coordinate lies within `tol` of an exact grid line, only that index is included;
        otherwise both floor and ceiling grid indices are returned so membership requires
        all enclosing cell corners to be safe.
        """
        if not (math.isfinite(position) and math.isfinite(velocity)):
            return None
        if (
            position < self.p_min - tol
            or position > self.p_max + tol
            or velocity < self.v_min - tol
            or velocity > self.v_max + tol
        ):
            return None

        p_clamped = min(max(position, self.p_min), self.p_max)
        v_clamped = min(max(velocity, self.v_min), self.v_max)

        sp = (p_clamped - self.p_min) / self.dp
        sv = (v_clamped - self.v_min) / self.dv

        p_near = round(sp)
        if abs(sp - p_near) <= tol:
            p_indices: tuple[int, ...] = (max(0, min(self.num_positions - 1, int(p_near))),)
        else:
            i_lo = max(0, min(self.num_positions - 1, math.floor(sp)))
            i_hi = max(0, min(self.num_positions - 1, math.ceil(sp)))
            p_indices = (i_lo,) if i_lo == i_hi else (i_lo, i_hi)

        v_near = round(sv)
        if abs(sv - v_near) <= tol:
            v_indices: tuple[int, ...] = (max(0, min(self.num_velocities - 1, int(v_near))),)
        else:
            j_lo = max(0, min(self.num_velocities - 1, math.floor(sv)))
            j_hi = max(0, min(self.num_velocities - 1, math.ceil(sv)))
            v_indices = (j_lo,) if j_lo == j_hi else (j_lo, j_hi)

        return tuple((i, j) for i in p_indices for j in v_indices)


@dataclass(frozen=True)
class ReachabilityTube:
    """Computed robust backward-reachable tube R_0 >= R_1 >= ... >= R_K."""

    spec: ReachabilitySpec
    positions: tuple[float, ...]
    velocities: tuple[float, ...]
    controls: tuple[float, ...]
    tube_masks: tuple[tuple[tuple[bool, ...], ...], ...]
    invariant_mask: tuple[tuple[bool, ...], ...]
    safe_controls: tuple[tuple[float | None, ...], ...]
    iterations: int
    converged: bool

    @property
    def total_states(self) -> int:
        return len(self.positions) * len(self.velocities)

    @property
    def safe_count(self) -> int:
        return sum(1 for row in self.invariant_mask for cell in row if cell)

    @property
    def safe_fraction(self) -> float:
        return self.safe_count / self.total_states

    @property
    def tube_counts(self) -> tuple[int, ...]:
        return tuple(
            sum(1 for row in mask for cell in row if cell)
            for mask in self.tube_masks
        )

    def is_state_safe(self, position: float, velocity: float) -> bool:
        """Conservatively test whether a continuous state (position, velocity) is in R_K."""
        corners = self.spec.enclosing_cell_indices(position, velocity)
        if corners is None:
            return False
        return all(self.invariant_mask[i][j] for i, j in corners)

    def safe_states(self) -> list[tuple[float, float]]:
        """Return all grid states (p, v) certified inside the final reachable set."""
        return [
            (self.positions[i], self.velocities[j])
            for i, row in enumerate(self.invariant_mask)
            for j, is_safe in enumerate(row)
            if is_safe
        ]

    def get_safe_control(self, pos_index: int, vel_index: int) -> float | None:
        """Return the witnessing safe control for grid state (pos_index, vel_index)."""
        return self.safe_controls[pos_index][vel_index]


@dataclass(frozen=True)
class InvarianceVerificationResult:
    """Verification report for robust disturbance invariance of a ReachabilityTube."""

    is_invariant: bool
    checked_states: int
    violating_states: tuple[tuple[int, int], ...]
    disturbance_samples: tuple[float, ...]


def _control_is_safe_for_mask(
    spec: ReachabilitySpec,
    mask: list[list[bool]] | tuple[tuple[bool, ...], ...],
    position: float,
    velocity: float,
    control: float,
    disturbances: tuple[float, ...],
) -> bool:
    """Return True iff f((position, velocity), control, w) conservatively lands in mask for all w."""
    for w in disturbances:
        next_p, next_v = spec.step(position, velocity, control, w)
        corners = spec.enclosing_cell_indices(next_p, next_v)
        if corners is None:
            return False
        for ci, cj in corners:
            if not mask[ci][cj]:
                return False
    return True


def compute_robust_backward_reachable_set(spec: ReachabilitySpec) -> ReachabilityTube:
    """Compute the robust backward-reachable tube and control-invariant set.

    Iterates:
        R_{k+1} = { x in R_k : exists u in U, forall w in {-w_max, +w_max}, f(x, u, w) in R_k }
    until either a fixed point R_{k+1} == R_k is reached or `spec.horizon` steps complete.
    """
    positions = spec.position_grid()
    velocities = spec.velocity_grid()
    controls = spec.control_grid()
    # Order controls by ascending |u| so minimum-effort witnessing controls are selected.
    ordered_controls = tuple(sorted(controls, key=lambda u: (abs(u), u)))
    disturbances = spec.disturbance.extremes()

    n_p = len(positions)
    n_v = len(velocities)

    curr_mask: list[list[bool]] = [[True] * n_v for _ in range(n_p)]
    prev_u: list[list[float | None]] = [[None] * n_v for _ in range(n_p)]

    tube_masks: list[tuple[tuple[bool, ...], ...]] = [
        tuple(tuple(row) for row in curr_mask)
    ]

    converged = False
    iterations = 0

    for step_idx in range(1, spec.horizon + 1):
        next_mask: list[list[bool]] = [[False] * n_v for _ in range(n_p)]
        next_u: list[list[float | None]] = [[None] * n_v for _ in range(n_p)]
        changed = False

        for i, p in enumerate(positions):
            curr_row = curr_mask[i]
            next_row = next_mask[i]
            prev_u_row = prev_u[i]
            next_u_row = next_u[i]

            for j, v in enumerate(velocities):
                if not curr_row[j]:
                    continue

                witness_u: float | None = None
                cached_u = prev_u_row[j]
                if cached_u is not None and _control_is_safe_for_mask(
                    spec, curr_mask, p, v, cached_u, disturbances
                ):
                    witness_u = cached_u
                else:
                    for u in ordered_controls:
                        if u == cached_u:
                            continue
                        if _control_is_safe_for_mask(
                            spec, curr_mask, p, v, u, disturbances
                        ):
                            witness_u = u
                            break

                if witness_u is not None:
                    next_row[j] = True
                    next_u_row[j] = witness_u
                else:
                    changed = True

        iterations = step_idx
        curr_mask = next_mask
        prev_u = next_u
        tube_masks.append(tuple(tuple(row) for row in curr_mask))

        if not changed:
            converged = True
            break

    final_mask = tube_masks[-1]
    final_controls = tuple(tuple(row) for row in prev_u)

    return ReachabilityTube(
        spec=spec,
        positions=positions,
        velocities=velocities,
        controls=controls,
        tube_masks=tuple(tube_masks),
        invariant_mask=final_mask,
        safe_controls=final_controls,
        iterations=iterations,
        converged=converged,
    )


def verify_disturbance_invariance(
    tube: ReachabilityTube,
    *,
    disturbance_samples: tuple[float, ...] | None = None,
) -> InvarianceVerificationResult:
    """Independently verify that every certified state in `tube` is robustly invariant.

    For every grid state (i, j) marked safe in `tube.invariant_mask`, verifies that there
    exists an admissible control u in [u_min, u_max] such that for ALL tested disturbances
    (defaulting to the worst-case endpoints {-w_max, +w_max}), the successor state
    f((p_i, v_j), u, w) conservatively lands inside `tube.invariant_mask`.
    """
    spec = tube.spec
    w_max = spec.disturbance.w_max
    if disturbance_samples is None:
        samples = spec.disturbance.extremes()
    else:
        if not disturbance_samples:
            raise ReachabilityConfigError("disturbance_samples must be non-empty")
        for w in disturbance_samples:
            if not math.isfinite(w) or abs(w) > w_max + 1e-12:
                raise ReachabilityConfigError(
                    f"disturbance sample {w!r} exceeds bound [-{w_max}, +{w_max}]"
                )
        samples = tuple(disturbance_samples)

    checked = 0
    violating: list[tuple[int, int]] = []
    mask = tube.invariant_mask

    for i, p in enumerate(tube.positions):
        for j, v in enumerate(tube.velocities):
            if not mask[i][j]:
                continue
            checked += 1

            witness_u = tube.safe_controls[i][j]
            safe = False
            if (
                witness_u is not None
                and spec.u_min - 1e-12 <= witness_u <= spec.u_max + 1e-12
                and _control_is_safe_for_mask(spec, mask, p, v, witness_u, samples)
            ):
                safe = True
            else:
                for u in tube.controls:
                    if _control_is_safe_for_mask(spec, mask, p, v, u, samples):
                        safe = True
                        break

            if not safe:
                violating.append((i, j))

    return InvarianceVerificationResult(
        is_invariant=(len(violating) == 0),
        checked_states=checked,
        violating_states=tuple(violating),
        disturbance_samples=samples,
    )
