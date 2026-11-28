"""Wave 4 Stream 12: Control Barrier Function (CBF) QP safety filter.

Implements a minimum-deviation Control Barrier Function Quadratic Program
(CBF-QP) safety filter for 2D mobile/arm velocity control:

    x_dot = f(x) + u,   x = (px, py),   u = (vx, vy)

For each smooth safety barrier h_i(x) >= 0 (circular obstacles and workspace
box boundaries), forward invariance of the safe set {x : h_i(x) >= 0} is
enforced via the Nagumo / CBF linear half-space condition:

    L_f h_i(x) + L_g h_i(x) . u + alpha_i * h_i(x) >= 0

The filter solves the strictly convex minimum-deviation QP:

    min_u   0.5 * ||u - u_nom||^2
    s.t.    L_g h_i(x) . u >= -L_f h_i(x) - alpha_i * h_i(x)   for all i
            vx_min <= vx <= vx_max
            vy_min <= vy <= vy_max

using an exact 2D active-set projection solver in pure Python 3.12 stdlib, with
a minimum-slack Chebyshev fallback whenever hard constraints become mutually
infeasible inside the actuator velocity box.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Callable, Sequence

Vec2 = tuple[float, float]


class CBFConfigError(ValueError):
    """Raised when CBF filter configuration or runtime inputs are invalid."""


def _validate_finite_vec2(vec: Vec2, label: str) -> Vec2:
    if len(vec) != 2:
        raise CBFConfigError(f"{label} must be a 2-tuple, got length {len(vec)}")
    x, y = float(vec[0]), float(vec[1])
    if not (math.isfinite(x) and math.isfinite(y)):
        raise CBFConfigError(f"{label} must contain finite numbers, got {vec!r}")
    return (x, y)


def _dot(a: Vec2, b: Vec2) -> float:
    return a[0] * b[0] + a[1] * b[1]


def _norm(a: Vec2) -> float:
    return math.hypot(a[0], a[1])


@dataclass(frozen=True)
class CircularObstacle:
    """Circular keep-out obstacle with barrier h(x) = ||x - center||^2 - radius^2."""

    center: Vec2
    radius: float
    name: str = "obstacle"
    alpha: float | None = None

    def __post_init__(self) -> None:
        _validate_finite_vec2(self.center, "obstacle.center")
        if not math.isfinite(self.radius) or self.radius <= 0.0:
            raise CBFConfigError(f"obstacle.radius must be finite and > 0, got {self.radius!r}")
        if self.alpha is not None and (not math.isfinite(self.alpha) or self.alpha <= 0.0):
            raise CBFConfigError(f"obstacle.alpha must be finite and > 0, got {self.alpha!r}")

    def h(self, state: Vec2) -> float:
        dx = state[0] - self.center[0]
        dy = state[1] - self.center[1]
        return dx * dx + dy * dy - self.radius * self.radius

    def grad_h(self, state: Vec2) -> Vec2:
        return (2.0 * (state[0] - self.center[0]), 2.0 * (state[1] - self.center[1]))


@dataclass(frozen=True)
class WorkspaceBounds:
    """Axis-aligned 2D workspace safety box [x_min, x_max] x [y_min, y_max]."""

    x_min: float = -5.0
    x_max: float = 5.0
    y_min: float = -5.0
    y_max: float = 5.0
    alpha: float | None = None

    def __post_init__(self) -> None:
        vals = (self.x_min, self.x_max, self.y_min, self.y_max)
        if not all(math.isfinite(v) for v in vals):
            raise CBFConfigError(f"workspace bounds must be finite, got {vals!r}")
        if self.x_min >= self.x_max:
            raise CBFConfigError(f"x_min ({self.x_min}) must be < x_max ({self.x_max})")
        if self.y_min >= self.y_max:
            raise CBFConfigError(f"y_min ({self.y_min}) must be < y_max ({self.y_max})")
        if self.alpha is not None and (not math.isfinite(self.alpha) or self.alpha <= 0.0):
            raise CBFConfigError(f"workspace.alpha must be finite and > 0, got {self.alpha!r}")


@dataclass(frozen=True)
class VelocityBounds:
    """Actuator velocity saturation box [vx_min, vx_max] x [vy_min, vy_max]."""

    vx_min: float = -2.0
    vx_max: float = 2.0
    vy_min: float = -2.0
    vy_max: float = 2.0

    def __post_init__(self) -> None:
        vals = (self.vx_min, self.vx_max, self.vy_min, self.vy_max)
        if not all(math.isfinite(v) for v in vals):
            raise CBFConfigError(f"velocity bounds must be finite, got {vals!r}")
        if self.vx_min > self.vx_max:
            raise CBFConfigError(f"vx_min ({self.vx_min}) must be <= vx_max ({self.vx_max})")
        if self.vy_min > self.vy_max:
            raise CBFConfigError(f"vy_min ({self.vy_min}) must be <= vy_max ({self.vy_max})")

    def clamp(self, u: Vec2) -> Vec2:
        return (
            max(self.vx_min, min(self.vx_max, u[0])),
            max(self.vy_min, min(self.vy_max, u[1])),
        )

    def contains(self, u: Vec2, tol: float = 1e-9) -> bool:
        return (
            self.vx_min - tol <= u[0] <= self.vx_max + tol
            and self.vy_min - tol <= u[1] <= self.vy_max + tol
        )


@dataclass(frozen=True)
class CBFConstraint:
    """Linearized CBF half-space constraint: L_f h + L_g h . u + alpha * h >= 0."""

    name: str
    h_value: float
    lf_h: float
    lg_h: Vec2
    alpha: float

    def __post_init__(self) -> None:
        _validate_finite_vec2(self.lg_h, "constraint.lg_h")
        if not math.isfinite(self.h_value):
            raise CBFConfigError(f"constraint.h_value must be finite, got {self.h_value!r}")
        if not math.isfinite(self.lf_h):
            raise CBFConfigError(f"constraint.lf_h must be finite, got {self.lf_h!r}")
        if not math.isfinite(self.alpha) or self.alpha <= 0.0:
            raise CBFConfigError(f"constraint.alpha must be finite and > 0, got {self.alpha!r}")

    @property
    def rhs(self) -> float:
        """Right-hand side b such that the constraint is lg_h . u >= b."""
        return -(self.lf_h + self.alpha * self.h_value)

    def margin(self, u: Vec2) -> float:
        """Return L_f h + L_g h . u + alpha * h(x); >= 0 means satisfied."""
        return self.lf_h + _dot(self.lg_h, u) + self.alpha * self.h_value

    def is_satisfied(self, u: Vec2, tol: float = 1e-9) -> bool:
        return self.margin(u) >= -tol


@dataclass(frozen=True)
class CBFFilterResult:
    """Output of a single CBF-QP safety filter evaluation."""

    u_nom: Vec2
    u_safe: Vec2
    intervened: bool
    deviation: float
    feasible: bool
    slack: float
    min_barrier_value: float
    active_constraints: tuple[str, ...]
    constraints: tuple[CBFConstraint, ...]


@dataclass(frozen=True)
class _NormalizedHalfSpace:
    """Unit-normal half-space constraint: normal . u >= rhs."""

    name: str
    normal: Vec2
    rhs: float
    is_box: bool = False


def _normalize_halfspaces(
    constraints: Sequence[CBFConstraint],
    velocity_bounds: VelocityBounds | None,
    tol: float,
) -> tuple[list[_NormalizedHalfSpace], bool]:
    """Convert CBF constraints and optional velocity box into unit-normal half-spaces.

    Returns (halfspaces, has_degenerate_infeasibility).
    """
    halfspaces: list[_NormalizedHalfSpace] = []
    degenerate_infeasible = False

    for c in constraints:
        norm_a = _norm(c.lg_h)
        if norm_a <= 1e-12:
            if c.rhs > tol:
                degenerate_infeasible = True
            continue
        halfspaces.append(
            _NormalizedHalfSpace(
                name=c.name,
                normal=(c.lg_h[0] / norm_a, c.lg_h[1] / norm_a),
                rhs=c.rhs / norm_a,
                is_box=False,
            )
        )

    if velocity_bounds is not None:
        halfspaces.extend(
            (
                _NormalizedHalfSpace("vel_vx_min", (1.0, 0.0), velocity_bounds.vx_min, True),
                _NormalizedHalfSpace("vel_vx_max", (-1.0, 0.0), -velocity_bounds.vx_max, True),
                _NormalizedHalfSpace("vel_vy_min", (0.0, 1.0), velocity_bounds.vy_min, True),
                _NormalizedHalfSpace("vel_vy_max", (0.0, -1.0), -velocity_bounds.vy_max, True),
            )
        )

    return halfspaces, degenerate_infeasible


def _is_feasible(u: Vec2, halfspaces: Sequence[_NormalizedHalfSpace], tol: float) -> bool:
    ux, uy = u
    for hs in halfspaces:
        if hs.normal[0] * ux + hs.normal[1] * uy < hs.rhs - tol:
            return False
    return True


def _solve_exact_2d_active_set(
    u_nom: Vec2,
    halfspaces: Sequence[_NormalizedHalfSpace],
    tol: float = 1e-9,
) -> Vec2 | None:
    """Solve min 0.5 ||u - u_nom||^2 s.t. a_i . u >= b_i exactly in R^2.

    By 2D KKT optimality for a strictly convex quadratic over a convex polygon,
    the unique global minimizer must have 0, 1, or 2 linearly independent
    active constraints:
      - 0 active: u_nom itself
      - 1 active: orthogonal projection of u_nom onto line a_i . u = b_i
      - 2 active: intersection vertex of two non-parallel lines (i, j)

    Returns None iff the intersection of all half-spaces is empty.
    """
    if _is_feasible(u_nom, halfspaces, tol):
        return u_nom

    best_u: Vec2 | None = None
    best_dist_sq = float("inf")

    ux, uy = u_nom
    n = len(halfspaces)

    # 1-active candidates: orthogonal projection onto each half-space boundary
    for hs in halfspaces:
        nx, ny = hs.normal
        # Since ||normal|| == 1: proj = u_nom + (rhs - normal . u_nom) * normal
        step = hs.rhs - (nx * ux + ny * uy)
        cand = (ux + step * nx, uy + step * ny)
        if _is_feasible(cand, halfspaces, tol):
            dx = cand[0] - ux
            dy = cand[1] - uy
            dist_sq = dx * dx + dy * dy
            if dist_sq < best_dist_sq:
                best_dist_sq = dist_sq
                best_u = cand

    # 2-active candidates: intersection vertices of every non-parallel pair
    for i in range(n):
        a1x, a1y = halfspaces[i].normal
        b1 = halfspaces[i].rhs
        for j in range(i + 1, n):
            a2x, a2y = halfspaces[j].normal
            det = a1x * a2y - a1y * a2x
            if abs(det) <= 1e-12:
                continue
            b2 = halfspaces[j].rhs
            vx = (b1 * a2y - a1y * b2) / det
            vy = (a1x * b2 - b1 * a2x) / det
            if not (math.isfinite(vx) and math.isfinite(vy)):
                continue
            cand = (vx, vy)
            if _is_feasible(cand, halfspaces, tol):
                dx = vx - ux
                dy = vy - uy
                dist_sq = dx * dx + dy * dy
                if dist_sq < best_dist_sq:
                    best_dist_sq = dist_sq
                    best_u = cand

    return best_u


def solve_2d_box_halfspace_qp(
    u_nom: Vec2,
    constraints: Sequence[CBFConstraint],
    velocity_bounds: VelocityBounds | None = None,
    tol: float = 1e-9,
) -> tuple[Vec2, bool, float]:
    """Solve min 0.5 ||u - u_nom||^2 s.t. CBF half-spaces + velocity box.

    Returns (u_safe, feasible, slack). When hard constraints are mutually
    infeasible inside the velocity box, solves the minimum-slack relaxation
    where velocity bounds remain strictly enforced and CBF constraints are
    relaxed uniformly in normalized distance by the minimal slack >= 0.
    """
    halfspaces, degenerate_infeasible = _normalize_halfspaces(constraints, velocity_bounds, tol)

    if not degenerate_infeasible:
        exact_u = _solve_exact_2d_active_set(u_nom, halfspaces, tol=tol)
        if exact_u is not None:
            if velocity_bounds is not None:
                exact_u = velocity_bounds.clamp(exact_u)
            return exact_u, True, 0.0

    # Hard CBF constraints are infeasible inside the velocity box.
    # Find the minimal uniform normalized slack delta >= 0 on non-box CBF
    # half-spaces so velocity bounds remain strictly respected without NaN.
    anchor = velocity_bounds.clamp(u_nom) if velocity_bounds is not None else u_nom
    cbf_hs = [hs for hs in halfspaces if not hs.is_box]
    box_hs = [hs for hs in halfspaces if hs.is_box]

    if not cbf_hs:
        return anchor, not degenerate_infeasible, 0.0

    # Upper bound on slack: worst violation at the clamped nominal control
    max_viol = max(
        0.0,
        max(hs.rhs - _dot(hs.normal, anchor) for hs in cbf_hs),
    )
    if max_viol <= tol:
        return anchor, False, max_viol

    lo = 0.0
    hi = max_viol
    best_relaxed = anchor
    for _ in range(40):
        mid = 0.5 * (lo + hi)
        relaxed = [
            _NormalizedHalfSpace(hs.name, hs.normal, hs.rhs - mid, False) for hs in cbf_hs
        ] + box_hs
        cand = _solve_exact_2d_active_set(u_nom, relaxed, tol=tol)
        if cand is not None:
            hi = mid
            best_relaxed = cand
        else:
            lo = mid

    if velocity_bounds is not None:
        best_relaxed = velocity_bounds.clamp(best_relaxed)
    return best_relaxed, False, hi


class CBFQPFilter:
    """Control Barrier Function QP safety filter for 2D velocity control."""

    def __init__(
        self,
        *,
        obstacles: Sequence[CircularObstacle] = (),
        workspace_bounds: WorkspaceBounds | None = None,
        velocity_bounds: VelocityBounds | None = None,
        alpha: float = 2.0,
        drift_fn: Callable[[Vec2], Vec2] | None = None,
        intervention_tol: float = 1e-9,
        constraint_tol: float = 1e-9,
    ) -> None:
        if not math.isfinite(alpha) or alpha <= 0.0:
            raise CBFConfigError(f"alpha must be finite and > 0, got {alpha!r}")
        if not math.isfinite(intervention_tol) or intervention_tol < 0.0:
            raise CBFConfigError(f"intervention_tol must be finite and >= 0, got {intervention_tol!r}")
        if not math.isfinite(constraint_tol) or constraint_tol < 0.0:
            raise CBFConfigError(f"constraint_tol must be finite and >= 0, got {constraint_tol!r}")

        self.obstacles: tuple[CircularObstacle, ...] = tuple(obstacles)
        self.workspace_bounds = workspace_bounds
        self.velocity_bounds = velocity_bounds
        self.alpha = float(alpha)
        self.drift_fn = drift_fn
        self.intervention_tol = float(intervention_tol)
        self.constraint_tol = float(constraint_tol)

    def _drift(self, state: Vec2) -> Vec2:
        if self.drift_fn is None:
            return (0.0, 0.0)
        return _validate_finite_vec2(self.drift_fn(state), "drift_fn(state)")

    def evaluate_constraints(
        self,
        state: Vec2,
        extra_constraints: Sequence[CBFConstraint] = (),
    ) -> tuple[CBFConstraint, ...]:
        """Evaluate all obstacle, workspace boundary, and extra CBF constraints at state."""
        px, py = _validate_finite_vec2(state, "state")
        fx, fy = self._drift((px, py))
        constraints: list[CBFConstraint] = []

        for idx, obs in enumerate(self.obstacles):
            h_val = obs.h((px, py))
            gx, gy = obs.grad_h((px, py))
            lf_h = gx * fx + gy * fy
            alpha_i = obs.alpha if obs.alpha is not None else self.alpha
            name = obs.name if obs.name != "obstacle" else f"obstacle_{idx}"
            constraints.append(
                CBFConstraint(
                    name=name,
                    h_value=h_val,
                    lf_h=lf_h,
                    lg_h=(gx, gy),
                    alpha=alpha_i,
                )
            )

        if self.workspace_bounds is not None:
            wb = self.workspace_bounds
            alpha_w = wb.alpha if wb.alpha is not None else self.alpha
            wall_specs = (
                ("wall_x_min", px - wb.x_min, (1.0, 0.0)),
                ("wall_x_max", wb.x_max - px, (-1.0, 0.0)),
                ("wall_y_min", py - wb.y_min, (0.0, 1.0)),
                ("wall_y_max", wb.y_max - py, (0.0, -1.0)),
            )
            for name, h_val, grad in wall_specs:
                lf_h = grad[0] * fx + grad[1] * fy
                constraints.append(
                    CBFConstraint(
                        name=name,
                        h_value=h_val,
                        lf_h=lf_h,
                        lg_h=grad,
                        alpha=alpha_w,
                    )
                )

        constraints.extend(extra_constraints)
        return tuple(constraints)

    def min_barrier(
        self,
        state: Vec2,
        extra_constraints: Sequence[CBFConstraint] = (),
    ) -> float:
        """Return minimum h_i(state) across all configured barrier functions."""
        constraints = self.evaluate_constraints(state, extra_constraints=extra_constraints)
        if not constraints:
            return float("inf")
        return min(c.h_value for c in constraints)

    def is_safe_state(
        self,
        state: Vec2,
        tol: float | None = None,
        extra_constraints: Sequence[CBFConstraint] = (),
    ) -> bool:
        """Return True iff state satisfies h_i(state) >= -tol for all barriers."""
        eps = self.constraint_tol if tol is None else tol
        return self.min_barrier(state, extra_constraints=extra_constraints) >= -eps

    def filter(
        self,
        state: Vec2,
        u_nom: Vec2,
        extra_constraints: Sequence[CBFConstraint] = (),
    ) -> CBFFilterResult:
        """Project nominal velocity u_nom onto the CBF-safe control set at state."""
        x = _validate_finite_vec2(state, "state")
        u0 = _validate_finite_vec2(u_nom, "u_nom")
        constraints = self.evaluate_constraints(x, extra_constraints=extra_constraints)
        min_h = min((c.h_value for c in constraints), default=float("inf"))

        # Fast path: if nominal control satisfies all CBF + velocity box constraints,
        # pass it through completely untouched.
        box_ok = self.velocity_bounds is None or self.velocity_bounds.contains(u0, tol=self.constraint_tol)
        cbf_ok = all(c.is_satisfied(u0, tol=self.constraint_tol) for c in constraints)
        if box_ok and cbf_ok:
            return CBFFilterResult(
                u_nom=u0,
                u_safe=u0,
                intervened=False,
                deviation=0.0,
                feasible=True,
                slack=0.0,
                min_barrier_value=min_h,
                active_constraints=(),
                constraints=constraints,
            )

        u_safe, feasible, slack = solve_2d_box_halfspace_qp(
            u_nom=u0,
            constraints=constraints,
            velocity_bounds=self.velocity_bounds,
            tol=self.constraint_tol,
        )

        deviation = math.hypot(u_safe[0] - u0[0], u_safe[1] - u0[1])
        intervened = deviation > self.intervention_tol

        active: list[str] = []
        active_tol = max(1e-6, 10.0 * self.constraint_tol)
        for c in constraints:
            norm_a = _norm(c.lg_h)
            scaled_margin = c.margin(u_safe) / norm_a if norm_a > 1e-12 else c.margin(u_safe)
            if scaled_margin <= active_tol:
                active.append(c.name)

        if self.velocity_bounds is not None:
            vb = self.velocity_bounds
            if u_safe[0] <= vb.vx_min + active_tol:
                active.append("vel_vx_min")
            if u_safe[0] >= vb.vx_max - active_tol:
                active.append("vel_vx_max")
            if u_safe[1] <= vb.vy_min + active_tol:
                active.append("vel_vy_min")
            if u_safe[1] >= vb.vy_max - active_tol:
                active.append("vel_vy_max")

        return CBFFilterResult(
            u_nom=u0,
            u_safe=u_safe,
            intervened=intervened,
            deviation=deviation,
            feasible=feasible,
            slack=slack,
            min_barrier_value=min_h,
            active_constraints=tuple(active),
            constraints=constraints,
        )

    def step(
        self,
        state: Vec2,
        u_nom: Vec2,
        dt: float,
        extra_constraints: Sequence[CBFConstraint] = (),
    ) -> tuple[Vec2, CBFFilterResult]:
        """Filter u_nom and advance 2D state via explicit Euler x_{k+1} = x_k + dt*(f(x_k) + u_safe)."""
        if not math.isfinite(dt) or dt <= 0.0:
            raise CBFConfigError(f"dt must be finite and > 0, got {dt!r}")
        x = _validate_finite_vec2(state, "state")
        result = self.filter(x, u_nom, extra_constraints=extra_constraints)
        fx, fy = self._drift(x)
        next_state = (
            x[0] + dt * (fx + result.u_safe[0]),
            x[1] + dt * (fy + result.u_safe[1]),
        )
        return next_state, result
