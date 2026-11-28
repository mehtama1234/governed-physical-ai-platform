"""Wave 2 Stream 11: Receding-Horizon Linear/Quadratic MPC with Recursive Feasibility.

Implements a pure-Python finite-horizon constrained LQ-MPC controller for the
1D damped double-integrator:
    x_{k+1} = x_k + v_k * dt + 0.5 * u_k * dt^2
    v_{k+1} = (1 - damping * dt) * v_k + u_k * dt

Key guarantees:
- Box input constraints: u_min <= u_k <= u_max
- Box state constraints: x_min <= x_k <= x_max, |v_k| <= v_max
- Terminal quadratic cost P_f solved via the Discrete Algebraic Riccati Equation
  (`gpai.control.streams.riccati_lqr.solve_dare`) or explicit terminal weight
- Terminal stopping-distance control-invariant set X_f
- Constrained QP solved via hybrid projected gradient + exact feasible coordinate
  descent, warm-started from the shifted previous optimal sequence
  (u_{1..H-1} + terminal LQR action) to guarantee recursive feasibility.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Sequence

from gpai.control.streams.riccati_lqr import (
    Matrix,
    RiccatiSolverError,
    double_integrator_matrices,
    solve_dare,
)
from gpai.control.surrogate import PhysicsSurrogate


class MPCError(ValueError):
    """Base exception for receding-horizon MPC errors."""


class MPCConfigError(MPCError):
    """Raised when MPC horizon, constraints, dynamics, or weights are invalid."""


class MPCInfeasibleError(MPCError):
    """Raised when no feasible control sequence exists for the given state."""


def _validate_2x2_psd(mat: Matrix, name: str) -> None:
    if len(mat) != 2 or any(len(row) != 2 for row in mat):
        raise MPCConfigError(f"Matrix {name} must be 2x2")
    for r in range(2):
        for c in range(2):
            if not math.isfinite(float(mat[r][c])):
                raise MPCConfigError(f"Matrix {name}[{r}][{c}] must be finite")
    if abs(float(mat[0][1]) - float(mat[1][0])) > 1e-9:
        raise MPCConfigError(f"Matrix {name} must be symmetric")
    a = float(mat[0][0])
    b = 0.5 * (float(mat[0][1]) + float(mat[1][0]))
    d = float(mat[1][1])
    trace = a + d
    det = a * d - b * b
    if trace < -1e-9 or det < -1e-9 or a < -1e-9 or d < -1e-9:
        raise MPCConfigError(f"Matrix {name} must be positive semidefinite")


@dataclass(frozen=True)
class MPCConfig:
    """Configuration for the 1D damped double-integrator receding-horizon MPC."""

    dt: float = 0.05
    damping: float = 0.10
    horizon: int = 20
    x_min: float = -2.0
    x_max: float = 2.0
    v_max: float = 2.0
    u_min: float = -2.0
    u_max: float = 2.0
    Q: Matrix = ((2.0, 0.0), (0.0, 0.5))
    R: float = 0.5
    terminal_P: Matrix | None = None
    max_iters: int = 80
    tol: float = 1e-6
    constraint_tol: float = 1e-9

    def __post_init__(self) -> None:
        if not isinstance(self.horizon, int) or isinstance(self.horizon, bool) or self.horizon < 1:
            raise MPCConfigError(f"horizon must be an integer >= 1, got {self.horizon!r}")
        if not math.isfinite(self.dt) or self.dt <= 0.0:
            raise MPCConfigError(f"dt must be positive and finite, got {self.dt!r}")
        if not math.isfinite(self.damping) or self.damping < 0.0:
            raise MPCConfigError(f"damping must be non-negative and finite, got {self.damping!r}")
        if self.damping * self.dt >= 1.0:
            raise MPCConfigError(
                f"damping * dt must be < 1.0 for valid discrete dynamics, got {self.damping * self.dt!r}"
            )
        if not (math.isfinite(self.x_min) and math.isfinite(self.x_max)) or self.x_min >= self.x_max:
            raise MPCConfigError(
                f"Position bounds must satisfy x_min < x_max, got [{self.x_min}, {self.x_max}]"
            )
        if not math.isfinite(self.v_max) or self.v_max <= 0.0:
            raise MPCConfigError(f"v_max must be positive and finite, got {self.v_max!r}")
        if not (math.isfinite(self.u_min) and math.isfinite(self.u_max)) or self.u_min >= self.u_max:
            raise MPCConfigError(
                f"Input bounds must satisfy u_min < u_max, got [{self.u_min}, {self.u_max}]"
            )
        if self.u_min >= 0.0 or self.u_max <= 0.0:
            raise MPCConfigError(
                f"Input bounds must straddle zero (u_min < 0 < u_max) for bidirectional braking, "
                f"got [{self.u_min}, {self.u_max}]"
            )
        if not math.isfinite(self.R) or self.R <= 0.0:
            raise MPCConfigError(f"Input weight R must be strictly positive, got {self.R!r}")
        _validate_2x2_psd(self.Q, "Q")
        if self.terminal_P is not None:
            _validate_2x2_psd(self.terminal_P, "terminal_P")
        if not isinstance(self.max_iters, int) or isinstance(self.max_iters, bool) or self.max_iters < 1:
            raise MPCConfigError(f"max_iters must be an integer >= 1, got {self.max_iters!r}")
        if not math.isfinite(self.tol) or self.tol <= 0.0:
            raise MPCConfigError(f"tol must be positive and finite, got {self.tol!r}")
        if not math.isfinite(self.constraint_tol) or self.constraint_tol < 0.0:
            raise MPCConfigError(
                f"constraint_tol must be non-negative and finite, got {self.constraint_tol!r}"
            )


@dataclass(frozen=True)
class MPCResult:
    """Result of a single receding-horizon MPC solve."""

    u_opt: float
    u_sequence: tuple[float, ...]
    predicted_states: tuple[tuple[float, float], ...]
    cost: float
    iterations: int
    converged: bool
    feasible: bool
    warm_started: bool
    warm_start_feasible: bool
    terminal_in_invariant_set: bool
    max_state_violation: float
    max_input_violation: float


class RecedingHorizonMPC:
    """Constrained Linear/Quadratic Receding-Horizon MPC for 1D damped double-integrator."""

    def __init__(self, config: MPCConfig | None = None) -> None:
        self.config = config or MPCConfig()
        c = self.config

        self.surrogate = PhysicsSurrogate(dt=c.dt, damping=c.damping)
        self.A, self.B = double_integrator_matrices(dt=c.dt, damping=c.damping)

        try:
            lqr = solve_dare(self.A, self.B, c.Q, ((c.R,),), max_iters=3000, tol=1e-11)
        except RiccatiSolverError as exc:
            raise MPCConfigError(f"Failed to solve terminal DARE for MPC config: {exc}") from exc

        self.K_lqr: Matrix = lqr.K
        self.P_f: Matrix = c.terminal_P if c.terminal_P is not None else lqr.P

        # Precompute impulse-response vectors Phi[m] = A^m @ B for m = 0..H-1
        self._phi: list[tuple[float, float]] = []
        a00, a01 = self.A[0][0], self.A[0][1]
        a10, a11 = self.A[1][0], self.A[1][1]
        px, pv = self.B[0][0], self.B[1][0]
        for _ in range(c.horizon):
            self._phi.append((px, pv))
            px, pv = a00 * px + a01 * pv, a10 * px + a11 * pv

        # Precompute exact diagonal Hessian entries h_k = d^2 J / du_k^2
        q00, q01, q11 = c.Q[0][0], c.Q[0][1], c.Q[1][1]
        p00, p01, p11 = self.P_f[0][0], self.P_f[0][1], self.P_f[1][1]
        self._diag_hess: list[float] = [0.0] * c.horizon
        for k in range(c.horizon):
            h_kk = 2.0 * c.R
            for j in range(k + 1, c.horizon):
                fx, fv = self._phi[j - 1 - k]
                h_kk += 2.0 * (q00 * fx * fx + 2.0 * q01 * fx * fv + q11 * fv * fv)
            fx, fv = self._phi[c.horizon - 1 - k]
            h_kk += 2.0 * (p00 * fx * fx + 2.0 * p01 * fx * fv + p11 * fv * fv)
            self._diag_hess[k] = h_kk

        # Estimate Hessian spectral norm L via power iteration for projected gradient step size
        self._lipschitz = self._estimate_hessian_lipschitz()

        # Warm-start state
        self._last_u_sequence: tuple[float, ...] | None = None
        self._last_target: tuple[float, float] | None = None

    def _estimate_hessian_lipschitz(self) -> float:
        """Compute upper bound / spectral norm of the constant H x H QP Hessian."""
        h = self.config.horizon
        # Build H x H Hessian action via adjoint with zero initial state and zero target
        vec = [1.0 / math.sqrt(h)] * h
        lam = max(self._diag_hess)
        for _ in range(25):
            mv = self._hessian_vec_product(vec)
            norm = math.sqrt(sum(v * v for v in mv))
            if norm <= 1e-15:
                break
            lam = norm
            vec = [v / norm for v in mv]
        return max(lam, max(self._diag_hess), 1e-9)

    def _hessian_vec_product(self, u_seq: Sequence[float]) -> list[float]:
        """Exact matrix-vector product (nabla^2 J) @ u_seq in O(H)."""
        states = self.rollout((0.0, 0.0), u_seq)
        return self._gradient(states, u_seq, (0.0, 0.0))

    def reset(self) -> None:
        """Clear cached warm-start sequence."""
        self._last_u_sequence = None
        self._last_target = None

    def in_state_constraints(
        self, x: float, v: float, *, tol: float | None = None
    ) -> bool:
        """Return True iff (x, v) satisfies box state constraints."""
        c = self.config
        eps = c.constraint_tol if tol is None else tol
        if not (math.isfinite(x) and math.isfinite(v)):
            return False
        return (c.x_min - eps <= x <= c.x_max + eps) and (abs(v) <= c.v_max + eps)

    def terminal_set_violation(self, x: float, v: float) -> float:
        """Return non-negative violation of the stopping-distance invariant set X_f."""
        c = self.config
        if not (math.isfinite(x) and math.isfinite(v)):
            return float("inf")
        viol = max(0.0, c.x_min - x, x - c.x_max, abs(v) - c.v_max)
        if v >= 0.0:
            brake_neg = -c.u_min
            stop_x = x + (v * v) / (2.0 * brake_neg)
            viol = max(viol, stop_x - c.x_max)
        else:
            brake_pos = c.u_max
            stop_x = x - (v * v) / (2.0 * brake_pos)
            viol = max(viol, c.x_min - stop_x)
        return viol

    def in_terminal_set(
        self, x: float, v: float, *, tol: float | None = None
    ) -> bool:
        """Return True iff (x, v) lies in the stopping-distance invariant set X_f."""
        eps = self.config.constraint_tol if tol is None else tol
        return self.terminal_set_violation(x, v) <= eps

    def _clamp_u(self, u: float) -> float:
        return max(self.config.u_min, min(self.config.u_max, u))

    def terminal_control(
        self,
        state: tuple[float, float],
        target: tuple[float, float] = (0.0, 0.0),
    ) -> float:
        """Compute terminal LQR control projected onto the X_f-invariant action set."""
        x, v = state
        tx, tv = target
        k0, k1 = self.K_lqr[0][0], self.K_lqr[0][1]
        u_lqr = self._clamp_u(-(k0 * (x - tx) + k1 * (v - tv)))

        nx, nv = self.surrogate.predict(x, v, u_lqr)
        if self.in_terminal_set(nx, nv, tol=0.0):
            return u_lqr

        # Find a strictly feasible anchor action inside [u_min, u_max]
        c = self.config
        alpha = 1.0 - c.damping * c.dt
        u_stop = self._clamp_u(-alpha * v / c.dt)
        candidates = (
            [c.u_min, u_stop, 0.0, c.u_max]
            if v >= 0.0
            else [c.u_max, u_stop, 0.0, c.u_min]
        )
        anchor: float | None = None
        for cand in candidates:
            cx, cv = self.surrogate.predict(x, v, cand)
            if self.in_terminal_set(cx, cv, tol=0.0):
                anchor = cand
                break

        if anchor is None:
            # Coarse fallback scan if state is right at numerical boundary
            best_u = candidates[0]
            best_v = float("inf")
            steps = 64
            span = c.u_max - c.u_min
            for i in range(steps + 1):
                cand = c.u_min + span * i / steps
                cx, cv = self.surrogate.predict(x, v, cand)
                viol = self.terminal_set_violation(cx, cv)
                if viol <= c.constraint_tol:
                    anchor = cand
                    break
                if viol < best_v:
                    best_v = viol
                    best_u = cand
            if anchor is None:
                return best_u

        # Bisect between feasible anchor and desired u_lqr (X_f is convex)
        lo = anchor
        hi = u_lqr
        for _ in range(36):
            mid = 0.5 * (lo + hi)
            mx, mv = self.surrogate.predict(x, v, mid)
            if self.in_terminal_set(mx, mv, tol=0.0):
                lo = mid
            else:
                hi = mid
        return lo

    def rollout(
        self, state: tuple[float, float], u_seq: Sequence[float]
    ) -> list[tuple[float, float]]:
        """Simulate the discrete dynamics over u_seq starting from state."""
        x, v = float(state[0]), float(state[1])
        states: list[tuple[float, float]] = [(x, v)]
        dt = self.config.dt
        half_dt2 = 0.5 * dt * dt
        alpha = 1.0 - self.config.damping * dt
        for u in u_seq:
            nx = x + v * dt + half_dt2 * u
            nv = alpha * v + dt * u
            x, v = nx, nv
            states.append((x, v))
        return states

    def evaluate_cost(
        self,
        states: Sequence[tuple[float, float]],
        u_seq: Sequence[float],
        target: tuple[float, float] = (0.0, 0.0),
    ) -> float:
        """Evaluate finite-horizon quadratic stage + terminal cost."""
        c = self.config
        q00, q01, q11 = c.Q[0][0], c.Q[0][1], c.Q[1][1]
        p00, p01, p11 = self.P_f[0][0], self.P_f[0][1], self.P_f[1][1]
        r_u = c.R
        tx, tv = target

        total = 0.0
        for k, u in enumerate(u_seq):
            ex = states[k][0] - tx
            ev = states[k][1] - tv
            total += q00 * ex * ex + 2.0 * q01 * ex * ev + q11 * ev * ev + r_u * u * u

        ex_h = states[-1][0] - tx
        ev_h = states[-1][1] - tv
        total += p00 * ex_h * ex_h + 2.0 * p01 * ex_h * ev_h + p11 * ev_h * ev_h
        return total

    def _gradient(
        self,
        states: Sequence[tuple[float, float]],
        u_seq: Sequence[float],
        target: tuple[float, float],
    ) -> list[float]:
        """Exact gradient nabla_U J(U) via O(H) backward adjoint recursion."""
        c = self.config
        h = c.horizon
        q00, q01, q11 = c.Q[0][0], c.Q[0][1], c.Q[1][1]
        p00, p01, p11 = self.P_f[0][0], self.P_f[0][1], self.P_f[1][1]
        r_u = c.R
        tx, tv = target

        a00, a01 = self.A[0][0], self.A[0][1]
        a10, a11 = self.A[1][0], self.A[1][1]
        b0, b1 = self.B[0][0], self.B[1][0]

        ex_h = states[h][0] - tx
        ev_h = states[h][1] - tv
        lam_x = 2.0 * (p00 * ex_h + p01 * ev_h)
        lam_v = 2.0 * (p01 * ex_h + p11 * ev_h)

        grad = [0.0] * h
        for k in range(h - 1, -1, -1):
            grad[k] = 2.0 * r_u * u_seq[k] + b0 * lam_x + b1 * lam_v
            ex = states[k][0] - tx
            ev = states[k][1] - tv
            next_lam_x = 2.0 * (q00 * ex + q01 * ev) + a00 * lam_x + a10 * lam_v
            next_lam_v = 2.0 * (q01 * ex + q11 * ev) + a01 * lam_x + a11 * lam_v
            lam_x, lam_v = next_lam_x, next_lam_v
        return grad

    def check_feasibility(
        self,
        states: Sequence[tuple[float, float]],
        u_seq: Sequence[float],
        *,
        tol: float | None = None,
    ) -> tuple[bool, float, float, bool]:
        """Check all input, state, and terminal constraints.

        Returns (is_feasible, max_state_violation, max_input_violation, terminal_in_Xf).
        """
        c = self.config
        eps = c.constraint_tol if tol is None else tol

        max_u_viol = 0.0
        for u in u_seq:
            if not math.isfinite(u):
                return False, float("inf"), float("inf"), False
            v_u = max(0.0, c.u_min - u, u - c.u_max)
            if v_u > max_u_viol:
                max_u_viol = v_u

        max_s_viol = 0.0
        for x, v in states:
            if not (math.isfinite(x) and math.isfinite(v)):
                return False, float("inf"), max_u_viol, False
            v_s = max(0.0, c.x_min - x, x - c.x_max, abs(v) - c.v_max)
            if v_s > max_s_viol:
                max_s_viol = v_s

        term_viol = self.terminal_set_violation(states[-1][0], states[-1][1])
        terminal_ok = term_viol <= eps
        if term_viol > max_s_viol:
            max_s_viol = term_viol

        feasible = (max_u_viol <= eps) and (max_s_viol <= eps) and terminal_ok
        return feasible, max_s_viol, max_u_viol, terminal_ok

    def build_warm_start(
        self,
        state: tuple[float, float],
        target: tuple[float, float] = (0.0, 0.0),
    ) -> tuple[float, ...] | None:
        """Shift previous optimal sequence and append terminal LQR action."""
        if self._last_u_sequence is None:
            return None
        shifted_prefix = self._last_u_sequence[1:]
        prefix_states = self.rollout(state, shifted_prefix)
        u_term = self.terminal_control(prefix_states[-1], target)
        return (*shifted_prefix, u_term)

    def _build_cold_start(
        self,
        state: tuple[float, float],
        target: tuple[float, float],
    ) -> list[float] | None:
        """Construct an initial strictly feasible control sequence without warm start."""
        c = self.config
        h = c.horizon
        k0, k1 = self.K_lqr[0][0], self.K_lqr[0][1]
        tx, tv = target

        # 1. Try clamped LQR rollout directly
        u_lqr_seq: list[float] = []
        x, v = state
        for _ in range(h):
            u = self._clamp_u(-(k0 * (x - tx) + k1 * (v - tv)))
            u_lqr_seq.append(u)
            x, v = self.surrogate.predict(x, v, u)
        states = self.rollout(state, u_lqr_seq)
        feas, _, _, _ = self.check_feasibility(states, u_lqr_seq)
        if feas:
            return u_lqr_seq

        # 2. Try 1-step invariant-set safe-filtered LQR rollout
        u_safe_seq: list[float] = []
        x, v = state
        for _ in range(h):
            u = self.terminal_control((x, v), target)
            u_safe_seq.append(u)
            x, v = self.surrogate.predict(x, v, u)
        states = self.rollout(state, u_safe_seq)
        feas, _, _, _ = self.check_feasibility(states, u_safe_seq)
        if feas:
            return u_safe_seq

        # 3. Try maximal braking to rest, then zero/terminal control
        u_brake_seq: list[float] = []
        x, v = state
        alpha = 1.0 - c.damping * c.dt
        for _ in range(h):
            if abs(v) <= 1e-12:
                u = 0.0
            else:
                u_stop = -alpha * v / c.dt
                if c.u_min <= u_stop <= c.u_max:
                    u = u_stop
                else:
                    u = c.u_min if v > 0.0 else c.u_max
            u_brake_seq.append(u)
            x, v = self.surrogate.predict(x, v, u)
        states = self.rollout(state, u_brake_seq)
        feas, _, _, _ = self.check_feasibility(states, u_brake_seq)
        if feas:
            return u_brake_seq

        return None

    def _coordinate_feasible_interval(
        self,
        k: int,
        u_k: float,
        states: Sequence[tuple[float, float]],
    ) -> tuple[float, float]:
        """Exact feasible perturbation interval [d_min, d_max] for u_k preserving all constraints."""
        c = self.config
        h = c.horizon
        d_min = c.u_min - u_k
        d_max = c.u_max - u_k

        # Linear state constraints for j = k+1 .. H
        for j in range(k + 1, h + 1):
            fx, fv = self._phi[j - 1 - k]
            xj, vj = states[j]

            if abs(fx) > 1e-15:
                lo_x = (c.x_min - xj) / fx
                hi_x = (c.x_max - xj) / fx
                if fx < 0.0:
                    lo_x, hi_x = hi_x, lo_x
                if lo_x > d_min:
                    d_min = lo_x
                if hi_x < d_max:
                    d_max = hi_x

            if abs(fv) > 1e-15:
                lo_v = (-c.v_max - vj) / fv
                hi_v = (c.v_max - vj) / fv
                if fv < 0.0:
                    lo_v, hi_v = hi_v, lo_v
                if lo_v > d_min:
                    d_min = lo_v
                if hi_v < d_max:
                    d_max = hi_v

        if d_min > 0.0:
            d_min = 0.0
        if d_max < 0.0:
            d_max = 0.0

        # Convex quadratic terminal invariant-set constraint at j = H
        fx_h, fv_h = self._phi[h - 1 - k]
        xh, vh = states[h]

        if d_max > 0.0 and self.terminal_set_violation(
            xh + fx_h * d_max, vh + fv_h * d_max
        ) > 0.0:
            lo, hi = 0.0, d_max
            for _ in range(36):
                mid = 0.5 * (lo + hi)
                if self.terminal_set_violation(xh + fx_h * mid, vh + fv_h * mid) <= 0.0:
                    lo = mid
                else:
                    hi = mid
            d_max = lo

        if d_min < 0.0 and self.terminal_set_violation(
            xh + fx_h * d_min, vh + fv_h * d_min
        ) > 0.0:
            lo, hi = d_min, 0.0
            for _ in range(36):
                mid = 0.5 * (lo + hi)
                if self.terminal_set_violation(xh + fx_h * mid, vh + fv_h * mid) <= 0.0:
                    hi = mid
                else:
                    lo = mid
            d_min = hi

        return d_min, d_max

    def _project_onto_feasible_ray(
        self,
        state: tuple[float, float],
        u_feas: Sequence[float],
        u_cand: Sequence[float],
    ) -> tuple[list[float], list[tuple[float, float]]]:
        """Project u_cand onto the feasible segment between u_feas (feasible) and u_cand."""
        cand_states = self.rollout(state, u_cand)
        feas, _, _, _ = self.check_feasibility(cand_states, u_cand, tol=0.0)
        if feas:
            return list(u_cand), cand_states

        lo = 0.0
        hi = 1.0
        best_u = list(u_feas)
        best_states = self.rollout(state, u_feas)
        for _ in range(28):
            mid = 0.5 * (lo + hi)
            u_mid = [(1.0 - mid) * a + mid * b for a, b in zip(u_feas, u_cand)]
            s_mid = self.rollout(state, u_mid)
            ok, _, _, _ = self.check_feasibility(s_mid, u_mid, tol=0.0)
            if ok:
                lo = mid
                best_u = u_mid
                best_states = s_mid
            else:
                hi = mid
        return best_u, best_states

    def solve(
        self,
        state: tuple[float, float],
        target: tuple[float, float] = (0.0, 0.0),
        *,
        warm_start: Sequence[float] | None = None,
    ) -> MPCResult:
        """Solve the receding-horizon constrained LQ-MPC problem for `state`.

        Parameters
        ----------
        state:
            Current `(position, velocity)` state.
        target:
            Desired `(target_position, target_velocity)` equilibrium (typically `(x_ref, 0.0)`).
        warm_start:
            Optional explicit warm-start sequence of length `horizon`. If omitted,
            automatically shifts the previous optimal sequence and appends the
            terminal LQR control.
        """
        c = self.config
        if len(state) != 2 or not all(math.isfinite(float(v)) for v in state):
            raise MPCInfeasibleError(f"Invalid non-finite state: {state!r}")
        if len(target) != 2 or not all(math.isfinite(float(v)) for v in target):
            raise MPCConfigError(f"Invalid non-finite target: {target!r}")

        x0, v0 = float(state[0]), float(state[1])
        tx, tv = float(target[0]), float(target[1])

        if not self.in_state_constraints(tx, tv):
            raise MPCConfigError(
                f"Target state {target!r} violates state constraints "
                f"x in [{c.x_min}, {c.x_max}], |v| <= {c.v_max}"
            )
        if not self.in_state_constraints(x0, v0):
            raise MPCInfeasibleError(
                f"Initial state {(x0, v0)!r} violates state constraints "
                f"x in [{c.x_min}, {c.x_max}], |v| <= {c.v_max}"
            )

        # Build or validate warm start
        warm_started = False
        warm_start_feasible = False
        u_cur: list[float] | None = None

        if warm_start is not None:
            if len(warm_start) != c.horizon:
                raise MPCConfigError(
                    f"warm_start length {len(warm_start)} != horizon {c.horizon}"
                )
            warm_seq = [float(u) for u in warm_start]
            warm_started = True
        else:
            auto_warm = self.build_warm_start((x0, v0), (tx, tv))
            if auto_warm is not None:
                warm_seq = list(auto_warm)
                warm_started = True
            else:
                warm_seq = None

        if warm_seq is not None:
            w_states = self.rollout((x0, v0), warm_seq)
            w_feas, _, _, _ = self.check_feasibility(w_states, warm_seq)
            if w_feas:
                warm_start_feasible = True
                u_cur = warm_seq

        if u_cur is None:
            cold = self._build_cold_start((x0, v0), (tx, tv))
            if cold is None:
                raise MPCInfeasibleError(
                    f"No feasible control sequence exists from state {(x0, v0)!r} "
                    f"within horizon={c.horizon} and constraints "
                    f"x in [{c.x_min}, {c.x_max}], |v| <= {c.v_max}, u in [{c.u_min}, {c.u_max}]"
                )
            u_cur = cold

        states = self.rollout((x0, v0), u_cur)
        cost = self.evaluate_cost(states, u_cur, (tx, tv))

        step_size = 1.0 / self._lipschitz
        converged = False
        iters_done = 0

        for it in range(1, c.max_iters + 1):
            iters_done = it
            max_delta = 0.0

            # 1. Projected Gradient step (efficiently handles coupled active constraints)
            grad = self._gradient(states, u_cur, (tx, tv))
            u_pg = [self._clamp_u(u_cur[k] - step_size * grad[k]) for k in range(c.horizon)]
            u_proj, s_proj = self._project_onto_feasible_ray((x0, v0), u_cur, u_pg)
            cost_proj = self.evaluate_cost(s_proj, u_proj, (tx, tv))
            if cost_proj < cost:
                pg_delta = max(abs(u_proj[k] - u_cur[k]) for k in range(c.horizon))
                if pg_delta > max_delta:
                    max_delta = pg_delta
                u_cur = u_proj
                states = s_proj
                cost = cost_proj

            # 2. Exact feasible coordinate descent sweep (tightens individual coordinates)
            grad = self._gradient(states, u_cur, (tx, tv))
            for k in range(c.horizon):
                # Recompute exact partial derivative if earlier coordinates moved
                if k > 0:
                    grad = self._gradient(states, u_cur, (tx, tv))
                g_k = grad[k]
                h_k = self._diag_hess[k]
                delta_unc = -g_k / h_k
                if abs(delta_unc) <= 1e-13:
                    continue
                d_min, d_max = self._coordinate_feasible_interval(k, u_cur[k], states)
                delta = max(d_min, min(d_max, delta_unc))
                if abs(delta) > 1e-13:
                    u_cur[k] += delta
                    for j in range(k + 1, c.horizon + 1):
                        fx, fv = self._phi[j - 1 - k]
                        xj, vj = states[j]
                        states[j] = (xj + fx * delta, vj + fv * delta)
                    if abs(delta) > max_delta:
                        max_delta = abs(delta)

            new_cost = self.evaluate_cost(states, u_cur, (tx, tv))
            cost_drop = abs(cost - new_cost)
            cost = new_cost

            if max_delta <= c.tol and cost_drop <= c.tol * max(1.0, cost):
                converged = True
                break

        # Final clean rollout and feasibility verification
        states = self.rollout((x0, v0), u_cur)
        cost = self.evaluate_cost(states, u_cur, (tx, tv))
        feasible, max_s_viol, max_u_viol, term_ok = self.check_feasibility(states, u_cur)
        if not feasible:
            raise MPCInfeasibleError(
                f"QP solver failed to maintain feasibility "
                f"(max_state_viol={max_s_viol:.3e}, max_input_viol={max_u_viol:.3e})"
            )

        u_tuple = tuple(u_cur)
        self._last_u_sequence = u_tuple
        self._last_target = (tx, tv)

        return MPCResult(
            u_opt=u_tuple[0],
            u_sequence=u_tuple,
            predicted_states=tuple(states),
            cost=cost,
            iterations=iters_done,
            converged=converged,
            feasible=feasible,
            warm_started=warm_started,
            warm_start_feasible=warm_start_feasible,
            terminal_in_invariant_set=term_ok,
            max_state_violation=max_s_viol,
            max_input_violation=max_u_viol,
        )
