"""Wave 3 Stream 10: Iterative LQR (iLQR) nonlinear trajectory optimizer for damped pendulum."""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Sequence

State = tuple[float, float]
Matrix2x2 = tuple[tuple[float, float], tuple[float, float]]
Vec2 = tuple[float, float]


class iLQRError(Exception):
    """Base exception for the iLQR trajectory optimizer."""


class iLQRConfigError(iLQRError):
    """Raised when iLQRConfig contains invalid parameters."""


@dataclass(frozen=True)
class iLQRConfig:
    """Configuration for the nonlinear damped pendulum iLQR trajectory optimizer.

    State convention:
        theta = 0.0 is hanging straight down (stable equilibrium).
        theta = pi is upright (unstable equilibrium).
        omega = d(theta)/dt is angular velocity.
    Continuous dynamics:
        d(theta)/dt = omega
        d(omega)/dt = -(g / l) * sin(theta) - (b / (m * l^2)) * omega + u / (m * l^2)
    """

    dt: float = 0.04
    horizon: int = 100
    mass: float = 1.0
    length: float = 1.0
    gravity: float = 9.81
    damping: float = 0.15
    u_min: float = -6.0
    u_max: float = 6.0
    q_theta: float = 2.0
    q_omega: float = 0.2
    q_terminal_theta: float = 40.0
    q_terminal_omega: float = 4.0
    r_torque: float = 0.05
    max_iters: int = 80
    cost_tol: float = 1e-6
    mu_init: float = 1e-3
    mu_min: float = 1e-6
    mu_max: float = 1e6
    mu_factor: float = 5.0
    armijo_c1: float = 1e-4
    line_search_beta: float = 0.5
    max_line_search_steps: int = 12

    def __post_init__(self) -> None:
        if not math.isfinite(self.dt) or self.dt <= 0.0:
            raise iLQRConfigError("dt must be finite and > 0")
        if self.horizon < 1:
            raise iLQRConfigError("horizon must be >= 1")
        if not math.isfinite(self.mass) or self.mass <= 0.0:
            raise iLQRConfigError("mass must be finite and > 0")
        if not math.isfinite(self.length) or self.length <= 0.0:
            raise iLQRConfigError("length must be finite and > 0")
        if not math.isfinite(self.gravity) or self.gravity < 0.0:
            raise iLQRConfigError("gravity must be finite and >= 0")
        if not math.isfinite(self.damping) or self.damping < 0.0:
            raise iLQRConfigError("damping must be finite and >= 0")
        if not (math.isfinite(self.u_min) and math.isfinite(self.u_max)) or self.u_min >= self.u_max:
            raise iLQRConfigError("u_min and u_max must be finite with u_min < u_max")
        for name, val in (
            ("q_theta", self.q_theta),
            ("q_omega", self.q_omega),
            ("q_terminal_theta", self.q_terminal_theta),
            ("q_terminal_omega", self.q_terminal_omega),
        ):
            if not math.isfinite(val) or val < 0.0:
                raise iLQRConfigError(f"{name} must be finite and >= 0")
        if not math.isfinite(self.r_torque) or self.r_torque <= 0.0:
            raise iLQRConfigError("r_torque must be finite and > 0")
        if self.max_iters < 1:
            raise iLQRConfigError("max_iters must be >= 1")
        if not math.isfinite(self.cost_tol) or self.cost_tol < 0.0:
            raise iLQRConfigError("cost_tol must be finite and >= 0")
        if not (0.0 < self.mu_min <= self.mu_init <= self.mu_max):
            raise iLQRConfigError("must satisfy 0 < mu_min <= mu_init <= mu_max")
        if not math.isfinite(self.mu_factor) or self.mu_factor <= 1.0:
            raise iLQRConfigError("mu_factor must be > 1.0")
        if not (0.0 < self.armijo_c1 < 1.0):
            raise iLQRConfigError("armijo_c1 must be in (0, 1)")
        if not (0.0 < self.line_search_beta < 1.0):
            raise iLQRConfigError("line_search_beta must be in (0, 1)")
        if self.max_line_search_steps < 1:
            raise iLQRConfigError("max_line_search_steps must be >= 1")


@dataclass(frozen=True)
class iLQRResult:
    """Result of an iLQR nonlinear trajectory optimization solve."""

    states: tuple[State, ...]
    controls: tuple[float, ...]
    cost_history: tuple[float, ...]
    initial_cost: float
    final_cost: float
    iterations: int
    accepted_iterations: int
    converged: bool
    final_mu: float
    max_control_violation: float
    final_state_error: float


def _clamp(value: float, low: float, high: float) -> float:
    if value < low:
        return low
    if value > high:
        return high
    return value


def _pendulum_rhs(
    theta: float,
    omega: float,
    u: float,
    g_over_l: float,
    b_over_i: float,
    inv_inertia: float,
) -> State:
    return (
        omega,
        -g_over_l * math.sin(theta) - b_over_i * omega + inv_inertia * u,
    )


def _pendulum_rhs_jacobian(
    theta: float,
    g_over_l: float,
    b_over_i: float,
) -> Matrix2x2:
    return (
        (0.0, 1.0),
        (-g_over_l * math.cos(theta), -b_over_i),
    )


def _mat2_mul(a: Matrix2x2, b: Matrix2x2) -> Matrix2x2:
    return (
        (a[0][0] * b[0][0] + a[0][1] * b[1][0], a[0][0] * b[0][1] + a[0][1] * b[1][1]),
        (a[1][0] * b[0][0] + a[1][1] * b[1][0], a[1][0] * b[0][1] + a[1][1] * b[1][1]),
    )


def _mat2_vec(a: Matrix2x2, v: Vec2) -> Vec2:
    return (
        a[0][0] * v[0] + a[0][1] * v[1],
        a[1][0] * v[0] + a[1][1] * v[1],
    )


def _mat2_T_vec(a: Matrix2x2, v: Vec2) -> Vec2:
    return (
        a[0][0] * v[0] + a[1][0] * v[1],
        a[0][1] * v[0] + a[1][1] * v[1],
    )


def _mat2_T(a: Matrix2x2) -> Matrix2x2:
    return (
        (a[0][0], a[1][0]),
        (a[0][1], a[1][1]),
    )


def _dot2(a: Vec2, b: Vec2) -> float:
    return a[0] * b[0] + a[1] * b[1]


def pendulum_step(state: State, u: float, config: iLQRConfig) -> State:
    """Advance the nonlinear damped pendulum one discrete step using RK4."""
    theta, omega = state
    dt = config.dt
    inertia = config.mass * config.length * config.length
    g_over_l = config.gravity / config.length
    b_over_i = config.damping / inertia
    inv_i = 1.0 / inertia

    k1 = _pendulum_rhs(theta, omega, u, g_over_l, b_over_i, inv_i)
    k2 = _pendulum_rhs(
        theta + 0.5 * dt * k1[0],
        omega + 0.5 * dt * k1[1],
        u,
        g_over_l,
        b_over_i,
        inv_i,
    )
    k3 = _pendulum_rhs(
        theta + 0.5 * dt * k2[0],
        omega + 0.5 * dt * k2[1],
        u,
        g_over_l,
        b_over_i,
        inv_i,
    )
    k4 = _pendulum_rhs(
        theta + dt * k3[0],
        omega + dt * k3[1],
        u,
        g_over_l,
        b_over_i,
        inv_i,
    )
    return (
        theta + (dt / 6.0) * (k1[0] + 2.0 * k2[0] + 2.0 * k3[0] + k4[0]),
        omega + (dt / 6.0) * (k1[1] + 2.0 * k2[1] + 2.0 * k3[1] + k4[1]),
    )


def pendulum_jacobians(state: State, u: float, config: iLQRConfig) -> tuple[Matrix2x2, Vec2]:
    """Compute exact analytical RK4 discrete-time Jacobians (f_x, f_u) at (state, u)."""
    theta, omega = state
    dt = config.dt
    half_dt = 0.5 * dt
    inertia = config.mass * config.length * config.length
    g_over_l = config.gravity / config.length
    b_over_i = config.damping / inertia
    inv_i = 1.0 / inertia
    bc: Vec2 = (0.0, inv_i)

    # Stage 1
    k1 = _pendulum_rhs(theta, omega, u, g_over_l, b_over_i, inv_i)
    dk1_dx = _pendulum_rhs_jacobian(theta, g_over_l, b_over_i)
    dk1_du = bc

    # Stage 2
    t2 = theta + half_dt * k1[0]
    w2 = omega + half_dt * k1[1]
    k2 = _pendulum_rhs(t2, w2, u, g_over_l, b_over_i, inv_i)
    a2 = _pendulum_rhs_jacobian(t2, g_over_l, b_over_i)
    dx2_dx: Matrix2x2 = (
        (1.0 + half_dt * dk1_dx[0][0], half_dt * dk1_dx[0][1]),
        (half_dt * dk1_dx[1][0], 1.0 + half_dt * dk1_dx[1][1]),
    )
    dk2_dx = _mat2_mul(a2, dx2_dx)
    a2_du1 = _mat2_vec(a2, (half_dt * dk1_du[0], half_dt * dk1_du[1]))
    dk2_du: Vec2 = (bc[0] + a2_du1[0], bc[1] + a2_du1[1])

    # Stage 3
    t3 = theta + half_dt * k2[0]
    w3 = omega + half_dt * k2[1]
    k3 = _pendulum_rhs(t3, w3, u, g_over_l, b_over_i, inv_i)
    a3 = _pendulum_rhs_jacobian(t3, g_over_l, b_over_i)
    dx3_dx: Matrix2x2 = (
        (1.0 + half_dt * dk2_dx[0][0], half_dt * dk2_dx[0][1]),
        (half_dt * dk2_dx[1][0], 1.0 + half_dt * dk2_dx[1][1]),
    )
    dk3_dx = _mat2_mul(a3, dx3_dx)
    a3_du2 = _mat2_vec(a3, (half_dt * dk2_du[0], half_dt * dk2_du[1]))
    dk3_du: Vec2 = (bc[0] + a3_du2[0], bc[1] + a3_du2[1])

    # Stage 4
    t4 = theta + dt * k3[0]
    a4 = _pendulum_rhs_jacobian(t4, g_over_l, b_over_i)
    dx4_dx: Matrix2x2 = (
        (1.0 + dt * dk3_dx[0][0], dt * dk3_dx[0][1]),
        (dt * dk3_dx[1][0], 1.0 + dt * dk3_dx[1][1]),
    )
    dk4_dx = _mat2_mul(a4, dx4_dx)
    a4_du3 = _mat2_vec(a4, (dt * dk3_du[0], dt * dk3_du[1]))
    dk4_du: Vec2 = (bc[0] + a4_du3[0], bc[1] + a4_du3[1])

    c = dt / 6.0
    f_x: Matrix2x2 = (
        (
            1.0 + c * (dk1_dx[0][0] + 2.0 * dk2_dx[0][0] + 2.0 * dk3_dx[0][0] + dk4_dx[0][0]),
            c * (dk1_dx[0][1] + 2.0 * dk2_dx[0][1] + 2.0 * dk3_dx[0][1] + dk4_dx[0][1]),
        ),
        (
            c * (dk1_dx[1][0] + 2.0 * dk2_dx[1][0] + 2.0 * dk3_dx[1][0] + dk4_dx[1][0]),
            1.0 + c * (dk1_dx[1][1] + 2.0 * dk2_dx[1][1] + 2.0 * dk3_dx[1][1] + dk4_dx[1][1]),
        ),
    )
    f_u: Vec2 = (
        c * (dk1_du[0] + 2.0 * dk2_du[0] + 2.0 * dk3_du[0] + dk4_du[0]),
        c * (dk1_du[1] + 2.0 * dk2_du[1] + 2.0 * dk3_du[1] + dk4_du[1]),
    )
    return f_x, f_u


def rollout_pendulum(
    x0: State,
    controls: Sequence[float],
    config: iLQRConfig,
) -> list[State]:
    """Roll out the nonlinear pendulum dynamics from x0 under controls."""
    states: list[State] = [x0]
    x = x0
    for u in controls:
        x = pendulum_step(x, u, config)
        states.append(x)
    return states


def evaluate_trajectory_cost(
    states: Sequence[State],
    controls: Sequence[float],
    target: State,
    config: iLQRConfig,
) -> float:
    """Evaluate total quadratic stage + terminal cost along a trajectory."""
    total = 0.0
    t_theta, t_omega = target
    qt = config.q_theta
    qw = config.q_omega
    r = config.r_torque

    for k, u in enumerate(controls):
        et = states[k][0] - t_theta
        ew = states[k][1] - t_omega
        total += 0.5 * (qt * et * et + qw * ew * ew + r * u * u)

    et_n = states[-1][0] - t_theta
    ew_n = states[-1][1] - t_omega
    total += 0.5 * (config.q_terminal_theta * et_n * et_n + config.q_terminal_omega * ew_n * ew_n)
    return total


def _backward_pass(
    states: Sequence[State],
    controls: Sequence[float],
    target: State,
    config: iLQRConfig,
    mu: float,
) -> tuple[bool, list[float], list[Vec2], float, float]:
    """Run backward Riccati pass with Levenberg-Marquardt regularization and box projection."""
    n = len(controls)
    ff_gains: list[float] = [0.0] * n
    fb_gains: list[Vec2] = [(0.0, 0.0)] * n

    t_theta, t_omega = target
    v_x: Vec2 = (
        config.q_terminal_theta * (states[n][0] - t_theta),
        config.q_terminal_omega * (states[n][1] - t_omega),
    )
    v_xx: Matrix2x2 = (
        (config.q_terminal_theta, 0.0),
        (0.0, config.q_terminal_omega),
    )

    dv1 = 0.0
    dv2 = 0.0
    pd_eps = 1e-12

    for k in range(n - 1, -1, -1):
        xk = states[k]
        uk = controls[k]
        f_x, f_u = pendulum_jacobians(xk, uk, config)

        lx: Vec2 = (
            config.q_theta * (xk[0] - t_theta),
            config.q_omega * (xk[1] - t_omega),
        )
        lu = config.r_torque * uk

        # Levenberg-Marquardt regularized value Hessian
        v_xx_reg: Matrix2x2 = (
            (v_xx[0][0] + mu, v_xx[0][1]),
            (v_xx[1][0], v_xx[1][1] + mu),
        )

        # Q-function expansion
        fx_t_vx = _mat2_T_vec(f_x, v_x)
        q_x: Vec2 = (lx[0] + fx_t_vx[0], lx[1] + fx_t_vx[1])
        q_u = lu + _dot2(f_u, v_x)

        v_xx_fx = _mat2_mul(v_xx, f_x)
        fx_t_vxx_fx = _mat2_mul(_mat2_T(f_x), v_xx_fx)
        q_xx: Matrix2x2 = (
            (config.q_theta + fx_t_vxx_fx[0][0], fx_t_vxx_fx[0][1]),
            (fx_t_vxx_fx[1][0], config.q_omega + fx_t_vxx_fx[1][1]),
        )

        v_xx_reg_fu = _mat2_vec(v_xx_reg, f_u)
        q_ux: Vec2 = _mat2_T_vec(f_x, v_xx_reg_fu)
        q_uu = config.r_torque + _dot2(f_u, v_xx_reg_fu) + mu

        if not math.isfinite(q_uu) or q_uu <= pd_eps:
            return False, ff_gains, fb_gains, dv1, dv2

        # Exact scalar box-constrained QP for du in [u_min - u_k, u_max - u_k]
        du_low = config.u_min - uk
        du_high = config.u_max - uk
        k_raw = -q_u / q_uu
        if k_raw <= du_low:
            k_ff = du_low
            k_fb: Vec2 = (0.0, 0.0)
        elif k_raw >= du_high:
            k_ff = du_high
            k_fb = (0.0, 0.0)
        else:
            k_ff = k_raw
            k_fb = (-q_ux[0] / q_uu, -q_ux[1] / q_uu)

        ff_gains[k] = k_ff
        fb_gains[k] = k_fb

        dv1 += k_ff * q_u
        dv2 += 0.5 * k_ff * k_ff * q_uu

        # Value function update valid for regularized and clamped gains
        v_x = (
            q_x[0] + k_fb[0] * q_uu * k_ff + k_fb[0] * q_u + q_ux[0] * k_ff,
            q_x[1] + k_fb[1] * q_uu * k_ff + k_fb[1] * q_u + q_ux[1] * k_ff,
        )
        v00 = q_xx[0][0] + k_fb[0] * q_uu * k_fb[0] + 2.0 * k_fb[0] * q_ux[0]
        v01 = q_xx[0][1] + k_fb[0] * q_uu * k_fb[1] + k_fb[0] * q_ux[1] + q_ux[0] * k_fb[1]
        v10 = q_xx[1][0] + k_fb[1] * q_uu * k_fb[0] + k_fb[1] * q_ux[0] + q_ux[1] * k_fb[0]
        v11 = q_xx[1][1] + k_fb[1] * q_uu * k_fb[1] + 2.0 * k_fb[1] * q_ux[1]
        v_off = 0.5 * (v01 + v10)
        v_xx = ((v00, v_off), (v_off, v11))

    return True, ff_gains, fb_gains, dv1, dv2


def _forward_pass(
    x0: State,
    states: Sequence[State],
    controls: Sequence[float],
    ff_gains: Sequence[float],
    fb_gains: Sequence[Vec2],
    alpha: float,
    config: iLQRConfig,
) -> tuple[list[State], list[float]]:
    """Roll out closed-loop perturbed trajectory with strict box torque clamping."""
    n = len(controls)
    new_states: list[State] = [x0]
    new_controls: list[float] = [0.0] * n
    x = x0
    u_min = config.u_min
    u_max = config.u_max

    for k in range(n):
        dx0 = x[0] - states[k][0]
        dx1 = x[1] - states[k][1]
        fb = fb_gains[k]
        u_raw = controls[k] + alpha * ff_gains[k] + fb[0] * dx0 + fb[1] * dx1
        u_clamped = _clamp(u_raw, u_min, u_max)
        new_controls[k] = u_clamped
        x = pendulum_step(x, u_clamped, config)
        new_states.append(x)

    return new_states, new_controls


def solve_ilqr_pendulum(
    x0: State,
    target: State = (math.pi, 0.0),
    config: iLQRConfig | None = None,
    initial_controls: Sequence[float] | None = None,
) -> iLQRResult:
    """Solve nonlinear damped pendulum swing-up/stabilization via box-constrained iLQR.

    Args:
        x0: Initial state (theta_0, omega_0).
        target: Desired target state (theta_target, omega_target), defaults to upright (pi, 0).
        config: Optional iLQRConfig; uses defaults if omitted.
        initial_controls: Optional warm-start control sequence of length config.horizon.

    Returns:
        iLQRResult containing optimal state/control trajectories, cost history, and diagnostics.
    """
    cfg = config if config is not None else iLQRConfig()

    if not (math.isfinite(x0[0]) and math.isfinite(x0[1])):
        raise iLQRConfigError("x0 components must be finite")
    if not (math.isfinite(target[0]) and math.isfinite(target[1])):
        raise iLQRConfigError("target components must be finite")

    if initial_controls is None:
        u0 = _clamp(0.0, cfg.u_min, cfg.u_max)
        controls = [u0] * cfg.horizon
    else:
        if len(initial_controls) != cfg.horizon:
            raise iLQRConfigError(
                f"initial_controls length {len(initial_controls)} != horizon {cfg.horizon}"
            )
        controls = [_clamp(float(u), cfg.u_min, cfg.u_max) for u in initial_controls]

    states = rollout_pendulum(x0, controls, cfg)
    cur_cost = evaluate_trajectory_cost(states, controls, target, cfg)
    initial_cost = cur_cost
    cost_history: list[float] = [cur_cost]

    mu = cfg.mu_init
    converged = False
    accepted_iterations = 0
    iterations = 0

    for it in range(1, cfg.max_iters + 1):
        iterations = it
        ok, ff_gains, fb_gains, dv1, dv2 = _backward_pass(states, controls, target, cfg, mu)
        if not ok:
            mu *= cfg.mu_factor
            if mu > cfg.mu_max:
                break
            continue

        accepted = False
        alpha = 1.0
        for _ in range(cfg.max_line_search_steps):
            cand_states, cand_controls = _forward_pass(
                x0, states, controls, ff_gains, fb_gains, alpha, cfg
            )
            cand_cost = evaluate_trajectory_cost(cand_states, cand_controls, target, cfg)
            if not math.isfinite(cand_cost):
                alpha *= cfg.line_search_beta
                continue

            actual_reduction = cur_cost - cand_cost
            expected_reduction = -(alpha * dv1 + alpha * alpha * dv2)

            if actual_reduction > 0.0 and (
                expected_reduction <= 0.0
                or actual_reduction >= cfg.armijo_c1 * expected_reduction
            ):
                states = cand_states
                controls = cand_controls
                cur_cost = cand_cost
                cost_history.append(cur_cost)
                accepted_iterations += 1
                accepted = True
                mu = max(cfg.mu_min, mu / cfg.mu_factor)
                if actual_reduction < cfg.cost_tol:
                    converged = True
                break

            alpha *= cfg.line_search_beta

        if converged:
            break

        if not accepted:
            mu *= cfg.mu_factor
            if mu > cfg.mu_max:
                break

    max_violation = 0.0
    for u in controls:
        if u < cfg.u_min:
            max_violation = max(max_violation, cfg.u_min - u)
        elif u > cfg.u_max:
            max_violation = max(max_violation, u - cfg.u_max)

    final_err = math.hypot(states[-1][0] - target[0], states[-1][1] - target[1])

    return iLQRResult(
        states=tuple(states),
        controls=tuple(controls),
        cost_history=tuple(cost_history),
        initial_cost=initial_cost,
        final_cost=cur_cost,
        iterations=iterations,
        accepted_iterations=accepted_iterations,
        converged=converged,
        final_mu=mu,
        max_control_violation=max_violation,
        final_state_error=final_err,
    )
