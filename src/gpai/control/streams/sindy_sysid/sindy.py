"""Wave 6 Stream 15: Noise-Robust SINDy (Sparse Identification of Nonlinear Dynamics).

Pure Python 3.12 stdlib implementation providing:
- 4th-order Runge-Kutta (RK4) trajectory integration (no Forward-Euler inverse crime)
- Savitzky-Golay polynomial smoothing and differentiation for noisy sensor data
- Sequentially Thresholded Least Squares (STLSQ) over the polynomial + control
  candidate library ``[1, x, v, u, x^2, x*v, v^2]`` via Gauss-Jordan normal equations.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Callable, Sequence


FEATURE_NAMES: tuple[str, ...] = ("1", "x", "v", "u", "x^2", "x*v", "v^2")


class SINDyConfigError(ValueError):
    """Raised when SINDy or Savitzky-Golay configuration or input data is invalid."""


@dataclass(frozen=True)
class SINDyConfig:
    """Configuration for Savitzky-Golay + STLSQ SINDy identification.

    Attributes:
        dt: Uniform sampling interval (seconds), must be strictly positive.
        threshold: Sparsity threshold ``lambda``; coefficients with ``|w| < threshold``
            are zeroed out during STLSQ iterations.
        max_iter: Maximum number of STLSQ thresholding/refit iterations.
        sg_window: Odd window length for Savitzky-Golay smoothing/differentiation.
        sg_poly_order: Polynomial degree for Savitzky-Golay (``1 <= poly_order < sg_window``).
        smooth_states: If True, denoise ``x`` and ``v`` with a 0th-order Savitzky-Golay
            filter before constructing the candidate feature library.
        trim_edges: Number of boundary samples to trim from each end before regression
            to avoid Savitzky-Golay edge variance. Defaults to ``sg_window // 2`` when None.
        ridge_alpha: Optional L2 regularization added to normal equations diagonal
            (default ``0.0`` for exact unregularized least squares).
    """

    dt: float
    threshold: float = 0.08
    max_iter: int = 10
    sg_window: int = 21
    sg_poly_order: int = 3
    smooth_states: bool = True
    trim_edges: int | None = None
    ridge_alpha: float = 0.0

    def __post_init__(self) -> None:
        if not math.isfinite(self.dt) or self.dt <= 0.0:
            raise SINDyConfigError(f"dt must be finite and > 0, got {self.dt}")
        if not math.isfinite(self.threshold) or self.threshold < 0.0:
            raise SINDyConfigError(
                f"threshold must be finite and >= 0, got {self.threshold}"
            )
        if self.max_iter < 1:
            raise SINDyConfigError(f"max_iter must be >= 1, got {self.max_iter}")
        if self.sg_window < 3 or self.sg_window % 2 == 0:
            raise SINDyConfigError(
                f"sg_window must be an odd integer >= 3, got {self.sg_window}"
            )
        if self.sg_poly_order < 1 or self.sg_poly_order >= self.sg_window:
            raise SINDyConfigError(
                f"sg_poly_order must satisfy 1 <= poly_order < sg_window, "
                f"got poly_order={self.sg_poly_order}, sg_window={self.sg_window}"
            )
        if self.trim_edges is not None and self.trim_edges < 0:
            raise SINDyConfigError(
                f"trim_edges must be >= 0 or None, got {self.trim_edges}"
            )
        if not math.isfinite(self.ridge_alpha) or self.ridge_alpha < 0.0:
            raise SINDyConfigError(
                f"ridge_alpha must be finite and >= 0, got {self.ridge_alpha}"
            )


@dataclass(frozen=True)
class SINDyResult:
    """Identified sparse governing equations for a 2nd-order state ``(x, v)`` with control ``u``."""

    feature_names: tuple[str, ...]
    dx_coeffs: tuple[float, ...]
    dv_coeffs: tuple[float, ...]
    dx_r2: float
    dv_r2: float
    dx_rmse: float
    dv_rmse: float
    dx_support: tuple[str, ...]
    dv_support: tuple[str, ...]
    num_samples_used: int

    def dx_dict(self) -> dict[str, float]:
        """Return mapping from feature name to identified ``dx/dt`` coefficient."""
        return dict(zip(self.feature_names, self.dx_coeffs))

    def dv_dict(self) -> dict[str, float]:
        """Return mapping from feature name to identified ``dv/dt`` coefficient."""
        return dict(zip(self.feature_names, self.dv_coeffs))

    def predict_derivatives(self, x: float, v: float, u: float) -> tuple[float, float]:
        """Evaluate identified ``(dx/dt, dv/dt)`` at state ``(x, v)`` and control ``u``."""
        feats = evaluate_candidate_library(x, v, u)
        dx = sum(c * f for c, f in zip(self.dx_coeffs, feats))
        dv = sum(c * f for c, f in zip(self.dv_coeffs, feats))
        return dx, dv

    def format_equations(self, precision: int = 4) -> tuple[str, str]:
        """Format identified sparse equations as human-readable strings."""
        return (
            f"dx/dt = {_format_linear_combination(self.feature_names, self.dx_coeffs, precision)}",
            f"dv/dt = {_format_linear_combination(self.feature_names, self.dv_coeffs, precision)}",
        )


def _format_linear_combination(
    names: Sequence[str], coeffs: Sequence[float], precision: int
) -> str:
    terms: list[str] = []
    for name, coef in zip(names, coeffs):
        if coef == 0.0:
            continue
        mag = f"{abs(coef):.{precision}f}"
        term = mag if name == "1" else f"{mag}*{name}"
        if not terms:
            terms.append(f"-{term}" if coef < 0.0 else term)
        else:
            sign = "-" if coef < 0.0 else "+"
            terms.append(f"{sign} {term}")
    return " ".join(terms) if terms else "0"


def evaluate_candidate_library(x: float, v: float, u: float) -> tuple[float, ...]:
    """Evaluate the candidate library ``[1, x, v, u, x^2, x*v, v^2]`` at a single point."""
    return (1.0, x, v, u, x * x, x * v, v * v)


# ---------------------------------------------------------------------------
# Pure-Python Linear Algebra (Gauss-Jordan Elimination & Normal Equations)
# ---------------------------------------------------------------------------


def solve_linear_system(a: Sequence[Sequence[float]], b: Sequence[float]) -> list[float]:
    """Solve ``A x = b`` via Gauss-Jordan elimination with partial pivoting."""
    n = len(a)
    if n == 0 or len(b) != n:
        raise SINDyConfigError("Matrix A and vector b must be non-empty with matching size")

    aug: list[list[float]] = []
    for i in range(n):
        row = a[i]
        if len(row) != n:
            raise SINDyConfigError("Matrix A must be square")
        aug.append([float(v) for v in row] + [float(b[i])])

    for col in range(n):
        pivot_row = max(range(col, n), key=lambda r: abs(aug[r][col]))
        pivot_val = aug[pivot_row][col]
        if abs(pivot_val) < 1e-12:
            raise SINDyConfigError("Linear system is singular or ill-conditioned")

        if pivot_row != col:
            aug[col], aug[pivot_row] = aug[pivot_row], aug[col]

        inv_pivot = 1.0 / aug[col][col]
        row_col = aug[col]
        for j in range(col, n + 1):
            row_col[j] *= inv_pivot

        for r in range(n):
            if r == col:
                continue
            factor = aug[r][col]
            if factor == 0.0:
                continue
            row_r = aug[r]
            for j in range(col, n + 1):
                row_r[j] -= factor * row_col[j]

    return [aug[i][n] for i in range(n)]


def solve_normal_equations(
    theta: Sequence[Sequence[float]],
    y: Sequence[float],
    ridge_alpha: float = 0.0,
) -> list[float]:
    """Solve least-squares ``min_w ||Theta w - y||_2^2 + alpha ||w||_2^2`` via normal equations."""
    m = len(theta)
    if m == 0 or len(y) != m:
        raise SINDyConfigError("theta and y must be non-empty with matching row counts")
    p = len(theta[0])
    if p == 0:
        raise SINDyConfigError("theta must have at least one feature column")

    gram = [[0.0] * p for _ in range(p)]
    rhs = [0.0] * p

    for row, yi in zip(theta, y):
        for j in range(p):
            rj = row[j]
            rhs[j] += rj * yi
            gram_j = gram[j]
            for k in range(j, p):
                gram_j[k] += rj * row[k]

    for j in range(p):
        gram[j][j] += ridge_alpha
        for k in range(j + 1, p):
            gram[k][j] = gram[j][k]

    return solve_linear_system(gram, rhs)


# ---------------------------------------------------------------------------
# RK4 Trajectory Integration (NO Forward-Euler Inverse Crime)
# ---------------------------------------------------------------------------


def rk4_step(
    rhs: Callable[[float, tuple[float, float], float], tuple[float, float]],
    t: float,
    state: tuple[float, float],
    dt: float,
    control_fn: Callable[[float], float],
) -> tuple[float, float]:
    """Advance a 2D continuous-time system one step using classical 4th-order Runge-Kutta."""
    x, v = state
    half_dt = 0.5 * dt

    u1 = control_fn(t)
    k1x, k1v = rhs(t, (x, v), u1)

    u_mid = control_fn(t + half_dt)
    k2x, k2v = rhs(t + half_dt, (x + half_dt * k1x, v + half_dt * k1v), u_mid)
    k3x, k3v = rhs(t + half_dt, (x + half_dt * k2x, v + half_dt * k2v), u_mid)

    u4 = control_fn(t + dt)
    k4x, k4v = rhs(t + dt, (x + dt * k3x, v + dt * k3v), u4)

    next_x = x + (dt / 6.0) * (k1x + 2.0 * k2x + 2.0 * k3x + k4x)
    next_v = v + (dt / 6.0) * (k1v + 2.0 * k2v + 2.0 * k3v + k4v)
    return next_x, next_v


def simulate_rk4(
    rhs: Callable[[float, tuple[float, float], float], tuple[float, float]],
    initial_state: tuple[float, float],
    dt: float,
    num_steps: int,
    control_fn: Callable[[float], float],
    t0: float = 0.0,
) -> tuple[list[float], list[float], list[float], list[float]]:
    """Simulate ``(x, v)`` over ``num_steps`` using RK4 and return ``(t, x, v, u)``."""
    if not math.isfinite(dt) or dt <= 0.0:
        raise SINDyConfigError(f"dt must be finite and > 0, got {dt}")
    if num_steps < 1:
        raise SINDyConfigError(f"num_steps must be >= 1, got {num_steps}")

    t_list: list[float] = [t0]
    x_list: list[float] = [float(initial_state[0])]
    v_list: list[float] = [float(initial_state[1])]
    u_list: list[float] = [float(control_fn(t0))]

    state = (float(initial_state[0]), float(initial_state[1]))
    for step in range(num_steps):
        t_curr = t0 + step * dt
        state = rk4_step(rhs, t_curr, state, dt, control_fn)
        t_next = t0 + (step + 1) * dt
        t_list.append(t_next)
        x_list.append(state[0])
        v_list.append(state[1])
        u_list.append(float(control_fn(t_next)))

    return t_list, x_list, v_list, u_list


def damped_oscillator_rhs(
    stiffness: float, damping: float, input_gain: float = 1.0
) -> Callable[[float, tuple[float, float], float], tuple[float, float]]:
    """Return RHS for ``dx/dt = v``, ``dv/dt = -stiffness*x - damping*v + input_gain*u``."""

    def _rhs(_t: float, state: tuple[float, float], u: float) -> tuple[float, float]:
        x, v = state
        return v, -stiffness * x - damping * v + input_gain * u

    return _rhs


def double_integrator_rhs(
    input_gain: float = 1.0,
) -> Callable[[float, tuple[float, float], float], tuple[float, float]]:
    """Return RHS for ``dx/dt = v``, ``dv/dt = input_gain*u``."""

    def _rhs(_t: float, state: tuple[float, float], u: float) -> tuple[float, float]:
        _x, v = state
        return v, input_gain * u

    return _rhs


# ---------------------------------------------------------------------------
# Savitzky-Golay Smoothing & Differentiation + Finite-Difference Baseline
# ---------------------------------------------------------------------------


def _invert_matrix(a: Sequence[Sequence[float]]) -> list[list[float]]:
    """Invert a small square matrix using Gauss-Jordan elimination."""
    n = len(a)
    inv_cols: list[list[float]] = []
    for col in range(n):
        e = [1.0 if r == col else 0.0 for r in range(n)]
        inv_cols.append(solve_linear_system(a, e))
    return [[inv_cols[c][r] for c in range(n)] for r in range(n)]


def _savitzky_golay_basis_projector(
    window_length: int, poly_order: int
) -> list[list[float]]:
    """Compute ``(V^T V)^{-1} V^T`` for integer offsets ``tau in [-m, ..., m]``.

    Multiplying this ``(poly_order + 1) x window_length`` matrix by a local window
    vector ``y`` yields the least-squares polynomial coefficients ``[c_0, ..., c_p]``
    such that ``p(tau) = sum_{j=0}^p c_j * tau^j``.
    """
    half = window_length // 2
    p = poly_order + 1
    taus = [float(k) for k in range(-half, half + 1)]

    # Vandermonde matrix V of shape (window_length, p)
    v_mat = [[tau**j for j in range(p)] for tau in taus]

    # Normal matrix G = V^T V of shape (p, p)
    gram = [[0.0] * p for _ in range(p)]
    for row in v_mat:
        for i in range(p):
            ri = row[i]
            for j in range(i, p):
                gram[i][j] += ri * row[j]
    for i in range(p):
        for j in range(i + 1, p):
            gram[j][i] = gram[i][j]

    gram_inv = _invert_matrix(gram)

    # Projector P = G^{-1} V^T of shape (p, window_length)
    proj = [[0.0] * window_length for _ in range(p)]
    for i in range(p):
        for k in range(window_length):
            proj[i][k] = sum(gram_inv[i][j] * v_mat[k][j] for j in range(p))
    return proj


def _eval_poly_deriv(coeffs: Sequence[float], tau: float, deriv: int, dt: float) -> float:
    """Evaluate the ``deriv``-th derivative of ``sum_j c_j * tau^j`` scaled by ``1 / dt^deriv``."""
    total = 0.0
    for j in range(deriv, len(coeffs)):
        # Falling factorial j * (j - 1) * ... * (j - deriv + 1)
        fall = 1.0
        for m in range(deriv):
            fall *= j - m
        total += coeffs[j] * fall * (tau ** (j - deriv))
    return total / (dt**deriv)


def savitzky_golay_derivative(
    values: Sequence[float],
    dt: float,
    window_length: int = 11,
    poly_order: int = 3,
    deriv: int = 1,
) -> list[float]:
    """Compute Savitzky-Golay smoothed values (``deriv=0``) or derivatives (``deriv>=1``).

    Interior points use the exact symmetric least-squares convolution kernel at
    ``tau = 0``; boundary points evaluate the end-window polynomial at their local
    offset ``tau``.
    """
    if not math.isfinite(dt) or dt <= 0.0:
        raise SINDyConfigError(f"dt must be finite and > 0, got {dt}")
    if window_length < 3 or window_length % 2 == 0:
        raise SINDyConfigError(
            f"window_length must be an odd integer >= 3, got {window_length}"
        )
    if poly_order < 0 or poly_order >= window_length:
        raise SINDyConfigError(
            f"poly_order must satisfy 0 <= poly_order < window_length, got {poly_order}"
        )
    if deriv < 0 or deriv > poly_order:
        raise SINDyConfigError(
            f"deriv must satisfy 0 <= deriv <= poly_order, got deriv={deriv}"
        )
    n = len(values)
    if n < window_length:
        raise SINDyConfigError(
            f"Input length ({n}) must be >= window_length ({window_length})"
        )

    half = window_length // 2
    proj = _savitzky_golay_basis_projector(window_length, poly_order)

    # Interior kernel for tau = 0 is simply (deriv! / dt^deriv) * proj[deriv]
    scale = math.factorial(deriv) / (dt**deriv)
    center_kernel = [scale * w for w in proj[deriv]]

    out = [0.0] * n

    # Left boundary: fit on values[0:window_length], evaluate at tau = i - half
    left_window = values[:window_length]
    left_coeffs = [
        sum(proj[j][k] * left_window[k] for k in range(window_length))
        for j in range(poly_order + 1)
    ]
    for i in range(half):
        out[i] = _eval_poly_deriv(left_coeffs, float(i - half), deriv, dt)

    # Interior points
    for i in range(half, n - half):
        start = i - half
        acc = 0.0
        for k in range(window_length):
            acc += center_kernel[k] * values[start + k]
        out[i] = acc

    # Right boundary: fit on values[n - window_length:n], evaluate at tau = i - (n - 1 - half)
    right_window = values[n - window_length :]
    right_coeffs = [
        sum(proj[j][k] * right_window[k] for k in range(window_length))
        for j in range(poly_order + 1)
    ]
    right_center = n - 1 - half
    for i in range(n - half, n):
        out[i] = _eval_poly_deriv(right_coeffs, float(i - right_center), deriv, dt)

    return out


def finite_difference_derivative(values: Sequence[float], dt: float) -> list[float]:
    """Compute raw 2nd-order central finite-difference derivative (1st-order at endpoints)."""
    if not math.isfinite(dt) or dt <= 0.0:
        raise SINDyConfigError(f"dt must be finite and > 0, got {dt}")
    n = len(values)
    if n < 2:
        raise SINDyConfigError("values must have length >= 2")

    out = [0.0] * n
    out[0] = (values[1] - values[0]) / dt
    inv_2dt = 0.5 / dt
    for i in range(1, n - 1):
        out[i] = (values[i + 1] - values[i - 1]) * inv_2dt
    out[n - 1] = (values[n - 1] - values[n - 2]) / dt
    return out


# ---------------------------------------------------------------------------
# STLSQ Sparse Regression & End-to-End SINDy Fit
# ---------------------------------------------------------------------------


def _stlsq_single_target(
    theta: Sequence[Sequence[float]],
    y: Sequence[float],
    threshold: float,
    max_iter: int,
    ridge_alpha: float,
) -> list[float]:
    """Run Sequentially Thresholded Least Squares (STLSQ) for a single target derivative."""
    p = len(theta[0])
    xi = solve_normal_equations(theta, y, ridge_alpha=ridge_alpha)
    prev_active = [True] * p

    for _ in range(max_iter):
        active = [abs(w) >= threshold for w in xi]
        if not any(active):
            return [0.0] * p
        if active == prev_active:
            break

        active_indices = [j for j, is_on in enumerate(active) if is_on]
        theta_sub = [[row[j] for j in active_indices] for row in theta]
        xi_sub = solve_normal_equations(theta_sub, y, ridge_alpha=ridge_alpha)

        new_xi = [0.0] * p
        for idx, val in zip(active_indices, xi_sub):
            new_xi[idx] = val

        xi = new_xi
        prev_active = active

    # Zero out any residual sub-threshold entries cleanly
    return [0.0 if abs(w) < threshold else w for w in xi]


def _regression_metrics(
    theta: Sequence[Sequence[float]], y: Sequence[float], coeffs: Sequence[float]
) -> tuple[float, float]:
    """Compute ``(rmse, r2)`` for predictions ``Theta @ coeffs`` against target ``y``."""
    m = len(y)
    mean_y = sum(y) / m
    ss_res = 0.0
    ss_tot = 0.0
    for row, yi in zip(theta, y):
        pred = sum(c * v for c, v in zip(coeffs, row))
        err = yi - pred
        ss_res += err * err
        diff = yi - mean_y
        ss_tot += diff * diff

    rmse = math.sqrt(ss_res / m)
    r2 = 1.0 - (ss_res / ss_tot) if ss_tot > 1e-15 else (1.0 if ss_res <= 1e-15 else 0.0)
    return rmse, r2


def fit_sindy_stlsq(
    x: Sequence[float],
    v: Sequence[float],
    u: Sequence[float],
    config: SINDyConfig,
) -> SINDyResult:
    """Identify sparse governing equations for ``(x, v)`` under control ``u`` via STLSQ.

    Steps:
        1. Estimate ``dx/dt`` and ``dv/dt`` via Savitzky-Golay polynomial differentiation.
        2. Optionally smooth ``x`` and ``v`` via 0th-order Savitzky-Golay filtering to
           prevent errors-in-variables bias in nonlinear candidate terms.
        3. Trim boundary samples and construct the candidate library
           ``[1, x, v, u, x^2, x*v, v^2]``.
        4. Fit sparse coefficient vectors using Sequentially Thresholded Least Squares
           solved via pure-Python Gauss-Jordan normal equations.
    """
    n = len(x)
    if len(v) != n or len(u) != n:
        raise SINDyConfigError(
            f"x, v, and u must have identical lengths, got {n}, {len(v)}, {len(u)}"
        )
    if n < config.sg_window:
        raise SINDyConfigError(
            f"Trajectory length ({n}) must be >= sg_window ({config.sg_window})"
        )

    dx = savitzky_golay_derivative(
        x,
        config.dt,
        window_length=config.sg_window,
        poly_order=config.sg_poly_order,
        deriv=1,
    )
    dv = savitzky_golay_derivative(
        v,
        config.dt,
        window_length=config.sg_window,
        poly_order=config.sg_poly_order,
        deriv=1,
    )

    if config.smooth_states:
        x_feat = savitzky_golay_derivative(
            x,
            config.dt,
            window_length=config.sg_window,
            poly_order=config.sg_poly_order,
            deriv=0,
        )
        v_feat = savitzky_golay_derivative(
            v,
            config.dt,
            window_length=config.sg_window,
            poly_order=config.sg_poly_order,
            deriv=0,
        )
    else:
        x_feat = [float(val) for val in x]
        v_feat = [float(val) for val in v]

    trim = config.sg_window // 2 if config.trim_edges is None else config.trim_edges
    start = trim
    end = n - trim
    if end - start < len(FEATURE_NAMES):
        raise SINDyConfigError(
            f"Not enough interior samples ({end - start}) after trimming {trim} "
            f"from each end; need at least {len(FEATURE_NAMES)}"
        )

    theta = [
        list(evaluate_candidate_library(x_feat[i], v_feat[i], float(u[i])))
        for i in range(start, end)
    ]
    dx_slice = dx[start:end]
    dv_slice = dv[start:end]

    dx_coeffs = _stlsq_single_target(
        theta,
        dx_slice,
        threshold=config.threshold,
        max_iter=config.max_iter,
        ridge_alpha=config.ridge_alpha,
    )
    dv_coeffs = _stlsq_single_target(
        theta,
        dv_slice,
        threshold=config.threshold,
        max_iter=config.max_iter,
        ridge_alpha=config.ridge_alpha,
    )

    dx_rmse, dx_r2 = _regression_metrics(theta, dx_slice, dx_coeffs)
    dv_rmse, dv_r2 = _regression_metrics(theta, dv_slice, dv_coeffs)

    dx_support = tuple(
        name for name, coef in zip(FEATURE_NAMES, dx_coeffs) if coef != 0.0
    )
    dv_support = tuple(
        name for name, coef in zip(FEATURE_NAMES, dv_coeffs) if coef != 0.0
    )

    return SINDyResult(
        feature_names=FEATURE_NAMES,
        dx_coeffs=tuple(dx_coeffs),
        dv_coeffs=tuple(dv_coeffs),
        dx_r2=dx_r2,
        dv_r2=dv_r2,
        dx_rmse=dx_rmse,
        dv_rmse=dv_rmse,
        dx_support=dx_support,
        dv_support=dv_support,
        num_samples_used=end - start,
    )
