"""Pure-Python Discrete Algebraic Riccati Equation (DARE) LQR solver.

Implements exact small-matrix linear algebra (Gauss-Jordan inversion with partial
pivoting, Cholesky positive-definiteness checks, Jacobi symmetric eigensolver for
positive-semidefiniteness checks, and iterative DARE fixed-point convergence) with
zero third-party dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Sequence

Matrix = tuple[tuple[float, ...], ...]
_MutableMatrix = list[list[float]]


class RiccatiSolverError(ValueError):
    """Raised when DARE inputs are invalid, singular, divergent, or unstable."""


@dataclass(frozen=True)
class LQRResult:
    """Result of solving the discrete-time infinite-horizon LQR DARE."""

    P: Matrix
    K: Matrix
    A_cl: Matrix
    spectral_radius: float
    iterations: int
    dare_residual: float
    converged: bool = True

    def control_action(self, state: Sequence[float]) -> tuple[float, ...]:
        """Compute optimal state-feedback control u = -K @ x."""
        n = len(self.K[0])
        if len(state) != n:
            raise ValueError(f"Expected state of dimension {n}, got {len(state)}")
        return tuple(
            -sum(self.K[i][j] * float(state[j]) for j in range(n))
            for i in range(len(self.K))
        )


def _to_mutable_matrix(raw: Sequence[Sequence[float]], name: str) -> _MutableMatrix:
    if not raw:
        raise RiccatiSolverError(f"Matrix {name} must be non-empty")
    cols = len(raw[0])
    if cols == 0:
        raise RiccatiSolverError(f"Matrix {name} must have at least one column")
    out: _MutableMatrix = []
    for r_idx, row in enumerate(raw):
        if len(row) != cols:
            raise RiccatiSolverError(
                f"Matrix {name} row {r_idx} has length {len(row)}, expected {cols}"
            )
        parsed_row: list[float] = []
        for c_idx, val in enumerate(row):
            fval = float(val)
            if not math.isfinite(fval):
                raise RiccatiSolverError(
                    f"Matrix {name}[{r_idx}][{c_idx}] is not finite: {val!r}"
                )
            parsed_row.append(fval)
        out.append(parsed_row)
    return out


def _freeze(mat: Sequence[Sequence[float]]) -> Matrix:
    return tuple(tuple(float(v) for v in row) for row in mat)


def mat_transpose(mat: Sequence[Sequence[float]]) -> _MutableMatrix:
    rows = len(mat)
    cols = len(mat[0])
    return [[float(mat[r][c]) for r in range(rows)] for c in range(cols)]


def mat_mul(left: Sequence[Sequence[float]], right: Sequence[Sequence[float]]) -> _MutableMatrix:
    m = len(left)
    k = len(left[0])
    if len(right) != k:
        raise RiccatiSolverError(
            f"Incompatible matrix dimensions for multiplication: "
            f"({m}, {k}) @ ({len(right)}, {len(right[0])})"
        )
    n = len(right[0])
    out: _MutableMatrix = [[0.0] * n for _ in range(m)]
    for i in range(m):
        left_i = left[i]
        out_i = out[i]
        for p in range(k):
            a_ip = left_i[p]
            if a_ip == 0.0:
                continue
            right_p = right[p]
            for j in range(n):
                out_i[j] += a_ip * right_p[j]
    return out


def mat_add(left: Sequence[Sequence[float]], right: Sequence[Sequence[float]]) -> _MutableMatrix:
    return [
        [left[i][j] + right[i][j] for j in range(len(left[0]))]
        for i in range(len(left))
    ]


def mat_sub(left: Sequence[Sequence[float]], right: Sequence[Sequence[float]]) -> _MutableMatrix:
    return [
        [left[i][j] - right[i][j] for j in range(len(left[0]))]
        for i in range(len(left))
    ]


def mat_symmetrize(mat: Sequence[Sequence[float]]) -> _MutableMatrix:
    n = len(mat)
    return [
        [0.5 * (mat[i][j] + mat[j][i]) for j in range(n)]
        for i in range(n)
    ]


def mat_max_abs_diff(
    left: Sequence[Sequence[float]], right: Sequence[Sequence[float]]
) -> float:
    max_diff = 0.0
    for i in range(len(left)):
        for j in range(len(left[0])):
            d = abs(left[i][j] - right[i][j])
            if d > max_diff:
                max_diff = d
    return max_diff


def mat_inv_gauss_jordan(
    mat: Sequence[Sequence[float]],
    *,
    pivot_tol: float = 1e-12,
) -> _MutableMatrix:
    """Invert a square n x n matrix using Gauss-Jordan elimination with partial pivoting."""
    n = len(mat)
    if n == 0 or any(len(row) != n for row in mat):
        raise RiccatiSolverError("Matrix inversion requires a non-empty square matrix")

    aug: _MutableMatrix = [
        [float(mat[i][j]) for j in range(n)]
        + [1.0 if i == j else 0.0 for j in range(n)]
        for i in range(n)
    ]

    for col in range(n):
        pivot_row = col
        pivot_abs = abs(aug[col][col])
        for row in range(col + 1, n):
            cand = abs(aug[row][col])
            if cand > pivot_abs:
                pivot_abs = cand
                pivot_row = row

        if pivot_abs <= pivot_tol or not math.isfinite(pivot_abs):
            raise RiccatiSolverError(
                f"Singular or ill-conditioned matrix during Gauss-Jordan inversion "
                f"(pivot={pivot_abs:.3e})"
            )

        if pivot_row != col:
            aug[col], aug[pivot_row] = aug[pivot_row], aug[col]

        pivot_val = aug[col][col]
        inv_pivot = 1.0 / pivot_val
        row_col = aug[col]
        for j in range(2 * n):
            row_col[j] *= inv_pivot

        for row in range(n):
            if row == col:
                continue
            factor = aug[row][col]
            if factor == 0.0:
                continue
            target_row = aug[row]
            for j in range(2 * n):
                target_row[j] -= factor * row_col[j]

    return [row[n:] for row in aug]


def _validate_symmetric(mat: _MutableMatrix, name: str, sym_tol: float) -> None:
    n = len(mat)
    for i in range(n):
        for j in range(i + 1, n):
            if abs(mat[i][j] - mat[j][i]) > sym_tol:
                raise RiccatiSolverError(
                    f"Matrix {name} must be symmetric: "
                    f"{name}[{i}][{j}]={mat[i][j]} != {name}[{j}][{i}]={mat[j][i]}"
                )


def _validate_positive_definite(mat: _MutableMatrix, name: str, pd_tol: float) -> None:
    """Verify strict positive definiteness via Cholesky factorization."""
    n = len(mat)
    sym = mat_symmetrize(mat)
    chol: _MutableMatrix = [[0.0] * n for _ in range(n)]
    for i in range(n):
        for j in range(i + 1):
            accum = sum(chol[i][k] * chol[j][k] for k in range(j))
            if i == j:
                diag = sym[i][i] - accum
                if diag <= pd_tol or not math.isfinite(diag):
                    raise RiccatiSolverError(
                        f"Matrix {name} must be positive definite (Cholesky pivot {i} = {diag:.3e})"
                    )
                chol[i][i] = math.sqrt(diag)
            else:
                chol[i][j] = (sym[i][j] - accum) / chol[j][j]


def _symmetric_eigenvalues_jacobi(
    mat: _MutableMatrix,
    *,
    max_sweeps: int = 100,
    tol: float = 1e-12,
) -> list[float]:
    """Compute all eigenvalues of a symmetric n x n matrix via Jacobi rotations."""
    n = len(mat)
    if n == 1:
        return [mat[0][0]]

    a = mat_symmetrize(mat)
    for _ in range(max_sweeps):
        max_off = 0.0
        p = 0
        q = 1
        for i in range(n):
            for j in range(i + 1, n):
                v = abs(a[i][j])
                if v > max_off:
                    max_off = v
                    p, q = i, j
        if max_off <= tol:
            break

        app = a[p][p]
        aqq = a[q][q]
        apq = a[p][q]
        tau = (aqq - app) / (2.0 * apq)
        if tau >= 0.0:
            t = 1.0 / (tau + math.hypot(1.0, tau))
        else:
            t = -1.0 / (-tau + math.hypot(1.0, tau))
        c = 1.0 / math.hypot(1.0, t)
        s = t * c

        a[p][p] = app - t * apq
        a[q][q] = aqq + t * apq
        a[p][q] = 0.0
        a[q][p] = 0.0

        for k in range(n):
            if k == p or k == q:
                continue
            akp = a[k][p]
            akq = a[k][q]
            new_kp = c * akp - s * akq
            new_kq = s * akp + c * akq
            a[k][p] = new_kp
            a[p][k] = new_kp
            a[k][q] = new_kq
            a[q][k] = new_kq

    return [a[i][i] for i in range(n)]


def _validate_positive_semidefinite(mat: _MutableMatrix, name: str, psd_tol: float) -> None:
    """Verify positive semidefiniteness via symmetric Jacobi eigenvalues."""
    eigs = _symmetric_eigenvalues_jacobi(mat)
    min_eig = min(eigs)
    if min_eig < -psd_tol:
        raise RiccatiSolverError(
            f"Matrix {name} must be positive semidefinite (min eigenvalue = {min_eig:.3e})"
        )


def _mat_vec_mul(mat: Sequence[Sequence[float]], vec: Sequence[float]) -> list[float]:
    return [
        sum(row[j] * vec[j] for j in range(len(vec)))
        for row in mat
    ]


def _vec_norm(vec: Sequence[float]) -> float:
    return math.sqrt(sum(v * v for v in vec))


def spectral_radius_2x2_or_power(
    matrix: Sequence[Sequence[float]],
    *,
    max_iters: int = 500,
    tol: float = 1e-10,
) -> float:
    """Compute the spectral radius rho(M) = max_i |lambda_i(M)|.

    Uses exact closed-form formulas for 1x1 and 2x2 matrices (including complex
    conjugate eigenvalue pairs), and multi-start power iteration with geometric
    growth estimation for arbitrary n x n (n >= 3) matrices.
    """
    m = _to_mutable_matrix(matrix, "M")
    n = len(m)
    if any(len(row) != n for row in m):
        raise RiccatiSolverError("Spectral radius requires a square matrix")

    if n == 1:
        return abs(m[0][0])

    if n == 2:
        tr = m[0][0] + m[1][1]
        det = m[0][0] * m[1][1] - m[0][1] * m[1][0]
        disc = tr * tr - 4.0 * det
        if disc >= 0.0:
            sqrt_disc = math.sqrt(disc)
            lam1 = 0.5 * (tr + sqrt_disc)
            lam2 = 0.5 * (tr - sqrt_disc)
            return max(abs(lam1), abs(lam2))
        # Complex conjugate pair: |tr/2 +/- i*sqrt(-disc)/2| = sqrt(det)
        return math.sqrt(max(0.0, det))

    # For n >= 3, run power iteration from standard basis vectors plus an all-ones
    # seed so decoupled invariant subspaces cannot hide a larger eigenvalue.
    seeds: list[list[float]] = [
        [1.0 if j == i else 0.0 for j in range(n)] for i in range(n)
    ]
    seeds.append([1.0 / math.sqrt(n)] * n)

    best_rho = 0.0
    burn_in = max(20, max_iters // 4)

    for seed in seeds:
        v = list(seed)
        prev_ratio = 0.0
        converged_real = False
        log_sum = 0.0
        log_count = 0

        for it in range(1, max_iters + 1):
            w = _mat_vec_mul(m, v)
            norm_w = _vec_norm(w)
            if not math.isfinite(norm_w):
                return float("inf")
            if norm_w == 0.0:
                prev_ratio = 0.0
                converged_real = True
                break

            inv_norm = 1.0 / norm_w
            v_next = [x * inv_norm for x in w]

            if it > burn_in:
                log_sum += math.log(norm_w)
                log_count += 1

            # Check if dominant direction converged (up to sign flip for negative real eigenvalue)
            dot = sum(v_next[j] * v[j] for j in range(n))
            if abs(abs(dot) - 1.0) <= tol and abs(norm_w - prev_ratio) <= tol * max(1.0, norm_w):
                prev_ratio = norm_w
                converged_real = True
                break

            prev_ratio = norm_w
            v = v_next

        if converged_real:
            est = prev_ratio
        elif log_count > 0:
            # Geometric mean of step norms converges to |lambda_max| even for
            # complex conjugate dominant eigenvalues that rotate in a 2D plane.
            est = math.exp(log_sum / log_count)
        else:
            est = prev_ratio

        if est > best_rho:
            best_rho = est

    return best_rho


def dare_residual(
    A: Sequence[Sequence[float]],
    B: Sequence[Sequence[float]],
    Q: Sequence[Sequence[float]],
    R: Sequence[Sequence[float]],
    P: Sequence[Sequence[float]],
) -> float:
    """Compute max-abs fixed-point residual of the DARE equation for candidate P."""
    a = _to_mutable_matrix(A, "A")
    b = _to_mutable_matrix(B, "B")
    q = _to_mutable_matrix(Q, "Q")
    r = _to_mutable_matrix(R, "R")
    p = _to_mutable_matrix(P, "P")

    at = mat_transpose(a)
    bt = mat_transpose(b)

    at_p = mat_mul(at, p)
    at_p_a = mat_mul(at_p, a)
    at_p_b = mat_mul(at_p, b)

    bt_p = mat_mul(bt, p)
    bt_p_b = mat_mul(bt_p, b)
    bt_p_a = mat_mul(bt_p, a)

    s = mat_add(r, bt_p_b)
    s_inv = mat_inv_gauss_jordan(s)
    k = mat_mul(s_inv, bt_p_a)
    p_rhs = mat_sub(mat_add(q, at_p_a), mat_mul(at_p_b, k))
    return mat_max_abs_diff(p, p_rhs)


def double_integrator_matrices(
    *,
    dt: float = 0.05,
    damping: float = 0.10,
) -> tuple[Matrix, Matrix]:
    """Build discrete-time (A, B) matrices for the damped 1D double-integrator.

    Matches ``gpai.control.surrogate.PhysicsSurrogate``:
        x_{k+1} = x_k + dt * v_k + 0.5 * dt^2 * u_k
        v_{k+1} = (1 - damping * dt) * v_k + dt * u_k
    """
    if dt <= 0.0 or not math.isfinite(dt):
        raise ValueError(f"dt must be positive and finite, got {dt!r}")
    if damping < 0.0 or not math.isfinite(damping):
        raise ValueError(f"damping must be non-negative and finite, got {damping!r}")
    a: Matrix = (
        (1.0, dt),
        (0.0, 1.0 - damping * dt),
    )
    b: Matrix = (
        (0.5 * dt * dt,),
        (dt,),
    )
    return a, b


def solve_dare(
    A: Sequence[Sequence[float]],
    B: Sequence[Sequence[float]],
    Q: Sequence[Sequence[float]],
    R: Sequence[Sequence[float]],
    *,
    max_iters: int = 2000,
    tol: float = 1e-10,
    sym_tol: float = 1e-9,
    pd_tol: float = 1e-12,
    psd_tol: float = 1e-10,
) -> LQRResult:
    """Solve the Discrete Algebraic Riccati Equation (DARE) for infinite-horizon LQR.

    Solves:
        P = Q + A^T P A - A^T P B (R + B^T P B)^{-1} B^T P A
        K = (R + B^T P B)^{-1} B^T P A
        A_cl = A - B K

    Validates matrix dimensions, symmetry/PSD of Q, symmetry/PD of R, convergence
    within ``max_iters``, and Schur stability (spectral radius of A_cl < 1.0).
    """
    if max_iters < 1:
        raise RiccatiSolverError(f"max_iters must be >= 1, got {max_iters}")
    if tol <= 0.0 or not math.isfinite(tol):
        raise RiccatiSolverError(f"tol must be positive and finite, got {tol!r}")

    a = _to_mutable_matrix(A, "A")
    b = _to_mutable_matrix(B, "B")
    q = _to_mutable_matrix(Q, "Q")
    r = _to_mutable_matrix(R, "R")

    n = len(a)
    if len(a[0]) != n:
        raise RiccatiSolverError(f"A must be square, got ({n}, {len(a[0])})")
    if len(b) != n:
        raise RiccatiSolverError(
            f"B row count ({len(b)}) must match state dimension n={n}"
        )
    m = len(b[0])
    if len(q) != n or len(q[0]) != n:
        raise RiccatiSolverError(
            f"Q must be ({n}, {n}), got ({len(q)}, {len(q[0])})"
        )
    if len(r) != m or len(r[0]) != m:
        raise RiccatiSolverError(
            f"R must be ({m}, {m}), got ({len(r)}, {len(r[0])})"
        )

    _validate_symmetric(q, "Q", sym_tol)
    _validate_symmetric(r, "R", sym_tol)
    _validate_positive_definite(r, "R", pd_tol)
    _validate_positive_semidefinite(q, "Q", psd_tol)

    q_sym = mat_symmetrize(q)
    r_sym = mat_symmetrize(r)
    at = mat_transpose(a)
    bt = mat_transpose(b)

    p: _MutableMatrix = [list(row) for row in q_sym]
    converged = False
    iters_done = 0
    last_diff = float("inf")
    overflow_limit = 1e100

    for it in range(1, max_iters + 1):
        iters_done = it
        at_p = mat_mul(at, p)
        at_p_a = mat_mul(at_p, a)
        at_p_b = mat_mul(at_p, b)

        bt_p = mat_mul(bt, p)
        bt_p_b = mat_mul(bt_p, b)
        bt_p_a = mat_mul(bt_p, a)

        s = mat_symmetrize(mat_add(r_sym, bt_p_b))
        s_inv = mat_inv_gauss_jordan(s)
        k = mat_mul(s_inv, bt_p_a)
        p_next = mat_symmetrize(mat_sub(mat_add(q_sym, at_p_a), mat_mul(at_p_b, k)))

        for row in p_next:
            for val in row:
                if not math.isfinite(val) or abs(val) > overflow_limit:
                    raise RiccatiSolverError(
                        f"DARE iteration diverged at step {it}; "
                        f"system (A, B) may be uncontrollable or unstabilizable"
                    )

        last_diff = mat_max_abs_diff(p_next, p)
        p = p_next
        if last_diff < tol:
            converged = True
            break

    if not converged:
        raise RiccatiSolverError(
            f"DARE did not converge within {max_iters} iterations "
            f"(final max-abs diff={last_diff:.3e}, tol={tol:.3e}); "
            f"system may be unstabilizable or require more iterations"
        )

    # Final gain K, closed-loop matrix A_cl, DARE residual, and spectral radius
    bt_p = mat_mul(bt, p)
    s = mat_symmetrize(mat_add(r_sym, mat_mul(bt_p, b)))
    s_inv = mat_inv_gauss_jordan(s)
    k_final = mat_mul(s_inv, mat_mul(bt_p, a))
    a_cl = mat_sub(a, mat_mul(b, k_final))

    rho = spectral_radius_2x2_or_power(a_cl)
    if not math.isfinite(rho) or rho >= 1.0:
        raise RiccatiSolverError(
            f"Closed-loop matrix A_cl is not Schur-stable "
            f"(spectral_radius={rho:.6f} >= 1.0); "
            f"system (A, B) is likely uncontrollable or unstabilizable"
        )

    res = dare_residual(a, b, q_sym, r_sym, p)
    return LQRResult(
        P=_freeze(p),
        K=_freeze(k_final),
        A_cl=_freeze(a_cl),
        spectral_radius=rho,
        iterations=iters_done,
        dare_residual=res,
        converged=True,
    )
