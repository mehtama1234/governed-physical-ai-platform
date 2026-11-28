"""Wave 1 Stream 09: Pure-Python Discrete Algebraic Riccati Equation (DARE) LQR solver."""

from gpai.control.streams.riccati_lqr.solver import (
    LQRResult,
    Matrix,
    RiccatiSolverError,
    dare_residual,
    double_integrator_matrices,
    mat_inv_gauss_jordan,
    mat_mul,
    mat_transpose,
    solve_dare,
    spectral_radius_2x2_or_power,
)

__all__ = [
    "LQRResult",
    "Matrix",
    "RiccatiSolverError",
    "dare_residual",
    "double_integrator_matrices",
    "mat_inv_gauss_jordan",
    "mat_mul",
    "mat_transpose",
    "solve_dare",
    "spectral_radius_2x2_or_power",
]
