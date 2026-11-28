"""Wave 6 Stream 15: Noise-Robust SINDy System Identification."""

from gpai.control.streams.sindy_sysid.sindy import (
    FEATURE_NAMES,
    SINDyConfig,
    SINDyConfigError,
    SINDyResult,
    damped_oscillator_rhs,
    double_integrator_rhs,
    evaluate_candidate_library,
    finite_difference_derivative,
    fit_sindy_stlsq,
    rk4_step,
    savitzky_golay_derivative,
    simulate_rk4,
    solve_linear_system,
    solve_normal_equations,
)

__all__ = [
    "FEATURE_NAMES",
    "SINDyConfig",
    "SINDyConfigError",
    "SINDyResult",
    "damped_oscillator_rhs",
    "double_integrator_rhs",
    "evaluate_candidate_library",
    "finite_difference_derivative",
    "fit_sindy_stlsq",
    "rk4_step",
    "savitzky_golay_derivative",
    "simulate_rk4",
    "solve_linear_system",
    "solve_normal_equations",
]
