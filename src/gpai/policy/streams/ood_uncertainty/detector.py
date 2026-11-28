"""Wave 7 Stream 07: State Out-of-Distribution (OOD) & ensemble uncertainty estimator.

Pure Python 3.12 stdlib implementation providing fail-closed operational mode
gating ("autonomous" vs. "supervised") for physical-AI policies using:

1. Exact Mahalanobis distance over in-distribution calibration states:
   d_M(x) = sqrt((x - mu)^T * Sigma^{-1} * (x - mu))
   where Sigma = Cov(X_cal) + cov_reg * I is inverted via pure-Python
   Gauss-Jordan elimination with partial pivoting.
2. Ensemble action disagreement standard deviation across M policy heads.
3. Fail-closed safety gating: triggers ``recommended_mode="supervised"`` and
   ``is_ood=True`` whenever d_M(x) > d_max, ensemble_std > std_max, or any
   state / action element is non-finite (NaN or +/-Inf).
"""

from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Callable, Sequence

PolicyHead = Callable[[Sequence[float]], Sequence[float] | float]


def _is_finite_number(value: object) -> bool:
    """Return True iff value is a real int/float (excluding bool) and finite."""
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def _all_finite(values: Sequence[object]) -> bool:
    """Return True iff every element in values is a finite real number."""
    return all(_is_finite_number(v) for v in values)


def invert_matrix_gauss_jordan(
    matrix: Sequence[Sequence[float]],
    *,
    pivot_tol: float = 1e-12,
) -> list[list[float]]:
    """Invert a square matrix using pure-Python Gauss-Jordan with partial pivoting.

    Args:
        matrix: Non-empty d x d matrix of finite real numbers.
        pivot_tol: Minimum absolute pivot magnitude before raising ValueError.

    Returns:
        The d x d inverse matrix as a list of lists of floats.

    Raises:
        ValueError: If matrix is empty, non-square, contains non-finite entries,
            or is singular / nearly singular within ``pivot_tol``.
    """
    dim = len(matrix)
    if dim == 0:
        raise ValueError("Cannot invert an empty matrix.")

    aug: list[list[float]] = []
    for i, row in enumerate(matrix):
        if len(row) != dim:
            raise ValueError(
                f"Matrix must be square ({dim}x{dim}), row {i} has length {len(row)}."
            )
        if not _all_finite(row):
            raise ValueError(f"Matrix row {i} contains non-finite values.")
        identity_row = [1.0 if i == j else 0.0 for j in range(dim)]
        aug.append([float(v) for v in row] + identity_row)

    width = 2 * dim
    for col in range(dim):
        # Partial pivoting for numerical stability.
        pivot_row = col
        pivot_abs = abs(aug[col][col])
        for candidate in range(col + 1, dim):
            val_abs = abs(aug[candidate][col])
            if val_abs > pivot_abs:
                pivot_abs = val_abs
                pivot_row = candidate

        if pivot_abs <= pivot_tol:
            raise ValueError(
                f"Matrix is singular or nearly singular at column {col} "
                f"(|pivot|={pivot_abs:.3e} <= {pivot_tol:.3e})."
            )

        if pivot_row != col:
            aug[col], aug[pivot_row] = aug[pivot_row], aug[col]

        pivot_val = aug[col][col]
        inv_pivot = 1.0 / pivot_val
        pivot_row_data = aug[col]
        for c in range(col, width):
            pivot_row_data[c] *= inv_pivot

        for r in range(dim):
            if r == col:
                continue
            factor = aug[r][col]
            if factor == 0.0:
                continue
            target_row = aug[r]
            target_row[col] = 0.0
            for c in range(col + 1, width):
                target_row[c] -= factor * pivot_row_data[c]

    return [row[dim:] for row in aug]


@dataclass(frozen=True)
class OODConfig:
    """Configuration thresholds for OOD and ensemble uncertainty gating."""

    d_max: float = 3.0
    std_max: float = 0.25
    cov_reg: float = 1e-6
    unbiased_cov: bool = True
    unbiased_std: bool = False

    def __post_init__(self) -> None:
        for name in ("d_max", "std_max", "cov_reg"):
            val = getattr(self, name)
            if not _is_finite_number(val):
                raise ValueError(f"{name} must be a finite number, got {val!r}")
        if self.d_max < 0.0:
            raise ValueError(f"d_max must be >= 0.0, got {self.d_max}")
        if self.std_max < 0.0:
            raise ValueError(f"std_max must be >= 0.0, got {self.std_max}")
        if self.cov_reg <= 0.0:
            raise ValueError(f"cov_reg must be > 0.0, got {self.cov_reg}")


@dataclass(frozen=True)
class OODVerdict:
    """Result of OOD and ensemble uncertainty evaluation for a single state."""

    is_ood: bool
    recommended_mode: str
    mahalanobis_distance: float
    ensemble_std: float = 0.0
    per_dim_std: tuple[float, ...] = ()
    reasons: tuple[str, ...] = ()


class MahalanobisOODDetector:
    """Exact Mahalanobis-distance OOD detector with regularized covariance inverse."""

    def __init__(self, config: OODConfig | None = None) -> None:
        self._config: OODConfig = config if config is not None else OODConfig()
        self._dim: int = 0
        self._mean: tuple[float, ...] = ()
        self._cov: tuple[tuple[float, ...], ...] = ()
        self._inv_cov: tuple[tuple[float, ...], ...] = ()
        self._fitted: bool = False

    @property
    def config(self) -> OODConfig:
        return self._config

    @property
    def is_fitted(self) -> bool:
        return self._fitted

    @property
    def dim(self) -> int:
        return self._dim

    @property
    def mean(self) -> tuple[float, ...]:
        self._require_fitted()
        return self._mean

    @property
    def cov(self) -> tuple[tuple[float, ...], ...]:
        self._require_fitted()
        return self._cov

    @property
    def inv_cov(self) -> tuple[tuple[float, ...], ...]:
        self._require_fitted()
        return self._inv_cov

    def _require_fitted(self) -> None:
        if not self._fitted:
            raise RuntimeError("MahalanobisOODDetector must be fitted before use.")

    def fit(
        self, calibration_states: Sequence[Sequence[float]]
    ) -> MahalanobisOODDetector:
        """Fit mean and regularized inverse covariance from in-distribution states.

        Args:
            calibration_states: Non-empty sequence of equal-length finite state vectors.

        Returns:
            self (for method chaining).

        Raises:
            ValueError: If calibration_states is empty, has zero-length vectors,
                inconsistent dimensions, or any non-finite value.
        """
        n_samples = len(calibration_states)
        if n_samples == 0:
            raise ValueError("calibration_states must be non-empty.")

        dim = len(calibration_states[0])
        if dim == 0:
            raise ValueError("State vectors must have dimension >= 1.")

        rows: list[list[float]] = []
        for idx, state in enumerate(calibration_states):
            if len(state) != dim:
                raise ValueError(
                    f"Inconsistent state dimension at index {idx}: "
                    f"expected {dim}, got {len(state)}."
                )
            if not _all_finite(state):
                raise ValueError(
                    f"Calibration state at index {idx} contains non-finite values."
                )
            rows.append([float(v) for v in state])

        # Compute sample mean mu.
        mean = [0.0] * dim
        for row in rows:
            for j in range(dim):
                mean[j] += row[j]
        inv_n = 1.0 / n_samples
        for j in range(dim):
            mean[j] *= inv_n

        # Compute regularized covariance Sigma = Cov(X) + cov_reg * I.
        cov = [[0.0] * dim for _ in range(dim)]
        if n_samples > 1:
            denom = float(n_samples - 1) if self._config.unbiased_cov else float(n_samples)
            inv_denom = 1.0 / denom
            for row in rows:
                diff = [row[j] - mean[j] for j in range(dim)]
                for j in range(dim):
                    dj = diff[j]
                    cov_j = cov[j]
                    for k in range(j, dim):
                        cov_j[k] += dj * diff[k]
            for j in range(dim):
                for k in range(j, dim):
                    val = cov[j][k] * inv_denom
                    cov[j][k] = val
                    cov[k][j] = val

        reg = self._config.cov_reg
        for j in range(dim):
            cov[j][j] += reg

        inv_cov = invert_matrix_gauss_jordan(cov)

        self._dim = dim
        self._mean = tuple(mean)
        self._cov = tuple(tuple(row) for row in cov)
        self._inv_cov = tuple(tuple(row) for row in inv_cov)
        self._fitted = True
        return self

    def distance(self, state: Sequence[float]) -> float:
        """Compute exact Mahalanobis distance d_M(x) = sqrt((x-mu)^T Sigma^{-1} (x-mu)).

        Returns ``math.inf`` if any element in ``state`` is non-finite.
        Raises ``RuntimeError`` if unfitted, or ``ValueError`` on dimension mismatch.
        """
        self._require_fitted()
        if not _all_finite(state):
            return math.inf
        if len(state) != self._dim:
            raise ValueError(
                f"Expected state of dimension {self._dim}, got {len(state)}."
            )

        diff = [float(state[i]) - self._mean[i] for i in range(self._dim)]
        quad = 0.0
        for i in range(self._dim):
            row = self._inv_cov[i]
            dot = 0.0
            for j in range(self._dim):
                dot += row[j] * diff[j]
            quad += diff[i] * dot

        if not math.isfinite(quad):
            return math.inf
        return math.sqrt(max(0.0, quad))

    def evaluate(self, state: Sequence[float]) -> OODVerdict:
        """Evaluate a state for OOD status using Mahalanobis distance only.

        Fails closed to ``recommended_mode="supervised"`` on non-finite states,
        dimension mismatches, or when ``d_M(x) > config.d_max``.
        """
        self._require_fitted()

        if not _all_finite(state):
            return OODVerdict(
                is_ood=True,
                recommended_mode="supervised",
                mahalanobis_distance=math.inf,
                ensemble_std=0.0,
                per_dim_std=(),
                reasons=("non_finite_state",),
            )

        if len(state) != self._dim:
            return OODVerdict(
                is_ood=True,
                recommended_mode="supervised",
                mahalanobis_distance=math.inf,
                ensemble_std=0.0,
                per_dim_std=(),
                reasons=("dimension_mismatch",),
            )

        d_m = self.distance(state)
        if not math.isfinite(d_m) or d_m > self._config.d_max:
            return OODVerdict(
                is_ood=True,
                recommended_mode="supervised",
                mahalanobis_distance=d_m,
                ensemble_std=0.0,
                per_dim_std=(),
                reasons=("mahalanobis_exceeded",),
            )

        return OODVerdict(
            is_ood=False,
            recommended_mode="autonomous",
            mahalanobis_distance=d_m,
            ensemble_std=0.0,
            per_dim_std=(),
            reasons=(),
        )


def _normalize_action(action: Sequence[float] | float) -> tuple[float, ...]:
    """Normalize a scalar or sequence policy-head action into a tuple of floats."""
    if isinstance(action, (int, float)) and not isinstance(action, bool):
        return (float(action),)
    if isinstance(action, Sequence) and not isinstance(action, (str, bytes)):
        if len(action) == 0:
            raise ValueError("Policy head action sequence must be non-empty.")
        result: list[float] = []
        for elem in action:
            if not isinstance(elem, (int, float)) or isinstance(elem, bool):
                raise ValueError(f"Action element must be numeric, got {elem!r}")
            result.append(float(elem))
        return tuple(result)
    raise ValueError(f"Unsupported action type: {type(action).__name__}")


class EnsembleUncertaintyEstimator:
    """Combined Mahalanobis OOD detector and M-head ensemble disagreement estimator."""

    def __init__(
        self,
        config: OODConfig | None = None,
        policy_heads: Sequence[PolicyHead] | None = None,
        detector: MahalanobisOODDetector | None = None,
    ) -> None:
        if detector is not None and config is not None and detector.config != config:
            raise ValueError(
                "Provided detector.config does not match explicitly provided config."
            )
        self._config: OODConfig = (
            config
            if config is not None
            else (detector.config if detector is not None else OODConfig())
        )
        self._detector: MahalanobisOODDetector = (
            detector if detector is not None else MahalanobisOODDetector(self._config)
        )
        self._policy_heads: tuple[PolicyHead, ...] = (
            tuple(policy_heads) if policy_heads is not None else ()
        )

    @property
    def config(self) -> OODConfig:
        return self._config

    @property
    def detector(self) -> MahalanobisOODDetector:
        return self._detector

    @property
    def policy_heads(self) -> tuple[PolicyHead, ...]:
        return self._policy_heads

    @property
    def is_fitted(self) -> bool:
        return self._detector.is_fitted

    def fit(
        self, calibration_states: Sequence[Sequence[float]]
    ) -> EnsembleUncertaintyEstimator:
        """Fit the underlying Mahalanobis OOD detector on calibration states."""
        self._detector.fit(calibration_states)
        return self

    def compute_action_disagreement(
        self, head_actions: Sequence[Sequence[float] | float]
    ) -> tuple[float, tuple[float, ...]]:
        """Compute ensemble action disagreement std across M policy head outputs.

        Args:
            head_actions: Sequence of M action predictions (each a scalar float
                or a sequence of equal action dimension A).

        Returns:
            ``(scalar_std, per_dim_std)`` where ``per_dim_std`` contains the
            standard deviation across the M heads for each action dimension and
            ``scalar_std`` is the RMS across action dimensions (identical to
            ``per_dim_std[0]`` for 1D actions). Returns ``(math.inf, ())`` if
            any action element is non-finite.

        Raises:
            ValueError: If ``head_actions`` is empty or action dimensions differ.
        """
        m_heads = len(head_actions)
        if m_heads == 0:
            raise ValueError("head_actions must contain at least one policy head output.")

        normalized = [_normalize_action(a) for a in head_actions]
        action_dim = len(normalized[0])
        for idx, act in enumerate(normalized):
            if len(act) != action_dim:
                raise ValueError(
                    f"Inconsistent action dimension at head {idx}: "
                    f"expected {action_dim}, got {len(act)}."
                )
            if not _all_finite(act):
                return (math.inf, ())

        if m_heads == 1:
            zeros = (0.0,) * action_dim
            return (0.0, zeros)

        denom = float(m_heads - 1) if self._config.unbiased_std else float(m_heads)
        per_dim: list[float] = []
        for k in range(action_dim):
            mean_k = sum(act[k] for act in normalized) / m_heads
            var_k = sum((act[k] - mean_k) ** 2 for act in normalized) / denom
            per_dim.append(math.sqrt(max(0.0, var_k)))

        rms_std = math.sqrt(sum(s * s for s in per_dim) / action_dim)
        return (rms_std, tuple(per_dim))

    def evaluate(
        self,
        state: Sequence[float],
        head_actions: Sequence[Sequence[float] | float] | None = None,
    ) -> OODVerdict:
        """Evaluate state OOD distance and ensemble action disagreement.

        Fails closed to ``recommended_mode="supervised"`` and ``is_ood=True``
        whenever any state element is non-finite, state dimension mismatches,
        ``d_M(x) > d_max``, ``ensemble_std > std_max``, or any head action is
        non-finite.
        """
        if not self._detector.is_fitted:
            raise RuntimeError(
                "EnsembleUncertaintyEstimator must be fitted before evaluation."
            )

        if not _all_finite(state):
            return OODVerdict(
                is_ood=True,
                recommended_mode="supervised",
                mahalanobis_distance=math.inf,
                ensemble_std=math.inf,
                per_dim_std=(),
                reasons=("non_finite_state",),
            )

        if len(state) != self._detector.dim:
            return OODVerdict(
                is_ood=True,
                recommended_mode="supervised",
                mahalanobis_distance=math.inf,
                ensemble_std=math.inf,
                per_dim_std=(),
                reasons=("dimension_mismatch",),
            )

        d_m = self._detector.distance(state)

        actions: Sequence[Sequence[float] | float] | None = head_actions
        if actions is None and self._policy_heads:
            actions = [head(state) for head in self._policy_heads]

        if actions is not None:
            ensemble_std, per_dim_std = self.compute_action_disagreement(actions)
        else:
            ensemble_std = 0.0
            per_dim_std = ()

        reasons: list[str] = []
        if not math.isfinite(d_m) or d_m > self._config.d_max:
            reasons.append("mahalanobis_exceeded")
        if not math.isfinite(ensemble_std):
            reasons.append("non_finite_action")
        elif ensemble_std > self._config.std_max:
            reasons.append("ensemble_disagreement_exceeded")

        is_ood = len(reasons) > 0
        return OODVerdict(
            is_ood=is_ood,
            recommended_mode="supervised" if is_ood else "autonomous",
            mahalanobis_distance=d_m,
            ensemble_std=ensemble_std,
            per_dim_std=per_dim_std,
            reasons=tuple(reasons),
        )

    def evaluate_batch(
        self,
        states: Sequence[Sequence[float]],
        batch_head_actions: Sequence[Sequence[Sequence[float] | float]] | None = None,
    ) -> list[OODVerdict]:
        """Evaluate a batch of states, optionally with precomputed per-state head actions."""
        if batch_head_actions is not None:
            if len(batch_head_actions) != len(states):
                raise ValueError(
                    f"batch_head_actions length ({len(batch_head_actions)}) must "
                    f"match states length ({len(states)})."
                )
            return [
                self.evaluate(state, head_actions=actions)
                for state, actions in zip(states, batch_head_actions)
            ]
        return [self.evaluate(state) for state in states]
