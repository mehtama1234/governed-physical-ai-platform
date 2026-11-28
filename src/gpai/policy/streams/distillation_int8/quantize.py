"""Wave 6 Stream 06: Teacher-to-student policy distillation & symmetric INT8 PTQ.

Pure Python 3.12 stdlib implementation providing:
1. Symmetric per-tensor INT8 quantization and dequantization (`quantize_int8`,
   `dequantize_int8`) strictly bounded to ``[-127, 127]``.
2. `QuantizedLinearLayer` and `QuantizedPolicy` for INT8 inference of linear
   and 2-layer MLP student control policies.
3. Teacher-to-student distillation (`distill_and_quantize_policy`):
   - Linear student (`hidden_dim=None` or `0`): exact closed-form ridge
     regression via Gaussian elimination with partial pivoting.
   - 2-layer MLP student (`hidden_dim > 0`): deterministic full-batch Adam
     optimization with gradient clipping and L2 regularization.
4. Automated fail-closed accuracy-drop gate (`evaluate_accuracy_drop_gate`)
   enforcing ``rmse_degradation_pct <= max_drop_pct`` (default ``2.0%``).
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import random
from typing import Callable, Sequence

INT8_QMIN = -127
INT8_QMAX = 127
_EPS = 1e-8


def _is_finite_number(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _validate_finite_vector(vec: Sequence[float], name: str) -> tuple[float, ...]:
    out: list[float] = []
    for idx, val in enumerate(vec):
        if not _is_finite_number(val):
            raise ValueError(f"{name}[{idx}] must be a finite number, got {val!r}")
        out.append(float(val))
    return tuple(out)


def _validate_finite_matrix(
    mat: Sequence[Sequence[float]], name: str
) -> tuple[tuple[float, ...], ...]:
    if not mat:
        raise ValueError(f"{name} must be non-empty")
    width = len(mat[0])
    if width == 0:
        raise ValueError(f"{name} rows must be non-empty")
    rows: list[tuple[float, ...]] = []
    for r_idx, row in enumerate(mat):
        if len(row) != width:
            raise ValueError(
                f"{name} must be rectangular: row 0 has len {width}, "
                f"row {r_idx} has len {len(row)}"
            )
        rows.append(_validate_finite_vector(row, f"{name}[{r_idx}]"))
    return tuple(rows)


def quantize_int8(values: Sequence[float]) -> tuple[tuple[int, ...], float]:
    """Symmetric per-tensor INT8 quantization mapped to ``[-127, 127]``.

    Returns ``(q_values, scale)`` such that ``dequantize_int8(q_values, scale)``
    approximates ``values``. Zero tensors return all zeros with ``scale=1.0``.
    """
    floats = _validate_finite_vector(values, "values")
    if not floats:
        return (), 1.0

    max_abs = max(abs(v) for v in floats)
    if max_abs == 0.0:
        return tuple(0 for _ in floats), 1.0

    scale = max_abs / float(INT8_QMAX)
    quantized: list[int] = []
    for v in floats:
        q = int(round(v / scale))
        if q < INT8_QMIN:
            q = INT8_QMIN
        elif q > INT8_QMAX:
            q = INT8_QMAX
        quantized.append(q)
    return tuple(quantized), scale


def dequantize_int8(q_values: Sequence[int], scale: float) -> tuple[float, ...]:
    """Dequantize symmetric INT8 integers back to floating-point values."""
    if not _is_finite_number(scale) or float(scale) <= 0.0:
        raise ValueError(f"scale must be finite and > 0.0, got {scale!r}")
    f_scale = float(scale)
    out: list[float] = []
    for idx, q in enumerate(q_values):
        if not isinstance(q, int) or isinstance(q, bool):
            raise ValueError(f"q_values[{idx}] must be an int, got {q!r}")
        if not (INT8_QMIN <= q <= INT8_QMAX):
            raise ValueError(
                f"q_values[{idx}]={q} out of symmetric INT8 bounds "
                f"[{INT8_QMIN}, {INT8_QMAX}]"
            )
        out.append(float(q) * f_scale)
    return tuple(out)


@dataclass(frozen=True)
class FloatLinearLayer:
    """Floating-point dense layer ``y = W x + b``."""

    weights: tuple[tuple[float, ...], ...]
    bias: tuple[float, ...]

    def __post_init__(self) -> None:
        if not self.weights:
            raise ValueError("weights must be non-empty")
        in_features = len(self.weights[0])
        if in_features == 0:
            raise ValueError("weights must have at least 1 input feature")
        for r_idx, row in enumerate(self.weights):
            if len(row) != in_features:
                raise ValueError(
                    f"weights row {r_idx} has len {len(row)}, expected {in_features}"
                )
            for c_idx, val in enumerate(row):
                if not _is_finite_number(val):
                    raise ValueError(
                        f"weights[{r_idx}][{c_idx}] must be finite, got {val!r}"
                    )
        if len(self.bias) != len(self.weights):
            raise ValueError(
                f"bias length {len(self.bias)} != out_features {len(self.weights)}"
            )
        for idx, b in enumerate(self.bias):
            if not _is_finite_number(b):
                raise ValueError(f"bias[{idx}] must be finite, got {b!r}")

    @property
    def out_features(self) -> int:
        return len(self.weights)

    @property
    def in_features(self) -> int:
        return len(self.weights[0])

    @property
    def num_parameters(self) -> int:
        return self.out_features * self.in_features + self.out_features

    def forward(self, x: Sequence[float]) -> tuple[float, ...]:
        if len(x) != self.in_features:
            raise ValueError(f"Expected input length {self.in_features}, got {len(x)}")
        out: list[float] = []
        for row, b in zip(self.weights, self.bias):
            acc = b
            for w_ij, x_j in zip(row, x):
                acc += w_ij * x_j
            out.append(acc)
        return tuple(out)


@dataclass(frozen=True)
class QuantizedLinearLayer:
    """Symmetric per-tensor INT8 quantized linear layer ``y = W_q x + b_q``."""

    in_features: int
    out_features: int
    q_weights: tuple[tuple[int, ...], ...]
    weight_scale: float
    q_bias: tuple[int, ...]
    bias_scale: float

    def __post_init__(self) -> None:
        if self.in_features <= 0 or self.out_features <= 0:
            raise ValueError(
                f"Layer dimensions must be positive, got "
                f"in_features={self.in_features}, out_features={self.out_features}"
            )
        if not _is_finite_number(self.weight_scale) or self.weight_scale <= 0.0:
            raise ValueError(
                f"weight_scale must be finite and > 0.0, got {self.weight_scale!r}"
            )
        if not _is_finite_number(self.bias_scale) or self.bias_scale <= 0.0:
            raise ValueError(
                f"bias_scale must be finite and > 0.0, got {self.bias_scale!r}"
            )
        if len(self.q_weights) != self.out_features:
            raise ValueError(
                f"q_weights has {len(self.q_weights)} rows, expected {self.out_features}"
            )
        for r_idx, row in enumerate(self.q_weights):
            if len(row) != self.in_features:
                raise ValueError(
                    f"q_weights[{r_idx}] has {len(row)} cols, expected {self.in_features}"
                )
            for c_idx, q in enumerate(row):
                if not isinstance(q, int) or isinstance(q, bool):
                    raise ValueError(
                        f"q_weights[{r_idx}][{c_idx}] must be int, got {q!r}"
                    )
                if not (INT8_QMIN <= q <= INT8_QMAX):
                    raise ValueError(
                        f"q_weights[{r_idx}][{c_idx}]={q} outside "
                        f"[{INT8_QMIN}, {INT8_QMAX}]"
                    )
        if len(self.q_bias) != self.out_features:
            raise ValueError(
                f"q_bias has length {len(self.q_bias)}, expected {self.out_features}"
            )
        for idx, q in enumerate(self.q_bias):
            if not isinstance(q, int) or isinstance(q, bool):
                raise ValueError(f"q_bias[{idx}] must be int, got {q!r}")
            if not (INT8_QMIN <= q <= INT8_QMAX):
                raise ValueError(
                    f"q_bias[{idx}]={q} outside [{INT8_QMIN}, {INT8_QMAX}]"
                )

    @property
    def num_parameters(self) -> int:
        return self.out_features * self.in_features + self.out_features

    @classmethod
    def from_float(
        cls,
        weights: Sequence[Sequence[float]],
        bias: Sequence[float],
    ) -> QuantizedLinearLayer:
        """Quantize a floating-point weight matrix and bias vector to INT8."""
        w_mat = _validate_finite_matrix(weights, "weights")
        b_vec = _validate_finite_vector(bias, "bias")
        out_features = len(w_mat)
        in_features = len(w_mat[0])
        if len(b_vec) != out_features:
            raise ValueError(
                f"bias length {len(b_vec)} != out_features {out_features}"
            )

        flat_w = [v for row in w_mat for v in row]
        q_flat_w, w_scale = quantize_int8(flat_w)
        q_w = tuple(
            tuple(q_flat_w[r * in_features : (r + 1) * in_features])
            for r in range(out_features)
        )
        q_b, b_scale = quantize_int8(b_vec)
        return cls(
            in_features=in_features,
            out_features=out_features,
            q_weights=q_w,
            weight_scale=w_scale,
            q_bias=q_b,
            bias_scale=b_scale,
        )

    @classmethod
    def from_float_layer(cls, layer: FloatLinearLayer) -> QuantizedLinearLayer:
        """Quantize a `FloatLinearLayer` directly."""
        return cls.from_float(layer.weights, layer.bias)

    def dequantize_weights(self) -> tuple[tuple[float, ...], ...]:
        """Return dequantized floating-point weight matrix."""
        return tuple(
            dequantize_int8(row, self.weight_scale) for row in self.q_weights
        )

    def dequantize_bias(self) -> tuple[float, ...]:
        """Return dequantized floating-point bias vector."""
        return dequantize_int8(self.q_bias, self.bias_scale)

    def forward(self, x: Sequence[float]) -> tuple[float, ...]:
        """Run quantized linear forward pass ``y = (s_w * W_q) x + s_b * b_q``."""
        if len(x) != self.in_features:
            raise ValueError(f"Expected input length {self.in_features}, got {len(x)}")
        x_vec = _validate_finite_vector(x, "x")
        w_scale = self.weight_scale
        b_scale = self.bias_scale
        out: list[float] = []
        for row, qb in zip(self.q_weights, self.q_bias):
            dot = 0.0
            for qw, x_j in zip(row, x_vec):
                dot += float(qw) * x_j
            out.append(dot * w_scale + float(qb) * b_scale)
        return tuple(out)


def _apply_activation(values: Sequence[float], activation: str) -> tuple[float, ...]:
    if activation == "tanh":
        return tuple(math.tanh(v) for v in values)
    if activation == "relu":
        return tuple(v if v > 0.0 else 0.0 for v in values)
    raise ValueError(f"Unsupported activation {activation!r}; expected 'tanh' or 'relu'")


@dataclass(frozen=True)
class FloatPolicy:
    """Floating-point linear or 2-layer MLP student policy."""

    layers: tuple[FloatLinearLayer, ...]
    activation: str = "tanh"

    def __post_init__(self) -> None:
        if len(self.layers) not in (1, 2):
            raise ValueError(f"FloatPolicy supports 1 or 2 layers, got {len(self.layers)}")
        if self.activation not in ("tanh", "relu"):
            raise ValueError(
                f"activation must be 'tanh' or 'relu', got {self.activation!r}"
            )
        if len(self.layers) == 2 and self.layers[0].out_features != self.layers[1].in_features:
            raise ValueError(
                f"Layer dimension mismatch: layer0.out={self.layers[0].out_features} "
                f"!= layer1.in={self.layers[1].in_features}"
            )

    @property
    def num_parameters(self) -> int:
        return sum(layer.num_parameters for layer in self.layers)

    def predict(self, obs: Sequence[float]) -> tuple[float, ...]:
        h = self.layers[0].forward(obs)
        if len(self.layers) == 1:
            return h
        h = _apply_activation(h, self.activation)
        return self.layers[1].forward(h)

    def predict_batch(
        self, observations: Sequence[Sequence[float]]
    ) -> tuple[tuple[float, ...], ...]:
        return tuple(self.predict(obs) for obs in observations)

    def quantize(self) -> QuantizedPolicy:
        """Apply symmetric per-tensor INT8 PTQ to all layers."""
        q_layers = tuple(QuantizedLinearLayer.from_float_layer(layer) for layer in self.layers)
        return QuantizedPolicy(layers=q_layers, activation=self.activation)


@dataclass(frozen=True)
class QuantizedPolicy:
    """Symmetric INT8 quantized linear or 2-layer MLP student policy."""

    layers: tuple[QuantizedLinearLayer, ...]
    activation: str = "tanh"

    def __post_init__(self) -> None:
        if len(self.layers) not in (1, 2):
            raise ValueError(
                f"QuantizedPolicy supports 1 or 2 layers, got {len(self.layers)}"
            )
        if self.activation not in ("tanh", "relu"):
            raise ValueError(
                f"activation must be 'tanh' or 'relu', got {self.activation!r}"
            )
        if len(self.layers) == 2 and self.layers[0].out_features != self.layers[1].in_features:
            raise ValueError(
                f"Layer dimension mismatch: layer0.out={self.layers[0].out_features} "
                f"!= layer1.in={self.layers[1].in_features}"
            )

    @property
    def num_parameters(self) -> int:
        return sum(layer.num_parameters for layer in self.layers)

    def predict(self, obs: Sequence[float]) -> tuple[float, ...]:
        h = self.layers[0].forward(obs)
        if len(self.layers) == 1:
            return h
        h = _apply_activation(h, self.activation)
        return self.layers[1].forward(h)

    def predict_batch(
        self, observations: Sequence[Sequence[float]]
    ) -> tuple[tuple[float, ...], ...]:
        return tuple(self.predict(obs) for obs in observations)


@dataclass(frozen=True)
class DistillationConfig:
    """Configuration for teacher-to-student distillation and INT8 accuracy gate."""

    hidden_dim: int | None = None
    activation: str = "tanh"
    learning_rate: float = 0.05
    epochs: int = 350
    l2_reg: float = 1e-5
    max_drop_pct: float = 2.0
    seed: int = 42
    grad_clip: float = 5.0

    def __post_init__(self) -> None:
        if self.hidden_dim is not None:
            if not isinstance(self.hidden_dim, int) or isinstance(self.hidden_dim, bool):
                raise ValueError(f"hidden_dim must be int or None, got {self.hidden_dim!r}")
            if self.hidden_dim < 0:
                raise ValueError(f"hidden_dim must be >= 0, got {self.hidden_dim}")
        if self.activation not in ("tanh", "relu"):
            raise ValueError(
                f"activation must be 'tanh' or 'relu', got {self.activation!r}"
            )
        if not _is_finite_number(self.learning_rate) or self.learning_rate <= 0.0:
            raise ValueError(
                f"learning_rate must be finite and > 0.0, got {self.learning_rate!r}"
            )
        if not isinstance(self.epochs, int) or isinstance(self.epochs, bool) or self.epochs < 1:
            raise ValueError(f"epochs must be an int >= 1, got {self.epochs!r}")
        if not _is_finite_number(self.l2_reg) or self.l2_reg < 0.0:
            raise ValueError(f"l2_reg must be finite and >= 0.0, got {self.l2_reg!r}")
        if not _is_finite_number(self.max_drop_pct) or self.max_drop_pct < 0.0:
            raise ValueError(
                f"max_drop_pct must be finite and >= 0.0, got {self.max_drop_pct!r}"
            )
        if not _is_finite_number(self.grad_clip) or self.grad_clip <= 0.0:
            raise ValueError(
                f"grad_clip must be finite and > 0.0, got {self.grad_clip!r}"
            )


@dataclass(frozen=True)
class QuantizationReport:
    """Verification report and accuracy-drop gate verdict for INT8 policy PTQ."""

    quantized_policy: QuantizedPolicy
    float_policy: FloatPolicy | None
    layers: tuple[QuantizedLinearLayer, ...]
    teacher_rms: float
    float_student_rmse: float
    quantized_student_rmse: float
    quantization_error_rmse: float
    quantization_delta_pct: float
    rmse_degradation_pct: float
    max_drop_pct: float
    gate_passed: bool
    num_layers: int
    num_parameters: int
    num_samples: int
    compression_ratio: float
    failure_reason: str = ""


def _solve_linear_system(a: list[list[float]], b: list[float]) -> list[float]:
    """Solve ``A x = b`` via Gaussian elimination with partial pivoting."""
    n = len(a)
    aug = [row[:] + [b[i]] for i, row in enumerate(a)]
    for col in range(n):
        pivot_row = max(range(col, n), key=lambda r: abs(aug[r][col]))
        pivot_val = aug[pivot_row][col]
        if abs(pivot_val) < 1e-12:
            raise ValueError("Singular matrix encountered during ridge regression solve")
        if pivot_row != col:
            aug[col], aug[pivot_row] = aug[pivot_row], aug[col]
        inv_pivot = 1.0 / aug[col][col]
        for j in range(col, n + 1):
            aug[col][j] *= inv_pivot
        for r in range(n):
            if r == col:
                continue
            factor = aug[r][col]
            if factor == 0.0:
                continue
            for j in range(col, n + 1):
                aug[r][j] -= factor * aug[col][j]
    return [aug[i][n] for i in range(n)]


def _fit_linear_student(
    observations: tuple[tuple[float, ...], ...],
    targets: tuple[tuple[float, ...], ...],
    l2_reg: float,
) -> FloatPolicy:
    """Closed-form ridge regression for a 1-layer linear student policy."""
    n_samples = len(observations)
    in_dim = len(observations[0])
    out_dim = len(targets[0])
    p = in_dim + 1  # weights + bias term

    xtx = [[0.0] * p for _ in range(p)]
    xty = [[0.0] * out_dim for _ in range(p)]

    for obs, tgt in zip(observations, targets):
        x_ext = (*obs, 1.0)
        for i in range(p):
            xi = x_ext[i]
            row_xtx = xtx[i]
            for j in range(i, p):
                row_xtx[j] += xi * x_ext[j]
            row_xty = xty[i]
            for k in range(out_dim):
                row_xty[k] += xi * tgt[k]

    for i in range(p):
        for j in range(i):
            xtx[i][j] = xtx[j][i]

    # Regularize weights (not bias) and add tiny jitter for numerical stability.
    reg_scale = max(l2_reg * n_samples, 1e-10)
    for i in range(in_dim):
        xtx[i][i] += reg_scale
    xtx[in_dim][in_dim] += 1e-10

    weights: list[tuple[float, ...]] = []
    biases: list[float] = []
    for k in range(out_dim):
        rhs = [xty[i][k] for i in range(p)]
        sol = _solve_linear_system(xtx, rhs)
        weights.append(tuple(sol[:in_dim]))
        biases.append(sol[in_dim])

    layer = FloatLinearLayer(weights=tuple(weights), bias=tuple(biases))
    return FloatPolicy(layers=(layer,), activation="tanh")


def _fit_mlp_student(
    observations: tuple[tuple[float, ...], ...],
    targets: tuple[tuple[float, ...], ...],
    config: DistillationConfig,
) -> FloatPolicy:
    """Deterministic full-batch Adam distillation for a 2-layer MLP student."""
    assert config.hidden_dim is not None and config.hidden_dim > 0
    rng = random.Random(config.seed)
    n_samples = len(observations)
    in_dim = len(observations[0])
    hidden_dim = config.hidden_dim
    out_dim = len(targets[0])
    use_tanh = config.activation == "tanh"

    scale1 = math.sqrt(2.0 / float(in_dim + hidden_dim))
    scale2 = math.sqrt(2.0 / float(hidden_dim + out_dim))

    w1 = [[rng.gauss(0.0, scale1) for _ in range(in_dim)] for _ in range(hidden_dim)]
    b1 = [0.0 for _ in range(hidden_dim)]
    w2 = [[rng.gauss(0.0, scale2) for _ in range(hidden_dim)] for _ in range(out_dim)]
    b2 = [0.0 for _ in range(out_dim)]

    # Adam first and second moment buffers
    m_w1 = [[0.0] * in_dim for _ in range(hidden_dim)]
    v_w1 = [[0.0] * in_dim for _ in range(hidden_dim)]
    m_b1 = [0.0] * hidden_dim
    v_b1 = [0.0] * hidden_dim
    m_w2 = [[0.0] * hidden_dim for _ in range(out_dim)]
    v_w2 = [[0.0] * hidden_dim for _ in range(out_dim)]
    m_b2 = [0.0] * out_dim
    v_b2 = [0.0] * out_dim

    beta1 = 0.9
    beta2 = 0.999
    adam_eps = 1e-8
    inv_n = 2.0 / float(n_samples * out_dim)
    clip = config.grad_clip
    l2 = config.l2_reg
    lr = config.learning_rate

    for epoch in range(1, config.epochs + 1):
        gw1 = [[0.0] * in_dim for _ in range(hidden_dim)]
        gb1 = [0.0] * hidden_dim
        gw2 = [[0.0] * hidden_dim for _ in range(out_dim)]
        gb2 = [0.0] * out_dim

        for obs, tgt in zip(observations, targets):
            # Forward pass
            pre_h = [0.0] * hidden_dim
            act_h = [0.0] * hidden_dim
            for h in range(hidden_dim):
                s = b1[h]
                row = w1[h]
                for i in range(in_dim):
                    s += row[i] * obs[i]
                pre_h[h] = s
                act_h[h] = math.tanh(s) if use_tanh else (s if s > 0.0 else 0.0)

            d_out = [0.0] * out_dim
            for k in range(out_dim):
                s = b2[k]
                row = w2[k]
                for h in range(hidden_dim):
                    s += row[h] * act_h[h]
                d_out[k] = (s - tgt[k]) * inv_n

            # Backward pass layer 2
            d_act_h = [0.0] * hidden_dim
            for k in range(out_dim):
                dk = d_out[k]
                gb2[k] += dk
                gw2_k = gw2[k]
                w2_k = w2[k]
                for h in range(hidden_dim):
                    gw2_k[h] += dk * act_h[h]
                    d_act_h[h] += dk * w2_k[h]

            # Backward pass layer 1
            for h in range(hidden_dim):
                if use_tanh:
                    ah = act_h[h]
                    dh = d_act_h[h] * (1.0 - ah * ah)
                else:
                    dh = d_act_h[h] if pre_h[h] > 0.0 else 0.0
                gb1[h] += dh
                gw1_h = gw1[h]
                for i in range(in_dim):
                    gw1_h[i] += dh * obs[i]

        # Add L2 weight decay to weight gradients
        if l2 > 0.0:
            for h in range(hidden_dim):
                for i in range(in_dim):
                    gw1[h][i] += 2.0 * l2 * w1[h][i]
            for k in range(out_dim):
                for h in range(hidden_dim):
                    gw2[k][h] += 2.0 * l2 * w2[k][h]

        # Global gradient norm clipping
        grad_sq = 0.0
        for h in range(hidden_dim):
            grad_sq += gb1[h] * gb1[h]
            for i in range(in_dim):
                grad_sq += gw1[h][i] * gw1[h][i]
        for k in range(out_dim):
            grad_sq += gb2[k] * gb2[k]
            for h in range(hidden_dim):
                grad_sq += gw2[k][h] * gw2[k][h]
        grad_norm = math.sqrt(grad_sq)
        clip_scale = clip / grad_norm if grad_norm > clip else 1.0

        bc1 = 1.0 - beta1**epoch
        bc2 = 1.0 - beta2**epoch
        step_size = lr * math.sqrt(bc2) / bc1

        for h in range(hidden_dim):
            g = gb1[h] * clip_scale
            m_b1[h] = beta1 * m_b1[h] + (1.0 - beta1) * g
            v_b1[h] = beta2 * v_b1[h] + (1.0 - beta2) * g * g
            b1[h] -= step_size * m_b1[h] / (math.sqrt(v_b1[h]) + adam_eps)
            for i in range(in_dim):
                g = gw1[h][i] * clip_scale
                m_w1[h][i] = beta1 * m_w1[h][i] + (1.0 - beta1) * g
                v_w1[h][i] = beta2 * v_w1[h][i] + (1.0 - beta2) * g * g
                w1[h][i] -= step_size * m_w1[h][i] / (math.sqrt(v_w1[h][i]) + adam_eps)

        for k in range(out_dim):
            g = gb2[k] * clip_scale
            m_b2[k] = beta1 * m_b2[k] + (1.0 - beta1) * g
            v_b2[k] = beta2 * v_b2[k] + (1.0 - beta2) * g * g
            b2[k] -= step_size * m_b2[k] / (math.sqrt(v_b2[k]) + adam_eps)
            for h in range(hidden_dim):
                g = gw2[k][h] * clip_scale
                m_w2[k][h] = beta1 * m_w2[k][h] + (1.0 - beta1) * g
                v_w2[k][h] = beta2 * v_w2[k][h] + (1.0 - beta2) * g * g
                w2[k][h] -= step_size * m_w2[k][h] / (math.sqrt(v_w2[k][h]) + adam_eps)

    layer1 = FloatLinearLayer(
        weights=tuple(tuple(row) for row in w1),
        bias=tuple(b1),
    )
    layer2 = FloatLinearLayer(
        weights=tuple(tuple(row) for row in w2),
        bias=tuple(b2),
    )
    return FloatPolicy(layers=(layer1, layer2), activation=config.activation)


def _compute_rmse(
    preds: Sequence[Sequence[float]], targets: Sequence[Sequence[float]]
) -> float:
    sq_sum = 0.0
    count = 0
    for p_row, t_row in zip(preds, targets):
        for p_val, t_val in zip(p_row, t_row):
            diff = p_val - t_val
            sq_sum += diff * diff
            count += 1
    return math.sqrt(sq_sum / float(count)) if count > 0 else 0.0


def _compute_rms(targets: Sequence[Sequence[float]]) -> float:
    sq_sum = 0.0
    count = 0
    for row in targets:
        for val in row:
            sq_sum += val * val
            count += 1
    return math.sqrt(sq_sum / float(count)) if count > 0 else 0.0


def _resolve_teacher_actions(
    observations: tuple[tuple[float, ...], ...],
    teacher: Sequence[Sequence[float]] | Callable[[Sequence[float]], Sequence[float]],
) -> tuple[tuple[float, ...], ...]:
    if callable(teacher):
        raw = [teacher(obs) for obs in observations]
        return _validate_finite_matrix(raw, "teacher_outputs")
    actions = _validate_finite_matrix(teacher, "teacher_actions")
    if len(actions) != len(observations):
        raise ValueError(
            f"teacher_actions length {len(actions)} != observations length {len(observations)}"
        )
    return actions


def evaluate_accuracy_drop_gate(
    observations: Sequence[Sequence[float]],
    teacher: Sequence[Sequence[float]] | Callable[[Sequence[float]], Sequence[float]],
    quantized_policy: QuantizedPolicy,
    *,
    float_policy: FloatPolicy | None = None,
    max_drop_pct: float = 2.0,
) -> QuantizationReport:
    """Evaluate a quantized student policy against teacher outputs and apply the gate.

    The automated accuracy-drop gate passes iff all predictions are finite and
    ``rmse_degradation_pct <= max_drop_pct``, where:
        ``rmse_degradation_pct = (quantized_student_rmse / max(teacher_rms, 1e-8)) * 100.0``.
    """
    if not _is_finite_number(max_drop_pct) or max_drop_pct < 0.0:
        raise ValueError(f"max_drop_pct must be finite and >= 0.0, got {max_drop_pct!r}")

    obs_mat = _validate_finite_matrix(observations, "observations")
    teacher_mat = _resolve_teacher_actions(obs_mat, teacher)
    num_params = quantized_policy.num_parameters
    num_layers = len(quantized_policy.layers)
    fp32_bytes = float(4 * num_params)
    int8_bytes = float(num_params + 8 * num_layers)
    compression_ratio = fp32_bytes / int8_bytes if int8_bytes > 0.0 else 1.0

    teacher_rms = _compute_rms(teacher_mat)
    denom = max(teacher_rms, _EPS)

    q_preds = quantized_policy.predict_batch(obs_mat)
    non_finite = any(
        not _is_finite_number(v) for row in q_preds for v in row
    )

    if float_policy is not None:
        f_preds = float_policy.predict_batch(obs_mat)
        float_rmse = _compute_rmse(f_preds, teacher_mat)
        quant_err_rmse = _compute_rmse(q_preds, f_preds) if not non_finite else float("inf")
    else:
        float_rmse = 0.0
        quant_err_rmse = (
            _compute_rmse(q_preds, teacher_mat) if not non_finite else float("inf")
        )

    if non_finite:
        return QuantizationReport(
            quantized_policy=quantized_policy,
            float_policy=float_policy,
            layers=quantized_policy.layers,
            teacher_rms=teacher_rms,
            float_student_rmse=float_rmse,
            quantized_student_rmse=float("inf"),
            quantization_error_rmse=float("inf"),
            quantization_delta_pct=float("inf"),
            rmse_degradation_pct=float("inf"),
            max_drop_pct=max_drop_pct,
            gate_passed=False,
            num_layers=num_layers,
            num_parameters=num_params,
            num_samples=len(obs_mat),
            compression_ratio=compression_ratio,
            failure_reason="non_finite_quantized_prediction",
        )

    quant_rmse = _compute_rmse(q_preds, teacher_mat)
    rmse_degradation_pct = (quant_rmse / denom) * 100.0
    quantization_delta_pct = ((quant_rmse - float_rmse) / denom) * 100.0
    gate_passed = (
        math.isfinite(rmse_degradation_pct) and rmse_degradation_pct <= max_drop_pct
    )
    failure_reason = (
        ""
        if gate_passed
        else (
            f"rmse_degradation_pct={rmse_degradation_pct:.4f}% exceeds "
            f"max_drop_pct={max_drop_pct:.4f}%"
        )
    )

    return QuantizationReport(
        quantized_policy=quantized_policy,
        float_policy=float_policy,
        layers=quantized_policy.layers,
        teacher_rms=teacher_rms,
        float_student_rmse=float_rmse,
        quantized_student_rmse=quant_rmse,
        quantization_error_rmse=quant_err_rmse,
        quantization_delta_pct=quantization_delta_pct,
        rmse_degradation_pct=rmse_degradation_pct,
        max_drop_pct=max_drop_pct,
        gate_passed=gate_passed,
        num_layers=num_layers,
        num_parameters=num_params,
        num_samples=len(obs_mat),
        compression_ratio=compression_ratio,
        failure_reason=failure_reason,
    )


def distill_and_quantize_policy(
    observations: Sequence[Sequence[float]],
    teacher: Sequence[Sequence[float]] | Callable[[Sequence[float]], Sequence[float]],
    config: DistillationConfig | None = None,
    *,
    eval_observations: Sequence[Sequence[float]] | None = None,
    eval_teacher: Sequence[Sequence[float]]
    | Callable[[Sequence[float]], Sequence[float]]
    | None = None,
) -> QuantizationReport:
    """Distill a teacher policy into a linear or 2-layer MLP student and quantize to INT8.

    Parameters
    ----------
    observations:
        Training observation vectors ``(N, in_dim)``.
    teacher:
        Either precomputed teacher action vectors ``(N, out_dim)`` or a callable
        mapping an observation vector to a teacher action vector.
    config:
        Optional `DistillationConfig`. Defaults to linear student with
        ``max_drop_pct=2.0``.
    eval_observations:
        Optional held-out observations for the accuracy-drop gate. Defaults to
        ``observations``.
    eval_teacher:
        Optional held-out teacher actions or callable. Defaults to ``teacher``.
    """
    cfg = config if config is not None else DistillationConfig()
    obs_mat = _validate_finite_matrix(observations, "observations")
    teacher_mat = _resolve_teacher_actions(obs_mat, teacher)

    if cfg.hidden_dim is None or cfg.hidden_dim == 0:
        float_policy = _fit_linear_student(obs_mat, teacher_mat, cfg.l2_reg)
    else:
        float_policy = _fit_mlp_student(obs_mat, teacher_mat, cfg)

    quantized_policy = float_policy.quantize()

    gate_obs = eval_observations if eval_observations is not None else obs_mat
    if eval_teacher is not None:
        gate_teacher = eval_teacher
    elif eval_observations is not None and callable(teacher):
        gate_teacher = teacher
    elif eval_observations is not None:
        raise ValueError(
            "eval_teacher must be provided when eval_observations is set and "
            "teacher is not callable"
        )
    else:
        gate_teacher = teacher_mat

    return evaluate_accuracy_drop_gate(
        gate_obs,
        gate_teacher,
        quantized_policy,
        float_policy=float_policy,
        max_drop_pct=cfg.max_drop_pct,
    )
