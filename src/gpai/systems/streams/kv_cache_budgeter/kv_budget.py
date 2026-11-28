"""Stream 44 (sys-kv-cache-budgeter): VLA & reasoning-agent KV-cache memory & token-latency budgeter.

Computes exact KV-cache memory requirements in both binary GiB (1024**3) and
decimal GB (10**9) to eliminate mixed-radix OOM errors, and enforces hard token
caps so autoregressive generation cannot starve a real-time robotics control loop.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Literal

BYTES_PER_GIB: int = 1024**3
BYTES_PER_GB: int = 1_000_000_000

AttentionLayout = Literal["mha", "gqa", "mqa", "unspecified"]
BudgetAction = Literal["allow", "truncate", "reject"]


def bytes_to_gib(num_bytes: int) -> float:
    """Convert an exact byte count to binary gibibytes (GiB = 1024**3 bytes)."""
    return num_bytes / BYTES_PER_GIB


def bytes_to_gb(num_bytes: int) -> float:
    """Convert an exact byte count to decimal gigabytes (GB = 10**9 bytes)."""
    return num_bytes / BYTES_PER_GB


def _validate_positive_int(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    return value


def _validate_non_negative_int(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer, got {value!r}")
    return value


def _validate_positive_finite(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive finite number, got {value!r}")
    val = float(value)
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError(f"{name} must be a positive finite number, got {value!r}")
    return val


def _validate_non_negative_finite(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a non-negative finite number, got {value!r}")
    val = float(value)
    if not math.isfinite(val) or val < 0.0:
        raise ValueError(f"{name} must be a non-negative finite number, got {value!r}")
    return val


@dataclass(frozen=True, slots=True)
class ModelKVConfig:
    """KV-cache geometry of a transformer / VLA / reasoning-agent backbone.

    Supports Multi-Head Attention (MHA), Grouped-Query Attention (GQA), and
    Multi-Query Attention (MQA) via ``num_kv_heads``.
    """

    name: str
    num_layers: int
    num_kv_heads: int
    head_dim: int
    dtype_bytes: int = 2
    num_query_heads: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError(f"name must be a non-empty string, got {self.name!r}")
        _validate_positive_int("num_layers", self.num_layers)
        _validate_positive_int("num_kv_heads", self.num_kv_heads)
        _validate_positive_int("head_dim", self.head_dim)
        _validate_positive_int("dtype_bytes", self.dtype_bytes)
        if self.num_query_heads is not None:
            _validate_positive_int("num_query_heads", self.num_query_heads)
            if self.num_query_heads < self.num_kv_heads:
                raise ValueError(
                    f"num_query_heads ({self.num_query_heads}) must be >= "
                    f"num_kv_heads ({self.num_kv_heads})"
                )
            if self.num_query_heads % self.num_kv_heads != 0:
                raise ValueError(
                    f"num_query_heads ({self.num_query_heads}) must be divisible by "
                    f"num_kv_heads ({self.num_kv_heads})"
                )

    @property
    def bytes_per_token_per_seq(self) -> int:
        """Exact KV-cache bytes for 1 token in 1 sequence (K + V across all layers)."""
        return 2 * self.num_layers * self.num_kv_heads * self.head_dim * self.dtype_bytes

    @property
    def attention_layout(self) -> AttentionLayout:
        """Classify attention layout when ``num_query_heads`` is specified."""
        if self.num_query_heads is None:
            return "unspecified"
        if self.num_kv_heads == self.num_query_heads:
            return "mha"
        if self.num_kv_heads == 1:
            return "mqa"
        return "gqa"


@dataclass(frozen=True, slots=True)
class InferenceBudgetRequest:
    """Inference workload and hard real-time/VRAM constraints for a single call."""

    batch_size: int
    prompt_tokens: int
    max_new_tokens: int
    vram_kv_ceiling_bytes: int
    deadline_ms: float
    ttft_ms: float
    ms_per_token: float

    def __post_init__(self) -> None:
        _validate_positive_int("batch_size", self.batch_size)
        _validate_non_negative_int("prompt_tokens", self.prompt_tokens)
        _validate_non_negative_int("max_new_tokens", self.max_new_tokens)
        _validate_positive_int("vram_kv_ceiling_bytes", self.vram_kv_ceiling_bytes)
        _validate_positive_finite("deadline_ms", self.deadline_ms)
        _validate_non_negative_finite("ttft_ms", self.ttft_ms)
        _validate_positive_finite("ms_per_token", self.ms_per_token)


@dataclass(frozen=True, slots=True)
class KVBudgetVerdict:
    """Fail-closed memory and latency budget verdict with exact GiB and GB reporting."""

    model_name: str
    attention_layout: AttentionLayout
    allowed: bool
    action: BudgetAction
    requested_new_tokens: int
    max_safe_new_tokens: int
    max_new_tokens_by_vram: int
    max_new_tokens_by_deadline: int
    kv_bytes_per_token_per_seq: int
    kv_bytes_per_decode_step: int
    prompt_kv_bytes: int
    requested_kv_bytes: int
    requested_kv_gib: float
    requested_kv_gb: float
    safe_kv_bytes: int
    safe_kv_gib: float
    safe_kv_gb: float
    vram_kv_ceiling_bytes: int
    vram_kv_ceiling_gib: float
    vram_kv_ceiling_gb: float
    vram_utilization: float
    ttft_ms: float
    ms_per_token: float
    requested_latency_ms: float
    safe_latency_ms: float
    deadline_ms: float
    latency_margin_ms: float
    prompt_fits_vram: bool
    ttft_fits_deadline: bool
    fits_vram: bool
    fits_deadline: bool
    violations: tuple[str, ...]


def compute_kv_cache_bytes(
    config: ModelKVConfig,
    batch_size: int,
    total_tokens: int,
) -> int:
    """Compute exact KV-cache size in bytes.

    Formula:
        2 * num_layers * num_kv_heads * head_dim * dtype_bytes * batch_size * total_tokens
    """
    _validate_positive_int("batch_size", batch_size)
    _validate_non_negative_int("total_tokens", total_tokens)
    return (
        2
        * config.num_layers
        * config.num_kv_heads
        * config.head_dim
        * config.dtype_bytes
        * batch_size
        * total_tokens
    )


def evaluate_kv_budget(
    config: ModelKVConfig,
    request: InferenceBudgetRequest,
) -> KVBudgetVerdict:
    """Evaluate a VLA / reasoning-agent inference request against VRAM and deadline budgets.

    Computes exact KV-cache bytes, reports memory in both binary GiB (1024**3)
    and decimal GB (1e9), derives ``max_safe_new_tokens`` bounded by both VRAM
    capacity and control-loop deadline, and fails closed (``allowed=False``) if
    either budget would be exceeded.
    """
    kv_bytes_per_token_per_seq = config.bytes_per_token_per_seq
    kv_bytes_per_decode_step = kv_bytes_per_token_per_seq * request.batch_size

    prompt_kv_bytes = compute_kv_cache_bytes(
        config=config,
        batch_size=request.batch_size,
        total_tokens=request.prompt_tokens,
    )
    total_requested_tokens = request.prompt_tokens + request.max_new_tokens
    requested_kv_bytes = compute_kv_cache_bytes(
        config=config,
        batch_size=request.batch_size,
        total_tokens=total_requested_tokens,
    )

    prompt_fits_vram = prompt_kv_bytes <= request.vram_kv_ceiling_bytes
    if prompt_fits_vram:
        remaining_vram_bytes = request.vram_kv_ceiling_bytes - prompt_kv_bytes
        max_new_tokens_by_vram = remaining_vram_bytes // kv_bytes_per_decode_step
    else:
        max_new_tokens_by_vram = 0

    ttft_fits_deadline = request.ttft_ms <= request.deadline_ms
    if ttft_fits_deadline:
        remaining_ms = request.deadline_ms - request.ttft_ms
        candidate = math.floor(remaining_ms / request.ms_per_token)
        # Guard against floating-point rounding in either direction so the
        # returned cap strictly satisfies ttft_ms + n * ms_per_token <= deadline_ms.
        while (
            candidate > 0
            and request.ttft_ms + candidate * request.ms_per_token > request.deadline_ms
        ):
            candidate -= 1
        while (
            request.ttft_ms + (candidate + 1) * request.ms_per_token
            <= request.deadline_ms
        ):
            candidate += 1
        max_new_tokens_by_deadline = candidate
    else:
        max_new_tokens_by_deadline = 0

    max_safe_new_tokens = min(max_new_tokens_by_vram, max_new_tokens_by_deadline)

    requested_latency_ms = request.ttft_ms + request.max_new_tokens * request.ms_per_token
    safe_latency_ms = request.ttft_ms + max_safe_new_tokens * request.ms_per_token
    latency_margin_ms = request.deadline_ms - requested_latency_ms

    safe_kv_bytes = compute_kv_cache_bytes(
        config=config,
        batch_size=request.batch_size,
        total_tokens=request.prompt_tokens + max_safe_new_tokens,
    )

    fits_vram = requested_kv_bytes <= request.vram_kv_ceiling_bytes
    fits_deadline = requested_latency_ms <= request.deadline_ms
    allowed = fits_vram and fits_deadline

    violations: list[str] = []
    if not prompt_fits_vram:
        violations.append(
            f"prompt_kv_oom: prompt KV cache {prompt_kv_bytes} B "
            f"({bytes_to_gib(prompt_kv_bytes):.4f} GiB / {bytes_to_gb(prompt_kv_bytes):.4f} GB) "
            f"exceeds ceiling {request.vram_kv_ceiling_bytes} B "
            f"({bytes_to_gib(request.vram_kv_ceiling_bytes):.4f} GiB / "
            f"{bytes_to_gb(request.vram_kv_ceiling_bytes):.4f} GB)"
        )
    elif not fits_vram:
        violations.append(
            f"kv_vram_exceeded: requested KV cache {requested_kv_bytes} B "
            f"({bytes_to_gib(requested_kv_bytes):.4f} GiB / {bytes_to_gb(requested_kv_bytes):.4f} GB) "
            f"exceeds ceiling {request.vram_kv_ceiling_bytes} B; "
            f"max_new_tokens_by_vram={max_new_tokens_by_vram}"
        )

    if not ttft_fits_deadline:
        violations.append(
            f"ttft_deadline_exceeded: ttft {request.ttft_ms:.3f} ms "
            f"exceeds control-loop deadline {request.deadline_ms:.3f} ms"
        )
    elif not fits_deadline:
        violations.append(
            f"control_loop_deadline_starvation: requested latency {requested_latency_ms:.3f} ms "
            f"exceeds deadline {request.deadline_ms:.3f} ms; "
            f"max_new_tokens_by_deadline={max_new_tokens_by_deadline}"
        )

    if allowed:
        action: BudgetAction = "allow"
    elif prompt_fits_vram and ttft_fits_deadline and max_safe_new_tokens > 0:
        action = "truncate"
    else:
        action = "reject"

    return KVBudgetVerdict(
        model_name=config.name,
        attention_layout=config.attention_layout,
        allowed=allowed,
        action=action,
        requested_new_tokens=request.max_new_tokens,
        max_safe_new_tokens=max_safe_new_tokens,
        max_new_tokens_by_vram=max_new_tokens_by_vram,
        max_new_tokens_by_deadline=max_new_tokens_by_deadline,
        kv_bytes_per_token_per_seq=kv_bytes_per_token_per_seq,
        kv_bytes_per_decode_step=kv_bytes_per_decode_step,
        prompt_kv_bytes=prompt_kv_bytes,
        requested_kv_bytes=requested_kv_bytes,
        requested_kv_gib=bytes_to_gib(requested_kv_bytes),
        requested_kv_gb=bytes_to_gb(requested_kv_bytes),
        safe_kv_bytes=safe_kv_bytes,
        safe_kv_gib=bytes_to_gib(safe_kv_bytes),
        safe_kv_gb=bytes_to_gb(safe_kv_bytes),
        vram_kv_ceiling_bytes=request.vram_kv_ceiling_bytes,
        vram_kv_ceiling_gib=bytes_to_gib(request.vram_kv_ceiling_bytes),
        vram_kv_ceiling_gb=bytes_to_gb(request.vram_kv_ceiling_bytes),
        vram_utilization=requested_kv_bytes / request.vram_kv_ceiling_bytes,
        ttft_ms=request.ttft_ms,
        ms_per_token=request.ms_per_token,
        requested_latency_ms=requested_latency_ms,
        safe_latency_ms=safe_latency_ms,
        deadline_ms=request.deadline_ms,
        latency_margin_ms=latency_margin_ms,
        prompt_fits_vram=prompt_fits_vram,
        ttft_fits_deadline=ttft_fits_deadline,
        fits_vram=fits_vram,
        fits_deadline=fits_deadline,
        violations=tuple(violations),
    )
