"""Stream 43 (sys-roofline-budgeter): Hardware roofline & memory-bandwidth feasibility budgeter.

Evaluates whether a robotics control or foundation-model policy can meet its
hard real-time control-loop deadline and memory-capacity envelope on a target
edge or workstation compute platform using the classical Williams–Waterman–Patterson
roofline model.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal, Mapping

BottleneckKind = Literal["memory_bound", "compute_bound"]


def _validate_positive_finite(name: str, value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive finite number, got {value!r}")
    val = float(value)
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError(f"{name} must be a positive finite number, got {value!r}")
    return val


def _validate_positive_int(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    return value


def _validate_unit_interval(name: str, value: float) -> float:
    val = _validate_positive_finite(name, value)
    if val > 1.0:
        raise ValueError(f"{name} must be in (0, 1], got {value!r}")
    return val


@dataclass(frozen=True, slots=True)
class HardwareTarget:
    """Compute, memory-bandwidth, and memory-capacity envelope of a hardware target.

    All rates and sizes use SI base units (FLOPs/s, bytes/s, bytes) so roofline
    equations remain unit-consistent without hidden binary/decimal conversions.
    """

    name: str
    peak_flops_per_s: float
    memory_bandwidth_bytes_per_s: float
    memory_capacity_bytes: int
    default_utilization_efficiency: float = 0.5

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError(f"name must be a non-empty string, got {self.name!r}")
        _validate_positive_finite("peak_flops_per_s", self.peak_flops_per_s)
        _validate_positive_finite(
            "memory_bandwidth_bytes_per_s",
            self.memory_bandwidth_bytes_per_s,
        )
        _validate_positive_int("memory_capacity_bytes", self.memory_capacity_bytes)
        _validate_unit_interval(
            "default_utilization_efficiency",
            self.default_utilization_efficiency,
        )

    @property
    def ridge_point(self) -> float:
        """Operational intensity (FLOPs/byte) where compute and memory roofs meet."""
        return self.peak_flops_per_s / self.memory_bandwidth_bytes_per_s


@dataclass(frozen=True, slots=True)
class PolicyComputeProfile:
    """Per-step compute and memory profile of a robotics inference policy."""

    name: str
    flops: float
    bytes_moved: float
    memory_footprint_bytes: int

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError(f"name must be a non-empty string, got {self.name!r}")
        _validate_positive_finite("flops", self.flops)
        _validate_positive_finite("bytes_moved", self.bytes_moved)
        _validate_positive_int("memory_footprint_bytes", self.memory_footprint_bytes)

    @property
    def arithmetic_intensity(self) -> float:
        """Operational intensity in FLOPs per byte transferred."""
        return self.flops / self.bytes_moved


@dataclass(frozen=True, slots=True)
class RooflineAssessment:
    """Result of evaluating a policy compute profile against a hardware roofline."""

    target_name: str
    policy_name: str
    period_ms: float
    utilization_efficiency: float
    arithmetic_intensity: float
    ridge_point: float
    bottleneck: BottleneckKind
    attainable_flops_per_s: float
    compute_latency_ms: float
    memory_latency_ms: float
    min_latency_ms: float
    budgeted_latency_ms: float
    latency_margin_ms: float
    memory_footprint_bytes: int
    memory_capacity_bytes: int
    memory_utilization: float
    feasible: bool
    violations: tuple[str, ...]


HARDWARE_TARGETS: Mapping[str, HardwareTarget] = MappingProxyType(
    {
        "jetson_orin_nano": HardwareTarget(
            name="jetson_orin_nano",
            peak_flops_per_s=20.0e12,
            memory_bandwidth_bytes_per_s=68.0e9,
            memory_capacity_bytes=8_000_000_000,
            default_utilization_efficiency=0.50,
        ),
        "jetson_orin_agx": HardwareTarget(
            name="jetson_orin_agx",
            peak_flops_per_s=138.0e12,
            memory_bandwidth_bytes_per_s=204.8e9,
            memory_capacity_bytes=64_000_000_000,
            default_utilization_efficiency=0.55,
        ),
        "industrial_ipc_cpu": HardwareTarget(
            name="industrial_ipc_cpu",
            peak_flops_per_s=1.0e12,
            memory_bandwidth_bytes_per_s=50.0e9,
            memory_capacity_bytes=32_000_000_000,
            default_utilization_efficiency=0.45,
        ),
        "rtx_4090": HardwareTarget(
            name="rtx_4090",
            peak_flops_per_s=165.2e12,
            memory_bandwidth_bytes_per_s=1_008.0e9,
            memory_capacity_bytes=24_000_000_000,
            default_utilization_efficiency=0.65,
        ),
    }
)


def get_hardware_target(name: str) -> HardwareTarget:
    """Return a built-in hardware target preset by name."""
    if name not in HARDWARE_TARGETS:
        valid = ", ".join(sorted(HARDWARE_TARGETS))
        raise ValueError(f"Unknown hardware target {name!r}; expected one of: {valid}")
    return HARDWARE_TARGETS[name]


def assess_roofline(
    target: HardwareTarget | str,
    policy: PolicyComputeProfile,
    period_ms: float,
    utilization_efficiency: float | None = None,
    *,
    max_memory_fraction: float = 1.0,
) -> RooflineAssessment:
    """Assess whether ``policy`` is feasible on ``target`` within ``period_ms``.

    Parameters
    ----------
    target:
        Either a :class:`HardwareTarget` instance or a preset key in
        :data:`HARDWARE_TARGETS`.
    policy:
        Per-step compute, memory-traffic, and resident-footprint profile.
    period_ms:
        Hard control-loop deadline in milliseconds (e.g. ``5.0`` for 200 Hz).
    utilization_efficiency:
        Conservative sustained efficiency factor in ``(0, 1]`` used to compute
        ``budgeted_latency_ms = min_latency_ms / utilization_efficiency``.
        Defaults to ``target.default_utilization_efficiency``.
    max_memory_fraction:
        Maximum allowed fraction of ``target.memory_capacity_bytes`` in ``(0, 1]``.
    """
    resolved_target = (
        get_hardware_target(target) if isinstance(target, str) else target
    )
    if not isinstance(resolved_target, HardwareTarget):
        raise TypeError(
            f"target must be a HardwareTarget or preset name, got {type(target).__name__}"
        )
    if not isinstance(policy, PolicyComputeProfile):
        raise TypeError(
            f"policy must be a PolicyComputeProfile, got {type(policy).__name__}"
        )

    deadline_ms = _validate_positive_finite("period_ms", period_ms)
    eff = (
        resolved_target.default_utilization_efficiency
        if utilization_efficiency is None
        else _validate_unit_interval("utilization_efficiency", utilization_efficiency)
    )
    mem_frac = _validate_unit_interval("max_memory_fraction", max_memory_fraction)

    arithmetic_intensity = policy.flops / policy.bytes_moved
    ridge_point = resolved_target.ridge_point
    bottleneck: BottleneckKind = (
        "memory_bound" if arithmetic_intensity < ridge_point else "compute_bound"
    )

    memory_roof_flops_per_s = (
        resolved_target.memory_bandwidth_bytes_per_s * arithmetic_intensity
    )
    attainable_flops_per_s = min(
        resolved_target.peak_flops_per_s,
        memory_roof_flops_per_s,
    )

    compute_latency_ms = (policy.flops / resolved_target.peak_flops_per_s) * 1_000.0
    memory_latency_ms = (
        policy.bytes_moved / resolved_target.memory_bandwidth_bytes_per_s
    ) * 1_000.0
    min_latency_ms = max(compute_latency_ms, memory_latency_ms)
    budgeted_latency_ms = min_latency_ms / eff
    latency_margin_ms = deadline_ms - budgeted_latency_ms

    memory_utilization = (
        policy.memory_footprint_bytes / resolved_target.memory_capacity_bytes
    )
    memory_budget_bytes = resolved_target.memory_capacity_bytes * mem_frac

    violations: list[str] = []
    if budgeted_latency_ms > deadline_ms:
        violations.append(
            f"latency_deadline_exceeded: budgeted_latency_ms={budgeted_latency_ms:.4f} ms "
            f"> period_ms={deadline_ms:.4f} ms (bottleneck={bottleneck}, "
            f"min_latency_ms={min_latency_ms:.4f} ms, efficiency={eff:.2f})"
        )
    if policy.memory_footprint_bytes > memory_budget_bytes:
        violations.append(
            f"memory_capacity_exceeded: footprint={policy.memory_footprint_bytes} bytes "
            f"> budget={int(memory_budget_bytes)} bytes "
            f"(capacity={resolved_target.memory_capacity_bytes} bytes, "
            f"max_memory_fraction={mem_frac:.2f})"
        )

    return RooflineAssessment(
        target_name=resolved_target.name,
        policy_name=policy.name,
        period_ms=deadline_ms,
        utilization_efficiency=eff,
        arithmetic_intensity=arithmetic_intensity,
        ridge_point=ridge_point,
        bottleneck=bottleneck,
        attainable_flops_per_s=attainable_flops_per_s,
        compute_latency_ms=compute_latency_ms,
        memory_latency_ms=memory_latency_ms,
        min_latency_ms=min_latency_ms,
        budgeted_latency_ms=budgeted_latency_ms,
        latency_margin_ms=latency_margin_ms,
        memory_footprint_bytes=policy.memory_footprint_bytes,
        memory_capacity_bytes=resolved_target.memory_capacity_bytes,
        memory_utilization=memory_utilization,
        feasible=len(violations) == 0,
        violations=tuple(violations),
    )
