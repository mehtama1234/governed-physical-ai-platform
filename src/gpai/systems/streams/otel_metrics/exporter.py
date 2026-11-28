"""OpenTelemetry OTLP JSON and Prometheus text-exposition metrics registry & exporter.

Provides lock-protected, zero-hot-path-I/O in-memory metric instruments
(``Counter``, ``Gauge``, ``Histogram``) managed by a ``MetricRegistry``, with
on-demand snapshot export to:

- OpenTelemetry OTLP/JSON (``resourceMetrics`` schema) via :func:`export_otlp_json`
- Prometheus text exposition format (0.0.4) via :func:`export_prometheus_text`

Designed for governed physical-AI telemetry including control-loop latency
histograms, gateway fallback counters, safety-filter intervention rates, and
physics residual gauges.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
import json
import math
import re
import threading
import time
from typing import Any

_METRIC_NAME_RE = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_.:]*$")
_LABEL_KEY_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_.]*$")

DEFAULT_LATENCY_BUCKETS: tuple[float, ...] = (
    0.0005,
    0.001,
    0.002,
    0.005,
    0.01,
    0.02,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
)

AGGREGATION_TEMPORALITY_CUMULATIVE = 2

LabelTuple = tuple[tuple[str, str], ...]


def _validate_metric_name(name: str) -> str:
    if not isinstance(name, str) or not _METRIC_NAME_RE.match(name):
        raise ValueError(f"Invalid metric name: {name!r}")
    return name


def _validate_finite_number(value: float, *, field_name: str = "value") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a finite real number, got {value!r}")
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"{field_name} must be finite, got {value!r}")
    return fval


def _normalize_labels(labels: Mapping[str, str] | None) -> LabelTuple:
    if not labels:
        return ()
    items: list[tuple[str, str]] = []
    for k, v in labels.items():
        if not isinstance(k, str) or not _LABEL_KEY_RE.match(k):
            raise ValueError(f"Invalid label key: {k!r}")
        if not isinstance(v, str):
            raise ValueError(f"Label value for {k!r} must be a str, got {type(v).__name__}")
        items.append((k, v))
    items.sort(key=lambda pair: pair[0])
    return tuple(items)


@dataclass(frozen=True)
class HistogramSeriesSnapshot:
    """Point-in-time snapshot of a single labeled histogram series."""

    labels: LabelTuple
    bounds: tuple[float, ...]
    bucket_counts: tuple[int, ...]  # Non-cumulative per-bucket counts, len == len(bounds) + 1
    count: int
    total_sum: float
    min_value: float | None
    max_value: float | None


@dataclass
class _HistogramAccumulator:
    """Mutable per-label histogram state protected by its parent Histogram lock."""

    bucket_counts: list[int]
    count: int = 0
    total_sum: float = 0.0
    min_value: float | None = None
    max_value: float | None = None


class Counter:
    """Thread-safe monotonic counter supporting labeled series."""

    def __init__(
        self,
        name: str,
        description: str = "",
        unit: str = "1",
        *,
        start_time_ns: int | None = None,
    ) -> None:
        self.name = _validate_metric_name(name)
        self.description = description
        self.unit = unit
        self.start_time_ns = time.time_ns() if start_time_ns is None else int(start_time_ns)
        self._lock = threading.Lock()
        self._values: dict[LabelTuple, float] = {}

    def inc(self, amount: float = 1.0, labels: Mapping[str, str] | None = None) -> float:
        """Increment the counter by a finite non-negative amount."""
        delta = _validate_finite_number(amount, field_name="counter increment")
        if delta < 0.0:
            raise ValueError(f"Counter increment must be non-negative, got {amount!r}")
        key = _normalize_labels(labels)
        with self._lock:
            new_val = self._values.get(key, 0.0) + delta
            self._values[key] = new_val
            return new_val

    def get(self, labels: Mapping[str, str] | None = None) -> float:
        """Return the current counter value for the given label set (0.0 if unseen)."""
        key = _normalize_labels(labels)
        with self._lock:
            return self._values.get(key, 0.0)

    def snapshot(self) -> list[tuple[LabelTuple, float]]:
        """Return a deterministic point-in-time copy of all labeled series."""
        with self._lock:
            items = list(self._values.items())
        items.sort(key=lambda pair: pair[0])
        return items


class Gauge:
    """Thread-safe instantaneous gauge supporting labeled series."""

    def __init__(
        self,
        name: str,
        description: str = "",
        unit: str = "1",
        *,
        start_time_ns: int | None = None,
    ) -> None:
        self.name = _validate_metric_name(name)
        self.description = description
        self.unit = unit
        self.start_time_ns = time.time_ns() if start_time_ns is None else int(start_time_ns)
        self._lock = threading.Lock()
        self._values: dict[LabelTuple, float] = {}

    def set(self, value: float, labels: Mapping[str, str] | None = None) -> float:
        """Set the gauge to a finite value."""
        fval = _validate_finite_number(value, field_name="gauge value")
        key = _normalize_labels(labels)
        with self._lock:
            self._values[key] = fval
            return fval

    def inc(self, amount: float = 1.0, labels: Mapping[str, str] | None = None) -> float:
        """Add a finite delta to the gauge."""
        delta = _validate_finite_number(amount, field_name="gauge increment")
        key = _normalize_labels(labels)
        with self._lock:
            new_val = self._values.get(key, 0.0) + delta
            self._values[key] = new_val
            return new_val

    def dec(self, amount: float = 1.0, labels: Mapping[str, str] | None = None) -> float:
        """Subtract a finite delta from the gauge."""
        delta = _validate_finite_number(amount, field_name="gauge decrement")
        key = _normalize_labels(labels)
        with self._lock:
            new_val = self._values.get(key, 0.0) - delta
            self._values[key] = new_val
            return new_val

    def get(self, labels: Mapping[str, str] | None = None) -> float:
        """Return the current gauge value for the given label set (0.0 if unseen)."""
        key = _normalize_labels(labels)
        with self._lock:
            return self._values.get(key, 0.0)

    def snapshot(self) -> list[tuple[LabelTuple, float]]:
        """Return a deterministic point-in-time copy of all labeled series."""
        with self._lock:
            items = list(self._values.items())
        items.sort(key=lambda pair: pair[0])
        return items


class Histogram:
    """Thread-safe explicit-bucket histogram supporting labeled series."""

    def __init__(
        self,
        name: str,
        description: str = "",
        unit: str = "1",
        buckets: Iterable[float] = DEFAULT_LATENCY_BUCKETS,
        *,
        start_time_ns: int | None = None,
    ) -> None:
        self.name = _validate_metric_name(name)
        self.description = description
        self.unit = unit
        self.start_time_ns = time.time_ns() if start_time_ns is None else int(start_time_ns)

        validated_bounds: list[float] = []
        for b in buckets:
            fb = _validate_finite_number(b, field_name="histogram bucket bound")
            if validated_bounds and fb <= validated_bounds[-1]:
                raise ValueError(
                    f"Histogram bucket bounds must be strictly increasing, got {buckets!r}"
                )
            validated_bounds.append(fb)
        if not validated_bounds:
            raise ValueError("Histogram must define at least one finite bucket bound")

        self.buckets: tuple[float, ...] = tuple(validated_bounds)
        self._lock = threading.Lock()
        self._series: dict[LabelTuple, _HistogramAccumulator] = {}

    def _bucket_index(self, value: float) -> int:
        for idx, bound in enumerate(self.buckets):
            if value <= bound:
                return idx
        return len(self.buckets)

    def observe(self, value: float, labels: Mapping[str, str] | None = None) -> None:
        """Record a finite observation into the histogram."""
        fval = _validate_finite_number(value, field_name="histogram observation")
        key = _normalize_labels(labels)
        bucket_idx = self._bucket_index(fval)
        with self._lock:
            acc = self._series.get(key)
            if acc is None:
                acc = _HistogramAccumulator(bucket_counts=[0] * (len(self.buckets) + 1))
                self._series[key] = acc
            acc.bucket_counts[bucket_idx] += 1
            acc.count += 1
            acc.total_sum += fval
            if acc.min_value is None or fval < acc.min_value:
                acc.min_value = fval
            if acc.max_value is None or fval > acc.max_value:
                acc.max_value = fval

    def snapshot(self) -> list[HistogramSeriesSnapshot]:
        """Return a deterministic point-in-time copy of all labeled series."""
        with self._lock:
            raw = [
                HistogramSeriesSnapshot(
                    labels=labels,
                    bounds=self.buckets,
                    bucket_counts=tuple(acc.bucket_counts),
                    count=acc.count,
                    total_sum=acc.total_sum,
                    min_value=acc.min_value,
                    max_value=acc.max_value,
                )
                for labels, acc in self._series.items()
            ]
        raw.sort(key=lambda item: item.labels)
        return raw


MetricInstrument = Counter | Gauge | Histogram


class MetricRegistry:
    """Thread-safe registry for Counter, Gauge, and Histogram instruments."""

    def __init__(
        self,
        *,
        service_name: str = "governed-physical-ai-platform",
        resource_attributes: Mapping[str, str] | None = None,
    ) -> None:
        self.service_name = service_name
        attrs = dict(resource_attributes) if resource_attributes else {}
        attrs.setdefault("service.name", service_name)
        self.resource_attributes: dict[str, str] = attrs
        self._lock = threading.Lock()
        self._metrics: dict[str, MetricInstrument] = {}

    def register(self, metric: MetricInstrument) -> MetricInstrument:
        """Register an existing metric instrument; rejects duplicate names."""
        with self._lock:
            if metric.name in self._metrics:
                raise ValueError(f"Metric already registered: {metric.name!r}")
            self._metrics[metric.name] = metric
            return metric

    def counter(self, name: str, description: str = "", unit: str = "1") -> Counter:
        """Create and register a new Counter, or return it if identical type exists."""
        _validate_metric_name(name)
        with self._lock:
            existing = self._metrics.get(name)
            if existing is not None:
                if not isinstance(existing, Counter):
                    raise TypeError(
                        f"Metric {name!r} already registered as {type(existing).__name__}"
                    )
                return existing
            metric = Counter(name=name, description=description, unit=unit)
            self._metrics[name] = metric
            return metric

    def gauge(self, name: str, description: str = "", unit: str = "1") -> Gauge:
        """Create and register a new Gauge, or return it if identical type exists."""
        _validate_metric_name(name)
        with self._lock:
            existing = self._metrics.get(name)
            if existing is not None:
                if not isinstance(existing, Gauge):
                    raise TypeError(
                        f"Metric {name!r} already registered as {type(existing).__name__}"
                    )
                return existing
            metric = Gauge(name=name, description=description, unit=unit)
            self._metrics[name] = metric
            return metric

    def histogram(
        self,
        name: str,
        description: str = "",
        unit: str = "1",
        buckets: Iterable[float] = DEFAULT_LATENCY_BUCKETS,
    ) -> Histogram:
        """Create and register a new Histogram, or return it if identical type exists."""
        _validate_metric_name(name)
        with self._lock:
            existing = self._metrics.get(name)
            if existing is not None:
                if not isinstance(existing, Histogram):
                    raise TypeError(
                        f"Metric {name!r} already registered as {type(existing).__name__}"
                    )
                return existing
            metric = Histogram(
                name=name,
                description=description,
                unit=unit,
                buckets=buckets,
            )
            self._metrics[name] = metric
            return metric

    def get(self, name: str) -> MetricInstrument | None:
        """Retrieve a registered metric by name, or None if not registered."""
        with self._lock:
            return self._metrics.get(name)

    def metrics(self) -> list[MetricInstrument]:
        """Return all registered metrics sorted deterministically by name."""
        with self._lock:
            items = list(self._metrics.values())
        items.sort(key=lambda m: m.name)
        return items


@dataclass(frozen=True)
class PhysicalAIMetricSet:
    """Canonical physical-AI telemetry instruments registered in a MetricRegistry."""

    control_loop_latency: Histogram
    gateway_fallbacks: Counter
    safety_filter_intervention_rate: Gauge
    physics_residual: Gauge


def register_physical_ai_metrics(registry: MetricRegistry) -> PhysicalAIMetricSet:
    """Register standard physical-AI control, gateway, safety, and physics metrics."""
    return PhysicalAIMetricSet(
        control_loop_latency=registry.histogram(
            "control_loop_latency_seconds",
            description="End-to-end control-loop tick latency in seconds.",
            unit="s",
            buckets=(0.0005, 0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1),
        ),
        gateway_fallbacks=registry.counter(
            "gateway_fallback_total",
            description="Total number of gateway fallback activations.",
            unit="1",
        ),
        safety_filter_intervention_rate=registry.gauge(
            "safety_filter_intervention_rate",
            description="Current fraction of control actions modified by the safety filter.",
            unit="1",
        ),
        physics_residual=registry.gauge(
            "physics_residual_norm",
            description="Instantaneous L2 norm of physics model residual.",
            unit="1",
        ),
    )


def _prom_escape_help(text: str) -> str:
    return text.replace("\\", "\\\\").replace("\n", "\\n")


def _prom_escape_label_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _prom_metric_name(name: str) -> str:
    return name.replace(".", "_")


def _prom_label_key(key: str) -> str:
    return key.replace(".", "_")


def _format_prom_number(value: float) -> str:
    if value == 0.0:
        return "0"
    if float(value).is_integer() and abs(value) < 1e15:
        return str(int(value))
    return f"{value:.12g}"


def _format_prom_labels(
    labels: LabelTuple,
    extra: tuple[tuple[str, str], ...] = (),
) -> str:
    parts = [
        f'{_prom_label_key(k)}="{_prom_escape_label_value(v)}"'
        for k, v in (*labels, *extra)
    ]
    if not parts:
        return ""
    return "{" + ",".join(parts) + "}"


def export_prometheus_text(registry: MetricRegistry) -> str:
    """Export all metrics in Prometheus text exposition format (version 0.0.4)."""
    lines: list[str] = []
    for metric in registry.metrics():
        prom_name = _prom_metric_name(metric.name)
        lines.append(f"# HELP {prom_name} {_prom_escape_help(metric.description)}")

        if isinstance(metric, Counter):
            lines.append(f"# TYPE {prom_name} counter")
            for labels, value in metric.snapshot():
                label_str = _format_prom_labels(labels)
                lines.append(f"{prom_name}{label_str} {_format_prom_number(value)}")
        elif isinstance(metric, Gauge):
            lines.append(f"# TYPE {prom_name} gauge")
            for labels, value in metric.snapshot():
                label_str = _format_prom_labels(labels)
                lines.append(f"{prom_name}{label_str} {_format_prom_number(value)}")
        elif isinstance(metric, Histogram):
            lines.append(f"# TYPE {prom_name} histogram")
            for series in metric.snapshot():
                cumulative = 0
                for bound, bucket_count in zip(series.bounds, series.bucket_counts[:-1]):
                    cumulative += bucket_count
                    le_str = _format_prom_number(bound)
                    label_str = _format_prom_labels(series.labels, extra=(("le", le_str),))
                    lines.append(f"{prom_name}_bucket{label_str} {cumulative}")
                cumulative += series.bucket_counts[-1]
                inf_label_str = _format_prom_labels(series.labels, extra=(("le", "+Inf"),))
                lines.append(f"{prom_name}_bucket{inf_label_str} {cumulative}")
                base_label_str = _format_prom_labels(series.labels)
                lines.append(
                    f"{prom_name}_sum{base_label_str} {_format_prom_number(series.total_sum)}"
                )
                lines.append(f"{prom_name}_count{base_label_str} {series.count}")

    if not lines:
        return ""
    return "\n".join(lines) + "\n"


def _otlp_attributes(pairs: Iterable[tuple[str, str]]) -> list[dict[str, Any]]:
    return [{"key": k, "value": {"stringValue": v}} for k, v in pairs]


def build_otlp_payload(
    registry: MetricRegistry,
    *,
    resource_attributes: Mapping[str, str] | None = None,
    scope_name: str = "gpai.systems.streams.otel_metrics",
    scope_version: str = "1.0.0",
    timestamp_ns: int | None = None,
) -> dict[str, Any]:
    """Build an OpenTelemetry OTLP/JSON ``resourceMetrics`` dictionary snapshot."""
    now_ns = time.time_ns() if timestamp_ns is None else int(timestamp_ns)
    now_ns_str = str(now_ns)

    merged_resource_attrs = dict(registry.resource_attributes)
    if resource_attributes:
        merged_resource_attrs.update(resource_attributes)
    sorted_resource_attrs = sorted(merged_resource_attrs.items(), key=lambda pair: pair[0])

    otlp_metrics: list[dict[str, Any]] = []
    for metric in registry.metrics():
        start_ns_str = str(metric.start_time_ns)
        base_entry: dict[str, Any] = {
            "name": metric.name,
            "description": metric.description,
            "unit": metric.unit,
        }

        if isinstance(metric, Counter):
            data_points = [
                {
                    "attributes": _otlp_attributes(labels),
                    "startTimeUnixNano": start_ns_str,
                    "timeUnixNano": now_ns_str,
                    "asDouble": value,
                }
                for labels, value in metric.snapshot()
            ]
            base_entry["sum"] = {
                "dataPoints": data_points,
                "aggregationTemporality": AGGREGATION_TEMPORALITY_CUMULATIVE,
                "isMonotonic": True,
            }
        elif isinstance(metric, Gauge):
            data_points = [
                {
                    "attributes": _otlp_attributes(labels),
                    "timeUnixNano": now_ns_str,
                    "asDouble": value,
                }
                for labels, value in metric.snapshot()
            ]
            base_entry["gauge"] = {
                "dataPoints": data_points,
            }
        elif isinstance(metric, Histogram):
            data_points = []
            for series in metric.snapshot():
                dp: dict[str, Any] = {
                    "attributes": _otlp_attributes(series.labels),
                    "startTimeUnixNano": start_ns_str,
                    "timeUnixNano": now_ns_str,
                    "count": str(series.count),
                    "sum": series.total_sum,
                    "explicitBounds": list(series.bounds),
                    "bucketCounts": [str(c) for c in series.bucket_counts],
                }
                if series.min_value is not None:
                    dp["min"] = series.min_value
                if series.max_value is not None:
                    dp["max"] = series.max_value
                data_points.append(dp)
            base_entry["histogram"] = {
                "dataPoints": data_points,
                "aggregationTemporality": AGGREGATION_TEMPORALITY_CUMULATIVE,
            }

        otlp_metrics.append(base_entry)

    return {
        "resourceMetrics": [
            {
                "resource": {
                    "attributes": _otlp_attributes(sorted_resource_attrs),
                },
                "scopeMetrics": [
                    {
                        "scope": {
                            "name": scope_name,
                            "version": scope_version,
                        },
                        "metrics": otlp_metrics,
                    }
                ],
            }
        ]
    }


def export_otlp_json(
    registry: MetricRegistry,
    *,
    resource_attributes: Mapping[str, str] | None = None,
    scope_name: str = "gpai.systems.streams.otel_metrics",
    scope_version: str = "1.0.0",
    timestamp_ns: int | None = None,
    indent: int | None = None,
) -> str:
    """Serialize a MetricRegistry snapshot to OpenTelemetry OTLP/JSON text."""
    payload = build_otlp_payload(
        registry,
        resource_attributes=resource_attributes,
        scope_name=scope_name,
        scope_version=scope_version,
        timestamp_ns=timestamp_ns,
    )
    return json.dumps(payload, indent=indent)
