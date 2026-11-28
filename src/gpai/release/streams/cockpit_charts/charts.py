"""Zero-CDN, theme-token-aware inline SVG chart generators for the Executive Cockpit.

Stream 55 (`ui-cockpit-live-charts`):
Pure Python 3.12 stdlib SVG builders using CSS custom properties (`var(--ink)`,
`var(--accent)`, `var(--ok)`, `var(--border)`, etc.) so charts render cleanly in
both light and dark themes with zero external dependencies and zero text clipping.
"""

from __future__ import annotations

from dataclasses import dataclass
import html
import math
from typing import Any, Mapping, Sequence

SVG_NS = "http://www.w3.org/2000/svg"
_FONT_FAMILY = "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif"
_MONO_FAMILY = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"


@dataclass(frozen=True)
class BackendLatency:
    """Latency percentile summary for a single execution backend."""

    backend: str
    p50_ms: float
    p95_ms: float
    p99_ms: float


@dataclass(frozen=True)
class PhasePoint:
    """A single (position, velocity) state on a 2D phase portrait."""

    position: float
    velocity: float


@dataclass(frozen=True)
class FaultTimelineEntry:
    """Normalized fault-injection outcome for timeline rendering."""

    fault_id: str
    expected_guard: str = ""
    actual_status: str = ""
    actual_reason: str = ""
    fail_closed_passed: bool = True


def _esc(value: Any) -> str:
    """Escape text/attribute content for safe XML 1.0 embedding."""
    return html.escape(str(value), quote=True)


def _truncate(text: str, max_chars: int) -> str:
    """Truncate label text to prevent SVG text clipping."""
    if max_chars <= 1:
        return text[:1]
    if len(text) <= max_chars:
        return text
    return text[: max_chars - 1].rstrip() + "…"


def _sanitize_non_negative(value: Any) -> float:
    """Convert numeric input to a finite non-negative float."""
    try:
        num = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(num) or num < 0.0:
        return 0.0
    return num


def _format_ms(value: float) -> str:
    """Format millisecond latency compactly so labels never overflow margins."""
    if value == 0.0:
        return "0.00 ms"
    if value >= 10_000.0:
        return f"{value:.2e} ms"
    if value >= 100.0:
        return f"{value:.1f} ms"
    return f"{value:.2f} ms"


def _clamp(value: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, value))


def _coerce_latency(item: BackendLatency | Mapping[str, Any]) -> BackendLatency:
    if isinstance(item, BackendLatency):
        return BackendLatency(
            backend=str(item.backend),
            p50_ms=_sanitize_non_negative(item.p50_ms),
            p95_ms=_sanitize_non_negative(item.p95_ms),
            p99_ms=_sanitize_non_negative(item.p99_ms),
        )
    if isinstance(item, Mapping):
        nested = item.get("latency")
        src: Mapping[str, Any] = nested if isinstance(nested, Mapping) else item
        backend = item.get("backend") or item.get("name") or item.get("label") or "backend"
        p50 = src.get("p50_ms", src.get("p50", 0.0))
        p95 = src.get("p95_ms", src.get("p95", 0.0))
        p99 = src.get("p99_ms", src.get("p99", 0.0))
        return BackendLatency(
            backend=str(backend),
            p50_ms=_sanitize_non_negative(p50),
            p95_ms=_sanitize_non_negative(p95),
            p99_ms=_sanitize_non_negative(p99),
        )
    raise TypeError(f"Unsupported latency entry type: {type(item).__name__}")


def _coerce_phase_point(item: Any) -> PhasePoint | None:
    if isinstance(item, PhasePoint):
        pos, vel = item.position, item.velocity
    elif isinstance(item, Mapping):
        pos = item.get("position", item.get("x"))
        vel = item.get("velocity", item.get("v"))
    elif isinstance(item, (tuple, list)) and len(item) >= 2:
        pos, vel = item[0], item[1]
    elif hasattr(item, "position") and hasattr(item, "velocity"):
        pos, vel = item.position, item.velocity
    else:
        raise TypeError(f"Unsupported phase point type: {type(item).__name__}")

    try:
        pf = float(pos)
        vf = float(vel)
    except (TypeError, ValueError):
        return None
    if not (math.isfinite(pf) and math.isfinite(vf)):
        return None
    return PhasePoint(position=pf, velocity=vf)


def _coerce_fault_entry(item: Any, index: int) -> FaultTimelineEntry:
    if isinstance(item, FaultTimelineEntry):
        return item
    if isinstance(item, Mapping):
        fault_id = str(item.get("fault_id", item.get("id", f"fault_{index + 1}")))
        expected_guard = str(item.get("expected_guard", ""))
        actual_status = str(item.get("actual_status", item.get("status", "")))
        actual_reason = str(item.get("actual_reason", item.get("reason", "")))
        passed = bool(item.get("fail_closed_passed", item.get("passed", False)))
        return FaultTimelineEntry(
            fault_id=fault_id,
            expected_guard=expected_guard,
            actual_status=actual_status,
            actual_reason=actual_reason,
            fail_closed_passed=passed,
        )
    if hasattr(item, "fault_id") and hasattr(item, "fail_closed_passed"):
        return FaultTimelineEntry(
            fault_id=str(getattr(item, "fault_id")),
            expected_guard=str(getattr(item, "expected_guard", "")),
            actual_status=str(getattr(item, "actual_status", "")),
            actual_reason=str(getattr(item, "actual_reason", "")),
            fail_closed_passed=bool(getattr(item, "fail_closed_passed")),
        )
    raise TypeError(f"Unsupported fault outcome type: {type(item).__name__}")


def render_latency_bar_svg(
    backends: Sequence[BackendLatency | Mapping[str, Any]],
    *,
    title: str = "Backend Latency Distribution (Normalized 0–100%)",
    width: int = 760,
    row_height: int = 74,
) -> str:
    """Render a normalized [0..100%] horizontal bar chart comparing p50/p95/p99 across backends.

    Bar widths are normalized against the global maximum finite latency across all
    backends and strictly bounded inside the SVG `viewBox` even for extreme values.
    """
    view_w = max(480, int(width))
    entries = [_coerce_latency(b) for b in backends]

    header_h = 56
    footer_h = 34
    pad_left = 156
    pad_right = 112
    plot_x = pad_left
    plot_w = max(120, view_w - pad_left - pad_right)

    if not entries:
        view_h = 150
        return (
            f'<svg xmlns="{SVG_NS}" viewBox="0 0 {view_w} {view_h}" '
            f'width="100%" preserveAspectRatio="xMidYMid meet" '
            f'role="img" aria-label="{_esc(title)}" '
            f'style="max-width:100%;height:auto;display:block;font-family:{_FONT_FAMILY};">'
            f"<title>{_esc(title)}</title>"
            f'<rect x="1" y="1" width="{view_w - 2}" height="{view_h - 2}" rx="10" '
            f'fill="var(--surface, transparent)" stroke="var(--border)" stroke-width="1"/>'
            f'<text x="20" y="34" fill="var(--ink)" font-size="14" font-weight="700">{_esc(title)}</text>'
            f'<text x="{view_w // 2}" y="96" text-anchor="middle" fill="var(--ink)" '
            f'opacity="0.7" font-size="13">No backend latency samples available</text>'
            f"</svg>"
        )

    view_h = header_h + len(entries) * row_height + footer_h
    plot_top = header_h
    plot_bottom = header_h + len(entries) * row_height

    max_val = max(
        (max(e.p50_ms, e.p95_ms, e.p99_ms) for e in entries),
        default=0.0,
    )
    denom = max_val if max_val > 0.0 else 1.0

    parts: list[str] = [
        f'<svg xmlns="{SVG_NS}" viewBox="0 0 {view_w} {view_h}" '
        f'width="100%" preserveAspectRatio="xMidYMid meet" '
        f'role="img" aria-label="{_esc(title)}" '
        f'style="max-width:100%;height:auto;display:block;font-family:{_FONT_FAMILY};">',
        f"<title>{_esc(title)}</title>",
        f'<rect x="1" y="1" width="{view_w - 2}" height="{view_h - 2}" rx="10" '
        f'fill="var(--surface, transparent)" stroke="var(--border)" stroke-width="1"/>',
        f'<text x="20" y="32" fill="var(--ink)" font-size="14" font-weight="700">'
        f"{_esc(_truncate(title, 54))}</text>",
    ]

    # Legend (top-right, clear of title)
    legend_items = (
        ("p50", "var(--ok)", 0),
        ("p95", "var(--accent)", 58),
        ("p99", "var(--ink)", 116),
    )
    legend_x0 = view_w - 190
    parts.append('<g aria-label="Legend">')
    for label, color, dx in legend_items:
        lx = legend_x0 + dx
        parts.append(
            f'<rect x="{lx}" y="20" width="12" height="12" rx="3" fill="{color}"/>'
            f'<text x="{lx + 17}" y="30" fill="var(--ink)" font-size="11" font-weight="600">'
            f"{_esc(label)}</text>"
        )
    parts.append("</g>")

    # Normalized percentage gridlines [0%, 25%, 50%, 75%, 100%]
    parts.append('<g aria-label="Normalized Scale Grid">')
    for pct in (0, 25, 50, 75, 100):
        gx = round(plot_x + (pct / 100.0) * plot_w, 2)
        dash_attr = ' stroke-dasharray="3 3"' if pct not in (0, 100) else ""
        parts.append(
            f'<line x1="{gx}" y1="{plot_top}" x2="{gx}" y2="{plot_bottom}" '
            f'stroke="var(--border)" stroke-width="1"{dash_attr}/>'
            f'<text x="{gx}" y="{plot_bottom + 18}" text-anchor="middle" '
            f'fill="var(--ink)" opacity="0.72" font-size="10.5">{pct}%</text>'
        )
    parts.append("</g>")

    # Backend bar groups
    bar_h = 13
    bar_gap = 5
    max_label_chars = max(10, (pad_left - 28) // 7)

    for idx, entry in enumerate(entries):
        row_y = plot_top + idx * row_height
        row_mid = row_y + row_height / 2.0

        if idx > 0:
            parts.append(
                f'<line x1="16" y1="{row_y}" x2="{view_w - 16}" y2="{row_y}" '
                f'stroke="var(--border)" stroke-width="1" opacity="0.6"/>'
            )

        parts.append(
            f'<text x="{pad_left - 12}" y="{row_mid + 4:.1f}" text-anchor="end" '
            f'fill="var(--ink)" font-size="12" font-weight="600">'
            f"{_esc(_truncate(entry.backend, max_label_chars))}</text>"
        )

        metrics = (
            ("p50", entry.p50_ms, "var(--ok)"),
            ("p95", entry.p95_ms, "var(--accent)"),
            ("p99", entry.p99_ms, "var(--ink)"),
        )
        group_top = row_y + (row_height - (3 * bar_h + 2 * bar_gap)) / 2.0

        for m_idx, (m_label, m_val, color) in enumerate(metrics):
            ratio = _clamp(m_val / denom, 0.0, 1.0)
            bar_w = round(ratio * plot_w, 2)
            # Guarantee bar stays strictly within [0, plot_w]
            bar_w = _clamp(bar_w, 0.0, float(plot_w))
            by = round(group_top + m_idx * (bar_h + bar_gap), 2)
            pct_text = f"{ratio * 100.0:.0f}%"
            val_text = _format_ms(m_val)

            parts.append(
                f'<rect x="{plot_x}" y="{by}" width="{plot_w}" height="{bar_h}" rx="3" '
                f'fill="var(--border)" opacity="0.25"/>'
            )
            parts.append(
                f'<rect data-series="{_esc(m_label)}" data-pct="{pct_text}" '
                f'x="{plot_x}" y="{by}" width="{bar_w}" height="{bar_h}" rx="3" '
                f'fill="{color}">'
                f"<title>{_esc(entry.backend)} {m_label}: {_esc(val_text)} ({pct_text})</title>"
                f"</rect>"
            )
            parts.append(
                f'<text x="{plot_x + plot_w + 8}" y="{by + bar_h - 2.5:.1f}" '
                f'fill="var(--ink)" font-size="10.5" font-family="{_MONO_FAMILY}">'
                f"{_esc(val_text)}</text>"
            )

    parts.append("</svg>")
    return "\n".join(parts)


def _compute_invariant_boundary(
    *,
    x_min: float,
    x_max: float,
    v_max: float,
    u_brake: float,
    samples: int,
) -> list[tuple[float, float]]:
    """Sample the stopping-distance control-invariant set boundary polygon.

    For double-integrator dynamics with braking bound `u_brake > 0`:
      - Upper boundary (v >= 0): v(x) = min(v_max, sqrt(2 * u_brake * (x_max - x)))
      - Lower boundary (v <= 0): v(x) = -min(v_max, sqrt(2 * u_brake * (x - x_min)))
    """
    n = max(12, int(samples))
    upper: list[tuple[float, float]] = []
    lower: list[tuple[float, float]] = []

    for i in range(n + 1):
        frac = i / n
        x = x_min + frac * (x_max - x_min)
        v_up = min(v_max, math.sqrt(max(0.0, 2.0 * u_brake * (x_max - x))))
        upper.append((x, v_up))

    for i in range(n, -1, -1):
        frac = i / n
        x = x_min + frac * (x_max - x_min)
        v_lo = -min(v_max, math.sqrt(max(0.0, 2.0 * u_brake * (x - x_min))))
        lower.append((x, v_lo))

    return upper + lower


def render_phase_portrait_svg(
    trajectory: Sequence[Any],
    *,
    x_min: float = -2.0,
    x_max: float = 2.0,
    v_max: float = 2.0,
    u_brake: float = 2.0,
    target_position: float | None = None,
    title: str = "Phase Portrait · Stopping-Distance Invariant Set",
    width: int = 720,
    height: int = 420,
    boundary_samples: int = 80,
) -> str:
    """Render a (position, velocity) phase portrait with stopping-distance boundary parabola."""
    if not (math.isfinite(x_min) and math.isfinite(x_max) and x_min < x_max):
        raise ValueError("x_min and x_max must be finite with x_min < x_max")
    if not (math.isfinite(v_max) and v_max > 0.0):
        raise ValueError("v_max must be finite and > 0")
    if not (math.isfinite(u_brake) and u_brake > 0.0):
        raise ValueError("u_brake must be finite and > 0")

    view_w = max(460, int(width))
    view_h = max(300, int(height))

    pad_left = 72
    pad_right = 28
    pad_top = 56
    pad_bottom = 54
    plot_x = pad_left
    plot_y = pad_top
    plot_w = view_w - pad_left - pad_right
    plot_h = view_h - pad_top - pad_bottom

    # Slight visual margin around safety bounds so boundary parabola never touches frame edge
    x_span = x_max - x_min
    vx_lo = x_min - 0.1 * x_span
    vx_hi = x_max + 0.1 * x_span
    vv_lo = -1.15 * v_max
    vv_hi = 1.15 * v_max

    def map_x(x: float) -> float:
        ratio = _clamp((x - vx_lo) / (vx_hi - vx_lo), 0.0, 1.0)
        return round(plot_x + ratio * plot_w, 2)

    def map_v(v: float) -> float:
        ratio = _clamp((v - vv_lo) / (vv_hi - vv_lo), 0.0, 1.0)
        return round(plot_y + (1.0 - ratio) * plot_h, 2)

    boundary_pts = _compute_invariant_boundary(
        x_min=x_min,
        x_max=x_max,
        v_max=v_max,
        u_brake=u_brake,
        samples=boundary_samples,
    )
    boundary_svg_pts = " ".join(f"{map_x(px)},{map_v(pv)}" for px, pv in boundary_pts)

    traj_pts: list[PhasePoint] = []
    for raw in trajectory:
        pt = _coerce_phase_point(raw)
        if pt is not None:
            traj_pts.append(pt)

    parts: list[str] = [
        f'<svg xmlns="{SVG_NS}" viewBox="0 0 {view_w} {view_h}" '
        f'width="100%" preserveAspectRatio="xMidYMid meet" '
        f'role="img" aria-label="{_esc(title)}" '
        f'style="max-width:100%;height:auto;display:block;font-family:{_FONT_FAMILY};">',
        f"<title>{_esc(title)}</title>",
        f'<rect x="1" y="1" width="{view_w - 2}" height="{view_h - 2}" rx="10" '
        f'fill="var(--surface, transparent)" stroke="var(--border)" stroke-width="1"/>',
        f'<text x="20" y="32" fill="var(--ink)" font-size="14" font-weight="700">'
        f"{_esc(_truncate(title, 52))}</text>",
    ]

    # Legend (top-right)
    leg_x = view_w - 230
    parts.append(
        f'<g aria-label="Legend">'
        f'<rect x="{leg_x}" y="20" width="12" height="12" rx="2" '
        f'fill="var(--ok)" fill-opacity="0.2" stroke="var(--ok)" stroke-width="1.5"/>'
        f'<text x="{leg_x + 17}" y="30" fill="var(--ink)" font-size="11">Invariant Set</text>'
        f'<line x1="{leg_x + 106}" y1="26" x2="{leg_x + 124}" y2="26" '
        f'stroke="var(--accent)" stroke-width="2.5"/>'
        f'<text x="{leg_x + 130}" y="30" fill="var(--ink)" font-size="11">Trajectory</text>'
        f"</g>"
    )

    # Plot frame
    parts.append(
        f'<rect x="{plot_x}" y="{plot_y}" width="{plot_w}" height="{plot_h}" '
        f'fill="none" stroke="var(--border)" stroke-width="1"/>'
    )

    # Grid ticks (5 ticks on X, 5 ticks on V)
    parts.append('<g aria-label="Axes and Grid">')
    for i in range(5):
        frac = i / 4.0
        xv = x_min + frac * (x_max - x_min)
        sx = map_x(xv)
        parts.append(
            f'<line x1="{sx}" y1="{plot_y}" x2="{sx}" y2="{plot_y + plot_h}" '
            f'stroke="var(--border)" stroke-width="1" stroke-dasharray="3 3" opacity="0.7"/>'
            f'<text x="{sx}" y="{plot_y + plot_h + 18}" text-anchor="middle" '
            f'fill="var(--ink)" opacity="0.75" font-size="10.5">{xv:.1f}</text>'
        )

        vv = -v_max + frac * (2.0 * v_max)
        sy = map_v(vv)
        parts.append(
            f'<line x1="{plot_x}" y1="{sy}" x2="{plot_x + plot_w}" y2="{sy}" '
            f'stroke="var(--border)" stroke-width="1" stroke-dasharray="3 3" opacity="0.7"/>'
            f'<text x="{plot_x - 10}" y="{sy + 3.5:.1f}" text-anchor="end" '
            f'fill="var(--ink)" opacity="0.75" font-size="10.5">{vv:.1f}</text>'
        )

    # Origin axes if inside viewport
    if vx_lo <= 0.0 <= vx_hi:
        ox = map_x(0.0)
        parts.append(
            f'<line x1="{ox}" y1="{plot_y}" x2="{ox}" y2="{plot_y + plot_h}" '
            f'stroke="var(--ink)" stroke-width="1" opacity="0.35"/>'
        )
    if vv_lo <= 0.0 <= vv_hi:
        oy = map_v(0.0)
        parts.append(
            f'<line x1="{plot_x}" y1="{oy}" x2="{plot_x + plot_w}" y2="{oy}" '
            f'stroke="var(--ink)" stroke-width="1" opacity="0.35"/>'
        )
    parts.append("</g>")

    # Optional target position reference line
    if target_position is not None and math.isfinite(target_position):
        tx = map_x(target_position)
        parts.append(
            f'<line x1="{tx}" y1="{plot_y}" x2="{tx}" y2="{plot_y + plot_h}" '
            f'stroke="var(--accent)" stroke-width="1.2" stroke-dasharray="5 4" opacity="0.75">'
            f"<title>Target position: {target_position:.2f} m</title></line>"
        )

    # Stopping-distance invariant-set boundary polygon
    parts.append(
        f'<polygon data-role="invariant-set" points="{boundary_svg_pts}" '
        f'fill="var(--ok)" fill-opacity="0.14" stroke="var(--ok)" stroke-width="2">'
        f"<title>Safe stopping-distance invariant set (x in [{x_min:.2f}, {x_max:.2f}], "
        f"|v| &lt;= {v_max:.2f}, u_brake = {u_brake:.2f})</title>"
        f"</polygon>"
    )

    # Trajectory polyline + start/end markers
    if traj_pts:
        traj_svg_pts = " ".join(f"{map_x(p.position)},{map_v(p.velocity)}" for p in traj_pts)
        parts.append(
            f'<polyline data-role="trajectory" points="{traj_svg_pts}" '
            f'fill="none" stroke="var(--accent)" stroke-width="2.5" '
            f'stroke-linecap="round" stroke-linejoin="round"/>'
        )
        start = traj_pts[0]
        end = traj_pts[-1]
        parts.append(
            f'<circle cx="{map_x(start.position)}" cy="{map_v(start.velocity)}" r="4.5" '
            f'fill="var(--ink)" stroke="var(--surface, #ffffff)" stroke-width="1.5">'
            f"<title>Start: x={start.position:.2f}, v={start.velocity:.2f}</title></circle>"
        )
        parts.append(
            f'<circle cx="{map_x(end.position)}" cy="{map_v(end.velocity)}" r="5" '
            f'fill="var(--accent)" stroke="var(--surface, #ffffff)" stroke-width="1.5">'
            f"<title>End: x={end.position:.2f}, v={end.velocity:.2f}</title></circle>"
        )

    # Axis titles
    parts.append(
        f'<text x="{plot_x + plot_w / 2.0:.1f}" y="{view_h - 14}" text-anchor="middle" '
        f'fill="var(--ink)" font-size="12" font-weight="600">Position x (m)</text>'
    )
    mid_y = plot_y + plot_h / 2.0
    parts.append(
        f'<text x="20" y="{mid_y:.1f}" text-anchor="middle" '
        f'transform="rotate(-90 20 {mid_y:.1f})" '
        f'fill="var(--ink)" font-size="12" font-weight="600">Velocity v (m/s)</text>'
    )

    parts.append("</svg>")
    return "\n".join(parts)


def render_fault_timeline_svg(
    outcomes: Sequence[Any],
    *,
    title: str = "Fail-Closed Fault Injection Matrix (8 Scenarios)",
    width: int = 840,
    height: int = 210,
) -> str:
    """Render a horizontal status strip visualizing fault-injection outcomes."""
    view_w = max(520, int(width))
    view_h = max(200, int(height))
    entries = [_coerce_fault_entry(o, i) for i, o in enumerate(outcomes)]

    total = len(entries)
    passed_count = sum(1 for e in entries if e.fail_closed_passed)
    all_passed = total > 0 and passed_count == total
    summary_color = "var(--ok)" if all_passed else "var(--accent)"
    summary_text = (
        f"{passed_count}/{total} PASS · FAIL-CLOSED"
        if all_passed
        else (f"{passed_count}/{total} PASS" if total > 0 else "0/0 NO FAULTS")
    )

    parts: list[str] = [
        f'<svg xmlns="{SVG_NS}" viewBox="0 0 {view_w} {view_h}" '
        f'width="100%" preserveAspectRatio="xMidYMid meet" '
        f'role="img" aria-label="{_esc(title)}" '
        f'style="max-width:100%;height:auto;display:block;font-family:{_FONT_FAMILY};">',
        f"<title>{_esc(title)}</title>",
        f'<rect x="1" y="1" width="{view_w - 2}" height="{view_h - 2}" rx="10" '
        f'fill="var(--surface, transparent)" stroke="var(--border)" stroke-width="1"/>',
        '<rect x="20" y="18" width="4" height="18" rx="2" fill="var(--accent)"/>',
        f'<text x="32" y="32" fill="var(--ink)" font-size="14" font-weight="700">'
        f"{_esc(_truncate(title, 52))}</text>",
        f'<text x="{view_w - 20}" y="32" text-anchor="end" fill="{summary_color}" '
        f'font-size="12" font-weight="700">{_esc(summary_text)}</text>',
    ]

    if not entries:
        parts.append(
            f'<text x="{view_w // 2}" y="{view_h // 2 + 12}" text-anchor="middle" '
            f'fill="var(--ink)" opacity="0.7" font-size="13">'
            f"No fault-injection outcomes recorded</text>"
        )
        parts.append("</svg>")
        return "\n".join(parts)

    pad_x = 20
    gap = 8
    usable_w = view_w - 2 * pad_x
    cell_w = (usable_w - gap * (total - 1)) / total
    strip_y = 58
    cell_h = view_h - strip_y - 24

    # Connecting horizontal timeline track behind cells
    track_y = round(strip_y + 26, 2)
    parts.append(
        f'<line x1="{pad_x + cell_w / 2.0:.2f}" y1="{track_y}" '
        f'x2="{view_w - pad_x - cell_w / 2.0:.2f}" y2="{track_y}" '
        f'stroke="var(--border)" stroke-width="2"/>'
    )

    max_chars = max(5, int((cell_w - 10) // 6.5))

    for idx, entry in enumerate(entries):
        cx = round(pad_x + idx * (cell_w + gap), 2)
        mid_x = round(cx + cell_w / 2.0, 2)
        status_color = "var(--ok)" if entry.fail_closed_passed else "var(--accent)"
        status_word = "PASS" if entry.fail_closed_passed else "FAIL"

        tooltip_parts = [f"#{idx + 1} {entry.fault_id}: {status_word}"]
        if entry.expected_guard:
            tooltip_parts.append(f"guard={entry.expected_guard}")
        if entry.actual_status:
            tooltip_parts.append(f"status={entry.actual_status}")
        if entry.actual_reason:
            tooltip_parts.append(f"reason={entry.actual_reason}")
        tooltip = " | ".join(tooltip_parts)

        short_label = _truncate(entry.fault_id.replace("_", " "), max_chars)
        short_status = _truncate(entry.actual_status or status_word, max_chars)

        parts.append(f'<g data-fault-id="{_esc(entry.fault_id)}" data-passed="{str(entry.fail_closed_passed).lower()}">')
        parts.append(f"<title>{_esc(tooltip)}</title>")
        parts.append(
            f'<rect x="{cx}" y="{strip_y}" width="{cell_w:.2f}" height="{cell_h:.2f}" rx="8" '
            f'fill="var(--surface, transparent)" stroke="var(--border)" stroke-width="1"/>'
        )
        # Top status accent bar inside card
        parts.append(
            f'<rect x="{cx + 1:.2f}" y="{strip_y + 1}" width="{max(0.0, cell_w - 2):.2f}" '
            f'height="6" rx="3" fill="{status_color}"/>'
        )
        # Index + PASS/FAIL badge
        parts.append(
            f'<text x="{mid_x}" y="{strip_y + 28}" text-anchor="middle" '
            f'fill="var(--ink)" opacity="0.7" font-size="10.5" font-weight="600">'
            f"F{idx + 1}</text>"
        )
        parts.append(
            f'<text x="{mid_x}" y="{strip_y + 50}" text-anchor="middle" '
            f'fill="{status_color}" font-size="12" font-weight="800">'
            f"{status_word}</text>"
        )
        # Fault name & status
        parts.append(
            f'<text x="{mid_x}" y="{strip_y + 76}" text-anchor="middle" '
            f'fill="var(--ink)" font-size="10.5" font-weight="600">'
            f"{_esc(short_label)}</text>"
        )
        parts.append(
            f'<text x="{mid_x}" y="{strip_y + 96}" text-anchor="middle" '
            f'fill="var(--ink)" opacity="0.68" font-size="9.5" font-family="{_MONO_FAMILY}">'
            f"{_esc(short_status)}</text>"
        )
        parts.append("</g>")

    parts.append("</svg>")
    return "\n".join(parts)
