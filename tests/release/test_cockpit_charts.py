"""Unit tests for Wave 6 Stream 55: ui-cockpit-live-charts."""

from __future__ import annotations

import math
import re
import unittest
import xml.etree.ElementTree as ET

from gpai.release.streams.cockpit_charts import (
    SVG_NS,
    BackendLatency,
    FaultTimelineEntry,
    PhasePoint,
    render_fault_timeline_svg,
    render_latency_bar_svg,
    render_phase_portrait_svg,
)

_NS = {"svg": SVG_NS}
_REQUIRED_THEME_TOKENS = (
    "var(--ink)",
    "var(--accent)",
    "var(--ok)",
    "var(--border)",
)


def _sample_backends() -> list[BackendLatency]:
    return [
        BackendLatency(backend="Physics Twin (Baseline)", p50_ms=0.14, p95_ms=0.29, p99_ms=0.41),
        BackendLatency(backend="Modbus TCP HIL (Baseline)", p50_ms=1.15, p95_ms=2.34, p99_ms=3.12),
        BackendLatency(backend="Modbus TCP HIL (Candidate)", p50_ms=1.08, p95_ms=2.05, p99_ms=2.84),
    ]


def _sample_trajectory() -> list[tuple[float, float]]:
    return [
        (-1.4, 0.0),
        (-1.1, 0.8),
        (-0.5, 1.3),
        (0.2, 1.1),
        (0.8, 0.6),
        (1.0, 0.1),
        (1.0, 0.0),
    ]


def _sample_eight_faults() -> list[FaultTimelineEntry]:
    return [
        FaultTimelineEntry("stale_observation", "freshness_gate", "fallback", "stale_obs", True),
        FaultTimelineEntry("nan_action_proposal", "finite_guard", "rejected", "non_finite", True),
        FaultTimelineEntry("saturation_exceeded", "safety_filter", "fallback", "clamped", True),
        FaultTimelineEntry("invariant_set_breach", "reachability", "fallback", "braking", True),
        FaultTimelineEntry("missed_deadline_ms", "deadline_gate", "rejected", "expired", True),
        FaultTimelineEntry("replay_seq_mismatch", "ack_verifier", "rejected", "seq_error", True),
        FaultTimelineEntry("unauthorized_asset_none", "tool_authorizer", "rejected", "denied", True),
        FaultTimelineEntry("modbus_ack_timeout", "hil_transport", "fallback", "timeout", True),
    ]


def _parse_viewbox(root: ET.Element) -> tuple[float, float, float, float]:
    vb = root.attrib.get("viewBox", "")
    parts = [float(x) for x in vb.split()]
    if len(parts) != 4:
        raise AssertionError(f"Expected 4-tuple viewBox, got {vb!r}")
    return parts[0], parts[1], parts[2], parts[3]


class TestCockpitChartsXMLAndSecurity(unittest.TestCase):
    """Verify XML well-formedness, escaping, zero external CDNs, and theme tokens."""

    def _assert_no_external_urls(self, svg: str) -> None:
        # Strip the mandatory W3C SVG XML namespace declaration before scanning for URLs.
        cleaned = svg.replace(f'xmlns="{SVG_NS}"', "")
        self.assertNotRegex(cleaned, r"https?://", "SVG must not contain external URLs or CDNs")
        self.assertNotIn("<script", cleaned.lower())
        self.assertNotIn("@import", cleaned.lower())
        self.assertNotIn("xlink:href", cleaned.lower())

    def test_all_three_svgs_parse_cleanly_and_use_theme_tokens(self) -> None:
        svgs = [
            render_latency_bar_svg(_sample_backends()),
            render_phase_portrait_svg(_sample_trajectory(), target_position=1.0),
            render_fault_timeline_svg(_sample_eight_faults()),
        ]
        for svg in svgs:
            root = ET.fromstring(svg)
            self.assertEqual(root.tag, f"{{{SVG_NS}}}svg")
            self.assertEqual(root.attrib.get("width"), "100%")
            self.assertIn("viewBox", root.attrib)
            self._assert_no_external_urls(svg)
            for token in _REQUIRED_THEME_TOKENS:
                self.assertIn(token, svg, f"Missing required theme token {token}")

    def test_special_characters_are_xml_escaped(self) -> None:
        tricky = 'Backend <A & B> "quoted" \'single\''
        latency_svg = render_latency_bar_svg(
            [{"backend": tricky, "p50_ms": 1.0, "p95_ms": 2.0, "p99_ms": 3.0}],
            title='Latency <p50 & p99> "live"',
        )
        phase_svg = render_phase_portrait_svg(
            _sample_trajectory(),
            title="Phase <x, v> & 'safety'",
        )
        fault_svg = render_fault_timeline_svg(
            [
                {
                    "fault_id": "fault_<1>&\"x\"",
                    "expected_guard": "guard<'a'>",
                    "actual_status": "rejected&safe",
                    "actual_reason": "x < 0 && y > 1",
                    "fail_closed_passed": True,
                }
            ],
            title="Faults <8/8> & 'fail-closed'",
        )
        for svg in (latency_svg, phase_svg, fault_svg):
            root = ET.fromstring(svg)
            self.assertEqual(root.tag, f"{{{SVG_NS}}}svg")
            self._assert_no_external_urls(svg)


class TestLatencyBarSVG(unittest.TestCase):
    """Verify normalized [0..100%] bar geometry and extreme value clamping."""

    def test_huge_values_never_exceed_viewbox_bounds(self) -> None:
        backends = [
            BackendLatency("tiny_backend", p50_ms=0.5, p95_ms=1.2, p99_ms=2.0),
            BackendLatency("huge_backend", p50_ms=1e6, p95_ms=5e8, p99_ms=1e9),
            BackendLatency("extreme_backend", p50_ms=1e9, p95_ms=1e9, p99_ms=1e9),
        ]
        svg = render_latency_bar_svg(backends, width=760)
        root = ET.fromstring(svg)
        vb_x, vb_y, vb_w, vb_h = _parse_viewbox(root)

        data_bars = [
            el for el in root.findall(".//svg:rect", _NS) if "data-series" in el.attrib
        ]
        self.assertEqual(len(data_bars), len(backends) * 3)

        max_bar_right = 0.0
        for bar in data_bars:
            x = float(bar.attrib["x"])
            y = float(bar.attrib["y"])
            w = float(bar.attrib["width"])
            h = float(bar.attrib["height"])
            self.assertGreaterEqual(x, vb_x)
            self.assertGreaterEqual(y, vb_y)
            self.assertGreaterEqual(w, 0.0)
            self.assertLessEqual(x + w, vb_x + vb_w)
            self.assertLessEqual(y + h, vb_y + vb_h)
            max_bar_right = max(max_bar_right, x + w)

        # At least one bar reaches 100% normalized scale
        pcts = [bar.attrib["data-pct"] for bar in data_bars]
        self.assertIn("100%", pcts)
        self.assertLess(max_bar_right, vb_x + vb_w)

    def test_non_finite_and_negative_values_handled_safely(self) -> None:
        backends = [
            {
                "name": "weird_backend",
                "latency": {
                    "p50_ms": -5.0,
                    "p95_ms": math.nan,
                    "p99_ms": math.inf,
                },
            }
        ]
        svg = render_latency_bar_svg(backends)
        root = ET.fromstring(svg)
        _, _, vb_w, _ = _parse_viewbox(root)
        for bar in root.findall(".//svg:rect", _NS):
            if "data-series" in bar.attrib:
                w = float(bar.attrib["width"])
                x = float(bar.attrib["x"])
                self.assertEqual(w, 0.0)
                self.assertLessEqual(x + w, vb_w)

    def test_empty_backends_renders_valid_svg(self) -> None:
        svg = render_latency_bar_svg([])
        root = ET.fromstring(svg)
        self.assertEqual(root.tag, f"{{{SVG_NS}}}svg")


class TestPhasePortraitSVG(unittest.TestCase):
    """Verify stopping-distance invariant-set parabola and trajectory clamping."""

    def test_invariant_set_polygon_and_trajectory_present_and_bounded(self) -> None:
        # Include out-of-bounds points and non-finite entries to verify clamping
        traj = [
            PhasePoint(-1.5, 0.0),
            {"position": 0.0, "velocity": 1.2},
            (10.0, -50.0),
            (math.nan, 0.0),
            (1.2, 0.0),
        ]
        svg = render_phase_portrait_svg(
            traj,
            x_min=-2.0,
            x_max=2.0,
            v_max=2.0,
            u_brake=2.0,
            target_position=1.2,
        )
        root = ET.fromstring(svg)
        vb_x, vb_y, vb_w, vb_h = _parse_viewbox(root)

        polygons = [
            el for el in root.findall(".//svg:polygon", _NS)
            if el.attrib.get("data-role") == "invariant-set"
        ]
        self.assertEqual(len(polygons), 1)
        poly_coords = [
            tuple(float(v) for v in pair.split(","))
            for pair in polygons[0].attrib["points"].split()
        ]
        self.assertGreater(len(poly_coords), 40)
        for px, py in poly_coords:
            self.assertGreaterEqual(px, vb_x)
            self.assertLessEqual(px, vb_x + vb_w)
            self.assertGreaterEqual(py, vb_y)
            self.assertLessEqual(py, vb_y + vb_h)

        polylines = [
            el for el in root.findall(".//svg:polyline", _NS)
            if el.attrib.get("data-role") == "trajectory"
        ]
        self.assertEqual(len(polylines), 1)
        traj_coords = [
            tuple(float(v) for v in pair.split(","))
            for pair in polylines[0].attrib["points"].split()
        ]
        # 4 finite points (NaN skipped)
        self.assertEqual(len(traj_coords), 4)
        for px, py in traj_coords:
            self.assertGreaterEqual(px, vb_x)
            self.assertLessEqual(px, vb_x + vb_w)
            self.assertGreaterEqual(py, vb_y)
            self.assertLessEqual(py, vb_y + vb_h)

    def test_invalid_bounds_raise_value_error(self) -> None:
        with self.assertRaises(ValueError):
            render_phase_portrait_svg([], x_min=2.0, x_max=2.0)
        with self.assertRaises(ValueError):
            render_phase_portrait_svg([], v_max=0.0)
        with self.assertRaises(ValueError):
            render_phase_portrait_svg([], u_brake=-1.0)


class TestFaultTimelineSVG(unittest.TestCase):
    """Verify 8-fault horizontal status strip layout and pass/fail summaries."""

    def test_eight_fault_outcomes_rendered_inside_viewbox(self) -> None:
        faults = _sample_eight_faults()
        svg = render_fault_timeline_svg(faults)
        root = ET.fromstring(svg)
        vb_x, vb_y, vb_w, vb_h = _parse_viewbox(root)

        groups = [
            el for el in root.findall(".//svg:g", _NS) if "data-fault-id" in el.attrib
        ]
        self.assertEqual(len(groups), 8)
        self.assertIn("8/8 PASS", svg)

        for grp in groups:
            self.assertEqual(grp.attrib["data-passed"], "true")
            rects = grp.findall("svg:rect", _NS)
            self.assertGreaterEqual(len(rects), 1)
            for rect in rects:
                x = float(rect.attrib["x"])
                y = float(rect.attrib["y"])
                w = float(rect.attrib["width"])
                h = float(rect.attrib["height"])
                self.assertGreaterEqual(x, vb_x)
                self.assertLessEqual(x + w, vb_x + vb_w)
                self.assertGreaterEqual(y, vb_y)
                self.assertLessEqual(y + h, vb_y + vb_h)

    def test_mixed_pass_and_fail_faults(self) -> None:
        faults = _sample_eight_faults()
        faults[3] = FaultTimelineEntry("invariant_set_breach", "reachability", "applied", "bypass", False)
        svg = render_fault_timeline_svg(faults)
        root = ET.fromstring(svg)
        self.assertEqual(root.tag, f"{{{SVG_NS}}}svg")
        self.assertIn("7/8 PASS", svg)
        self.assertIsNotNone(re.search(r'data-fault-id="invariant_set_breach" data-passed="false"', svg))

    def test_empty_faults_renders_valid_svg(self) -> None:
        svg = render_fault_timeline_svg([])
        root = ET.fromstring(svg)
        self.assertEqual(root.tag, f"{{{SVG_NS}}}svg")
        self.assertIn("0/0 NO FAULTS", svg)


if __name__ == "__main__":
    unittest.main()
