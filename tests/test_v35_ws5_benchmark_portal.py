"""v35.0.0 Workstream 5 Tests: Public Multi-Embodiment Benchmark Portal (site/benchmarks.html)."""

from __future__ import annotations

from pathlib import Path
import re
import tempfile
import unittest

from gpai.qualification.benchmark_portal import (
    get_benchmark_portal_data,
    render_benchmark_portal_html,
    write_benchmark_portal_html,
)


class TestV35WS5BenchmarkPortal(unittest.TestCase):
    def test_write_benchmark_portal_html_zero_cdn_and_html5_hygiene(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "site" / "benchmarks.html"
            returned = write_benchmark_portal_html(out_path)
            self.assertEqual(returned, out_path)
            self.assertTrue(out_path.is_file())

            txt = out_path.read_text(encoding="utf-8")
            low = txt.lower()

            # Valid HTML5 boilerplate
            self.assertIn("<!DOCTYPE html>", txt)
            self.assertIn('<meta charset="utf-8">', txt)

            # Strict zero-CDN / zero-external-script / zero-external-stylesheet hygiene
            self.assertNotIn("https://cdn", low)
            self.assertNotIn("http://cdn", low)
            self.assertNotIn("unpkg.com", low)
            self.assertNotIn("jsdelivr", low)
            self.assertNotIn("<script src=", low)
            self.assertIsNone(
                re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE),
                msg="External script or stylesheet URL detected in benchmark portal HTML",
            )

            # No local filesystem path leaks
            self.assertIsNone(re.search(r"/home/[a-zA-Z0-9_-]+|/Users/[a-zA-Z0-9_-]+", txt))

    def test_all_five_embodiments_conformance_and_verified_metrics_present(self) -> None:
        txt = render_benchmark_portal_html()

        # 1. 1D Workcell
        self.assertIn('id="section-workcell-1d"', txt)
        self.assertIn("1D Workcell", txt)
        self.assertIn("100,000", txt)
        self.assertIn("3-way", txt.lower())
        self.assertIn("interval prover", txt.lower())

        # 2. 2D Kinematic Bicycle + Real Public Datasets
        self.assertIn('id="section-bicycle-2d"', txt)
        self.assertIn("2D Kinematic Bicycle", txt)
        self.assertIn("Motional nuPlan", txt)
        self.assertIn("F1TENTH Monza", txt)
        self.assertIn("153 km/h TUM Berlin 2019", txt)
        self.assertIn("Go==Python", txt)

        # 3. 6-DOF ISO/TS 15066 Manipulator
        self.assertIn('id="section-arm-6dof"', txt)
        self.assertIn("6-DOF ISO/TS 15066", txt)
        self.assertIn("5,000", txt)
        self.assertIn("1,440", txt)
        self.assertIn("4-way", txt.lower())

        # 4. Humanoid / Quadruped Whole-Body ZMP & Contact-Force Shield
        self.assertIn('id="section-humanoid-quadruped"', txt)
        self.assertIn("Humanoid / Quadruped", txt)
        self.assertIn("ZMP", txt)
        self.assertIn("Contact-Force Shield", txt)

        # 5. C99 Zero-Heap Edge Flight-Recorder
        self.assertIn('id="section-edge-c99"', txt)
        self.assertIn("C99 Zero-Heap Edge Flight-Recorder", txt)
        self.assertIn("&lt; 1 µs", txt)
        self.assertIn("WCET", txt)
        self.assertIn("PROFIsafe CRC-16", txt)

        # 6. OIF-v1.1 (12/12) & OIF-v2 (4/4) Conformance + SLSA Build Provenance
        self.assertIn('id="section-oif-slsa"', txt)
        self.assertIn("OIF-v1.1", txt)
        self.assertIn("12/12", txt)
        self.assertIn("OIF-v2", txt)
        self.assertIn("4/4", txt)
        self.assertIn("SLSA Build Provenance", txt)

    def test_inline_svg_chart_filters_safety_banner_and_navigation_links(self) -> None:
        txt = render_benchmark_portal_html()

        # Inline SVG comparison bar chart
        self.assertIn('<svg id="benchmarkChart"', txt)
        self.assertIn("</svg>", txt)
        self.assertIn("<rect ", txt)
        self.assertIn('class="svg-bar-row"', txt)

        # Interactive embodiment filter buttons & inline JS handler
        for cat in ("all", "1d", "2d", "6dof", "humanoid", "edge", "conformance"):
            self.assertIn(f'data-filter="{cat}"', txt)
        self.assertIn("function applyFilter(", txt)

        # Explicit physical_execution_authorized: false safety boundary banner
        self.assertIn('id="safetyBoundaryBanner"', txt)
        self.assertIn("physical_execution_authorized: false", txt)

        # Navigation links to sibling site pages
        self.assertIn('href="./index.html"', txt)
        self.assertIn('href="./inspector.html"', txt)

    def test_structured_portal_data_preserves_claim_boundary(self) -> None:
        data = get_benchmark_portal_data()
        self.assertEqual(data["version"], "35.0.0")
        self.assertIs(data["claim_boundary"]["physical_execution_authorized"], False)
        categories = [t["category"] for t in data["tracks"]]
        self.assertEqual(categories, ["1d", "2d", "6dof", "humanoid", "edge", "conformance"])


if __name__ == "__main__":
    unittest.main()
