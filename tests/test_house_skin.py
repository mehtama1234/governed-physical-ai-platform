"""House-style skin: the three public pages link the vendored kit and carry one labelled drawing."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from gpai.qualification.house_skin import apply_house_skin, render_house_figure

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "site"
PAGES = {"index.html": "cockpit", "benchmarks.html": "benchmarks", "inspector.html": "inspector"}
LABELS = {"Measured", "Simulated", "Planning estimate", "Assumed", "Not known", "Illustrative"}


class TestHouseSkin(unittest.TestCase):
    def test_kit_core_is_vendored_without_project_extras(self) -> None:
        kit = SITE / "house-kit"
        for rel in ("LICENSE", "fonts.css", "tokens.css", "components.css", "premium.css", "drawkit/scene.py", "drawkit/drawkit.css"):
            self.assertTrue((kit / rel).is_file(), rel)
        self.assertFalse((kit / "words").exists())
        self.assertFalse((kit / "tokens").exists())

    def test_committed_pages_are_skinned_once(self) -> None:
        for name, page in PAGES.items():
            html = (SITE / name).read_text(encoding="utf-8")
            self.assertEqual(html.count("<!-- house-skin:head -->"), 1, name)
            self.assertEqual(html.count("<!-- house-skin:figure -->"), 1, name)
            self.assertIn(f'<body data-gpai-house="{page}"', html)
            self.assertIn('href="house-kit/tokens.css"', html)
            self.assertNotIn("fonts.googleapis", html)

    def test_each_figure_has_one_approved_label_and_one_focus_part(self) -> None:
        for name in PAGES:
            html = (SITE / name).read_text(encoding="utf-8")
            fig = html.split("<!-- house-skin:figure -->", 1)[1].split("<!-- /house-skin:figure -->", 1)[0]
            labels = re.findall(r"data-hk-label>([^<]+)<", fig)
            self.assertEqual(len(labels), 1, name)
            self.assertIn(labels[0], LABELS)
            self.assertEqual(fig.count('data-state="focus"'), 1, name)

    def test_apply_is_idempotent_and_keeps_page_text(self) -> None:
        src = "<html><head><style></style></head><body><header><h1>T</h1></header><main>42 ms</main></body></html>"
        once = apply_house_skin(src, "inspector", SITE)
        twice = apply_house_skin(once, "inspector", SITE)
        self.assertEqual(once, twice)
        self.assertIn("<main>42 ms</main>", once)

    def test_no_kit_means_no_change(self) -> None:
        src = "<html><head></head><body><header></header></body></html>"
        self.assertEqual(apply_house_skin(src, "cockpit", ROOT / "does-not-exist"), src)
        self.assertEqual(render_house_figure("cockpit", ROOT / "does-not-exist"), "")


if __name__ == "__main__":
    unittest.main()
