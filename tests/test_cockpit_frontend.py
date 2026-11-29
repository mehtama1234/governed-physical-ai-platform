"""Frontend UX, SEO, Zero-CDN, and Mission Control Cockpit Integrity Tests."""

from __future__ import annotations

from pathlib import Path
import re
import unittest


REPO_ROOT = Path(__file__).resolve().parents[1]
INDEX_HTML = REPO_ROOT / "site" / "index.html"


class TestMissionControlCockpitFrontend(unittest.TestCase):
    def test_flagship_cockpit_features_zero_cdn_and_seo(self) -> None:
        self.assertTrue(INDEX_HTML.is_file(), "site/index.html must exist")
        txt = INDEX_HTML.read_text(encoding="utf-8")

        # 1. HTML5 & SEO basics (single h1, meta description, title)
        self.assertIn("<!DOCTYPE html>", txt)
        self.assertIn('<meta charset="utf-8">', txt)
        self.assertIn('<meta name="description"', txt)
        self.assertEqual(len(re.findall(r"<h1\b", txt)), 1, "Page must have exactly one <h1>")

        # 2. Zero external CDN scripts or stylesheets
        self.assertIsNone(re.search(r"<(script|link)[^>]+https?://", txt, flags=re.IGNORECASE))

        # 3. All 6 flagship interactive capabilities present
        required_ids = (
            'id="themeToggle"',
            'id="btnCmdPalette"',
            'id="cmdBackdrop"',
            'id="storyTitle"',
            'id="storyCta"',
            'id="twinCanvas"',
            'id="twinVlaHalluc"',
            'id="twinStale"',
            'id="twinEstop"',
            'id="twinPartition"',
            'id="twinReset"',
            'id="btnBitFlip"',
            'id="voterStatusBadge"',
            'id="btnTamperSim"',
            'id="merkleExplorerOut"',
            'id="benchSearch"',
            'id="benchTableBody"',
            'id="cpOutput"',
        )
        for req in required_ids:
            self.assertIn(req, txt, f"Missing flagship interactive element: {req}")

        # 4. Persona lenses & 3-arena switcher
        for lens in ('data-lens="executive"', 'data-lens="auditor"', 'data-lens="engineer"'):
            self.assertIn(lens, txt)
        for arena in ('data-arena="hrc"', 'data-arena="conveyor"', 'data-arena="mesh"'):
            self.assertIn(arena, txt)


if __name__ == "__main__":
    unittest.main()
