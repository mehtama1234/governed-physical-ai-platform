"""Tests for the house-style (house-kit v2.0.0) editorial frontend & E2E evidence."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GUIDE_DIR = REPO_ROOT / "site" / "guide"


class TestS2SHouseKitFrontend(unittest.TestCase):
    def test_house_kit_v2_vendored(self) -> None:
        version_file = GUIDE_DIR / "house-kit" / "HOUSE-KIT-VERSION"
        self.assertTrue(version_file.is_file(), "house-kit v2.0.0 must be vendored")
        self.assertEqual(version_file.read_text(encoding="utf-8").strip(), "2.0.0")

    def test_live_evidence_manifest_valid(self) -> None:
        ev_path = GUIDE_DIR / "data" / "live_evidence.json"
        self.assertTrue(ev_path.is_file(), "live_evidence.json must exist")
        ev = json.loads(ev_path.read_text(encoding="utf-8"))
        self.assertTrue(ev["all_passed"])
        self.assertIs(ev["physical_execution_authorized"], False)
        self.assertEqual(ev["cli_matrix"]["total_fail_open"], 0)
        self.assertEqual(ev["cli_matrix"]["security_scan"]["finding_count"], 0)
        self.assertEqual(ev["clean_wheel_install"]["runtime_dependency_count"], 0)
        self.assertEqual(ev["native_go_wasm"]["external_go_deps"], 0)

    def test_all_six_guide_pages_exist_and_pass_static_guards(self) -> None:
        page_names = ("index.html", "domains.html", "federation.html", "whitepaper.html", "workbench.html", "ledger.html")
        for name in page_names:
            p = GUIDE_DIR / name
            self.assertTrue(p.is_file(), f"Missing {p}")
            html = p.read_text(encoding="utf-8")
            self.assertIn("house-kit/tokens.css", html)
            self.assertIn("physical_execution_authorized: false", html)
            self.assertIn("svg class=\"dk", html)

        guards_dir = GUIDE_DIR / "house-kit" / "guards"
        pages = [str(GUIDE_DIR / n) for n in page_names]
        checks = [
            ["h1_guard.py", *pages],
            ["token_guard.py", str(GUIDE_DIR), "--token-file", str(GUIDE_DIR / "house-kit" / "tokens.css")],
            ["type_guard.py", str(GUIDE_DIR)],
            ["terms_guard.py", "--terms", str(guards_dir / "banned-terms.example.txt"), *pages, str(GUIDE_DIR / "gpai-guide.css")],
            ["one_label_guard.py", *pages, "--labels", str(GUIDE_DIR / "labels.txt")],
            ["words_guard.py", *pages],
        ]
        for args in checks:
            proc = subprocess.run(
                [sys.executable, "-I", str(guards_dir / args[0]), *args[1:]],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"{args[0]} failed: {proc.stdout}{proc.stderr}")


if __name__ == "__main__":
    unittest.main()
