#!/usr/bin/env python3
"""Re-apply the house-style skin to the committed site pages, in place.

The cockpit, benchmark portal and inspector generators call the same function
(`gpai.qualification.house_skin.apply_house_skin`) when they write a page. This script
runs it over the pages already in `site/` so they match without a fresh qualification
run, which would replace their recorded measurements. Safe to run more than once.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gpai.qualification.house_skin import apply_house_skin_file  # noqa: E402

PAGES = {"index.html": "cockpit", "benchmarks.html": "benchmarks", "inspector.html": "inspector"}


def main() -> int:
    site = ROOT / "site"
    for name, page in PAGES.items():
        apply_house_skin_file(site / name, page)
        print(f"skinned site/{name} ({page})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
