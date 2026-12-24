#!/usr/bin/env python3
"""Verify the house-style (house-kit v2.0.0) frontend end-to-end.

Runs:
  1. All 6 house-kit static guards (h1, token, type, terms, one_label, words).
  2. All 6 house-kit Playwright browser guards (tap 390, tap 1440, length,
     layout, one_accent, look) across light and dark themes (when Playwright is installed).
  3. Zero external CDN check, local link integrity check, and live_evidence.json check.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GUIDE_DIR = REPO_ROOT / "site" / "guide"
GUARDS_DIR = GUIDE_DIR / "house-kit" / "guards"
PAGES = [str(GUIDE_DIR / name) for name in ("index.html", "domains.html", "federation.html", "whitepaper.html", "workbench.html", "ledger.html")]
LABELS = str(GUIDE_DIR / "labels.txt")
TOKENS = str(GUIDE_DIR / "house-kit" / "tokens.css")
BANNED_TERMS = str(GUARDS_DIR / "banned-terms.example.txt")


def _run_guard(name: str, script: str, *args: str) -> tuple[str, int]:
    proc = subprocess.run(
        [sys.executable, "-I", str(GUARDS_DIR / script), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        print(f"[FAIL] {name}:\n{proc.stdout}{proc.stderr}", file=sys.stderr)
    return name, proc.returncode


def _check_zero_cdn_and_links() -> list[str]:
    errors: list[str] = []
    cdn_re = re.compile(r'<(?:script|link)\b[^>]+(?:src|href)\s*=\s*["\']https?://', re.IGNORECASE)
    href_re = re.compile(r'(?:href|src)\s*=\s*["\']([^"\'#?]+)', re.IGNORECASE)

    for p_str in PAGES:
        p = Path(p_str)
        if not p.is_file():
            errors.append(f"Missing page: {p}")
            continue
        html = p.read_text(encoding="utf-8")
        if cdn_re.search(html):
            errors.append(f"External CDN tag detected in {p.name}")
        if "physical_execution_authorized: false" not in html:
            errors.append(f"Missing physical_execution_authorized: false boundary in {p.name}")
        for target in href_re.findall(html):
            if target.startswith(("http://", "https://", "mailto:", "data:")):
                continue
            resolved = (p.parent / target).resolve()
            if not resolved.exists():
                errors.append(f"Broken local link in {p.name}: {target}")
    return errors


def main() -> int:
    results: list[tuple[str, int]] = []

    # Static guards
    results.append(_run_guard("h1", "h1_guard.py", *PAGES))
    results.append(_run_guard("token", "token_guard.py", str(GUIDE_DIR), "--token-file", TOKENS))
    results.append(_run_guard("type", "type_guard.py", str(GUIDE_DIR)))
    results.append(_run_guard("terms", "terms_guard.py", "--terms", BANNED_TERMS, *PAGES, str(GUIDE_DIR / "gpai-guide.css")))
    results.append(_run_guard("one_label", "one_label_guard.py", *PAGES, "--labels", LABELS))
    results.append(_run_guard("words", "words_guard.py", *PAGES))

    # Browser guards (if playwright is installed)
    has_pw = True
    try:
        import playwright  # noqa: F401
    except ImportError:
        has_pw = False

    if has_pw:
        results.append(_run_guard("tap_390", "tap_guard.py", *PAGES))
        results.append(_run_guard("tap_1440", "tap_guard.py", *PAGES, "--width", "1440"))
        results.append(_run_guard("length", "length_guard.py", *PAGES, "--budget", "12"))
        results.append(_run_guard("layout", "layout_guard.py", *PAGES))
        results.append(_run_guard("one_accent", "one_accent_guard.py", *PAGES))
        results.append(_run_guard("look", "look_guard.py", *PAGES))

    link_errors = _check_zero_cdn_and_links()
    results.append(("zero_cdn_and_links", 0 if not link_errors else 1))
    if link_errors:
        for e in link_errors:
            print(f"[FAIL] {e}", file=sys.stderr)

    ev_path = GUIDE_DIR / "data" / "live_evidence.json"
    ev_ok = False
    if ev_path.is_file():
        ev = json.loads(ev_path.read_text(encoding="utf-8"))
        ev_ok = bool(ev.get("all_passed")) and ev.get("physical_execution_authorized") is False
    results.append(("live_evidence", 0 if ev_ok else 1))

    all_ok = all(rc == 0 for _, rc in results)
    print(
        json.dumps(
            {
                "all_passed": all_ok,
                "playwright_checked": has_pw,
                "guards": {k: ("pass" if rc == 0 else "FAIL") for k, rc in results},
                "physical_execution_authorized": False,
            },
            indent=2,
        )
    )
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
