"""Shared helpers for the guards: file walking, a tiny test harness, and a Playwright launcher."""
import re
import sys
import tempfile
from pathlib import Path

TEXT_EXT = {".html", ".htm", ".css", ".js", ".mjs", ".svg", ".md", ".txt", ".json"}


def files(paths, exts):
    """Every file under the given paths (a file or a directory) whose suffix is in exts, sorted."""
    out = []
    for p in map(Path, paths):
        if p.is_dir():
            out += [f for f in sorted(p.rglob("*")) if f.is_file() and f.suffix.lower() in exts]
        elif p.is_file():
            out.append(p)
    return out


def strip_comments_css(s):
    """Blank CSS comments but keep newlines, so line numbers stay true."""
    return re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), s, flags=re.S)


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def report(name, bad, n, unit="files"):
    for b in bad[:60]:
        print(f"{name.upper()}: {b}")
    if len(bad) > 60:
        print(f"... and {len(bad) - 60} more")
    print(f"{name}: {n} {unit}, {len(bad)} problem(s)")
    return 1 if bad else 0


def selftest(name, cases):
    """cases: list of (label, got, want). Prints a summary and returns an exit code."""
    wrong = [f"{label} (got {got!r}, wanted {want!r})" for label, got, want in cases if got != want]
    for w in wrong:
        print(f"{name} self-test FAIL: {w}")
    print(f"{name} self-test: {len(cases)} cases, {len(wrong)} wrong")
    return 1 if wrong else 0


def tmp_page(html, name="page.html"):
    d = Path(tempfile.mkdtemp(prefix="hk-guard-"))
    p = d / name
    p.write_text(html, encoding="utf-8")
    return p


def browser():
    """A context manager yielding a Playwright chromium browser. Set HK_CHROMIUM to a browser executable if the default is not installed."""
    import os
    from contextlib import contextmanager
    from playwright.sync_api import sync_playwright

    @contextmanager
    def cm():
        with sync_playwright() as p:
            kw = {"executable_path": os.environ["HK_CHROMIUM"]} if os.environ.get("HK_CHROMIUM") else {}
            b = p.chromium.launch(**kw)
            try:
                yield b
            finally:
                b.close()
    return cm()


def url_of(p):
    s = str(p)
    return s if re.match(r"^https?://", s) else Path(s).resolve().as_uri()
