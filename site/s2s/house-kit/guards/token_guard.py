"""Colour discipline. Two rules:
  1. No raw hex colour outside the token definitions: components use var(--token). A hex is allowed only inside a :root{...}
     block (the tokens) or in a file you list with --token-file. In HTML, only <style> blocks, style="" attributes and
     fill/stroke/color attributes are scanned.
  2. No green hue anywhere, even in the tokens: hex, rgb(), hsl() values, and the named greens, are all checked.
     (Green: hue 70-170 degrees with visible saturation.)
    python3 -I guards/token_guard.py PATH... [--token-file tokens.css]
    python3 -I guards/token_guard.py --self-test"""
import colorsys
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import files, line_of, report, selftest, strip_comments_css

HEX = re.compile(r"(?<![\w&])#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{4}|[0-9a-fA-F]{3})(?![\w-])")
RGB = re.compile(r"rgba?\(\s*(\d{1,3})[\s,]+(\d{1,3})[\s,]+(\d{1,3})")
HSL = re.compile(r"hsla?\(\s*(-?[\d.]+)(?:deg)?[\s,]+([\d.]+)%")
NAMED = re.compile(r"(?<![\w-])(green|lime|limegreen|lightgreen|darkgreen|forestgreen|seagreen|springgreen|mediumseagreen|chartreuse|greenyellow|palegreen|darkseagreen|lawngreen|mint|mintcream)(?![\w-])", re.I)


def is_green(r, g, b):
    h, l, s = colorsys.rgb_to_hls(r / 255, g / 255, b / 255)
    return 70 <= h * 360 <= 170 and s >= .12 and .05 < l < .97


def hex_rgb(h):
    h = h[1:]
    if len(h) in (3, 4):
        h = "".join(c * 2 for c in h[:3])
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def blank_roots(css):
    """Blank the declaration blocks of :root rules (the token definitions), brace-matched, newlines kept."""
    out, i = list(css), 0
    for m in re.finditer(r":root[^{]*\{", css):
        if m.start() < i:
            continue
        depth, j = 1, m.end()
        while j < len(css) and depth:
            depth += {"{": 1, "}": -1}.get(css[j], 0)
            j += 1
        for k in range(m.end(), j):
            if out[k] != "\n":
                out[k] = " "
        i = j
    return "".join(out)


def css_parts(path, text):
    """(label, text, line offset) chunks of CSS: the whole file, or an HTML file's style blocks, style attributes and colour attributes."""
    if path.suffix.lower() == ".css":
        return [(text, 0)]
    parts = []
    for m in re.finditer(r"<style\b[^>]*>(.*?)</style>", text, re.S | re.I):
        parts.append((m.group(1), line_of(text, m.start(1)) - 1))
    for m in re.finditer(r"""\bstyle\s*=\s*("([^"]*)"|'([^']*)')""", text, re.I):
        parts.append((m.group(2) or m.group(3) or "", line_of(text, m.start()) - 1))
    for m in re.finditer(r"""\b(?:fill|stroke|color|stop-color|flood-color)\s*=\s*["']([^"']*)["']""", text, re.I):
        parts.append(("x:" + m.group(1), line_of(text, m.start()) - 1))
    return parts


def scan_text(css, is_token_file=False):
    """Return problems for one CSS chunk: [(line, message)]."""
    css = strip_comments_css(css)
    bad = []
    body = css if is_token_file else blank_roots(css)
    for m in HEX.finditer(body):
        if not is_token_file:
            bad.append((line_of(css, m.start()), f"raw hex {m.group(0)}: use a var(--token)"))
    for m in HEX.finditer(css):
        if is_green(*hex_rgb(m.group(0))):
            bad.append((line_of(css, m.start()), f"green hex {m.group(0)}"))
    for m in RGB.finditer(css):
        if is_green(*(min(255, int(v)) for v in m.groups())):
            bad.append((line_of(css, m.start()), f"green rgb {m.group(0)})"))
    for m in HSL.finditer(css):
        h, s = float(m.group(1)) % 360, float(m.group(2))
        if 70 <= h <= 170 and s >= 12:
            bad.append((line_of(css, m.start()), f"green hsl {m.group(0)})"))
    for m in NAMED.finditer(css):
        bad.append((line_of(css, m.start()), f"green colour name {m.group(0)}"))
    return bad


def check(paths, token_files=()):
    bad, n = [], 0
    tf = {Path(t).resolve() for t in token_files}
    for f in files(paths, {".css", ".html", ".htm"}):
        n += 1
        text = f.read_text(encoding="utf-8", errors="replace")
        for chunk, off in css_parts(f, text):
            for ln, msg in scan_text(chunk, f.resolve() in tf):
                bad.append(f"{f}:{ln + off}: {msg}")
    return bad, n


def self_test():
    ok = ":root{--a:#f4ede1;--b:rgb(10 20 30)}.x{color:var(--a);background:color-mix(in srgb,var(--a) 20%,transparent)}"
    return selftest("token", [
        ("tokens in :root pass", scan_text(ok), []),
        ("a raw hex in a rule is caught", len(scan_text(".x{color:#336699}")), 1),
        ("a 3-digit hex is caught", len(scan_text(".x{color:#abc}")), 1),
        ("a green hex is caught (also in :root)", len(scan_text(":root{--ok:#2e8b57}")), 1),
        ("a green rgb is caught", len(scan_text(".x{color:rgb(40,160,60)}")), 1),
        ("a green hsl is caught", len(scan_text(".x{color:hsl(120 50% 40%)}")), 1),
        ("a named green is caught", len(scan_text(".x{color:forestgreen}")), 1),
        ("rust and espresso are not green", scan_text(":root{--r:#9b4019;--e:#2a1f19;--p:#ef8a57}"), []),
        ("a raw green hex in a rule is caught twice over (raw and green)", len(scan_text(".x{fill:#3a9a4a}")), 2),
        ("a comment is ignored", scan_text("/* #ff00ff green */.x{color:var(--a)}"), []),
        ("a token file may hold hex", scan_text(".t{--a:#f4ede1}", True), []),
    ])


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    argv = sys.argv[1:]
    tfs = [argv[i + 1] for i, a in enumerate(argv) if a == "--token-file" and i + 1 < len(argv)]
    args = [a for i, a in enumerate(argv) if not a.startswith("--") and (i == 0 or argv[i - 1] != "--token-file")]
    if not args:
        sys.exit("usage: token_guard.py PATH... [--token-file FILE] | --self-test")
    bad, n = check(args, tfs)
    sys.exit(report("token", bad, n))
