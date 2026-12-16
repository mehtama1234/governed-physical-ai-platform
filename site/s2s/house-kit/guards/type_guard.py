"""One type scale. No font size is typed as a length in a rule: every size is a var(--t-*) token (defined once, in tokens.css).
Exempt: :root (the tokens), text inside an svg drawing (sized by its drawing), @font-face, @keyframes and print rules.
    python3 -I guards/type_guard.py PATH...        PATH is a .css file or a directory of them
    python3 -I guards/type_guard.py --self-test"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import files, report, selftest, strip_comments_css

SIZE = re.compile(r"clamp\([^()]*\)|(?<![\w.#/-])\d*\.?\d+(?:px|rem|em|pt)\b")


def blocks(s):
    stack, last, out = [], 0, []
    for m in re.finditer(r"[{}]", s):
        if m.group(0) == "{":
            stack.append((s[last:m.start()].strip(), m.end()))
        elif stack:
            pre, st = stack.pop()
            if "{" not in s[st:m.start()] and not pre.startswith("@"):
                out.append((st, m.start(), pre, [p for p, _ in stack if p.startswith("@")]))
        last = m.end()
    return out


def hits(css, name="x.css"):
    s = strip_comments_css(css)
    bad = []
    for st, en, sel, ats in blocks(s):
        if any("print" in a or a.startswith(("@font-face", "@keyframes")) for a in ats):
            continue
        if sel.startswith(":root") or re.search(r"(^|[\s>,])(text|tspan)\b|svg[^,]*\btext", sel):
            continue
        for decl in s[st:en].split(";"):
            if ":" not in decl:
                continue
            prop, val = decl.split(":", 1)
            prop = prop.strip().lower()
            if prop not in ("font", "font-size") or "var(--t-" in val or "inherit" in val:
                continue
            m = re.match(r"\s*(" + SIZE.pattern + ")", val) if prop == "font-size" else SIZE.search(val)
            if not m:
                continue
            if prop == "font" and val[:m.start()].rstrip().endswith("/"):
                continue   # that is a line height, not a size
            bad.append(f"{name}:{s.count(chr(10), 0, st) + 1}: {sel[:60]} {{{prop}:{val.strip()[:50]}}} is not a var(--t-*) size")
    return bad


def check(paths):
    bad, n = [], 0
    for f in files(paths, {".css"}):
        n += 1
        bad += hits(f.read_text(encoding="utf-8", errors="replace"), str(f))
    return bad, n


def self_test():
    good = (".a{font:400 var(--t-body)/1.5 var(--font-ui)}.b{font-size:var(--t-h2)}svg text.c{font:500 13px mono}"
            "@media print{.d{font-size:11pt}}:root{--t-label:.875rem}.e{font:400 var(--t-label)/20px x}.f{font-size:inherit}")
    return selftest("type", [
        ("tokens, svg text, print, :root pass", hits(good), []),
        ("a pixel size is caught", len(hits(".a{font-size:15px}")), 1),
        ("a font shorthand size is caught", len(hits(".a{font:500 17px/1.4 serif}")), 1),
        ("a rem size is caught", len(hits(".a{font-size:1.2rem}")), 1),
        ("a clamp is caught", len(hits("@media (max-width:700px){.a{font-size:clamp(20px,2vw,26px)}}")), 1),
        ("other px values are fine", hits(".a{padding:4px;margin:8px;font:600 var(--t-label)/1 x}"), []),
    ])


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not args:
        sys.exit("usage: type_guard.py PATH... | --self-test")
    bad, n = check(args)
    sys.exit(report("type", bad, n))
