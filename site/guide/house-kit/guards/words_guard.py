"""Plain words: no sentence longer than 25 words in the words a reader sees. Static; no browser.
Read: the page's text, block by block (p, li, dd, dt, td, th, figcaption, h1 to h6, caption, summary, label, legend, button, a).
Not read: script, style, svg, code, pre, kbd, and anything aria-hidden. A sentence ends at . ! or ? followed by a space or the
end of the block; a number like 2.5 does not end one.
    python3 -I guards/words_guard.py PATH... [--max 25]
    python3 -I guards/words_guard.py --self-test"""
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import files, report, selftest

BLOCK = {"p", "li", "dd", "dt", "td", "th", "figcaption", "h1", "h2", "h3", "h4", "h5", "h6", "caption", "summary", "label",
         "legend", "button", "blockquote", "div", "section", "aside", "header", "footer", "main", "nav", "ol", "ul", "dl", "table", "tr", "figure", "article", "form", "fieldset"}
QUIET = {"script", "style", "svg", "code", "pre", "kbd", "template", "title", "head"}
VOID = {"br", "img", "input", "hr", "meta", "link", "source", "wbr", "area", "col", "embed", "track", "base"}


class Text(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.blocks, self.cur, self.quiet = [], [], []

    def flush(self):
        t = re.sub(r"\s+", " ", "".join(self.cur)).strip()
        if t:
            self.blocks.append(t)
        self.cur = []

    def handle_starttag(self, tag, attrs):
        if tag in VOID:
            return
        a = dict(attrs)
        hide = tag in QUIET or a.get("aria-hidden") == "true" or "hidden" in a and tag != "input"
        self.quiet.append(hide)
        if tag in BLOCK:
            self.flush()

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        if self.quiet:
            self.quiet.pop()
        if tag in BLOCK:
            self.flush()

    def handle_data(self, d):
        if not any(self.quiet):
            self.cur.append(d)


def sentences(block):
    return [s for s in re.split(r"(?<=[.!?])\s+(?=[^a-z0-9])", block) if s.strip()]


def words(s):
    return len(re.findall(r"[A-Za-z0-9][\w'’-]*", s))


def scan(html, most=25, name="page"):
    t = Text()
    t.feed(html)
    t.flush()
    bad = []
    for b in t.blocks:
        for s in sentences(b):
            n = words(s)
            if n > most:
                bad.append(f"{name}: {n} words: {s[:90]}{'...' if len(s) > 90 else ''}")
    return bad


def check(paths, most=25):
    bad, n = [], 0
    for f in files(paths, {".html", ".htm"}):
        if f.name.endswith(".src.html"):
            continue
        n += 1
        bad += scan(f.read_text(encoding="utf-8", errors="replace"), most, str(f))
    return bad, n


def self_test():
    long = "<p>" + " ".join(["word"] * 26) + ".</p>"
    return selftest("words", [
        ("a short sentence passes", scan("<p>One short sentence. Another one.</p>"), []),
        ("26 words fail", len(scan(long)), 1),
        ("25 words pass", scan("<p>" + " ".join(["word"] * 25) + ".</p>"), []),
        ("two blocks are two sentences", scan("<p>" + " ".join(["a"] * 20) + "</p><p>" + " ".join(["b"] * 20) + "</p>"), []),
        ("script and svg are not read", scan("<script>" + " ".join(["x"] * 40) + "</script><svg><text>" + " ".join(["y"] * 40) + "</text></svg>"), []),
        ("aria-hidden is not read", scan('<span aria-hidden="true">' + " ".join(["z"] * 40) + "</span>"), []),
        ("a decimal does not end a sentence", len(scan("<p>" + " ".join(["w"] * 13) + " 2.5 " + " ".join(["w"] * 13) + ".</p>")), 1),
    ])


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    argv = sys.argv[1:]
    most = int(argv[argv.index("--max") + 1]) if "--max" in argv else 25
    args = [a for i, a in enumerate(argv) if not a.startswith("--") and (i == 0 or argv[i - 1] != "--max")]
    if not args:
        sys.exit("usage: words_guard.py PATH... [--max 25] | --self-test")
    bad, n = check(args, most)
    sys.exit(report("words", bad, n))
