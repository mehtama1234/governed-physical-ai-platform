"""One label: every <figure> carries exactly ONE evidence label, and nothing is appended to it.
  - the label is the element marked data-hk-label (drawkit's figure() writes it);
  - its words are exactly one entry of the label list, nothing more ("Illustrative · simulated" fails);
  - it holds only text (no child element), and no words are glued on right after it ("<span>Illustrative</span> · simulated" fails);
  - no other label from the list appears anywhere else in the same figure (two labels fail, marked or not).
The default list is the kit's example set; a project passes its own with --labels FILE (one label per line, # comments).
    python3 -I guards/one_label_guard.py PATH... [--labels labels.txt]
    python3 -I guards/one_label_guard.py --self-test"""
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import files, report, selftest

DEFAULT = ["Planning estimate", "Planning example", "Borrowed reference", "Illustrative", "Teaching example"]
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr", "path", "circle",
        "polygon", "line", "rect", "ellipse", "use", "stop", "polyline"}


class Figs(HTMLParser):
    """Collects, per figure: its whole text, and each marked label's text, child count and the text right after it."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.figs, self.skip = [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "title"):
            self.skip += 1
            return
        if tag == "figure":
            self.figs.append({"text": [], "labels": [], "line": self.getpos()[0], "open": True})
        f = self._fig()
        if f is None:
            return
        for lb in f["labels"]:
            if lb["open"]:
                lb["children"] += 1          # an element inside a label
            lb["after_open"] = False         # any tag ends the text "right after" a label
        if "data-hk-label" in dict(attrs):
            f["labels"].append({"text": [], "children": 0, "open": True, "depth": 0, "after": [], "after_open": False})
        if tag not in VOID:
            for lb in f["labels"]:
                if lb["open"]:
                    lb["depth"] += 1

    def handle_startendtag(self, tag, attrs):
        f = self._fig()
        if f is not None:
            for lb in f["labels"]:
                if lb["open"]:
                    lb["children"] += 1
                lb["after_open"] = False

    def handle_endtag(self, tag):
        if tag in ("script", "style", "title"):
            self.skip = max(0, self.skip - 1)
            return
        f = self._fig()
        if f is None:
            return
        for lb in f["labels"]:
            if lb["open"]:
                lb["depth"] -= 1
                if lb["depth"] <= 0:
                    lb["open"], lb["after_open"] = False, True
            else:
                lb["after_open"] = False
        if tag == "figure":
            f["open"] = False

    def handle_data(self, d):
        if self.skip:
            return
        f = self._fig()
        if f is None:
            return
        f["text"].append(d)
        for lb in f["labels"]:
            if lb["open"]:
                lb["text"].append(d)
            elif lb["after_open"]:
                lb["after"].append(d)

    def _fig(self):
        for f in reversed(self.figs):
            if f["open"]:
                return f
        return None


def scan(html, labels=DEFAULT, name="page"):
    p = Figs()
    p.feed(html)
    bad = []
    for i, f in enumerate(p.figs, 1):
        where = f"{name}:{f['line']}: figure {i}"
        if len(f["labels"]) != 1:
            bad.append(f"{where}: {len(f['labels'])} marked evidence labels (want exactly 1)")
            continue
        lb = f["labels"][0]
        t = re.sub(r"\s+", " ", "".join(lb["text"])).strip()
        if t not in labels:
            bad.append(f"{where}: label {t!r} is not exactly one of the list" + (" (something is appended)" if any(t.startswith(x) for x in labels) else ""))
        if lb["children"] > 0:
            bad.append(f"{where}: the label holds {lb['children']} element(s); a label is plain words only")
        after = "".join(lb["after"]).strip()
        if after:
            bad.append(f"{where}: words appended right after the label: {after[:40]!r}")
        whole = re.sub(r"\s+", " ", "".join(f["text"]))
        others = sum(len(re.findall(r"(?<![\w-])" + re.escape(x) + r"(?![\w-])", whole)) for x in labels)
        if others > 1:
            bad.append(f"{where}: {others} evidence labels in one figure (one only)")
    return bad, len(p.figs)


def check(paths, labels=DEFAULT):
    bad, n = [], 0
    for f in files(paths, {".html", ".htm"}):
        b, k = scan(f.read_text(encoding="utf-8", errors="replace"), labels, str(f))
        bad += b
        n += k
    return bad, n


def self_test():
    ok = '<figure><svg></svg><figcaption><b>FIG. 1</b> A box <span class="hk-pill" data-hk-label>Illustrative</span></figcaption></figure>'
    return selftest("one_label", [
        ("one plain label passes", scan(ok)[0], []),
        ("no label fails", len(scan("<figure><svg></svg><figcaption>A box</figcaption></figure>")[0]), 1),
        ("two marked labels fail", len(scan(ok.replace("</figcaption>", '<span data-hk-label>Teaching example</span></figcaption>'))[0]) >= 1, True),
        ("an appended word inside fails", len(scan(ok.replace(">Illustrative<", ">Illustrative · simulated<"))[0]), 1),
        ("words glued after it fail", len(scan(ok.replace("Illustrative</span>", "Illustrative</span> · simulated"))[0]), 1),
        ("a label holding an element fails", len(scan(ok.replace(">Illustrative<", "><i>Illustrative</i><"))[0]) >= 1, True),
        ("an unmarked second label in the caption fails", len(scan(ok.replace("A box", "A box, Teaching example"))[0]), 1),
        ("an unknown label fails", len(scan(ok.replace(">Illustrative<", ">Measured<"))[0]), 1),
        ("a label in a script is ignored", scan(ok + "<script>var x='<figure></figure>'</script>")[0], []),
        ("two figures, each with one, pass", scan(ok + ok)[0], []),
        ("own list", scan(ok.replace(">Illustrative<", ">Sketch<"), ["Sketch"])[0], []),
    ])


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    argv = sys.argv[1:]
    labels = DEFAULT
    if "--labels" in argv:
        lf = argv[argv.index("--labels") + 1]
        labels = [x.strip() for x in Path(lf).read_text(encoding="utf-8").splitlines() if x.strip() and not x.startswith("#")]
    args = [a for i, a in enumerate(argv) if not a.startswith("--") and (i == 0 or argv[i - 1] != "--labels")]
    if not args:
        sys.exit("usage: one_label_guard.py PATH... [--labels FILE] | --self-test")
    bad, n = check(args, labels)
    sys.exit(report("one_label", bad, n, "figures"))
