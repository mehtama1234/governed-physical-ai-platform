"""Banned-terms guard. The PROJECT supplies the list; this tool only enforces it. It fails if any listed term appears in
any text file (html, css, js, svg, md, txt, json) under the given paths. An empty or missing list FAILS (a guard with
nothing to look for is not a pass).

List file format (one entry per line):
    # a comment
    some word            whole-word, case-insensitive literal (several words allowed)
    re:\\bJOB-\\d{4}\\b      a regular expression (case-insensitive)
Keep the list private to the project (it names the things the project must never publish), and keep it OUT of the
folder you scan, or pass it with --terms and it is skipped automatically.

    python3 -I guards/terms_guard.py --terms banned-terms.txt PATH...
    python3 -I guards/terms_guard.py --site s2s PATH...      the shared words/core.txt plus words/s2s.txt
    python3 -I guards/terms_guard.py --terms a.txt,b.txt PATH...   several lists, read as one

A site list ADDS to words/core.txt (the words every site bans); it never takes one away.
    python3 -I guards/terms_guard.py --self-test"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import TEXT_EXT, files, line_of, report, selftest


WORDS = Path(__file__).resolve().parent.parent / "words"


def site_lists(site):
    """words/core.txt (every site) plus words/<site>.txt."""
    return f"{WORDS / 'core.txt'},{WORDS / (site + '.txt')}"


def load(path):
    """One list file, or several joined by commas. A missing file is an error, never an empty pass."""
    pats = []
    for one in str(path).split(","):
        pats += _load_one(one)
    return pats


def _load_one(path):
    pats = []
    for raw in Path(path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("re:"):
            pats.append((line, re.compile(line[3:], re.I)))
        else:
            pats.append((line, re.compile(r"(?<!\w)" + re.escape(line) + r"(?!\w)", re.I)))
    return pats


def scan(text, pats):
    return [(line_of(text, m.start()), label, m.group(0)) for label, p in pats for m in p.finditer(text)]


def check(paths, terms_file):
    pats = load(terms_file)
    if not pats:
        return [f"{terms_file}: the list is empty; a guard with nothing to look for is not a pass"], 0
    skip = {Path(t).resolve() for t in str(terms_file).split(",")}
    bad, n = [], 0
    for f in files(paths, TEXT_EXT):
        if f.resolve() in skip:
            continue
        n += 1
        for ln, label, got in scan(f.read_text(encoding="utf-8", errors="replace"), pats):
            bad.append(f"{f}:{ln}: matches '{label}' ({got})")
    return bad, n


def self_test():
    import tempfile
    d = Path(tempfile.mkdtemp(prefix="hk-terms-"))
    lst = d / "terms.txt"
    lst.write_text("# demo list\nsecret sauce\nre:\\bJOB-\\d{4}\\b\n", encoding="utf-8")
    pats = load(lst)
    (d / "more.txt").write_text("sauce\n", encoding="utf-8")
    empty = d / "empty.txt"
    empty.write_text("# nothing\n", encoding="utf-8")
    (d / "ok.html").write_text("<p>A plain page about a weather station.</p>", encoding="utf-8")
    (d / "bad.html").write_text("<p>our Secret Sauce is here</p>\n<p>see JOB-1234</p>", encoding="utf-8")
    bad, _ = check([d / "ok.html"], lst)
    bad2, _ = check([d], lst)
    return selftest("terms", [
        ("a clean page passes", bad, []),
        ("a literal is caught, case-insensitively", len(scan("our Secret Sauce", pats)), 1),
        ("a regex entry is caught", len(scan("see JOB-1234", pats)), 1),
        ("a whole-word entry does not match inside a longer word", scan("secret saucepan", pats), []),
        ("a planted page fails with both hits", len(bad2), 2),
        ("the list file itself is not scanned", any("terms.txt" in b for b in bad2), False),
        ("an empty list fails", len(check([d], empty)[0]), 1),
        ("two lists read as one", len(scan("our Secret Sauce, see JOB-1234", load(f"{lst},{d / 'more.txt'}"))), 3),
    ])


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    argv = sys.argv[1:]
    opts, args, skip = {}, [], False
    for i, a in enumerate(argv):
        if skip:
            skip = False
        elif a in ("--terms", "--site") and i + 1 < len(argv):
            opts[a] = argv[i + 1]
            skip = True
        elif not a.startswith("--"):
            args.append(a)
    tf = opts.get("--terms") or (site_lists(opts["--site"]) if "--site" in opts else None)
    if not tf or not args:
        sys.exit("usage: terms_guard.py --terms LIST | --site s2s|afs|sensemaking PATH... | --self-test")
    bad, n = check(args, tf)
    sys.exit(report("terms", bad, n))
