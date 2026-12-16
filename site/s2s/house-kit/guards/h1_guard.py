"""One <h1> per page. A page has exactly one (a fragment you include elsewhere can pass --allow-none).
    python3 -I guards/h1_guard.py PATH...        PATH is an .html file or a directory of them
    python3 -I guards/h1_guard.py --self-test
Text inside <script>, <style>, <template> and comments does not count."""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import files, report, selftest

H1 = re.compile(r"<h1\b", re.I)
STRIP = re.compile(r"<(script|style|template)\b.*?</\1\s*>|<!--.*?-->", re.S | re.I)


def count(text):
    return len(H1.findall(STRIP.sub("", text)))


def check(paths, allow_none=False):
    bad, n = [], 0
    for f in files(paths, {".html", ".htm"}):
        n += 1
        k = count(f.read_text(encoding="utf-8", errors="replace"))
        if k > 1 or (k == 0 and not allow_none):
            bad.append(f"{f}: {k} <h1> (want exactly 1)")
    return bad, n


def self_test():
    page = "<html><body><main><h1>Title</h1><p>x</p></main></body></html>"
    return selftest("h1", [
        ("one h1 passes", count(page), 1),
        ("a second h1 is seen", count(page.replace("</main>", "<h1>Again</h1></main>")), 2),
        ("three h1 are seen", count(page.replace("</main>", "<h1>A</h1><h1>B</h1></main>")), 3),
        ("no h1 is seen", count("<main><h2>x</h2></main>"), 0),
        ("an h1 in a script or comment is ignored", count(page + "<script>var s='<h1>x</h1>'</script><!-- <h1>y</h1> -->"), 1),
        ("an h1 with attributes is seen", count('<h1 class="a" id="b">x</h1>'), 1),
    ])


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not args:
        sys.exit("usage: h1_guard.py PATH... | --self-test")
    bad, n = check(args, "--allow-none" in sys.argv)
    sys.exit(report("h1", bad, n))
