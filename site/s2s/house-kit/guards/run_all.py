"""Run every guard.
    python3 guards/run_all.py --self-test                      every guard's self-test
    python3 guards/run_all.py SITE_DIR (--terms LIST | --site s2s|afs|sensemaking) [--click SEL]... [--budget 12] [--token-file tokens.css] [--labels FILE]
SITE_DIR holds your built .html and .css. --terms is your project's banned-terms list (required: no list, no pass).
Static guards: h1, token (raw hex, green), type (size tokens), terms (banned words), one_label (one evidence label a
figure), words (25 words a sentence). Browser guards, on every .html in SITE_DIR (files named *.src.html are skipped):
tap (44px, at 390 and 1440), length (phone screens), layout (no sideways scroll, no console errors), one_accent (one rust
mark a page or scope) and look (14px text, no blue links, no green, a signature drawing)."""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
STATIC = ["h1_guard.py", "token_guard.py", "type_guard.py", "terms_guard.py", "one_label_guard.py", "words_guard.py"]
BROWSER = ["tap_guard.py", "length_guard.py", "layout_guard.py", "one_accent_guard.py", "look_guard.py"]


def run(script, *args):
    r = subprocess.run([sys.executable, "-I", str(HERE / script), *args])
    return r.returncode


if __name__ == "__main__":
    argv = sys.argv[1:]
    if "--self-test" in argv:
        rc = [run(s, "--self-test") for s in STATIC + BROWSER]
        sys.exit(1 if any(rc) else 0)
    opt = {"--terms": None, "--site": None, "--budget": "12", "--token-file": None, "--labels": None}
    clicks, site, skip = [], None, False
    for i, a in enumerate(argv):
        if skip:
            skip = False
        elif a in opt or a == "--click":
            skip = True
            if a == "--click": clicks.append(argv[i + 1])
            else: opt[a] = argv[i + 1]
        elif not a.startswith("--"):
            site = a
    if opt["--site"] and not opt["--terms"]:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from terms_guard import site_lists
        opt["--terms"] = site_lists(opt["--site"])
    if not site or not opt["--terms"]:
        sys.exit("usage: run_all.py SITE_DIR --terms LIST | --site s2s|afs|sensemaking | --self-test")
    pages = [str(p) for p in sorted(Path(site).rglob("*.html")) if not p.name.endswith(".src.html")]
    tf = ["--token-file", opt["--token-file"]] if opt["--token-file"] else []
    lf = ["--labels", opt["--labels"]] if opt["--labels"] else []
    named = []

    def go(label, script, *a):
        rc = run(script, *a)
        named.append((label, rc))
        return rc
    go("h1", "h1_guard.py", *pages)
    go("token", "token_guard.py", site, *tf)
    go("type", "type_guard.py", site)
    go("terms", "terms_guard.py", "--terms", opt["--terms"], site)
    go("one_label", "one_label_guard.py", *pages, *lf)
    go("words", "words_guard.py", *pages)
    cl = [x for c in clicks for x in ("--click", c)]
    go("tap 390", "tap_guard.py", *pages, *cl)
    go("tap 1440", "tap_guard.py", *pages, "--width", "1440", *cl)
    go("length", "length_guard.py", *pages, "--budget", opt["--budget"])
    go("layout", "layout_guard.py", *pages)
    go("one_accent", "one_accent_guard.py", *pages)
    go("look", "look_guard.py", *pages)
    print("\nSUMMARY: " + ", ".join(f"{k} {'pass' if not r else 'FAIL'}" for k, r in named))
    rc = [r for _, r in named]
    print("ALL GUARDS PASSED" if not any(rc) else "SOME GUARDS FAILED")
    sys.exit(1 if any(rc) else 0)
