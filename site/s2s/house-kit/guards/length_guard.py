"""Page-length budget. A page is at most N phone screens tall (default 12), measured at 390 x 844 in a real browser.
A budget is a promise to the reader: when a page grows past it, cut or move to a fold or a second page; do not raise the number.
    python3 -I guards/length_guard.py PAGE... [--budget 12] [--width 390] [--height 844]
    python3 -I guards/length_guard.py --self-test"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import browser, report, selftest, tmp_page, url_of


def screens(height, viewport_h=844):
    return height / viewport_h


def over(height, budget, viewport_h=844):
    return screens(height, viewport_h) > budget


def measure(b, url, width=390, vh=844):
    ctx = b.new_context(viewport={"width": width, "height": vh})
    p = ctx.new_page()
    p.goto(url, wait_until="load")
    h = p.evaluate("document.documentElement.scrollHeight")
    ctx.close()
    return h


def check(pages, budget=12.0, width=390, vh=844):
    bad = []
    with browser() as b:
        for pg in pages:
            h = measure(b, url_of(pg), width, vh)
            s = screens(h, vh)
            print(f"length: {pg}: {h}px = {s:.1f} screens (budget {budget:g})")
            if over(h, budget, vh):
                bad.append(f"{pg}: {s:.1f} screens is over the budget of {budget:g}")
    return bad, len(pages)


def self_test():
    head = '<!doctype html><meta name=viewport content="width=device-width"><body style="margin:0">'
    page = lambda n: head + f'<div style="height:{n}px"></div></body>'
    with browser() as b:
        h3 = measure(b, tmp_page(page(844 * 3)).as_uri())
        h13 = measure(b, tmp_page(page(844 * 13)).as_uri())
    return selftest("length", [
        ("3 screens measured as 3", round(screens(h3)), 3),
        ("3 screens is inside a budget of 12", over(h3, 12), False),
        ("13 screens is over a budget of 12", over(h13, 12), True),
        ("exactly on budget passes", over(844 * 12, 12), False),
    ])


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    argv, pages, opt, skip = sys.argv[1:], [], {"--budget": 12.0, "--width": 390, "--height": 844}, False
    for i, a in enumerate(argv):
        if skip:
            skip = False
        elif a in opt:
            opt[a] = float(argv[i + 1]) if a == "--budget" else int(argv[i + 1])
            skip = True
        elif not a.startswith("--"):
            pages.append(a)
    if not pages:
        sys.exit("usage: length_guard.py PAGE... [--budget N] | --self-test")
    bad, n = check(pages, opt["--budget"], opt["--width"], opt["--height"])
    sys.exit(report("length", bad, n, "pages"))
