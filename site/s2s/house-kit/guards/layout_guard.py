"""Render check: for each page, at 390 and 1440 wide, in light and dark: 0 console errors, 0 uncaught errors, 0 failed
requests, and no sideways scroll (the page is not wider than the window).
    python3 -I guards/layout_guard.py PAGE... [--widths 390,1440]
    python3 -I guards/layout_guard.py --self-test"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import browser, report, selftest, tmp_page, url_of


def run(b, url, width, scheme):
    ctx = b.new_context(viewport={"width": width, "height": 844}, color_scheme=scheme)
    p = ctx.new_page()
    errs = []
    p.on("console", lambda m: errs.append(f"console {m.type}: {m.text[:100]}") if m.type == "error" else None)
    p.on("pageerror", lambda e: errs.append(f"page error: {str(e)[:100]}"))
    p.on("requestfailed", lambda r: errs.append(f"request failed: {r.url[-60:]}"))
    p.goto(url, wait_until="load")
    p.wait_for_timeout(200)
    over = p.evaluate("Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) - document.documentElement.clientWidth")
    ctx.close()
    if over > 0:
        errs.append(f"sideways scroll: {over}px wider than the window")
    return errs


def check(pages, widths=(390, 1440)):
    bad = []
    with browser() as b:
        for pg in pages:
            for w in widths:
                for scheme in ("light", "dark"):
                    bad += [f"{pg} @{w} {scheme}: {e}" for e in run(b, url_of(pg), w, scheme)]
    return bad, len(pages)


def self_test():
    head = '<!doctype html><meta name=viewport content="width=device-width"><body style="margin:0">'
    clean = head + "<p>hello</p></body>"
    wide = head + '<div style="width:900px;height:10px;background:#ccc"></div></body>'
    noisy = head + "<script>console.error('boom')</script></body>"
    broken = head + "<script>nope()</script></body>"
    with browser() as b:
        r = {k: run(b, tmp_page(v).as_uri(), 390, "light") for k, v in dict(clean=clean, wide=wide, noisy=noisy, broken=broken).items()}
    return selftest("layout", [("clean page has no problems", r["clean"], []), ("a 900px element is sideways scroll", len(r["wide"]), 1),
                               ("console.error is caught", len(r["noisy"]), 1), ("an uncaught error is caught", len(r["broken"]) >= 1, True)])


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    argv, pages, widths, skip = sys.argv[1:], [], (390, 1440), False
    for i, a in enumerate(argv):
        if skip:
            skip = False
        elif a == "--widths":
            widths = tuple(int(x) for x in argv[i + 1].split(","))
            skip = True
        elif not a.startswith("--"):
            pages.append(a)
    if not pages:
        sys.exit("usage: layout_guard.py PAGE... | --self-test")
    bad, n = check(pages, widths)
    sys.exit(report("layout", bad, n, "pages"))
