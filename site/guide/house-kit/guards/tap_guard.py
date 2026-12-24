"""Tap targets: every visible interactive element is at least 44 x 44 CSS px, measured in a real browser (Playwright).
Exempt: an inline link inside running text (WCAG allows it), and anything visually hidden or inside a closed <details>.
    python3 -I guards/tap_guard.py PAGE... [--width 390] [--click SELECTOR]... [--min 44]
PAGE is a file path or an http(s) URL. --click opens something first (e.g. the tour rail's start button) so what it
reveals is measured too.   python3 -I guards/tap_guard.py --self-test"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import browser, report, selftest, tmp_page, url_of

JS = """(min) => {
  const sel = 'a[href],button,summary,input:not([type=hidden]),select,textarea,[role=button],[role=link],[role=tab],[tabindex]:not([tabindex="-1"])';
  const out = [];
  for (const el of document.querySelectorAll(sel)) {
    const cs = getComputedStyle(el), r = el.getBoundingClientRect();
    if (cs.visibility === 'hidden' || cs.display === 'none' || r.width === 0 || r.height === 0) continue;
    if (el.checkVisibility && !el.checkVisibility({contentVisibilityAuto: true, visibilityProperty: true})) continue;   // e.g. inside a closed <details>
    if (r.width <= 1 && r.height <= 1) continue;                                  // visually hidden helpers
    if (el.tagName === 'A' && cs.display === 'inline') {                          // an inline link in running text
      const p = el.closest('p,li,dd,figcaption,td,blockquote,summary');
      if (p && (p.textContent || '').trim().length > (el.textContent || '').trim().length + 12) continue;
    }
    if (r.width + .5 < min || r.height + .5 < min) {
      const name = (el.getAttribute('aria-label') || el.textContent || el.id || '').trim().slice(0, 40);
      out.push(el.tagName.toLowerCase() + (el.className && typeof el.className === 'string' ? '.' + el.className.trim().split(/\\s+/)[0] : '') + ' "' + name + '" ' + Math.round(r.width) + 'x' + Math.round(r.height));
    }
  }
  return out;
}"""


def measure(b, url, width=390, clicks=(), minimum=44):
    ctx = b.new_context(viewport={"width": width, "height": 844})
    p = ctx.new_page()
    p.goto(url, wait_until="load")
    for c in clicks:
        p.click(c)
    out = p.evaluate(JS, minimum)
    ctx.close()
    return out


def check(pages, width=390, clicks=(), minimum=44):
    bad = []
    with browser() as b:
        for pg in pages:
            for x in measure(b, url_of(pg), width, clicks, minimum):
                bad.append(f"{pg} @{width}: {x} is under {minimum}px")
    return bad, len(pages)


def self_test():
    good = ('<!doctype html><meta name=viewport content="width=device-width"><body style="margin:0">'
            '<button style="min-width:44px;min-height:44px">ok</button><details><summary style="min-height:44px">s</summary><button style="width:10px;height:10px">hidden in a closed fold</button></details>'
            '<p>Some running text that is quite long, with an <a href="#x">inline link</a> in the middle of the sentence.</p></body>')
    bad = good.replace("</body>", '<button style="width:20px;height:20px">x</button><a href="#y" style="display:block;width:44px;height:30px">short</a></body>')
    with browser() as b:
        g = measure(b, tmp_page(good).as_uri())
        w = measure(b, tmp_page(bad).as_uri())
    return selftest("tap", [("clean page, closed fold and inline link pass", g, []), ("two planted small targets are caught", len(w), 2)])


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    argv, pages, clicks, width, minimum, skip = sys.argv[1:], [], [], 390, 44, False
    for i, a in enumerate(argv):
        if skip:
            skip = False
        elif a in ("--width", "--click", "--min"):
            skip = True
            v = argv[i + 1]
            if a == "--width": width = int(v)
            elif a == "--min": minimum = int(v)
            else: clicks.append(v)
        elif not a.startswith("--"):
            pages.append(a)
    if not pages:
        sys.exit("usage: tap_guard.py PAGE... [--width N] [--click SEL] | --self-test")
    bad, n = check(pages, width, clicks, minimum)
    sys.exit(report("tap", bad, n, "pages"))
