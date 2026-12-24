"""One accent: at most ONE rust mark on a page, or in each slide or card marked data-hk-scope. Measured in a real browser,
at 1440 and 390 wide, in light and dark (rust has a different value in each theme; the guard reads the page's own --rust).

What counts as rust, element by element (the same care as a strict "one mark" check):
  text colour (only where the element has its own text), background, any border side, outline, an inset shadow,
  a text underline, a ::before or ::after that draws, a list ::marker; in SVG: fill, stroke, and a fill drawn by a
  PATTERN or gradient whose own lines or stops are rust (a rust hatch is rust, even though its fill reads "url(#...)").
  Pattern and gradient definitions themselves are not marks; hidden things (display none, hidden, opacity 0, no box) are not.
One mark is one place on the screen: rust elements whose boxes touch or come within 6px (a part's faces, its hatch, its
leader line and the label at the leader's end) are merged into one mark. Two places apart are two marks.
Every <details> is opened first, so nothing can hide behind a fold.
Scopes: each [data-hk-scope] element is checked on its own (one mark each); everything outside all scopes is checked as
the page (one mark in total). Nested scopes are not allowed.
    python3 -I guards/one_accent_guard.py PAGE... [--widths 1440,390] [--token --rust]
    python3 -I guards/one_accent_guard.py --self-test"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import browser, report, selftest, tmp_page, url_of

JS = r"""(token) => {
  document.querySelectorAll('details').forEach((d) => { d.open = true; });
  const probe = document.createElement('i');
  probe.style.color = 'var(' + token + ')'; probe.style.display = 'none';   // the theme's own rust, resolved by the browser
  document.body.appendChild(probe);
  const rgb = getComputedStyle(probe).color.match(/\d+(\.\d+)?/g).slice(0, 3).map(Number);
  probe.remove();
  const isRust = (c) => {
    if (!c || c === 'none' || c === 'transparent') return false;
    const m = c.match(/rgba?\(([^)]+)\)/); if (!m) return false;
    const v = m[1].split(/[ ,/]+/).filter(Boolean).map(Number);
    if (v.length > 3 && v[3] === 0) return false;
    return Math.abs(v[0] - rgb[0]) <= 2 && Math.abs(v[1] - rgb[1]) <= 2 && Math.abs(v[2] - rgb[2]) <= 2;
  };
  const DEF = 'defs,pattern,symbol,clipPath,mask,marker,linearGradient,radialGradient';
  const SKIP = ['g', 'defs', 'pattern', 'symbol', 'marker', 'clipPath', 'mask', 'linearGradient', 'radialGradient', 'stop', 'filter', 'title', 'desc'];
  const paintRust = (url) => {
    const d = document.getElementById(url); if (!d) return false;
    return [...d.querySelectorAll('*')].some((k) => { const q = getComputedStyle(k); return isRust(q.stroke) || isRust(q.fill) || isRust(q.stopColor); });
  };
  function why(e) {
    const cs = getComputedStyle(e);
    if (cs.display === 'none' || cs.visibility === 'hidden' || +cs.opacity === 0 || !e.getClientRects().length) return '';
    if (e.closest(DEF) || e.closest('[hidden],dialog:not([open])')) return '';
    const own = [...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
    const w = [];
    if (own && isRust(cs.color)) w.push('text');
    if (isRust(cs.backgroundColor)) w.push('background');
    if (/gradient/.test(cs.backgroundImage) && (cs.backgroundImage.match(/rgba?\([^)]+\)/g) || []).some(isRust)) w.push('background hatch');
    for (const s of ['Top', 'Right', 'Bottom', 'Left']) if (parseFloat(cs['border' + s + 'Width']) > 0 && cs['border' + s + 'Style'] !== 'none' && isRust(cs['border' + s + 'Color'])) { w.push('border'); break; }
    if (parseFloat(cs.outlineWidth) > 0 && cs.outlineStyle !== 'none' && isRust(cs.outlineColor)) w.push('outline');
    if (/inset/.test(cs.boxShadow) && (cs.boxShadow.match(/rgba?\([^)]+\)/g) || []).some(isRust)) w.push('inset shadow');
    if (own && cs.textDecorationLine !== 'none' && isRust(cs.textDecorationColor)) w.push('underline');
    if (e instanceof SVGElement && !(e instanceof SVGSVGElement) && !SKIP.includes(e.tagName)) {
      if (isRust(cs.fill) && +cs.fillOpacity > 0) w.push('fill');
      if (cs.stroke !== 'none' && isRust(cs.stroke) && +cs.strokeOpacity > 0 && parseFloat(cs.strokeWidth) > 0) w.push('stroke');
      const u = /url\("?#([^")]+)"?\)/.exec(cs.fill);
      if (u && +cs.fillOpacity > 0 && paintRust(u[1])) w.push('pattern fill');
      const v = /url\("?#([^")]+)"?\)/.exec(cs.stroke);
      if (v && paintRust(v[1])) w.push('pattern stroke');
    }
    for (const ps of ['::before', '::after']) {
      const p = getComputedStyle(e, ps);
      if (p.content === 'none' || p.display === 'none') continue;
      if (isRust(p.backgroundColor) || (isRust(p.color) && p.content.replace(/["']/g, '').trim()) ||
          ['Top', 'Right', 'Bottom', 'Left'].some((s) => parseFloat(p['border' + s + 'Width']) > 0 && isRust(p['border' + s + 'Color']))) w.push(ps);
    }
    if ((e.tagName === 'LI' && cs.display === 'list-item' && cs.listStyleType !== 'none') || e.tagName === 'SUMMARY') { if (isRust(getComputedStyle(e, '::marker').color)) w.push('::marker'); }
    return w.join('+');
  }
  function marks(els) {
    const rs = els.map((e) => { const r = e.getBoundingClientRect(); return [r.left - 6, r.top - 6, r.right + 6, r.bottom + 6]; });
    const up = rs.map((_, i) => i), find = (i) => (up[i] === i ? i : (up[i] = find(up[i])));
    for (let i = 0; i < rs.length; i++) for (let j = i + 1; j < rs.length; j++) {
      const a = rs[i], b = rs[j];
      if (a[0] <= b[2] && b[0] <= a[2] && a[1] <= b[3] && b[1] <= a[3]) up[find(i)] = find(j);
    }
    return new Set(rs.map((_, i) => find(i))).size;
  }
  const tag = (e) => e.tagName.toLowerCase() + (e.getAttribute('class') ? '.' + String(e.getAttribute('class')).trim().split(/\s+/).join('.') : '');
  const scopes = [...document.querySelectorAll('[data-hk-scope]')];
  const nested = scopes.filter((s) => s.parentElement && s.parentElement.closest('[data-hk-scope]')).length;
  const groups = new Map([[null, []]]);
  scopes.forEach((s) => groups.set(s, []));
  for (const e of document.body.querySelectorAll('*')) {
    const w = why(e); if (!w) continue;
    groups.get(e.closest('[data-hk-scope]')).push([e, w]);
  }
  const out = [];
  let i = 0;
  for (const [s, list] of groups) {
    const n = marks(list.map((x) => x[0]));
    const name = s ? ('scope ' + (s.id || s.getAttribute('aria-label') || (s.querySelector('h2,h3,figcaption') || {}).textContent || ++i)).replace(/\s+/g, ' ').slice(0, 60) : 'the page outside scopes';
    out.push({ name, n, what: [...new Set(list.map((x) => tag(x[0]) + ':' + x[1]))].slice(0, 6) });
  }
  return { out, nested, rust: 'rgb(' + rgb.join(',') + ')' };
}"""


def run(b, url, width, scheme, token="--rust"):
    ctx = b.new_context(viewport={"width": width, "height": 900}, color_scheme=scheme, reduced_motion="reduce")
    p = ctx.new_page()
    p.goto(url, wait_until="load")
    p.wait_for_timeout(250)
    r = p.evaluate(JS, token)
    ctx.close()
    bad = [f"{g['name']}: {g['n']} rust marks (one at most) [{', '.join(g['what'])}]" for g in r["out"] if g["n"] > 1]
    if r["nested"]:
        bad.append(f"{r['nested']} nested data-hk-scope elements (scopes may not nest)")
    return bad, r


def check(pages, widths=(1440, 390), token="--rust"):
    bad, n = [], 0
    with browser() as b:
        for pg in pages:
            for w in widths:
                for scheme in ("light", "dark"):
                    n += 1
                    errs, r = run(b, url_of(pg), w, scheme, token)
                    bad += [f"{pg} @{w} {scheme}: {e}" for e in errs]
                    total = sum(g["n"] for g in r["out"])
                    print(f"  one_accent {Path(str(pg)).name} @{w} {scheme}: rust {r['rust']}, {total} mark(s) in {len(r['out'])} scope(s), max {max(g['n'] for g in r['out'])}")
    return bad, n


def self_test():
    head = ('<!doctype html><meta name=viewport content="width=device-width"><style>:root{--rust:#9b4019}'
            '@media (prefers-color-scheme:dark){:root{--rust:#c8622f}} body{margin:0;font:16px sans-serif}</style><body>')
    hatch = ('<svg width="0" height="0" style="position:absolute"><defs><pattern id="h" width="4" height="4" patternUnits="userSpaceOnUse">'
             '<line x1="0" y1="0" x2="0" y2="4" style="stroke:var(--rust)"/></pattern></defs></svg>')
    cases = {
        "none": (head + "<p>ink only</p>", 0),
        "one text": (head + '<p><em style="color:var(--rust)">one</em></p>', 1),
        "two apart": (head + '<p><em style="color:var(--rust)">one</em></p><p style="margin-top:300px"><em style="color:var(--rust)">two</em></p>', 2),
        "part and its label touch": (head + '<div style="position:relative;height:60px"><b style="position:absolute;left:0;top:0;width:40px;height:20px;background:var(--rust)"></b>'
                                     '<span style="position:absolute;left:44px;top:0;color:var(--rust)">label</span></div>', 1),
        "a rust hatch counts": (head + hatch + '<p><em style="color:var(--rust)">one</em></p><svg width="60" height="60" style="margin-top:300px;display:block"><rect width="60" height="60" fill="url(#h)"/></svg>', 2),
        "a border counts": (head + '<p><em style="color:var(--rust)">one</em></p><div style="margin-top:300px;border:1px solid var(--rust);height:10px"></div>', 2),
        "a hidden one does not count": (head + '<p><em style="color:var(--rust)">one</em></p><p hidden style="color:var(--rust)">two</p>', 1),
        "inside a closed fold counts": (head + '<p><em style="color:var(--rust)">one</em></p><details style="margin-top:300px"><summary>more</summary><p style="color:var(--rust)">two</p></details>', 2),
        "two scopes, one each": (head + '<section data-hk-scope><em style="color:var(--rust)">a</em></section><section data-hk-scope style="margin-top:300px"><em style="color:var(--rust)">b</em></section>', 1),
    }
    got = []
    with browser() as b:
        for k, (html, want) in cases.items():
            for scheme in ("light", "dark"):
                _, r = run(b, tmp_page(html).as_uri(), 800, scheme)
                got.append((f"{k} ({scheme})", max(g["n"] for g in r["out"]), want))
    return selftest("one_accent", got)


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    argv, pages, widths, token, skip = sys.argv[1:], [], (1440, 390), "--rust", False
    for i, a in enumerate(argv):
        if skip:
            skip = False
        elif a == "--widths":
            widths = tuple(int(x) for x in argv[i + 1].split(",")); skip = True
        elif a == "--token":
            token = argv[i + 1]; skip = True
        elif not a.startswith("--"):
            pages.append(a)
    if not pages:
        sys.exit("usage: one_accent_guard.py PAGE... [--widths 1440,390] [--token --rust] | --self-test")
    bad, n = check(pages, widths, token)
    sys.exit(report("one_accent", bad, n, "page views"))
