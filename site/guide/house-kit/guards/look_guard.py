"""The look, measured in a real browser at 1440 and 390 wide, light and dark:
  1. no visible text smaller than 14px (text inside a drawing's SVG included);
  2. no blue link: a link's text and underline are never blue (hue 190 to 260 degrees with visible saturation);
  3. no green anywhere it is drawn: text, background, border, fill or stroke (hue 70 to 170 degrees);
  4. every page has a signature drawing: at least one drawkit SVG (svg.dk) or an element marked data-hk-signature.
    python3 -I guards/look_guard.py PAGE... [--widths 1440,390] [--min 14]
    python3 -I guards/look_guard.py --self-test"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import browser, report, selftest, tmp_page, url_of

JS = r"""(min) => {
  const hsl = (c) => {
    const m = (c || '').match(/rgba?\(([^)]+)\)/); if (!m) return null;
    const v = m[1].split(/[ ,/]+/).filter(Boolean).map(Number); if (v.length > 3 && v[3] === 0) return null;
    const [r, g, b] = v.slice(0, 3).map((x) => x / 255), mx = Math.max(r, g, b), mn = Math.min(r, g, b), l = (mx + mn) / 2, d = mx - mn;
    if (!d) return [0, 0, l];
    const s = d / (1 - Math.abs(2 * l - 1));
    let h = mx === r ? ((g - b) / d) % 6 : mx === g ? (b - r) / d + 2 : (r - g) / d + 4;
    return [(h * 60 + 360) % 360, s, l];
  };
  const hue = (c, a, b) => { const x = hsl(c); return !!x && x[0] >= a && x[0] <= b && x[1] >= .25 && x[2] > .08 && x[2] < .95; };
  const out = { small: [], blue: [], green: [], sig: !!document.querySelector('svg.dk,[data-hk-signature]') };
  const tag = (e) => e.tagName.toLowerCase() + (e.getAttribute('class') ? '.' + String(e.getAttribute('class')).trim().split(/\s+/)[0] : '');
  for (const e of document.body.querySelectorAll('*')) {
    if (e.closest('defs,pattern,script,style,dialog:not([open]),[hidden]')) continue;
    const cs = getComputedStyle(e);
    if (cs.display === 'none' || cs.visibility === 'hidden' || !e.getClientRects().length) continue;
    const own = [...e.childNodes].some((n) => n.nodeType === 3 && n.textContent.trim());
    const r = e.getBoundingClientRect();
    if (own && r.width > 1 && r.height > 1 && !e.closest('.hk-sr,.sr-only') && cs.opacity !== '0') {
      let px = parseFloat(cs.fontSize);
      const svg = e.closest('svg');
      if (svg && e instanceof SVGElement) { const vb = svg.viewBox && svg.viewBox.baseVal; if (vb && vb.width) px = px * svg.getBoundingClientRect().width / vb.width; }
      if (px + .01 < min) out.small.push(tag(e) + ' ' + px.toFixed(1) + 'px "' + e.textContent.trim().slice(0, 30) + '"');
    }
    if (e.tagName === 'A' && own && (hue(cs.color, 190, 260) || (cs.textDecorationLine !== 'none' && hue(cs.textDecorationColor, 190, 260)))) out.blue.push(tag(e) + ' "' + e.textContent.trim().slice(0, 30) + '"');
    const paints = [own ? cs.color : '', cs.backgroundColor, parseFloat(cs.borderTopWidth) ? cs.borderTopColor : '', e instanceof SVGElement ? cs.fill : '', e instanceof SVGElement ? cs.stroke : ''];
    if (paints.some((c) => hue(c, 70, 170))) out.green.push(tag(e));
  }
  return out;
}"""


def run(b, url, width, scheme, most=14):
    ctx = b.new_context(viewport={"width": width, "height": 900}, color_scheme=scheme, reduced_motion="reduce")
    p = ctx.new_page()
    p.goto(url, wait_until="load")
    p.wait_for_timeout(250)
    r = p.evaluate(JS, most)
    ctx.close()
    bad = [f"text under {most}px: {x}" for x in r["small"][:8]] + [f"blue link: {x}" for x in r["blue"][:8]] + [f"green: {x}" for x in r["green"][:8]]
    if not r["sig"]:
        bad.append("no signature drawing (svg.dk or [data-hk-signature])")
    return bad


def check(pages, widths=(1440, 390), most=14):
    bad = []
    with browser() as b:
        for pg in pages:
            for w in widths:
                for scheme in ("light", "dark"):
                    bad += [f"{pg} @{w} {scheme}: {e}" for e in run(b, url_of(pg), w, scheme, most)]
    return bad, len(pages)


def self_test():
    head = '<!doctype html><meta name=viewport content="width=device-width"><body style="margin:0;font:16px sans-serif">'
    sig = '<svg class="dk" viewBox="0 0 10 10" width="100"><rect width="10" height="10" fill="#eee"/></svg>'
    cases = dict(clean=head + sig + "<p>Plain words.</p>", small=head + sig + '<p style="font-size:12px">tiny</p>',
                 blue=head + sig + '<p><a href="#x" style="color:#1a5fd0">a link</a></p>', green=head + sig + '<p style="color:#2e8b57">green</p>',
                 nosig=head + "<p>No drawing.</p>", svgtext=head + '<svg class="dk" viewBox="0 0 1000 100" width="200"><text y="50" font-size="40">x</text></svg>')
    with browser() as b:
        r = {k: run(b, tmp_page(v).as_uri(), 800, "light") for k, v in cases.items()}
    return selftest("look", [("clean page passes", r["clean"], []), ("12px text is caught", len(r["small"]), 1), ("a blue link is caught", len(r["blue"]), 1),
                             ("green text is caught", len(r["green"]), 1), ("no drawing is caught", len(r["nosig"]), 1),
                             ("svg text drawn at 8px is caught", len(r["svgtext"]), 1)])


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(self_test())
    argv, pages, widths, most, skip = sys.argv[1:], [], (1440, 390), 14, False
    for i, a in enumerate(argv):
        if skip:
            skip = False
        elif a == "--widths":
            widths = tuple(int(x) for x in argv[i + 1].split(",")); skip = True
        elif a == "--min":
            most = float(argv[i + 1]); skip = True
        elif not a.startswith("--"):
            pages.append(a)
    if not pages:
        sys.exit("usage: look_guard.py PAGE... [--widths 1440,390] [--min 14] | --self-test")
    bad, n = check(pages, widths, most)
    sys.exit(report("look", bad, n, "pages"))
