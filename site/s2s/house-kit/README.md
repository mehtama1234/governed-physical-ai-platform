# House kit

A small, reusable design kit for pages that explain something carefully: calm editorial ink-and-paper, isometric line
drawings, plain words, and honest labels. Drop it into any project. It has no dependencies, no build step, and nothing
that belongs to any one project.

> Licence: MIT (see `LICENSE`).

## The style, in principles

1. **Drawn, not decorated.** Every picture shows a mechanism with a line drawing. No stock art, no gradients for show, no icons that mean nothing.
2. **Calm editorial ink-and-paper.** Warm paper, espresso, ink, sand. One serif for answers, one for reading, one condensed sans for labels, one mono for measuring.
3. **Rust only for the one thing in focus.** One rust mark per page, slide or card. Never as a status, never as a result colour. Dark mode keeps it rust, never coral.
4. **No green.** Not as "good", not anywhere. State is carried by shape and words, never by hue alone. A guard fails on any green.
5. **Plain words.** Short sentences, everyday words, one idea each. Say what a thing is before what it does.
6. **Honesty labels.** Every figure carries exactly one evidence label (see below). Scope (model, circuit, board, product) is separate from status (planned, blocked, simulated, measured, not run).
7. **"Not run" is not zero.** A gap is drawn as a gap: a hatched dash and the words. Never a blank, a dash or a 0. "Blocked" is not "failed".
8. **One `<h1>` per page.**
9. **44px tap targets**, both ways, and a visible focus ring.
10. **Page-length budgets.** A page is at most N phone screens (default 12). Over budget: cut, fold, or split.
11. **Reduced motion respected.** Six small motions, each playing once; every last frame is also the reduced-motion and no-script picture.
12. **Works without script.** Script only adds: a fold is a native `<details>`, a dialog link shows its words in the page, the tour rail simply does not exist.
13. **Light and dark.** The same tokens, redefined; no second design.
14. **Phone first.** 390px wide, 16px gutters, no sideways scroll. Text never under 14px.

### The evidence-label pattern

A figure carries one label, exactly, with nothing appended. Example set (use your own if your project has one):
`Planning estimate`, `Planning example`, `Borrowed reference`, `Illustrative`, `Teaching example`.
A pill (`.hk-pill`) shows the label; pressing it can open the dialog that explains what each label means.
Unknown or unrun things use `.hk-pill--notrun` (dashed, hatched), never an empty cell or a zero.

### Motion

| Motion | Means | Time | Reduced motion |
|---|---|---|---|
| Reveal | words arrive after what they describe; rise 8px, never sideways | `--t2`, 40ms stagger | shown at once |
| Ink-in | a line is drawn, then its fill is set down | `--t3`, `--ease-pen` | the finished drawing |
| Lift | a thing picked up leaves the sheet and casts a hatched shadow | `--t1` | shadow shown, no travel |
| Turn | one sheet gives way to the next | `--t2` | plain swap |
| Settle | the page comes to rest after a move | `--t3`, no overshoot | jump |
| Press | a stamp or button is pressed once and stays | `--t1`, then 80ms | simply there |

Only transform, opacity and stroke offset move. Nothing loops. Nothing is longer than 640ms. Motion never differs by a result or a status.

## Quick start

```html
<link rel="stylesheet" href="house-kit/fonts.css">             <!-- the OFL serif, served from the kit -->
<link rel="stylesheet" href="house-kit/tokens.css">
<link rel="stylesheet" href="house-kit/components.css">
<link rel="stylesheet" href="house-kit/premium.css">           <!-- v2: board, panels, seal, loupe, palette... -->
<link rel="stylesheet" href="house-kit/drawkit/drawkit.css">   <!-- only if you use drawings -->
<script src="house-kit/premium.js"></script>                   <!-- in <head>, WITHOUT defer: holds the first-view reveal before paint -->
<script src="house-kit/components.js" defer></script>           <!-- optional: dialog, tour rail, reveal, theme switch -->
```

Draw a figure (Python 3, standard library only):

```python
from drawkit.scene import Scene, defs
S = Scene(16)                       # 16px per model unit
S.shadow(0, 0, 6, 4)
S.box(0, 0, 0, 6, 4, 3, key=0)
html = defs() + S.svg("A closed box on the ground")   # put defs() once per page
```

A board-quality figure adds a hatched ground slab, one rust focus part, leader callouts and a FIG plate with its label:

```python
S = Scene(14)
S.slab(0, 0, 20, 12, grid=2)                       # hatched ground with a fine grid
S.box(4, 3, 0, 4, 3, 2, cls="focus", key=1)        # the ONE thing in focus (rust)
S.callout((6, 4, 2), -40, 60, key="1", name="Waits here", state="focus", side="below")
S.callout((14, 8, 0), 40, -40, key="D", name="Check", value="Not run", state="notrun")
html = S.figure("A box waiting on the floor", "Illustrative", n=1, caption="Where the job waits")
```

`figure()` refuses a second focus part, and refuses a label outside `labels_ok` when you pass one. The SVG scales to
its column (`--ar` keeps the aspect); callout labels are HTML over the drawing, so they stay 14px and wrap on a phone.
`python3 drawkit/boards.py OUT/` writes the eight demo drawings.

Then run the checks on your built pages: `python3 house-kit/guards/run_all.py build/ --terms my-banned-terms.txt`.

## File map

| Path | What it is |
|---|---|
| `tokens.css` | Light and dark colour, type scale (with display sizes), spacing, motion, base page rules |
| `fonts.css`, `fonts/` | Source Serif 4 (OFL, licence beside it). Delete both to use system serifs |
| `components.css` | Pill, stamp, unknown marker, fold, title block, dialog, step rail, tour rail, "This section" note, margin note, figure plate, button |
| `components.js` | Dialog opener, tour rail, reveal-on-first-sight, theme switch. Optional |
| `premium.css`, `premium.js` | v2 pieces: app bar, "you are here" strip, sliver, board layout, card panel, rows, count row, not-run zone, table fold, gates, "since you were here", seal, loupe, first-view reveal, command palette, tab bar |
| `drawkit/scene.py` | The isometric drawing library (`Scene`, `defs`): solids, slab, ghost, halo, callouts, `figure()`. Standalone |
| `drawkit/boards.py` | Eight demo drawings at board quality (intake, layers, loupe, floor, handover, scale, pipeline, cards) |
| `drawkit/demos.py` | Three small demo drawings: a box, a stack of plates, a tray |
| `drawkit/drawkit.css` | Styles for drawings and callouts, from the tokens (light and dark) |
| `guards/` | `h1`, `tap`, `token` (raw hex and green), `type`, `terms`, `length`, `layout`, `one_accent`, `one_label`, `words`, `look`, and `run_all`; each has `--self-test` |
| `guards/banned-terms.example.txt` | Example list format for the banned-terms guard |
| `demo/board.html` | A full example board page (desk and phone) |
| `demo/index.html` | The gallery: every v2 piece and all eight drawings, with desk and phone views |
| `demo/basics.html` | The v1 page: the basic components in use |
| `demo/*.src.html`, `demo/build.py` | Sources; `python3 demo/build.py` rebuilds all three pages |
| `reference/` | Images of the board in light, dark and phone, and the drawings: the bar to compare your pages against |
| `METHOD.md` | The workflow: concepts, iterations, existing patterns, checks, the premium bar and the review loop |
| `LICENSE` | MIT |

There is no JavaScript port of drawkit: the library is small enough to run at build time, and pages should ship the SVG, not the generator.

## Components at a glance

```html
<span class="hk-pill">Illustrative</span>   <span class="hk-pill hk-pill--notrun">Not run</span>   <span class="hk-stamp">&#10003;</span>
<details class="hk-fold"><summary><span>More</span></summary><div class="hk-fold__body">...</div></details>
<dl class="hk-title-block"><div><dt>DWG</dt><dd>WS-01</dd></div> ... REV, SCALE, STATUS</dl>
<aside class="hk-here"><span class="hk-here__k">This section</span><p>One plain sentence on what it covers.</p></aside>
<aside class="hk-margin"><b>Note.</b> A remark beside the sentence it belongs to.</aside>
<a href="#dlg" data-hk-open="dlg">Where the proof stands</a>  +  <dialog id="dlg" class="hk-dialog">...</dialog>
<ol class="hk-steps"><li data-state="here"><a href="#a">First</a></li> ...</ol>
<section data-hk-stop data-hk-code="A1"> ... </section>   +   <button data-hk-tour-start>Take the tour</button>
```

See `demo/basics.src.html` for every one in use.

## Premium pieces (v2)

| Need | Markup | Without script |
|---|---|---|
| Page frame | `.hk-appbar`, then `.hk-where` (a "you are here" strip; one line on a phone), then `.hk-board` with `__head`, `__lead`, `__body`, `__side` | all static |
| Reading progress | `<ol class="hk-sliver" data-hk-sliver>` plus `data-hk-step` on each part | shows the written state |
| Headline block | `<p class="hk-kicker"><span>Example</span>...</p>`, an h1 with an `<em>` turn, `.hk-lede` | static |
| Counts | `<dl class="hk-counts">` with `<b class="hk-fig">8</b>`; a not-run count is the words in a hatched cell | static |
| Side card | `<section class="hk-panel">` with `.hk-rows` (ruled rows and pills) and `.hk-panel__acts` | static |
| Gap | `<div class="hk-zone">` hatched, dashed, with the words "Not run" | static |
| Long table | `<div class="hk-tfold" data-hk-tfold data-rows="4">` around a `.hk-table` | every row shows |
| Gates | `<ol class="hk-gates">`; `data-state="open"` on a passed gate, the rest shut (dashed); `.hk-gates--row` for a row | static |
| Changed since last visit | `<aside class="hk-since" data-hk-since data-key="...">` and `data-hk-changed="YYYY-MM-DD"` on what changed | the slip does not appear |
| Fingerprint seal | `.hk-seal` with `data-hk-seal-of="#id"` and `data-hk-seal-expect="hex"`; `.hk-freeze` to let a reader freeze a choice | the build-time fingerprint shows |
| Close look | `data-hk-loupe` on a `figure` | the plain drawing |
| First-view reveal | `data-hk-first` on a `figure` in the first screen; plays once per page | the finished drawing |
| Find and go | `<dialog id="hk-palette" class="hk-palette">`, opened by `data-hk-palette-open`, Ctrl or Cmd K, or "/" | the link shows a plain list |
| Phone sections | `<nav class="hk-tabbar">` | static |

**The seal hook.** By default the seal is a SHA-256 of the element's text (whitespace collapsed), worked out in the
browser and at build time. A project with a real signing service sets
`window.HK_SEAL_HASH = text => Promise.resolve(hexString)` before the page loads. Call it a fingerprint on the page,
not a signature, unless it really is one.

## Examples

`demo/board.html` is a full board about an invented workshop floor. `demo/index.html` is the gallery of every piece.
`demo/basics.html` is the v1 page about an invented weather station. Open them directly in a browser (no server
needed). All content is placeholder and marked "Example".

## Guards

```
python3 guards/run_all.py --self-test
python3 guards/run_all.py SITE_DIR --terms my-banned-terms.txt [--labels my-labels.txt] [--click '[data-hk-tour-start]'] [--budget 12]
```

The tap, length, layout, one_accent and look guards drive a real browser (`pip install playwright && playwright install chromium`; set `HK_CHROMIUM` to use a browser you already have).
The banned-terms guard needs a list **your project supplies and keeps private**: it fails on an empty list.
