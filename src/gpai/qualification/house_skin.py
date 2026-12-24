"""House-style skin for the three public pages (cockpit, benchmark portal, forensic inspector).

The generators keep writing their own markup, numbers and inline styles. This module adds, in one
idempotent pass:

* links to the vendored house kit (``site/house-kit/``: self-hosted fonts, tokens, components,
  drawkit) and to ``site/gpai-house.css``, the page skin that maps each page's own classes onto
  the house tokens (warm paper, ink, one rust mark, no green, dark mode by system setting);
* ``site/gpai-house.js``, which makes the cockpit's Theme button pin light or dark explicitly;
* one isometric line drawing per page, built with drawkit from the page's own content, labelled
  "Illustrative" because it carries no numbers.

Everything is relative to the page, so it works on GitHub Pages and from the local control plane.
If the kit is missing next to the page, the HTML is returned unchanged.
"""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path
from types import ModuleType

HEAD_START = "<!-- house-skin:head -->"
HEAD_END = "<!-- /house-skin:head -->"
FIG_START = "<!-- house-skin:figure -->"
FIG_END = "<!-- /house-skin:figure -->"

PAGES = ("cockpit", "benchmarks", "inspector")

_HEAD = (
    HEAD_START
    + '\n<meta name="color-scheme" content="light dark">'
    + '\n<link rel="stylesheet" href="house-kit/fonts.css">'
    + '\n<link rel="stylesheet" href="house-kit/tokens.css">'
    + '\n<link rel="stylesheet" href="house-kit/components.css">'
    + '\n<link rel="stylesheet" href="house-kit/premium.css">'
    + '\n<link rel="stylesheet" href="house-kit/drawkit/drawkit.css">'
    + '\n<link rel="stylesheet" href="gpai-house.css">'
    + '\n<script src="gpai-house.js" defer></script>\n'
    + HEAD_END
)


def _load_drawkit(site_dir: Path) -> ModuleType | None:
    scene_py = site_dir / "house-kit" / "drawkit" / "scene.py"
    if not scene_py.is_file():
        return None
    spec = importlib.util.spec_from_file_location("gpai_house_drawkit_scene", scene_py)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Each figure: a slab with five stations in a line, joined by tubes. One station is the one rust
# part; station 5 is drawn as a dashed "ghost" because it is never run (no physical actuation).
# Names come from the page's own text; there are no numbers, so the label is "Illustrative".
_FIGURES: dict[str, dict[str, object]] = {
    "cockpit": {
        "title": "How a proposed robot move passes the gate before any motor",
        "caption": "A proposed move passes the safety gate, the three-engine check and the recorder. The motors are not driven.",
        "stations": [
            ("AI policy", "RL and VLA sandboxes"),
            ("Safety gate", "CBF control"),
            ("Three engines", "Rust, C99, Python"),
            ("Recorder", "Merkle-anchored ledger"),
            ("Motors", "Not authorized"),
        ],
        "focus": 1,
    },
    "benchmarks": {
        "title": "How a benchmark track is run and checked offline",
        "caption": "Each track runs offline, then is checked before it reaches the scorecard. No physical robot runs.",
        "stations": [
            ("Track", "one embodiment"),
            ("Offline run", "SIL, HIL, twin"),
            ("Checks", "formal proof and parity"),
            ("Scorecard", "per track"),
            ("Physical robot", "Not run"),
        ],
        "focus": 2,
    },
    "inspector": {
        "title": "How the studio checks an incident bundle in the browser",
        "caption": "The studio opens a bundle and checks it offline, step by step. Nothing is sent to a robot.",
        "stations": [
            ("Bundle", ".tar.gz incident"),
            ("Manifest", "member hashes"),
            ("Hash chain", "trace ticks"),
            ("Signature", "Ed25519, optional"),
            ("Actuator", "Not authorized"),
        ],
        "focus": 3,
    },
}


def render_house_figure(page: str, site_dir: Path) -> str:
    """Return the page's ``<figure>`` (drawing, callouts, FIG plate, one label) or "" if no kit."""
    dk = _load_drawkit(site_dir)
    if dk is None or page not in _FIGURES:
        return ""
    spec = _FIGURES[page]
    stations = list(spec["stations"])  # type: ignore[call-overload]
    focus = int(spec["focus"])  # type: ignore[call-overload]
    S = dk.Scene(14, gp=False)
    S.slab(-1, -1, 41, 7, 0.5, grid=None)
    for i, (name, _value) in enumerate(stations):
        x = i * 8
        S.sub(name)
        if i == 4:
            S.ghost(x, 0, 0.5, 4, 4, 3.2, key=x)
            continue
        S.shadow(x, 0, 4, 4, 0.8, 0.8)
        S.box(x, 0, 0.5, 4, 4, 3.2, cls="focus" if i == focus else "", key=x + 1)
        if i == focus:
            S.halo((x + 2, 2, 3.7), 4.2)
        S.tube([(x + 4, 2, 2.1), (x + 8, 2, 2.1)], 0.3, key=x + 3)
    for i, (name, value) in enumerate(stations):
        state = "focus" if i == focus else "notrun" if i == 4 else ""
        key = "ABCDE"[i]
        if i % 2 == 0:
            S.callout((i * 8 + 2, 2, 3.7), 0, -44, key, name, value, state=state, side="above")
        else:
            S.callout((i * 8 + 2, 4, 1.2), -10, 56, key, name, value, state=state, side="below")
    fig = S.figure(
        str(spec["title"]),
        "Illustrative",
        n=1,
        caption=str(spec["caption"]),
        first=False,
        labels_ok=("Measured", "Simulated", "Planning estimate", "Assumed", "Not known", "Illustrative"),
    )
    return (
        FIG_START
        + f'\n<section class="gpai-house-fig" aria-label="{spec["title"]}">'
        + dk.defs()
        + fig
        + "</section>\n"
        + FIG_END
    )


def _strip(html: str, start: str, end: str, lead: bool = False) -> str:
    return re.sub((r"\n?" if lead else "") + re.escape(start) + r".*?" + re.escape(end) + r"\n?", "", html, flags=re.S)


def apply_house_skin(html: str, page: str, site_dir: Path | str) -> str:
    """Add the house kit links, the page hook and the page's figure. Safe to run more than once."""
    if page not in PAGES:
        raise ValueError(f"unknown page {page!r}; expected one of {PAGES}")
    site_dir = Path(site_dir)
    if not (site_dir / "house-kit" / "tokens.css").is_file():
        return html
    html = _strip(html, HEAD_START, HEAD_END)
    html = _strip(html, FIG_START, FIG_END, lead=True)
    html = html.replace("</head>", _HEAD + "\n</head>", 1)
    html = re.sub(r'<body(?: data-gpai-house="[a-z]+")?', f'<body data-gpai-house="{page}"', html, count=1)
    fig = render_house_figure(page, site_dir)
    if fig and "</header>" in html:
        html = html.replace("</header>", "</header>\n" + fig + "\n", 1)
    return html


def apply_house_skin_file(path: Path | str, page: str) -> Path:
    """Re-skin a page already on disk, in place (keeps every recorded number as it is)."""
    p = Path(path)
    html = p.read_text(encoding="utf-8")
    p.write_text(apply_house_skin(html, page, p.parent), encoding="utf-8")
    return p
