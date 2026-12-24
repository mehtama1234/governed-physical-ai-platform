"""Three demo drawings for drawkit: a box, a stack of plates and a tray. Run `python3 demos.py OUTDIR` to write them as SVG
files, or import them. A neutral subject on purpose: nothing here belongs to any project."""
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from drawkit.scene import Scene


def box(title="A closed box on the ground with a hatched shadow"):
    """The minimum: one solid, a shadow, a ground plane."""
    S = Scene(18)
    S.shadow(0, 0, 6, 4, 1, 1)
    S.sub("box")
    S.box(0, 0, 0, 6, 4, 3.5, key=0)
    S.sub("lid line")
    S.line((0, 4, 2.4), (6, 4, 2.4), "ln", key=5)   # a reveal line on the left face
    S.line((6, 0, 2.4), (6, 4, 2.4), "ln", key=5)   # and on the right face
    return S.svg(title)


def plates(title="A stack of four plates on corner posts; the second plate is the one in focus", focus=1):
    """Plates on posts: the one thing in focus carries the focus hatch, everything else stays ink and paper."""
    S = Scene(15)
    S.shadow(0, 0, 8, 6, 1.2, 1.2)
    gap, n = 2.6, 4
    S.sub("posts")
    for k in range(n - 1):
        z0 = k * gap + .4
        for (px, py) in ((7.6, 5.6), (7.6, .4), (.4, 5.6), (.4, .4)):
            S.prism((px, py, z0), (px, py, z0 + gap - .4), {"n": 8, "r": .13}, key=-50 + k)
    for k in range(n):
        S.sub(f"plate {k + 1}")
        S.box(0, 0, k * gap, 8, 6, .4, cls="focus" if k == focus else "", key=k * 10)
        S.flat([(.8, .8, k * gap + .401), (7.2, .8, k * gap + .401), (7.2, 5.2, k * gap + .401), (.8, 5.2, k * gap + .401)], "ln-fill", key=k * 10 + 1)
    return S.svg(title)


def tray(title="A shallow tray with dividers; one cell is hatched and dashed: not filled yet"):
    """A tray: floor, walls, dividers. The hatched dashed cell is the 'not known / not run' mark: a gap, never a zero."""
    S = Scene(15)
    S.shadow(0, 0, 10, 6, 1, 1)
    S.sub("floor")
    S.box(0, 0, 0, 10, 6, .4, key=-30)
    S.sub("far walls")
    S.box(0, 0, .4, .3, 6, 1.6, key=-29)
    S.box(.3, 0, .4, 9.7, .3, 1.6, key=-28)
    S.sub("dividers")
    S.box(3.3, .3, .4, .2, 5.7, 1.1, key=-10)
    S.box(6.6, .3, .4, .2, 5.7, 1.1, key=-9)
    S.box(.3, 3.0, .4, 9.7, .2, 1.1, key=-8)
    S.sub("contents")
    S.box(.9, .8, .4, 1.8, 1.6, 1.0, cls="focus", key=10)   # the one thing in focus
    S.cyl("z", (4.9, 1.6), .7, .4, 1.3, key=11)             # a puck
    S.cyl("z", (8.2, 1.6), .7, .4, 1.1, key=12)
    S.cyl("z", (1.8, 4.6), .6, .4, 1.0, key=13)
    g = [(3.5, 3.3, .41), (6.4, 3.3, .41), (6.4, 5.8, .41), (3.5, 5.8, .41)]
    S.flat(g, "tex", key=14)                                 # the empty cell: hatched ...
    for a, b in zip(g, g[1:] + g[:1]):
        S.line(a, b, "dash", key=15)                         # ... with a dashed edge
    S.sub("near walls")
    S.box(0, 6, 0, 10.3, .3, 2.0, key=60)
    S.box(10, 0, 0, .3, 6.3, 2.0, key=61)
    return S.svg(title)


DEMOS = {"box": box, "plates": plates, "tray": tray}

if __name__ == "__main__":
    out = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    out.mkdir(parents=True, exist_ok=True)
    for name, fn in DEMOS.items():
        (out / f"{name}.svg").write_text(fn(), encoding="utf-8")
        print("wrote", out / f"{name}.svg")
