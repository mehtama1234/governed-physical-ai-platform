"""Board-quality demo drawings for drawkit (version 2). Eight generic scenes, each with a hatched ground shadow, exactly one
rust focus part, leader callouts, a FIG plate and one evidence label; plus a small gate drawing with no rust at all.

    python3 drawkit/boards.py OUTDIR      writes each scene as OUTDIR/<name>.svg (the drawing alone) and <name>.html (the figure)

Every function returns a Scene; call .figure(title, label, n, caption) for the page, or .svg(title) for the drawing alone.
Nothing here belongs to any project: the subjects are a document, layers, a sample, a floor, a folder, a scale, a pipeline
and a stack of cards. All words are placeholders."""
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from drawkit.scene import Scene


def _legs(S, x, y, w, d, top, t=.35, key=None):
    for (px, py) in ((x, y), (x + w - t, y), (x, y + d - t), (x + w - t, y + d - t)):
        S.box(px, py, 0, t, t, top, key=key)


def intake():
    """A document enters a machine on a short belt; the machine's output is not run yet."""
    S = Scene(15, gp=False)
    S.slab(-1, -1, 21, 15, .5, grid=2)
    S.shadow(0, 0, 8, 6, 1.2, 1.2)
    S.sub("machine")
    S.box(0, 0, .5, 8, 6, 6.5, key=10)
    S.flat([(2, 6.001, 2.6), (6, 6.001, 2.6), (6, 6.001, 3.3), (2, 6.001, 3.3)], "fd", key=11)      # the slot
    for i in range(5):
        S.line((8.001, 1.2 + i * .5, 5.2), (8.001, 1.2 + i * .5, 6.2), "ln", key=11)                # vents
    S.cyl("z", (6.4, 1.6), .7, 7, 8.4, key=12)
    S.sub("belt")
    _legs(S, 2.2, 7, 3.6, 6, 2.2, key=13)
    S.box(2, 6.2, 2.2, 4, 7.4, .4, key=14)
    S.sub("document")
    S.box(2.5, 9.2, 2.6, 3, 3.6, .12, cls="focus", key=30)
    for i in range(4):
        S.line((2.9, 9.7 + i * .7, 2.73), (5.1 - (i == 3) * 1.1, 9.7 + i * .7, 2.73), "ln", key=31)
    S.halo((4, 11, 2.6), 3.1, key=32)
    S.ghost(11, 1, .5, 5, 4, 2.6, key=5)
    S.callout((4, 10.4, 2.75), -60, -70, "1", "Document", "one page", state="focus", side="above")
    S.callout((4, 0, 7), 20, -54, "2", "Reader", "reads every line", side="above")
    S.callout((13.5, 3, 3.1), 50, -40, "3", "Copy out", "Not run", state="notrun", side="above")
    return S


def layers():
    """Four layers lifted apart along dashed guides; one layer is the one in focus."""
    S = Scene(15, gp=False)
    S.shadow(0, 0, 9, 7, 1.4, 1.4)
    gap = 2.6
    names = ["Base", "Store", "Logic", "Surface"]
    for (px, py) in ((0, 7), (9, 7), (9, 0)):
        S.line((px, py, .5), (px, py, 3 * gap), "dash", key=-5)
    for k in range(4):
        S.sub(f"layer {k + 1}")
        S.box(0, 0, k * gap, 9, 7, .5, cls="focus" if k == 2 else "", key=k * 10)
        S.flat([(1, 1, k * gap + .501), (8, 1, k * gap + .501), (8, 6, k * gap + .501), (1, 6, k * gap + .501)], "ln-fill", key=k * 10 + 1)
    S.callout((9, 3.5, 3 * gap + .25), 70, -12, "4", names[3], "the part you touch", side="right")
    S.callout((9, 3.5, 2 * gap + .25), 70, 4, "3", names[2], "decides", state="focus", side="right")
    S.callout((0, 7, gap + .25), -70, 6, "2", names[1], "keeps", side="left")
    S.callout((0, 7, .25), -70, 18, "1", names[0], "holds it up", side="left", phone=False)
    return S


def loupe():
    """A small sample on a bench, under a hand lens."""
    S = Scene(15, gp=False)
    S.shadow(0, 0, 12, 8, 1.6, 1.6)
    S.sub("bench")
    _legs(S, 0, 0, 12, 8, 4.6, t=.45, key=-20)
    S.box(0, 0, 4.6, 12, 8, .5, key=-10)
    S.sub("sample")
    S.box(5, 3, 5.1, 2.2, 2.2, 1.1, cls="focus", key=10)
    S.sub("lens")
    S.prism((8.2, 4.1, 9.6), (12.6, 4.1, 9.6), {"n": 8, "r": .3}, key=19)
    S.cyl("z", (6.1, 4.1), 2.1, 9.4, 9.8, key=20, rings=((1.75, "glass"),))
    S.path([(6.1, 4.1, 6.2), (6.1, 4.1, 9.4)], "dash", key=15)
    S.callout((5, 5.2, 5.6), -90, 10, "A", "Sample", "a few millimetres", state="focus", side="left")
    S.callout((12.6, 4.1, 9.6), 30, -40, "B", "Lens", "three times", side="above")
    S.callout((12, 8, 4.6), 40, 30, "C", "Bench", "", side="right", phone=False)
    return S


def floor():
    """A small isometric floor of four stations; one job waits by the press; the check station is not run."""
    S = Scene(14, gp=False)
    S.slab(0, 0, 32, 19, .7, grid=2)
    z = .7
    # A: a rack with two shelves of trays
    S.sub("rack")
    S.shadow(1.5, 1.5, 5, 4, 1, 1)
    for (px, py) in ((1.5, 1.5), (6.2, 1.5), (1.5, 5.2), (6.2, 5.2)):
        S.box(px, py, z, .3, .3, 6.4, key=-40)
    for k, h in enumerate((.4, 3.2, 6.0)):
        S.box(1.5, 1.5, z + h, 5, 4, .3, key=-35 + k * 8)
        if k:
            S.cyl("z", (4, 3.5), 1.5, z + h + .3, z + h + .8, key=-34 + k * 8, rings=((1.1, "ln-fill"), (.6, "ln-fill")))
    S.cyl("z", (3, 3.2), .9, z + .7, z + 1.5, key=-33)
    S.cyl("z", (5, 4), .9, z + .7, z + 1.3, key=-32)
    # a cart with a crate, on its way in
    S.sub("cart")
    S.shadow(1.5, 9, 4.5, 3.2, .8, .8)
    for (wx, wy) in ((2, 9.3), (5.5, 9.3), (2, 11.9), (5.5, 11.9)):
        S.cyl("x", (wy, z + .45), .45, wx - .15, wx + .15, key=-18)
    S.box(1.5, 9, z + .7, 4.5, 3.2, .35, key=-16)
    S.box(2.1, 9.5, z + 1.05, 3.2, 2.2, 1.6, key=-15)
    S.path([(6, 10.6, z + 1.05), (7.4, 10.6, z + 2.4)], "ln", key=-14)
    # B: a sorting table with sheets on it, and a bin of jobs sent back
    S.sub("table")
    S.shadow(9, 1.5, 6, 5, 1, 1)
    _legs(S, 9, 1.5, 6, 5, z + 3.6, t=.3, key=-12)
    S.box(9.5, 3.6, z, 3, 2.6, 2.4, key=-11)
    S.box(9, 1.5, z + 3.6, 6, 5, .3, key=-8)
    for i in range(1, 6):
        S.line((9 + i, 1.5, z + 3.91), (9 + i, 6.5, z + 3.91), "ln-fill", key=-7)
    S.box(10, 2.2, z + 3.9, 2.2, 2.8, .5, key=-6)
    S.box(12.7, 2.6, z + 3.9, 1.8, 2.4, .9, key=-5)
    S.sub("bin")
    S.shadow(9.5, 8, 3.4, 2.6, .6, .6)
    S.box(9.5, 8, z, 3.4, 2.6, 1.5, key=-3)
    S.flat([(9.8, 8.3, z + 1.501), (12.6, 8.3, z + 1.501), (12.6, 10.3, z + 1.501), (9.8, 10.3, z + 1.501)], "fd", key=-2.9)
    S.cyl("z", (10.6, 9.2), .6, z + 1.5, z + 1.75, key=-2.8)
    S.cyl("z", (11.9, 9.5), .6, z + 1.5, z + 1.75, key=-2.7)
    # C: a press: a box machine with a chimney, vents, a window and a control box
    S.sub("press")
    S.shadow(18, 1.5, 7, 6, 1.2, 1.2)
    S.box(18, 1.5, z, 7, 6, 6.2, key=20)
    S.flat([(19, 7.501, z + 1.5), (22, 7.501, z + 1.5), (22, 7.501, z + 4.2), (19, 7.501, z + 4.2)], "win", key=21)
    S.flat([(19.6, 7.502, z + 2.1), (21.4, 7.502, z + 2.1), (21.4, 7.502, z + 3.6), (19.6, 7.502, z + 3.6)], "tex", key=21.1)
    for i in range(6):
        S.line((25.001, 2.3 + i * .45, z + 4.2), (25.001, 2.3 + i * .45, z + 5.6), "ln", key=21)
    S.cyl("z", (23.3, 3), .8, z + 6.2, z + 8, key=22, rings=((.5, "ln-fill"),))
    S.box(25, 4.6, z + 2, .9, 1.6, 1.6, key=23)
    # the out table in front of the press, and the job on it: the one focus part
    S.sub("out table")
    _legs(S, 20.5, 9.5, 3.6, 3, z + 2, t=.25, key=30)
    S.box(20.5, 9.5, z + 2, 3.6, 3, .25, key=31)
    S.sub("job")
    S.cyl("z", (22.3, 11), 1.2, z + 2.25, z + 2.65, cls="focus", key=40)
    S.halo((22.3, 11, z + 2.25), 1.85, key=41)
    # jobs held by the press, on a pallet
    S.sub("held")
    S.shadow(27, 13, 3.4, 3.4, .6, .6)
    S.box(27, 13, z, 3.4, 3.4, .35, key=35)
    for k in range(3):
        S.cyl("z", (28.7, 14.7), 1.3, z + .35 + k * .55, z + .35 + k * .55 + .45, key=36 + k, rings=((.9, "ln-fill"),))
    # D: the check station, not run
    S.ghost(11, 13, z, 7, 4, 3, key=8)
    # a dashed track joining the stations
    S.path([(4, 6.6, z + .01), (4, 8.2, z + .01), (16.5, 8.2, z + .01), (16.5, 11.5, z + .01)], "dash", key=-50)
    S.path([(16.5, 8.2, z + .01), (20.5, 8.2, z + .01)], "dash", key=-50)
    S.callout((4, 3.5, z + 6.8), -10, -66, "A", "Intake", "8 jobs", side="above")
    S.callout((12, 4, z + 4.4), 0, -78, "B", "Sort", "passed 1", side="above")
    S.callout((11.2, 9.3, z + 1.75), -70, 40, "R", "Sent back", "2", side="left", phone=False)
    S.callout((23.3, 3, z + 8), 30, -40, "C", "Press", "1 through", side="above")
    S.callout((28.7, 14.7, z + 2), 40, -46, "H", "Held", "5", side="right", phone=False)
    S.callout((22.3, 11, z + 2.65), -40, 66, "1", "Job 6", "waits", state="focus", side="below")
    S.callout((14.5, 15, z + 3), -50, 60, "D", "Check", "Not run", state="notrun", side="below")
    return S


def handover():
    """A sealed folder slid across a desk from one side to the other."""
    S = Scene(15, gp=False)
    S.shadow(0, 0, 16, 7, 1.4, 1.4)
    S.sub("desk")
    _legs(S, 0, 0, 16, 7, 4.4, t=.45, key=-20)
    S.box(0, 0, 4.4, 16, 7, .5, key=-10)
    S.sub("trays")
    S.box(.6, 1, 4.9, 3.4, 4.4, .9, key=-5)
    S.box(12, 1, 4.9, 3.4, 4.4, .9, key=-4)
    S.path([(5, 5.6, 4.91), (10.6, 5.6, 4.91)], "dash", key=-3)
    S.path([(10, 5.1, 4.91), (10.6, 5.6, 4.91), (10, 6.1, 4.91)], "ln", key=-3)
    S.sub("folder")
    S.box(5.6, 1.4, 4.9, 4.6, 3.4, .35, cls="focus", key=10)
    S.box(5.6, 1.4, 5.25, 1.6, .6, .15, cls="focus", key=11)
    S.cyl("z", (8, 3.1), .75, 5.25, 5.4, cap="wax", key=12, rings=((.45, "wax-r"),))
    S.callout((7.6, 2.6, 5.4), -40, -80, "1", "Sealed folder", "one fingerprint", state="focus", side="above")
    S.callout((2.3, 3.2, 5.8), -60, -20, "2", "From", "the team", side="left")
    S.callout((13.7, 3.2, 5.8), 50, -40, "3", "To", "the reader", side="above")
    return S


def scale():
    """A balance weighing two options; the beam tips toward the one in focus."""
    S = Scene(15, gp=False)
    S.shadow(0, 0, 14, 5, .8, .8)
    S.sub("base")
    S.box(5, 1, 0, 4, 3, .8, key=-20)
    S.prism((7, 2.5, .8), (7, 2.5, 8.4), {"w": .6, "h": .6}, key=-10)
    S.sub("beam")
    S.prism((1, 2.5, 7.7), (13, 2.5, 9.3), {"w": .45, "h": .45}, key=0)
    S.ball((7, 2.5, 8.5), .45, key=1)
    for (cx, top, pan) in ((2, 7.83, 3.1), (12, 9.17, 4.6)):
        for dy in (-1.2, 1.2):
            S.line((cx, 2.5, top), (cx, 2.5 + dy, pan + .2), "ln", key=2 + cx)
        S.cyl("z", (cx, 2.5), 1.9, pan, pan + .25, key=3 + cx)
    S.sub("option A")
    S.box(1.1, 1.6, 3.35, 1.8, 1.8, 1.6, cls="focus", key=30)
    S.sub("option B")
    S.cyl("z", (11.4, 2.1), .6, 4.85, 5.9, key=31)
    S.cyl("z", (12.6, 3), .6, 4.85, 5.6, key=32)
    S.callout((2, 2.5, 4.95), -60, -30, "A", "Option A", "heavier", state="focus", side="left")
    S.callout((12, 2.5, 5.9), 40, -90, "B", "Option B", "lighter", side="above")
    S.callout((7, 2.5, 8.9), 0, -40, "C", "Pivot", "", side="above", phone=False)
    return S


def pipeline():
    """Five boxes in a line, joined by tubes; the third is in focus; the fifth is not run."""
    S = Scene(14, gp=False)
    S.slab(-1, -1, 41, 7, .5, grid=None)
    names = [("Read", ""), ("Clean", ""), ("Score", "the one we watch"), ("Check", ""), ("Ship", "Not run")]
    for i in range(5):
        x = i * 8
        S.sub(names[i][0])
        if i == 4:
            S.ghost(x, 0, .5, 4, 4, 3.2, key=x)
            continue
        S.shadow(x, 0, 4, 4, .8, .8)
        S.box(x, 0, .5, 4, 4, 3.2, cls="focus" if i == 2 else "", key=x + 1)
        if i < 4:
            S.tube([(x + 4, 2, 2.1), (x + 8, 2, 2.1)], .3, key=x + 3)
    for i, (n, v) in enumerate(names):
        st = "focus" if i == 2 else "notrun" if i == 4 else ""
        if i % 2 == 0:
            S.callout((i * 8 + 2, 2, 3.7), 0, -44, str(i + 1), n, v, state=st, side="above", phone=True)
        else:
            S.callout((i * 8 + 2, 4, 1.2), -10, 56, str(i + 1), n, v, state=st, side="below", phone=False)
    return S


def cards():
    """A stack of cards fanned out; the top card is the one in focus."""
    S = Scene(15, gp=False)
    S.shadow(0, 0, 12, 9, 1.2, 1.2)
    for k in range(5):
        S.sub(f"card {k + 1}")
        S.box(k * 1.3, k * .2, k * .5, 6.5, 8.5, .18, cls="focus" if k == 4 else "", key=k * 10)
    for i in range(4):
        S.line((5.2 + .6, .8 + 1.2 + i * 1.3, 2.19), (5.2 + 5.6 - (i == 3) * 2, .8 + 1.2 + i * 1.3, 2.19), "ln", key=45)
    S.callout((8.5, 4.8, 2.2), 60, -70, "1", "Top card", "read first", state="focus", side="above")
    S.callout((0, 8.5, .1), -50, 30, "2", "The rest", "kept in order", side="left")
    return S


def gates():
    """A lane through three gates. No rust: a small drawing that sits beside a page's lead drawing."""
    S = Scene(13, gp=False)
    S.slab(0, 0, 4, 24, .3, grid=None, hatch=False)
    S.path([(2, 0, .31), (2, 24, .31)], "dash", key=-5)
    for i, y in enumerate((5, 12, 19)):
        S.sub(f"gate {i + 1}")
        S.box(-.2, y, .3, .4, .4, 4.2, key=y)
        S.box(3.8, y, .3, .4, .4, 4.2, key=y + .5)
        S.box(.2, y + .1, .6, 3.6, .2, 3.3, cls="", key=y + .2)
        S.flat([(.2, y + .301, .6), (3.8, y + .301, .6), (3.8, y + .301, 3.9), (.2, y + .301, 3.9)], "tex", key=y + .3)
        S.callout((4.2, y, 4.5), 16, -18, str(i + 1), f"Gate {i + 1}", "shut", side="right", phone=False)
    return S


SCENES = {"intake": (intake, "A document on a short belt goes into a reading machine; the copy out is not run yet", "A document enters a machine"),
          "layers": (layers, "Four layers lifted apart along dashed guides; the third layer is the one in focus", "Layers lifted apart"),
          "loupe": (loupe, "A small sample on a bench, seen through a hand lens held above it", "A sample under a lens"),
          "floor": (floor, "A small floor of four stations: intake, sort, press and check; one job waits by the press; the check is not run", "A floor of four stations"),
          "handover": (handover, "A sealed folder slid across a desk from the team's tray to the reader's tray", "A sealed folder handed across"),
          "scale": (scale, "A balance weighing two options; the beam tips toward option A", "Two options on a scale"),
          "pipeline": (pipeline, "Five boxes in a line joined by tubes; the third is the one we watch; the fifth is not run", "A pipeline of five steps"),
          "cards": (cards, "A stack of five cards fanned out; the top card is read first", "A stack of cards")}

if __name__ == "__main__":
    out = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    out.mkdir(parents=True, exist_ok=True)
    for i, (name, (fn, title, cap)) in enumerate(SCENES.items(), 1):
        (out / f"{name}.svg").write_text(fn().svg(title), encoding="utf-8")
        (out / f"{name}.html").write_text(fn().figure(title, "Illustrative", i, cap), encoding="utf-8")
        print("wrote", out / f"{name}.svg")
