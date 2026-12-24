"""Build house-kit/tokens/tokens.css and the per-site alias files from tokens.json.

    python3 house-kit/tokens/generate.py          # write tokens.css (and one alias file per entry in "aliases", if any)
    python3 house-kit/tokens/generate.py --check  # exit 1 if any file is stale, or if house-kit/tokens.css
                                                  # (the hand-kept copy with base styles) disagrees with tokens.json

Standard library only. tokens.json is the one source of the values.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parent
SRC = json.loads((HERE / "tokens.json").read_text(encoding="utf-8"))
HEAD = "/* GENERATED from tokens.json by tokens/generate.py. Do not edit by hand. */\n"


def block(selector: str, values: dict, scheme: str | None) -> str:
    body = "".join(f"  {k}:{v};\n" for k, v in values.items())
    if scheme:
        body += f"  color-scheme:{scheme};\n"
    return f"{selector}{{\n{body}}}\n"


def tokens_css() -> str:
    light, dark = SRC["light"], SRC["dark"]
    dark_in = block(":root:not([data-theme=light])", dark, "dark")
    return (
        HEAD
        + "/* Values only. The kit's own tokens.css adds the base page styles on top of these. */\n"
        + block(":root", light, "light")
        + "@media (prefers-color-scheme:dark){\n" + dark_in + "}\n"
        + block(":root[data-theme=dark]", dark, "dark")
    )


def alias_css(site: str) -> str:
    a = SRC.get("aliases", {})[site]
    known = set(SRC["light"])
    lines = [HEAD, f"/* {site}: {a['note']} */\n", "/* Load after tokens.css. Each name below follows the kit, in light and in dark. */\n", ":root{\n"]
    for name, target in a["map"].items():
        if target not in known:
            raise SystemExit(f"{site}: {name} points at {target}, which is not a kit token")
        lines.append(f"  {name}:var({target});\n")
    lines.append("}\n")
    if a["skipped"]:
        lines.append("/* Not aliased:\n")
        lines += [f"   {k}  {why}\n" for k, why in a["skipped"].items()]
        lines.append("*/\n")
    return "".join(lines)


def outputs() -> dict[str, str]:
    out = {"tokens.css": tokens_css()}
    for site in SRC.get("aliases", {}):
        out[f"{site}.css"] = alias_css(site)
    return out


def kit_css_problems() -> list[str]:
    """Compare the values in house-kit/tokens.css with tokens.json."""
    text = re.sub(r"/\*.*?\*/", "", (KIT / "tokens.css").read_text(encoding="utf-8"), flags=re.S)

    def decls(chunk: str) -> dict:
        found = {}
        for m in re.finditer(r"(--[\w-]+)\s*:\s*((?:[^;{}]|\([^)]*\))+?)\s*;", chunk + ";"):
            found[m.group(1)] = re.sub(r"\s+", " ", m.group(2).strip())
        return found

    root = decls(re.search(r":root\{(.*?)\n\}", text, re.S).group(1))
    dark = decls(re.search(r":root\[data-theme=dark\]\{(.*?)\}", text, re.S).group(1))
    norm = lambda d: {k: re.sub(r"\s+", " ", v) for k, v in d.items()}
    problems = []
    for label, got, want in (("light", root, norm(SRC["light"])), ("dark", dark, norm(SRC["dark"]))):
        for k in sorted(set(got) | set(want)):
            if k == "color-scheme":
                continue
            if got.get(k) != want.get(k):
                problems.append(f"{label} {k}: tokens.css has {got.get(k)!r}, tokens.json has {want.get(k)!r}")
    return problems


def main(check: bool) -> int:
    stale = []
    for name, text in outputs().items():
        path = HERE / name
        if not path.exists() or path.read_text(encoding="utf-8") != text:
            stale.append(name)
            if not check:
                path.write_text(text, encoding="utf-8")
    problems = kit_css_problems()
    if check and (stale or problems):
        if stale:
            print("stale: " + ", ".join(stale) + " (run house-kit/tokens/generate.py)")
        for p in problems:
            print("drift: " + p)
        return 1
    if problems:
        for p in problems:
            print("drift: " + p)
        return 1
    print(("current: " if check else "wrote: ") + ", ".join(outputs()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main("--check" in sys.argv))
