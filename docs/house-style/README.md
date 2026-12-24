# House style for the public pages

The cockpit (`site/index.html`), the benchmark portal (`site/benchmarks.html`) and the forensic
inspector (`site/inspector.html`) use the house kit: warm paper, ink, one rust mark per page, no
green, and dark mode that follows the system setting.

## What is where

- `site/house-kit/`: the kit's core files only (fonts, tokens, components, drawkit), MIT, see its `LICENSE`.
- `site/gpai-house.css`: maps each page's own classes onto the kit's tokens.
- `site/gpai-house.js`: makes the cockpit's Theme button pin light or dark.
- `src/gpai/qualification/house_skin.py`: adds the links and draws each page's figure. The three
  generators call it when they write a page.
- `scripts/apply_house_skin.py`: runs the same step over the pages already in `site/`. A fresh
  qualification run would replace their recorded measurements, so this keeps them as they are.

## Evidence labels

A figure carries one label: Measured, Simulated, Planning estimate, Assumed, Not known, or
Illustrative (a drawing that carries no numbers). The three drawings are labelled Illustrative.

## Directions

Each page had three directions. We picked the one that keeps every page sentence and number as it is.

| Page | A | B | C | Picked |
|---|---|---|---|---|
| Cockpit | Recolour only | Recolour, plus a drawing of the gate between the policy and the motors | Rebuild as a kit board | B: the drawing explains the claim boundary at a glance. C would rewrite markup the tests pin. |
| Benchmark portal | Recolour only | Recolour, plus a drawing of how a track is run and checked offline | Fold the long boundary text and the chart | B: it shows what "offline" means. C would hide text people read today. |
| Inspector | Recolour only | Recolour, plus a drawing of the checks a bundle passes | Put the drop zone in a kit panel | B: the drawing names each check before the reader drops a file. |

## Before and after

`sheet-index.jpg`, `sheet-benchmarks.jpg` and `sheet-inspector.jpg` show each page at 1440 and 390
pixels wide, in light and dark.
