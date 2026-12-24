# The design method

A way of working that keeps pages calm, consistent and honest. It is five steps and a review loop. Do them in order; do not skip step 5 or the loop.

## 1. Three concepts

Before any build, make **three** different concepts for the page: different structure, different lead idea, different
drawing. A concept is a short written brief (what the reader sees first, the one drawing, the one interaction, the phone
view) and, if useful, a rough sketch. Do not start from the first idea; it is rarely the best one.
State, for each, the single thing in focus (the only place rust appears).

## 2. Pick one and iterate twice

Choose one concept and say why. Then iterate **twice**. After each round, write a **critique** before touching anything:
what a first-time reader would miss, what is crowded, what is decoration, what claims more than the evidence shows,
what fails at 390px or in dark. Fix only what the critique names. Two rounds, then stop; more rounds are polish, not design.

## 3. Build with existing patterns only

Build from the kit: tokens, components, drawkit. If a page needs something new, first ask whether an existing component
can carry it. A new pattern is a decision, written down with the reason, and added to the kit for everyone, not made
for one page. Page-only CSS is layout and spacing, with every value a token. No raw colours, no raw font sizes.

## 4. Fast checks while building

Run the quick guards after every meaningful change, not at the end:
`h1_guard`, `token_guard`, `type_guard`, `terms_guard`, `one_accent_guard`, `one_label_guard`, `words_guard`, and
`layout_guard` at 390 and 1440 in light and dark.
Look at screenshots at DPR 2 yourself; a guard cannot see an overlap or a crowded caption.

## 5. Full checks, then one review before launch

Once, before launch: run every guard (`run_all.py`: adds `tap_guard`, `length_guard` and `look_guard`), then a **privacy and claims
review** by someone who did not build the page:

- Does anything name a person, a codename, a customer, an internal product or a tool the project should keep private?
  Run the project's banned-terms guard (see below) and also read the page.
- Does every figure carry exactly one evidence label, and does the label match the evidence?
- Is every gap drawn as a gap, "not run" never shown as zero, "blocked" never shown as failed?
- Could a reader work out something private from a drawing, a count, an ordering or a colour? Drawn objects with
  repeated parts should be one continuous block, so nothing can be counted.
- Does motion, emphasis or colour ever differ by a result? It must not.

## The banned-terms list

Each project keeps its own banned-terms list: names, codes and words it must never publish, and words that over-claim.
Keep it private to the project and outside the folder you publish. A guard (`terms_guard.py`) reads the file and fails the
build on any match. Add to the list whenever the review finds something new. The kit ships only the guard and an example format.

## Budgets

Set a page-length budget up front (screens at 390 x 844) and hold it. When a page goes over, cut or fold.

## The premium bar

"Works" is not the bar. A page is ready when it stands beside the images in `reference/` and looks like the same
family: the same calm, the same finish, the same drawn signature. Hold every page to these hard rules. Each one has a
guard, so a reviewer argues about quality, not about rules.

| Rule | Why | Guard |
|---|---|---|
| One rust mark per page, slide or `[data-hk-scope]` card. Touching rust shapes count as one; a hatch drawn in rust counts | The eye goes to one place | `one_accent_guard` |
| One evidence label per figure, from the approved set, with nothing appended | The reader knows how far to trust it | `one_label_guard` (`--labels FILE`) |
| Sentences of 25 words or fewer | A tired or non-native reader keeps up | `words_guard` |
| Text at least 14px, in both themes | Readable on a phone | `look_guard`, `type_guard` |
| No green, anywhere | State is shape and words, never hue | `token_guard`, `look_guard` |
| No blue links; links are ink with an underline | Links belong to the page, not the browser | `look_guard` |
| Every page has a signature drawing (`svg.dk`) | Drawn, not decorated | `look_guard` |
| "Not run" is hatch, a dashed edge and the words, never 0 | A gap stays a gap | review, and the demo patterns |

**Where rust goes.** If the drawing has a focus part, the drawing carries the page's one mark. The headline's turn of
phrase is then italic ink, not rust. Choose one; never both.

**What the reference boards share.** A dark app bar; a "you are here" strip; a small kicker; a serif headline with an
italic turn; one rich hatched isometric drawing with leader callouts and a FIG plate; a card panel on the right with
ruled rows and pills; a count row of display figures; the not-run cell hatched. All in the first screen at 1440.

## The review loop

Run it after step 5's guards pass, and again after every round of fixes. It ends only when every score is 9 or more.

1. **Three cold readers.** Each reads the page fresh, as someone who has never seen it, and scores it out of 10 with
   the three things that cost most:
   - *A new engineer*: can I tell what this is, what state it is in, and what to do next, in one minute?
   - *A non-native, non-technical reader*: is every sentence plain? Is any word jargon, an abbreviation, or a code?
   - *A sceptical journalist*: does any number, label or drawing claim more than the evidence? Do the counts agree
     with each other and with the table? Is a gap shown as a gap?
   Use real people when you can. If an agent plays a reader, start it cold, with only the page, and say so in the report.
2. **A language check.** Run `words_guard`. Then read every sentence aloud: one idea each, the thing named before what
   it does, no "leverage", no "robust", no promise the page cannot keep.
3. **A visual check.** Take screenshots at 1440 and 390, light and dark, at DPR 2. Put them beside `reference/`. Name
   each difference in finish (spacing, weight, drawing richness, callout placement, dark-mode contrast, hatch visible on
   near-black) and fix it or write down why it is deliberate.
4. **Score and iterate.** Write the scores and findings down. Fix only what the findings name. Re-run the guards. Go
   round again until every reader scores 9 or more and the visual check names nothing left to fix.
