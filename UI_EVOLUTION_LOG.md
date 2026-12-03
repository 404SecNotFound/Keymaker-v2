# UI evolution log

The record of the UI refinement assignment (Round 0, then numbered rounds).
Status words used throughout are **verified**, **implemented but unverified**,
**blocked**, and **not applicable**.

## Round 0, assessment and baseline (1 December 2026)

### What the product is

Keymaker is an offline, in-browser encryptor. It is a workspace tool, not an
analytics dashboard. Its views are Workspace, Encrypt, Decrypt, Recovery,
Audio, Tools and Docs, plus `/verify`. One shell component
(`src/components/encryptor-tool.tsx`) holds navigation, header and footer.
Styling is Tailwind plus one global stylesheet (`src/app/globals.css`).

### Design direction

An owner-approved design system already exists and is binding:
`docs/design/DESIGN-SYSTEM.md` ("Graphite", with Signal Blue since 5 October
2026) and `docs/design/BAR.md`. The brief gives creative control over the
visual direction, but replacing an approved system would break a product
decision the owner made explicitly, twice. The direction for these rounds is
therefore **refine within Graphite**: fix defects, inconsistencies and
behaviour, and do not introduce a new palette, typeface or style. Motion stays
inside the documented register (150 to 200 ms colour and opacity changes, no
press scale, completion 400 to 600 ms, reduced motion respected).

Why this suits the product: the users are protecting secrets. Calm, flat,
legible surfaces and honest states serve that better than visual novelty, and
the design system's honesty rules (preview is a plan, a download is not a
saved copy) are product requirements, not style.

### Critical workflows (must stay working)

1. Encrypt a file, text or seed phrase with a password, key file, shares or passkey.
2. Decrypt a `.keym` file or pasted armor.
3. Recovery: verify a way in without exposing plaintext, check a printout.
4. Paper vault, self-extracting page, recovery kit, inheritance plan.
5. Audio steganography, dice entropy tool, Docs.
6. Guide mode (step by step) and its top-bar switch. Command bar (Ctrl K).
7. Offline service worker, CSP (`connect-src 'none'`), session auto-lock.

### Commands

| Purpose | Command |
| --- | --- |
| Type check | `npm run typecheck` |
| Build | `npm run build` (never with a base path before Playwright) |
| Browser tests | `KEYMAKER_BROWSER_PATH=/opt/pw-browsers/chromium npx playwright test --project=chromium --workers=2 --trace off` |
| Palette gate | `KEYMAKER_BROWSER_PATH=/opt/pw-browsers/chromium npm run test:palette` |
| Icon gate | `KEYMAKER_BROWSER_PATH=/opt/pw-browsers/chromium npm run test:icons` |

### Baseline results (working tree clean at `fe6096b`)

| Check | Result |
| --- | --- |
| `npm ci` | pass |
| `npm run typecheck` | pass |
| `npm run build` | pass |
| `test:palette` | pass, 18,965 painted colours across 15 views |
| `test:icons` | pass, 485 icons across 13 views |
| Chromium browser suite | see "Baseline browser suite" below |
| Horizontal overflow, 7 views at 1440, 768 and 390 px | none (scrollWidth equals viewport width) |
| Console errors on load, same views and widths | none recorded |

Environment limits: only Chromium exists in this container (Firefox and WebKit
are CI's). Without `KEYMAKER_BROWSER_PATH` the palette and icon gates fail with
"Executable doesn't exist", an environment fact, not a regression. Screenshots
were taken at device scale 1 with reduced motion, so they say nothing about
animation quality.

### Baseline browser suite

Chromium, `--workers=2`, on the untouched build: **373 passed, 1 failed, 5
skipped**. The failure is `uat-polish.spec.ts` U18 "Space activates it", and it
fails on every run (3 of 3 alone). Diagnosed in Round 7: a test race, not a
product defect.

### Backlog (ordered by priority, from baseline screenshots and probes)

| # | P | Observation | Evidence |
| --- | --- | --- | --- |
| B1 | P2 | A mouse click on a navigation view leaves the 2px keyboard ring on it. The spec says the active item has no border. | Probe: after a real mouse click, `document.activeElement.matches(":focus-visible")` is true. Radix calls `focus()` inside its mousedown handler. |
| B2 | P2 | The footer is capped at `max-w-5xl` and centred while the shell is full width. At 768 px its items wrap mid-phrase ("GPL-" / "3)", "Recovery" / "kit"). | `base-768-encrypt.png` |
| B3 | P2 | Illustration plates and the Workspace task list stop short of the content edge at 1440 px, leaving ragged right edges against full-width panels. | `base-1440-workspace.png`, `base-1440-recovery.png` |
| B4 | P3 | The mobile view strip clips its last visible item ("Re…") with no cue that it scrolls. | `base-390-encrypt.png` |

### First objective

Round 1, B1.

---

## Rounds

Validation common to Rounds 1 to 7: `npm run typecheck` pass, `npm run build`
pass, `tests/browser/ui-refinement.spec.ts` (new, one test per round) and
`uat-polish.spec.ts` pass on the fixed build. **Negative control:** with every
source change reversed (and Space removed from the dropzone handler), rebuilt,
all 7 round tests and U18 fail. Screenshots at 1440, 768 and 390 px after the
changes show no horizontal overflow and no console errors.

### Round 1, verified. P2. Pointer-pressed tabs drew the keyboard ring (B1)

- Problem: Radix focuses a tab from script in its mousedown handler, and
  Chromium then matches `:focus-visible`, so every click on a view left a 2px
  ring. DESIGN-SYSTEM.md says the active item has no border.
- Change: `encryptor-tool.tsx` records input modality on `<html data-input>`
  (pointerdown sets pointer, keydown sets keyboard; listeners removed on
  unmount). `globals.css` drops the outline only for `[role="tab"]` under
  `data-input="pointer"`. Every other control keeps its ring.
- Check: a real mouse click leaves outline `none`; ArrowDown then moves to
  Recovery with `:focus-visible` and a solid outline.

### Round 2, verified. P2. Footer wrapped mid-phrase (B2)

- Change: footer rows use `flex-wrap`, items `whitespace-nowrap`, "(GPL-3)."
  kept whole.
- Check: at 1440, 768, 390 and 320 px every footer item measures one line and
  the page has no horizontal overflow.

### Round 3, verified. P2. Ragged right edges (B3)

- Cause: `.km-art-wide` combined `aspect-ratio` with `max-height: 220px`. A
  grid item with an aspect ratio does not stretch, so it shrank to 770 px.
- Change: `width: 100%` on the plate (object-fit crops); the Workspace hero and
  task list share a 1120 px measure.
- Check: at 1920, 1440 and 1024 px the edges agree within 1 px. Also affects
  the Docs banner (same class); not separately inspected.

### Round 4, verified. P3. Selected view hidden off the phone strip (B4, refined)

- Problem: views opened from the command bar or a door could be selected while
  scrolled out of the horizontal strip.
- Change: on view change in compact navigation, scroll the strip horizontally
  to the active item (instant under reduced motion, smooth otherwise). The page
  does not scroll.
- Check: at 390 px, opening Docs from Ctrl K leaves the Docs tab fully inside
  the strip and `scrollY` under 5.
- Not done: an edge fade cue on the strip. Deferred, low value now.

### Round 5, verified. P1 (accessibility). Dice target selection not exposed

- Problem: the 128-bit / 256-bit buttons showed selection only visually (no
  `aria-pressed`) and used their own neutral style instead of the shared
  selected fill and border. The panel title was not ice blue like other panels.
- Change: `km-choice-track` / `km-input-choice km-choice` with `aria-pressed`
  and a labelled group; title `text-structural`.
- Check: toggling flips `aria-pressed`; selected fill computes to `#111A29`;
  title computes to `#9EC5FF`. `dice.spec.ts` still passes.

### Round 6, verified. P3. Broad `transition: all`

- Change: `transition-all` replaced by `transition-colors` (or `width,
  background-color` for the entropy bar) on six controls. TabsContent had a
  200 ms duration with the initial `transition-property: all`; now
  `transition-none` (its entrance animation is unaffected). Toast left as is:
  its swipe uses transforms.
- Check: a scan of every rendered element on all seven views finds no
  `transition-property: all` with a non-zero duration.

### Round 7, verified. P1 (safeguard). Baseline failure U18 diagnosed

- Investigation: the test pressed Space on the dropzone right after `goto`,
  which waits for `load`, not hydration. With only `load`, Space opened nothing;
  after `networkidle` it did. A probe showed Space keydown can open a file
  picker in this Chromium, so the handler was correct. An initial guess (keydown
  lacks user activation) was tested, found wrong, and its code change reverted.
- Change: the test retries focus and press until the picker opens (the pattern
  `inheritance.spec.ts` and `hidden-tab-lock.spec.ts` already use).
- Check: passes on the fixed build; fails when the handler ignores Space.

### Round 8, verified. P2. Regression from Round 5: dice target pills wrapped on phones

- Problem: at 390 px the Target choice had about 140 px, so the shared pill
  labels broke onto two lines ("128-bit / floor") and the pills became ovals.
  Seen in the Round 6 screenshots, caused by Round 5.
- Change: the Dice sides and Target fields stack below `sm`; labels nowrap.
- Check: at 1440, 768, 390, 360 and 320 px both labels measure one line and
  there is no overflow. Screenshot at 360 px confirms.

### Round 9, verified. P1 (accessibility). Audio toggles did not expose selection

- Problem: Pack/Unpack and Text/File in the Audio view had no
  `aria-pressed` and used a neutral selected style (same defect as Round 5).
  The panel title was white and semibold, not the 15px/500 ice-blue title.
- Change: shared `km-choice` control with `aria-pressed` and labelled groups
  ("Direction", "Secret to pack"); title `text-structural font-medium`. The
  Encrypt form's share-preset track also got the pill track class it lacked.
- Check: `aria-pressed` follows the selection both ways; selected fill
  `#111A29`; title `#9EC5FF`. `audio-stego` and `audio-secret-state` suites
  pass.

### Round 10, verified. Regression checkpoint

- Full Chromium suite: **382 passed, 0 failed, 5 skipped**.
- `test:palette` and `test:icons` pass.
- Overflow and console sweep, 7 views at 1920, 1440, 1280, 1024, 768, 430,
  390 and 360 px (56 states): no horizontal overflow, no page errors.
- New probe across 12 widths for controls whose content runs past them found
  two defects, taken as Rounds 11 and 12.

### Round 11, verified. P2. Dropzone hint truncated on phones

- Problem: the dropzone hint was `truncate`, so on Decrypt at 390 px and
  below it ended "...scan..." and the "100 MB max" limit was hidden (83 px cut
  at 320).
- Change: only a selected file name truncates; the hint wraps (balanced).
- Check: Encrypt and Decrypt at 1440, 390, 360 and 320 px contain "100 MB
  max", are not clipped and are not ellipsised.

### Round 12, verified. P2. "Passphrase" ran past its button at 1024 px

- Cause: the four password actions went to one row at the `sm` viewport
  breakpoint, but the editor column beside the inspector is about 416 px at a
  1024 px window, less than the row needs.
- Change: a container query. The row is one line only when the row itself has
  32rem (`@container` / `@lg:flex`); otherwise two by two.
- Check: across 11 widths from 1920 to 360 px no action label overflows its
  button by more than 1 px. `passphrase.spec.ts` passes.

### Round 13, verified. P1 (accessibility). Closing a dialog lost focus

- Problem: Radix returns focus to a dialog's `Trigger`, and every dialog here
  opens from state with no trigger, so closing sent focus to `<body>`
  (recovery kit, command bar, others), keyboard or not. WCAG 2.4.3.
- Change: `ui/dialog.tsx` remembers the last element focused outside any
  dialog (one capture-phase `focusin` listener) and restores it on close,
  unless it is gone or another dialog is open. Callers can still prevent it.
  Applied to the shared `DialogContent` and the command bar.
- Check: Escape from the recovery kit returns to the footer button; Escape
  from the command bar returns to Search commands; a command that opens the
  recovery kit leaves focus inside the new dialog.

### Round 14, verified. P2. Dialogs could not scroll on short screens

- Problem: the shared dialog was fixed and centred with no height cap. At
  320 x 568 the recovery kit dialog started 105 px above the viewport and its
  top, title and close button were unreachable. Only the shares dialog had
  its own cap.
- Change: `max-h-[90dvh] overflow-y-auto` moved into the shared dialog.
- Check: at 320 x 568 the dialog lies inside the viewport and its last link
  scrolls into view.

Negative controls, Rounds 8 to 14: each round's source change reversed and
rebuilt; every one of those tests fails, and all pass again once restored.

Full Chromium regression after Rounds 11 to 14: **386 passed, 0 failed, 5
skipped**.

### Round 15, verified (investigation). Rapid and interrupted dialog use

- Question: do fast repeated open and close leave stale overlays, blocked
  pointer input or lost focus? Checked with normal and reduced motion.
- Evidence: nine Ctrl+K presses end with the command bar open (odd count),
  one Escape closes it and returns focus to Search commands. Eight
  open-Escape cycles of the recovery kit with no waits leave no dialog, no
  full-screen fixed layer, `body` pointer-events `auto`, focus on the footer
  button, and the navigation still takes a click. No defect found.
- Change: a guard test for the same sequence. Its focus assertions bite when
  Round 13 is reverted; the overlay assertions have not been shown to bite,
  because no overlay defect exists to revert to.

### Round 16, verified. P2. Reduced motion kept animation delays

- Problem: the reduced-motion rule flattened durations but not delays. The
  seal sweep sets per-segment `animation-delay` inline with fill-mode both,
  so each segment stayed hidden at `scaleX(0)` for up to 500 ms and then
  appeared, a staggered entrance the preference should remove. The CSS
  comment claimed the reveal "lands on its final state at once".
- Change: `animation-delay: 0s` and `transition-delay: 0s` in the global
  reduced-motion block.
- Check: under emulated reduced motion an element with the sweep's inline
  timing computes zero delays and near-zero durations.
  `container-inspector` and `sealed-status` suites pass.

### Test hardening

- The new spec's `beforeEach` waits for hydration (React's `__reactProps$`
  stamp on a footer control, then two frames). Rounds 1 and 14 each failed
  once in a parallel run because an interaction landed before handlers
  existed, the same race as U18. After the change: 65 of 65 at 4 workers with
  5 repeats.
- The Round 16 test first used a Playwright option this version does not
  type, which failed the build's type check; replaced with `emulateMedia`.

### Round 17, verified. P3. Receipt split file names mid-word

- Problem: the "Sealed." receipt's Written row used `break-all`, so long
  names broke anywhere ("quarterly-repor" / "t-final") and the arrow between
  input and output was buried mid-line. Seen at 1440 and 390 px with a long
  file name.
- Change: input and output on their own lines, `overflow-wrap: anywhere`
  (breaks at hyphens and dots first). Text content still reads "from → to",
  so `receipt.spec.ts` is unaffected.
- Check: at 390 px the output line starts below the input, and every visual
  break in either name falls after `-`, `.` or `_`.

### Round 18, verified. P2. "Rolls needed" read as a fraction and could truncate

- Problem: the Tools summary showed "50 /128 · 100 /256", which reads as
  "50 of 128", and the value was `truncate` inside a phone's two-column
  grid, so the second figure could be cut off.
- Change: one line per target, named: "50 for 128-bit", "100 for 256-bit";
  no truncation.
- Check: exact text at 1440, 390 and 320 px; neither line clipped or
  ellipsised. Screenshot at 390 px confirms. `dice.spec.ts` passes.

Negative controls: both tests fail with their change reverted.

### Round 19, verified. P1 (accessibility). Shares dialog close lost focus

- Investigation: keyboard path through the shares dialog at 390 x 700. Tab
  cycles inside the dialog (Copy all, Print paper vault, Rehearse now, I have
  saved these shares, Close, the carry switch), so containment holds. The
  switch is named by its `<label for>`; an empty name in the probe was the
  probe's own reading, not a defect.
- Problem found: after "I have saved these shares", focus fell to `<body>`.
  Round 13 restores the opener, but the opener (Encrypt Text) is disabled
  once the backup is sealed, and focusing a disabled button silently fails.
- Change: focus return skips disabled or `aria-disabled` targets and accepts
  a fallback. The shares dialog's fallback is the "Sealed." receipt
  (`tabIndex={-1}`), which has just appeared beside the output.
- Check: closing with the keyboard leaves focus on the receipt. The
  `shamir-ui`, `share-lifecycle`, `receipt` and `rehearsal` suites pass.
  Negative control fails with the change reverted.

### Round 20, regression checkpoint

- `test:palette` and `test:icons` pass on the Round 19 build.
- Full Chromium suite: **391 passed, 0 failed, 5 skipped**.

### Round 21, verified. P2. Argon2id sliders were 16 px tall

- Investigation: touch-target probe at 390 x 844 with touch emulation, all
  seven views, every button, link, input, switch and tab (inline links in
  running text exempt). Only the three Argon2id range sliders were under
  24 px (264 x 16).
- Change: sliders `h-6` (24 px), and `h-9` (36 px) under
  `(pointer: coarse)`. The visible track stays centred.
- Check: 24 px with a mouse, 36 px with touch emulation (measured); the
  probe now reports nothing under 24 px. Keyboard focus on a slider shows a
  native ring (`:focus-visible`, outline not `none`), which mattered because
  the app's focus rule excludes `type="range"`.

### Round 22, verified (investigation). Zoom and reflow

- 400% zoom equivalent: all seven views at 320 px have no horizontal overflow
  and no page errors.
- Text-only zoom: with the root font size doubled (what a browser's larger
  default font does), only 18 of 128 text elements grew. 110 used fixed px
  (224 Tailwind `text-[Npx]` classes and 65 `font-size: Npx` rules). Page
  zoom still scales them, so WCAG 1.4.4 is met, but a reader who sets a
  larger default font in the browser got almost nothing.

### Round 23, verified. P2. Text now follows the reader's font size

- Change: every `text-[Npx]` class and every screen `font-size: Npx` rule
  converted to the same value in rem (N/16). Print rules use pt and were not
  touched; the self-extracting page has none. At the default 16 px root the
  rendering is identical: 21 full-page screenshots (7 views at 1440, 768 and
  390 px) compared pixel for pixel showed **0 differences** after the
  conversion alone.
- Follow-ups the doubled text exposed on a 390 px phone (all caused by
  `nowrap`), fixed:
  - the password row's "Use recovery shares / Use a passkey" links: the row
    wraps;
  - Recovery's full-width buttons ("Verify with password", "Choose photos of
    the printout"): may wrap, min height kept;
  - the Audio primary buttons: may wrap, exact 50 px height kept;
  - the footer: the version line may break before "· writes KEYM v3"; the
    nowrap from Round 2 moved from the group to its items. The text and DOM
    shape `version.spec.ts` relies on are unchanged (an intermediate version
    broke that test and was corrected).
- After the follow-ups, versus the px reference: no page changes size and
  the only pixel difference is a 7 x 7 px anti-aliasing shift by the footer's
  Recovery kit icon.
- Check: with the root at 32 px, all 128 text elements double, and Workspace,
  Encrypt, Decrypt, Recovery, Audio and Tools have no horizontal overflow at
  390 px. Negative control (conversion and wraps reverted, Round 21 kept):
  fails with 101 fixed-size elements.
- Not done: Docs at doubled text (very long page, not measured); spacing is
  still px, so larger text sits in the same padding.

Full Chromium regression after Rounds 21 to 23: **393 passed, 0 failed, 5
skipped**. `test:palette` and `test:icons` pass.

### Round 24, verified (investigation). Phone held sideways (844 x 390)

- Evidence: no horizontal overflow on any view; the recovery kit dialog
  spans 20 to 371 of 390 px; the command bar fits and its list scrolls
  (699 px of content in 195). The header, notice and view strip take about
  200 px before the page title, but none of them is fixed, so they scroll
  away. The one fixed layer, the empty toast region (32 px, at the top on a
  portrait phone), has `pointer-events: none`, and the header's buttons take
  their clicks at 390 x 844, 844 x 390 and 1440 x 900. No defect found.
- Change: a guard test for the same checks.

### Round 25, verified. P3. Hover fills stuck after a tap

- Problem: Tailwind v4's `hover:` variant applies only under
  `(hover: hover)`, but eight hand-written `:hover` rules in `globals.css`
  (navigation items, workspace tasks, choice pills, action links, Docs
  contents) applied everywhere, so on a touch screen a tapped item kept its
  hover fill.
- Change: each of the eight wrapped in `@media (hover: hover)`.
- Check: with a mouse, hovering a workspace task still changes its fill;
  under touch emulation (`hover: none`) no `.km-` hover rule in the loaded
  stylesheets is active. Negative control fails with all ten rules matched
  (the eight plus their nested forms) once reverted.

### Round 26, verified. P1 (accessibility). Encrypt dropped keyboard focus

- Investigation: double submit is already prevented. Two clicks and two
  Enter presses during one Argon2id encryption produce one download and one
  receipt (`processData` refuses re-entry while `isLoading`).
- Problems found:
  1. Pressing Enter on Encrypt set `disabled` on the focused button, so
     focus fell to `<body>` at that moment and stayed there after sealing.
  2. The button kept saying "Encrypt File" while working; only a spinner
     showed the state, and nothing was announced until the receipt.
- Change: while working the button is `aria-disabled` (still focusable,
  `cursor: progress`) and reads "Encrypting…", "Decrypting…" or
  "Verifying…", tied to `isLoading`. When the seal finishes and Encrypt
  becomes disabled because its input was cleared, focus moves to the
  receipt, but only if it was on the button or already lost.
- Check: during the operation focus stays on the button, which is
  `aria-disabled="true"` and reads "Encrypting…"; a second Enter makes no
  second download; afterwards focus is on the receipt. `async-guard`,
  `worker`, `receipt`, `shamir-ui`, `sensitive-state`, `crypto`,
  `failure-reporting`, `verify-confinement`, `passphrase` and `seed-mode`
  pass.
- Negative control: the first attempt failed only because the old build
  lacked the new `data-testid`, which proves nothing; it was rerun with the
  test id kept and the behaviour reverted, and then failed on the
  `aria-disabled` assertion.

### Round 27, verified. P2. A failed decrypt left no lasting reason

- Investigation: wrong password on Decrypt (Text). Focus stays on the button
  (Round 26). The reason appeared only in a toast, which disappears after a
  few seconds; nothing remained beside the form, and nothing linked the
  button to the error. (Correction, Round 39: an earlier version of this
  entry said Enter in the password field does not submit. It does; that was
  fixed long ago as U23. My probe pressed the button again while the
  Enter-started operation was still running.)
- Change: the failure is kept in state, tagged with its mode, and rendered
  under the button as `role="alert"` ("Processing Error" and the same
  sentence the toast used); the button's `aria-describedby` points at it. It
  clears at the next attempt and is not shown in the other mode. The toast
  for this failure is removed, so the message is announced once, not twice.
- A regression of my own was caught on screenshot: at 1280 x 900 the message
  rendered below the fold, where a sighted user could miss it (the toast was
  always on screen). It now scrolls into view with the smallest movement,
  instant under reduced motion.
- Check: the alert is visible, in the viewport, linked from the button,
  still visible 7 s later, and absent on Encrypt. `failure-reporting`,
  `owned-buffers`, `async-guard`, `shamir-ui`, `passkey`,
  `verify-confinement`, `paper-vault` and `uat-a11y` pass. Negative control
  fails with the change reverted.

### Round 28, verified. P3. Disclosures without, or with a dangling, aria-controls

- Investigation: the command bar's empty state is sound ("No command
  matches …" in a live region). The Advanced panel collapses by
  `grid-template-rows` but is `inert` when closed, so its controls take no
  focus (fixed earlier as U5). Gaps found: Advanced and "Check a roll log"
  had `aria-expanded` but no `aria-controls`; the sealed-status toggle
  pointed `aria-controls` at a panel id that does not exist while collapsed.
- Change: `aria-controls="advanced-panel"` (panel always rendered);
  `aria-controls` on the roll log and sealed status only while their panel
  is rendered.
- Check: every visible `aria-controls` resolves after opening Advanced, after
  opening and closing the sealed status, and after opening the roll log.
  Negative control fails at the first assertion; the collapsed-sealed check
  has not been shown to bite separately.
- Left: "Show what it will write" is a one-way reveal with a fixed
  `aria-expanded="false"`; it disappears when pressed, so not changed.

### Round 29, verified. P1. Regression from Round 13: "Go to" commands undone

- Investigation began with scroll position across view changes and found a
  worse problem: from Docs (opened by clicking its tab), choosing "Encrypt"
  in the command bar closed the bar and left Docs showing.
- Cause, my own Round 13 change: on close, focus returned to the last
  element focused outside the dialog, here the Docs tab. Radix tabs
  activate on focus, so focusing the old tab selected it again and undid
  the navigation the command had just made.
- Change: when the element to restore is a tab that is no longer selected,
  focus goes to the selected tab of the same list instead.
- Check: Docs to Encrypt via the command bar ends on Encrypt with focus on
  its tab. A sweep of every "Go to" and "Read the docs" command from all
  seven views (30 combinations, each view opened by clicking its tab) lands
  on the target every time. Negative control fails with the change
  reverted. `command-bar` and `docs` suites pass.
- Scroll position: switching views by tab or command lands at the top of
  the new view (measured at 1280 x 800 and 390 x 844).
- Lesson recorded: Round 13's tests used the footer and Search buttons as
  openers, never a tab, so none exercised activation on focus.

### Round 30, verified. Regression checkpoint

- Full Chromium suite: **399 passed, 0 failed, 5 skipped**.
- `typecheck`, `test:palette`, `test:icons`, `test:screenshots`,
  `test:readme` and `test:keymaker` pass.
- Open item: `test:screenshots` checks dimensions only. The README and
  walkthrough images were captured before these rounds and may now show
  older UI (dice summary, Audio toggles). Regenerating them with
  `scripts/capture-screenshots.mjs` is queued for the final rounds.

### Round 31, verified. P1 (accessibility). Two defects axe finds only on a phone

- Investigation: an axe scan (WCAG 2.0, 2.1 and 2.2 A/AA tags) of the
  states these rounds added and of every view, at 390 px. The existing
  `a11y.spec.ts` scans at desktop width, so neither defect below had been
  reported. Both predate these rounds.
- Defects:
  1. **critical, button-name**: below 760 px the Guide switch and Search
     commands hid their text with `display: none` and their icons are
     `aria-hidden`, so both had no accessible name on a phone.
  2. **serious, scrollable-region-focusable**: the Docs tables scroll
     sideways on a phone inside wrappers the keyboard could not reach.
- Change: the labels are visually hidden (the standard clip pattern) instead
  of removed; the table wrappers are `tabIndex=0`, `role="region"`, named
  after their columns, with the design system's focus ring.
- `command-bar.spec.ts` asserted the label span was `toBeHidden()`, which a
  1 px clipped element does not satisfy. Its stated purpose is that the label
  is not drawn on a phone; the assertion now checks the span is at most
  1 px, the `kbd` is hidden, and the button is named "Search commands". It
  failed on the old build too, so it now also guards the missing name.
- Check: no violations at 390 px for the receipt state, the inline failure,
  and Workspace, Encrypt, Recovery, Audio, Tools and Docs. The phone header
  is pixel-identical to before. `docs`, `a11y`, `uat-a11y`, `guided-mode`
  and `command-bar` pass. Negative control: both tests fail with the change
  reverted (the Docs table half is reached only after the header half
  passes, so it has not been shown to bite separately).

### Round 32, verified (investigation). Keyboard walk of every view

- Evidence: a Tab walk from the top of each of the seven views at 390 x 844
  and 1280 x 800 (14 walks; 8 to 28 stops each). At every stop the focused
  element was inside the viewport, not clipped by an overflow ancestor, had
  a non-zero box and drew a ring (outline or box-shadow). No defect found.
- Limit: the ring check accepts any box-shadow, so an element with a
  decorative shadow and no real focus style would pass. Shown to detect
  missing rings: with `*:focus-visible { outline: none; box-shadow: none }`
  injected, every stop is reported.
- Change: a guard test for the Encrypt walk at phone width.

### Round 33, verified (investigation). Main-thread cost

- Method: Long Tasks API (`PerformanceObserver`, type `longtask`) around
  each action, 390 x 844, Chromium, CPU unthrottled and throttled 4x through
  CDP. Wall times include Playwright overhead.
- Typing 24 characters into the password field (policy, inspector and
  workflow re-render on every key): no long task at 1x or 4x.
- View switches: no long task at 1x. At 4x, long tasks of 119 and 150 ms
  (first switch to Decrypt), 198 (Docs), 155 (Encrypt), 121 (Workspace), 68
  (Tools), 56 (Audio), none (Recovery).
- A CPU profile of the Decrypt switch at 4x shows no single hotspot: time is
  spread over React reconciliation in the app bundle, about 15 ms of garbage
  collection, and some `getBoundingClientRect` and DOM writes.
- Decision: no change. Removing it would mean restructuring the shared
  encryptor state (`use-encryptor-state.ts`), including the reset-on-switch
  logic that protects secrets, which is out of proportion to a cost seen
  only under 4x throttling. Backlog P3: memoise the inspector and the
  workflow list against unrelated state, measured against these figures.

### Round 34, verified (investigation). Motion on routine re-renders

- Method: `animationstart` and `transitionrun` listeners at capture phase.
- Typing 21 characters into the password field: no animation; only
  one-shot colour transitions (Copy and Clear becoming enabled, the field's
  focus outline). Five seconds idle with a password typed (the auto-lock
  countdown ticking): nothing. After "Random": one toast entrance, not
  repeated. No entrance animation replays on re-render. No defect found.
- Change: a guard test that typing and idle start no animation (the
  listener is shown to catch a real one by the toast's entrance in the
  probe).

### Round 35, verified. P2 (accessibility). Text field boundaries under 3:1

- Measured against WCAG 1.4.11 (3:1 for the visual boundary of a control,
  and for state indicators), from rendered colours and token values: switch
  off thumb on track 6.18:1, switch on track 5.81:1, white thumb on Signal
  3.2:1, selected choice border 5.34:1, focus ring 9.18:1 on card. The one
  failure: text field and text area edges, `#454B55` on the card `#111316`,
  **2.12:1**.
- Change: only the `--input` token (field edges) moves to `#5C626C`,
  3.03:1 on card and 3.22:1 on canvas; "Line strong" stays `#454B55` for its
  other uses. DESIGN-SYSTEM.md gets a "Field edge" row (its own rule:
  accessibility floors override the visual reference), and the palette
  gate's transcribed list gets the same value.
- Check: the password field's edge computes to at least 3:1 against its
  ground. Palette gate passes (19,037 colours, 15 views). Negative
  controls: with the token reverted the test reports 2.12:1; with the gate
  entry removed the gate names `#5c626c` as not a Graphite value.
- For the owner: this changes an approved token value, by the smallest
  step that clears 3:1.

### Round 36, verified (investigation). A whole journey by keyboard alone

- Encrypt in Text mode (Space on the choice, typing, Enter on Encrypt),
  reach Decrypt through the command bar, paste and type the password, turn
  on Verify only with Space, verify with Enter, turn it off and decrypt with
  Enter. Every step works from the keyboard; the verify does not put the
  plaintext in the output; the decrypt returns the exact text. No defect
  found. Kept as a guard test.

### Round 37, verified. P2. Stop dropped focus and named the wrong operation

- Investigation: Stop during the slowest Argon2id the form allows (t=10,
  256 MiB). The work stops, nothing is downloaded, no receipt appears, the
  file and password stay, and the button returns to "Encrypt File". Two
  defects:
  1. Stop removes itself when pressed, so keyboard focus fell to `<body>`.
  2. The confirmation said "The unlock was cancelled. Your password and
     file are still here." during an encryption, and "file" in Text mode.
- Change: after Stop, focus moves to the main button (usable again). The
  message names the operation ("encryption" on Encrypt, "unlock" on
  Decrypt, as `worker.spec.ts` expects) and the input ("file" or "text").
- Check: by keyboard, Stop leaves focus on the main button, shows "The
  encryption was cancelled. Your password and file are still here.", and
  writes nothing. `worker`, `paste-size` and `async-guard` pass. Negative
  control fails on the wording; the focus half is checked after it and has
  not been shown to bite separately.

### Round 38, verified. P3. Notice styles drifted

- Survey of status classes across `src/components`: the shared pattern is a
  40% status border with a 10% status fill (`border-*/40 bg-*/10`: 17
  warning, 7 destructive, 5 success uses). Two boxes differed: my Round 27
  failure box (50% border, no fill) and the dice roll-log warning (30%
  border, 5% fill). Button hovers (`/15`, `/90`) and invalid-field borders
  (`/60`) are interactive or field states, not notices, and were left.
- Change: both boxes use the shared 40/10 pattern.
- Check: on Tools with the roll log open, every box with a partial-opacity
  status border measures 0.4, and the roll log's fill 0.1. The Round 31 axe
  scan of the decrypt failure state still passes, so text contrast on the
  new fill holds. Negative control reports 0.3 with the change reverted.

### Round 39, verified. P2 (accessibility). Round 35 was incomplete

- While checking Enter-to-submit (it works; see the correction under Round
  27), the password field's markup showed fields overriding the base field
  border. Measured every visible text field on Encrypt and Decrypt (Text
  mode), Audio and Tools: only the two password fields drew the field-edge
  token (3.03:1). Twelve others (secret text areas, the Audio fields, the
  dice fields, the share fields) used the divider colour `#2A2E35` at
  **1.37:1**. Round 35's test measured one field and so missed them.
- Change: the standalone `border-border` class on those 14 field elements
  becomes `border-input` (`focus-visible:border-border-strong` untouched).
- Check: every visible field on the four views is at least 3:1. Palette
  gate, `dice`, `audio-stego`, `shamir-ui` and `a11y` pass. Negative control
  reports the fields at 1.37:1 with the change reverted.

### Round 40, verified. Regression checkpoint

- Full Chromium suite: **407 passed, 0 failed, 5 skipped**.
- `typecheck`, `test:palette`, `test:icons`, `test:screenshots` and
  `test:keymaker` pass.
- Overflow and page-error sweep, seven views at 1920, 1440, 1280, 1024, 768,
  430, 390 and 360 px (56 states): no horizontal overflow, no page errors.

### Round 41, verified. Simplification of code these rounds added

- Reviewed the 622 added lines across 22 files since `fe6096b`.
- Simplified: the footer made every child `nowrap` with a wildcard
  (`[&>*]:whitespace-nowrap`) and then overrode one child back with an
  `!important` utility. Now the three controls that must not break carry
  `whitespace-nowrap` themselves; no wildcard, no override.
- Kept, with reasons: the input-modality listener (Round 1) is the only way
  to tell a Radix pointer focus from keyboard focus; the strip scroll
  (Round 4) is manual because `scrollIntoView` would also scroll the page
  when the strip is off screen; focus return (Rounds 13, 19, 29) is one
  helper with three documented rules.
- Check: rendering is pixel-identical at 1440, 768 and 390 px on three
  views; Round 2, Round 23 and `version.spec.ts` pass.

### Round 42, verified. P3. Password feedback cramped under its actions

- Review of Encrypt at 1440 px with a file and password entered: the filled
  Encrypt button is the only filled control; doors, choices and secondary
  actions are outline or text styles, so nothing competes with it. One
  defect: the password feedback line sat about 2 px under the
  Copy/Clear/Random/Passphrase row, tighter than every other gap in the form.
- Change: `mt-2` on the three feedback variants (generated, policy met,
  below policy).
- Check: gap between the action row and the feedback is at least 6 px. The
  first run of this test went against the previous build (my test had a type
  error that failed the build) and failed there, which serves as the
  negative control. `passphrase` and `workspace-layout` pass.

### Round 43, verified (investigation). Recovery and Decrypt with real content

- Recovery after creating a backup: "Container created · 194 bytes", the
  KDF and cipher, shares "Not included", saved copy "Not saved yet. It is
  on screen: download it or print the paper backup", test "Not tested yet
  in this session". Download is the one filled action. Honest and clear.
- Decrypt after a successful text decrypt: the result is blurred until
  revealed, the format line names KEYM v3 · Argon2id · AES-256-GCM, and the
  password is cleared (U13).
- One apparent defect, two navigation items highlighted, did not
  reproduce: measured states show only Recovery selected. It came from the
  full-page capture resetting a scrolled page under a stationary pointer,
  which then hovered Decrypt. No defect found.

### Round 44, verified. README and walkthrough screenshots regenerated

- `scripts/capture-screenshots.mjs` against the current production build
  (1180 CSS px at DPR 2): all 18 images in `docs/screenshots/` replaced (13
  README, 5 walkthrough). Spot-checked: the dice tool shows the shared
  choice style and "50 for 128-bit"; Audio shows the shared choice style and
  the ice-blue title.
- Check: `test:screenshots` (18 shots, all 2360 px wide) and
  `walkthrough.spec.ts` (every embedded image exists) pass.

### Round 45, verified (investigation). Guide mode, the default for a new visitor

- Gap in my own method: every earlier probe set `keymaker.guided` to off,
  but the guide is on for a new visitor. Walked it at 1440 x 1000 and
  390 x 844 from a fresh context: "Choose what to protect", "Set the
  password" (Next disabled with "Set a password that meets the policy
  first." until the password meets policy), "Check it, then encrypt" (the
  summary, "Opens with", one filled Encrypt button, Back). At every step: no
  horizontal overflow, no page errors, no axe WCAG 2.2 AA violations. No
  defect found.
- Observation for the owner, not changed: the guide counts five screens
  ("Step 3 of 5") while the workflow list beside it has six steps, because
  "Create" is the action rather than a screen.

### Round 46, verified. Final responsive acceptance, and one wrap at 320 px

- Sweep: seven views at 1920, 1440, 1280, 1024, 768, 430, 390, 360 and
  320 px, with the guide on and off (126 states): no horizontal overflow, no
  page errors. Guide-on captures at 1024 and 320 px reviewed by eye.
- Defect found at 320 px: the Encrypt content choice wrapped "Seed phrase"
  onto two lines, turning the pill into an oval (the same defect Round 8
  fixed for the dice tool).
- Change: below 400 px, choice pills use 4 px side padding and do not wrap.
- Check: on Encrypt, Decrypt, Audio and Tools at 390, 360 and 320 px every
  choice label is one line and inside its pill. Negative control reports
  "Encrypt 320px Seed phrase wraps" with the change reverted.

### Round 47, verified (investigation). Final motion acceptance

- Under emulated reduced motion at 390 x 844: opening and closing the
  recovery kit, command-bar navigation to Docs, view switches, and a full
  text encryption to the receipt started no animation or transition longer
  than 1 ms; the phone strip's scroll to Docs was complete within 50 ms
  (instant). No defect found.
- The same probe with normal motion records the 150 ms dialog and panel
  entrances and a strip scroll still moving at 50 ms, so the check can bite.
- Change: a guard test for the sequence.

### Round 48, verified (investigation). Rapid input

- 22 view clicks with no waits (three cycles through all seven, then Tools)
  end on Tools: one visible panel at opacity 1, no finite animation still
  running, no page errors.
- Resizing to 390 x 700, 1440 x 900, 320 x 568 and 844 x 390 with the
  recovery kit open keeps the dialog inside the viewport each time; Escape
  then leaves no dialog, `pointer-events: auto` and focus on the opener. No
  defect found.
- Change: a guard test for the rapid switching.

### Round 49, verified. Broad regression of the non-browser suites

- Pass: `test:crypto`, `test:keymaker`, `test:wordlist`,
  `test:release-notes`, `test:readme`, `test:password-policy`,
  `test:worker-protocol`, `test:seal-verdict`, `test:csp-egress`,
  `test:sw-precache`.
- The four Python suites first failed with `ModuleNotFoundError: argon2`,
  an environment fact: the container had not installed the reference
  implementation's pinned requirements. After `pip install -r
  reference/requirements.txt` and `reference/conformance-requirements.txt`
  (no project file changed): `test:conformance` (KEYM v1 agrees),
  `test:keym2` (802 checks), `test:conformance2` (v2, v3 and v4 agree byte
  for byte) and `test:recovery` (RECOVERY.md and WALKTHROUGH.md work as
  written) pass.

### Round 50, verified. Final acceptance

- `typecheck`, `test:palette`, `test:icons`, `test:screenshots` pass.
- First full Chromium run: 410 passed, 1 failed (`sealed-status.spec.ts`,
  "a waiting update does not make the running build fail its own check",
  failing 5 of 5 alone). Cause: my own environment, not the product. The
  static server I started on port 4323 for the Round 44 screenshot capture
  was still running, and that suite serves its own build on 4323 by
  default. With the leftover server stopped, the suite passes 6 of 6.
- Clean full Chromium run: **411 passed, 0 failed, 5 skipped** (baseline
  373 passed, 1 failed, 5 skipped).
- Non-browser suites: all pass (Round 49).

---

## Final summary

**Completed:** Round 0 and 50 numbered rounds: 33 changed the product or
its tests (1 to 9, 11 to 14, 16 to 19, 21, 23, 25 to 29, 31, 35, 37 to 39,
41, 42, 44, 46); 12 were investigations with evidence (with a new guard
test: 15, 24, 32, 34, 36, 47, 48; log only: 22, 33, 43, 45, 49); 5 were
regression checkpoints or acceptance (10, 20, 30, 40, 50).

**Defects found and fixed, by kind**

- Keyboard and focus: pointer-pressed tabs drew the keyboard ring (1);
  dialogs lost focus on close (13), including after the shares dialog (19)
  and, introduced by my Round 13, a command-bar navigation being undone
  (29); Encrypt dropped focus while busy and after sealing (26); Stop
  dropped focus (37).
- Screen readers: dice and Audio toggles did not expose selection (5, 9);
  top-bar buttons had no name on a phone (31); disclosure `aria-controls`
  (28); a failed decrypt left no lasting, linked reason (27).
- Contrast: text field boundaries at 2.12:1 and 1.37:1, now at least 3:1
  (35, 39; one documented token change, `--input` to `#5C626C`).
- Text size: 110 of 128 text elements ignored the reader's browser font
  size; all now follow it, pixel-identical at the default size (22, 23).
- Layout: footer wrapping (2), ragged plate edges (3), phone strip scroll
  (4), pills wrapping (8, 46, the second time at 320 px), dropzone hint
  truncated (11), Passphrase overflowing at 1024 px (12), dialogs off
  screen on short viewports (14), receipt names split mid-word (17),
  "Rolls needed" reading as a fraction (18), slider touch targets (21),
  spacing under the password actions (42).
- Motion: reduced motion kept animation delays (16); broad `transition:
  all` (6); hover fills stuck after a tap (25).
- Tests: U18 and two of mine raced hydration (7, 16).

**My own mistakes, caught and corrected:** Round 5 caused Round 8; Round 13
caused Round 29; Round 35 was incomplete until Round 39; my Round 27 log
wrongly said Enter does not submit (corrected); a leftover server of mine
caused the Round 50 failure.

**Not verified here:** Firefox and WebKit (not installed; CI runs them);
real screen readers (axe and accessible-name checks only); real phones
(emulation only); animation smoothness by eye beyond durations and replay
counts.

**Open backlog**

- P3: edge cue on the phone view strip (deferred twice; the clipped label
  already signals more). The owner chose not to take it up.

**Closed after the rounds**

- Owner decisions (2026-12-01): keep the `#5C626C` field-edge token
  (Round 35); leave the guide's "Step n of 5" beside the six-step list as it
  is (Round 45).
- P3 memoisation (Round 33 backlog). Method: re-renders counted through
  React's DevTools hook on the production build, 1440 x 900, guide off, a
  fiber with a new props object counted as one re-render. Typing 24
  characters into the password field: inspector 24 and workflow list 24
  before; 0 and 1 after (the one is the password step's sentence changing).
  Five seconds idle: 0 before and after. `ContainerInspector` takes plain
  `memo`, since its props are already memoised. `WorkflowSteps` compares
  the steps field by field, because `workflowSteps` returns a new array on
  every keystroke and plain `memo` would not skip anything. Guard test
  "round 33 backlog" in `ui-refinement.spec.ts`. Negative controls: without
  `memo` the inspector re-rendered 35 times for the 35-character password;
  with plain `memo` on the list it re-rendered 35 times where its markup
  changed 3 times. Both fail the test. Note on scope: Round 33's long
  tasks were on view switches under 4x throttling, which are mounts. `memo`
  does not change mount cost, so those figures are not expected to move.
