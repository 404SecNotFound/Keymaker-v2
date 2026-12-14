# Graphite — the Keymaker workspace design system

Approved 7 September 2026. Linear-inspired component styling and the approved
Keymaker layout. Neutral black and graphite replace the earlier brown/taupe
Nightpaper palette at the user's request. See [BAR.md](BAR.md) for the reference.

**Signal Blue, approved 5 October 2026.** The grayscale shell read as "a black
and white movie". Colour now does three jobs: one filled blue action, a blue
signal for where you are, and a blue glow on the container preview. Grounded in
the Refero styles for 1Password (one blue for action and the active state only)
and Warp (one glow, on the product object). The rules below are updated to match.

## Surfaces

| Token | Value | Use |
| --- | --- | --- |
| Canvas | #090A0C | Page and navigation |
| Card | #111316 | Content, protection, and inspector panels |
| Inset | #191C20 | Fields and segmented tracks |
| Raised | #23272E | Hovered inset controls |
| Line | #2A2E35 | Section dividers and quiet panel edges |
| Line strong | #454B55 | Active borders |
| Field edge | #5C626C | Text field and text area boundaries (3.03:1 on card, WCAG 1.4.11) |
| Selection | #111A29 | Active navigation and selected options only |
| Selection line | #4C8DFF | Selected option borders, never body text |

No brown undertones, glass, background gradients or drop shadows. Surfaces
separate sections through neutral lightness and crisp 1px edges. The single
exception is the container preview's blue glow (`0 0 32px 4px` at 18% of
#217EFF): it marks the object being made, and nothing else may glow.

## Typography and contrast

Spline Sans Variable, pinned to @fontsource-variable/spline-sans 5.3.0
(OFL-1.1), for interface text and headings. JetBrains Mono, likewise
self-hosted, for bytes, codes, shares and cryptographic settings. Never use a
remote font. Both Latin subsets are precached; the Spline Sans licence ships
at /licenses/spline-sans-OFL.txt. Body copy uses natural tracking (0).

| Text | Value | Canvas | Card | Inset | Raised |
| --- | --- | --- | --- | --- | --- |
| ink | #F0F2F5 | 17.66:1 | 16.59:1 | 15.24:1 | 13.36:1 |
| body | #B1B7C1 | 9.82:1 | 9.23:1 | 8.48:1 | 7.43:1 |
| muted | #949CA9 | 7.16:1 | 6.72:1 | 6.18:1 | 5.42:1 |
| heading | #F7F9FC | 18.78:1 | 17.64:1 | 16.21:1 | 14.21:1 |

Titles 28–32px/400, section headings 15px/500, body 13–14px/400,
captions/data at least 12px. No opacity modifiers on body or caption text.
Contrast must remain at least 4.5:1 for ordinary text; accessibility floors
override the visual reference.

## Geometry and controls

- Panels: 12px radius, 22–24px padding, 16px padding on phones.
- Inputs 8px radius; compact navigation 6px. Buttons in the Encrypt and
  Decrypt form, the segmented track and the intent doors are pills. Option
  cards and the Advanced disclosure keep 8px. Switches and dots remain round.
- Primary: Signal Blue #145FE4 fill, #FFFFFF text (5.55:1), #2C6FEA hover
  (4.60:1).
- Outline actions: transparent or inset fill, line border, action-blue text.
- Utility controls (copy, clear, reveal): neutral until focused or hovered.
- Disabled: transparent fill, line border, muted label; not reduced opacity.
- Focus: a visible 2px action-blue ring, offset from the control.
- Motion: restrained 150–200ms color/opacity changes, no scale on press.
  Existing reduced-motion handling remains. Completion may use 400–600ms.

## Accent and status

The container byte map is ink #F0F2F5 for magic and version, line strong
#454B55 for header fields and signal #4C8DFF for slots. The Docs figures keep
the earlier blue #5C7FFF and ember #FF7A47 inside `.km-docs-figure` only.
Do not use diagram colors for form text or fill entire panels with them.

Section numbers and panel headings use ice blue #9EC5FF. The marker-only
version was too subtle in review: 15px panel titles now carry the accent too.
Page titles remain crisp off-white #F7F9FC. Body text and descriptions remain
neutral silver. Ice blue marks structure, not a successful outcome.

Action blue #84B9FF identifies links, task titles, upload prompts and actions
such as Random, Passphrase and recovery verification. Hover is #ACD0FF.
Selected options and the active destination use off-white #F7F9FC text over
#111A29, with #4C8DFF borders. The active navigation item has no border; its
icon turns signal blue. The current workflow step gets a signal-blue ring and
label; done steps are mint. Selection is also expressed by a filled shape, border,
and aria-pressed/aria-selected; it never relies on hue alone. Switch tracks
use signal blue for enabled settings, not mint: configuration is not validation.
Filenames and entered text stay off-white, with signal-blue file icons on an
inset row.

Action blue and signal blue clear 7.40:1 and 4.68:1 respectively on raised
surfaces. Muted text clears 6.30:1 on selection fill; signal borders clear 4.68:1
against raised surfaces. White primary-button text clears 5.55:1 on #145FE4.

Semantic status uses brighter mint #69DBAA, warning #D9A23F and danger #E5624E.
Ice blue and mint clear 8.48:1 and 8.79:1 respectively on the raised surface.
Use status colors only for real outcomes or warnings, with a textual explanation.
For a typed password, mint means only "Minimum policy met"; retain the explicit
disclaimer that this is not a strength rating. Empty inputs carry no success state.
Primary and destructive fills use dark text, not white where contrast fails.

## Layout and navigation

Persistent workspace navigation on desktop; a contained horizontal tab strip
on mobile. Keyboard direction matches the navigation orientation. One controlled
form, not parallel desktop/mobile secret fields. Sections: Content and Protection.
The inspector sits alongside at desktop widths, below on narrower screens.

Workspace, Encrypt, Decrypt, Recovery, Audio, Tools and Docs are distinct views.
No marketing hero, fabricated activity feed, accounts, cloud storage or scorecards.
Keep advanced cryptographic options, cancellation, auto-lock and offline tools.

## Container preview and recovery honesty

The preview is a plan until real bytes exist. Its diagram is a header schematic
derived from real format dimensions. Each cell's byte extent is stated; it is not
random ciphertext or an entropy meter. Parsed metadata is not successful verification.

A downloaded file is only a download request; the user must confirm their saved
copy. Recovery shares configured is not the same as shares issued. Verification
states which method was tested and never renders or downloads plaintext.

## Guided file verification

The file guide pairs one form with an automatic circuit. At phone widths the
form comes first. Short screens use compact labels and show the illustration
before secondary controls. Each live indicator has a text equivalent. Only the
sample replay has selectable chapters. **Container details** holds the byte
inspector and the build integrity check.

The same-origin circuit plate and SVG share a 1536 × 1024 coordinate system.
The writer signals power the traces. The reader reports unlocking and
authentication together. A download gets a lock. An authenticated match with
the current creation digest earns all four indicators and the blue shield.
A fresh session, changed recovery options, mismatched copy or failed attempt
cannot earn it. The receipt reports the method, size and encrypted fingerprint.

The shield rises, draws its check and sends one ring across the board. Light
effects stay within the illustration and completed checks. Pause and reduced
motion show the settled result. No animation delays the receipt, enables a
control or changes verification state.

For a failed check, the circuit returns to idle. The amber alert identifies
the selected file and size. **Try again** retains that selection and opens
the unlock controls. **Choose another file** clears the inputs and becomes
primary when the selected file opens but differs from the original download.
Use the same authentication message for an incorrect passphrase and damaged
ciphertext. The circuit must never suggest which of those checks failed.
The warning settles once, without a flash or a repeating pulse.

## Illustration plates

Three raster plates, one each on Workspace, Docs and Recovery: a cipher field,
a container blueprint, a key in shards. They are framed as panels (12px radius,
line border) beside the copy, never behind text, so no text is ever measured on
an image. They are the one place the spark colours read as atmosphere; the
chrome around them stays neutral. Same-origin WebP, listed in the service
worker's precache so offline shows the plate and not a broken frame. Generated
from palette-locked prompts and re-encoded at 1400 or 2100 px wide, quality 82.

## Icons and screenshots

Lucide only, default stroke 2: 14px inline, 16px controls/navigation, 20px empty
states. Preserve the Keymaker keyhole mark. Rendered icon and palette audits
remain required, including neutral text/ground contrast.

README captures remain 1180 CSS pixels at DPR 2 (2360px intrinsic), produced by
`scripts/capture-screenshots.mjs`. Capture viewport-width bands with padding,
not tight element crops. Presentation previews may also include mobile captures.
