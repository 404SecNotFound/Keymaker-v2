# Keymaker roadmap

Derived from two inputs, a four-agent self-review and a competitive feature blueprint, first reconciled against the code at `d48019f` and cut down hard. Later sections carry their own dates and commits, and those are what each was checked against.

The blueprint proposes 25 features. **Nine survive.** The rest are cut or
deferred below, with reasons, because a tool whose entire moat is trust
engineering cannot afford to ship sixteen half-features.

**Selection rule.** A candidate survives only if it does one of three things:

1. fixes something that is wrong in the shipped product,
2. strengthens the trust moat (verifiability, recoverability, honesty), or
3. is a differentiator nobody else has **and** works with zero servers.

"Would be cool" is not one of them.

---

## Corrections to the input documents

Verified against `d48019f`, not assumed.

| Claim | Reality |
|---|---|
| Audit: `scripts/fixtures/keymaker/` "absent from the audited checkout — confirm whether git-ignored or a broken regression gate" | **Present and tracked**, 7 files, not gitignored. The audit's sandbox `npm ci` failed; the gate is intact. |
| Audit Wave 2 #7: "Precache manifest for true offline completeness" | **Already shipped** as KM-26. Coverage went 3/17 → 17/17 chunks, with a browser test that counts what the worker holds. |
| Audit C-I3: "CSP `script-src` keeps `'unsafe-inline'`" | True in source; the build replaces it with per-file sha256 hashes and fails closed. The residual item is moving the inline script to a static file — cosmetic, not a hole. |
| Audit C-I1: unseparated `password‖keyfile` | Already designed out in `FORMAT-V2-DESIGN.md` §4.1. |
| Blueprint #1: passkey PRF as a security upgrade | **Reframed.** See "Honest framing" below — with a mandatory passphrase fallback it is a convenience and phishing-resistance win, not added strength. |

---

## Phase 1 — Fix what is broken

**Nothing else starts until this lands.** These are defects in the product
people are using today, and three of them make a backup tool lie to its user
about *why* their file did not open. In a category where the failure mode is
"I cannot get my money back", a misleading error message is not a papercut.

| Item | Sev | What |
|---|---|---|
| B1 | **High** | No async-operation guard. Switching tab or input type mid-KDF lets the stale operation fire "Success!" on the wrong tab and — via the unconditional `setPassword('')` in its `finally` — **wipe a password the user has since typed**. Fix: op-sequence ref, bail out of every post-`await` `setState`/toast when stale. |
| B8 | Low | `processData` has no `isLoading` early-return; reentrancy is guarded only in render. Same root cause as B1, fix together. |
| B3, B4 | Med | `knownSafeMessages` is an **exact-match** list, so "Encrypted data is too large…" and "KDF parameter out of range: …" (interpolated, can never match) both surface as *"the password may be incorrect"*. Tampered and oversized files are misreported as wrong-password. Fix: typed error codes, not string matching. |
| B5 | Med | Legacy IBTZ path skips NFC normalization — only `keymaker-crypto.ts` normalizes. A legacy file encrypted with an NFC password rejects the canonically-equivalent NFD string. Fix: retry NFC/NFD variants on legacy auth failure. |
| B6 | Low | `parseKeym` reads Argon2 params via `DataView` at offset 7+ after only a `length < 8` check; `minLen` is validated at line 607, too late. 8–13-byte inputs throw `RangeError`, re-wrapped as wrong-password. |
| B2 | Med | "Imported from IttyBitz" re-encryption nudge is dead code — `TOAST_LIMIT = 1` means the unconditional "Success!" replaces it instantly. |
| B7 | Low-Med | Dice tool silently coerces invalid `sides` to 6, so a cleared field showing "256 bits" describes a d6 nobody rolled. Inflated entropy is the exact failure class the tool's own comments warn about. |
| B9 | Low | `uint8ArrayToBase64` string-concatenates ~3,200 chunks at 100 MB. `chunks.join("")`. |
| W-L1 | Low | `base-uri 'self'` → `'none'`. The app has no `<base>`. |
| C-L3 | Low | KEYM inputs under 5 bytes fall through to the legacy v0 path and burn 1M PBKDF2 iterations before failing. Special-case prefixes of `KEYM`. |

**Tests, same phase** — these bugs shipped because the gaps existed:
`bip39.ts` has zero tests, NFC round-trip is untested (would have caught B5),
dice math untested (B7), UI logic untested (B1–B3).

**Gate:** every item above has a test that fails without the fix.

---

## Phase 2 — Unfreeze and prove

Everything here is **independent of the wire format**, so it can proceed in
parallel with Phase 3's design work and ship without a migration.

### 2.1 Crypto in a Web Worker — **shipped**

Argon2id freezes the tab for 1–3 s today. A Worker buys four things at once:
a responsive UI, real cancel/progress, transferable `ArrayBuffer`s that kill
the double copies, and — the part that matters most — **a separate heap** for
key material, away from React state and DOM strings. `worker-src 'self'` is
already in the CSP. This also unblocks 2.2 and 2.5. *Corrected 27 September
2026.* The derived keys stay in the worker, but the password is typed into the
page and a decrypted result is returned to it, including on a verify-only run
(9.2), so those two cross the boundary. *Updated 28 September 2026.* Verify-only
and the rehearsal no longer return it (9.2). An ordinary decrypt still does,
because showing the result is what it is for.

### 2.2 Signed build provenance — **shipped**

The README concedes that "whoever serves the bundle is the trust anchor". Emit
`SHA256SUMS` of `out/`, sign with **Sigstore keyless** (the deploy job already
has OIDC), publish as a release asset, document `cosign verify-blob`. This
converts the project's central honesty admission into something a user can
check. For a zero-server tool this is the highest-value trust item that exists.

### 2.3 Verify-only mode — **shipped**

"Prove this backup still opens with this password" — decrypt, authenticate,
discard the plaintext, never render it. Tiny to build, and it makes backup
hygiene a first-class flow. Nobody ships this.

Worth stating precisely, because the honest version is narrower than the pitch.
Checking an AES-GCM or ChaCha20-Poly1305 tag does not in principle need the
plaintext: both tags are computed over the ciphertext. What the app has is the
APIs it calls, and those only verify by decrypting. WebCrypto's AES-GCM and
`@noble/ciphers`' ChaCha20-Poly1305 both return the plaintext or throw, and a
hand-written tag-only check is exactly the kind of custom primitive this project
does not write. So the plaintext is produced. It was described here as staying
in the worker heap for one call; it does not. The worker returns it to the page,
which zeroes it at once (9.2). *Updated 28 September 2026.* It now stays there.
The worker's `verify` answers with the byte count and what the reader
established, and with no worker the check runs in the page and the result says
so (9.2). What verify-only removes is the part under the
user's control: it never reaches the DOM, a Blob, the clipboard, or a file. The
result reports the byte count as well as a tick, because "it opens" alone does
not catch the right password on the wrong backup.

### 2.4 In-app recovery kit — **shipped**

Footer link → the bundled `RECOVERY.md` and `keym.py`. Near-zero cost, and it
means the recovery path travels with the container instead of living in a repo
the user may never find.

Both are copied into the export at build time (`scripts/build-recovery-kit.mjs`,
fail-closed on a missing or truncated source) and precached via the service
worker's `APP_SHELL`. The precaching is the point: the moment someone needs
these is the moment the website is unreachable, so a recovery document that
requires the site to be up is not a recovery document.

### 2.5 KDF auto-calibration — **shipped**

Benchmark ~300 ms in the Worker, pick the strongest Argon2id parameters that
fit a chosen unlock-time budget. KeePass does this; no browser tool does.

Three things were less obvious than "time it and scale":

**A one-point model always under-provisions.** The first Argon2id call in a
worker pays for instantiating the wasm module, and there is a fixed per-call
cost besides. A single measurement cannot separate that from the per-byte cost,
so it attributes the overhead to memory and concludes the device is roughly
three times slower than it is. Two points at different memory sizes separate
the intercept from the slope; a discarded warm-up keeps wasm instantiation out
of both.

**The ceiling is a portability decision, not a cryptographic one.** §6 permits
256 MiB and calibration stops at 128, because *the device you encrypt on is not
the device you recover on*. A container calibrated to a desktop can be painful
to open on the phone someone reaches for in ten years.

**"8 MiB" means two different things.** It is a different answer when it is the
floor a slow device could not beat than when it is what the budget bought, so
the result carries which constraint bound it and the UI says so rather than
printing a number. A device that cannot reach the target is told it will be
slower, not shown the target it missed.

The solver is pure and takes measurements as data, which is what lets it be
tested against devices that do not exist — one fast enough to exhaust the
ceiling, one too slow to reach the floor, one whose samples are incoherent.
Every result is pushed through `validateKdfParams` rather than compared against
a second copy of §6's numbers.

### 2.6 Session auto-lock and clipboard hardening — **shipped**

Inactivity timer clearing password/plaintext state, a "Wipe now" button, and an
unconditional clipboard overwrite with a visible countdown (drop the failing
`readText` comparison). Small, and they close the gap between what the threat
model claims and what the UI actually does.

The `readText` comparison was worse than useless: it needs permission and
document focus, Firefox does not offer it to page script at all, and it sat
inside a bare `catch {}` — so the read threw, the overwrite never ran, and the
toast said the clipboard would be cleared while the seed phrase stayed in it.
The overwrite is now unconditional, which has a real cost — anything copied in
the meantime is cleared too — so the countdown is on screen with a **Clear now**
control rather than the behaviour being a surprise.

Auto-lock fires after five minutes idle and spends the last 30 seconds visibly
counting down with **Keep open**, because someone transcribing a 24-word phrase
onto paper is doing exactly the thing a silent wipe would ruin. A wipe is
deliberately not a reset: cipher, KDF and input-type choices survive it.

### 2.7 Accessibility — **shipped**

Non-colour cue for BIP-39 validity (it is colour-only today, invisible to
colour-blind users), aria states, `axe-core` in CI.

**Gate:** Worker landed with cancel working; `cosign verify-blob` documented
and demonstrated against a real release. **Both met** — the signing job ran
against a real OIDC token on the first deploy after 2.2 merged, and verifies its
own signature before publishing it.

**Remaining in this phase:** nothing. 2.5 was the last item.

### What 2.7 actually found

Two defects, and the more serious one is the one no tool reports.

**axe found three unnamed buttons.** The ⓘ controls explaining the key file,
the password policy and filename privacy were icon-only `<button>`s with no
accessible name, so a screen reader announced three anonymous "button"s among
the security settings. They also carried `focus:outline-hidden` with nothing
put back, so a keyboard user lost their place entirely (WCAG 2.4.7) — a defect
invisible to anyone driving the page with a mouse, which is why it survived.
All three are now one `InfoTip` component with a name and a 2px accent ring.

**axe did not find the colour-only recovery-phrase check, and could not.** The
encrypt-side BIP-39 validator spoke in border tint alone: green for a valid
phrase, red for one with a word the list does not contain. That red border is
the last warning before a mistyped phrase is sealed into a backup nobody may
open for a decade, and roughly one man in twelve cannot tell it from the green
one. Every screen reader got nothing. **axe reports zero violations for a red
border** — measured, by reverting the fix and watching all six scans stay
green.

It was colour-only deliberately: the original note reasoned that a text badge
would tell a shoulder-surfer the blurred field holds a seed phrase. That
concern is real but does not bite, because the indicator only appears for
phrase-shaped input — an icon leaks precisely what the coloured border already
leaked. The wording is kept generic for the same reason: "a word isn't
recognised" is a spellcheck result, not an announcement about a wallet.

---

## Phase 3 — KEYM v2

The design already exists in [FORMAT-V2-DESIGN.md](FORMAT-V2-DESIGN.md). Two
changes to it, both from the blueprint:

- **Add a multi-slot envelope key.** One random master key per container,
  wrapped independently by passphrase / keyfile / passkey-PRF / Shamir-share
  slots. This is the architectural unlock for three separate Phase 4 features,
  and adding it later would mean a *second* format migration. It also gives
  cheap re-passwording without re-encrypting the payload.
- Keep everything else as specified: chunked STREAM AEAD, domain-separated
  length-prefixed key material, bounds normative from the start, `keym2:` armor.

**Process is non-negotiable and is the reason v1 is trustworthy:**

1. Write `reference/keym2.py` **from the document alone**, before any
   TypeScript. That is what produced KM-14 — the only finding in this project's
   history that came from testing the specification rather than the code.
2. FORMAT.md, the reference, and the fixture corpus update in the same PR.
3. v1 decrypt stays frozen forever; the v1 fixture corpus stays append-only.

**Gate:** Python and TypeScript agree bit-for-bit on every KDF × cipher combo;
the whole v1 corpus still decrypts; truncation, reordering, duplication and
cross-container splicing all fail authentication.

---

## Phase 4 — What v2 unlocks

Only after Phase 3 ships. Ordered by value.

| # | Feature | Why it survives |
|---|---|---|
| 1 | **Shamir k-of-n key splitting** — **shipped**, §4.1 below | Slots made this as clean as predicted: a share set is a slot and the slot record did not change shape. ~150 lines of GF(256), as estimated. |
| 2 | **Paper vault print kit** — **shipped**, §4.2 below | Ciphertext as QR grid, condensed recovery procedure, Shamir share slots, password *hint* field. Safe-deposit-box ready. Composes directly with 4.1, and there is now a concrete debt to pay: the share modal's Print button is `window.print()` against a screen layout, which is the weakest part of what 4.1 shipped. A share set printed from a dark-themed dialog is not a paper backup. |
| 3 | **Self-extracting HTML decryptor** — **shipped**, §4.3 below | One `.html` = ciphertext + a minimal WebCrypto-only decryptor. The "openable by a non-technical heir in 2040" story, with `keym2.py` as the second line. PBKDF2/AES-GCM only — no WASM — and §7.2 now says so normatively rather than as advice. |
| 4 | **Passkey / WebAuthn PRF slot**, **shipped** (§4.4 below) | Phishing-proof daily unlock. Read the honest framing below before selling it as strength. |
| 5 | **Inheritance wizard**, **shipped** (§4.5 below) | Pure composition of 1–3 plus the existing recovery doc. Cheap once they exist; incoherent before. |

**Gate for each:** fixture-corpus entries and Python-reference parity, per the
append-only rule. No exceptions — that rule is the moat.

### 4.1 Shamir — what shipped, and what has not

**Shipped, in that order:** `FORMAT-V2-DESIGN` §4.6 written first, the Python
reference derived from it, then the TypeScript, then byte equality on the
container *and* all five share strings. Three fixtures added, one per cipher,
each carrying its shares; the twelve existing entries untouched. Reference
self-test 109 → 189 checks, v2 conformance 61 → 74.

**The UI shipped separately, and item 1 is now complete.** Enrolment is a write
option beside the cipher and KDF, because a slot has to be added while a secret
that opens the container is in hand and that moment is the encrypt itself. On
the other side, "Use recovery shares" replaces the password field outright — an
heir has no password, so the way in has to be reachable without one.

Three things that shaped it:

- **One worker op, not two.** Enrolling needs a secret that already opens the
  container. Splitting it would mean either holding the password in the page
  past the encrypt that should have cleared it (U13), or asking for it twice.
- **The shares exist once.** §4.6 discards the share secret when the slot is
  wrapped, so nothing can reissue them. They go straight to a modal that says
  so, rather than being left somewhere to be noticed.
- **A share pasted into the container field is named as a share.** That is §7's
  wrong-box paste with a second encoding to be wrong about for the first time,
  aimed at the person least equipped to work it out.

**Two things the exercise turned up**, both recorded in the design document:

- **F8**, the first finding in this project that is not about the format.
  Re-passwording writes a *passphrase* slot, so aiming it at a share-set slot
  converts one and turns `n` printed papers into scrap, silently. `rewrap_slot`
  now refuses without an explicit flag.
- The conformance test had to compare **shares**, not only containers.
  Transposing the coefficient layout in one implementation leaves the container
  byte-identical and changes only the printed strings — so a container-only
  comparison would have passed while the two sides issued mutually-unusable
  share sets.

**Before the UI lands, re-read *Honest framing to preserve*.** Any `k` shares
open the container without the password, which makes each share as sensitive as
the password itself. That belongs on the screen and on the paper, not only here.

### 4.2 Paper vault — what shipped

**Format first, as always.** §7.1 specifies `KMPART1:<i>/<n>:<base64url>`, a
paper transport encoding, because a container of any interesting size does not
fit in one QR. The prefix continues §7's disjointness rule rather than bending
it: `KM` is now a family, `KMS` a share and `KMP` a part, separated at byte 2. A
prefix inside the `ke` family — `keym2p:` — was the obvious choice and was
rejected for leaving armor and a *fragment* of armor distinguishable only at
byte 6.

Then Python, then TypeScript, then the parity gate. `keym2.py` gained `split`
and `join`; the conformance suite compares the **emitted strings**, not just the
reassembled container, for the same reason §4.6 had to compare shares —
transposing a slice boundary leaves both sides reassembling correctly while
their printed pages are mutually unusable. Reference self-test 189 → 203, v2
conformance 74 → 87.

**The debt is paid.** The share modal's Print was `window.print()` against a dark
dialog, which produced a screenshot of a modal. It now renders a real sheet:
the container as scannable symbols, a ruled reminder line, share slips with cut
lines and a holder field, and the procedure to open it all with `keym2.py`.

Four decisions worth recording:

- **Error-correction level M, not L.** The screen QR uses L, right for a phone
  two feet away. Paper gets folded, stained and photocopied; 15% recovery for a
  third fewer bytes is the trade that matches the medium.
- **The hint is a ruled line, not a container field.** The roadmap asked for a
  "password hint field". A hint stored in the ciphertext is a hint handed to
  whoever steals the ciphertext, and it travels everywhere the file goes. On
  paper it is exactly as exposed as the paper.
- **No checksum on a part.** The AEAD already covers the container. A second
  integrity mechanism only creates a case where the two disagree.
- **A single-part backup is still `1/1`.** Special-casing it buys an untested
  branch and a drawer search for pages that were never printed.

**Found by a negative control.** The first version of the browser gate asserted
the sheet's own colours under print media and passed happily with the
`body * { visibility: hidden }` rule deleted — i.e. with the whole dark app
printing around it, which is the entire bug 4.2 exists to fix. The test now
asserts the app's own `main` and `h1` are hidden, and the control bites.

### 4.3 Self-extracting page — what shipped

**Format first.** §7.2 defines a *profile* rather than an encoding: the subset
of KEYM v2 a reader can implement with `crypto.subtle` alone — cipher `0x00`,
`slot_type 0x00`, `slot_kdf_id 0x00`, no key file. The subset is **forced, not
chosen**: WebCrypto has PBKDF2, HKDF, SHA-256 and AES-GCM, has never had
Argon2id or ChaCha20-Poly1305, and no proposal adds either.

Then Python, then TypeScript, then the parity gate. Reference self-test
203 → 225, v2 conformance 87 → 107.

**The container inside a page is an ordinary container**, so `keym2.py`, the app
and the page are three independent readers of one file. A bespoke "simplified"
container for the artefact would have thrown that away for nothing.

Four decisions worth recording:

- **The page carries its own container, not a second slot on the user's.** The
  envelope makes the other option look free — add a PBKDF2 slot beside the
  Argon2id one and the page opens the same file — and it is wrong, for a reason
  that generalises past this feature: **a container is only as strong as its
  weakest slot.** Anyone holding those bytes would attack the PBKDF2 slot and
  ignore the other, so enabling the convenience would silently downgrade the
  real backup. Slots are an unlock-path mechanism, not a strength mechanism.
- **Key files are refused rather than supported.** Embedding one puts both
  factors in a single file, which is the property a key file exists to deny;
  dropping it writes a weaker container than the user believes they have.
  Refusing is the only honest third option.
- **Shamir is excluded for a smaller reason, and it is named** because GF(256)
  is forty lines and the exclusion looks over-cautious beside two that are
  forced. §4.6's share *text* is a second encoding, and every line of it in the
  page has to still be right in 2040 with nobody to fix it.
- **Sentinel comments, not "find the `keym2:` in the file".** The page's own
  prose contains that string — it tells the reader to run `keym2.py` — so a
  scanner finds a sentence before it finds the backup. Comments rather than a
  `<script>` or a data attribute keep the armor as *visible text*, which is the
  case the artefact exists for: if the JavaScript will not run, the container is
  still there in a text editor. A browser test reads it back with JavaScript
  disabled entirely.

**The UI names its own refusal.** Argon2id is the recommended default, so most
containers cannot become a page — and the export does not disappear for them, it
says which change would allow one and states the trade in both directions.
Hiding it would make the feature invisible to the majority.

**Found by running it rather than reading it.** The decryptor's element handles
were `var status = …`, and `window.status` is a legacy *string* property, so the
element was coerced and every later use failed on a string. Invisible to review,
to `tsc` and to the conformance suite; a browser found it on the first click.

**Two conformance gaps found by controls that failed to bite.** The suite never
checked the key-file exclusion against the TypeScript, and never handed its
extractor a page it was supposed to refuse — so removing either check changed
nothing. Both are covered now. A third control appeared not to bite because a
sentinel mismatch *crashed* the suite instead of naming the disagreement, which
is the lesson `bridge()` already records, now applied to the section that needed
it.

**And one redundancy the controls exposed as untestable.** `extract` stripped
whitespace across the whole armor body, which `dearmor` then did again — so
deleting the first copy was unobservable and no control could be written for it.
It now strips only the ends, which is the part with an actual job: letting the
prefix check see the prefix.

**A 4.2 gap closed on the way past.** §7.1 requires a paper part pasted into the
container field to be reported as *part i of n*; the encoding and
`looksLikePaperPart` shipped, and nothing ever called them. The rule was
unimplemented in the shipping UI. It is wired now, beside §7.2's own wrong-box
paste — which extracts and proceeds rather than reporting, because unlike a
share, a page in that box *can* be used.

---

## Phase 5 — UAT remediation — **27 of 28 closed**

Source: [reports/UAT-2026-08-14.md](reports/UAT-2026-08-14.md) — five agents
driving the production build in headless Chromium, ~150 automated checks plus
manual inspection, 28 findings.

**One remains, by decision rather than backlog.** U14 is refused — v2 has no
filename field and should not grow one.

**U27 is closed: it was a harness artifact, as suspected.** Confirmed by looking
at both sides of the boundary at once. The application sets the anchor's
`download` attribute to `café-日本語-notes.txt.keym`, intact; Playwright's
`suggestedFilename()` for the same download reports `download`. Two answers for
one event, and the one naming the product is correct — so there was nothing to
fix, and parking it rather than "fixing" it was the right call.
`tests/browser/download-filename.spec.ts` keeps the finding rather than a note:
if the app ever does start mangling the name, the report becomes real and that
test is what says so.

**A counting correction, recorded because the process failed, not just the
count.** This was reported as 26 of 28 twice while it was actually 24. U2b and
U24 were both enumerated correctly in the triage and then not carried into
either PR — worse than overlooking them, because the list was right and stopped
being consulted. An external review caught U2b by name; re-counting against the
report found U24.

The lesson is mechanical: **a triage list is worth only what the final count is
checked against.** Stating a total from memory instead of recomputing it from
the source document is how two open findings became closed ones on paper.

**The headline is the part worth keeping.** With every network request aborted
at the browser level, a full Argon2id text round-trip completed with **zero
requests attempted**. The service worker controls the page on first load,
offline reload works, the served CSP has hashed scripts and `connect-src
'none'`, a DOM-injected inline script was blocked, and the heap stayed flat
across ten encrypt/decrypt cycles. The central claim of the product was tested
adversarially and held.

### Corrections to the report

Verified against the working tree, not assumed — the same rule as the
corrections at the top of this document. **Ten of the 28 findings, including
five of the ten Priority 1 items, are already fixed.** The report was run
against a build predating Phases 1 and 2.

| Finding | Reality |
|---|---|
| U1 — UI freezes during KDF, "found independently by 3 agents" | **Shipped** as 2.1. Crypto runs in a Worker, with a cancel that actually stops the derivation. |
| U3 / B1 — stale-op toast and silent data loss | **Shipped** in Phase 1. Op-sequence guard; the `finally` that wiped the password now sits behind `isStale()`. |
| U11 / B2 — dead IttyBitz toast | **Shipped** in Phase 1. |
| U12 / B4 — arbitrary error whitelist | **Shipped** in Phase 1 as typed error codes. |
| U19 — derivation estimate 4–7× off ("≈3s" measured 0.43s) | **Shipped** as 2.5, and the fix is exactly what the report proposed: calibrate from a one-time Argon2 benchmark. Every slider position is now priced against the measured device. |
| U6, U10 — icon-only buttons with no name, tooltip focus ring removed | **Shipped** as 2.7, as one `InfoTip` component with a name and a 2px accent ring. |
| U7 — colour-only BIP-39 signalling | **Shipped** as 2.7. This is the finding 2.7 records as the one **axe could not see**: a red border produces zero violations. |
| U2, first half — tab round-trip wipes in-progress work | **Already fixed.** `handleModeChange` skips `resetState()` for the Tools tab, with a comment saying why. |
| B7 — dice invalid-sides entropy | **Shipped.** |
| U9 — 320px header overflow, "Tools" clipped off-screen | **Shipped**, and now measured rather than assumed: `platform.spec.ts` asserts no horizontal overflow at 320, 360, 375, 393 and 430px, and all five pass. |
| "Add axe-core to the Playwright suite" | **Shipped** as 2.7, across six scans in CI. |

One is still open but is not the finding it is filed under:

- **U2, second half** — the dice roll log dying on a tab switch. Confirmed
  still true (`TabsContent` carries no `forceMount`, so Radix unmounts it), but
  a different defect from the one U2 leads with. Queued as U2b in 5.2.

### 5.1 The crash, first — **shipped**

**What it actually was.** The report filed this as a renderer OOM at ~140 MB.
Measuring it found something smaller, more ordinary, and reachable on the
*normal* path. Worst main-thread block, production build, headless Chromium:

| pasted | as one line | wrapped at 76 cols |
|---|---|---|
| 64 KiB | 833 ms | — |
| 256 KiB | 3 245 ms | — |
| 1 MiB | **12 434 ms** | 407 ms |

Three findings, each of which changed the fix:

1. **The cost is not in the handler.** `onChange` returns in 3–7 ms at every
   size; the block is afterwards, in the browser laying out the field. A check
   inside `processData` could never have helped.
2. **It is not the BIP-39 check** — encrypt and decrypt block identically, and
   that check only runs on encrypt.
3. **It is line length, not total size.** 30× between the same megabyte as one
   line and as wrapped lines.

(3) is the part worth keeping: **Keymaker's own armored output is a single
unbroken line**, so a user copying a backup out and pasting it back into Decrypt
walks into this on the ordinary recovery path. 100 MB was never a real limit for
this field — it was a number nobody had tested.

Fixed by gating the input layer, refusing rather than truncating (silently
keeping a prefix of someone's secret and encrypting *that* is the worse
outcome), with asymmetric caps — 32 KiB of plaintext, 64 KiB of armored text —
because armor expands by 4/3 and a symmetric pair would let the app produce text
it then refuses to take back. `tests/browser/paste-size.spec.ts`; the negative
control reproduces 12 569 ms.

**Still open, and a decision rather than a bug:** the app emits armor as one
line. Wrapping it would remove the self-inflicted case entirely, and both the
parser and `RECOVERY.md` already accept wrapped text — but it changes what the
app writes, so it is not folded into a crash fix.

### The original triage entry

**U4 — a large paste hard-crashes the renderer (OOM) before any validation
runs.** The size check fires only on submit; the textarea's `onChange` has no
gate at all.

This does not queue behind Phase 4. It is a Phase-1-class defect that arrived
late, and this document's own selection rule puts a defect in the shipped
product above any feature. A tab that dies taking the user's typed secret with
it is worse than anything Phase 4 adds.

Gate the input layer independently of the submit path, and put the size message
in the error whitelist so it is reported as a size limit rather than as a
possible wrong password.

### 5.2 Correctness and honesty

| # | Issue | Note |
|---|---|---|
| U13 | The password is cleared after **every** attempt, failures included — a typo means retyping all of it | The clear lives in `finally`. Moving it to the success path is small, but read why it is there first: it was part of the B1 fix. |
| U2b | Dice roll log destroyed on tab switch | `forceMount`, or lift the state out. |
| U15 | The password policy silently disables Encrypt with no explanation at the button — **and the code comment calls the policy "advisory and UI-only" while the code hard-blocks** | The comment that lies is the worse half. |
| U16 | Footer "GitHub" points at `seQRets/ittybitz`, in three places | Someone looking for the source of *this* product lands on a different one. |
| U14 | Obscured-filename decrypt loses the extension, silently | The report suggests storing the name in the v2 header. **v2 has no field for it and should not grow one** — §8 deferred metadata deliberately, and container length already leaks plaintext size. If it happens at all it belongs inside the plaintext. A design note, not a bug fix. |
| U20 | `'wasm-unsafe-eval'` also permits `eval()` in Chromium | Not exploitable — no inline injection is possible — but it belongs in SECURITY.md rather than being rediscovered. |

### 5.3 Accessibility, second pass

2.7 was a real pass and it closed what axe can see. These are what it cannot,
which is the lesson 2.7 already recorded about itself.

| # | Issue |
|---|---|
| U5 | **The collapsed Advanced panel keeps 12 controls in the tab order.** Confirmed: it collapses via `grid-template-rows: 0fr` with `overflow-hidden`, so the content is clipped but still focusable. A keyboard user tabs through twelve controls they cannot see. Needs `inert`, or unmounting. |
| U8 | Touch targets under the minimum at every viewport — sliders 16px tall, info buttons 14×14, footer links 16–17px |
| U18 | Dropzone `role="button"` handles Enter but not Space; a dead tab stop on the Radix tab panel; heading hierarchy skips h1→h3 |
| U17 | `prefers-reduced-motion` ignored entirely — 25 animated elements, no media query anywhere in the stylesheet |

### 5.4 Polish

U21–U28: dice pluralisation ("1 more rolls"), non-file drops ignored without
feedback, Enter doing nothing in the password field, the undisclosed
1024-character password limit, Show/Hide reading "Hide" on an emptied field and
exposing no `aria-pressed`, the 11px typography floor, and the SeedQR modal
offering no "copy digits" path.

**U27 was not actionable, and now it is closed.** Non-ASCII download filenames
collapsing to "download" was suspected to be a harness artifact, and it was:
the app hands the browser the correct name and only the harness reports
otherwise. Worth having honoured — a fix aimed at a test-harness bug would have
changed working code to satisfy a broken observation.

**Gate:** every item in 5.1 and 5.2 ships with a Playwright regression test that
has been *seen to fail* without the fix. The UAT produced reproducible scripts
per finding; ask for those rather than reconstructing the repro from prose.

---

## Phase 6 — Make the trust claims checkable by a stranger

Source: an external review of the public repo, 2026-08-15. Its central point is
correct and uncomfortable: **the engineering is ahead of the packaging.** Every
expensive trust property this project has already built — reproducible builds,
Sigstore signatures, an independent reference implementation — is currently
invisible to someone who arrives at the repo and has to decide whether to trust
it in the next ninety seconds.

This phase adds no cryptography. It is the phase that makes the existing
cryptography *legible*, and by the selection rule at the top of this document it
survives under criterion 2: it strengthens the trust moat, because a
verifiability property nobody can find is not a verifiability property.

**Sequenced first among what remains**, ahead of Phase 4's features, and that is
a deliberate reversal of the usual order. Phase 4 makes the tool do more for
people already using it; Phase 6 is what lets anyone establish that it is worth
using at all. With zero stars, zero forks and no release at the time of that review, the second was the binding constraint.

### 6.1 Version coherence — do this before anything with a version number in it

At the time of the review, `package.json` said `1.0.0`, the footer said `Keymaker v1`, the container format was KEYM v2, and there were **zero git tags**. Three different numbers and no
release to pin any of them to.

The fix is a decision, not a rename: **the application version and the container
format version are separate things and must stay separate.** Conflating them is
its own confusion — a user reading "v2" needs to know whether that describes the
app they are running or the file they are holding, and those diverge the moment
the app gains a feature that does not change the format.

- Application version in `package.json` and the footer, moving on app releases.
- Format version stated as "KEYM v2" wherever a container is described, moving
  only on a format change — which §9 of `FORMAT-V2-DESIGN.md` says is now frozen.
- The footer says both, because the footer is where someone looks when a file
  will not open.

**Gate:** a test asserting the footer's app version matches `package.json`. A
version string maintained in two places drifts, and the one place it must not
drift is the line a user quotes in a bug report.

**Shipped.** `next.config.js` injects `KEYMAKER_APP_VERSION` from `package.json`;
the footer reads `Keymaker v2.0.0 · writes KEYM v3`, with the format half read
from `KEYM2_VERSION` rather than typed out — it said `v2` for as long as the
app had been writing v3, which is the same drift this item exists to stop,
one field over. The fallback is the literal
`unknown` rather than a plausible number, so a broken injection looks broken.
Version went to 2.0.0 — the app no longer *writes* KEYM v1, which is breaking
for anything consuming its output; existing v1 containers still decrypt.
`tests/browser/version.spec.ts` is the gate, and restoring a hardcoded
`Keymaker v1.0.0` fails it.

One thing the item did not anticipate, found while merging: the decrypt info
line labelled containers `Keymaker v1` / `Keymaker v2`, which collided with the
application version the moment it reached 2.0.0. Those are now `KEYM v1` /
`KEYM v2` per the rule above, gated in `crypto.spec.ts` — which asserts both the
new label and that no container is named after the application. That line is
where someone looks when a file will not open, so it is the worst place for the
ambiguity this item exists to remove.

### 6.2 A tagged release, with the verification path attached

At the time no release existed, which made `SHA256SUMS` and the Sigstore signature unreachable in practice.

Release notes should say what the container format is, what changed, and how to
check the artefact — in that order, because the third is the differentiator and
it currently reads as an implementation detail buried in `docs/VERIFYING.md`.

**Gate:** the release workflow attaches `SHA256SUMS` and its signature, and the
`cosign verify-blob` line in the notes is copied from `docs/VERIFYING.md` rather
than retyped. A verification command that does not work is worse than none.

**Shipped.** `.github/workflows/release.yml` fires on a
`v*` tag with `deploy.yml`'s three-way token split: `build` runs `npm ci` holding
only `contents: read`, `sign` holds `id-token: write` and installs with
`--ignore-scripts`, `publish` holds `contents: write` and installs nothing.
Before publishing it verifies the signature against *this* workflow's identity on
the tag — not `deploy.yml@refs/heads/main`, which would pass in CI and fail for
every reader — then unpacks the tarball and runs `sha256sum -c` inside it.

`scripts/release-notes.mjs` extracts the command from `docs/VERIFYING.md` and
substitutes only `--certificate-identity`, the one value that genuinely differs.
`scripts/release-notes-test.mjs` masks that value and demands the two commands
match byte for byte, so editing either side alone fails; it runs on every PR
rather than at release time, because a PR is when the document gets edited.

Two things the item did not anticipate, both found by testing rather than
reading: release bodies do not resolve repo-relative links, so the notes carry
absolute URLs pinned at the tag; and a *lightweight* tag's `%(contents:subject)`
falls through to the commit, which would have made a release announce "Merge
pull request #29" as its changelog.

**Tags were pushed later.** `v2.0.0` was pushed as a lightweight ref (register row O5), and `v2.1.0` to `v2.4.0` are annotated. A public release cannot be withdrawn, so cutting one stays an owner action, made with `git tag -a` because the message becomes the "What changed" section.

### 6.3 "Verify this build" — in the app, not only in a doc

The review's strongest suggestion. The infrastructure is complete and nothing
walks a user through using it.

An in-app page that states the running build's commit and manifest hash, and
gives the exact `cosign verify-blob` and `sha256sum` invocations for it. Not a
button that claims "verified" — the page cannot verify itself, and one that
pretended to would be the precise class of overstatement KM-02 was about. It
hands the user the commands and gets out of the way.

**Gate:** a browser test that reads the hash off the page and checks it against
the built `SHA256SUMS`. Otherwise the page becomes wrong on the first build that
changes it, silently, and a stale hash is worse than no hash.

**Shipped, with one deliberate change to the spec above.** `/verify.html` states
the commit, the app version and the format version, prints the two commands, and
spends its last section on what none of it proves. Reachable from the footer.

**The manifest hash is not on the page, and could not honestly be.** Three
independent reasons, found while building it:

1. *Baking it is circular.* `SHA256SUMS` covers the page, so writing the digest
   into the page changes the page, which changes the manifest, which changes the
   digest. There is no fixed point.
2. *Fetching it needs `connect-src 'self'`.* The policy is `connect-src 'none'`,
   which KM-07 was raised to obtain. This is not merely a test: `apply-csp-hashes.mjs`
   **fails the build** if the directive is anything else, and says to update the
   claim in README.md at the same time. Confirmed by trying it.
3. *It would prove nothing.* A digest served by the same host as the bundle it
   describes is a number that host chose.

So the gate checks the value the page does carry — the commit — against the build
id Next embedded in the landing page's router payload. Two independent paths out
of one `resolveBuildId()`, which is the staleness the gate was written for. Three
further checks came with it: the commands must match `docs/VERIFYING.md`
byte-for-byte, the page must not claim to have verified anything, and the CSP on
that route must still be `connect-src 'none'`.

Controls all confirmed: a hardcoded commit, a retyped cosign command, a "this
build is verified" banner, and a removed footer link each fail exactly one test;
relaxing the CSP fails the build outright.

The commands come from `docs/VERIFYING.md` via `scripts/verifying-doc.cjs`, now
shared with the release-notes generator — one extractor, three consumers, one
hand-written copy of each command.

### 6.4 README top matter

Live-demo link, CI / licence / reproducible-build badges, and a short **"Why
Keymaker?"** against `age`, GPG, Cryptomator and the browser-only tools. Nine
screenshot references already exist; badges and the comparison are the gap.

The comparison must be honest about where the alternatives win — `age` and GPG
are not browser tools and do not carry this project's threat model, and saying
so is what makes the rest of the table credible.

**Shipped.** Five badges (CI, browser tests across three engines, format
conformance, reproducible build, GPL-3.0), the demo link already present, and a
link to the verify page beside it. The comparison runs Keymaker against `age`,
GPG, Cryptomator and typical browser tools over eleven rows, then spends three
paragraphs on where each of the others is the better answer, on the honest
weakness — *a web app has the weakest trust anchor of the four* — and on the
narrow case Keymaker is actually built for.

Two rows were deliberately weakened while writing it. Claims about whether other
projects ship reproducible builds, and how many independent implementations read
their formats, are not this repository's to make; a dash now means "not claimed
here" and the table says so. A table that overstates a competitor's weakness is
worth less than no table, which is the same reasoning as the item above it.

### 6.5 Mobile and PWA polish

Install prompt, offline behaviour after install, and touch targets on a real
handset. U8 fixed the measurable part at 390px in a headless browser; **nothing
in this project has ever been opened on a phone.** That is an owner-only task
and it is in the register below.

---

## Phase 7 — Documentation that survives the author

The recovery-first philosophy is already the best thing in the docs. These
extend it in the two directions it does not currently reach.

### 7.1 An illustrated end-to-end walkthrough

First encryption through to recovery with `keym.py` and no website. Written and
illustrated, in the repo, tested by `recovery_test.py` the way `RECOVERY.md`
already is.

**A video is cut.** It cannot be version-controlled, cannot be tested against
the code, and goes stale silently the first time the UI moves — which, on this
project's recent rate of change, is days. The written walkthrough is executable
by a test; a video is a screenshot with a play button.

**Shipped.** `docs/WALKTHROUGH.md` — scenario, four illustrated steps, verify
before you rely on it, what to keep and where, then recovery with `keym2.py` and
no website. Linked from the README and from `RECOVERY.md`, which it defers to as
the printable emergency card rather than duplicating.

Both halves are executed, which is the part that matters:

- **The commands.** `recovery_test.py` reads the page, extracts every `bash`
  block and runs it against a container the *shipping* encryptor produced, then
  checks the recovered bytes are byte-identical. Extracted rather than re-typed,
  for the reason 6.2 gave: a second copy of a command drifts, and the copy that
  drifts is the one nobody runs. `pip install` is skipped and *reported as
  skipped*, because a suite that quietly stops covering a step reads exactly
  like one that covers it.
- **The UI.** `tests/browser/walkthrough.spec.ts` walks the documented path and
  asserts the claims the prose makes by name — that the secret field blurs, that
  Argon2id is still the recommended default, that the policy line still refuses
  to score a password it did not generate, that verify-only reports a size and
  withholds the plaintext.
- **The pictures.** Generated by `scripts/capture-screenshots.mjs` from the
  production build, and every embedded image is checked to exist.

Controls: a renamed flag in the doc, a missing illustration, and removing the
commands each fail their own check; un-blurring the secret field, regressing the
policy line to a strength score, and breaking the links each fail exactly one
browser test.

**Found by writing it.** The capture script had been broken since U25 gave the
reveal toggle an `aria-label` — it was still matching `/^Show$/`, and nothing
ran it, so nothing said so. Two of the nine existing screenshots were the only
ones it still produced.

### 7.2 The hosted instance is a different trust model, and should say so

Using `404secnotfound.github.io` means trusting whoever serves the bundle, on
every visit. Downloading a signed release and opening it locally does not. The
README concedes the first point in passing; it deserves its own section with
the three postures spelled out — hosted, downloaded-and-verified, and
built-from-source — and what each one actually costs.

**Shipped** as "Three ways to run this, and what each one costs" — a table of
what you trust and what it costs, then a paragraph each. Hosted is named as the
weakest *and* the default, because a tool nobody can open protects nothing, with
the consequence spelled out: the bundle is fetched fresh every visit, so
verifying today says nothing about tomorrow. A fourth posture fell out of
writing it — build from source, compare your manifest to the deployment's, and
keep using the hosted copy having **checked** it rather than adopted it.

### 7.3 Expand "what this does not protect against"

Currently honest but thin. Should name, plainly: a compromised device or
browser, a malicious extension, the clipboard, shoulder-surfing, and the fact
that **container length reveals plaintext length to within a chunk** (§8 of the
format design). The last one is documented in the spec and nowhere a user will
look.

**Shipped**, in both places a reader might look: the README's security model
gained a named list — device compromise, extensions (which run inside the
origin, where the CSP does not reach), the clipboard, shoulder-surfing, the
length leak, weak passwords, and *forgetting the password*, which is the failure
that actually happens. `SECURITY.md` gained the same three additions in its
scope notes.

**Three pieces of drift fell out of this pass** and are fixed here. The README
told a v2 user to run `keym.py`, the v1 script, on a backup the app had just
written — the one that refuses is how you tell them apart, so the snippet would
have failed for everybody. The documentation table still described
`FORMAT-V2-DESIGN.md` as "design only, nothing implemented". And `SECURITY.md`'s
scope listed formats only up to KEYM v1.

---

### 4.4 Passkey — shipped

§4.7 of `FORMAT-V2-DESIGN.md` specifies the slot and is no longer marked design
only: `reference/keym2.py` was written from it, the TypeScript matches byte for
byte under `crosstest2.py`, three fixtures are frozen, and the app enrols and
unlocks with a real (virtual) authenticator under Playwright.

**What the layout decision bought.** Deriving `prf_salt` from the slot salt and
using a discoverable credential together remove every passkey-specific field, so
the slot record's shape does not change for 0x01 any more than it did for 0x02.
The parser is untouched, and the container discloses nothing about the
credential.

**Three things the implementation established that the design did not.**

1. **Enrolment has to ask the authenticator twice.** PRF results at creation
   time are optional, so reading them there would enrol credentials that can
   never unlock anything — a failure the owner meets years later. `create()`
   then `get()`, and only the assertion's output counts.
2. **`residentKey: "required"` is load-bearing**, not a preference. With no
   credential id stored, a non-discoverable credential cannot be found at
   unlock.
3. **Unlock reads before it asks.** The PRF salt derives from the slot salt, so
   the container is parsed and the slot found before the key has a question to
   answer — the reverse of every other unlock in this project.

**The passkey is not archival, and §4.7 now says so.** An external review
pointed at the RP binding and framed it as a naming problem; it is larger than
that. A WebAuthn credential answers only at the origin it was created on, so a
passkey slot is the one slot `reference/keym2.py` cannot open — the secret is in
the authenticator, not the file. That collides with this project's central
claim, and the response is three-fold: §4.7 states it normatively, `RECOVERY.md`
tells anyone reading it that a passkey will not help them there, and the control
is now called **Passkey quick access** rather than protection.

**Known limitation, recorded rather than hidden:** the first passkey slot is the
one used. Trying several would mean one authenticator tap per slot, most of them
wrong, with nothing in the container able to explain which was which.

**What the negative controls caught.** Two tests that could not fail. In the
reference, a self-test check comparing the derived PRF salt against a slot key
that differed in IKM as well as info — it could never have failed, and was
replaced with one that catches the plausible "just return the slot salt"
simplification. In the browser suite, "the password still opens a container that
has a passkey" passed on containers with no passkey at all, until it was made to
assert the slot table first. Both were found by disabling the thing under test
and watching what stayed green.

---

### 4.5 Inheritance wizard, shipped

The last feature, and the one the whole envelope was building toward: a backup
someone can open after you, without you handing over your password today. It is a
**pure composition** and it earned that description literally. It adds no
cryptography and no wire format. Everything it needs already shipped: recovery
shares (§4.6), the paper vault (§7.1), the self-extracting page (§7.2) and the
recovery kit. What was missing was not capability but a name for the intent and
an order for the steps.

**It is a plan, not a fourth door.** The three doors under the hero, back up a
phrase, encrypt a file, open a backup, are the three fundamental intents, and
inheritance is a *variant of backing up*, not a peer to them. Made a fourth door
it would blur the taxonomy the doors exist to keep clean, and crowd a
three-column grid the width tests already pin. So it is a line under the doors
and a command-bar entry, both opening a guided panel on the encrypt path.

**The panel configures and then gets out of the way**, the same contract a door
keeps. Opening it turns recovery shares on, opens Advanced where their k-of-n
controls live, and states the shape and the honest framing in one place: any *k*
shares open the container without the password, so each share is as sensitive as
the password itself. Then it lists the ordered steps (put the secret in, set
k-of-n, encrypt and record the shares once, print the paper vault, keep the
recovery kit with the shares), each naming a control already on the page. It
renders nothing the user acts on; the already-built surfaces do the work.

**Two decisions worth recording.**

- **Dismiss hides guidance, it does not undo configuration.** Closing the plan
  leaves the shares it turned on turned on. The instructions are done with; the
  choice is not. A dismiss that silently reverted the share set would be the
  worst kind of surprise for a backup feature.
- **A tab switch ends the plan.** It belongs to a deliberate encrypt-and-hand-on
  session, so it is cleared by the same `resetState` a tab click already runs,
  rather than following the user into Decrypt or Tools.

**Gate:** `tests/browser/inheritance.spec.ts`, negative-control shaped and each
control shown to bite. The warning names the live k of n (a literal fails once
the count changes), the plan is absent until opened, a tab switch clears it, and
following the plan through encrypt issues a real 2-of-3 share set (a plan that
only rendered prose lands on an ordinary container and no dialog).

---

## Phase 8 — Outreach, and only after 6

Gated deliberately. The first thing a security-minded visitor does is look for a
release to check against `SHA256SUMS` — so posting to r/privacy, r/crypto or
Show HN before Phase 6 spends the one arrival that matters on a repo that cannot
yet substantiate its own claims.

Order: Phase 6 lands → tagged release → then posts, leading with the offline
guarantee and the recovery path rather than the cipher list. The demonstration
that lands is "every network request blocked, full round trip still works",
which the UAT already measured.

**Drafts are written** — `docs/OUTREACH.md` carries posts for r/privacy, Show HN
and r/crypto, a what-to-lead-with and a what-not-to-say list, and a note on how
to answer the trust-anchor objection when it comes. Nothing is published, and
nothing should be published by anyone but the owner's own account. The gate above is met. v2.4.0 was tagged and published on 30 September 2026 (docs/OUTREACH.md, precondition 1), so posting is now the owner's decision.

**One recommendation is reframed rather than adopted.** The review suggests
seeking independent audits *for publicity*. Commission an audit for findings;
publicity is the wrong reason and selects for the wrong auditor — one who
produces quotable conclusions rather than uncomfortable ones. The publicity
asset this project should lead with already exists and is stronger: reproducible
builds, signed manifests, and a Python reference that lets a stranger verify the
format without trusting the app or its author.

---

## Phase 9, assurance work

Four confirmed defects and the checks that found them. None of them changes the
on-disk format. Each gets its own PR, based on `main`, in the order 9.1, 9.3,
9.2, 9.4.

### 9.0 Baseline at `40c521b`, 27 September 2026

A reconciliation before any change. Every claim below was reproduced on this
tree with synthetic inputs, and nothing in `src/` or `reference/` was modified to
produce it. The probes drove the shipping code (the worker was loaded as-is with
a stand-in `self`), not a reimplementation of it.

**Findings**

| # | Finding | Status | Evidence |
|---|---|---|---|
| 9.1 | The inheritance plan ignores "The strips need the password too" | Still present | `InheritancePlan` receives only threshold and count. In Chromium, turning the option on leaves the plan's text unchanged, and it still says "any 2 of the 3 shares open this backup on their own". The form's own summary is correct ("both needed"), so the two disagree on the same screen. |
| 9.2 | Verify-only and rehearsal bring the plaintext into the page | Still present, mitigated | The worker accepts `ping`, `encrypt`, `decrypt` and `calibrate` only. Both paths send `decrypt`, and its response carries `data`, which is the plaintext byte for byte. The page never renders it and zeroes it at once (`finishOperation`, `runRehearsal`), so the exposure is a copy in the page's heap, not a display. |
| 9.3 | Creating a backup with extra ways in derives the password once per way in | Still present | Counted at the worker boundary, table below. `encryptContainer` derives once, then `addShamirSlotKeym2` and `addPasskeySlotKeym2` each derive again to unwrap the master key they need. Password AND shares (§4.8) already derives once. |
| 9.4 | Shamir polynomial coefficients are never erased | Still present | `shamirSplit` draws `(k-1)*32` bytes with `getRandomValues` and returns without zeroing them. A retained reference to the draw is still non-zero after return at 2-of-3, 3-of-5 and 8-of-16. Caller-supplied coefficients (the conformance path) are left untouched, which is correct and must stay so. |
| 9.5 | Cold recovery from the recovery kit alone | Works as documented | With networking removed (`unshare -n`) and only the four kit files, `pip install -r requirements.txt` fails and `keym2.py` cannot import `argon2`. With the wheels downloaded in advance, as RECOVERY.md Step 1 says to, both a PBKDF2 password container and an Argon2id ChaCha20 container with a 2-of-3 share set recover byte for byte. A container with one flipped byte is refused with no output file. RECOVERY.md already states the kit carries no wheels and why. |

**Password derivations at creation** (Node 22, this container, one run each;
timings are indicative only)

| Ways in | PBKDF2 (1,000,000 iterations) | Argon2id (t=3, 64 MiB, p=4) |
|---|---|---|
| Password | 1 (201 ms) | 1 (359 ms) |
| Password or shares | 2 (394 ms) | 2 (575 ms) |
| Password or shares or passkey | 3 (547 ms) | 3 (868 ms) |
| Password and shares (§4.8) | 1 (200 ms) | 1 (294 ms) |

**Checks on this tree**, all exit 0.

| Check | Result |
|---|---|
| `typecheck`, `test:readme`, `test:calibration`, `test:release-gate`, `test:reproduced-manifest`, `build` | pass |
| `test:keymaker` | 297 passed |
| `test:keym2-dispatch` | 76 passed |
| `test:fuzz2` | 6,023 assertions |
| `test:fuzz3` | 4,853 assertions |
| `test:shamir` | 19 assertions |
| `test:secret-erase-core` | pass |
| `keym2.py selftest` | 680 checks |
| `crosstest2.py` | 445 passed, v2, v3 and v4 byte for byte |
| `recovery_test.py` | 185 passed |

**Not run here.** Firefox and WebKit are not installed in this environment, so
browser coverage for them is CI's. No physical authenticator was available, so
nothing above says anything about real passkeys.

**Other reconciliation.** PR #222 already limits the README's audit claim to the
KEYM v1 scope, and `seal-verdict.ts` already narrows the sealed claim, so the
assurance-language work starts from there. The sentence claiming AEAD
authentication always requires producing plaintext is in 2.3 above, which also
says the verify-only plaintext stays in the worker heap; 9.2 shows it does not.
Both are corrected with the assurance-language work.

### Status

| # | State | Record |
|---|---|---|
| 9.1 | merged | PR #224, in `main` at `cc77330` (`src/lib/access-policy.ts` present) |
| 9.2 | merged | PR #226, in `main` at `60567ac` (`scripts/verify-transport-test.mts` present) |
| 9.3 | merged | PR #229, in `main` at `6aff83d` (PR #228 merged into its stacked base, not `main`, so #229 carried the same commit `487f8be`); `encryptKeym2WithSlots` present |
| 9.4 | merged | PR #227, in `main` at `2adefa3` (`shamirSplit` erases the coefficients it draws) |
| 9.6 | merged | Section 06, the creation workflow, parts a to g below. Part a in PR #231; parts b to d landed through #235 (#232 to #234 merged into stacked bases); e, f and g in #236, #237 and #238; the six usability fixes in #239 to #244; the lock decision in #246. Released in v2.4.0 |

`verified` means the implementation and its automated checks passed. It says
nothing about an independent review.

### 9.2 Verify-only and the rehearsal keep the plaintext in the worker

The worker has a fourth operation, `verify`. It takes the same inputs as
`decrypt` and calls the same reader, then counts the plaintext, zeroes it and
answers with the count. The response holds the format, the byte count, the kind
of slot that opened it (`openedBy`, from the reader rather than from what was
typed), whether a key file was used, the slot table verdict and the weak-KDF
advisory. The slot table verdict is `authentic`, `changed` or `not_available`,
so no MAC and a MAC that checked cannot be confused. A failed verify sends only
messages the core has typed as safe to show. Verify-only and the rehearsal both
use it, and an ordinary decrypt is unchanged.

The info line on a verify names the slot count as read from the file and not
authenticated when the container has more than one slot and no v3 slot table
MAC vouches for it. `slot_count` is the one header byte no AEAD covers (§5.3).

**Decision, with no worker.** The check falls back to the same reader on the
page's thread, erases the plaintext before returning, and the result says that
it ran in the page. The alternatives were refusing to verify without a worker,
which leaves a browser without workers no way to check a backup, and a silent
fallback, which claims the worker's property without having it. Neither format
nor fixtures change. To reverse it, return the `decrypt` response to both
callers. The transport test would then fail, which is the point of it.

**What is not claimed.** A passkey's PRF output is still obtained on the page,
because `navigator.credentials` does not exist in a worker, and the password is
still typed there. Only the plaintext is kept out.

**Checks.** `npm run test:verify-transport` sends the shipping worker every
container in the corpus and the legacy IttyBitz vectors, and inspects every
message it posts back for buffers, Blobs, object URLs and the plaintext. It also
runs the same scan over an ordinary decrypt, which must find it.
`tests/browser/verify-confinement.spec.ts` records what reaches the page from
the worker during a verify and a rehearsal, a Stop, a switch to Encrypt, and a
page with no worker.

### 9.4 Secret buffers have an owner, and the owner erases them

`shamirSplit` now erases the coefficients it draws, in a `finally`. Coefficients
a conformance harness passes in are left untouched, so the vectors still compare
byte for byte. The same audit found four more gaps of the same kind.

- `packShare` and `packShareV2` left their copy of the share value (the record
  body) in memory, and `encodeShare` and `encodeShareV2` left the packed record.
- `addShamirSlotKeym2` never erased the share values after encoding them, and
  erased the share secret only on success.
- The same function and `addPasskeySlotKeym2` erased the unwrapped master key
  only on a refused slot table or inside the wrap. A throw between the two left
  it in memory.
- The §4.8 writer erased each share value only as the loop reached it, so a
  write that failed first left all of them.

Each is now erased in a `finally`. `addShamirSlotKeym2` also splits before it
unwraps, so an invalid threshold is refused before any key is derived.

**Who owns what**

| Buffer | Made by | Erased by |
|---|---|---|
| Shamir coefficients, drawn | `shamirSplit` | `shamirSplit`, before it returns |
| Shamir coefficients, passed in | the conformance harness | nobody here, they are the caller's |
| Share values (the split's parts) | `shamirSplit` | the function that called the split, once the values are text |
| Packed share record and its body | `packShare`, `encodeShare` and their v2 forms | the function that made them |
| Decoded share values | `decodeShare` and its v2 form | `combineShares` |
| Reconstructed share secret | `combineShares` | its caller (the unwrap paths), in a `finally` |
| Share secret, drawn | the writer or enroller that drew it | the same function, in a `finally` |
| Password bytes, KDF input, key-file digest | `buildKdfInput`, `keyfileDigest` | the function that made them |
| PRF output | the page, from the authenticator | the client and the worker, each its own copy |
| Passkey slot secret | `buildPasskeyInput` | the enroller or reader that asked for it |
| Slot keys | `deriveSlotKey` | the writer, enroller or reader that asked for it |
| Master key, generated | the writer | the writer, in a `finally` |
| Master key, unwrapped | `unwrapMasterKey` | the enroller or reader that asked for it, in a `finally` |

All of this is best effort. JavaScript can erase a buffer it holds a reference
to. It cannot erase copies an engine or Web Crypto made, and it cannot erase a
string.

**Decision, the worker's lifetime.** One worker is kept and reused, and a
finished operation does not terminate it. Stop, the auto-lock, a mode or input
switch and unmount already terminate it, which is what cancellation needs. The
alternative was to terminate after every secret-bearing operation. That makes
the whole worker heap unreachable at once, which is stronger than erasing named
buffers. But every following operation would then pay for a new readiness probe
and a new wasm instance, and a termination sent as one response lands could kill
an operation already queued behind it and report it as a failure. Erasing what
each function owns, as tested below, is the chosen boundary. To reverse it,
terminate and reset readiness in `crypto-client.ts` once each encrypt, decrypt
or verify settles, and re-run the worker and Stop browser tests.

**Checks.** `npm run test:secret-erase-core` copies every `getRandomValues` draw
made during a split, an enrolment or a §4.8 write, and afterwards searches every
buffer the core allocated for each copy, for the master key and for every share
value. It does this after success and after a failure injected into
`crypto.subtle.encrypt`, and checks that the injected error is the one the
caller sees. It also checks that caller-owned inputs come back unchanged, and
that an invalid threshold is refused before any key is derived.

### 9.3 A new backup's ways in are written in one operation

`encryptKeym2WithSlots` writes a new backup's passphrase slot, share set and
passkey slot together, in the order the enrolment path adds them. The master
key it generates is still in hand, so the password is derived once and the
share and passkey slots take only their HKDF. The worker and its no-worker
fallback both call it, through `encryptContainerWithSlots`, whenever a share set
or a passkey is asked for. §4.8's password-and-shares slot is a different
composition and still has its own writer. Enrolling into an existing backup
still uses `addShamirSlotKeym2` and `addPasskeySlotKeym2`.

**Same bytes.** Given the same random inputs the container and its share strings
are exactly those of writing the passphrase slot and enrolling the rest one at
a time. A slot's wrap depends only on its own prefix and the core header, the
payload never depends on the table, and the v3 MAC is computed once over the
finished table either way. So nothing about the format changes, and a reader
cannot tell which path wrote a backup.

**Refused before the derivation.** The password, the KDF parameters, the
version, the share threshold and count, and the passkey's sizes are all checked
before the password is derived.

**Password derivations at creation, after** (the before column is 9.0's)

| Ways in | Before | After |
|---|---|---|
| Password | 1 | 1 |
| Password or shares | 2 | 1 |
| Password or passkey | 2 | 1 |
| Password or shares or passkey | 3 | 1 |
| Password and shares (§4.8) | 1 | 1 |

The same counts hold for PBKDF2 and Argon2id. Wall-clock times are in the PR,
with the device they were measured on. The saving is in the key derivation
only, so it is not a promise that creating a backup is that many times faster
everywhere.

**Key file.** The worker now reads the page's key file once, so the page
transfers it on every path rather than cloning it and erasing its own copy
afterwards.

**Fixtures.** Three vectors are appended, `v3-slots-*` for each cipher, each
with a password, a 3-of-5 share set and a passkey. The corpus had no container
with all three. Both corpus counts move from 42 to 45.

**Checks.** `npm run test:slot-transaction` counts derivations through the
shipping worker, compares the bytes with the enrolment path for every cipher,
version, slot combination and key-file case, opens the result every way, and
checks that bad input costs no derivation and that a failed write returns no
container and no shares. `crosstest2.py` compares the same bytes against the
Python reference's three-step path. `test:secret-erase-core` holds the new
writer to the ownership rules in 9.4.

### 9.6 The creation workflow (handover Section 06), part a

What the page says about the backup on screen is now held to that backup.
`src/lib/backup-workflow.ts` is a pure model of where the backup is (editing,
a job working, created) and what has been done with it (downloads and prints
started). It accepts a result only from the job it is waiting on, so a job the
user has moved on from cannot put the page back into a success state. The page
already checked for staleness before writing; this is a second check that can
be tested without a browser.

Fixed with it, each found by reading the hook:

- Starting a new encrypt cleared the output but not the receipt. The old
  receipt stayed up through the run, a Stop and a failure, and its Print,
  Download and Rehearse buttons did nothing.
- After a seal, changing the content, the access rule, the KDF, the cipher or
  size hiding left the receipt reading as a description of the form. It now
  says what changed, and so does the Recovery tab.
- A download or print was never recorded, so the Recovery tab said "Not saved
  yet" for good. It now says when an export was started, and that the page
  cannot see whether it was kept.
- Both paper-vault prints and the download awaited module loads and then acted
  without checking whether a wipe, lock or new job had cleared the backup in
  the meantime. The shares dialog's would have printed the shares after a wipe.
- A rehearsal interrupted by Stop or an input switch stayed on "Opening…".
- The exact AND/OR rule appeared only inside Advanced, in a tooltip or in the
  inheritance plan. It is now shown above the Encrypt button, in the receipt's
  own words.

**Not yet done in Section 06.** The visible sequence (material, access rule,
review, creation, saved-copy check, recovery preparation), the expert view for
format and KDF detail, the verify result that outlives its input, testing from
the Recovery tab wiping the receipt, the auto-lock clearing evidence while the
shares stay open, and the production screenshots with usability notes.

**Checks.** `npm run test:backup-workflow` holds the model's rules, including
four stale-job cases. `tests/browser/workflow-evidence.spec.ts` holds the page
to them: the rule before creation, the receipt coming down when a new job
starts and staying down after a Stop, the change notice on the receipt and the
Recovery tab, and a download recorded as started.

### 9.6 The creation workflow (handover Section 06), part b

The visible step order. The Encrypt tab now lists the six steps of making a
backup: content, access rule, review, create, check saved copy, prepare
recovery. BAR.md keeps one form with no Next-button wizard, so the list is
status only. Every control stays where it was and nothing is gated by it.

Each state comes from `workflowSteps` in `src/lib/backup-workflow.ts`, which
marks a step done only on evidence the page has:

- A download or a print is **Started**, never Done. The browser does not say
  whether the file was kept or the sheet printed.
- **Check saved copy** is Done only when every container symbol of the
  printout has been photographed on the Recovery tab and matched to this
  backup. Symbols can be checked across several photos and the checks add up.
  Recovery strips do not count, and neither does a symbol that cannot be
  matched or comes from another backup.
- **Prepare recovery** is Done only after a rehearsal from the shares opened
  the backup.
- Once the form moves on from the backup on screen, **Create** reads Changed
  and says what changed, and no later step is offered as next.

Every state is a word as well as a colour, and the step to act on carries
`aria-current="step"`.

**Not yet done in Section 06.** The expert view for format and KDF detail, the
verify result that outlives its input, testing from the Recovery tab wiping
the receipt, the auto-lock clearing evidence while the shares stay open, and
the production screenshots with usability notes. A password-only backup has
no rehearsal on this page, so its recovery step stays at "to do" and points
to a verify on the Decrypt tab, which cleared the receipt until part e.

**Checks.** `npm run test:backup-workflow` holds the step rules: started is
never done, a partial printout check is never complete, only matched
container symbols count, recovery waits for a rehearsal, and at most one step
is next. Breaking any of the first four in the model fails its own checks.
`tests/browser/workflow-steps.spec.ts` holds the page to them: the steps
following the form, the job and a download; a saved copy done only after
every printed symbol matched, with one of several shown as partial; and
recovery done only after a rehearsal.

### 9.6 The creation workflow (handover Section 06), part c

The expert view. Format and KDF detail used to be on screen by default:
header bytes and offsets in the inspector, full KDF parameters on the
receipt, the Recovery tab and the Decrypt tab's "Format:" line, and a list
of per-format reasons under the self-extract notice after every text
encrypt with the default Argon2id.

One switch, **Format detail**, in the inspector header, now controls them.
It is off by default and it is not stored: the app keeps nothing between
visits, so every load starts with it off.

Off, the page leaves out the header hex row, the magic, version-byte and
offset line, the "salts and nonces" line, KDF parameters (memory, time cost,
parallelism, iterations), and the self-extract notice's list of reasons.

Off, the page still shows the byte map (BAR.md keeps the preview beside the
form), every KDF and cipher name, the ways in, the version pill, the "Format:
KEYM vN" line, every check, and every warning: the unlock cost, the v2 slot
table, the weak-KDF heads-up and the slot-table change.

`src/lib/detail-level.ts` does the trimming. The labels come in two shapes.
The receipt and the inspector join segments with " · ", and a parameter is
always a segment of its own there. The readers behind the "Format:" line put
parameters in brackets, as in "PBKDF2 (1,000,000 iters)". Only a whole
segment, or a parameter token inside brackets, is ever dropped. A bracket with
no parameter in it, such as "(HKDF-SHA-256)", is kept, and running text is
never touched, so a warning that quotes a number survives whole. The browser
spec found the bracket shape: the first version trimmed only segments.

**Not yet done in Section 06.** The verify result that outlives its input,
testing from the Recovery tab wiping the receipt, the auto-lock clearing
evidence while the shares stay open, and the production screenshots with
usability notes.

**Checks.** `npm run test:backup-workflow` holds the trimming: names kept,
parameters dropped, the unlock line's version, cipher, slot note and key file
kept, and a weak-KDF warning's numbers kept, in both shapes. Dropping any
segment with a digit, skipping the bracket trimming, or ignoring the switch
each fail their own checks. `tests/browser/workflow-expert-view.spec.ts` reads each screen both
ways: the inspector, the receipt, the parsed slot rows, the Recovery tab, the
unlock line and the self-extract notice. `container-inspector.spec.ts` now
turns the switch on, since it is about the bytes.

### 9.6 The creation workflow (handover Section 06), part d

The verify result that outlived its input. "The backup opens with this
password" stayed on screen until a wipe or the next run. Loading another
backup, choosing another key file, switching to shares or a passkey, or
typing a new password left the green result beside an input it had never
checked.

The page now records what a verify checked when the check starts: the input
type, the file (by identity, since picking a file again makes a new one) or
the pasted container, the key file, and whether shares or a passkey were
used. `verifyChanges` in `src/lib/verify-evidence.ts` compares that with the
form on every render. A successful check clears the password and any shares
it used, so anything typed there afterwards counts as a new attempt.

Once anything differs, the green result gives way to a notice naming what
changed, and the old backup's format line does not show in its place. Putting
the checked input back brings the result back, because it is true again.

**Not yet done in Section 06.** Testing from the Recovery tab wiping the
receipt, the auto-lock clearing evidence while the shares stay open, and the
production screenshots with usability notes. The plain format line after an
ordinary decrypt, and the decrypted output itself, still stay after their
input changes; that is a separate decision about plaintext on screen.

**Checks.** `npm run test:backup-workflow` holds the comparison: another
container, a file picked again under the same name, a key file, each unlock
method and typed credentials are each a change, and leftover text in the
other box is not. Comparing files by name, ignoring typed credentials, or
ignoring the passkey toggle each fail their own checks.
`tests/browser/verify-evidence.spec.ts` makes each change after a real verify
and checks that the green result goes, that the format line does not fall
through, and that the original input brings the result back. In the page's
wiring, ignoring typed credentials, not comparing the pasted container, or not
comparing the unlock method each built and failed its own browser test.

### 9.6 The creation workflow (handover Section 06), part e

Testing a backup no longer destroys it. The Recovery tab's tests switch to the
Decrypt tab, and a tab switch reset the form: the receipt, the steps, what
had been done with the backup and, in Text mode, the page's only copy of the
container went with it. The Recovery tab then said there was no backup.

The created backup now has its own state, apart from the output box, which
the Decrypt tab shares and uses for decrypted output. It holds the armored
container (empty for a File-mode backup, which was downloaded and not kept),
the SHA-256 of the container's bytes, and the input type it was made with.

- A tab change keeps the backup, the receipt, the header, the evidence and a
  passed rehearsal. None of it is a secret. Passwords, plaintext, key files
  and issued shares are still cleared on every tab change, as before.
- A wipe clears the backup, and so does the auto-lock, except that a lock
  sparing issued shares keeps the container they open, as it kept the output
  box for them before. An input switch on the Encrypt tab and a new encrypt
  also clear it, and an input switch on the Decrypt tab no longer does. An
  input switch on Encrypt that would discard a Text or Seed phrase backup on
  screen asks first (S-06; owner decision, option B), see below.
- Back on the Encrypt tab, the container returns to the output box and the
  form returns to the backup's input type, so the receipt does not read as
  "changed since".
- A verify on the Decrypt tab hashes its input before the worker takes it.
  If the hash matches the created backup, the verify is recorded against it.
  Any match makes **Prepare recovery** done, which closes the gap part b left
  for a password-only backup. A match from a file loaded on the Decrypt tab
  also makes **Check saved copy** done: that is the saved file read back from
  disk. A match from the Recovery tab's own paste is not, since the page
  pasted its own copy.
- A verify of any other backup is still a green verify, and counts for
  nothing here.

**The switch asks first when it would discard the only copy (S-06).** After a
Text or Seed phrase seal the text and the password are cleared, so the
container in the output box is the page's only copy. A press on a different
input pill, or on the seed phrase or file door, on the Encrypt tab now opens a
question when a backup is on screen and no export has been started from it.
Keep the backup is where focus starts, and Escape, a click outside and Close
keep it: nothing moves, and focus returns to the control that was pressed. Switch
and lose it runs the same switch as before, with the same discards, and focus
goes to the pill for the input switched to when the control that was pressed is
gone (a door on the Workspace page is unmounted by the switch).

- What counts as exported is the workflow's own ledger of exports started: a
  download, a paper vault sent to print (from the receipt, the Recovery tab or
  the shares dialog) and a streamed save. The page cannot see whether a file
  was kept or a sheet printed, so a started export is as much as it knows.
  Copying (the clipboard is overwritten a minute later), the QR picture, the
  self-extracting page and a trip to the Decrypt tab do not count; the
  question is asked after them. The ledger is per backup, so an export of one
  container does not excuse the next.
- The question's first sentence says only what the ledger counts: "This backup
  has not been downloaded as a .keym file or printed from this page." It used
  to say "downloaded or printed", which was false after the QR picture or the
  self-extracting page had been saved, since those downloads are not a .keym
  file and are not in the ledger. "Printed" covers the paper vault from the
  receipt, the Recovery tab or the shares dialog. A streamed save never meets
  the question, because a File-mode backup has nothing on screen. The ledger
  itself is unchanged: Copy still does not count.
- No question when there is no backup text on screen. A File-mode backup was
  written to a file as it was sealed. A seal that is still running has no
  backup yet, because starting it cleared the last one; a different pill still
  ends that seal, as it always did. On Decrypt a different pill still clears
  the decrypted text with no question.
- The same-pill guard stays on the pills, and so does the question: the
  handler is also called straight after a mode change, when its closure holds
  the previous mode's input type. Of its callers only the pills and the two
  doors that change the input on the Encrypt tab can arrive with an unexported
  backup on screen, and they ask. `openInheritance`, the Decrypt door and the
  QR scan on Decrypt cannot, and go straight through.

One more change was needed for this to hold: every run cleared the Encrypt
side's header peek, so once the backup survived the tab change, a verify on
the Decrypt tab would have erased the header of the backup it was testing. It
is now cleared only by an encrypt.

**Not yet done in Section 06.** The auto-lock clearing the evidence while the
shares dialog stays open, and the production screenshots with usability
notes.

**Checks.** `npm run test:backup-workflow` holds the evidence rules: a verify
is recorded only against a created backup, a pasted verify is a recovery test
and not a saved copy, a loaded file is both, and a new job or a wipe drops
it. Counting any verify as a saved copy, accepting a verify with no backup,
or ignoring a verify for recovery each fail their own checks.
`tests/browser/recovery-test-keeps.spec.ts` tests from the Recovery tab and
comes back to the receipt, the container and the steps; verifies the
downloaded file; verifies a different backup and checks it counts for
nothing; and checks a wipe still takes the backup. In the page's wiring, a
tab switch wiping the backup again, a matched verify never recorded, any
verify recorded without comparing bytes, and the input type not restored on
return each built and failed their own browser tests.

### 9.6 The creation workflow (handover Section 06), part f

The auto-lock spares issued shares, because they exist once and the owner may
be copying them onto paper, and since part e it also keeps the container they
open. It still cleared everything else the page knew about that backup: the
receipt, its header, the steps' evidence and a passed rehearsal. The shares
dialog then showed strips for a backup the rest of the page no longer
described, and a rehearsal the owner had just passed was forgotten.

When the lock spares shares it now keeps that evidence too, the same way a tab
change does. None of it is a secret. The password, plaintext, key file and
any pasted strips are still cleared. Without shares on screen the lock still
clears the backup, exactly as before.

**Decided afterwards: the lock keeps an unsaved Text-mode backup.** Without
shares on screen the lock used to clear a Text-mode backup that was never
saved, which is the page's only copy of the container. It now keeps it: the
container in the output box, the receipt, the steps' evidence and a passed
rehearsal. The container is ciphertext, so keeping it exposes nothing. The
password, plaintext, key file, pasted strips and any decrypted output are
still cleared, and only the exact container this page created is kept, so
decrypted output on the Decrypt tab never is. The lock's timer no longer
counts that container as something to lock, so it does not fire again every
five minutes with nothing left to clear. "Wipe now" still takes the backup.
A File-mode backup was downloaded when it was made, and the lock still
clears what the page knows about it.

`lock-keeps-evidence.spec.ts` covers the kept Text backup, the timer staying
off with only the container on screen, decrypted output being cleared and a
File-mode backup being cleared. Keeping nothing, counting the container in
the timer, keeping any output and keeping a File-mode backup each built and
failed their own test.

**Not yet done in Section 06.** The production screenshots with usability
notes.

**Checks.** `tests/browser/lock-keeps-evidence.spec.ts` lets the lock fire
with shares on screen after a passed rehearsal, and checks that the shares,
the receipt, the steps and the rehearsal all survive. A second test lets it
fire with no shares and checks that the backup goes. It proves the lock fired
from the page itself: the warning appears and then goes without a click.
Reverting the change fails the first test, and keeping the backup on every
lock fails the second.

### 9.6 The creation workflow (handover Section 06), part g

The production screenshots and usability notes. `scripts/capture-screenshots.mjs`
recaptures every README and walkthrough shot from the production export, and now
also:

- takes `07-decrypt-detection.png` with Format detail on, because the README
  says that shot shows the parameters read back from the header, and turns it
  off again so every other shot shows a first visit;
- adds `walkthrough-5-steps.png`, the steps after the walkthrough's own verify,
  and places it in `docs/WALKTHROUGH.md` Part 2 with what each state means;
- adds `13-recovery-tested.png` and `14-verify-stale.png` for the notes.

The notes are in `docs/reports/USABILITY-2026-09-29.md`. They are one reviewer
reading the captured screens, not a study with users.

**Found and fixed.** The first capture of the Recovery tab after a test said the
Encrypt form had changed since the backup was made ("content"), which nobody
had done. The input type, the text box and the chosen file are shared with the
Decrypt tab, and the check read the Decrypt side's input as the Encrypt form's.
Content and input type are now compared only while the form is on the Encrypt
tab; the settings still count everywhere.

**Found and left open.** The container pane's first-visit copy promises "header
byte by header byte" when Format detail is off; the step grid's rows do not
line up where labels wrap; "Check saved copy" does not say how to check; the
stale-verify notice says "credentials"; long Recovery-tab sentences are set in
monospace; the Format detail label wraps. Each changes what an owner reads, so
each is for its own reviewed change. The report has a recommendation for each.

**Checks.** `recovery-test-keeps.spec.ts` now reads the Recovery tab after a
text-mode and a file-mode test and requires no change notice; disabling the fix
fails both checks. `npm run test:screenshots` holds all 18 shots at 2360px.

### 9.7 Large files, part one: encrypt to a file you choose

The app held every file in memory twice, so it stopped at 100 MB. The format
never needed that (§5 is chunked), and the streaming core and the worker's
streaming protocol already existed. This part puts them on the page.

- **Encrypt.** A file above 100 MB, up to 1 GiB, is encrypted where the page
  can save straight to a file the user chooses (`showSaveFilePicker` in a
  secure, top-level page) and has a worker: desktop Chromium. The save dialog
  is the first thing the click does once a worker is known to answer, because
  it needs the click's activation. A page whose worker answered at load opens it
  at once. After Stop, a switch of tab or input, Wipe now or the auto-lock the
  worker is thrown away, so the press starts the check and waits up to one
  second for it (`SAVE_DIALOG_WAIT_MS`, a fifth of the roughly five seconds
  Chromium keeps a click's activation) and then goes on to the dialog in the
  same press. If no worker has answered by then it opens nothing, reads nothing
  and shows a toast, "Nothing was saved", asking for another press; a check that
  fails in that second gives the "too large" refusal instead. The press decides
  on what is true after the wait: a wipe, lock, switch of tab or input, a move
  to another sidebar view, or a changed setting opens nothing, and a second press during the wait is
  ignored. The worker streams the container to that file, and the page shows
  progress from the chunks written. Closing the file is what saves it. Only
  after the close resolves does the page show a receipt, record the backup's
  digest and show any recovery shares, so shares never appear for a file that
  was not saved. During the close, Stop and tab switches wait. A run that does
  not finish discards its file and never removes the one the user chose, which
  could be a file they chose to overwrite. Stop says nothing was saved. At or
  below 100 MB nothing changed, in any browser.
- **Elsewhere.** Without the save dialog (Firefox, Safari) or without a worker,
  encrypt stays at 100 MB, and a larger file is refused with the limit that
  applies and where a larger one is available. A browser must not write a
  backup it cannot hand over, and there is no streaming on the page's own
  thread.
- **Verify.** A KEYM v2 or later backup above 100 MB is verified in the worker
  a chunk at a time, in every browser with a worker, up to the largest
  container a 1 GiB file becomes. The worker's digest replaces the page's
  whole-file hash, so part e's evidence (a checked saved copy, a recovery test)
  still counts for a large backup.
- **Decrypt (Stage C2).** Where encrypt streams (the save dialog and a
  worker), a KEYM v2 or later backup above 100 MB, up to the largest container
  a 1 GiB file becomes, is opened in two clicks. Decrypt derives the key and
  opens the slot and chunk 0 in the worker, asks for no file, and keeps the
  opened backup there as the worker's one session; the page shows the info
  line without the weak-KDF advisory, and a panel saying the password is right,
  the first part opened, the rest is not checked yet and nothing is saved, with
  "Save decrypted file…" and "Discard". "Save decrypted file…" opens the dialog
  on its own click, so a wrong password never creates a file. The worker then
  drains the backup to the chosen file under the ack window, each chunk
  transferred to the page and erased there once written, and answers last; the
  page closes the file only on that answer. At or below 100 MB nothing changed.
- **Decrypt, elsewhere.** Without the save dialog or a worker, opening stays at
  100 MB and a larger backup is refused with the recovery help, Verify only
  where there is a worker, and where a larger one opens. KEYM v1 and IttyBitz
  are one block by format, so above 100 MB they are refused by name.
- **Words.** The file box states the limit that applies: "1 GB max, saved where
  you choose" or "100 MB max in this browser", and on Decrypt "1 GB max, saved
  where you choose" where it streams, "100 MB to open here · 1 GB to verify"
  with a worker and no save dialog, and "100 MB max" with neither. Nothing says
  a streamed file is saved, or a streamed decrypt is decrypted, before the
  close resolves.

**How format §5.5 holds, by path.** The rule is that partially decrypted output
is never presented as a result, and that output is committed only after the
final chunk verifies under `final_flag`.

- *Streamed decrypt, with the save dialog.* The worker's final `drain` answer is
  sent only after the core's drain resolved (the last chunk opened under
  `final_flag`, the chunks consumed the payload exactly, and for v4 the padding
  was zero) and the page has acknowledged every chunk. Closing the file is the
  commit, and the page closes it only on that answer. A bad chunk, a cut at a
  chunk boundary, Stop, the lock, Wipe, a switch, another file or a newer
  operation aborts it instead, and the page says decryption failed or stopped
  and nothing was saved, and that an empty or partial temporary file may be
  left. Until the close resolves the page says nothing is checked past the
  first part and nothing is saved: no "decrypted", no success colour, no tick,
  and neither the weak-KDF advisory nor the slot-table warning, both of which
  say the contents are intact.
- *In memory, every browser, up to 100 MB.* All or nothing as before: the
  reader returns the plaintext only after every chunk verified, and only then
  is it shown or downloaded.
- *Verify only.* There is no output at all: the plaintext is counted and erased
  in the worker, and only the count crosses.

**Decision: two phases.** Opening and saving are separate clicks. A wrong
password is found before any file exists, and the save dialog gets the click's
activation instead of whatever is left of it after a derivation. The opened
backup's keys and chunk 0 are held in the worker between the clicks, so the
pending state counts as a secret for the lock and Wipe, and every way it ends
erases them: Discard, any new request to the worker, a second open, a drain
that settles, and terminating the worker. The password stays until the file is
saved, so a save that fails on the disk can be tried again.

**Decision: a save target, not a workspace.** The Cut table's row on the File
System Access API is split. A vault, a workspace, persisted handles, directory
pickers and reading back what was written stay cut. A one-shot save target is
admitted: the ciphertext lands only where the user chose to save it, as a
download does, and nothing is kept between visits.

**Not yet done.** Opening a backup above 100 MB in a browser without the save
dialog (Firefox, Safari), which would need a different output. What the real
save dialog does on disk has not been observed: whether it creates or empties
the chosen file on confirm, what is left after a crash, and how long closing a
1 GiB file takes. The page claims no more than that nothing is saved until the
file is complete, and that a stopped or failed save may leave an empty or
partial temporary file.

**Stage D: wording, and what was measured.** The docs page, the README, the
format design's section 5 introduction, HOW-IT-WORKS, RECOVERY, the audit
documents and the changelog now say what is true: 100 MB in memory in every
browser, 1 GB where the browser has a save dialog and a worker, Verify only to
1 GB with a worker, and KEYM v1 and IttyBitz at 100 MB because they are one
block by format. The 1 GB ceiling is there because `reference/keym2.py` reads
the whole file into memory. Measured on one machine (4 cores, 15 GB of RAM),
with Argon2id and AES: a 150 MiB backup decrypts in under a second at about
640 MiB peak, and a 1 GiB backup in about six seconds at about 4.1 GiB peak,
both byte for byte, roughly four times the file. Through the page in headless
Chromium, into an OPFS stand-in (not a real disk), a 512 MiB streamed encrypt
took about 6 seconds and the two-step open about 4 seconds for its save phase,
one run each.

**The 1 GiB runs, and what the first failures were.** A 1 GiB streamed encrypt
into the same stand-in first failed in most runs, after about 800 to 1,000 MiB
had been written, with the page showing its write-failure message. The cause
was the test setup and not the app. The browser tests run in Playwright's
default context, which is an incognito-style context, and there Chromium keeps
OPFS in the browser process's memory under a per-origin limit that
`navigator.storage.estimate()` does not report. The rejected write carried
`QuotaExceededError`. A bare page with no app code, writing to OPFS in the
same kind of context, failed the same way, and each of 20 contexts failed at
its own fixed offset between 807 and 1,062 MiB on a 16 GB machine. In a
persistent context, where OPFS is on disk, the bare page wrote 1.2 GiB.

In that persistent context the app's own path was then run at the ceiling,
three times, each an encrypt of a 1 GiB file followed by a two-step open of
the result. Every run completed. The saved container was 1,073,758,361 bytes
and its SHA-256 equalled the digest the page recorded, and the decrypted
output equalled the original plaintext by SHA-256. The encrypt took 11 to 12
seconds and the save phase of the open 9 to 10 seconds. The renderer process,
which holds the page and the worker, peaked at 378 to 473 MiB, and at 356 MiB
for a 512 MiB file, so memory did not grow with the file. This is still the
OPFS stand-in and not the real save dialog on a real disk, which has not been
observed. A browser test above about 800 MiB has to use a persistent context,
or it fails at random. The suites' largest streamed file is 104 MiB.

**Checks.** `npm run test:save-target` holds each browser's limits, the words
built from them, and the save target's rules: no commit after an abort, an abort
after the commit does nothing, a rejected close is not a save, no write once it
is not open. `tests/browser/stream-save.spec.ts` replaces the headless dialog,
which always cancels, with a stand-in over an OPFS file, and first proves the
stand-in commits only on close. It encrypts a 103 MiB file to it, stops one
mid-stream, cancels the dialog, makes the close fail with shares requested, and
verifies the saved file back. The tests for a browser without the dialog also
run in Chromium with the dialog deleted. A recorded digest of something else,
the commit moved into the `finally`, the dialog opened after the derivation,
shares shown before the commit and a label read from the wrong limit each built
and failed their own test.

For decrypt, `npm run test:worker-stream` holds the worker's side: the open
posts one answer and no plaintext, the drain's final answer waits for the last
ack, a flipped last chunk and a cut exactly at a chunk boundary get an error and
never a success, and close, a new request, a second open and an overtaken open
each end the session. `npm run test:verify-transport` scans every corpus
container's open answer, and `npm run test:secret-erase-core` takes a census of
what the session leaves after each way it ends. `tests/browser/stream-open.spec.ts`
opens and saves a 104 MiB backup byte for byte, and covers the phase 1 wording,
the flipped and cut backups, Stop, a wrong password, a cancelled dialog, Wipe,
the lock, Discard, a large KEYM v1 file and a browser without the dialog.
Committing once the drain stopped whatever its outcome, the commit in the
`finally`, the dialog in phase 1, the pending state cleared on cancel, the
worker kept alive on Wipe, the success panel at phase 1 and the label read
without the dialog each built and failed their own test; so did the final
answer sent before the last ack, the last chunk opened under `final_flag` 0, the
session kept on a new request and its erase removed, in the worker suites.

---

## Phase 10, running it without the host, and entering seeds

The original proposals follow. See the status under 10.1 for the local prototype. Each was written
as open questions rather than as a plan, because the answers decide whether it
is worth building. They are in the order of how much they would help someone
using Keymaker today, and the reason for the order is given with each. The
header's "Download for offline use" control (a dialog with plain links to the
latest release, its verification steps and the README's serving steps) is
already in the app and is the first step of 10.1; it is deliberately not a
download button, for the reason 10.1 gives. The offline control and several of
these ideas came from reading EntropyLab, a public-domain project; no code was
taken from it.

**Considered and left out.** A multi-signer release threshold (several
maintainers, k of n must sign) does not fit a project with one maintainer; the
nearest equivalent is the offline owner key in `docs/PQ-RELEASE-SIGNATURE.md`
section 11, and a threshold becomes a question only if a second maintainer
joins. Non-selectable secret text (`user-select: none` on revealed secrets) is
not proposed: secrets are already masked until revealed and copying is an
explicit action with a 60-second clipboard clear, `user-select` stops neither a
screenshot nor the copy button, and it gets in the way of keyboard and
assistive-technology users. Either can be reopened.

### 10.1 A single-file `keymaker.html` that opens from `file://`

**Local prototype only.** [Build and repeat the offline study](../offline/README.md).
An isolated build of the React tool and its existing worker embeds the recovery kit,
fonts and circuit. A saved synthetic file passed verification, separate clean-session
recovery and Python byte comparison on three desktop engines.
Firefox 159.0 ran a harmless marker in a deliberately changed local file
that Firefox 142.0.1 had blocked. The [startup check](../offline/README.md#checking-the-layout-before-startup)
now keeps the remaining layout as text and checks its digest before
starting the worker. The read-only workflow compares three rebuilds, then
tests the agreed bytes in Chromium, WebKit and two Firefox versions.
The [four-browser check on PR #386](https://github.com/404SecNotFound/Keymaker-v2/actions/runs/49907686832/job/153818200079)
passed. The [archive rehearsal](../offline/README.md#offline-archive-rehearsal)
packages the agreed HTML and manifest with a disposable test signature.
The read-only workflow checks the archive with two readers and runs both
browser suites on the recovered bytes. The guided file, seed and session
privacy checks open the HTML alone in a fresh directory and recheck its
digest before navigation. The [destination checks](../offline/README.md#recheck-the-copy-on-a-disconnected-computer)
describe how to compare the copy on another machine. Tests currently
simulate the transfer on the same machine.
The [pre-transfer check](../offline/README.md#check-provenance-before-transferring-a-future-release)
requires a verified statement for the exact offline archive, workflow,
tag and commit, then checks the manifest signature. Both the GitHub CLI
response and the certificate details are simulated in tests.
The [manual signing candidate](../offline/README.md#manual-signing-candidate)
uses a separate tag-only job and skips publishing. A [read-only preflight](../offline/preflight.mjs)
checks an existing annotated tag and expected commit against main and the
reviewed workflows before a manual run. The manual offline path requires the
reviewed commit, checks it against the event, checkout and annotated target,
and reconfirms the original annotation immediately before signing. Offline
jobs enforce the locked runtime requirements. Live offline signing and attestation
have yet to be tested. Independent review, repeat checks on
target systems and distribution remain open. Ordinary tag pushes continue
to publish only the hosted release.

**Why.** Today the offline route is a tarball that has to be verified, extracted
and served from a local web server, because the build is made for the path it is
served from and every script reference 404s from a `file://` URL (README, "Three
ways to run this"). One file is something a person can verify once and carry to
an air-gapped machine on a USB stick, with no server and no command line on the
far side. The header control would then point at it. It needs a design note
before any code. That note is [`SINGLE-FILE-BUILD.md`](SINGLE-FILE-BUILD.md).
It answers the questions below with measurements taken in Chromium, and names
what is still open (Firefox, WebKit and other operating systems). Whether to
build it is the owner's decision.

**Original design questions from the initial study**

- **Inlining.** Can every script, the stylesheet, the Argon2id WASM
  (`hash-wasm`) and the crypto worker go into one file? The worker is the hard
  part: from `file://` a worker usually has to be created from a Blob, and
  whether the page's CSP allows that without loosening `worker-src` has not been
  checked. A page without its worker falls back to deriving on the main thread,
  which is a visible regression for Argon2id.
- **CSP.** `scripts/apply-csp-hashes.mjs` pins per-file sha256 hashes and fails
  closed. A self-contained file puts the scripts inline, so the hashes cover
  much larger blocks and any build-time difference changes them. Whether
  `connect-src 'none'` and the KM-07 check still hold unchanged needs to be
  shown, not assumed.
- **No service worker.** A service worker does not register on `file://`, so the
  offline cache, the precache manifest and the "sealed status" check of the
  running files against the manifest (`sealed-status.tsx`) do not apply there.
  What replaces the in-place check, if anything, is open.
- **Signing and verification.** The release workflow signs `SHA256SUMS` and
  attests the tarball. A post-quantum signature bound to the tarball is designed and its verifier is merged (`docs/PQ-RELEASE-SIGNATURE.md` section 11, with the tarball binding from finding S-03 in `docs/reports/SECURITY-SCAN-2026-12-03.md`), but no release carries one until the owner's key ceremony (stage S3) is done.
  How a single file is signed and verified, whether it joins the manifest or is
  a second asset with its own signature, and what a tarball-bound signature
  would bind to when the thing a user holds is not the tarball, all need a
  decision before the file is published.
- **Reproducibility.** The build is checked byte for byte across two clean
  builds. A generated single file has to meet the same bar, including the order
  it inlines things and any embedded build identifier.
- **Paths and updates.** Nothing in the file may depend on the `/Keymaker-v2`
  base path, and a file on a USB stick has no update channel, so how someone
  learns it is old is open.

### 10.2 Startup self-tests with the published vectors

**Implemented in the page and worker.** See the
[design and controls](design/STARTUP-SELF-TESTS.md). Both use the applicable
checks in [the published pack](vectors/primitives.json). They compare known
answers and require AES-GCM and ChaCha20-Poly1305 to reject changes to the
ciphertext, tag and associated data. A worker must report every expected ID
exactly once before receiving work. An invalid report or failed check closes
the session and names the failure.

The [offline prototype](../offline/README.md) waits for both runs before
mounting the workspace. Its tests hold startup in each place, inject faults,
and verify recovery separately using the exact saved file. Physical phone
timing remains unmeasured. Adding BIP-39 or PBKDF2 vectors would require a
separate change to the published pack.

### 10.3 Scanning a SeedQR to enter a seed phrase

**Implemented.** [Formats, limits and tests](design/SEEDQR-IMPORT.md).
Choose **Encrypt → Seed phrase → Import SeedQR** to scan one symbol with
the camera or choose an image. Standard checks the English word indices
and BIP-39 checksum for 12, 15, 18, 21 or 24 words. Compact is an explicit
choice for 16 or 32 binary bytes. It has no identifying header or checksum.
The app asks for confirmation before filling the blurred grid.

Test coverage includes synthetic images, simulated camera frames, refusal,
wipe, lock and a round trip from an exported PNG to a saved backup, separate
verification and a clean restore. Real phone cameras and printed codes on
physical devices remain untested.

### 10.4 A notice for an internet-connected device

**Implemented.** The seed grid and SeedQR import dialog show a red
warning before entry. It recommends a clean, verified system image and an
air-gapped computer. Both builds always show it because the browser cannot
verify the machine's isolation or integrity.

The hosted warning opens **How to prepare offline** with the same release,
verification and local serving links as the header. **How to check this file**
in the standalone warning shows the local checksum instructions and the
unsigned prototype's limits without any links. Opening either dialog makes
no network request. The scanner keeps the warning visible and leaves
preparation to the grid, away from a live camera.

### 10.5 Entering a seed without the physical keyboard

**Implemented.** **Pick words** uses a fixed alphabetical layout with
only valid next letters enabled. Up to four taps narrow the English BIP-39
list. Choosing a full word is always explicit, including for a single match.
The picker skips occupied cells and asks before replacing a word. It
shares the grid's write path, checksum gate and lock. Closing or hiding
the picker drops partial letters and pending replacements.

The [browser checks](../tests/browser/seed-entry.spec.ts) cover keyboard
focus, 320 px touch entry, editing, idle lock, wipe and recovery from a
saved backup. The seed seal test traverses all 2,048 words. Real phones
and manual screen reader feedback remain separate checks. Screen capture,
spoken feedback and a compromised browser or OS can still expose words.

### 10.6 An OpenTimestamps proof for each release digest

**Implemented as an optional post-release step.** The owner can
[timestamp the canonical release statement](RELEASE-TIMESTAMPS.md)
covering the tag, commit, manifest and archive. Signing and publishing
continue without waiting for Bitcoin. Only a verified proof is eligible
for distribution. Calendar receipts stay local. The app, the offline
file and the release workflow do not contact timestamp services.

The synthetic rehearsal uses the OpenTimestamps client with simulated
calendars and Bitcoin Core. A live submission, independent mainnet check
and proof distribution for a published release remain untested.

### Session privacy review

[Session privacy](design/SESSION-PRIVACY.md) covers the five-minute lock,
the clipboard deadline, masking after a short absence and keeping the lock
warning usable inside the seed dialogs. The Audio tab also arms its lock
when the only input is a selected secret file. The
[browser tests](../tests/browser/session-privacy.spec.ts) use synthetic
inputs. Physical app-switcher previews, first frames on return and manual
screen reader feedback remain separate checks.

The hosted app defers updates in a tab holding work, including a draft
or pending clipboard clear. The [three-tab test](../tests/browser/sw-update.spec.ts)
checks an idle tab, a partial seed and the worker controlling each page.
The [navigation tests](../tests/browser/update-hold.spec.ts) cover the
browser leave warning and opening build details separately. Both builds
ask before leaving during an operation, with unique shares or with an
unexported backup. Browser prompts can be suppressed. See the
[limits and device checks](design/SESSION-PRIVACY.md#updates-and-leaving-the-page).

The [offline candidate workflow](../.github/workflows/offline.yml) also
runs these checks alongside word entry and SeedQR on the agreed HTML.
For each entry method in each browser, the [offline UI checks](../offline/README.md#standalone-seed-and-privacy-checks)
verify the saved file, restore it in a new session and compare every
plaintext byte with the Python reference reader.

### Seed checksum confirmation before sealing, shipped

A BIP-39 phrase carries its own checksum, so a phrase that fails it was almost
always copied wrong: a word swapped for another word on the list, or two words
in the wrong order. Seed Phrase mode reported that in its status line and left
Encrypt live, so a mistyped phrase could be sealed without anyone reading the
warning. Now Encrypt waits until the checksum has been computed for the phrase
as it stands, and a phrase that fails it is held until the person ticks a
confirmation for that exact phrase. Any edit, including one that puts the same
words back, and any trip through the text box, asks again. A phrase from a
wallet that never followed the standard is still sealable. The rule is
`src/lib/seed-seal-gate.ts`, pinned by `npm run test:seed-seal-gate` and
`tests/browser/seed-checksum-confirm.spec.ts`.

Not covered: the plain Text input. A phrase typed there is reported ("A word
isn't recognised") and not held, because the text box is the way to seal
anything that is not a phrase. Whether a phrase-shaped text with a failed
checksum should ask the same question is open.

---

## Phase 11 — Backup health and recovery

**In progress.** 11.1–11.4 shipped in #420 with key file confirmation,
backup health, loss scenarios and spare copy checks.
11.5 adds a local practice run on the intended recovery device.
11.6 adds a printable checklist for owners and heirs.
11.7 adds optional shorter privacy timers for the current tab.
Signing an actual release, physical media checks and phone testing remain
separate. Keep the existing KEYM format, access rules and offline operation.
No new accounts, network lookups or persistent records of secrets or locations.

### 11.1 Confirm a generated key file

Before encryption, ask the user to reopen the saved key file and compare all
its bytes with the generated one. A download request alone proves nothing.
Allow another download of the same bytes. Fail closed on a wrong, unreadable
or superseded selection. Keep password-only use and existing key files simple.
Check the exact downloaded backup in a clean session with the saved key file.

### 11.2 Backup Health & Recovery Centre

Show evidence for the current backup in Recovery. Distinguish creation,
verification of the saved file, each tested way in, comparison of encrypted
spares and an actual restore. Never infer a restore from verification or turn
a checklist into a security score. Keep the blue circuit, announce changes
without relying on colour and honour reduced motion. Clear the plan on lock,
wipe or replacement. Keep existing lock protections for unsaved ciphertext,
issued shares and their receipts. A changed form must not redefine the
sealed backup.

### 11.3 Recovery loss simulator

Model combinations of lost credentials using the access policy recorded at
creation. Cover a missing password, key file, passkey, too few distinct shares
and the loss of every copy, including any full backup printed on a strip.
Keep combined requirements together. Describe possible routes as hypothetical.
A simulation must never add evidence to a real recovery test.

### 11.4 Guided 3-2-1 backup assistant

Start from an authenticated saved file. Compare two spares with its encrypted
bytes. Ask the owner to confirm separate copies, two kinds of media and one
offsite copy. Encourage a disconnected copy and separate key storage. A file
picker cannot establish location or independence. Checking the original twice
must never certify the storage plan. No automatic sync or deletion.

### 11.5 Cross-device recovery compatibility

Rehearse on the intended recovery device with a synthetic sample. Explain
memory limits and passkey availability. Never silently lower settings or
promise another device will work based on a desktop measurement.

In Recovery, download the public itinerary, transfer it to the target device
and choose it there. Only the exact example is accepted. Verify first, then
restore and compare every byte. A match covers this small 64 MiB Argon2id
example only. It cannot confirm a passkey, a separate backup, spare storage
or higher memory settings. The offline file has no passkey support. Physical
phone and removable media checks remain separate from browser automation.

### 11.6 Emergency and inheritance documents

Extend the paper rehearsal and inheritance instructions with a printable
checklist for finding and testing recovery materials. Keep passwords, key
bytes and share values off this checklist. Test print and screen reader use.

In Recovery under **Test a way back in**, or from the inheritance plan,
open **Emergency checklist** and select **Print checklist**. Use the paper
copy to track a rehearsal. The sheet uses fixed text, leaves the workspace
out of print and records no backup evidence. Disable browser print headers
and footers to omit the address or local path. The checklist complements
the full instructions in [RECOVERY.md](RECOVERY.md).

### 11.7 Privacy profiles

Implemented locally. [Privacy profiles](design/SESSION-PRIVACY.md) keep
the five-minute idle lock and 60-second clipboard attempt on Standard.
Enhanced and Maximum shorten both deadlines. The warning remains 30
seconds. Changing profiles cannot extend a pending clipboard countdown.
The dialog explains the limits of clipboard clearing. Keyboard, suspension,
clock changes and restoration are covered in the browser checks. Physical
device checks remain open.

### 11.8 Independent security and UX review

Review evidence integrity, stale state, credential handling, accidental loss
and accessibility. Exercise hosted and offline builds with synthetic backups
on all engines and physical phones. Record findings and verify fixes before
calling the phase complete.

Local review identified late clipboard and paper reads, unprotected Dice
input, Audio timing gaps and warnings hidden by dialogs. A follow-up found
that expired fields could persist into the first animation frame on return.
Regression checks cover those cases. Physical phone, native assistive technology and print
checks remain open.

---

## Ongoing — not a phase, a standing obligation

- **Dependency surface.** `@noble/ciphers` and `hash-wasm` are good choices and
  the risk is Next.js and React, which move fastest and are the largest surface.
- **The Python reference stays first-class.** Bit-for-bit conformance on every
  format change, no exceptions. It is the moat.
- **The deployed layout is tested, not assumed.** the base-path browser run
  builds the export the way `deploy.yml` builds it and loads it from
  `/Keymaker-v2/`, because the browser suite serves `out/` at the origin root
  and that is not what ships. The rule this encodes: a layout nobody loads in a
  browser is a layout nobody has tested, and here the failure is silent — a
  missing asset gives a page that renders and cannot encrypt, and a 404 on
  `crypto-worker.js` gives an app that quietly moves the derivation onto the
  main thread. The gate reads the base path out of the workflow, so it follows
  the deployment instead of pinning a literal that can go stale.
- **`wasm-unsafe-eval` is answered, not open.** The review asks whether it can be
  hardened further; that evaluation is done and written up in `SECURITY.md` as
  U20. Removing the token means either a JavaScript Argon2id or PBKDF2-only, and
  both trade real key-derivation strength for a hypothetical injection gain. It
  is revisited only if the CSP spec or Chromium's behaviour changes.

---

## Owner-only register

Not blocked on work, blocked on access. Listed because they have been
outstanding across every session and each one costs minutes.

| # | What | Why it matters |
|---|---|---|
| O1 | ~~**About panel and topics are empty** on a public repo~~ **Done.** Description and 16 topics set, checked 27 September 2026 | The one-line description is the entire first impression, and topics are how anyone finds this at all |
| O2 | **Two stale `claude/*` branches** on the old repo | Force-push was permission-denied |
| O3 | **The live site has never been opened on a phone** | Several rounds of UI change have shipped; this container is egress-blocked from the deployed site, so it cannot be checked here. It is also 6.5's gate |
| O5 | **`v2.0.0` is tagged on `origin`, but lightweight** — the ref points straight at `3251b1b`, and the annotated tag object carrying the release message exists only locally | 6.2 wanted an *annotated* tag because the message becomes the "What changed" section; a lightweight ref has no message for it to read. Moving a published tag is an owner decision, not a step — it rewrites a ref other people may already have fetched |
| O6 | **No review of the current format has been engaged** | docs/AUDIT-BRIEF.md is the brief for one. Choosing and paying a reviewer is the owner's decision |

---

## Cut

Not "later". Cut, with reasons.

| Feature | Why |
|---|---|
| **Plausible-deniability container** and **duress/decoy password** | The blueprint concedes it: "deniability fails if the UI announces it." This is open-source software with a public spec — an adversary who knows Keymaker exists knows the decoy mode exists, and the presence of the feature is itself evidence. Shipping it invites users to bet their physical safety on a property the design cannot deliver. Worse than absent. |
| **PAKE / croc-style transfer** | Needs a rendezvous server. The zero-server property is the product. |
| **Steganography (KEYM-in-PNG)** | The blueprint frames it honestly as "obscurity, not security" — which is the argument for not shipping it. The audio carrier that ships under *Audio* (`KAUD1`, `docs/FORMAT-AUDIO-STEGO.md`) is kept for the opposite reason: it is documented as a carrier, not steganography. The magic sits in the first sample LSBs, nothing is hidden from steganalysis, and all confidentiality is the container's, so it makes no claim this row would cut. It is a transport for a container, like paper, and stays only as long as it claims nothing more. |
| **TOTP vault** | Scope creep into password-manager territory, against incumbents with sync. Dilutes focus for no differentiation. |
| **OPFS vault / File System Access workspace** (persisted handles, directory pickers, reading back what was written) | Chromium-only, large surface, and it puts plaintext-adjacent state into durable storage — directly against "nothing is stored", which is the claim people choose this tool for. |
| **One-shot save target** (`showSaveFilePicker` and `createWritable`), split from the row above | **Admitted, not cut** (9.7). The file is chosen by the user for one save, the ciphertext lands only there, as a download would, and no handle or state is kept between visits. Browsers without the dialog keep today's behaviour. |
| **Importers (Hat.sh, age, OpenPGP)** | Low value, ongoing maintenance, and OpenPGP is a key-model mismatch with a huge dependency tree. |
| **Reed-Solomon error correction** | Genuinely interesting, but AEAD already rejects any corrupted container, so parity has to wrap the whole thing as an outer layer with its own spec and reference parity. Real cost is well above the blueprint's "M". Revisit only if bit-rot is an observed complaint. |
| **Video walkthrough** (Phase 7 alternative) | Cannot be version-controlled, cannot be tested against the code, and goes stale silently the first time the UI moves. The written walkthrough in 7.1 is executed by `recovery_test.py`; a video is a screenshot with a play button. |
| **Auto-copying a generated password to the clipboard** (UAT U24) | The clipboard is readable by other applications and syncs across devices on some platforms. Putting a secret there without being asked is the wrong default for a tool whose thesis is minimising exposure. Generate already fills the field; Copy sits beside it and carries 2.6's countdown and unconditional clear. |
| **Auditing for publicity** (external review, 2026-08-15) | Commission an audit for findings. Publicity is the wrong reason and selects for the wrong auditor. The asset to lead with already exists: reproducible builds, signed manifests, and a reference implementation that removes the need to trust the author. |
| **Post-quantum hybrid / encrypt-to-recipient** | Changes the model from password-based to keypair-based — effectively a different product. Revisit when WebCrypto ships ML-KEM natively and `SubtleCrypto.supports()` can gate it. |
| **Wipe-on-N-attempts, self-destruct, time-lock, breach checks** | Impossible without a server. The blueprint already lists these as impossibilities; keeping them documented as impossible **is** the feature. |

---

## Honest framing to preserve

Two places where the blueprint's pitch outruns what the crypto delivers. Both
must be stated plainly in the UI, not just here.

**Passkey PRF is convenience, not strength.** With a mandatory passphrase
fallback — and there must be one, or a lost key is lost data — the container's
security is still bounded by the passphrase. The passkey removes phishing and
typing, not brute-force exposure. Advertising it as "hardware-grade security"
while a 12-character password unlocks the same file would be exactly the class
of overstatement KM-02 was about.

**Shamir shares are password-equivalent.** Any *k* shares decrypt without the
password. That makes each share as sensitive as the password itself, and it
changes the threat model from "one secret I know" to "k secrets other people
hold". The print kit must say so on the paper.

---

## Sequencing at a glance

```
Phase 1  Fix what is broken            ─ done ─  blocked everything
Phase 2  Unfreeze and prove            ─ done ─  format-independent
         └ Worker · provenance · verify-only · recovery kit · calibration · auto-lock · a11y
Phase 3  KEYM v2                       ─ done ─  Python reference first, then TS
         └ chunked STREAM + envelope slots · the app writes v2
Phase 5.1 The OOM crash (U4)           ─ done ─  jumped the queue, see below
Phase 5  UAT remediation               ─ done ─  27 of 28; U14 refused by design
         └ correctness · a11y second pass · polish
Phase 4.1 Shamir k-of-n                ─ done ─  format · reference · parity · UI
Phase 6  Make the claims checkable     ─ done ─  version · release · verify page · README · (6.5 owner)
Phase 7  Documentation                 ─ done ─  walkthrough · trust postures · limitations
Phase 4.2 Paper vault print kit        ─ done ─  §7.1 parts · the sheet · the debt paid
Phase 4.3 Self-extracting page         ─ done ─  §7.2 subset · the page · three readers, one file
Phase 4.4 Passkey / WebAuthn PRF slot  ─ done ─  §4.7 · reference · parity · UI
Phase 4.5 Inheritance wizard           ─ done ─  a plan over shares · paper vault · self-extract · recovery kit
Review    End-to-end review fixes      ─ done ─  strips scan back in · SVG symbols · secret hygiene · CI signs only reproduced bytes
§4.8      Password-and-shares slot     ─ done ─  spec · reference · parity · UI · three fixtures
Paper     Paper vault, second pass     ─ done ─  set code · presets · version-25 symbols · self-contained strips · printout check
Scanning  Photo and live camera        ─ done ─  every code in one photo · live camera · TEN-X Bet 1 un-held
Docs      RECOVERY.md executed         ─ done ─  recovery_test.py runs every bash block · v1, v2, v3 · with shares
v4        Padded payload               ─ done ─  spec · reference · parity · fixtures · the app's switch, off by default · re-seal offer
Phase 9   Assurance work               ─ done ─  inheritance plan · claims narrowed · verify-only in the worker · buffer owners · one derivation
§06       Creation workflow            ─ done ─  steps · format detail · evidence kept · usability fixes · v2.4.0
9.7       Large files                  ─ done ─  encrypt and open to a file you choose, up to 1 GB, where the browser has a save dialog · verify to 1 GB in the worker · 100 MB elsewhere · wording and figures
Phase 10  Offline and seed entry       ──────    10.1 unsigned prototype · 10.2 startup checks · 10.3 SeedQR import · 10.4 offline guidance · 10.5 word picker · 10.6 optional release proofs
Phase 11  Backup health and recovery   ──────    11.1–11.4 shipped · 11.5–11.7 implemented locally · 11.8 planned
Phase 8   Outreach                     ──────    owner-only · drafts in docs/OUTREACH.md · release gate met by v2.4.0
```

**Phase 6 goes before the rest of Phase 4, and that reverses the usual order.**
Phase 4 makes the tool do more for people already using it. Phase 6 is what lets
anyone decide it is worth using. When this order was set the repository had zero stars, zero forks and no tagged release, so the second was the binding constraint, and every trust property that would answer a sceptical visitor was already built and could not be found.

The one exception inside Phase 4 is the **paper vault print kit**, which is the
natural next feature regardless: it composes directly with the share sets that
just shipped, and the share modal's Print button was then `window.print()` against a screen layout, the weakest thing in that feature. The print kit (4.2) replaced it.

The order is not negotiable in two respects now.

**Phase 1 came before anything**, because a tool that tells you your password is
wrong when the file is actually truncated has no business gaining features.

**5.1 comes before Phase 4** for the same reason, arriving late. It is numbered
5.1 because that is where the report put it, not because it waits for Phase 4 —
a paste that kills the tab and takes the user's typed secret with it is the same
class of defect Phase 1 existed to clear, and it outranks every feature below
it. The rest of Phase 5 does sit after Phase 4.
