# Keymaker

[![Build, test and deploy](https://github.com/404SecNotFound/Keymaker-v2/actions/workflows/deploy.yml/badge.svg)](https://github.com/404SecNotFound/Keymaker-v2/actions/workflows/deploy.yml)
[![Reproducible build](https://img.shields.io/badge/build-reproducible-2ea44f)](docs/VERIFYING.md)
[![License](https://img.shields.io/badge/license-GPL--3.0-blue)](LICENSE)

### [→ Launch the app](https://404secnotfound.github.io/Keymaker-v2/)

<sub>Runs entirely in the browser. Nothing is uploaded, no account is needed, and it keeps
working offline once loaded. &nbsp;·&nbsp;
[Verify the build you are running](https://404secnotfound.github.io/Keymaker-v2/verify.html)</sub>

---

**Client-side encryption for files and text. Nothing ever leaves your browser.**

Keymaker encrypts confidential documents, personal notes, and seed phrases entirely
in the browser tab. There is no server, no account, and no upload — the production
build is a static export that talks to no server. The only requests it makes after
load are for its own files — the service worker precaches them so the app keeps
working offline. That is a property of the code rather than something the browser
enforces, and it is meant to be checked rather than believed: the build is
reproducible and the manifest is signed. [The security model](#security-model) is precise about what the Content
Security Policy does and does not add to that.

<p align="center">
  <img alt="Keymaker secure workspace — charcoal navigation, file encryption controls and the live container preview" src="docs/screenshots/01-landing.png" width="820" />
</p>

---

## Contents

- [Why Keymaker?](#why-keymaker)
- [What's new in v2](#whats-new-in-v2)
- [The Advanced panel](#the-advanced-panel)
- [Self-describing containers](#self-describing-containers)
- [Seed-phrase awareness](#seed-phrase-awareness)
- [Dice entropy calculator](#dice-entropy-calculator)
- [Encrypted audio carrier](#encrypted-audio-carrier)
- [Full feature list](#full-feature-list)
- [A backup, end to end](#a-backup-end-to-end)
- [Security model](#security-model)
- [Run it locally](#run-it-locally)
- [Test it yourself](#test-it-yourself)
- [Documentation](#documentation)
- [Attribution and license](#attribution-and-license)

---

## Why Keymaker?

Four tools already do encryption well. Keymaker is not trying to replace them, and the
comparison is only worth reading if it says where they win — so it does.

| | Keymaker | [age](https://age-encryption.org/) | GPG | [Cryptomator](https://cryptomator.org/) | Typical browser tools |
|---|---|---|---|---|---|
| **Install needed** | none — open a URL | CLI binary | CLI + keyring | desktop/mobile app | none |
| **Trust anchor** | **whoever serves the page** | the binary you installed | the binary you installed | the app you installed | whoever serves the page |
| Format specified in writing | [yes](docs/FORMAT-V2-DESIGN.md) | yes | yes (RFC 4880) | yes | rarely |
| Independent implementation you can decrypt with | [`keym2.py`](reference/keym2.py), no browser | rage and others | many | Cyberduck, Mountain Duck | almost never |
| Signed releases | [Sigstore, keyless](docs/VERIFYING.md) | checksums + signed tags | distro-dependent | signed installers | almost never |
| [Reproducible](docs/VERIFYING.md) build, enforced in CI | yes | — | — | — | almost never |
| Hardware keys / smartcards | [passkeys](docs/FORMAT-V2-DESIGN.md) only | plugins | **yes** | no | no |
| Whole-folder, continuous use | no | no | no | **yes** | no |
| Works on a phone with nothing installed | **yes** | no | no | app | yes |
| Split a secret k-of-n | **yes** ([Shamir](docs/FORMAT-V2-DESIGN.md)) | no | no | no | no |
| Seed-phrase tooling (BIP-39, SeedQR, dice) | **yes** | no | no | no | no |
| Pack an encrypted secret into audio (carrier) | **yes** | no | no | no | no |

A dash means *not claimed here* rather than *absent* — these projects are Go, C and Java
respectively, and whether any given release is bit-reproducible is a question for their
own documentation, not one this table should answer on their behalf.

**"Passkeys only" is the honest cell.** Keymaker can unlock a backup with a passkey via
WebAuthn PRF, which is a real hardware path and a phishing-proof one. It is not smartcard
or PKCS#11 support, and it is **not extra strength**: the format requires a passkey slot
to sit beside another way in, so a container is exactly as strong as the weaker of the
two. What it buys is convenience and phishing resistance, which is worth having and is
not the same claim.

**Where the others are the better answer.** If you are comfortable at a terminal, `age`
is simpler than this and has no served-bundle problem at all — its trust anchor is a
binary you installed once and can pin. GPG is the only one here that talks to a YubiKey
or a smartcard, and the only one whose files anything will still open in twenty years.
Cryptomator solves a genuinely different problem: a vault you keep working inside, synced
to cloud storage, mounted like a drive. None of those jobs is Keymaker's.

**The honest weakness.** A web app has the weakest trust anchor of the four: code
delivered fresh on every visit by whoever controls the host. That is not a footnote — it
is the main reason to prefer a CLI. Keymaker's answer is not to deny it but to make it
checkable: every deployment ships a signed `SHA256SUMS`, the build is byte-for-byte
reproducible from a commit you can read — on a different machine, which is the part
that matters and the part CI checks — and the app tells you how to check the copy you
were served on its own [verify page](https://404secnotfound.github.io/Keymaker-v2/verify.html).
That narrows the gap. It does not close it, and [docs/VERIFYING.md](docs/VERIFYING.md)
says exactly what it leaves open.

**Where Keymaker is the better answer.** Someone needs to encrypt a seed phrase, a
recovery document or a photo of a passport, on a device whose toolchain they do not
control, without installing anything — and needs to open it again years later on a
machine that may not have this website, this app, or a browser. That is the case the
whole design is bent around: a specified container format, an independent Python
implementation shipped alongside the app, and a printed recovery procedure that involves
no software of ours at all.

---

## What's new in v2

v2 is a fork of [IttyBitz](https://github.com/seQRets/ittybitz) with the crypto design
from the Morpheus project ported in. IttyBitz offered exactly one configuration:
PBKDF2 at 1,000,000 iterations with AES-256-GCM, in a headerless container. v2 makes
the algorithm a choice, and writes that choice into the file.

| | IttyBitz (v1) | Keymaker (v2) |
|---|---|---|
| Key derivation | PBKDF2-SHA-256 only | PBKDF2 **or Argon2id** (memory-hard) |
| Cipher | AES-256-GCM only | AES-256-GCM, **ChaCha20-Poly1305**, or **both chained** |
| Container | headerless / `IBTZ` | self-describing **`KEYM`** with authenticated header |
| Tamper protection | ciphertext only | **entire header authenticated as AAD** |
| Unicode passwords | no normalization | **NFC-normalized** before derivation |
| Filenames | leaked in plaintext | optional **filename obscuring** |
| Seed phrases | BIP-39 validity hint | **Seed Phrase mode** — word-by-word check, completion, checksum in words — plus **SeedQR import and Standard SeedQR export** |
| Entropy tooling | none | **dice entropy calculator** |
| Reading old files | n/a | **decrypts IBTZ v0 and v1 transparently** |

Everything IttyBitz could open, Keymaker still opens. That is enforced by a fixture
corpus of real ciphertexts from earlier releases, gated in CI.

---

## Two ways to get a password you can trust

<p align="center">
  <img alt="The password row — Copy, Clear, Random and Passphrase — showing a generated seven-word passphrase with its exact entropy stated beneath" src="docs/screenshots/10-passphrase-generator.png" width="620" />
</p>

**Random** draws 32 characters from a 91-character set — 208 bits, and
completely unmemorable. **Passphrase** draws 7 words from the EFF Long
Wordlist — 90 bits, and you can copy it off a card without a transcription
error.

The second is not the weaker option. There is no server here and no account
recovery, so a password nobody can write down correctly is its own kind of
failure mode. 90 bits against a memory-hard KDF is not the number an attacker
goes after.

Both use rejection sampling, so neither inherits modulo bias, and the entropy
figures are exact rather than estimated. Keymaker states a figure **only** for
a password it generated itself: a typed one gets "minimum policy met" and a
plain admission that a string carries no evidence of how it was chosen.

The wordlist is the part that could go quietly wrong — a single duplicate entry
would make every printed bit-count an overstatement. So it is not transcribed
from memory. It is fetched from three independent redistributions that must
agree on the full ordered 7,776-word sequence, and CI re-derives EFF's own file
checksum from the shipped array offline on every run.

---

## The Advanced panel

Every new cryptographic choice lives behind one collapsible section, so the default
path stays a password field and a button.

<p align="center">
  <img alt="Advanced panel showing key derivation, cipher selection, key file and filename options" src="docs/screenshots/05-advanced-panel.png" width="620" />
</p>

### Key derivation

Argon2id is the recommended default for new data. Time cost, memory, and parallelism
are all adjustable, with a live estimate of derivation cost per attempt — which is
also the cost imposed on anyone brute-forcing the password.

<p align="center">
  <img alt="Argon2id parameters: time cost, memory, parallelism" src="docs/screenshots/03-kdf-argon2id.png" width="620" />
</p>

PBKDF2 at 1,000,000 iterations remains available for maximum compatibility. It runs
entirely on WebCrypto and needs no WebAssembly.

### Cipher

<p align="center">
  <img alt="Cipher selection: AES-256-GCM, ChaCha20-Poly1305, or chained" src="docs/screenshots/04-cipher-chained.png" width="620" />
</p>

Chained mode encrypts with AES-256-GCM, then encrypts that ciphertext again with
ChaCha20-Poly1305 under an independent subkey derived via HKDF. This is algorithmic
defence in depth: recovering the plaintext means defeating both constructions, and
neither key is derivable from the other. It reduces reliance on any single cipher —
it is not a quantified guarantee, and it does nothing for a guessable password,
where the KDF is the bottleneck.

---

## Self-describing containers

A KEYM file carries its own parameters. Decryption needs no configuration — you supply
the password, and the container states which KDF, which cipher, and which parameters
were used. Those bytes are authenticated, so they cannot be rewritten to force a
downgrade.

<p align="center">
  <img alt="Decrypting a KEYM container; the format and parameters are read back from the header" src="docs/screenshots/07-decrypt-detection.png" width="620" />
</p>

The readback line above is not a guess. It is the header the file itself declares,
after that header has been verified as additional authenticated data by every AEAD
layer. Flip one bit of it and decryption fails, rather than silently doing something
weaker.

See [`docs/FORMAT-V2-DESIGN.md`](docs/FORMAT-V2-DESIGN.md), with its deltas [`FORMAT-V3-DESIGN.md`](docs/FORMAT-V3-DESIGN.md) and [`FORMAT-V4-DESIGN.md`](docs/FORMAT-V4-DESIGN.md), for the byte-level specification of what the app writes, [`docs/FORMAT.md`](docs/FORMAT.md) for KEYM v1, and [`docs/HOW-IT-WORKS.md`](docs/HOW-IT-WORKS.md) for the diagrams.

---

## Seed-phrase awareness

**Seed Phrase mode** — the first door under the hero, or the third pill above the
text box — gives every word of a 12- to 24-word phrase its own cell. Each word is
checked against the BIP-39 list as it is typed; a prefix completes from the list
(four letters name every word on it); and once the phrase is whole, the checksum is
reported in a sentence. A mistake is named by position and by what it was probably
meant to be — *"Word 7 is not on the list — did you mean worth?"* — never by colour
alone. Only the cell being typed into is readable; the rest stay blurred until you
choose to reveal them.

<p align="center">
  <img alt="Seed Phrase mode: a twelve-cell grid with word 7 flagged, and the status line naming the position and the word meant" src="docs/screenshots/11-seed-mode.png" width="620" />
</p>

The plain text box still recognizes a phrase pasted into it, and says what it found
through its border and a short status — "All words recognised" or "A word isn't
recognised". The wording is kept generic on purpose: a spellcheck result, not an
announcement that the screen is holding a wallet.

<p align="center">
  <img alt="Secret text field reporting BIP-39 validity through its border and a short status" src="docs/screenshots/02-seed-detection.png" width="620" />
</p>

A phrase that is seed-shaped but fails its checksum is reported *before* you encrypt
it, catching a transcription error while it is still fixable, rather than after a bad
backup has been sealed and stored. In Seed Phrase mode the Encrypt button waits for
the checksum, and a phrase that fails it is sealed only after you tick a box
confirming that you checked every word against the original. The confirmation is
for that exact phrase: any edit asks for it again.

Before entering a phrase, open **How to prepare offline** in the red warning.
The standalone prototype shows **How to check this file** instead. Use only
synthetic samples in the unsigned prototype.

For touch entry, choose **Encrypt → Seed phrase**, set the length and tap
**Pick words**. Tap up to four letters, then select the full English word.
The picker skips filled cells. Use the arrows to revisit one and confirm
before replacing it. **Back to grid** discards the unfinished letters and
keeps selected words. The picker cannot protect a compromised device.
Keep your screen and any spoken feedback private.

In **Encrypt → Seed phrase → Import SeedQR**, scan one code with the camera
or choose an image. Standard accepts all five English BIP-39 lengths and
checks the encoded checksum before offering to fill the grid. Choose Compact
only for a known 12- or 24-word binary SeedQR. Compact has no checksum to
verify and unrelated binary data can produce words. Compare every word in
order with your original, then tick the confirmation box in the grid to
enable encryption. The code itself is unencrypted. Keep it private and out of
photo sync. [Formats and limits](docs/design/SEEDQR-IMPORT.md)

On decryption, a recovered seed can be exported as a **Standard SeedQR** for direct
import into Coldcard, SeedSigner, Sparrow, Specter, Krux, Keystone, or Jade.

<p align="center">
  <img alt="Standard SeedQR export dialog, with the QR hidden behind an explicit reveal step" src="docs/screenshots/08-seedqr.png" width="620" />
</p>

Note what this dialog does *not* do: the QR is not rendered until you press Reveal.
Plaintext QR codes are mount-gated and blurred, while ciphertext QR codes are shown
immediately — the interface treats "this pixel pattern is your seed" as a different
category of risk from "this pixel pattern is encrypted".

---

## Dice entropy calculator

Under the Tools tab. It answers one question: how many physical dice rolls do you need
for 128 or 256 bits of entropy?

<p align="center">
  <img alt="Dice entropy calculator showing bits per roll, rolls counted, and progress to target" src="docs/screenshots/09-dice-entropy.png" width="620" />
</p>

Bits per roll is log2(sides); total entropy is rolls times bits per roll. 128 bits is
treated as a floor and 256 bits as the target.

This tool **computes bits — it does not generate seeds**. It exists because hardware
RNGs have failed in the field, and physical dice derive their entropy from mechanics
you can watch rather than from silicon you have to trust. Generate the actual seed
from your recorded rolls on an air-gapped device, using dedicated, audited software.

---

## Encrypted audio carrier

Under the **Audio** tab. It packs an encrypted secret into an audio file that
plays like ordinary music. The bytes packed into the audio are the same KEYM
container the Encrypt tab writes, so Argon2id, AES-256-GCM and the
[independent decryptor](reference/keym2.py) all still apply. This is a carrier,
not a new cipher. Full layout in
[**docs/FORMAT-AUDIO-STEGO.md**](docs/FORMAT-AUDIO-STEGO.md).

<p align="center">
  <img alt="The Audio tab: a warning that this is an encrypted carrier not a hiding place, a carrier picker, a secret to pack in, and a password" src="docs/screenshots/12-audio-stego.png" width="620" />
</p>

- **Pack:** choose an audio carrier and a secret (text or file), set a password,
  and download a WAV that carries the sealed container in the least-significant
  bit of its samples.
- **Unpack:** open that WAV here with the password to recover the secret.
- **Without this site:** `python3 keym2.py decrypt --in keymaker-audio.wav`
  opens the same WAV, and `unpack-audio` writes the container out on its own.
  [docs/RECOVERY.md](docs/RECOVERY.md) has the procedure, and the conformance
  suite holds both readers to the same bytes.

Two things it states plainly, because a security tool should not oversell hiding:

- **A carrier, not a hiding place.** The password is what protects the secret.
  This is **not** steganography: the `KAUD1` header sits at a fixed place in the
  samples and the payload follows it sequentially, so the presence of a payload
  is trivially detectable. It does not conceal *that* a secret exists.
- **Lossless output only.** Input may be MP3, WAV, FLAC or Ogg, but the file you
  keep is a **WAV**. The hidden bit does not survive MP3 or other lossy
  re-encoding, so there is deliberately no carrier-MP3 out.

---

## Full feature list

**Cryptography**

- Argon2id (RFC 9106, via hash-wasm) or PBKDF2-HMAC-SHA-256 at 1,000,000 iterations
- AES-256-GCM, ChaCha20-Poly1305 (RFC 8439), or the two chained with HKDF-derived
  independent subkeys
- Self-describing KEYM v3 container. There are two AADs, not one: the payload is
  authenticated against the 24-byte core header, and each slot's wrap against that
  header plus its own 48-byte prefix. `slot_count` is deliberately in neither, so a
  slot table stays editable by someone holding exactly one slot's secret — and a
  `slot_table_mac` keyed from the master key covers the table as a whole, so an
  edit made *without* any secret is detected and reported. KEYM v4, a padded variant, is written when you ask to hide the size. v1 and v2 containers still open, unchanged
- NFC password normalization, so a password typed in a different Unicode form on
  macOS still decrypts elsewhere — pinned across both implementations by
  conformance vectors covering all four of NFC's mechanisms, and published in
  [§4.1.1](docs/FORMAT-V2-DESIGN.md) so a third implementation can check itself
- Optional key file, usable alongside a password; key files can be generated in-app
  from `crypto.getRandomValues`
- Rejection-sampled generators with no modulo bias: a 32-character random
  password, or a seven-word Diceware passphrase drawn from the EFF Long Wordlist
  (90 bits). An entropy figure is stated only for what Keymaker generated
  itself — a typed password gets "minimum policy met" and nothing more, because
  a string carries no evidence of how it was chosen
- The bundled wordlist is fetched from three independent redistributions that
  must agree, and checksummed against EFF's file in CI rather than trusted

**Files and transport**

- Files and text. Encrypted files use `.keym`; encrypted text is prefixed `keym2:` so
  blobs are self-identifying
- Optional filename obscuring, replacing the name with `keymaker-<random>.keym`
- QR export for encrypted text, SeedQR import and Standard SeedQR export for recovered seeds
- **Encrypted audio carrier**: pack the sealed container into an audio file's sample
  LSBs and recover it (Audio tab). Input MP3/WAV/FLAC/Ogg, lossless WAV out;
  concealment layered on the same crypto, not a replacement for it
- Transparent import of legacy IttyBitz `.ibitz` files and bare IBTZ blobs

**Privacy and operation**

- Static export with a `default-src 'none'` CSP and per-file inline-script hashes
- Installable PWA with full offline support; works air-gapped after first load.
  Every chunk the build emits is precached by the service worker at install, so
  offline does not depend on the browser's own HTTP cache still holding what you
  need days later
- Updates never install themselves over a live page. A new version waits and
  asks; you choose when to reload, because a page may be mid-derivation holding
  key material. The worker also checks *which* page is asking: a GitHub Pages
  project site shares its origin with every other project the same account
  publishes, and only a client under this registration's own scope can promote
  a waiting version
- The Encrypt and Decrypt tabs mask revealed passwords, text and words
  again when the page becomes hidden. A revealed recovery QR closes its
  preview. A short absence keeps the draft. [Session privacy and its limits](docs/design/SESSION-PRIVACY.md)
- A running derivation can be stopped. Slow unlocks are announced before they
  start, priced from the container's own header, so a file that asks for
  minutes of work says so instead of looking frozen
- Use **Privacy** in the header to choose idle lock and clipboard timers
  for this tab. Standard uses 5 minutes and 60 seconds, Enhanced uses
  2 minutes and 30 seconds, and Maximum uses 1 minute and 10 seconds.
  Reloading restores Standard. Keymaker tries to clear the current entry,
  which could erase something copied later. Clipboard history, keyboard
  history and synced copies are outside its reach
- No accounts, no analytics, no fonts or assets from third-party origins

---

## A backup, end to end

[**docs/WALKTHROUGH.md**](docs/WALKTHROUGH.md) is the illustrated version: an
empty browser tab through to opening the file years later with Python and no
website. Every command in it is executed on each change and every screenshot is
generated from the production build, so it cannot quietly stop being true.

---

## Three ways to run this, and what each one costs

They are not the same trust model, and the difference deserves stating plainly
rather than being left in a footnote.

| | What you trust | What it costs |
|---|---|---|
| **Hosted** — [the live site](https://404secnotfound.github.io/Keymaker-v2/) | Whoever serves the bundle, **on every visit** | Nothing. Open a URL |
| **Downloaded and verified** — a [release](https://github.com/404SecNotFound/Keymaker-v2/releases), checked, then served locally | Whoever served it **once**, at a moment you chose and checked | One download, three commands, and re-doing it on upgrade |
| **Built from source** | The toolchain and the source you read | Node, an `npm ci`, and the willingness to read a diff |

**Hosted is the weakest, and it is the default**, because a tool nobody can open
protects nothing. But be clear what it means: the JavaScript is fetched fresh
every time, so a compromise of the host — or of anything between the host and
you — is a compromise of every future session, not only the one it happened in.
Verifying today says nothing about tomorrow's visit.

**Downloaded-and-verified is the real upgrade**, and it is why releases exist.
Unpack the tarball into a new, empty folder, check it, and serve **the folder you
checked**. Do not extract the archive a second time to serve it. The check
covers one folder, and a second extraction can write files the check never saw.

```bash
mkdir keymaker-local &&
tar -xzf keymaker-<tag>.tar.gz -C keymaker-local &&
[ "$(ls -A keymaker-local)" = "keymaker-<tag>" ] &&
[ -z "$(find keymaker-local -type l -print -quit)" ] &&
cd keymaker-local/keymaker-<tag> &&
[ "$(find . -type f | sed 's|^\./||' | LC_ALL=C grep -vxE 'SHA256SUMS(\.sigstore)?|\.nojekyll' | LC_ALL=C sort)" = \
  "$(sed 's/^[0-9a-f]\{64\}  //' SHA256SUMS | LC_ALL=C sort)" ] &&
sha256sum -c --quiet SHA256SUMS
```

Each line must succeed, and the `&&` chain stops at the first one that does not.
The archive must hold exactly one `keymaker-<tag>/` folder and no symbolic link,
the folder must hold exactly the files `SHA256SUMS` lists (plus the manifest, its
signature and `.nojekyll`), and every file must match its hash. Those
tests prove the folder agrees with the manifest inside it. They do not prove the
manifest is ours. The `cosign verify-blob` command printed in the release's
notes does that. **Run it now, in this same folder, and stop if it fails.**
Only then serve it:

```bash
cd .. && mv keymaker-<tag> Keymaker-v2
python3 -m http.server 8000
# then open http://localhost:8000/Keymaker-v2/
```

From then on the code is a file you control: nothing re-fetches it, and an
attacker needs your machine rather than the host.

**Do not open `index.html` directly from disk.** The release is built for the
path it is served from, so its scripts and stylesheets are referenced
absolutely — from a `file://` URL those resolve against the filesystem root and
every one of them 404s. The page still renders, because the HTML shell is
static, and it renders convincingly: heading, password box, Encrypt button, the
lot. None of it is wired up, because no JavaScript loaded. It cannot encrypt
anything, and it does not say so. The nested folder above exists precisely so
the `/Keymaker-v2/` prefix resolves; serving the extracted folder directly at
the server root fails the same way.
[docs/VERIFYING.md](docs/VERIFYING.md) has the commands, and the in-app
[verify page](https://404secnotfound.github.io/Keymaker-v2/verify.html) prints
them filled in for the build in front of you.

The **Download for offline use** control in the app's top bar opens a short dialog
with links to the latest release, to the verification steps and to this section.
It points at the procedure above. The separate [single-file study](offline/README.md)
is an unsigned local prototype for synthetic samples only.

**Built-from-source removes the last party**, at the cost of trusting Node and
the dependency tree instead. The build is reproducible and CI enforces that, so
there is also a fourth posture — build it, compare your manifest to the
deployment's, and keep using the hosted one having *checked* it rather than
adopted it.

None of the three protects a compromised device. That is the next section.

---

## Security model

**What has been reviewed, and by whom.** Everything in this table is a claim
this project makes about its own code, so the scope of review is part of
reading it. [`SECURITY-AUDIT.md`](SECURITY-AUDIT.md) is a self-review, not an
independent audit. It is real and found real defects. Its scope line is *the KEYM v1 container, `src/lib/keymaker-crypto.ts`,
the encryptor UI, the dice entropy tool, the CSP build pipeline, and CI.*

**The container format this app writes today is not in that scope.** KEYM v2,
v3 and v4, the authenticated slot table, v4's padded payload, Shamir share sets,
passkey slots, paper parts, the audio carrier and the self-extracting page all
came later. Parts of it have been through the project's own review passes, and those
findings are fixed, tested and traceable in the commit history, though nothing
here records one for v4. None of it appears in that document, and no audit has
been scoped to it.

If you are deciding whether to trust a seed phrase to this, weigh that before the
test counts. A large suite written by the same people who wrote the code is
evidence about care, not about independence.

| Property | Strength of guarantee |
|---|---|
| Data never leaves the device | **Auditable, not structural.** There is no telemetry and no code that transmits anything; the build is reproducible and the manifest signed, so you can confirm that rather than trust it. The CSP raises the cost — `connect-src 'none'` blocks `fetch`, XHR, WebSocket, EventSource and `sendBeacon` — but it does not make transmission impossible: `img-src 'self'` alone lets a URL carry data off the page, and a `<meta>` policy does not reach Web Workers at all. [What the policy does and does not do](docs/HOW-IT-WORKS.md#what-the-csp-does-not-do). |
| Header cannot be downgraded | **Cryptographic, with one stated exception.** Every AEAD layer authenticates the header: the payload against the 24-byte core header, each slot's wrap against that plus its own 48-byte prefix. `slot_count` is deliberately in neither, so that a slot table stays editable by someone holding exactly one slot's secret — see [§1.2](docs/FORMAT-V3-DESIGN.md). Everything else is covered, and the slot table is covered separately by `slot_table_mac` — see the next row. |
| The list of unlock methods cannot be edited behind your back | **Detected, not prevented — for v3 containers.** Anyone holding the file can delete a slot; the format cannot stop them, and the loss is silent to everyone except the person whose recovery method vanished. What v3 adds is a `slot_table_mac` keyed from the master key: on unlock the app recomputes it and tells you if the list has changed. It still gives you your data — a warned backup beats a lost one — and it will **not** make any further change to a list that failed the check, because re-signing an altered list would destroy the very evidence it just reported. v1 and v2 containers carry no MAC, so nothing is claimed about theirs. [§5](docs/FORMAT-V3-DESIGN.md) |
| Old files keep opening | **Tested.** Fixture corpus from prior releases, gated in CI. |
| Wrong password indistinguishable from corruption | **By design.** Errors are generic, to avoid an oracle. |
| Key material is wiped | **Best-effort.** Buffers are zero-filled; the JavaScript GC may retain copies. |
| A hostile container cannot burn your CPU unannounced | **Disclosed, not refused.** Unlocking derives a key for every password slot in turn, before anything is authenticated. §6 bounds each slot and caps the count at 8, so the total is bounded — but high: measured at 41 s for eight Argon2id slots at the ceiling and 315 s for eight PBKDF2 ones. The app cannot refuse such a file without also stranding a conforming backup, so it prices the header before starting, says how much longer than usual it will take, and gives you a **Stop** button that terminates the derivation and keeps what you typed. |
| Recovered plaintext on disk | **Enforced for `--out`, and only there.** `reference/keym2.py` writes decrypted output at `0600` and narrows an existing file to match, so a recovery on a shared machine is not readable by other accounts. Redirecting stdout instead hands file creation to the shell, which uses your umask — usually world-readable. |
| Clipboard is cleared | **Best-effort, and only the current entry.** The browser may refuse the write. More importantly, clipboard *history* — Windows Win+V, a clipboard manager, phone keyboard history, cloud clipboard sync — keeps its own copy that no website can reach or even detect. If you copy a seed phrase on a machine with history enabled, treat it as still there. |
| A backup too big for the app is not a lost backup | **Bounded by this build, not by the format.** Where a browser has a save dialog and a worker (desktop Chromium, such as Chrome and Edge), it encrypts a file of up to 1 GB straight to a file you choose, and opens a KEYM v2 or later backup of up to 1 GB in two steps, a password check and then "Save decrypted file…", saving it to a file you choose. Everywhere else a browser tab holds the container and the recovered file at once, so the app stops at 100 MB: Firefox and Safari have no save dialog and stay there, and so do KEYM v1 and IttyBitz files, which are one block by format. Verify only checks a backup of up to 1 GB in any browser with a worker. §5's chunking means the format has no size limit, and `reference/keym2.py` has none of its own, but it reads the whole file into memory: measured on one machine (4 cores, 15 GB of RAM), a 1 GiB backup needed about 4.1 GiB and a 150 MiB backup about 640 MiB, roughly four times the file. That is why the app stops at 1 GB. A container above what the app can open is refused with the command that opens it, rather than being told to pick a smaller file, which is not a thing you can do to a backup. Nothing is saved until the file is complete, and a stopped or failed save may leave an empty or partial temporary file where you chose to save. |

### What this does not protect against

Keymaker protects **data at rest**. Named plainly, because a vague disclaimer is
a way of not saying anything:

- **A compromised device.** Malware, a keylogger, or a hostile OS sees the
  plaintext and the password as you type them. No web app can fix this, and one
  that implied otherwise would be lying.
- **A malicious browser extension.** Extensions run inside the page's origin
  with permission to read the DOM. The CSP does not apply to them. An extension
  with access to this tab can read a secret before it is ever encrypted.
- **The clipboard.** Copying a container or a password puts it somewhere every
  other app on the machine can read, and on some platforms somewhere it syncs to
  other devices. Keymaker clears its own copies on a timer, but the browser can
  refuse, and anything that read it in the meantime already has it.
- **Someone looking at your screen.** Secret fields blur by default and reveal
  toggles exist for that reason, but a shoulder, a webcam and a screen-recorder
  all defeat it.
- **How long your plaintext is.** A v3 container (what the app writes today)
  is not padded, and the final chunk is not padded either, so its length
  reveals the plaintext's length *exactly* — overhead is a constant, and one
  more byte in gives one more byte out. Not "to within a chunk": byte for
  byte. If the mere *size* of what you are protecting is sensitive — which
  document, which of two possible answers — that leaks regardless of the
  cipher. This is stated in [§8 of the format design](docs/FORMAT-V2-DESIGN.md).
  [KEYM v4](docs/FORMAT-V4-DESIGN.md) pads the payload so the length says only
  which bucket the plaintext is in, and everything up to 248 bytes is the same
  size; `keym2.py encrypt --pad` and the app's *Hide the size of what is inside*
  switch write it, and it is opt-in because it costs bytes, and on paper bytes
  are symbols. Padding is not deniability: the file
  is still plainly a backup.
- **An older copy after a slot is removed.** Removing a slot or changing a
  password edits one file and keeps the same master key. A copy made earlier
  still opens with the old secret, and that copy's master key also opens the
  current file. To cut off a former secret for new content, decrypt and
  encrypt into a fresh container
  ([format design §5.3](docs/FORMAT-V3-DESIGN.md)).
- **A weak password.** Argon2id makes guessing expensive; it cannot make a
  guessable password unguessable.
- **Forgetting the password.** There is no reset, no recovery email and nobody
  to call. This is the failure that actually happens.

For the highest-value secrets, run a
[verified download](#three-ways-to-run-this-and-what-each-one-costs) offline, on
a machine that never rejoins a network.

### Quantum computers

The short version: **a quantum computer does not give an attacker a way into a
Keymaker container that they do not already have.** The long version is worth
writing down, because "post-quantum" is now a marketing word and the honest
answer here is unusually simple.

**There is no public-key cryptography in a container.** Not weakened, not
hybrid — absent. The whole path is:

| Step | Primitive |
|---|---|
| Passphrase → key | Argon2id, or PBKDF2-HMAC-SHA-256 |
| Slot secret → key | HKDF-SHA-256 |
| Key wrapping, payload | AES-256-GCM, ChaCha20-Poly1305, or both chained |

No RSA, no elliptic curves, no Diffie-Hellman, no key exchange, no signature.
There is nothing in the file whose security rests on factoring or discrete
logarithms, which is the entire class of thing Shor's algorithm breaks. That is
checked by a test, not guaranteed by one:
`tests/browser/no-asymmetric-crypto.spec.ts` looks for those primitives in
every module the app reaches, found by following its imports, and again in the
built site. It also confirms that `@noble/post-quantum`, a development
dependency used only by a signature verifier script, and `@noble/curves`, which
it pulls in, are not part of a production install. A hit fails the suite that
gates a deploy. A pattern check catches the way such code is normally
written. It is not a proof that nothing could slip past it.

**Harvest-now-decrypt-later does not apply to the container file.** That attack
works by recording a public-key key-exchange today and breaking it once a
quantum computer exists, which retroactively reveals the session key. There is
no key exchange in the file to record. A container recorded today yields the
same thing in 2050 that it yields now: ciphertext under a key derived from a
passphrase.

Passkey slots carry one caveat this repository cannot settle. The slot's key is
derived from a 32-byte secret the authenticator computes (WebAuthn PRF); the
file holds a salt and the wrapped key, never that secret. But the secret has to
reach the browser, over CTAP's hmac-secret exchange from a security key or the
hybrid transport from a phone, and a synced passkey travels through the
vendor's sync. As far as we can tell those channels use classical key
agreement, and how each platform does it has not been verified here. If one were
recorded and later broken, someone who also held the container could open that
slot.

**Grover's algorithm is the one that does apply, and it is survivable.** It
gives at most a square-root speedup on brute-force search, which halves an
effective key length. AES-256 and ChaCha20-Poly1305 therefore retain roughly
128-bit strength — comfortably sufficient, and the reason NSA's CNSA 2.0 asks
for AES-256 rather than a new cipher. Nothing in the symmetric layer needs to
change.

Where Grover does bite is your passphrase, because that is the actual key: a
square-root speedup on guessing halves its effective entropy. That is not a new
weakness so much as the existing one, restated — a weak passphrase was always
the way in, and it stays the way in. It is why the app enforces a floor, ships
a [CSPRNG passphrase generator](#two-ways-to-get-a-password-you-can-trust) and a
[dice calculator](#dice-entropy-calculator), and why Argon2id is the default:
a memory-hard derivation raises the cost of each guess, quantum or not. Running
Argon2id in superposition over 64 MiB of state is far harder than the bare
square-root figure suggests, so treat the halving as a conservative bound.

**SHA-256, not SHA-384.** CNSA 2.0 specifies SHA-384, and this uses SHA-256 in
HKDF and PBKDF2. The relevant property here is pseudorandomness of a 256-bit
output, not collision resistance of the hash, so the binding constraint remains
the 256-bit key rather than the digest. Stated because someone arriving from
CNSA 2.0 will look for it.

**Quantum key distribution is irrelevant here, and that is not a dodge.** QKD
secures a key exchanged between two endpoints over a dedicated link. Keymaker
has no peer, no session and no channel — `connect-src 'none'`, a static export,
and a file you carry away yourself. There is nothing for QKD to secure.

**What would change this.** If Keymaker ever gains encrypt-to-a-public-key
recipients — an age-style "encrypt this for someone else's key" — that *would*
introduce an asymmetric layer, and it would need to be hybrid
(X25519 + ML-KEM) from the first release, because it is exactly the
harvest-now-decrypt-later shape that does not exist today. No such feature is
planned here; this is written down so the condition is on record rather than
rediscovered later.

**How this maps to the NIST post-quantum standards.** ML-KEM (FIPS 203) and
HQC are key-encapsulation mechanisms. There is no key exchange in a
container, so neither applies, and the recipient-mode condition above is
where ML-KEM would enter. ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) are
signature schemes. There are no signatures in a container either. The
signatures this project does produce are around it. Every deployment and every
release signs its `SHA256SUMS` through Sigstore, and each release carries a
build attestation. An SLH-DSA signature over a short release statement, which names the tag, the commit and the SHA-256 of both `SHA256SUMS` and the tarball, has been designed and approved, and its verifier is in this repository. No signing key exists yet, so nothing signs a release with it (see [docs/PQ-RELEASE-SIGNATURE.md](docs/PQ-RELEASE-SIGNATURE.md), section 11).
FN-DSA is not used.

One thing genuinely is quantum-vulnerable, and it is not the container:
**release signatures**. Sigstore signs `SHA256SUMS` with ECDSA, under roots
that stay trusted for years. A quantum computer cannot change what a signature
you already checked was signed over. What it could do is forge a valid-looking
signature over altered bytes presented as a release that already exists, and
anyone verifying that release for the first time afterwards would accept it.
Nothing secret is revealed, so this is not harvest-now-decrypt-later, but it is
the case that matters here: this project asks you, and whoever inherits your
backup, to verify downloads years from now. The defence needs no key and works
today. Verify a release now, record the SHA-256 of its `SHA256SUMS`, and keep
that hash with the recovery kit (see [docs/RECOVERY.md](docs/RECOVERY.md)). A
hash written down today cannot be forged later by breaking a signature.

If a release includes `RELEASE-STATEMENT.ots`, you can also
[check when the release bytes existed](docs/RELEASE-TIMESTAMPS.md).
This optional check runs outside the app and covers the release archive
and manifest. It never requires a backup, seed phrase or wallet.

Report vulnerabilities via the contact in [SECURITY.md](SECURITY.md).

---

## Run it locally

Requires Node.js 22.22.2 or a later 22 release, 24.15.0 or a later 24 release, or 26 and later. That is the range the dependency tree declares (the Sigstore packages set it), not a preference. CI runs the newest Node.js 22, and one reproducibility job also runs Node.js 24.

```bash
npm ci                    # reproducible install from the lockfile
npm run dev               # development server on :9002
npm run build             # static export to out/, with CSP hash post-processing
npm run typecheck         # the app, then the test suites and the conformance bridge

npm run test:crypto       # frozen IBTZ core — the legacy decryption contract
npm run test:keymaker     # container suite — round-trips, tamper rejection, fixtures
npm run test:keym2-dispatch  # version routing: v1 unchanged, v2 onward routed, failures generic
npm run test:keym2-stream    # the streaming core: sink order, ownership, commit only once drain resolves
npm run test:calibration  # the Argon2id cost the device measures, against synthetic devices
npm run test:fuzz         # malformed containers against the v1 parser
npm run test:fuzz2        # the v2 surfaces: slot table, armor, shares, self-extract
npm run test:fuzz3        # the v3 slot table — every covered byte must be reported
npm run test:shamir       # the Shamir core under a hostile caller, not a typo
npm run test:browser      # the built export, in a real browser (needs build)
npm run test:conformance  # cross-test vs the independent Python reference
npm run test:conformance2 # ...and the same for v2, v3 and v4, byte for byte
npm run test:properties   # both readers on generated inputs, from a printed seed
npm run test:containers   # both readers on generated and damaged containers, from a printed seed
npm run test:stress       # the fuzzers and property tests for a set time, from one printed seed
npm run test:vectors      # both readers against the published vector pack in docs/vectors
npm run test:keym2        # the Python reference against itself
npm run test:recovery     # the documented recovery procedure, end to end

# Focused suites, each holding one defect class fixed
npm run test:wordlist             # the bundled EFF list against EFF's own checksum
npm run test:password-policy      # the advisory password floor accepts and refuses the right secrets
npm run test:access-policy        # every way in the form describes opens a real container, and no other does
npm run test:verify-transport     # a verify sends back a byte count, never the plaintext, for every format
npm run test:worker-stream        # a file streamed through the worker: chunks in order, at most 4 un-acked; a decrypt's drain never ends in success for a bad or cut backup
npm run test:save-target          # each browser's file limits, and a streamed save is never reported saved before it is
npm run test:self-test            # the startup self-tests run every published primitive vector, and each primitive corrupted fails them by name
npm run test:slot-transaction     # a new backup's ways in are written in one operation, deriving the password once
npm run test:kdf-memory           # an Argon2id slot the device cannot allocate is reported as that, never as a wrong password; a write says nothing was written
npm run test:backup-workflow      # a stale job cannot restore a success state; no step is shown done without evidence
npm run test:recovery-envelopes   # KMPART2 names a corrupt part, a truncated tail, a mixed set
npm run test:passkey-binding      # passkey enrolment's second tap is bound to the credential it made
npm run test:secret-erase         # the page's key-file buffer is erased after a worker encrypt
npm run test:secret-erase-core    # the crypto core, and the worker's open decrypt session, erase their own copies of a secret
npm run test:encrypt-input-erase  # the plaintext buffer is erased on the no-worker fallback
npm run test:dearmor-whitespace   # armor ignores exactly the characters keym2.py ignores
npm run test:audio-wav-bounds     # a truncated WAV is a typed error, never a RangeError
npm run test:audio-malformed      # every malformed audio carrier is refused as a typed error
npm run test:audio-decode-scale   # a carrier decoded through Web Audio comes back sample-exact
npm run test:audio-wav-depths     # a WAV carrier at any common depth, at its own sample rate
npm run test:sw-precache          # the service worker precaches a fresh shell and the whole kit
npm run test:camera-progress      # the camera scanner's rule for when enough has been read
npm run test:worker-protocol      # the crypto worker answers every message, malformed ones included
npm run test:worker-build         # the page uses only the crypto worker built beside it, and only the answer to the request it sent
npm run test:printout-check       # "Check this printout" says whether each code is from this backup
npm run test:seal-verdict         # "sealed" needs the whole egress directive set, not connect-src
npm run test:seed-seal-gate       # a seed phrase whose checksum fails is sealed only once confirmed
npm run test:seed-paste-guard     # a paste does not replace part of the seed grid and keep the rest
npm run test:csp-egress           # the build refuses a page whose CSP leaves an egress path open

# Release and documentation gates
npm run test:release-notes        # release notes stay generated from docs/VERIFYING.md
npm run test:release-timestamp    # refuse pending or mismatched release proofs without going online
npm run test:release-recipe       # VERIFYING.md's release rebuild recipe sets what release.yml sets
npm run test:readme-local-recipe  # the README local-serving recipe puts index.html where its URL points
npm run test:offline              # after build:offline, test file recovery and refusal in three browsers
npm run test:offline-ui           # check standalone seed entry, privacy and Python recovery (see offline/README.md)
npm run test:offline-release      # after build:offline, rehearse offline packaging and signature checks
npm run test:release-gate         # deploy and release wait for every suite before signing
npm run test:reproduced-manifest  # the sign job refuses a manifest no other runner reproduced
npm run test:screenshots          # every README and walkthrough screenshot is one width
npm run test:pq-signature         # the SLH-DSA verifier accepts and rejects what it should, tarball contents included
npm run test:verify-manifest-sigstore  # the manifest signature check refuses look-alike identities and attestation bundles
npm run test:pq-statement         # the Python reference for the release statement builds and refuses what it should
npm run test:pq-parity            # Python and JavaScript emit the same statement bytes and reject the same inputs
npm run test:readme               # this list covers package.json, and the audit scope under Security model is current

# Against the built export (npm run build first)
npm run test:verify-recipe  # VERIFYING.md's mirroring recipe, executed against out/
npm run test:palette        # every painted colour is one the design system names (needs a browser)
npm run test:icons          # every icon is a size the design system names (needs a browser)

# Regenerating brand artifacts (after a palette, logo or hero-plate change)
node scripts/make-icons.mjs    # the PWA icons, from public/logo.svg
node scripts/make-og-card.mjs  # the social card, from scripts/og-card-template.html

```

That list is not maintained by hand. `npm run test:readme` fails if
`package.json` gains a `test:` script this section does not mention. It is the
same drift that let RECOVERY.md claim the app wrote v2 for as long as v3 had
been the default, and a list of commands nobody re-checks is a list that
quietly stops being true.

The browser suite runs against whichever layout it was built for. CI builds and
serves it the way `deploy.yml` does, under `/Keymaker-v2/`; locally it defaults
to the root so no environment is needed. To reproduce the deployed layout:

```bash
KEYMAKER_BASE_PATH=/Keymaker-v2 npm run build
KEYMAKER_BASE_PATH=/Keymaker-v2 npm run test:browser
```

`test:browser` needs `npx playwright install` once. `test:conformance` needs
`pip install -r reference/requirements.txt`.

Both must be set together: `output: 'export'` always writes to `out/`, so
whichever build ran last is what gets served, and a base-path run against a root
build fails loudly rather than testing the wrong thing. The root layout is what
a custom domain, an unpacked release archive or a file on disk gives you; the
base path is the subdirectory GitHub Pages actually serves from, a different set
of asset URLs, and until recently the one layout never loaded in a browser.

CI installs the oracle from `reference/conformance-requirements.txt` instead —
the same versions, resolved to their full transitive closure and pinned by
sha256, so the implementation the byte-equality suite checks against is the
audited code rather than whatever the index served that morning.
`requirements.txt` stays hash-free on purpose: it ships in the in-app recovery
kit, and hash-checking mode turns a wheel it has not heard of into a hard stop
for the one person who cannot debug it. Regenerate the pinned file with
`python3 scripts/pin-conformance-deps.py`; the conformance job runs
`--check` and fails if the two disagree.

`npm run build` produces a fully static `out/` directory. Serve it from any static
host, or open it from disk on a machine with no network connection.

---

## Test it yourself

You do not have to take the test counts in this README on trust. One command runs the project's randomised tests on your own machine, for as long as you choose, from a seed it prints first.

```bash
npm ci
pip install -r reference/requirements.txt
npm run test:stress                                  # a random seed, for 10 minutes
npm run test:stress -- --seed 12345 --duration 30m   # a seed and a time you choose
```

It needs a Node.js version in that range (see Run it locally) and Python 3.10 or newer.

The run first prints its seed. It then runs the three fuzzers (`npm run test:fuzz`, `npm run test:fuzz2` and `npm run test:fuzz3`), the property tests (`npm run test:properties`) and the container differential (`npm run test:containers`) once in full, the same checks CI runs, and spends the rest of the time on fresh rounds of generated inputs drawn from that seed. Before any of that it checks that the same seed gives the same inputs and that a different seed gives different ones. The fuzzers hand damaged containers, armor, shares and paper parts to the app's own code and check that each one is refused cleanly and quickly, or opens to exactly what was sealed. The property tests give the same generated text to the app's code and to the separate Python reference in `reference/keym2.py`, and check that the two give the same answer, and the answer the format document requires. The container differential does the same with whole containers. It writes real ones, damages them, and gives each to both readers.

A run ends with one line that says PASS or FAIL, and exits with status 0 on a pass and 1 on a failure. If anything fails, it prints a command that replays exactly the inputs that failed, with the seed in it. Please send that command, the commit you tested and the output. If it could be a security problem, report it privately as described in [SECURITY.md](SECURITY.md). Otherwise open an issue.

**What a pass shows.** The TypeScript the app runs and the Python reference agreed with each other, and with the specification, on every input the run tried. The parsers refused every damaged input they were given without crashing or hanging. A longer run, or another seed, tries more inputs. [docs/STRESS-RUNS.md](docs/STRESS-RUNS.md) records runs that passed, with the seed of each.

**What a pass does not show.** It does not show that the cryptographic design is sound, or that the code is free of timing or other side channels. It does not test the libraries underneath (WebCrypto, hash-wasm, @noble/ciphers, and Python's cryptography and argon2-cffi). It says nothing about inputs it did not try, about your browser, or about whether the page you load was built from this code, which [docs/VERIFYING.md](docs/VERIFYING.md) covers. Both implementations come from the same project, so a misreading of the specification that both share would still pass.

This is a best-effort project. Keymaker has had no independent audit. [`SECURITY-AUDIT.md`](SECURITY-AUDIT.md) is the project's own review of the v1 core and the app shell, and [`SECURITY-AUDIT-ITTYBITZ-2026-04.md`](SECURITY-AUDIT-ITTYBITZ-2026-04.md) is a historical review of the IttyBitz code this project was forked from, covering only its legacy core. The software comes with no warranty, as its GPL-3.0 license says. Run these tests, read the code and the format document, and do your own checks before you trust it with anything you cannot afford to lose.

---

## Recovering a file without Keymaker

A backup is only as durable as your ability to open it. If this app is gone,
unreachable, or you no longer trust the copy in front of you, your data is
still recoverable — the format is specified, and a second implementation of it
ships in this repository.

```bash
pip install cryptography argon2-cffi                  # or: -r reference/requirements.txt

python3 reference/keym2.py inspect --in backup.keym   # what is this file?
python3 reference/keym2.py decrypt --in backup.keym   # prompts for the password
```

No browser, no Node, no npm, no network. `inspect` reports the container's KDF,
cipher, and whether a key file is needed **without** asking for a password.
`reference/requirements.txt` pins the versions these scripts are tested
against, and CI runs those exact versions only. The format uses standard
primitives and nothing specific to either library, so a newer release should
work, but that is an expectation, not something a test checks. The frozen
fixtures in `scripts/fixtures/keymaker/` are how to check a different version
yourself.

**What it does so a recovery does not leak what it just recovered.** With
`--out`, the plaintext is written `0600` — owner only — and an existing
file at that path is narrowed to match rather than keeping the permissions it
already had. That covers `--out` and nothing else: redirect stdout instead
(`decrypt --in backup.keym > seed.txt`) and the *shell* creates the file, at
your umask, which on most systems is world-readable. Separately, passing a
secret as an argument — `--password`, `--share`, `--prf-output` — prints a
warning, because an argument sits in your shell history and was visible in the
process list to every other account on the machine while the KDF ran. Prefer
the interactive prompt, or `--shares-from` with a file only you can read.

**What it does so a recovery cannot overwrite the backup it is reading.** Both
scripts write `--out` to a temporary file next to it (`.keym-<random>.tmp`,
readable only by you) and rename that into place when it is complete, so an
existing file at `--out` is never left half-written: a full disk, an error or a
single Ctrl-C leaves it as it was and removes the temporary file. If the run is
killed (SIGTERM, SIGHUP, SIGKILL, power loss) or interrupted twice, a file named
`.keym-<random>.tmp`, mode 0600, may remain beside the output and may hold
plaintext; delete it. They refuse an `--out` that is the same file as `--in`,
`--key-file`, `--shares-from` or a standard input redirected from a file that the command
reads; a standard output or standard error redirected to one of those files; and
an `--out` that is the same file as a redirected standard output or error. When
standard error is one of those files the refusal goes to standard output rather
than into it. A standard input redirected from a file is compared only with
`--out`, standard output and standard error, so `--key-file K --out Y < K` is
not refused. They do not detect a pipe:
`cat backup.keym | python3 keym2.py decrypt --out backup.keym` hands the script
no file name to compare, so write the output to a new name. The directory of
`--out` must be writable and searchable; it need not be readable.

**Two scripts, because there are two container generations.** The app writes
**KEYM v3**, and `keym2.py` reads v4, v3 and v2 alike — one command, whichever
year your backup is from. Backups older than that are **v1** and need `keym.py`;
neither script reads the other's format, and the one that refuses is telling you
which you have.
[docs/RECOVERY.md](docs/RECOVERY.md) is the printable procedure, and
[docs/WALKTHROUGH.md](docs/WALKTHROUGH.md) walks the whole path with pictures.

[`docs/RECOVERY.md`](docs/RECOVERY.md) is the full procedure, written to be
printed and stored alongside your backups. `npm run test:recovery` executes
those instructions on every push, so the page cannot quietly stop being true.

This is the point of specifying the format in writing (FORMAT.md for v1, FORMAT-V2-DESIGN.md and its v3 and v4 deltas for the rest) and building a second implementation from that text alone: your data depends on
a documented format, not on one program continuing to exist.

---

## Publishing

The **Launch the app** link at the top points at GitHub Pages. Every merge to
`main` publishes via [`.github/workflows/deploy.yml`](.github/workflows/deploy.yml);
the workflow can also be run by hand from the Actions tab to redeploy without a
new commit. Enabling it once, on a fresh clone or fork, is
**Settings → Pages → Source: GitHub Actions**.

A Pages project site is served from `/Keymaker-v2/` rather than the domain root, so
the deploy builds with `KEYMAKER_BASE_PATH=/Keymaker-v2`. Without it the exported
HTML would request its assets from the root and serve a blank page. The service
worker derives its own scope from where it is served, so it needs no configuration.

The browser job builds and serves that layout, and `tests/browser/base-path.spec.ts`
checks that no URL the export declares or requests escapes the prefix. It exists because the failure is quiet: a missing asset here
does not produce an error page, it produces a page that renders correctly and
cannot encrypt — and a `crypto-worker.js` that 404s falls back to running the
derivation on the main thread without reporting anything at all. The gate reads
the base path out of `deploy.yml`, so moving the deployment moves the test with
it instead of leaving it green and pointed at the old path.

To host somewhere else — a custom domain, Netlify, Vercel, an internal server —
build without `KEYMAKER_BASE_PATH` and upload `out/`. Nothing in the app assumes a
particular origin.

Because Keymaker does all its work in the browser, **whoever serves the bundle is
the trust anchor.** For high-value secrets, prefer a copy you built and verified
yourself, kept offline.

You no longer have to take that on trust, though. Every deployment publishes a
`SHA256SUMS` manifest of the exact bytes it served, signed with Sigstore by the
deploy workflow's own identity — no long-lived key to leak, and verification
asks "did *this repository's workflow* sign this", not "do you trust this key".
And the build is reproducible: rebuild the commit yourself and the manifest
matches. CI enforces that on two axes — twice on one runner, and again on
separate runners with a different checkout path and a different Node major —
because "the same command twice in the same container" is not the claim you
need. [What that does and does not cover](docs/VERIFYING.md#what-reproducibility-is-actually-checked-against)
is stated exactly; a different OS or CPU architecture is not enforced.

Those are two different claims and both matter. The signature says the manifest
is the one CI produced, and `sha256sum` says the files you downloaded match it.
The rebuild says that artifact matches the source you can read. See
[`docs/VERIFYING.md`](docs/VERIFYING.md). The file check needs nothing but
`sha256sum`, and the signature check needs the signer identity from somewhere
other than the site.

The Argon2id suite is deliberately slow. It runs real memory-hard derivations across
every KDF and cipher combination, and takes a few minutes.

---

## Documentation

| Document | Contents |
|---|---|
| [`docs/HOW-IT-WORKS.md`](docs/HOW-IT-WORKS.md) | Architecture and data flow, with diagrams |
| [`docs/FORMAT.md`](docs/FORMAT.md) | Normative KEYM v1 byte-level specification |
| [`docs/FORMAT-V2-DESIGN.md`](docs/FORMAT-V2-DESIGN.md) | Normative KEYM v2 specification — still read, no longer written |
| [`docs/FORMAT-V3-DESIGN.md`](docs/FORMAT-V3-DESIGN.md) | Normative KEYM v3 specification, a delta on v2 — the format the app writes today |
| [`docs/FORMAT-V4-DESIGN.md`](docs/FORMAT-V4-DESIGN.md) | Normative KEYM v4 specification, a delta on v3 — a padded payload, written on request |
| [`docs/FORMAT-AUDIO-STEGO.md`](docs/FORMAT-AUDIO-STEGO.md) | The KAUD1 encrypted audio carrier layout: packing a container into audio, with a diagram |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | Phased plan: what ships next, and what was cut |
| [`docs/VERIFYING.md`](docs/VERIFYING.md) | Checking that the site you loaded is the code you read |
| [`docs/STRESS-RUNS.md`](docs/STRESS-RUNS.md) | Dated record of stress runs that passed, with the seed of each |
| [`docs/WALKTHROUGH.md`](docs/WALKTHROUGH.md) | A backup end to end, illustrated — first encryption through to recovery |
| [`docs/RECOVERY.md`](docs/RECOVERY.md) | Opening a backup without Keymaker — printable |
| [`reference/README.md`](reference/README.md) | Independent Python implementation, and why it exists |
| [`SECURITY.md`](SECURITY.md) | Threat model and vulnerability reporting |
| [`SECURITY-AUDIT.md`](SECURITY-AUDIT.md) | Self-review of the v1 core and the app shell. Read its scope line, it predates the v2, v3 and v4 format |
| [`SECURITY-AUDIT-ITTYBITZ-2026-04.md`](SECURITY-AUDIT-ITTYBITZ-2026-04.md) | Historical IttyBitz audit — legacy core only |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history |

---

## Attribution and license

Keymaker is a fork of [IttyBitz](https://github.com/seQRets/ittybitz) by seQRets,
licensed GPL-3. The cryptographic design — Argon2id, chained AEAD ciphers, the
self-describing authenticated container, and the dice entropy calculator — is ported
from the Morpheus project.

The in-app offline download control and several roadmap ideas (Phase 10 in
[docs/ROADMAP.md](docs/ROADMAP.md)) were inspired by
[EntropyLab](https://github.com/OogaBoogaX/entropylab), which is released into the
public domain. No code was taken from it.

[Superbacked](https://github.com/superbacked/superbacked) by Sun Knudsen
inspired the spare-copy workflow, paper capacity preview and printer test.
Keymaker implements these features independently, using its own backup format.

Licensed under the **GNU General Public License v3.0**. See [LICENSE](LICENSE).
