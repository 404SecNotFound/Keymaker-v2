# KEYM v2 — Container Format Specification

**Status. Shipped and frozen.** This is the normative specification of the KEYM v2 container. The application wrote v2 from Phase 3 until v3 replaced it, and it still reads v2. `encryptContainer()` in
`src/lib/keymaker-crypto.ts` is the writer every UI path reaches, and it
dispatches to `encryptKeym2()`; nothing under `src/components`,
`crypto-worker.ts` or `crypto-client.ts` calls the v1 writer any more. The footer and `/verify` both name the format the build writes, which is
now **v3** — see [FORMAT-V3-DESIGN.md](FORMAT-V3-DESIGN.md). Everything below
still describes v2, and v3 is written as a delta on it, so this document
remains the base both implementations are read against. `reference/keym2.py`
implements this document independently — written from it alone, before any
TypeScript existed, which is the order that makes the *specification* the thing
under test. It found gaps in the document, eight so far, listed in §11.

`encryptData()` still produces v1 and is deliberately kept, for one reason
given in full at its definition: `reference/crosstest.py` has to be able to
*construct* v1 containers in order to prove the v1 reader still opens them. It
is not reachable from the product.

**The file keeps its `-DESIGN` name on purpose.** That path is printed on every
paper vault (`src/components/paper-vault.tsx`) and inside every self-extracting
page (§7.2), so vaults already in the world point at it. Renaming the file would
make a printed recovery document cite something that does not exist, and a
recovery document that sends its reader to a dead path is the one class of
change this format is not allowed to make. The name is now historical; the
contents are normative.

**Amended once, for multi-slot envelope keys.** The first draft derived the AEAD
key straight from the KDF output. [ROADMAP.md](ROADMAP.md) §Phase 3 required
otherwise — a random master key per container, wrapped independently by
passphrase / key-file / passkey-PRF / Shamir slots — and warned that adding it
later would mean a *second* format migration. The two documents disagreed; this
one was wrong. The amendment landed while **nothing had yet written a v2
container**, which was the last moment it could: §3, §4 and §5.3 changed
substantively, and §11.1 records what that cost, including the part of §3.1's
argument it destroyed.

That window is shut. This document existed to be argued with on paper first,
because a wire format is the one part of this project that cannot be revised
once users have files in it — and they do now. What is written here is what
their containers contain. §9 states the freeze; §11 records what the second
implementation found before it took effect.

[FORMAT.md](FORMAT.md) remains the normative specification of KEYM v1.
**KEYM v1 must remain readable exactly as it is today**, and the frozen fixture
corpus in `scripts/fixtures/keymaker/` is append-only, so nothing here changes
how a v1 container is parsed or decrypted.

## 1. Why a new version at all

Six items, three of them carried over from
[SECURITY-AUDIT.md](../SECURITY-AUDIT.md#remaining-work).

| # | Problem | Source |
|---|---|---|
| 1 | `password_bytes \|\| keyfile_bytes` is an ambiguous encoding of two secrets | KM-05 (Low, deferred) |
| 2 | A 100 MB key file becomes a 100 MB KDF input | KM-05 follow-on |
| 3 | Encryption holds the whole plaintext, whole ciphertext and both in memory at once, which is what forces the 100 MB cap | audit remaining-work |
| 4 | Parameter bounds arrived as an amendment (§3.1) after an implementation had already reproduced the vulnerability from the prose | KM-14 |
| 5 | The text-armor prefix `KEYM1:` shares its first four bytes with the binary magic, so a text backup is misread as a raw container (§7) | found in use |
| 6 | A container has exactly one unlock path, welded to the payload. There is no way to add a second one, or to change the password, without re-encrypting everything | ROADMAP §Phase 3 |

Only the first is a soundness complaint, and even that one is not a practical
key-recovery path. The honest summary is that v1 is *correct but awkward*, and
the awkwardness is in exactly the places a second implementer would trip over.
That is the argument for v2 — not that v1 is broken.

**It is also the argument against rushing.** A format change costs every user a
migration and costs the project a second decryption path it must support
forever. If items 1, 2, 4 and 5 were the only motivation, deferring indefinitely
would be defensible. Items 3 and 6 are what tip it. The 100 MB cap is a
user-visible limit that exists purely because of how the code holds data, and no
amount of tuning removes it without changing the container. Item 6 is the one
with a deadline attached: three Phase 4 features are built on slots, and a
format that ships without them has to be migrated a second time to get them.

## 2. What does not change

Stated first, because the temptation with a version bump is to redesign things
that are working.

- **Primitives.** AES-256-GCM (WebCrypto), ChaCha20-Poly1305 (`@noble/ciphers`),
  Argon2id (`hash-wasm`, RFC 9106), PBKDF2-HMAC-SHA-256, HKDF-SHA-256. No new
  algorithm is introduced and none is retired.
- **The AAD rule**, in principle: no AEAD invocation is unauthenticated with
  respect to the header bytes that govern it. The slot table forces this to be
  stated as two rules rather than one (§5.3), and that is a real change from
  v1's single sentence — but the property the byte-flip sweep proves is the
  same, and the sweep is correspondingly split.
- **Per-container key, per-slot salt.** Fresh CSPRNG for both (§4.5).
- **NFC normalization** of the password before UTF-8 encoding.
- **Generic decryption errors.** Wrong password and corruption stay
  indistinguishable.
- **Chained mode** as algorithmic defence in depth with HKDF-separated subkeys,
  with the same caveat as v1 §10: a design property, not a proven combiner
  result.
- **Non-extractable keys and best-effort zeroing.**

## 3. Header

Two parts, and the split is load-bearing (§5.3): a fixed 8-byte **core header**
that every AEAD invocation in the container authenticates, and a **slot table**
that only its own slot authenticates.

All multi-byte integers big-endian.

```
+--------+------+------------------------------------------------+
| Offset | Size | Field                                          |
+--------+------+------------------------------------------------+
| 0      | 4    | magic: ASCII "KEYM" (4B 45 59 4D)              |
| 4      | 1    | version: 0x02                                  |
| 5      | 1    | cipher_id                                      |
| 6      | 1    | flags (§3.3)                                   |
| 7      | 1    | reserved, MUST be zero                         |
+========+======+================================================+
                     core header = bytes [0, 8)
+--------+------+------------------------------------------------+
| 8      | 1    | slot_count: 1 .. 8                             |
| 9      | ...  | slot table: slot_count × slot_len (§4.4)       |
+--------+------+------------------------------------------------+
| ...    | ...  | payload: chunk sequence (§5)                   |
+--------+------+------------------------------------------------+
```

```
slot_len(cipher_id) = 48 + 32 + tag_overhead(cipher_id)
                    = 96 for ciphers 0x00 and 0x01, 112 for 0x02 (chained)

payload_offset      = 9 + slot_count × slot_len(cipher_id)
```

`cipher_id` keeps its v1 meaning (FORMAT.md §2). Version 0x02 selects this
layout; a reader dispatches on bytes 0–4 exactly as v1's `decryptData()` already
does, so v1 containers are unaffected.

**`kdf_id` is no longer a container-level field.** Each slot declares its own
KDF and its own cost parameters (§4.4), because a passkey-PRF slot and an
Argon2id passphrase slot on the same container do not share a KDF and never
could. This is the first place the envelope pays for itself in the document
rather than in Phase 4.

### 3.1 What survives of "remove the fields", and what does not

The first draft had a fixed 48-byte header and made an argument out of it. The
slot table breaks that argument. Saying precisely which parts of it die is more
useful than quietly rewording the section, because the parts that survive are
what bound the slot table.

**Still removed: the header-length field.** It would be an attacker-controlled
length read before authentication, and the only thing it buys is appending
fields within a version — which the version byte already covers, more clearly.
`slot_count` is not that field wearing a different name: it counts fixed-width
records whose width is fully determined by `cipher_id`, so it selects one of
eight lengths rather than naming an arbitrary one.

**Still removed: the plaintext-length field.** Unchanged: an attacker-controlled
allocation driver read before authentication, while truncation is already
detected by the final-chunk flag (§5.2) and the size is inferable from the
container length anyway.

**No longer true: "no variable header size."** The header is now
`9 + slot_count × slot_len(cipher_id)` bytes and `payload_offset` is a function
of two fields rather than a constant. That was the headline benefit of the fixed
header, and this amendment spends it. What replaces it is weaker, but still
decided before anything is allocated: **every offset is a constant given the
first nine bytes.**

So the through-line is amended, not abandoned:

> Every header field is read while fully attacker-controlled. A field that must
> exist is bounded by a **constant of the format**, never by another field.

`slot_count` is one byte bounded to 1..8 by §6, and the largest slot table any
conforming reader will ever allocate is 8 × 112 = 896 bytes. That number is
known from `cipher_id` and the bound alone — not from anything the container
claims about itself.

**The cost this does impose, stated plainly.** A reader that does not hold the
right secret has to try every slot before it can say so, and each attempt is a
full KDF invocation. Eight slots at §6's maximum Argon2id cost is eight times
the work of one, all of it spent to reach a generic failure. That is a
denial-of-service amplification the first draft did not have. It is bounded
(8 × a bound §6 already fixes), the operation is cancellable in the Worker, and
a container only carries the slots someone deliberately enrolled — but it is a
real price and it should not have to be rediscovered by whoever profiles a slow
failure.

§4.6 lowers the worst case rather than raising it: a Shamir slot derives under
HKDF (§3.2), so it costs microseconds to try and fail. The eight-Argon2id
scenario needs eight *passphrase* slots.

### 3.2 KDF parameter block (8 bytes, fixed)

Carried inside each slot rather than in the core header, at **slot-relative**
offsets 40..47. The numbers are unchanged from the first draft — §4.4's slot
layout was chosen to keep them — but they are now relative to the start of the
slot, not the start of the container.

`slot_kdf_id = 0x00` — PBKDF2-HMAC-SHA-256:

| Offset | Size | Field |
|--------|------|-------|
| 40 | 4 | iterations, uint32 |
| 44 | 4 | reserved, MUST be zero |

`slot_kdf_id = 0x01` — Argon2id:

| Offset | Size | Field |
|--------|------|-------|
| 40 | 2 | time_cost, uint16 |
| 42 | 4 | memory_kib, uint32 |
| 46 | 1 | parallelism, uint8 |
| 47 | 1 | reserved, MUST be zero |

`slot_kdf_id = 0x02` — HKDF-SHA-256 (added by §4.6):

| Offset | Size | Field |
|--------|------|-------|
| 40 | 8 | reserved, MUST be zero |

```
slot_key = HKDF-SHA-256(ikm  = slot_secret,
                        salt = slot_salt,
                        info = "keymaker.v2.slot-key",
                        L    = 32)
```

**A KDF with no cost parameters is the point, not an omission.** 0x00 and 0x01
exist to make a low-entropy secret expensive to guess. A slot secret that is
already 32 CSPRNG bytes (§4.6) gains nothing from either: 2^256 does not get
larger when multiplied by a work factor, and the memory cost would be paid on
every unlock in exchange for that nothing.

The corollary is that 0x02 is only correct for a slot type whose secret is
uniformly random and full-width, so §6 makes the pairing normative in both
directions rather than leaving it as advice. A passphrase slot declaring 0x02
would be a password with no stretching at all — a failure mode worth making
structurally unreachable rather than merely discouraged, since it would be
invisible in every output the user ever sees.

### 3.3 Flags

| Bit | Meaning |
|-----|---------|
| 0–7 | Reserved, MUST be zero |

The container-level flags byte is now **entirely reserved**. v1 and the first v2
draft spent bit 0 on "a key file was used at encryption time", as a UX hint.
That fact belongs to a slot rather than to a container — one slot may be a
passphrase plus a key file while another is a passkey — so it moves to
`slot_flags` (§4.4).

Wherever this document numbers bits, bit 0 is the **least significant** bit,
i.e. mask `0x01`. FORMAT.md §4 numbers the same field without saying which end,
and a rule of "reject non-zero reserved bits" should not leave which bits those
are to convention.

**Reserved bits and bytes MUST be rejected when non-zero**, which is stricter
than v1 (§4 says ignore). The reasoning: every reserved field in this format is
covered by one AAD or the other (§5.3) — the core header's by the payload, each
slot's by that slot's own wrap — so a non-zero reserved field cannot be
attacker-introduced without failing authentication. It can only have been
written deliberately by a writer that believed it meant something. Continuing as
if it were zero would silently decrypt a container under an interpretation its
author did not intend. Failing closed is the right answer, and it costs nothing:
new meanings get a version byte, not a reclaimed reserved bit.

`slot_count` is the one header field this argument does **not** cover, because
it is deliberately outside both AADs. §5.3 explains why, and why the exposure is
confined to denial of service. It is bounded rather than reserved, so there is
no "non-zero reserved" case to fail closed on.

## 4. Key derivation

Two levels, which is the whole of the amendment:

```
slot secret ──KDF(slot_salt, slot_params)──► slot_key ──unwraps──► master_key
                                                                        │
                                                        payload keys ◄──┘
```

The **master key** is 32 random bytes, generated once per container, and it is
what the payload is encrypted under. It is never derived from anything. Each
**slot** carries that same master key sealed under a key derived from one
secret, so any single slot opens the container on its own and no slot needs to
know that the others exist.

Three consequences worth naming before the details:

- **Re-passwording does not touch the payload.** Rewrite one slot; the
  ciphertext is unchanged, however large it is. The master key is unchanged
  too, so this is not revocation: see FORMAT-V3-DESIGN §5.3, "What revocation
  does not do".
- **Deterministic nonces stop depending on salt freshness.** §5.2's counter
  nonces are safe because the payload key is fresh per container — and it is now
  fresh *by construction* rather than as a consequence of the salt being fresh.
  That is a direct reduction in the severity of finding F5; see §11.1.
- **Splicing gets harder, not easier.** Two containers written with the same
  password and, through a writer bug, the same salt still have unrelated master
  keys, so chunks still do not transfer between them. Under the first draft they
  would have.

### 4.1 Slot secret for a passphrase slot (closes KM-05)

This section defines the KDF input for `slot_type = 0x00`; §4.6 defines it for
`slot_type = 0x02`. It is unchanged from the first draft except in what it
produces: a **slot key** that unwraps the master key, rather than the payload
key itself.

v1 computes `material = password_bytes || keyfile_bytes`, under which
`("ab", "c")` and `("a", "bc")` are the same KDF input. v2 encodes both
secrets unambiguously and separates the domain:

```
LP(x)      = uint32_be(len(x)) || x

keyfile_digest = SHA-256("keymaker.v2.keyfile" || keyfile_bytes)     (32 bytes)

kdf_input  = LP("keymaker.v2.kdf-input")
           || LP(NFC_UTF8(password))
           || LP(keyfile_digest)          -- LP("") when no key file is used
```

Literal strings above are ASCII (byte-identical to UTF-8 for these). Stated
because the password beside them carries an explicit encoding, which invites
the reader to wonder whether the omission is meaningful.

Length prefixes make the concatenation injective: no two distinct field
sequences produce the same `kdf_input`, which is what keeps the encoding sound
as fields are added.

Note `keyfile_digest` concatenates *without* a length prefix, in a section
whose subject is that unprefixed concatenation is ambiguous. That is correct —
the prefix is a fixed constant, so `k ↦ "keymaker.v2.keyfile" ‖ k` is injective
— but it is worth saying so, because every careful reader stops on it.

Worth being precise about what closes KM-05, because the reference showed the
obvious answer is wrong: for the specific `(password, key file)` pair, the
collision is closed by **§4.2's hashing**, not by the length prefixes. A
fixed-width 32-byte field cannot slide, so `("ab", "c")` and `("a", "bc")`
differ whether or not anything is length-prefixed. Removing `LP` entirely still
passes a naive injectivity test — which is exactly what a negative control on
`reference/keym2.py` demonstrated.

When no key file is used the third field is present with length zero. Omitting
it entirely would work too, but a fixed shape means one code path rather than
two, and the "no key file" case is then explicitly encoded rather than implied
by absence.

#### 4.1.1 `NFC_UTF8`, and two vectors for a third implementation

`NFC_UTF8(password)` is Unicode Normalization Form C, then UTF-8. Not a
detail: the same password reaches this function spelled differently through no
fault of the person typing it. macOS hands out NFD from its filesystem, most
Linux and Windows input methods produce NFC, and a phone keyboard and a
password manager can disagree about the same accented character. A backup set
on one machine has to open on another.

NFC is four distinct mechanisms, and an implementation can get some and miss
others. A composer built from the Latin-1 precomposed table handles the first
and fails the rest:

| mechanism | example |
|---|---|
| canonical composition | `e` + U+0301 → U+00E9 |
| canonical **ordering** | `q` U+0307 U+0323 → `q` U+0323 U+0307 (combining class, not input order) |
| Hangul composition | U+1100 U+1161 U+11A8 → U+AC01 (algorithmic, not table-driven) |
| singleton mapping | U+212B ANGSTROM SIGN → U+00C5 |

All four are exercised across the language boundary by
`reference/crosstest2.py`, which asserts that a container written from the
decomposed spelling is byte-identical to one written from the composed
spelling.

A third implementation can check itself without running any of that. With
password `"cafe\u0301 u\u0308"` — that is `cafe`, COMBINING ACUTE, space, `u`,
COMBINING DIAERESIS — and **no key file**:

```
kdf_input = 000000156b65796d616b65722e76322e6b64662d696e707574
            00000008636166c3a920c3bc
            00000000
```

The middle field is 8 bytes, not 10: `caf` `é`(2) ` ` `ü`(2). An
implementation that skipped normalization produces a 10-byte field there and a
different key from what its user would call the same password.

**The empty key file is not the absent key file.** With password `"pw"` and a
present, zero-length key file, the third field is `LP(SHA-256("keymaker.v2.keyfile"))`
— 32 bytes — where the absent case is `LP("")`:

```
present but empty : ...00000002707700000020527d3a283a4235b357fe4952a4478aa0015cb8f475523f1f2bf8d637ae7faa97
absent            : ...00000002707700000000
```

Both are legitimate inputs and they must not be conflated. "The key file I
picked is zero bytes" happens — a truncated copy, a sync that created the entry
before its contents — and it opens a different container from no key file at
all. `slot_flags` bit 0 is set in the first case and clear in the second.

### 4.2 Key files are hashed first

`keyfile_digest` is 32 bytes regardless of the key file's size. This is the
second half of KM-05 and it is what makes a large key file free: the KDF sees
32 bytes, not 100 MB. The digest is domain-separated so a key file's bytes can
never be reinterpreted as some other field's.

The key file itself can be hashed in a stream, so it never needs to be resident
in full either.

### 4.3 Master key, slot keys and the wrap

**Master key.** `master_key = CSPRNG(32)`, generated once per container (§4.5).
For ciphers 0x00 and 0x01 it is the AEAD key for every chunk. For cipher 0x02
(chained) it expands via HKDF-SHA-256 (zero salt) into two 32-byte subkeys with
info strings **`"keymaker-v2-aes"`** and **`"keymaker-v2-chacha"`**.

Those two info strings differ from v1's `"keymaker-aes"` / `"keymaker-chacha"`
deliberately: a v1 master key and a v2 master key can never expand to the same
subkey, even if some future bug fed one into the other's path.

**Slot key.** For slot `j`:

```
slot_key_j = KDF_j(slot_secret_j, slot_salt_j, slot_params_j)      (32 bytes)
```

`KDF_j` is that slot's own `slot_kdf_id`, and for a passphrase slot
(`slot_type = 0x00`) `slot_secret_j` is exactly §4.1's `kdf_input`. Under cipher
0x02 the slot key expands into two subkeys the same way the master key does, but
under different info strings: **`"keymaker-v2-slot-aes"`** and
**`"keymaker-v2-slot-chacha"`**.

**The wrap.** The master key is sealed under the slot key using the container's
declared cipher:

```
wrap_nonce    = uint88_be(0) || 0xFF            (eleven zero bytes, then 0xFF)
wrapped_key_j = SEAL(slot_key_j, wrap_nonce, master_key, aad = slot_aad_j)
```

`SEAL` is §5.4's construction for `cipher_id`, so a chained container chains its
wrap too. That is deliberate rather than incidental: if the wrap were always
AES-256-GCM, a break in AES-GCM would surrender the master key outright and the
chained payload's defence in depth would be protecting nothing.

`slot_aad_j` is defined in §5.3.

**Why the wrap nonce is a constant, and not the slot index.** Every slot uses
the same nonce, which is safe because every slot has a different key —
`slot_salt` is fresh per slot (§4.5). Deriving it from the slot's position
instead looks strictly better and is not: it would lock each slot to its index,
so removing a slot would force every later slot to be re-wrapped, and
**re-wrapping a slot requires that slot's secret**, which the person removing a
different slot does not have. The same argument governs `slot_count`'s absence
from the AAD (§5.3). A slot table has to be mutable by someone holding one
secret, or slots are not worth having.

The chosen value sits one byte outside the payload's nonce space by
construction: §5.2's nonces end in 0x00 or 0x01, this one ends in 0xFF. The keys
already differ, so this buys nothing cryptographically. It buys a reviewer being
able to see at a glance that no wrap nonce and no payload nonce can coincide.

The residual case is worth naming rather than leaving to be noticed: two slots
in one container with the same secret **and** the same salt would produce
byte-identical `wrapped_key` values. Both wrap the same master key, so no
keystream is reused across differing plaintexts and nothing leaks beyond "these
two slots take the same secret" — which two identical slots already announce.
§4.5 forbids it regardless.

### 4.4 Slot record

Fixed width given `cipher_id`. All offsets below are relative to the start of
the slot.

```
+--------+------+------------------------------------------------+
| Offset | Size | Field                                          |
+--------+------+------------------------------------------------+
| 0      | 1    | slot_type                                      |
| 1      | 1    | slot_kdf_id                                    |
| 2      | 1    | slot_flags                                     |
| 3      | 5    | reserved, MUST be zero                         |
| 8      | 32   | slot_salt (always 32 bytes)                    |
| 40     | 8    | KDF parameters (§3.2)                          |
+========+======+================================================+
                   slot prefix = slot bytes [0, 48)
+--------+------+------------------------------------------------+
| 48     | 32+T | wrapped_key: the master key, sealed (§4.3)     |
+--------+------+------------------------------------------------+
```

`T` is the cipher's tag overhead — 16 bytes for 0x00 and 0x01, 32 for 0x02 — so
a slot is 96 or 112 bytes.

**`slot_type`:**

| Value | Meaning | Status in v2 |
|---|---|---|
| 0x00 | Passphrase, optionally with a key file (§4.1) | Implemented |
| 0x01 | Passkey / WebAuthn PRF (§4.7) | Implemented |
| 0x02 | Shamir share set (§4.6) | Implemented |
| 0x03 | Passphrase **and** a Shamir share set (§4.8) | Implemented |
| 0x04–0xFF | Unassigned | Reserved |

The wire layout for 0x01 is deliberately **not** written here. This project's
rule is that a specification is tested by an implementation written from it, and
0x01 has none — so specifying it now would be adding prose that nothing has yet
tried and failed to follow, which is the precise condition that produced KM-14.
Reserving the type code is what the *format* needs in order not to require a
second migration. The layout is that feature's to add, under the same process as
everything else.

0x01 was reserved on those terms and is now specified on them: §4.7 was written
first and `reference/keym2.py` derived from it, which is what moved it out of
this paragraph — the same route 0x02 took. It reached the same conclusion too:
**the slot record's shape does not change.** No new field, no variable-length
record, no change to the table walk below.

0x02 was reserved on those terms and is now specified on them: §4.6 was written
first and `reference/keym2.py` was derived from it, which is what moved it out of
this paragraph.

**The slot record's shape does not change for 0x02.** Same 48-byte prefix, same
offsets, same `wrapped_key`, and bytes 3..7 stay reserved and stay zero. Only two
things differ, and neither is a wire field: where `slot_secret` comes from
(§4.6 rather than §4.1) and which `slot_kdf_id` is legal (§6).

That is the envelope earning its cost. A share set is a slot, so a container can
carry a passphrase in slot 0 and a share set in slot 1, either one opens it, and
neither knows the other is there. A reader that only implements 0x00 skips the
share slot under the rule above and opens the container by passphrase — which is
the case §4.4's skip rule was written for, now with something real to skip.

One thing considered here and rejected: putting a four-byte digest of the
reconstructed secret into the reserved bytes, so a reader could tell "these
shares do not reconstruct this slot's secret" from "this container is damaged".
It buys little — the share checksum already catches transcription damage and the
set id already catches mixing — and it costs twice. It publishes a commitment to
a secret that nothing else commits to, and §6 requires every rejection to be
reported identically anyway, so the distinction it creates could not be shown to
the user without breaking that rule.

**`slot_flags`:**

| Bit | Meaning |
|-----|---------|
| 0 | A key file was used for this slot (UX hint only, as v1's flags bit 0 was) |
| 1–7 | Reserved, MUST be zero |

**Unknown slot types MUST be skipped, not rejected.**

> A reader **MUST** ignore any slot whose `slot_type` it does not implement.
>
> A reader **MUST NOT** validate the contents of a slot it does not attempt,
> beyond the fixed width that slot occupies.
>
> Every per-slot rejection — unknown type, a reserved field set, parameters
> outside §6's bounds, or simply the wrong secret — **MUST** disqualify that
> slot alone.
>
> A reader **MUST** report failure only once the slot table is exhausted with no
> master key recovered.

The last two sentences are finding F6, and the middle one is F7. Both came from
implementing this section, and both are cases where the first wording of the
amendment said something that fell apart on contact with a second slot.

**A master key is recovered only when it opens the payload.**

> A slot that unwraps yields *a* 32-byte key, not necessarily *the* container's
> key. A reader **MUST** confirm a candidate by opening chunk 0 of the payload
> (§5) with it, and on failure **MUST** discard it and continue the walk, exactly
> as for any other per-slot rejection.
>
> A writer that adds, replaces or re-wraps a slot **MUST** use a master key
> confirmed this way.

The case is a v2 container with a slot spliced in ahead of the owner's from a
second container whose password the owner also uses. The spliced slot unwraps
first, to the other container's key. A reader that committed to the first
unwrap rejected a container whose own slot 1 was valid; a writer that did so
wrapped a new share set around the wrong key, so the owner went on opening the
backup normally while every share printed for it opened nothing, which nobody
finds out until the owner is gone. v3 binds `container_id` into each slot's AAD
(FORMAT-V3-DESIGN §4), so a foreign slot no longer unwraps there, but v2 stays
readable and writable forever. The cost is one chunk-0 AEAD per candidate, which
is not a KDF. The TypeScript reader did this from the start; its enrolment path
and the Python reference did not, and this paragraph is the finding.

**Why failure is slot-scoped and not container-scoped.** §3.3's "reject" was
written for a format with one unlock path, where rejecting the slot and
rejecting the container are the same event. They stop being the same event here.
A reader that refuses a whole container because slot 0 sets a reserved bit is
refusing a file whose slot 1 is ordinary and valid — and the reserved bit is
inside slot 0's own AAD, so it cannot have been introduced by an attacker. It
was written by a writer that meant something by it. Declining that slot and
using another is not misreading anything.

**Why a skipped slot is not validated at all.** If a reader checks the reserved
fields of slots it will never attempt, then the first Phase 4 slot type that
gives meaning to one of those bytes makes every container carrying it
unopenable by every reader shipped before it — through the passphrase slot that
is sitting untouched beside it. That is the same data-loss outcome the skip rule
exists to prevent, arriving via a rule in a different section. A slot that is
never attempted cannot contribute to the master key or to the payload; it is
inert bytes inside a length the reader already knows.

That reads like a contradiction of §3.3's "reject non-zero reserved fields", and
the two rules sit close enough together to be worth separating explicitly. A
non-zero *reserved field* means a writer put meaning into a structure this
reader believed it already understood, so proceeding would be misreading the
container. An unrecognised *slot type* means a writer offered an unlock path
this reader cannot walk, inside a fixed-width record whose length the reader
knows exactly. Skipping it misreads nothing; it declines one door and tries the
next.

Rejecting instead would mean that enrolling a passkey in Phase 4 renders the
container unopenable by every reader shipped before it — including by its own
passphrase, which is still sitting in slot 0, still perfectly valid, and now
unreachable. Getting this rule wrong turns a feature into a data-loss event, so
it is normative rather than advisory.

### 4.5 Freshness (normative)

> A writer **MUST** generate `master_key` with a CSPRNG, independently for every
> container.
>
> A writer **MUST** generate `slot_salt` with a CSPRNG, independently for every
> slot, including any slot added to a container that already exists.
>
> A writer **MUST** generate `share_secret` with a CSPRNG, independently for
> every share set (§4.6).
>
> A writer **MUST** generate every Shamir polynomial coefficient with a CSPRNG,
> independently **per byte position and per coefficient index** — that is,
> `(k - 1) × 32` independent bytes for one share set.
>
> A writer **MUST NOT** expose caller-supplied values for any of these in any
> interface intended for encrypting real data.

The master-key requirement is what §5.2's nonce construction now rests on; §11.1
records how it inherited that role from the salt. The salt requirement is what
keeps slot keys distinct — which is what makes a constant wrap nonce safe (§4.3)
— and what stops one precomputation from attacking many containers.

The coefficient requirement is stated at this length because the natural
shortcut is fatal and does not look it. Suppose the same coefficients
`a_1 .. a_{k-1}` are reused across all 32 byte positions, so position `j` uses
`f_j(x) = s_j + a_1·x + … + a_{k-1}·x^{k-1}`. Write
`C(x) = a_1·x + … + a_{k-1}·x^{k-1}`, which no longer depends on `j`. Then the
share at index `x_i` is

```
y_i,j = s_j ⊕ C(x_i)        for every j
```

— the secret masked by **one** byte, repeated 32 times. A single share therefore
narrows the secret to 256 candidates, and the slot's own `wrapped_key` is an
oracle that tests all 256 in microseconds. A k-of-n scheme becomes 1-of-n, and
the shares still reconstruct correctly under every round-trip test, because
reconstruction is not what breaks.

That is the same class of error as reusing a nonce, with the same property of
being invisible to any test that only checks that the thing round-trips. §10 has
a checklist row for it and the reference has a negative control, because "we were
careful" is not evidence.

The one place fixed values are genuinely needed is cross-implementation byte
comparison, which both implementations expose under a separately named entry
point whose documentation states the hazard
(`encryptKeym2WithExplicitSecrets`, `--salt`, `--master-key`,
`--share-secret` and `--share-coefficients`).

### 4.6 Slot secret for a Shamir slot (`slot_type = 0x02`)

A share set is one slot. The container holds no shares and no threshold: it holds
a slot whose secret happens to be reconstructed from paper rather than typed.
Everything from §4.3 onwards is unchanged — the reconstructed secret goes through
`slot_kdf_id` into `slot_key`, which unwraps the same `master_key` every other
slot unwraps.

```
share_secret = CSPRNG(32)                                  never stored anywhere

shamir_input = LP("keymaker.v2.shamir-input") || LP(share_secret)

slot_key     = HKDF-SHA-256(shamir_input, slot_salt, "keymaker.v2.slot-key", 32)
```

`LP` is §4.1's length prefix, and the domain string differs from §4.1's so a
32-byte passphrase and a 32-byte share secret can never produce the same slot
key.

`share_secret` exists only during enrolment. Once the shares are produced and the
slot is wrapped, the writer discards it; there is nothing left in the container
from which it can be recovered short of unwrapping the slot, which requires it.

#### The field

GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1` (0x11B) — the AES field, chosen because
every implementer already has a correct one to check against.

Addition and subtraction are both XOR, which matters twice below and is the usual
place a Shamir implementation transcribed from a textbook over the rationals goes
wrong.

> Multiplication **MUST NOT** be implemented with logarithm/antilogarithm
> tables.

Table lookups indexed by secret bytes leak through the cache, and every value
this multiplies is either a share value or a coefficient. Carry-less
multiply-and-reduce over the 8 bit positions, with the reduction applied through
an arithmetic mask rather than a branch, is around fifteen lines and has no
data-dependent memory access or control flow. Nothing here is hot enough for the
table version to buy anything worth that.

#### Splitting

For threshold `k` and share count `n`, and for each byte position `j` in
`0..31` **independently**:

```
f_j(x) = s_j + a_{1,j}·x + a_{2,j}·x² + … + a_{k-1,j}·x^{k-1}
```

where `s_j` is byte `j` of `share_secret` and every `a_{c,j}` is a fresh CSPRNG
byte. §4.5 is normative about the independence and explains what reusing
coefficients across `j` actually costs.

Share `i`, for `i` in `1..n`, is the index `x_i = i` together with
`[f_j(x_i) for j in 0..31]`.

Indices are `1..n` rather than random distinct values in `1..255`. Both are
sound, sequential is what makes a share referable as "share 3", and the index is
public either way — it is printed in the clear on the paper.

**`n` is deliberately not in the share record.** A share carries what recovery
needs, which is `k`; how many other shares exist is not needed to reconstruct and
is not something a share should tell whoever picks it up. A print kit knows `n`
at print time and can put "3 of 5" on the paper as text — that is a label, not
data the format has to carry.

#### Reconstruction

Lagrange interpolation at `x = 0`, per byte position, over a set `S` of `k`
shares:

```
s_j = Σ_{i∈S}  y_i,j · Π_{m∈S, m≠i}  x_m · inv(x_i ⊕ x_m)
```

`Σ` is XOR, `inv` is inversion in the field. The two places subtraction
disappeared: `(0 − x_m)` became `x_m`, and `(x_i − x_m)` became `x_i ⊕ x_m`.

> A reader given more than `k` shares **MUST** reconstruct from exactly the `k`
> lowest-indexed distinct shares.

Not because using all of them is wrong — with genuine shares every subset of size
`k` gives the same answer — but because with a corrupt share they give
*different* wrong answers, and two implementations that disagree about which
wrong answer they produce are two implementations a user cannot compare. Both
fail either way; determinism costs one sort.

#### The share record

42 bytes. This is the only structure in the format a human is expected to
transcribe, which is what shapes it.

```
+--------+------+------------------------------------------------+
| Offset | Size | Field                                          |
+--------+------+------------------------------------------------+
| 0      | 4    | share_set_id                                   |
| 4      | 1    | threshold: k                                   |
| 5      | 1    | index: x, 1..n                                 |
| 6      | 32   | value: [f_j(x) for j in 0..31]                 |
+========+======+================================================+
                   checksummed body = share bytes [0, 38)
+--------+------+------------------------------------------------+
| 38     | 4    | checksum                                       |
+--------+------+------------------------------------------------+
```

```
share_set_id = SHA-256("keymaker.v2.share-set"      || slot_salt)[0:4]
checksum     = SHA-256("keymaker.v2.share-checksum" || body)[0:4]
```

Both prefixes are fixed constants, so the unprefixed concatenation is injective
for the same reason §4.1's `keyfile_digest` is.

**`share_set_id` is derived, not stored.** It comes from `slot_salt`, which is
already in the container in the clear, so a reader can compute the id a slot
expects and reject a share from a different set before touching the field
arithmetic. Mixing two sets otherwise produces a clean reconstruction of a secret
that is not the right one, failing at the unwrap with the same generic error as a
wrong password — the specific confusion this catches.

It leaks, and the leak is worth naming rather than leaving to be found: anyone
holding a share and a container can test whether they belong together. That is
four bytes of linkability against a party who already holds both artifacts, and
the alternative — a random id stored in the slot — would leak the same fact to
anyone holding the container alone.

**The checksum catches transcription damage, and that is all it claims.** Four
bytes of SHA-256 is one in 4.3 billion for random corruption. It is deliberately
*not* a transcription-optimised code like SLIP-39's Reed-Solomon checksum, which
guarantees detection of specific human error classes rather than a probability
against all of them. Shares here are primarily scanned rather than typed, the
encoding below removes the confusable characters that produce most of those error
classes at the source, and a truncated hash is a construction both
implementations already have and cannot get subtly different. If shares turn out
to be typed more often than scanned, this is the decision to revisit.

#### Share text encoding

```
KMSHARE1:<Crockford base32, uppercase, in groups of 4 separated by ->
```

42 bytes is 336 bits, so 68 characters carrying 4 bits of zero padding in the
last one, in 17 groups of four. A reader **MUST** reject a share whose final
character carries non-zero padding bits, so that one share has exactly one
encoding.

Alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ` — Crockford's, which omits I, L, O
and U. A reader is case-insensitive over ASCII letters, maps `I`/`L` to `1` and
`O` to `0`, and ignores hyphens and the IGNORABLE characters of §7; every other
character is rejected. (This said "ASCII whitespace" until §7 pinned the set
down; see "Characters a reader ignores" there.)

**Why base32 and not the base64url used everywhere else in this document.** The
whole string — uppercase letters, digits, `-` and `:` — lies inside QR code
*alphanumeric* mode, which packs two characters into 11 bits. base64url needs
lowercase and `_`, forcing byte mode at 8 bits per character:

| encoding | chars | QR mode | bits |
|---|---|---|---|
| Crockford base32 | 68 | alphanumeric | 374 |
| base64url | 56 | byte | 448 |

So the longer string produces the smaller QR code, by 16%, while also being the
one that survives being read aloud, faxed, or copied by hand. There is no
trade-off to make here; base64url loses on both axes.

**Why the prefix is not `KEYMSHARE1:`.** It would begin with the four bytes
`KEYM`, which is the binary magic, and §7 exists because that exact collision
made a text backup pasted into the app report `unsupported version 49`. Repeating
it while adding the feature that puts the most paper in front of users would be
hard to defend. `KM` is disjoint from every other prefix at byte 1 — `KE` for the
binary magic and the legacy `KEYM1:`, `ke` for `keym2:`, `KM` here — so the
detection property §7 established survives, over two bytes instead of one.

The prefix is uppercase, unlike `keym2:`, because `keym2:`'s lowercase `k` exists
solely to break the `KEYM` collision and there is nothing here to break.

#### Bounds

`k` in `2..16` and `n` in `k..16`, both normative on read and write.

`k = 1` is refused rather than treated as a degenerate case: it produces `n`
shares each of which *is* the secret, which is not what anyone reading "1 of 5"
on a piece of paper expects it to mean. `n = 1` is refused for the same reason.

16 is a print-kit bound, not a field bound — the field allows 255 — so it can be
raised later without touching the encoding. §6 carries the rest.

#### What this does and does not give the holder of one share

One share is information-theoretically independent of the secret: for any
candidate secret there are coefficients making that share consistent with it, so
a single share rules nothing out. This is the property that makes distributing
shares to people you trust unevenly reasonable.

Any `k` shares open the container without the password. **Each share is
therefore as sensitive as the password**, and the threat model changes from "one
secret I know" to "k secrets other people hold, who can combine them without
asking me". The UI and the print kit must say this on the artifact itself, not
only in the documentation — a share that ends up in a drawer because it looked
like a receipt is the realistic failure, not a cryptographic one.

#### The v2 share record (`KMSHARE2`)

The four-byte set id and four-byte checksum above are sized for catching a casual
mistake at a kitchen table, and the notes above are honest that this is all they
claim. They are weak for a second job the same paper is asked to do: being one
identifiable share set among the many a person, or an estate, may archive over
decades. Four bytes of set id collide by birthday at a few tens of thousands of
sets, and four bytes of checksum are an accidental-corruption probability rather
than an identity. `KMSHARE2` widens both to 128 bits and changes nothing else.

```
+--------+------+------------------------------------------------+
| Offset | Size | Field                                          |
+--------+------+------------------------------------------------+
| 0      | 16   | share_set_id                                   |
| 16     | 1    | threshold: k                                   |
| 17     | 1    | index: x, 1..n                                 |
| 18     | 32   | value: [f_j(x) for j in 0..31]                 |
+========+======+================================================+
                   checksummed body = share bytes [0, 50)
+--------+------+------------------------------------------------+
| 50     | 16   | checksum                                       |
+--------+------+------------------------------------------------+
```

66 bytes.

```
share_set_id = SHA-256("keymaker.v2.share-set"      || slot_salt)[0:16]
checksum     = SHA-256("keymaker.v2.share-checksum" || body)[0:16]
```

These are the §4.6 derivations with a wider truncation and no other change. A
`KMSHARE2` set id is therefore the `KMSHARE1` set id extended: the first four
bytes are byte-identical, because both are a prefix of the same hash of the same
`slot_salt`.

**A reader compares the whole set id a share carries.** §6's rule is that a
share's `share_set_id` must match the one derived from the slot's `slot_salt`,
and for a `KMSHARE2` share that is all sixteen bytes. Both implementations first
compared only the four-byte `KMSHARE1` prefix against the container, which kept
one comparison for both versions and threw away the twelve bytes this record
exists to add. (Harmless to confidentiality, since a share from the wrong set
reconstructs a key the unwrap then refuses, but it turns the named "share from a
different set" rejection back into a generic failure one time in 2^32, and it is
not what §6 says.) The value, the field arithmetic, `threshold`, `index` and the
`2..16` bounds are §4.6's, untouched. `KMSHARE2` is an envelope change, not a
cryptographic one: it does not reach `shamirSplit`, `shamirCombine`, or the slot
the shares unwrap.

Text encoding:

```
KMSHARE2:<Crockford base32, uppercase, in groups of 4 separated by ->
```

66 bytes is 528 bits, so 106 characters carrying two bits of zero padding in the
last, in 27 groups (26 of four and a final group of two). The padding rule, the
alphabet, the case-folding and the whitespace rule are §4.6's, unchanged.
`KMSHARE2` is disjoint from `KMSHARE1` at byte 7, the version digit, and both
stay inside the `KM` family §7 established.

**Both versions are written and read, and a new set is `KMSHARE2`.** §4.6's
`KMSHARE1` reader stays frozen, because a share set printed before this section
must still open. A writer emits `KMSHARE2`; a reader accepts either, dispatching
on the prefix's version digit. A set is single-version by construction, since one
enrolment writes one version, and a set that mixes versions is refused: the two
record lengths give set ids of different lengths that cannot compare equal.

#### The set code

A share set also has a short name for people to compare by eye:

```
set_code = Crockford-base32(share_set_id_v2(slot_salt))[0:8]
           written as two groups of four: XXXX-XXXX
```

`share_set_id_v2` is the sixteen-byte set id above, derived from the slot's
`slot_salt`, so a reader computes the set code from the container alone,
holding no share. The alphabet and the bit order are §4.6's.

**Every `KMSHARE2` strip already begins with it.** The share text is base32 of
a record whose first sixteen bytes are the set id, and base32 spends five bits
per character from the most significant bit, so the first eight characters
after the prefix encode the first forty bits of the set id and nothing else.
The text of every strip in a set therefore starts `KMSHARE2:XXXX-XXXX-`, and
those two groups are the set code. Nothing new is printed that the strip did
not already say; the set code gives those eight characters a name, so a sheet
or `inspect` can print them beside the container they belong to.

Read off a strip, the set code is text, not a decoded record: §4.6's folding
applies (case, `I` and `L` as `1`, `O` as `0`, hyphens and §7's ignorable
characters dropped), and no checksum is needed, because a person comparing
codes by eye does not have one either. Whether the strip is intact is a
separate question, answered by decoding it.

That is the point of it. Someone holding a drawer of strips from several
backups can tell which strips go with which backup without a tool, by
comparing the first two groups of a strip with the set code on the owner's
sheet or in `inspect`'s output.

**It is a label, not a check.** Forty bits make an accidental match between two
particular sets a 2⁻⁴⁰ event. By the birthday bound, a collision anywhere in a
collection reaches even odds only at about 1.2 million sets, far beyond one
person's or one estate's archive. It is not secret, because `slot_salt` is in the clear. A
reader **MUST NOT** use the set code in place of §6's full sixteen-byte
comparison; the set code is for people, the set id is for readers.

A `KMSHARE1` strip matches in its first **six** base32 characters only: the
first group, and the first two characters of the second. Its set id is four
bytes, so its text carries thirty bits of set id before the threshold byte
starts in the seventh character. Those six characters are the first six of
the set code, because both ids are prefixes of the same hash.

Vector:

| | |
|---|---|
| `slot_salt` | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` |
| `share_set_id_v2` | `21f2097e1d1107bdf7c15732669d7476` |
| set code | `47S0-JZGX` |

### 4.7 Slot secret for a passkey slot (`slot_type = 0x01`)

> **Implemented.** `reference/keym2.py` was written from this section, the
> TypeScript matches it byte for byte under `crosstest2.py`, and three frozen
> fixtures pin the wire format. The section below described a design before any
> of that existed; it now describes shipped code, like every other section.

`0x01` has been reserved since §3.2. A passkey slot is a slot whose secret comes
out of an authenticator rather than off a keyboard.

```
prf_salt      = HKDF-SHA-256(slot_salt, "", "keymaker.v2.prf-salt", 32)

prf_output    = WebAuthn PRF(credential, prf_salt)      32 bytes, from the key

passkey_input = LP("keymaker.v2.passkey-input") || LP(prf_output)

slot_key      = HKDF-SHA-256(passkey_input, slot_salt, "keymaker.v2.slot-key", 32)
```

`LP` is §4.1's length prefix, and the domain string differs from §4.1's and
§4.6's for the same reason those differ from each other: a 32-byte passphrase, a
32-byte share secret and a 32-byte PRF output must never be able to produce the
same slot key.

`prf_salt` is **derived, not stored.** The salt is an *input* the authenticator
needs before it will produce anything, so a reader must hold it before it can
ask — but holding it and storing it are different things. The slot already
carries a random 32-byte `slot_salt`, so one more domain-separated derivation
from a value already in the record produces the PRF salt without spending 32
bytes on it. Its domain string differs from the slot key's for the usual reason:
two derivations from the same `slot_salt` must not be able to collide.

Neither value is secret. Without the credential the salt buys nothing, and the
PRF output cannot be computed without the authenticator.

The KDF is **HKDF only**, by the same §6 rule that binds a Shamir slot. The input
is an unguessable 32-byte value from a hardware key, so Argon2id's memory cost
over it would defend nothing that needs defending.

#### The slot body

**The slot record's shape does not change for 0x01**, exactly as it does not for
0x02. Same 48-byte prefix, same offsets, same `wrapped_key`, and bytes 3..7 stay
reserved and stay zero.

```
slot_type          1   0x01
slot_kdf_id        1   0x02  (HKDF)
slot_flags         1   §4.4 — the key-file bit applies here as elsewhere
reserved           5   MUST be zero
slot_salt         32   §4.4 — also the input `prf_salt` is derived from
KDF parameters     8   §3.2
wrapped_key      ...   §4.3, unchanged
```

There is no passkey-specific field. Only two things differ from a passphrase
slot, and neither is a wire field: where `slot_secret` comes from, and which
`slot_kdf_id` is legal.

That is what makes this section cheap to implement and safe to add. It was not
cheap in the first draft — see below.

The container therefore discloses **nothing** about the credential. Not its id,
not the authenticator, not that a particular key was involved beyond
`slot_type = 0x01` itself saying "a passkey opens this". The earlier draft stored
the credential id in the clear and accepted that disclosure; it no longer has to.

#### A passkey slot is not archival, and the format cannot make it so

> A passkey slot is the **one slot in this format that cannot be opened
> offline.** It is convenience, never the backup of record.

Every other slot can be opened by `reference/keym2.py` with Python, two
libraries and no network — that is the promise the rest of this project is
built to keep. A passkey slot cannot, and not for want of implementation: the
slot secret comes from an authenticator, and the reference cannot reach one.
Given the 32-byte PRF output it will open the slot, but obtaining those bytes
needs a browser, that authenticator, and one more thing that is easy to miss.

**A WebAuthn credential is bound to a relying-party id**, which for a site with
no explicit `rp.id` is the origin's registrable domain. So a passkey enrolled at
`404secnotfound.github.io` answers there and nowhere else. Not from a copy of
the app on another host, not from a self-extracting page opened as `file://`,
not from a future custom domain, and not from whatever serves this in ten years.

That is a dependency on infrastructure the rest of the format deliberately has
none of. Losing the origin does not corrupt the container and does not touch any
other slot — it removes exactly one unlock path, permanently, with no error the
UI can distinguish from a wrong key (§6).

Three consequences worth stating rather than leaving to be discovered:

1. **The other slot is the backup.** Not a fallback, not a belt-and-braces
   extra — the actual disaster-recovery mechanism. The rule below is what
   guarantees one exists.
2. **`docs/RECOVERY.md` must never route someone to a passkey.** The recovery
   procedure is for the case where this project is gone, and in that case the
   passkey slot is gone with it.
3. **The UI must not present a passkey as protection.** It is quick access to a
   container that a passphrase or a share set already protects.

None of this is a defect in §4.7. It is what a passkey *is*, and the honest
response is to say so in the format rather than let the convenience read as
security.

#### A passkey slot never travels alone

> A writer **MUST NOT** produce a container whose only slot is a passkey slot.

The one normative rule in this section that is not about bytes. A passkey is
hardware: it gets lost, broken, wiped, or left in a drawer the person who needs
the container cannot open. A container only a lost key opens is lost data, and
the format is the only place that rule can bind every implementation rather than
being remembered by each UI separately.

A reader **MUST** still open a container that violates it. The rule binds
writers; refusing to read a file someone already holds helps nobody.

#### The decisions, and what they cost

The first draft of this section **did not fit the slot record as it exists.** It
stored `prf_salt` and a variable-length `credential_id`, and §4.4 slots are a
fixed-length prefix followed by the wrapped key. Writing it as drawn meant
changing the slot layout and the table walk that parses it — surgery on the most
security-sensitive code here, and the place §6's bounds live. Two decisions
removed the need entirely.

**1. Derive `prf_salt` rather than store it.** One more domain-separated
derivation from the `slot_salt` already in the record. Removes 32 bytes and
loses nothing: the value was never secret, and a reader that can read the slot
can compute it.

**2. Use a discoverable credential, so nothing names it.** This is what removes
the variable-length field, and with it the parser change. It is not free, and
the costs belong here rather than in an implementer's surprise:

- Enrollment must request `residentKey: "required"`. A credential that is not
  discoverable cannot be found without its id, so this is load-bearing, not a
  preference.
- Discoverable credentials occupy **limited storage on hardware security keys** —
  some hold around 25 — where a non-discoverable credential costs none. Users
  who keep many resident credentials on one key will feel this.
- Unlock shows a credential picker. The earlier draft rejected discoverable
  credentials on the grounds that an heir would face "every passkey they own",
  and **that was overstated**: the picker is scoped to the relying party, so it
  lists the passkeys registered to Keymaker, which for most people is one.
- The real UX cost is narrower and worth stating plainly: with no id in the
  container, **a reader cannot tell one Keymaker passkey from another.** Someone
  with several enrolled across different containers who picks the wrong one gets
  a PRF output that fails to unwrap — and by §6's rule that is indistinguishable
  from a wrong password. The UI cannot say "wrong passkey", because the format
  deliberately does not let it know.

The trade is a parser change against a picker, and the picker wins: a
fixed-width slot keeps §6's table walk and its bounds untouched, and the
container discloses less than the alternative would have. What this project
cannot afford is a quiet bug in the parser; what it can afford is a second tap.

**Established, by the usual gates.** `reference/keym2.py` was written from this
section; `crosstest2.py` compares the two implementations byte for byte, and
checks the derived PRF salt on its own before anything else, because two sides
computing different salts would ask the authenticator different questions and
disagree in every byte afterwards for a reason no container comparison names.
Three fixtures are frozen, one per cipher, since a slot's length follows the
cipher's tag overhead.

Two things the implementation learned that are worth keeping here:

- **Enrolment asks the authenticator twice.** PRF results at creation time are
  optional, and an authenticator that omits them would otherwise enrol a
  credential that can never unlock anything. `create()` then `get()`, and only
  the assertion's output is used.
- **`residentKey` must be `required`.** Not a preference: with no credential id
  in the container, a non-discoverable credential cannot be found at unlock.

And the recorded wrinkle, now confirmed: WebAuthn rejects an IP address as an RP
ID, so the browser suite reaches the server on `localhost` rather than
`127.0.0.1`.

#### What this is, and is not

The blueprint proposed passkey PRF as a security upgrade. **It is not, and the UI
must not say it is.** With a mandatory passphrase slot alongside — which the rule
above guarantees — the container's strength is still bounded by that passphrase.
An attacker who would have brute-forced it still can. The passkey adds no bits.

What it does add is real: no password typed into a form that could be watched or
logged, no password to phish, and a credential the authenticator binds to this
origin. Convenience and phishing resistance. Saying "hardware-grade security"
over a file that a 12-character password also opens would be the KM-02
overstatement in a new place.

### 4.8 Slot secret for a passphrase-and-shares slot (`slot_type = 0x03`)

Every other slot is one secret, and any one slot opens the container. This slot
is two: it opens only for someone holding **both** the passphrase **and** enough
shares. It exists for the case the other slots cannot express, an estate where
the executor knows the password and the family holds the strips, and neither
should be able to open the backup alone.

```
passphrase_key = KDF(kdf_input, slot_salt, slot_params)       32 bytes
                 -- §4.1's kdf_input, this slot's slot_kdf_id and parameters

share_secret   = §4.6's, reconstructed from k shares whose set id is
                 share_set_id_v2(slot_salt)                     32 bytes

both_input     = LP("keymaker.v2.passphrase-and-shares")
               || LP(passphrase_key)
               || LP(share_secret)

slot_key       = HKDF-SHA-256(both_input, slot_salt, "keymaker.v2.slot-key", 32)
```

`LP` is §4.1's, and the domain string differs from §4.1's, §4.6's and §4.7's, so
this slot's key can never equal a key another slot type would derive from the
same bytes.

**The shape of the record does not change**, as it did not for 0x01 and 0x02.
Same 48-byte prefix, same `wrapped_key`, bytes 3..7 reserved and zero. The
parameter block and `slot_kdf_id` are the passphrase's, bounded by §6 exactly as
for 0x00, and `slot_flags` bit 0 means what it means for 0x00: a key file is part
of `kdf_input`. `slot_kdf_id` is 0x00 or 0x01, **never** 0x02 (§6's pairing
table): the guessable half of this secret is a password, and a password under
HKDF alone is a password with no stretching.

**The shares are §4.6's, unchanged.** A writer splits `share_secret` exactly as
§4.6 does and writes `KMSHARE2` records whose set id is
`share_set_id_v2(slot_salt)`, so a strip for this slot looks like any other strip
and carries a set code (§4.6) like any other.

**Why two stages, and why in this order.** The memory-hard cost belongs on the
guessable input, so the passphrase goes through the slot's own KDF first, as it
would in a 0x00 slot. The share secret is 32 CSPRNG bytes and needs no
stretching, so the two are combined by HKDF, which is §4.6's construction for an
unguessable input. Feeding the share secret into Argon2id instead would pay a
memory-hard cost to defend a value that cannot be guessed; XOR-ing the two would
need its own argument for domain separation, where length-prefixed concatenation
under a domain string is the argument every other slot already uses.

**Reading.** A reader attempts a 0x03 slot only when it holds a passphrase *and*
shares, and only after the shares' set id matches this slot's
`share_set_id_v2(slot_salt)`, compared in full (§6), **before** the KDF runs. A
set for a different slot is then declined without paying for an Argon2id
derivation on its behalf. Every other outcome is §4.4's: a wrong passphrase, too
few shares or a mistyped strip disqualifies this slot and the walk continues.

A reader holding shares whose set id matches a 0x03 slot, but no passphrase,
**MAY** say that these shares open this backup together with the password. That
is not an oracle: the set id is derived from `slot_salt`, which is in the clear,
so the statement tells the holder nothing anyone holding the container could not
compute. It is the difference between "decryption failed", which sends an heir
to retype strips that were never wrong, and the one sentence they need.

**Writing.** A container **MAY** have a 0x03 slot as its only slot. That is the
point of the type: a plain 0x00 slot beside it would open the container with the
passphrase alone and make the shares decoration. The cost has to be stated where
the choice is made, not discovered later:

- **Both halves are needed, forever.** A forgotten passphrase or fewer than `k`
  strips loses the backup, and no other secret can stand in for either.
- **A reader that predates this section cannot open it.** §4.4 has it skip the
  unknown type, which is correct and means a container whose only slot is 0x03
  opens only in readers that implement this section.

A writer **SHOULD** say both before writing such a container. §4.7's "never
travels alone" rule does not apply: that rule exists because a passkey is
hardware that cannot be backed up, and both halves of this slot are archival,
one in a head or a password manager and the other on paper.

v3's `slot_table_mac` covers this slot as it covers any other (FORMAT-V3-DESIGN
§5), so removing a 0x03 slot from a v3 container is reported like any other
change to the table.

Vector. PBKDF2 with one iteration, which §6's reader bounds admit and its
writer policy does not, so that a third implementation can check the
construction without waiting for a real derivation:

| | |
|---|---|
| password | `correct horse` (no key file) |
| `slot_salt` | `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` |
| `slot_kdf_id`, parameters | 0x00 (PBKDF2), 1 iteration |
| `share_secret` | `404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f` |
| `passphrase_key` | `894e1ee6ba584197c33cfae7f050fe3691e8d79a9899caa8c71b206d604ddc21` |
| `slot_key` | `558d5bd0d8e944df524cfefacad4bf4f76602ba84ebe315d29044af809be9f8c` |

## 5. Payload: chunked AEAD

The change that removes the **format's** reason for a 100 MB cap. The app still
enforces one where it cannot stream, and the distinction is worth stating
precisely because the earlier wording here, "the change that removes the 100 MB
cap", reads as a promise the product does not keep everywhere.

v1 held the plaintext, the ciphertext and both together in memory, and
authenticated the whole thing as a single buffer; the cap followed from the
format. Chunking ends that: a conforming reader or writer can stream 1 MiB at a
time and nothing in this document imposes an upper bound on payload length.

What imposes a bound now is the application, and the bound depends on the
browser. `MAX_PLAINTEXT_SIZE` in `src/lib/keymaker-crypto.ts` is 100 MB, and
the in-memory paths hold the plaintext as one `Uint8Array` before encrypting
and again after decrypting, so the web app stops there in every browser unless
the paths below apply. Where the browser has a save dialog
(`showSaveFilePicker`, desktop Chromium such as Chrome and Edge) and a worker,
the app streams. It encrypts a file of up to 1 GiB, writing the container a
chunk at a time to a file the user chooses. It opens a KEYM v2, v3 or v4
backup of up to the container size that file becomes in two steps, a password
check and then "Save decrypted file…", writing the contents a chunk at a time to
a file the user chooses. Any browser with a worker verifies a backup of that
size a chunk at a time. Firefox and Safari have no save dialog, so they keep
the 100 MB limit to encrypt and to open, and the app says so. A KEYM v1 or
legacy IttyBitz file is a single block by format and stays at the in-memory
limit in every browser. The 1 GiB ceiling is a property of this build and its
recovery tool, not of the format: `reference/keym2.py` reads the whole file into
memory.

So: the format is unbounded, `reference/keym2.py` is bounded by the memory of
the machine running it, and the web app is bounded at 100 MB in memory and at
1 GiB where it can stream to a file the user chooses. How the streamed paths
meet §5.5 is recorded in the roadmap, section 9.7.

### 5.1 Structure

The plaintext is split into chunks of exactly **1 MiB (1,048,576 bytes)**,
except the last, which holds 0 to 1,048,576 bytes. Each chunk is encrypted
independently under the file key. The payload is the chunks in order, each
followed by its tag(s):

```
chunk_0 ciphertext || tag(s) | chunk_1 ciphertext || tag(s) | ... | chunk_n ...
```

Overhead is 16 bytes per chunk (32 for chained) — about 0.0015% at 1 MiB, which
is why the chunk size does not need to be tunable.

**The chunk size is a constant of the format, not a header field.** A header
field would be an attacker-controlled allocation size read before
authentication; a constant is bounded by construction. Varying it buys
essentially nothing at this overhead, and if a future need appears it is a
version bump. This is §3.1's principle applied to the one field most likely to
have been made configurable out of habit.

The chunk count is **`max(1, ceil(len(plaintext) / 1048576))`** — the fewest
chunks that can hold the plaintext.

A zero-length plaintext is therefore exactly one chunk containing zero
plaintext bytes, so a container always has at least one chunk and the final
chunk always exists. A plaintext whose length is a positive multiple of the
chunk size ends with a **full** final chunk; no empty trailing chunk is
emitted.

That second sentence is the one the reference had to add. Without it, a
plaintext of exactly 1,048,576 bytes has two readings that both satisfy "chunks
of exactly 1 MiB ... except the last, which holds 0 to 1,048,576 bytes": one
full final chunk, or a full chunk followed by an empty one. They differ by 16
bytes (32 chained) and in every nonce after the first, so two conforming
writers would produce different containers for the same input — and the decoder
accepts both, unambiguously, which is what makes it invisible to a round-trip
test inside a single implementation.

### 5.2 Nonces and the final-chunk flag

Chunk `i` (zero-based) uses the 12-byte nonce:

```
nonce_i = uint88_be(i) || final_flag        final_flag = 0x01 on the last chunk, 0x00 otherwise
```

This is the STREAM construction, the same shape `age` uses for its payloads.
Deterministic counter nonces are safe here because the key is per-container: the
master key is 32 fresh CSPRNG bytes for every container (§4.5), so no
(key, nonce) pair is ever reused.

**Master-key freshness is what makes this safe, and §4.5 states it as a MUST.**
This is the one place the envelope changed the shape of an existing requirement
rather than adding a new one, so it is worth being explicit about the move; §11.1
records it as an amendment to finding F5.

The first draft rested this property on the *salt*, because the salt was the
only thing that varied per container. Under that draft a writer who reused a
salt with the same password reused the key **and every nonce in the container**,
which for an AEAD means recoverable plaintext and forgeable tags. With a random
master key the salt no longer carries that weight: reusing one is back to being
what it was in v1 — bad practice that weakens per-container separation in the
KDF — rather than a total break.

The requirement did not disappear. It moved onto the field that now determines
the keys, and it is stated there.

The flag byte is what makes truncation detectable. Without it, an attacker
could drop trailing chunks and every surviving chunk would still authenticate
perfectly — the file would decrypt to a valid prefix of the original with no
error. With it, the final chunk is cryptographically distinguishable, so:

> A reader **MUST** reject a container in which the last chunk it consumes does
> not carry `final_flag = 0x01`.

That sentence is normative and load-bearing. It is exactly the class of
requirement that FORMAT.md originally omitted for parameter bounds (KM-14): the
implementation could satisfy every other check, produce plaintext, and still be
wrong.

For chained mode, both layers of a chunk use `nonce_i`. The two layers are
under independently derived keys, so an identical nonce value across them is
not a reuse.

### 5.3 AAD

Two AADs, because the slot table has to be mutable and the payload must not be.

```
payload_aad  = core header                      = container bytes [0, 8)
slot_aad_j   = core header || slot j's prefix   = bytes [0, 8) || slot_j[0, 48)
```

Both are contiguous ranges of actual container bytes. That is deliberate: an AAD
assembled out of fields a reader has to reconstruct is an AAD two
implementations can quietly disagree about.

Every chunk and every layer takes `payload_aad`. Each slot's wrap takes its own
`slot_aad_j`. Between them, every byte of the core header and every byte of
every slot prefix is authenticated.

**Why `slot_count` is in neither.** It is the one header byte no AEAD covers,
and that is a decision rather than an oversight:

- Putting it in `payload_aad` would mean adding a slot invalidates the whole
  payload. The point of the envelope is that it does not.
- Putting it in `slot_aad_j` would mean adding a slot invalidates every *other*
  slot's wrap — and re-wrapping those requires their secrets, which whoever is
  enrolling a passkey does not hold.

Either choice makes a container with more than one unlock path unmaintainable,
so it is left out of both. What that exposes, precisely:

- Editing `slot_count` moves `payload_offset`, so the reader reads the wrong
  bytes as slots, fails every unwrap, and reports a generic failure. No master
  key is recovered, so nothing downstream runs on attacker-chosen input.
- Truncating, duplicating or reordering the slot table achieves the same: a
  failure, or an unlock path that was already there.
- Nobody can *add* a working slot, because forging a `wrapped_key` needs the
  master key.

So the exposure is denial of service, on a file the attacker can already edit or
delete. That is a genuine gap in v1's single-sentence AAD rule and it is the
price of a mutable slot table — but it is not a confidentiality or integrity
gap, and the distinction is the whole reason the split is acceptable.

**Everything the AAD used to cover is still covered by one of the two.** The KDF
cost parameters moved into the slot prefix, so downgrading them breaks that
slot's unwrap before any payload byte is touched. `version` and `cipher_id` are
in the core header, so tampering with them breaks the payload.

**Ordering and splicing.** Chunk ordering is protected by the nonce rather than
the AAD: a reordered chunk is opened under the wrong counter and fails. Splicing
chunks between two containers fails because the master keys are independent
random values.

That last clause is narrower than the first draft's, which also claimed splicing
failed "because the headers differ". With the salt moved into the slot table,
two containers using the same cipher have byte-identical core headers, so that
half of the argument is gone. What replaces it is stronger than what it lost:
the first draft's two containers had equal keys whenever password and salt were
equal, and independent random master keys are unequal regardless.

### 5.4 Encryption and decryption

`SEAL(key, nonce, plaintext, aad)` for each `cipher_id`:

- cipher 0x00: `AES-256-GCM(key, nonce, plaintext, aad)`
- cipher 0x01: `ChaCha20-Poly1305(key, nonce, plaintext, aad)`
- cipher 0x02: `ChaCha20-Poly1305(chacha_key, nonce, AES-256-GCM(aes_key, nonce, plaintext, aad), aad)`

`OPEN` reverses it and, for chained mode, verifies the outer layer before the
inner one.

A chunk is `SEAL(payload key, nonce_i, chunk, payload_aad)`. **The slot wrap in
§4.3 uses the same `SEAL`**, under the slot key, the wrap nonce and that slot's
own AAD — which is why the wrap of a chained container is itself chained, and
why `slot_len` depends on `cipher_id`.

### 5.5 The streaming caveat that must not be lost

Chunked AEAD means plaintext becomes available a chunk at a time, and a chunk
that verifies is genuine — but **a prefix of verified chunks is not a verified
prefix of the file.** A container whose chunk 900 fails authentication has
already yielded 899 good chunks. An implementation that streamed those to their
destination has written 899 MB of attacker-chosen-truncation output.

Therefore:

> An implementation **MUST NOT** present partially decrypted output as a
> successful result, and **SHOULD** write to a temporary destination that is
> committed only after the final chunk verifies and carries `final_flag`.

This is the price of streaming and it should be stated in the specification
rather than discovered per implementation. v1 has no such hazard: it is
all-or-nothing by construction.

## 6. Bounds (normative from the start)

FORMAT.md §3.1 exists because the specification originally documented the cost
parameters and said nothing about bounding them, so the Python reference —
written faithfully from the prose — reproduced the vulnerability the TypeScript
had already fixed. In v2 the bounds are part of the format description rather
than an amendment to it.

| Parameter | Reading (MUST reject outside) | Writing (SHOULD enforce) |
|---|---|---|
| PBKDF2 `iterations` | 1 .. 10,000,000 | ≥ 600,000 |
| Argon2id `time_cost` | 1 .. 10 | ≥ 2 |
| Argon2id `memory_kib` | 1 .. 262,144 | ≥ 19,456 |
| Argon2id `parallelism` | 1 .. 8 | 1 .. 8 |

**Write floor raised, 7 October 2026.** The Argon2id writing column was
`time_cost` 1 .. 10 and `memory_kib` ≥ 8,192, which is about 1/24 of the
default's work and below OWASP's Argon2id minimum (19 MiB, two passes). A
writer SHOULD now refuse `time_cost` below 2 or `memory_kib` below 19,456.
Readers are unchanged, so every container written at the old floor still
opens, and a reader that describes a container's KDF as weak measures it
against this floor. The conformance suites write below the floor on purpose,
through an explicit opt-out in each implementation, because the published
vectors and the frozen fixtures do.

Carried over otherwise unchanged, including the asymmetry: upper bounds are the security
control and apply on read; lower bounds are policy for new containers only, so
that files written with older or lower settings still open.

Every bound above applies **per slot**, to that slot's own parameter block, and
disqualifies that slot rather than the container (§4.4).

`slot_kdf_id = 0x02` has no cost parameters and therefore no row: its eight
parameter bytes are reserved and the "reject non-zero reserved fields" rule below
is the whole of its validation.

**KDF and slot type are paired, in both directions:**

| `slot_type` | legal `slot_kdf_id` |
|---|---|
| 0x00 passphrase | 0x00, 0x01 — **never 0x02** |
| 0x02 Shamir | 0x02 — **only** |
| 0x03 passphrase and shares | 0x00, 0x01 — **never 0x02** (§4.8) |

A reader MUST disqualify a slot that violates either direction, before invoking
any KDF. The forbidden combinations are the two that would be silently wrong
rather than noisily wrong: a passphrase under HKDF is a password with no
stretching, and a 32-byte CSPRNG secret under Argon2id is a memory-hard cost paid
to defend an unguessable value. Only the first is a vulnerability, but a rule
that admits the second invites a writer to conclude the pairing is advisory.

Shamir-specific (§4.6). `n` is absent from the share record, so its bound binds
the writer only; everything else here is normative on read:

- a writer MUST reject `n` outside `k`..16;
- reject `k` outside 2..16;
- check every supplied share on its own first, against each rule here that
  concerns one share (its checksum, its padding bits, its `k`, its index). Then
  treat a share whose decoded record (`share_set_id`, `k`, index and value) is
  identical to one already supplied as that same share supplied twice, and drop
  it before the rules that concern the set (two different shares at one index,
  members that disagree about `k`, fewer than `k` shares). Pasting a strip
  twice, or scanning one twice, adds no information, and a reader that refused
  it told the person a correct set was wrong with nothing to say which line
  repeated. The comparison is of decoded records, so two spellings of one strip
  (case, spaces, hyphens) are the same share. A damaged copy is refused as
  damaged, never dropped as a repeat, and a record that differs from another in
  any one of its four fields is a different share;
- reject a share index outside `1..255`, and reject a supplied share set
  containing two *different* shares with the same index. Both bounds are on the
  *field element*, not on whatever number type the host language happens to be
  holding:
  the interpolation reduces every index modulo 256, so a check that admits a
  value the arithmetic then reduces to an already-present index — or to 0 — has
  not enforced the rule it appears to. An implementation MUST reject before
  interpolating rather than rely on its caller, because reconstruction from an
  index it never validated returns a clean 32-byte value that is simply wrong;
- reject a share whose recomputed checksum differs, or whose `share_set_id` does
  not match the one derived from the slot's `slot_salt`;
- reject a share text whose final base32 character carries non-zero padding bits;
- reject a share set whose members disagree about `k`;
- reconstruct from exactly the `k` lowest-indexed distinct shares, counting a
  share supplied twice once.

Additionally, a reader MUST:

- reject `slot_count` outside 1..8;
- reject any container shorter than `payload_offset` plus the minimum payload
  for one chunk;
- reject a payload whose length is not a valid chunk sequence for the declared
  cipher's tag overhead;
- reject non-zero reserved fields (§3.2, §3.3, §4.4) in any slot it attempts;
- validate a slot's bounds and reserved fields **before** invoking that slot's
  KDF;
- reject the container once the slot table is exhausted with no master key
  recovered — and only then;
- report every rejection as an ordinary decryption failure, with no detail that
  distinguishes which check failed — with the one exception §6.2 states, which
  is not a rejection of the file or of the secret.

An earlier draft of this list said "reject a container in which no slot carries
a `slot_type` it implements", which is a proxy for the exhaustion rule and
disagrees with it at the edges: a lone type-0x00 slot with `memory_kib` over the
cap has an implemented type, so that wording did not reject it, and it cannot be
attempted either, so nothing else did. Finding F6.

`slot_count`'s upper bound is 8. Nothing in the construction needs a small
number — the bound exists because §3.1's per-slot KDF cost multiplies by it, and
eight maximum-cost Argon2id derivations is roughly where a failed unlock stops
being something a user will sit through. It is a constant of the format for the
same reason the chunk size is one: a number an attacker cannot choose is worth
more than a number that can be tuned.

### 6.1 What that aggregate actually costs

The paragraph above puts the slot cap where "a failed unlock stops being
something a user will sit through". Measured, on a developer laptop, that is:

| slots | KDF at the §6 ceiling | pre-auth cost |
|---|---|---|
| 8 | Argon2id, 256 MiB, t=10, p=8 | ~41 s |
| 8 | PBKDF2, 10,000,000 iterations | ~315 s |

PBKDF2 is the worse case, by about seven times, which is not the direction the
table above suggests — it is the legacy option, so it is easy to assume it is
also the cheap one to abuse.

Two facts bound the damage. Only **passphrase** slots have cost parameters:
§6's slot_type/slot_kdf_id pairing requires Shamir and passkey slots to declare
HKDF, so an heir unlocking with shares or a passkey cannot be made to pay at
all. And neither implementation can *write* a second passphrase slot —
`add-shares` and `add-passkey` are the only slot-adders in `keym2.py`, and
`addShamirSlotKeym2` / `addPasskeySlotKeym2` in the TypeScript — so a container
carrying several is already anomalous.

**A conforming reader MUST NOT refuse a container for its aggregate cost.** It
is legal, another implementation will open it, and any limit low enough to
catch a hostile file is low enough to strand a backup someone is relying on.
Losing a seed phrase is a worse outcome than waiting five minutes for one.

What a reader SHOULD do is say so before spending the time. The cost is
declared in the header and computable with no secret at all, so an interactive
reader can price the unlock, state how much longer than usual it will take, and
offer a way out. The web app does this in `keym2UnlockCost`, and its Stop
control terminates the derivation rather than merely ignoring its result.

### 6.2 A slot whose KDF cannot run on this machine

A slot declaring Argon2id at §6's ceiling (`memory_kib` 262,144, 256 MiB) is
legal, and another machine opens it. A reader on a machine that cannot supply
what that KDF needs — memory, on a phone, in a browser tab whose WebAssembly
memory will not grow that far, or in a process under a low address-space limit;
or, for an implementation that runs Argon2id's lanes on threads, the threads —
cannot evaluate the KDF at all. That is neither a wrong secret nor a property of
the file. Reported as either, it sends the owner or the heir to retype a correct
password, and then to discard a sound backup. Until this section the references
did exactly that, because §4.4 and §6 were written for failures that are
properties of the file.

> **Classification.** A reader **MUST** tell a KDF that *could not run for lack
> of the machine resources it needs* — an allocation was refused, or a thread
> could not be started, whether by the operating system, the language runtime or
> the Argon2 implementation — from a KDF that *refused the slot's parameters*,
> such as `memory_kib` below 8 × `parallelism`. Only the first is covered here.
> The second is an ordinary per-slot rejection (§4.4, §6) and stays
> indistinguishable from a wrong secret. A failure the reader cannot positively
> identify as a lack of resources **MUST** be treated as the second kind. Only an
> Argon2id slot can be in the first kind; PBKDF2 and HKDF slots never are.
>
> **Slot-scoped.** A slot whose KDF could not run for lack of resources **MUST**
> disqualify that slot alone, as any per-slot failure does (§4.4). The walk
> **MUST** continue, and the container **MUST** still open through any other slot
> that opens it.
>
> **Precedence.** If any slot has *unwrapped* — its AEAD authenticated under the
> key the reader derived from the secret it supplied — and the master key that
> yielded does not open the payload, the reader **MUST** report §6's ordinary
> failure and **MUST NOT** report a lack of resources, whatever other slots could
> not run and whether they came before or after. An authenticated unwrap proves
> the secret was right for that slot, so what failed afterwards is the file: a
> damaged payload, an altered one, or a slot that does not belong to this backup.
> The report below says nothing is known to be wrong with the file, and that
> would no longer be true.
>
> **Exhaustion.** If the slot table is exhausted with no master key recovered,
> no slot unwrapped, and at least one attempted slot was disqualified for lack of
> resources, the reader **MUST NOT** report §6's ordinary failure. It **MUST**
> report that the machine lacked the resources, name the memory the slot declared
> (the largest, if several slots failed), say that what was supplied could not be
> fully checked here, and say to try a machine with more memory. It **MUST NOT**
> say that the secret was not tested, which is false when another slot ran, and
> rejected it, or that the secret or the file is wrong or damaged. If no
> attempted slot was disqualified for lack of resources, §6's ordinary failure
> applies unchanged.
>
> **Writing.** A writer that cannot run the KDF of a slot it is writing for lack
> of these resources **MUST** say so, **MUST** say that nothing was written, name
> the memory the chosen setting needs, and say what can be changed: to lower
> the memory or the parallelism setting, since the failure may be either (a
> machine that cannot start the threads fails the same way as one that cannot
> give the memory), or to use another machine. An implementation whose Argon2id
> runs on one thread **MAY** name the memory setting alone, because there the
> parallelism setting does not change what is allocated and lowering it cannot
> help. The browser is such an implementation: its hash-wasm 4.13.0 sizes one
> WebAssembly memory as `memory_kib` KiB plus a single 1 KiB block whatever the
> parallelism is, and computes the lanes one after another on that thread, so it
> cannot fail for want of threads. A writer that offers no such setting (an
> interface that always seals with fixed parameters) **MUST NOT** tell the
> person to lower one, and says to use another machine. It **MUST NOT** report
> that as a generic failure. The secret being stretched is the writer's own, so
> there is nothing for this report to leak.
>
> **Wording for what is being opened.** "At least one of its ways in" is true
> only of a container that can have several. A reader of one with a single
> password (v1) says what it needs to open instead.

**Why this is not an oracle.** The reading report depends on three things: the
slot's `memory_kib`, a header field anyone holding the file can read; the
resources of the machine the reader is running on; and which slots were
attempted. A slot is attempted only when the reader holds a secret of the kind
that slot wants (§4.4), and, for a slot that takes shares (§4.6, §4.8), a share
set that passes the checks made before any KDF runs: each strip's checksum, the
members agreeing about `k`, no two different strips at one index, and the set id
matching *this slot's* salt.

What is and is not independent of the secret:

- **Independent of its value.** A password, a key file, a PRF output or a share
  *value* is not examined before the KDF, so the right one and a wrong one give
  the same report. A forged strip that is well formed and carries the slot's set
  id, with the wrong value, gives it too.
- **Not independent of well-formedness.** A share set from another container, one
  with a mistyped strip, or one with too few strips is not attempted, so it
  gets the ordinary failure, while a well-formed set for this slot gets the
  report, whether or not its values are right. So the report does tell someone
  who supplied strips that they are well formed and belong to this slot. Every
  input to that is public: the checksum is computed from the strip, and the set id
  is a hash of the slot's own salt, which is readable from the file. Nothing is
  revealed about whether the values are correct.
- **Not independent of which slot unwrapped, in one case.** After the
  Precedence rule, the report implies that no slot unwrapped, and the ordinary
  failure after a slot could not run implies either that one did unwrap and the
  file is bad, or that nothing could not run. That is information about the
  secret, and it is the information an offline guess already gives: an unwrap is
  one AEAD check under a key derived from the guess, anyone holding the file can
  run it for any guess on their own machine, and the KDF's cost is the whole of
  the defence against that. It is visible only for a container whose
  payload does not open under a slot's key, which is a damaged or altered file;
  for an intact one an unwrap succeeds and the reader opens it.
- It is made only when no slot opened, so it cannot be used to learn which of
  several slots a secret belongs to. A slot the caller holds no secret for is not
  attempted (§4.4) and so cannot be reported.

§6's rule exists so that a *wrong secret* and a *damaged file* read the same.
This report is about neither, and the Precedence rule keeps it from being said
about a file that is known to be bad.

**What it does not cover.** PBKDF2 and HKDF slots consume nothing worth refusing,
so a failure from them is an ordinary disqualified slot. So is any failure of an
Argon2id KDF that is not positively a lack of memory or of threads: a backend
fault, or the library refusing the parameters. argon2's own error texts name
both kinds, and the second kind is the whole of its other list: "Memory cost is
too small" and "Memory cost is too large", "Time cost is too small" and "…too
large", "Too few lanes" and "Too many lanes", "Not enough threads" and "Too many
threads" are parameter refusals, and the rest are programming errors (a NULL
pointer, a missing callback) and encoding errors that cannot arise from a slot.
A reader that is killed outright by the operating system for exceeding its memory
(an out-of-memory kill, a crashed tab) never reaches this rule, and nothing in a
format can change that.

The same rule applies to a v1 container, which has one KDF and therefore one
"slot": a v1 reader that could not allocate the Argon2id memory MUST NOT report
a wrong password (FORMAT.md §10), and a v1 writer MUST say that nothing was
written.

## 7. Text armor

v1 armors a container for copy-paste as `KEYM1:<base64>`. The first four ASCII
bytes of that prefix are `K`, `E`, `Y`, `M` — byte-identical to the binary
magic. Format detection that sniffs four bytes therefore classifies a text
backup as a raw container and fails on the version byte, which is `'1'` (0x31),
with `unsupported version 49`. Both wrong and baffling, and it was hit in
practice by a text backup pasted back into the app.

The shipped fix checks the text prefix before the magic. That works, but it
makes correctness depend on the order of two checks in every implementation
that will ever read the format — exactly the kind of unwritten obligation the
Python reference exists to catch, and exactly what KM-14 was about.

v2 removes the ambiguity from the encoding instead:

```
keym2:<base64url-unpadded>
```

Lowercase `k` is 0x6B; the magic's `K` is 0x4B. One byte at offset 0
distinguishes the two encodings, so detection is a switch on the first byte
with no ordering dependency and no way for a reader to get it subtly wrong.

**Amended by §4.6.** The share prefix `KMSHARE1:` also begins with 0x4B, so byte
0 alone no longer separates every encoding this project defines. Byte 1 does:

| starts | encoding |
|---|---|
| `KE` | binary container, and the legacy `KEYM1:` armor — separated from each other at byte 4, as before |
| `ke` | `keym2:` armor |
| `KM` | `KMSHARE1:` share (§4.6) |

The property that mattered survives — the cases are disjoint on a fixed-length
prefix, so no reader depends on the order its checks are written in — but it is
now a two-byte property, and a sentence that says one byte should be corrected
rather than left to be true only of the version that wrote it.

A share pasted into the container field is precisely the wrong-box paste this
section exists for, so it must report *this is a share, not a container* rather
than a version error.

Armored output is **wrapped at 64 columns**. Line breaks are not part of the
encoding — every reader strips ASCII whitespace, v2's `dearmor` explicitly and
v1's via `atob`'s forgiving-base64 decode — so this is presentation only, needs
no version bump, and does not change any existing container.

What is wrapped is the base64url body, every 64 characters, with LF between
lines and none after the last. The `keym2:` prefix goes in front of the first
line, so that line is 70 characters. A writer that wraps differently writes a
valid armor that reads the same, but not the bytes `docs/vectors/text.json`
pins.

It is not cosmetic, though. One unbroken line is measurably hostile: a
`<textarea>` laying out a single 1 MiB line blocks the main thread for
~12 400 ms, against ~407 ms for the same megabyte wrapped. Since armor is
precisely what a user copies out and pastes back in to recover, emitting one
line meant handing people input the app then choked on. 64 rather than MIME's
76 because it is what PGP uses, it survives quoted-printable mail without
re-wrapping, and it fits an 80-column terminal with a quote marker.

A writer **MAY** emit unwrapped armor where line breaks are pure overhead — a
QR code, where capacity is a hard cliff. Both forms decode identically.

**§4.6's share text wraps differently** — groups of four separated by hyphens,
not lines of 64 — and the difference is not inconsistency. Container armor is
sized for a terminal and a mail client; a share is sized for someone reading it
off paper into a keyboard, where a fixed small group is what keeps your place.
A hyphen also lies inside QR alphanumeric mode, where a newline does not.

The prefix is **case-sensitive** and matched byte-for-byte. A reader that
accepted `KEYM2:` would reintroduce the exact collision this section removes,
while believing it was being lenient.

#### Characters a reader ignores

Every text form in this document (armor here, §4.6 share text, and §7.1/§7.3
paper parts) is copied, saved and retyped by people using whatever editor is to
hand, so a reader has to agree with every other reader about which characters
are not part of the text. The set is:

```
IGNORABLE = U+0009..U+000D  U+0020  U+0085  U+00A0  U+1680  U+2000..U+200A
            U+2028  U+2029  U+202F  U+205F  U+3000  U+FEFF
```

That is Unicode `White_Space` plus U+FEFF, the byte order mark a Windows editor
puts at the start of a UTF-8 file. A reader removes IGNORABLE characters from
both ends of the text before looking for a prefix, and ignores them inside
armor, share and part bodies. Any other character outside an encoding's
alphabet is rejected. Case-folding, where an encoding allows it (§4.6), applies
to ASCII letters only: a non-ASCII character is never folded into the alphabet,
so `ı` (U+0131) is not `I` and `ſ` (U+017F) is not `S`.

Where a text holds one item per line (paper parts, or shares pasted or saved
together), a reader ends a line at U+000A, at U+000D U+000A, and at a U+000D on
its own, and nowhere else. Those three are what a browser's text box hands over
as a line break, so a reader of a file has to agree with it. Each line is then
stripped of IGNORABLE characters at both ends, and a line left empty, or
beginning with `#`, is skipped. The other characters an editor may treat as a
line end (U+000B, U+000C, U+0085, U+2028, U+2029) are IGNORABLE, so inside a
line they are ignored like any other. A reader that also split at those broke a
part in two wherever an editor had left one, and a line holding only U+0085 was
a blank line to one reader and a failed share to the other.

This was written down after the two implementations were found to disagree on
it, each by inheriting its language's idea of whitespace: JavaScript's `trim`
removes U+FEFF and Python's `strip` does not, while Python's removes U+0085 and
U+001C..U+001F and JavaScript's does not, and each language's `upper()` folds a
few non-ASCII letters into ASCII ones. A saved backup that opened in the app and
failed in `keym2.py` was the concrete case. U+001C..U+001F are control
characters, not spacing, and are rejected.

Base64url without padding, so the armored form survives being pasted into a
URL, a filename, or a QR code without escaping — and so `=` never has to be
stripped by hand from a backup someone is trying to recover.

### 7.1 Paper parts

A container of any interesting size does not fit in one QR code. Version 40 at
error-correction level L holds 2,953 bytes, and **level L is the wrong choice
for paper**: it recovers 7% of a damaged symbol, and paper in a drawer for a
decade gets folded, stained, photocopied and sun-bleached. Paper wants level M
(15%, 2,331 bytes) at least. Either way a real backup spans several symbols, so
the format has to say how they are split and how they go back together.

```
KMPART1:<index>/<total>:<base64url-unpadded>
```

`index` is 1-based, `total` is the number of parts, both decimal without
leading zeros. The payload is a **slice of the raw container bytes**, not of the
armored text — slicing bytes and encoding each slice independently removes any
question about where one base64 group ends and the next begins.

Reassembly: collect the parts, require exactly one of each index in `1..total`
with every part agreeing on `total`, sort by index, concatenate the decoded
slices. The result is the container, byte for byte.

There is deliberately **no checksum**. An AEAD already covers the whole
container, so a mis-assembly fails authentication; a second integrity mechanism
would add nothing except a case where the two disagree and a reader has to
decide which to believe.

**The prefix continues §7's rule rather than bending it.** The two-byte table
above gains a third member and stays disjoint:

| starts | encoding |
|---|---|
| `KE` | binary container, and the legacy `KEYM1:` armor |
| `ke` | `keym2:` armor |
| `KM` | an auxiliary text artefact — **`KMS`** a share (§4.6), **`KMP`** a paper part |

`KM` is a family now rather than a single case, disambiguated at byte 2. A
prefix inside the `ke` family — `keym2p:`, say — was the obvious alternative and
is rejected: it would leave the container armor and a *fragment* of one
distinguishable only at byte 6, which is exactly the "correctness depends on the
order of two checks" problem §7 exists to remove.

A part pasted into the container field is the §7 wrong-box paste again, and gets
the same treatment: a reader **MUST** report *this is part i of n of a paper
backup, and you need all n of them* rather than failing it as a corrupt
container. It is the most likely wrong-box paste of the three, because someone
reassembling a paper backup is scanning symbols one at a time and the first one
has to go somewhere.

A single-part backup is still written `KMPART1:1/1:…` rather than as plain
armor. Special-casing `1/1` would mean an untested branch on the path that only
ever runs for the smallest backups, and the printed page saying "part 1 of 1" is
what stops someone searching a drawer for pages that were never printed.

### 7.2 The WebCrypto-only subset

A self-extracting page — one `.html` holding a container and a decryptor for it —
is not a new format. It is a **profile**: the subset of this document a reader
can implement using nothing but `crypto.subtle`, no WebAssembly and no
dependencies. Writing the subset down is what makes such a page checkable
against the specification rather than against itself.

The subset is forced, not chosen. WebCrypto has PBKDF2, HKDF, SHA-256 and
AES-GCM. It has never had Argon2id or ChaCha20-Poly1305 and no proposal exists
to add either. So:

| Field | Value in the subset | Why nothing else is possible |
|---|---|---|
| `cipher_id` | `0x00` only | 0x01 and 0x02 need ChaCha20-Poly1305 |
| `slot_type` | `0x00` only | 0x02's reconstruction is arithmetic, but §4.6's share text is a second encoding to get right — see below |
| `slot_kdf_id` | `0x00` only | 0x01 is Argon2id; §6 forbids 0x02 on a passphrase slot |

A writer of a self-extracting page **MUST** emit a container in this subset, and
**MUST NOT** emit one that carries a key file (§4.1's third field is `LP("")`).
A reader of the subset is otherwise an ordinary conforming reader: §4.4's skip
rule, §5.2's final-chunk rule and §6's bounds all apply unchanged, and a
subset reader that meets a slot it cannot attempt skips it exactly as §4.4 says.

**The container is ordinary.** That is the property worth protecting. The bytes
inside a self-extracting page are a KEYM v2 container that `reference/keym2.py`
opens, that the app opens, and that the page opens — three independent readers
of one file, which is the same argument the Python reference makes for the
format as a whole. A bespoke "simplified" container for this artefact would have
thrown that away in exchange for nothing.

**The downgrade is real and must be stated wherever the artefact is offered.**
PBKDF2-HMAC-SHA-256 is not Argon2id. It has no memory cost, so it is exactly the
KDF that GPUs and ASICs are good at, and a self-extracting page is the copy of a
backup most likely to be sitting somewhere an attacker can copy it from. This is
a durability-for-strength trade, and it is only worth making deliberately.

**Which is why the page carries its own container rather than a slot on the
user's.** The envelope makes the other option look free: add a second,
PBKDF2 slot to the container the user already has, and the page opens it while
the app keeps using the Argon2id slot. That is wrong, and the reason generalises
past this feature — **a container is only as strong as its weakest slot.**
Anyone holding those bytes attacks the PBKDF2 slot and ignores the other one, so
adding the slot would silently downgrade the user's real backup to buy a
convenience for a copy of it. The artefact gets a separate container, written
for it, and the user's backup is not touched. Slots are an unlock-path
mechanism, not a strength mechanism, and this is the case that shows the
difference.

**Key files are excluded rather than supported.** A self-extracting page that
embedded the key file would put both factors in one file, which is precisely the
property a key file exists to deny; one that silently dropped it would write a
weaker container than the user believes they have. Refusing is the only honest
third option, and it is what a writer MUST do.

**Shamir slots are excluded for a smaller reason and it is worth naming**, since
GF(256) is about forty lines and the exclusion looks over-cautious next to the
two that are forced. §4.6's share *text* — base32 with a checksum, a set id and a
threshold agreement rule — is a second encoding, and every line of it in the page
is a line that has to still be right in 2040 with nobody to fix it. The heir path
for a share set is `keym2.py`, which implements it once and is tested.

#### The embedding

```
<!--KEYM2-BEGIN-->
keym2:<base64url, wrapped per §7>
<!--KEYM2-END-->
```

A reader **MUST** take the bytes between the first `KEYM2-BEGIN` sentinel and
the next `KEYM2-END`, strip ASCII whitespace, and require the result to be a
single `keym2:` armor string. A page carrying zero sentinel pairs, or more than
one, **MUST** be rejected rather than guessed at.

**Sentinels rather than "find the `keym2:` in the file", which is the obvious
alternative and is wrong.** The page's own prose contains that string — it tells
the reader to run `keym2.py`, and it has to explain what the armor is — so a
scanner finds a sentence before it finds the backup. The failure would be silent
and would depend on wording.

**Comments rather than a `<script>` or a data attribute**, so that the armor sits
in the document as visible text. This is the case the whole artefact exists for:
if the page's JavaScript does not run in 2040 — a CSP, a locked-down viewer, a
browser that moved on — the container is still there in a text editor, still
`keym2:` armor, still openable by `keym2.py` or by any reader written since. The
sentinels are inside the `<pre>` so a comment node never reaches `textContent`
and the page's own parser and an external extractor read the same bytes.

This artefact is the one case in this document detected by a **substring** rather
than a prefix, so §7's order-independence needs restating rather than assuming:
the sentinel cannot occur inside any of the prefixed encodings, because `<` and
`!` are outside base64url, base32 and every prefix defined here. The cases stay
disjoint, so a reader may test for the sentinel before or after the prefix table
and get the same answer — which is the property §7 bought, kept rather than
weakened.

**A self-extracting page pasted into the container field is §7's wrong-box paste
again**, and takes the same treatment: a reader that recognises the sentinels
**MUST** extract the container and proceed rather than reporting a corrupt one.
Of the four artefacts this document defines it is the likeliest of all to be
pasted, because it is the one that looks least like a backup — it is a web page,
and someone who opens it and sees a password box has no reason to think the
bytes they need are in the same file.

### 7.3 Paper parts, version 2 (`KMPART2`)

§7.1 gives a paper part no checksum, no identity and no length, on purpose: the
AEAD covers the whole container, so a mis-scan fails authentication, and a second
integrity mechanism only invents a case where the two disagree. That reasoning is
still right about *integrity*. It is silent about *diagnosis*. A slip within the
base64 alphabet, a page from a different backup shuffled into the pile, and a
missing tail all reach a `KMPART1` reader as one generic "decryption failed",
which a person reads as a wrong password and answers by retyping a password that
was never the problem. `KMPART2` keeps the AEAD as the only authority on
integrity and adds exactly enough structure to tell those three apart, before the
KDF, so the reader can name which page is wrong instead of failing the set
blindly.

```
KMPART2:<index>/<total>:<cid>:<length>:<base64url-unpadded slice>:<part_checksum>
```

- `index`/`total` are §7.1's, 1-based decimal without leading zeros.
- `cid` is `base64url(SHA-256(container)[0:16])`, 22 characters: the container's
  128-bit fingerprint. It does double duty. Every part carries it, so a lone part
  names the backup it belongs to and a part from a different backup is caught
  before reassembly; and after reassembly the reader recomputes
  `SHA-256(reassembled)[0:16]` and requires it to equal the `cid` the parts agree
  on, which verifies the whole container to 128 bits. There is deliberately **no
  separate whole-container digest field**: that value *is* the fingerprint, so a
  second longer digest would carry nothing the fingerprint does not and would
  reintroduce the "two mechanisms disagree" case §7.1 was right to avoid.
- `length` is the container's total byte length in decimal. A set whose final
  part is truncated has every index present, so the index check passes; `length`
  is what turns that into "a part is shorter than it should be" before any
  hashing, rather than a less specific fingerprint mismatch.
- `part_checksum` is
  `base64url(SHA-256("keymaker.v2.part-checksum" || slice)[0:4])`, 6 characters.
  It localises damage: a part whose checksum fails is named, so the reader points
  at "part 3" rather than at the set. Four bytes is a diagnosis, not a guarantee.
  The fingerprint and the AEAD are the guarantees. A reader compares it **as
  text**: it recomputes the checksum, encodes it, and requires the six characters
  to be equal. Six base64 characters carry 36 bits for 32, so the last one has
  four spare bits, and a reader that compared decoded bytes accepted sixteen
  spellings of each checksum where the other accepted one. One part, one
  encoding, the rule §4.6 already set for shares.

Reassembly, in order: parse each part; require all parts to agree on `total`,
`cid` and `length`; require exactly one of each index in `1..total`; verify each
part's `part_checksum`, naming any that fails; concatenate the slices in index
order; require the concatenation's length to equal `length` and its
`SHA-256[0:16]` to equal `cid`. Only a set that clears all of those is handed to
the container reader.

`KMPART2` sits in the `KM` family beside `KMPART1`, disjoint at byte 7, the
version digit. A `KMPART2` pasted into the container field gets §7.1's wrong-box
treatment, reported as part i of n. The single-part `1/1` rule is §7.1's,
unchanged.

**Both versions are written and read, and a new backup is `KMPART2`.** §7.1's
reader stays frozen, because pages printed before this section must still
reassemble. A writer emits `KMPART2`; a reader dispatches on the version digit
and accepts either, and a set is single-version by construction because one split
writes one version.

#### Symbol size (writer guidance)

A reader accepts parts of any size: reassembly never asks how many bytes a part
holds. How much a writer puts in each symbol is therefore not a wire rule, but it
decides whether the printed page can be read at all, so it is written down here.

**A writer SHOULD size each part to fit a version-25 symbol at level M, 997
bytes, and not fill a version-40 symbol.** The paper vault prints each symbol 46
mm wide. A full version-40 symbol is 177 modules, 181 with its quiet zone, so
each module is 0.254 mm, a quarter of a millimetre. A phone camera has to hold
focus close to the page to resolve that, and a fold, a toner streak or a
photocopy can erase a whole module. Version 25 is 117 modules, 121 with the
quiet zone, which is 0.38 mm per module at the same printed width: half as wide
again, and more than twice the area.

The cost is more symbols. At 997 bytes, with §7.3's widest overhead reserved
(four-digit counts, a ten-digit length, the fingerprint and the checksum), a
`KMPART2` part carries 702 container bytes where a version-40 part carried
1,704. A typical backup of a few kilobytes goes from two or three symbols to five
to eight, which is a page, and each one is far easier to read.

| | version 40, M | version 25, M |
|---|---|---|
| symbol capacity | 2,331 bytes | 997 bytes |
| `KMPART2` payload per part | 1,704 bytes | 702 bytes |
| modules, with quiet zone | 181 | 121 |
| module width at 46 mm | 0.254 mm | 0.38 mm |

`keym2.py split` uses the same size by default, and writes `KMPART2`, as this
section already requires of a writer; `--v1` writes §7.1's `KMPART1` for an
older reader, and `--capacity` still overrides the size.

## 8. What this does not fix

- **Chained mode remains unproven as a combiner.** v2 does not change that and
  the wording in FORMAT.md §10 should carry over verbatim (this was KM-13).
- **Memory hygiene is still best-effort.** JavaScript gives no way to guarantee
  a buffer is gone.
- **The output side is not solved by the format.** Chunking removes the
  whole-file cost from encryption and derivation, but a browser that assembles
  the ciphertext into a Blob to trigger a download still holds it. Getting the
  full benefit needs the File System Access API where available, with the
  in-memory path as fallback — so the user-visible size cap may fall in stages
  rather than all at once. **The format change is necessary but not sufficient**,
  and claiming otherwise on the strength of the format alone would be the same
  mistake as claiming Argon2id worked because the Node tests passed.
  *What ships, November 2026:* where the browser has the save dialog (desktop
  Chromium), the app encrypts a file of up to 1 GiB straight to a file the user
  chooses, which is saved only when it is complete, and any browser with a worker
  verifies a backup of that size a chunk at a time. Browsers without the save
  dialog keep the in-memory cap of 100 MB for encrypting and for opening.
  Where the dialog exists, a backup above it is opened in two clicks and its
  contents written to a file the user chooses, which is closed, and so saved,
  only after the final chunk has verified under `final_flag`, as §5.5 asks.
- **Metadata.** Container length reveals plaintext length *exactly*: neither the
  payload nor the final chunk is padded, so overhead is a constant and container
  length determines plaintext length byte for byte. v2 adds no padding scheme:
  one is its own design with its own trade-offs, and bundling it would have made
  this document harder to review at the point where review was the only thing
  standing between a mistake and a permanent one. That decision is now settled
  rather than open — the format is frozen (§9), so padding is a v3 question.
  README.md states the leak plainly rather than leaving it to be discovered.
  *Answered by [FORMAT-V4-DESIGN.md](FORMAT-V4-DESIGN.md): v4 pads the payload,
  on request. v2 and v3 containers are exactly as this bullet says.*

- **The slot table is authenticated slot-by-slot, not as a whole.** §5.3 keeps
  `slot_count` out of every AAD so a table stays editable by someone holding one
  secret, and the cost of that is a table nothing covers: an attacker who can
  write the file can delete a slot, and the container still opens for everyone
  else. Reproduced — the owner sees nothing wrong while an enrolled heir is
  locked out permanently. [FORMAT-V3-DESIGN.md](FORMAT-V3-DESIGN.md) closes it
  with a master-key-derived MAC over the whole table, which keeps §5.3's
  editability property intact. v2 containers stay strippable; the fix is a new
  version, not a patch to this one.

## 9. Migration — done, and the format is frozen

Written as a plan; kept as a record. Every step below has happened, and step 2
is the one that closed the document.

1. `decryptData()` dispatches on the version byte. v1 containers keep the
   existing code path, byte for byte. The frozen fixtures guarantee it.
2. Writing switched to v2. `encryptContainer()` is the application's writer and
   it produces v2 only; nothing under `src/components`, `crypto-worker.ts` or
   `crypto-client.ts` reaches `encryptData()`, the v1 writer, any more — two
   writable formats would mean two formats to keep correct, and there is no
   reason to author new v1 files. `encryptData()` is not deleted, for a reason
   that is about testing rather than about the product: `reference/crosstest.py`
   has to be able to *construct* v1 containers to prove the v1 reader still
   opens them, and the frozen corpus was generated the same way. Retiring it
   outright would remove the v1 reader's strongest test.

   **This was the step that froze the format**, because it was the first moment
   a user held a v2 container. Everything in this document was revisable until
   it happened and none of it is afterwards, which is why the slot amendment had
   to land before it rather than after. It did; §11.1 records what that cost.
3. `reference/keym2.py` implements v2 **from this document alone**, as
   `reference/keym.py` did for v1. That is the check that the specification is
   complete: the reference is the only thing in the project that tests the prose
   rather than the code, and it is what produced KM-14.
4. `docs/RECOVERY.md` and `reference/recovery_test.py` must be updated together
   — the test executes the printed procedure, so a doc edit that is not matched
   by a test edit makes the printed procedure false.
5. New fixtures are **added** to `scripts/fixtures/keymaker/`, never
   substituted, and the v1 fixtures stay exactly as they are.

**What "frozen" still admits: a new slot type.** Frozen means no byte a reader
already interprets changes meaning. A new `slot_type` changes none: §4.4 has
every existing reader skip a type it does not implement, so a container carrying
one still opens through its other slots in every reader ever shipped, and one
whose only slot is the new type is refused by an old reader with the same
generic failure as any other unopenable file. §4.8 was added on exactly those
terms, and any future type must be too: a fixed-width record, the same prefix,
and nothing outside the slot that an old reader would read differently.

## 10. Review checklist

Items marked ✅ are answered by `reference/keym2.py selftest`, which executes
them rather than reasoning about them. The unticked ones need a human.

- [x] Is the `kdf_input` encoding injective for every `(password, key file)` pair,
      including empty password and empty key file? — ✅ *and see §4.1: the
      reference showed the digest, not the length prefixes, is what closes the
      KM-05 pair.*
- [x] Is `uint88_be(i) || flag` correct for the maximum container size the
      implementation will accept, with no counter overflow reachable? — ✅
      2^88 chunks of 1 MiB is 2^108 bytes; unreachable by construction, not by
      argument.
- [x] Does the final-chunk rule reject every truncation, including truncation
      exactly on a chunk boundary? — ✅ four truncations and one append, all
      rejected. Removing the flag byte from the nonce fails exactly the two
      boundary cases, which is the negative control for this row.
- [x] Can a chunk from container A verify inside container B under any
      circumstances? — ✅ splice test; the salt differs, so both the key and
      the AAD differ.
- [x] Does every rejection path run before the KDF? — ✅ structurally: header
      parsing *is* validation, so no unbounded `Header` can exist.
- [ ] Is 1 MiB defensible against both the tiny-file case (a 200-byte note) and
      the large-file case, or does either want a different constant badly enough
      to justify a header field after all? — **still open.** A 200-byte note
      pays 16 bytes of tag, i.e. 8%. Tolerable, but it is a judgement call, not
      something a test settles.
- [x] Does the Python reference, written only from this document, arrive at the
      same bytes as the TypeScript? — ✅ `reference/crosstest2.py` compares bytes
      across every KDF × cipher × key-file combination and every chunk-boundary
      size. This is the row that motivated finding F1: until the chunk count was
      pinned, the two implementations could have differed *while both conformed*.
- [x] Does format detection distinguish `keym2:`, the binary magic, and every
      legacy prefix by inspecting bytes alone, with no dependence on the order
      the checks are written in? — ✅ the three cases are disjoint on byte 0.

Added by the slot amendment (§4):

- [x] Does a reader skip a slot type it does not implement and still open the
      container from a slot it does? — ✅ tested with a slot type no
      implementation understands. Getting this wrong is a data-loss bug, not an
      interop bug (§4.4).
- [x] Can a slot be rewritten, added and removed while holding exactly one
      slot's secret? — ✅ this is the requirement that forced both the constant
      wrap nonce (§4.3) and `slot_count`'s absence from the AAD (§5.3), so it is
      executed rather than argued.
- [x] Is every byte of the core header and every byte of every slot prefix
      covered by some AAD? — ✅ split byte-flip sweep, and the negative control
      is that removing either AAD leaves survivors.
- [x] Is `slot_count`'s exclusion from both AADs confined to denial of service —
      can a tampered `slot_count` ever yield a master key? — ✅ every mutation
      of it fails before the payload is reached.
- [ ] Is 8 the right cap on `slot_count`? — **open, and a judgement call.** It
      bounds worst-case failure time at eight KDF invocations (§6). Nobody has
      yet needed more than four slots, but nobody has used this yet either.

Added by the Shamir slot (§4.6):

- [x] Are the polynomial coefficients independent across all 32 byte positions,
      demonstrated rather than asserted? — ✅ and this is the row that justifies
      the whole checklist. The control splits with one coefficient set shared
      across positions; it **still round-trips**, and a one-share attack then
      recovers the secret from 256 candidates. The suite carries both halves
      permanently: the attack must succeed against the degenerate split and fail
      against the real one. Reverting `shamir_split` to reuse coefficients fails
      exactly one check — the one that exists for it.
- [x] Does `k−1` shares yield nothing? — ✅ all ten 2-subsets of a 3-of-5 split
      reconstructed; none is the secret and all ten differ from each other. By
      enumeration, not by citing the theorem.
- [x] Do the Python and TypeScript implementations produce identical share bytes
      from identical coefficients, and identical containers from identical share
      secrets? — ✅ `crosstest2.py` compares the enrolled container and all five
      share strings. Both controls confirm it bites: transposing the coefficient
      block and regrouping the base32 each fail the share comparison.

      **The first control is the reason this row is worded about shares and not
      just containers.** Transposing the coefficients leaves the container
      *byte-identical* — the wrapped key does not depend on them — and changes
      only the printed strings. A conformance test that compared containers
      alone would have passed while the two implementations issued
      mutually-unusable share sets.
- [x] Does a reader skip a Shamir slot it does not implement and still open the
      container from a passphrase slot beside it? — ✅ §4.4's skip rule with a
      real slot type behind it for the first time, tested by narrowing the
      implemented-types set to simulate a reader shipped before §4.6. Getting
      this wrong is a data-loss bug: enrolling shares would make the container
      unopenable by the passphrase still sitting in slot 0.
- [x] Is the share text encoding injective — does exactly one text decode to a
      given share, with non-zero padding bits rejected? — ✅ removing the padding
      check fails exactly that test; without it each share has 16 spellings.
- [x] Does a share from a different set fail on `share_set_id` rather than
      reconstructing a plausible wrong secret? — ✅ two checks, and removing the
      id comparison fails both and nothing else.
- [x] Is the GF(256) multiply free of secret-indexed table lookups and
      data-dependent branches? — ✅ by reading it, since no test can see this;
      both conditionals are arithmetic masks and the only branch is on the
      public constant 254. The suite additionally asserts the function holds no
      large constant, which catches a later "optimisation" back to tables.

One more row, added by implementing it rather than by planning it:

- [x] Is "reconstruct from exactly the `k` lowest-indexed shares" observable, or
      is it unfalsifiable prose? — ✅ it looked unfalsifiable, since genuine
      shares agree on every subset. Corrupting a high-indexed share *with a
      valid checksum* makes the rule the difference between recovering the
      secret and not, and removing the sort fails that check alone.

## 11. Findings from the reference implementation

`reference/keym2.py` was written from this document and nothing else, across
three passes. Four gaps came from the first draft (F1–F4), a fifth from writing
the TypeScript against the same prose (F5), two more from re-deriving the
reference against the slot amendment (F6–F7), and an eighth from deriving it
against §4.6 (F8). All eight are fixed above.

They are recorded here because the point of the exercise is the document, and a
fix with no record of what it fixed invites the same gap back on the next edit.
§11.1 is that record for the slot amendment itself.

The two newest are worth noting as a pair: **F6 and F7 are both cases of a rule
written for one unlock path failing on two.** §3.3's "reject" and §6's
rejection condition were each perfectly well-defined while a container had a
single slot, and each became ambiguous the moment it could have several. Neither
was a wrong statement; both were statements whose scope stopped being obvious.
That is the same shape as KM-14 and F1, in a section added specifically to avoid
repeating it.

| # | Section | Gap | Severity |
|---|---|---|---|
| F1 | §5.1 | Chunk count for a plaintext that is an exact multiple of the chunk size | **Interop-breaking** |
| F2 | §7 | Armor prefix case sensitivity unstated | Minor |
| F3 | §3.3 | "Bit 0" not defined as LSB or MSB | Minor |
| F4 | §4.1 | Character encoding of the context literals unstated | Cosmetic |
| F5 | §5.2 | Salt freshness stated as description, not requirement, though deterministic nonces make reuse catastrophic | **Normative gap** — since amended, §11.1 |
| F6 | §6, §4.4 | Rejection condition stated as "no slot of an implemented type" — a proxy for slot-table exhaustion that disagrees with it whenever a slot has a known type but unusable parameters | **Normative gap** |
| F7 | §4.4, §3.3 | Whether a *skipped* slot's reserved fields must still be rejected is unstated, and the two readings differ by whether a Phase 4 slot type bricks older readers | **Normative gap** |
| F8 | §4.6, §F | Re-passwording a slot writes a *passphrase* slot, so aiming it at a share-set slot converts one and invalidates every printed share, silently | **Data loss**, tool-level |

**F8 is the first finding in this project that is not about the format at all.**
The container is fine either way: replacing one unlock path with another is
exactly what a mutable slot table is for, and §4.3's constant wrap nonce exists
so that it can be done holding one secret. What the amendment changed is what
sits on the other end of a slot. Re-passwording used to move a secret that lives
in someone's head; now it can annihilate `n` pieces of paper distributed to `n`
people, with the same call and no output.

Fixed in the reference by refusing unless `replace_slot_type=True` is passed,
which is the same shape as `remove_slot`'s refusal to remove the last slot. It
is recorded here rather than only in the code because any second implementation
inherits the hazard the moment it implements §4.6, and nothing in §4.6 warns it.

That the reference has this guard and the specification cannot mandate it is the
honest position: "do not silently destroy an artifact the user is holding in
their hand" is a property of a tool, not of a byte layout.

**F5 came from writing the second implementation**, not the first: building a
byte-equality harness forces you to ask for a fixed salt, and asking exposes
that nothing in the document forbids it. v1 tolerated the same mistake far
better, so the instinct carried over from v1 is wrong here. Now stated as a
MUST in §5.2.

**F1 is the one that matters,** and it is worth understanding why it survived
review. Both readings decode correctly, and both round-trip perfectly *within*
one implementation — the ambiguity is on the writer side only. A test suite
built around round-trips cannot see it. It would have surfaced as a
cross-implementation byte mismatch months later, with two implementations each
correctly citing §5.1 in their defence.

That is the same shape as KM-14: not a wrong statement, an absent one, in a
place where every implementation quietly makes the same guess until one does
not.

### On the value of negative controls, again

Two of the four controls run against this reference did **not** fail when the
corresponding protection was removed, which means those two tests were proving
nothing:

- Stubbing `LP()` to the identity left all checks green — because §4.2's
  fixed-width digest already closes the collision the test was aimed at. The
  test was at the wrong layer.
- Removing both reserved-field checks left all checks green — because flipping
  a reserved bit in a finished container breaks the AAD, so it fails on the tag
  regardless. Testing §3.3 requires forging a container whose header is
  *internally consistent*: reserved bit set, payload sealed under that header.

Both tests were rewritten and both controls now bite. Neither gap was
detectable by reading the tests; only by deleting the code they were supposed
to be testing.

### 11.1 What the slot amendment cost

The slot table was added *after* both implementations existed and after this
document had been reviewed once. That is the wrong order, and recording why it
happened matters more than the fact that it did: `docs/ROADMAP.md` §Phase 3 had
required an envelope key from the beginning, this document never carried one,
and nobody noticed the disagreement until the TypeScript was already merged. Two
documents, one of them wrong, and no step in the process compares them to each
other.

The correction was affordable only because of a property that was days from
expiring: **nothing had written a v2 container.** Had the UI shipped first, the
same edit would have been a second migration for every user holding a v2 file —
precisely what the roadmap warned about, in the sentence this document failed to
act on.

What it spent, and what it bought:

| | |
|---|---|
| **Spent** | §3.1's fixed 48-byte header, and with it "every offset is a constant". `payload_offset` is now computed from two fields. |
| **Spent** | v1's single-sentence AAD rule. There are two AADs now (§5.3), and `slot_count` sits outside both — a denial-of-service exposure the first draft did not have. |
| **Spent** | Worst-case time to a failed unlock, multiplied by up to `slot_count` (§3.1). |
| **Spent** | Two fresh normative gaps, F6 and F7 — rules that were unambiguous with one unlock path and stopped being so with several. Re-deriving the reference found both, which is the process working, but they are gaps the first draft did not have. |
| **Gained** | F5 downgraded: deterministic nonces no longer depend on salt freshness, because the payload key is random per container (§5.2). |
| **Gained** | Splice resistance that survives a salt-reuse bug, which the first draft's did not (§5.3). |
| **Gained** | Re-passwording without re-encrypting, and Phase 4 items 1, 2 and 4 without a second migration. |

**F5 is amended, not closed.** The finding was that salt freshness was stated as
description in a design where deterministic nonces made it a requirement. The
requirement is still real and still a MUST — it has moved onto `master_key`,
which is now the field that determines the keys (§4.5). The salt keeps a weaker
freshness requirement of its own, for slot-key distinctness. Anyone who read the
original F5 and concluded "the salt is the load-bearing secret here" would now
be wrong, which is why the finding is edited in place rather than left standing
beside a section that contradicts it.

**What this amendment deliberately did not do.** It did not specify the
passkey-PRF or Shamir slot layouts (§4.4). Reserving their type codes is the
part that removes the second migration. Writing their wire formats now, with no
implementation to test the prose against, would be repeating KM-14 on purpose —
in a document whose §11 exists because of KM-14.
