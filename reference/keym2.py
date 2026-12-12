#!/usr/bin/env python3
"""
Independent reference implementation of the **KEYM v2** container format.

Written from ``docs/FORMAT-V2-DESIGN.md`` alone — which is the entire point of
it. The v1 reference caught KM-14 this way: the specification documented the KDF
cost parameters and never said to bound them, so an implementer working
faithfully from the prose reproduced a vulnerability the TypeScript had already
fixed. The document was the defect.

So this file is not a port. Nothing here was read off an implementation, and
where the specification failed to determine the bytes, that is recorded as a
finding rather than resolved by looking at what some other code happens to do.

  Reading order for a reviewer:
    §A  what the specification did not pin down  (the findings)
    §B  constants and bounds
    §C  core header and slot table
    §D  key derivation and the envelope
    §D2 Shamir share sets (document §4.6)
    §E  payload
    §F  slot mutation
    §G  armor and format detection
    §H  CLI and self-test

Two dependencies, pinned in requirements.txt, both for primitives only:
``cryptography`` and ``argon2-cffi``. Every format decision is in this file.


================================================================================
§A  WHAT THE SPECIFICATION DID NOT PIN DOWN
================================================================================

Seven gaps across three passes. A1–A4 came from the first draft of the document.
A5–A6 came from the multi-slot amendment (document §4). A7 came from the Shamir
amendment (document §4.6). They are recorded in the document as F6, F7 and F8.

Only A1 can make two conforming implementations disagree on the bytes, and it is
the reason this exercise exists.

--------------------------------------------------------------------------------
A1. BLOCKING — the chunk count for a plaintext that is an exact multiple of the
    chunk size is not determined.

§5.1 says the plaintext is split into chunks "of exactly 1 MiB ... except the
last, which holds 0 to 1,048,576 bytes". For a plaintext of exactly 1,048,576
bytes, both of these satisfy that sentence:

    (a) one chunk carrying 1,048,576 bytes, final_flag = 1
    (b) one full chunk (final_flag = 0) then an empty chunk (final_flag = 1)

They differ in length by 16 bytes (32 chained) and in every nonce after the
first. Two conforming writers therefore produce different containers for the
same input, which breaks the cross-implementation byte-equality check the
project relies on.

Note the decoder is *not* ambiguous: both forms parse, unambiguously, to the
same plaintext (see ``_chunk_layout``). This is a writer-side gap only, which is
what makes it easy to miss — a round-trip test inside one implementation passes
either way.

    RESOLVED HERE AS (a): the fewest chunks that can hold the plaintext,
    i.e. ``max(1, ceil(n / CHUNK_SIZE))``. The document now says so.

--------------------------------------------------------------------------------
A2. MINOR — the armor prefix's case sensitivity is not stated.

§7's whole argument is that one byte at offset 0 distinguishes armor from the
binary magic: lowercase ``k`` (0x6B) versus ``K`` (0x4B). A reader that accepted
``KEYM2:`` case-insensitively would reintroduce precisely the collision the
section exists to remove, and would do so while believing it was being helpful.

    RESOLVED HERE AS: byte-exact, case-sensitive ``keym2:``. See ``dearmor``.

--------------------------------------------------------------------------------
A3. MINOR — "Bit 0" is not defined as least- or most-significant.

Inherited from FORMAT.md §4, which does the same. Universally read as LSB-first,
but a specification that turns on rejecting non-zero reserved bits should say
which bits those are.

    RESOLVED HERE AS: bit 0 is the least significant bit, value 0x01.

--------------------------------------------------------------------------------
A4. MINOR — the character encoding of the context strings is not stated.

§4.1 writes ``LP("keymaker.v2.kdf-input")`` without saying how the literal
becomes bytes, while the password in the same expression *is* given an explicit
encoding ("NFC_UTF8"), which invites the reader to wonder whether the omission
next to it is meaningful.

    RESOLVED HERE AS: ASCII, byte-identical to UTF-8 for these literals.

--------------------------------------------------------------------------------
A5. SUBSTANTIVE (new; document F6) — "no slot it implements" is the wrong
    rejection condition, and the document states it twice in incompatible ways.

§6 requires a reader to "reject a container in which no slot carries a
``slot_type`` it implements". But §6 also says bounds apply per slot, and that a
slot whose parameters are out of bounds is "unusable, which is the same outcome
as a slot whose secret the reader does not hold".

Those two sentences disagree about a container holding exactly one slot, of type
0x00, with ``memory_kib`` above the cap. Its type *is* implemented, so the first
sentence does not reject it — but it cannot be attempted either, so the reader
reaches the end of the slot table with no master key and no rule telling it what
to do.

    RESOLVED HERE AS: the condition is **no slot the reader can attempt**, which
    subsumes both unknown types and unusable parameters. A reader fails when the
    slot table is exhausted without a master key, whatever the reason each
    individual slot was passed over. See ``decrypt``.

    The document is corrected to state the exhaustion rule once, rather than
    stating a proxy for it in two places that disagree at the edges.

--------------------------------------------------------------------------------
A6. SUBSTANTIVE (new; document F7) — whether a skipped slot's reserved fields
    must still be rejected is unstated, and the two plausible answers have
    opposite forward-compatibility consequences.

§3.3 says reserved fields MUST be rejected when non-zero. §4.4 says a reader
MUST skip a slot whose ``slot_type`` it does not implement. Neither says which
rule wins for the reserved bytes *inside* a slot that is being skipped.

It matters, and not subtly. If a reader validates the internals of slots it
skips, then any future slot type that gives meaning to a currently-reserved byte
makes every container carrying one unopenable by every reader shipped before it
— including through its own passphrase slot, which is untouched and valid. That
is the exact data-loss outcome §4.4's skip rule exists to prevent, reintroduced
by a rule from a different section.

    RESOLVED HERE AS: **a reader validates only the slots it attempts.** A
    skipped slot is checked for nothing but the space it occupies. This is safe
    because a slot that is never attempted cannot contribute to the master key
    or to the payload — it is inert bytes inside a length the reader already
    knows.

    §3.3's argument survives unchanged for every slot that is attempted, which
    is the only place it was ever doing work.

--------------------------------------------------------------------------------
A7. SUBSTANTIVE (new; document F8) — §4.6 adds a slot type whose secret is a
    physical artifact, and nothing warns that the existing slot operations can
    destroy it.

Re-passwording writes a *passphrase* slot. Point it at a share-set slot and it
converts one: the container stays valid, the new password works, and every
printed share for that set is now scrap, with no output saying so. Before §4.6
the worst case was forgetting a password you had just replaced. Now it is `n`
pieces of paper in `n` people's hands.

The format cannot fix this — replacing one unlock path with another is exactly
what a mutable slot table is for, and §4.3's constant wrap nonce exists so that
it can be done holding a single secret. The hazard is that "re-password" and
"annihilate the share set" became the same call.

    RESOLVED HERE AS: ``rewrap_slot`` refuses unless ``replace_slot_type=True``,
    the same shape as ``remove_slot``'s refusal to remove the last slot. Recorded
    in the document as F8 so that a second implementation inherits the warning
    rather than the bug — nothing in §4.6 itself would have told it.

--------------------------------------------------------------------------------
Not a defect, but worth a sentence in the document: ``keyfile_digest``
concatenates without a length prefix, in a section whose subject is that
unprefixed concatenation is ambiguous. It is fine — the prefix is a fixed
constant, so ``k -> "keymaker.v2.keyfile" || k`` is injective — but every
careful reader will stop on it.

Also not a defect, but worth knowing: this reader stops at the first slot that
unwraps. The document does not require it to, and the alternative (attempt every
slot regardless) would hide *which* slot matched from an observer timing the
unlock. Stopping early is chosen because eight Argon2id invocations to open a
file that opened on the first one is not a cost worth paying to conceal an index
from someone who is already holding the container.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import errno
import hashlib
import hmac
import io
import math
import os
import re
import secrets
import stat
import struct
import sys
import tempfile
import unicodedata
from dataclasses import dataclass
from typing import Iterable, Optional

from argon2.exceptions import HashingError
from argon2.low_level import Type as Argon2Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


# =============================================================================
# §B  CONSTANTS AND BOUNDS
# =============================================================================

MAGIC = b"KEYM"

VERSION_V2 = 2
VERSION_V3 = 3
VERSION_V4 = 4
SUPPORTED_VERSIONS = (VERSION_V2, VERSION_V3, VERSION_V4)

# The version this implementation *writes* by default.
#
# v3 §6 says writers SHOULD emit v3, and both implementations now do. The three
# things that had to be true first are:
#
#   1. A second implementation to compare bytes against (phase 3), or the
#      conformance job would have had nothing to hold a v3 container to.
#   2. Frozen v3 fixtures (phase 4), or moving the default would have retired
#      the corpus's coverage rather than extended it.
#   3. Every shipped reader able to open v3 — including the decryptor embedded
#      in a self-extracting page, which cannot be updated afterwards because it
#      travels inside the backup it opens.
#
# Reading is unaffected and deliberately permissive: v1, v2 and v3 all open, and
# nothing rewrites an existing file. `encrypt(..., version=VERSION_V2)` still
# writes v2 for anyone who needs to produce one — a vector for the frozen
# corpus, say, or a container for a reader that predates v3.
#
# v4 (docs/FORMAT-V4-DESIGN.md) pads the payload so the container's length
# stops stating the plaintext's, and is written on request only:
# `encrypt(..., version=VERSION_V4)`, `--pad` on the CLI. v4 §6 says MAY,
# not SHOULD, and does not move this default, because the cost lands on
# the writer's medium: on paper, more bytes are more symbols.
VERSION = VERSION_V3

# §3. The header is in two parts and the split is load-bearing (§5.3): the core
# header is authenticated by the payload, each slot prefix by its own wrap, and
# slot_count by neither.
#
# The unsuffixed names are v2's, kept because most of the selftest and the
# frozen corpus exercise v2, though v3 is what this file writes by default
# (VERSION above) and `--v2` opts back into v2. v3 widens the core header and inserts
# the slot-table MAC ahead of the table, so every offset past byte 4 moves;
# `core_header_len`, `slot_count_offset` and `slot_table_offset` below are the
# version-dependent forms, and code that can see either version uses those.
CORE_HEADER_LEN = 8      # bytes [0, 8) — the payload AAD
SLOT_COUNT_OFFSET = 8
SLOT_TABLE_OFFSET = 9

# v3 §3. The core header grows by the 16-byte container_id; slot_table_mac sits
# between slot_count and the table, at a fixed offset, so a reader reaches it
# without first trusting slot_count.
CONTAINER_ID_LEN = 16
SLOT_TABLE_MAC_LEN = 32
CORE_HEADER_LEN_V3 = 24        # bytes [0, 24)
SLOT_COUNT_OFFSET_V3 = 24
SLOT_TABLE_MAC_OFFSET_V3 = 25
SLOT_TABLE_OFFSET_V3 = 57

SLOT_PREFIX_LEN = 48     # §4.4, bytes [0, 48) of a slot
SLOT_SALT_OFFSET = 8     # within the slot
SLOT_PARAMS_OFFSET = 40  # within the slot

SALT_LEN = 32            # §4.4, both KDFs
KDF_PARAM_LEN = 8        # §3.2
MASTER_KEY_LEN = 32      # §4.3
SLOT_KEY_LEN = 32        # §4.3
NONCE_LEN = 12           # §5.2, uint88 counter || flag byte
TAG_LEN = 16             # AES-GCM and Poly1305 alike

# §6. Bounded by a constant of the format, never by another field.
SLOT_COUNT_MIN, SLOT_COUNT_MAX = 1, 8

# §5.1. A constant of the format, deliberately not a header field: a header
# field would be an attacker-controlled allocation size read before
# authentication.
CHUNK_SIZE = 1024 * 1024

KDF_PBKDF2 = 0x00
KDF_ARGON2ID = 0x01
KDF_HKDF = 0x02          # §3.2, added by §4.6 — no cost parameters, on purpose
CIPHER_AES = 0x00
CIPHER_CHACHA = 0x01
CIPHER_CHAINED = 0x02

# §4.4. A reader skips what it does not implement (§4.4, finding A6).
SLOT_TYPE_PASSPHRASE = 0x00
SLOT_TYPE_PASSKEY_PRF = 0x01     # §4.7
SLOT_TYPE_SHAMIR = 0x02          # §4.6
SLOT_TYPE_PASSPHRASE_AND_SHARES = 0x03   # §4.8
IMPLEMENTED_SLOT_TYPES = frozenset(
    {SLOT_TYPE_PASSPHRASE, SLOT_TYPE_PASSKEY_PRF, SLOT_TYPE_SHAMIR,
     SLOT_TYPE_PASSPHRASE_AND_SHARES})

# §6, and normative in both directions. A passphrase under HKDF is a password
# with no stretching at all, and nothing in any output would reveal it; a
# 32-byte CSPRNG secret under Argon2id is a memory-hard cost paid to defend an
# unguessable value. Only the first is a vulnerability, but a rule that admits
# the second invites a writer to read the pairing as advice.
LEGAL_KDFS_FOR_SLOT_TYPE = {
    SLOT_TYPE_PASSPHRASE: frozenset({KDF_PBKDF2, KDF_ARGON2ID}),
    SLOT_TYPE_PASSKEY_PRF: frozenset({KDF_HKDF}),
    SLOT_TYPE_SHAMIR: frozenset({KDF_HKDF}),
    # §4.8: the guessable half is a password, so the passphrase KDFs and never
    # HKDF alone, exactly as for 0x00.
    SLOT_TYPE_PASSPHRASE_AND_SHARES: frozenset({KDF_PBKDF2, KDF_ARGON2ID}),
}

# §3.3. The container flags byte is entirely reserved now; the key-file hint
# moved to slot_flags, because it describes a slot and not a container.
CORE_FLAGS_RESERVED_MASK = 0xFF
SLOT_FLAG_KEYFILE = 0x01         # §4.4 bit 0 — see finding A3
SLOT_FLAGS_RESERVED_MASK = 0xFE

# §4.3. Constant, and deliberately not the slot index: binding a wrap to its
# position would mean removing a slot forces every later slot to be re-wrapped,
# and re-wrapping needs that slot's secret. The 0xFF final byte puts it outside
# §5.2's nonce space, where every payload nonce ends in 0x00 or 0x01.
WRAP_NONCE = (0).to_bytes(11, "big") + b"\xff"

ARMOR_PREFIX = b"keym2:"  # §7 — case-sensitive, see finding A2

# §7. Presentation only; whitespace is not part of the encoding. 64 matches the
# TypeScript, and PGP, and survives quoted-printable mail without re-wrapping.
ARMOR_COLUMNS = 64

# §4.1 / §4.3 domain separation. ASCII, see finding A4.
CTX_KDF_INPUT = b"keymaker.v2.kdf-input"
CTX_KEYFILE = b"keymaker.v2.keyfile"
INFO_AES = b"keymaker-v2-aes"
INFO_CHACHA = b"keymaker-v2-chacha"
INFO_SLOT_AES = b"keymaker-v2-slot-aes"
INFO_SLOT_CHACHA = b"keymaker-v2-slot-chacha"

# §4.6 domain separation. The input string differs from CTX_KDF_INPUT so that a
# 32-byte passphrase and a 32-byte share secret can never derive the same slot
# key, and INFO_SLOT_KEY is HKDF's info rather than a context prefix.
CTX_SHAMIR_INPUT = b"keymaker.v2.shamir-input"
CTX_SHARE_SET = b"keymaker.v2.share-set"
CTX_SHARE_CHECKSUM = b"keymaker.v2.share-checksum"
INFO_SLOT_KEY = b"keymaker.v2.slot-key"

# §4.7, and the same separation argument a third time: a 32-byte passphrase, a
# 32-byte share secret and a 32-byte PRF output must not be able to reach the
# same slot key.
CTX_PASSKEY_INPUT = b"keymaker.v2.passkey-input"

# §4.8, a fourth domain string, for the slot that takes a passphrase and a share
# set together.
CTX_BOTH_INPUT = b"keymaker.v2.passphrase-and-shares"

# §4.7. The PRF salt is derived from slot_salt rather than stored.
#
# It differs from INFO_SLOT_KEY as hygiene, not because anything rests on it:
# the two HKDF calls already take different IKMs — slot_salt here, the
# length-prefixed passkey_input there — and those cannot coincide, since one is
# 32 bytes and the other 65. Saying so plainly beats implying a separation the
# info strings are not in fact providing.
INFO_PRF_SALT = b"keymaker.v2.prf-salt"

# §4.7. WebAuthn's PRF extension returns 32 bytes.
PRF_OUTPUT_LEN = 32

# v3 §5.1. The info string for the slot-table MAC key. It carries "v3" where
# every string above carries "v2", which is the whole of the domain separation
# needed: K_table cannot collide with a payload key, a slot key or a PRF salt
# because no v2 derivation can ever be handed this info string.
INFO_SLOT_TABLE = b"keymaker.v3.slot-table"


# §4.6, the share record. 42 bytes: set id, threshold, index, value, checksum.
SHARE_SET_ID_LEN = 4
SHARE_VALUE_LEN = 32
SHARE_CHECKSUM_LEN = 4
SHARE_BODY_LEN = SHARE_SET_ID_LEN + 1 + 1 + SHARE_VALUE_LEN   # 38, checksummed
SHARE_LEN = SHARE_BODY_LEN + SHARE_CHECKSUM_LEN               # 42

# §4.6. k binds on read; n is absent from the share record, so its bound binds
# the writer only. 16 is a print-kit bound rather than a field bound — the index
# byte allows 255 — so it can be raised without touching the encoding.
SHAMIR_K_MIN, SHAMIR_K_MAX = 2, 16
SHAMIR_N_MAX = 16

# §7.2. The sentinels bracketing the armor inside a self-extracting page.
#
# HTML comments rather than a <script> or a data attribute, so the armor is
# visible text in the document: the case the artefact exists for is the one
# where the page's JavaScript does not run, and the container has to still be
# reachable with a text editor.
#
# Note these are matched as a *substring*, which is the one place this format is
# not detected by a prefix. It stays disjoint from every prefixed encoding for a
# reason that is checked rather than assumed (see _selftest): "<" and "!" are
# outside base64url, outside Crockford base32, and outside all four prefixes.
SELFEXTRACT_BEGIN = "<!--KEYM2-BEGIN-->"
SELFEXTRACT_END = "<!--KEYM2-END-->"

# §4.6 share text. Crockford's alphabet, which omits I, L, O and U.
SHARE_PREFIX = "KMSHARE1:"
B32_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
SHARE_GROUP = 4
# Explicitly ASCII rather than str.isspace(), which is Unicode-aware. Two
# implementations that disagree about whether U+00A0 is whitespace disagree
# about whether a share decodes.
ASCII_WHITESPACE = " \t\n\r\v\f"

# §7, "Characters a reader ignores": Unicode White_Space plus U+FEFF, spelled
# out rather than taken from str.isspace()/str.strip(), which include
# U+001C..U+001F and exclude U+FEFF. JavaScript's trim() disagrees with both in
# the other direction, so each implementation names the set itself.
IGNORABLE = (
    "\t\n\v\f\r \u0085\u00a0\u1680"
    + "".join(chr(c) for c in range(0x2000, 0x200B))
    + "\u2028\u2029\u202f\u205f\u3000\ufeff"
)
_IGNORABLE_UTF8 = sorted({ch.encode("utf-8") for ch in IGNORABLE}, key=len, reverse=True)


def _strip_ignorable(text: str) -> str:
    """§7. Remove IGNORABLE characters from both ends."""
    return text.strip(IGNORABLE)


def _drop_ignorable(text: str) -> str:
    """§7. Remove IGNORABLE characters everywhere (armor, share and part bodies)."""
    return "".join(ch for ch in text if ch not in IGNORABLE)


def text_lines(text: str) -> list[str]:
    """
    §7, one item per line (paper parts, a list of shares). A line ends at LF,
    CRLF or a lone CR, which is what a browser's text box hands over for all
    three. Each line is stripped of IGNORABLE at both ends, and one left empty
    or beginning with "#" is skipped. The TypeScript's textLines is the same
    function.

    `join` used str.splitlines(), which also breaks at U+000B, U+000C,
    U+001C..U+001E, U+0085, U+2028 and U+2029. A part holding one of those,
    which §7 says is ignored inside a part, came out as two broken lines here
    and reassembled in the app.
    """
    out = []
    for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        line = _strip_ignorable(line)
        if line and not line.startswith("#"):
            out.append(line)
    return out


def _lstrip_ignorable_bytes(data: bytes) -> bytes:
    """§7 on raw bytes: skip leading IGNORABLE characters in their UTF-8 form."""
    i = 0
    while i < len(data):
        for enc in _IGNORABLE_UTF8:
            if data.startswith(enc, i):
                i += len(enc)
                break
        else:
            break
    return data[i:]


def _ascii_upper(text: str) -> str:
    """§4.6/§7. Case-fold ASCII letters only: str.upper() turns U+0131 into I."""
    return text.translate(_ASCII_UPPER)


_ASCII_UPPER = {c: c - 32 for c in range(ord("a"), ord("z") + 1)}

# §4.6. GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 — the AES field. 0x1B is the low
# byte of 0x11B, which is what gets folded back in after a shift overflows.
GF_REDUCTION = 0x1B

# §6. Upper bounds are the security control and are enforced on read; lower
# bounds are policy for new containers only, so that files written with older or
# lower settings still open.
PBKDF2_ITER_MIN, PBKDF2_ITER_MAX = 1, 10_000_000
PBKDF2_ITER_POLICY_MIN = 600_000
ARGON2_TIME_MIN, ARGON2_TIME_MAX = 1, 10
ARGON2_MEM_MIN, ARGON2_MEM_MAX = 1, 262_144
# §6 writing floor, OWASP's Argon2id minimum since 7 October 2026. Readers
# stay permissive; `enforce_write_policy=False` is the conformance opt-out.
ARGON2_MEM_POLICY_MIN = 19_456
ARGON2_TIME_POLICY_MIN = 2
ARGON2_PAR_MIN, ARGON2_PAR_MAX = 1, 8


class KeymError(Exception):
    """
    Every rejection, with one message.

    §6: "report every rejection as an ordinary decryption failure, with no
    detail that distinguishes which check failed." A caller cannot learn whether
    the password was wrong, a reserved bit was set, or the payload length was
    malformed — the string is fixed at the raise site below and the reason never
    reaches it.
    """


DECRYPT_FAILED = "decryption failed"


def _reject() -> "KeymError":
    return KeymError(DECRYPT_FAILED)


class UsageError(Exception):
    """Caller error — bad CLI arguments, a policy violation when writing.

    Deliberately distinct from KeymError: refusing to *write* a container with a
    5-iteration PBKDF2 is a message to the operator, not an oracle for an
    attacker holding someone else's file.
    """


class KdfMemoryUnavailable(Exception):
    """
    §6.2. Argon2id could not run on this machine, for lack of the memory it
    declares or of the threads to use it. The name is the common case.

    Raised on the read side only when the walk ended with no slot opened, no slot
    unwrapped, and at least one slot could not be tried; and on the write side
    when a slot being written could not be derived, in which case ``writing`` is
    set and the message says nothing was written.

    Deliberately neither a KeymError nor a UsageError. A KeymError is §6's one
    undifferentiated "this did not open", and the whole point is that this did
    not fail to open: at least one way in could not be checked. Callers that
    catch KeymError to mean "wrong password or damaged file" must not catch this
    by accident, and ``main`` gives it its own exit status.

    ``memory_kib`` is the largest declaration among the slots that failed. It is
    a header field, readable from the file by anyone, so naming it tells the
    reader nothing the container does not already say.
    """

    def __init__(self, memory_kib: int, writing: bool = False):
        self.memory_kib = memory_kib
        self.writing = writing
        mib = -(-memory_kib // 1024)
        if writing:
            super().__init__(
                f"this machine could not provide the resources (about {mib} MiB "
                "of memory) that the chosen setting needs. Nothing was written. "
                "Lower the memory or parallelism setting, or use another "
                "machine.")
        else:
            super().__init__(
                "this machine could not provide the resources (about "
                f"{mib} MiB of memory) that at least one way into this backup "
                "needs, so what you supplied could not be fully checked here. "
                "That does not mean it is wrong or that the file is damaged. "
                "Try again on a machine with more memory.")


def tag_overhead(cipher_id: int) -> int:
    """Bytes of tag per AEAD invocation. §5.1: 16, or 32 for chained."""
    return TAG_LEN * 2 if cipher_id == CIPHER_CHAINED else TAG_LEN


def slot_len(cipher_id: int) -> int:
    """§3. 48-byte prefix + the wrapped master key and its tag(s)."""
    return SLOT_PREFIX_LEN + MASTER_KEY_LEN + tag_overhead(cipher_id)


# --- version-dependent header geometry (v3 §3) -------------------------------
#
# Three functions rather than three dicts so that an unknown version is a loud
# failure at the point of use. A reader that has already passed
# parse_core_header cannot reach them with a bad version; a writer that
# constructs a CoreHeader by hand can, and should hear about it.

def core_header_len(version: int) -> int:
    """Length of the payload AAD, and of the first half of every slot's AAD."""
    if version == VERSION_V2:
        return CORE_HEADER_LEN
    if version in (VERSION_V3, VERSION_V4):
        return CORE_HEADER_LEN_V3
    raise UsageError(f"unknown version {version}")


def slot_count_offset(version: int) -> int:
    return core_header_len(version)


def slot_table_offset(version: int) -> int:
    """Where the slot table starts: straight after slot_count in v2, after
    slot_count and the 32-byte MAC in v3 and v4 (v4 §3 keeps v3's header)."""
    if version == VERSION_V2:
        return SLOT_TABLE_OFFSET
    if version in (VERSION_V3, VERSION_V4):
        return SLOT_TABLE_OFFSET_V3
    raise UsageError(f"unknown version {version}")


# =============================================================================
# §C  CORE HEADER AND SLOT TABLE
# =============================================================================

@dataclass(frozen=True)
class CoreHeader:
    """§3, bytes [0, 8) in v2 and [0, 24) in v3 and v4. The payload AAD, and the only
    part every AEAD invocation in the container agrees on.

    v3 §3 widens it by ``container_id`` and nothing else, which is what makes
    per-container binding free: both AADs are already "the core header", so
    neither construction changes to gain it.
    """

    cipher_id: int
    flags: int = 0
    version: int = VERSION_V2
    # v3 §4. Empty for v2, where the field does not exist. Not a secret — it
    # appears in the clear in every copy of the backup.
    container_id: bytes = b""

    @property
    def tag_overhead(self) -> int:
        return tag_overhead(self.cipher_id)

    @property
    def authenticated_table(self) -> bool:
        """v3 §3: a container_id in the core header and a MAC over the slot
        table. v4 keeps both unchanged (v4 §2); only v2 lacks them."""
        return self.version in (VERSION_V3, VERSION_V4)

    @property
    def padded(self) -> bool:
        """v4 §4: the payload seals a length-prefixed, zero-padded stream
        rather than the plaintext."""
        return self.version == VERSION_V4

    def __post_init__(self) -> None:
        if self.version == VERSION_V2:
            if self.container_id:
                raise UsageError("v2 containers have no container_id")
        elif self.version in (VERSION_V3, VERSION_V4):
            if len(self.container_id) != CONTAINER_ID_LEN:
                raise UsageError(f"container_id must be {CONTAINER_ID_LEN} bytes")
        else:
            raise UsageError(f"unknown version {self.version}")

    def pack(self) -> bytes:
        out = MAGIC + bytes([self.version, self.cipher_id, self.flags, 0]) \
            + self.container_id
        assert len(out) == core_header_len(self.version)
        return out


@dataclass(frozen=True)
class Slot:
    """§4.4, a parsed and fully bounds-checked slot.

    As with the v1 reference's Header, parsing *is* validation: there is no way
    to obtain a Slot whose KDF parameters have not been bounded, so no caller
    can forget to check them before deriving. That is the structural answer to
    KM-14.
    """

    slot_type: int
    kdf_id: int
    slot_flags: int
    salt: bytes
    wrapped_key: bytes
    # PBKDF2
    iterations: int = 0
    # Argon2id
    time_cost: int = 0
    memory_kib: int = 0
    parallelism: int = 0

    @property
    def keyfile_used(self) -> bool:
        return bool(self.slot_flags & SLOT_FLAG_KEYFILE)

    def pack_prefix(self) -> bytes:
        if self.kdf_id == KDF_PBKDF2:
            params = struct.pack(">I4x", self.iterations)
        elif self.kdf_id == KDF_ARGON2ID:
            params = struct.pack(">HIBx", self.time_cost, self.memory_kib, self.parallelism)
        elif self.kdf_id == KDF_HKDF:
            params = b"\x00" * KDF_PARAM_LEN   # §3.2, all reserved
        else:
            raise UsageError(f"unknown kdf_id {self.kdf_id}")
        assert len(params) == KDF_PARAM_LEN
        out = bytes([self.slot_type, self.kdf_id, self.slot_flags]) + b"\x00" * 5 \
            + self.salt + params
        assert len(out) == SLOT_PREFIX_LEN
        return out

    def pack(self) -> bytes:
        return self.pack_prefix() + self.wrapped_key


def parse_core_header(data: bytes) -> CoreHeader:
    """
    §3 and §6, everything that can be checked before the slot table is located.

    Every check here runs before any KDF is invoked, and before a single byte is
    allocated on the strength of something the container claims.
    """
    # Enough bytes to read the version before dispatching on it. Five is the
    # magic plus the version byte, and it is all this first check can assume:
    # how much more is required depends on the answer.
    if len(data) < 5:
        raise _reject()
    if data[:4] != MAGIC:
        raise _reject()

    version = data[4]
    # v3 §6: a v3 reader MUST open v1, v2 and v3, and v4 §6 adds v4. v1 has
    # its own file; here the bound is v2, v3 or v4, and anything else is an
    # unknown version. A v2-only reader rejects 0x03 through this same check,
    # and a v3-only reader rejects 0x04, which is what both §6s rely on.
    if version not in SUPPORTED_VERSIONS:
        raise _reject()
    if len(data) < slot_table_offset(version):
        raise _reject()

    cipher_id = data[5]
    flags = data[6]

    if cipher_id not in (CIPHER_AES, CIPHER_CHACHA, CIPHER_CHAINED):
        raise _reject()
    # §3.3 — the container flags byte is entirely reserved since the slot
    # amendment; the key-file hint lives in slot_flags now.
    if flags & CORE_FLAGS_RESERVED_MASK:
        raise _reject()
    if data[7] != 0:  # §3 reserved
        raise _reject()

    container_id = (data[8:8 + CONTAINER_ID_LEN] if version != VERSION_V2
                    else b"")
    return CoreHeader(cipher_id=cipher_id, flags=flags, version=version,
                      container_id=container_id)


def parse_container(data: bytes) -> tuple[CoreHeader, list[bytes], bytes]:
    """
    Split a container into (core header, raw slot records, payload).

    Slot *contents* are deliberately not parsed here — see finding A6. A reader
    validates only the slots it attempts, because validating a slot it is going
    to skip would let a future slot type make old readers reject containers they
    could otherwise open through a perfectly valid passphrase slot.

    What is checked here is structural and applies to every container: the
    declared slot count is in range, and the container is long enough to hold
    the slot table plus the smallest possible payload.
    """
    core = parse_core_header(data)

    slot_count = data[slot_count_offset(core.version)]
    if not (SLOT_COUNT_MIN <= slot_count <= SLOT_COUNT_MAX):
        raise _reject()

    width = slot_len(core.cipher_id)
    table = slot_table_offset(core.version)
    payload_offset = table + slot_count * width

    # §6: shorter than payload_offset plus the minimum payload for one chunk.
    # The minimum chunk is zero plaintext bytes and its tag(s).
    if len(data) < payload_offset + core.tag_overhead:
        raise _reject()

    slots = [
        data[table + i * width: table + (i + 1) * width]
        for i in range(slot_count)
    ]
    return core, slots, data[payload_offset:]


def read_slot_table_mac(data: bytes) -> Optional[bytes]:
    """
    v3 §3. The stored ``slot_table_mac``, or None for a v2 container.

    Read straight out of the bytes at a fixed offset, deliberately without
    consulting ``slot_count`` — that is the reason §3 puts the MAC *before* the
    table rather than after it. ``parse_core_header`` has already established
    the container is long enough to hold it.
    """
    core = parse_core_header(data)
    if not core.authenticated_table:
        return None
    return data[SLOT_TABLE_MAC_OFFSET_V3:SLOT_TABLE_MAC_OFFSET_V3 + SLOT_TABLE_MAC_LEN]


def parse_slot(record: bytes) -> Slot:
    """
    §4.4 and §6, for one slot. Raises rather than returning None so that the
    bounds checks read the same way the v1 reference's do.

    Callers that are walking the slot table use ``_attemptable`` instead, which
    turns a rejection into "skip this one" — per finding A5, an unusable slot
    and an unknown slot type have the same consequence for the reader.
    """
    if len(record) < SLOT_PREFIX_LEN:
        raise _reject()

    slot_type = record[0]
    kdf_id = record[1]
    slot_flags = record[2]
    salt = record[SLOT_SALT_OFFSET:SLOT_SALT_OFFSET + SALT_LEN]
    params = record[SLOT_PARAMS_OFFSET:SLOT_PARAMS_OFFSET + KDF_PARAM_LEN]
    wrapped_key = record[SLOT_PREFIX_LEN:]

    if slot_type not in IMPLEMENTED_SLOT_TYPES:
        raise _reject()
    if record[3:8] != b"\x00" * 5:          # §4.4 reserved
        raise _reject()
    if slot_flags & SLOT_FLAGS_RESERVED_MASK:  # §4.4 reserved bits
        raise _reject()
    # §6, the slot_type/slot_kdf_id pairing, checked before any KDF runs. This
    # is what makes "a passphrase slot declaring HKDF" unreachable rather than
    # merely discouraged.
    if kdf_id not in LEGAL_KDFS_FOR_SLOT_TYPE[slot_type]:
        raise _reject()

    if kdf_id == KDF_HKDF:
        if params != b"\x00" * KDF_PARAM_LEN:   # §3.2, all eight reserved
            raise _reject()
        return Slot(slot_type, kdf_id, slot_flags, salt, wrapped_key)

    if kdf_id == KDF_PBKDF2:
        (iterations,) = struct.unpack(">I", params[:4])
        if params[4:] != b"\x00\x00\x00\x00":   # §3.2 reserved
            raise _reject()
        if not (PBKDF2_ITER_MIN <= iterations <= PBKDF2_ITER_MAX):
            raise _reject()
        return Slot(slot_type, kdf_id, slot_flags, salt, wrapped_key,
                    iterations=iterations)

    if kdf_id == KDF_ARGON2ID:
        time_cost, memory_kib, parallelism = struct.unpack(">HIB", params[:7])
        if params[7] != 0:                      # §3.2 reserved
            raise _reject()
        if not (ARGON2_TIME_MIN <= time_cost <= ARGON2_TIME_MAX):
            raise _reject()
        if not (ARGON2_MEM_MIN <= memory_kib <= ARGON2_MEM_MAX):
            raise _reject()
        if not (ARGON2_PAR_MIN <= parallelism <= ARGON2_PAR_MAX):
            raise _reject()
        return Slot(slot_type, kdf_id, slot_flags, salt, wrapped_key,
                    time_cost=time_cost, memory_kib=memory_kib,
                    parallelism=parallelism)

    raise _reject()


def _attemptable(record: bytes) -> Optional[Slot]:
    """Finding A5: unknown type and out-of-bounds parameters are the same
    outcome — this slot cannot be tried. Neither condemns the container."""
    try:
        return parse_slot(record)
    except KeymError:
        return None


def check_writable_params(slot: Slot) -> None:
    """
    §6's range, from a writer's point of view. Unconditional.

    `build_passphrase_slot` already round-trips its prefix through `parse_slot`,
    which catches every violation here — but catches it as §6's deliberately
    generic "decryption failed", because that is the right answer to give
    *someone else's* file. Given back to the person who just typed
    `--iterations 20000000` it is simply wrong: nothing was decrypted, nothing
    failed to decrypt, and the one fact they need — which number is out of
    range, and what the range is — is the fact §6 exists to withhold. §6 governs
    readers holding a container they were handed. This is a writer being handed
    a number.

    Separate from `check_write_policy` because the two are different kinds of
    rule and only one is skippable. This is the format: a slot outside it is one
    no conforming reader will open, so no caller may opt out. That is policy: a
    floor this project chose, which the conformance harness legitimately writes
    below in order to keep test vectors cheap.

    Argon2id's own `memory_kib >= 8 * parallelism` is checked here too. It is
    not a §6 rule and cannot be — it constrains a pair of fields §6 bounds
    independently — but it is the same class of mistake, and unchecked it left
    the writer to hash-wasm's `HashingError: Memory cost is too small`, an
    exception from a dependency escaping through this module's public API.
    """
    if slot.kdf_id == KDF_PBKDF2:
        if not (PBKDF2_ITER_MIN <= slot.iterations <= PBKDF2_ITER_MAX):
            raise UsageError(
                f"iterations={slot.iterations} is outside §6's range for PBKDF2 "
                f"({PBKDF2_ITER_MIN}–{PBKDF2_ITER_MAX}); a container written "
                f"with it would not open anywhere"
            )
    elif slot.kdf_id == KDF_ARGON2ID:
        if not (ARGON2_TIME_MIN <= slot.time_cost <= ARGON2_TIME_MAX):
            raise UsageError(
                f"time_cost={slot.time_cost} is outside §6's range for Argon2id "
                f"({ARGON2_TIME_MIN}–{ARGON2_TIME_MAX})"
            )
        if not (ARGON2_MEM_MIN <= slot.memory_kib <= ARGON2_MEM_MAX):
            raise UsageError(
                f"memory_kib={slot.memory_kib} is outside §6's range for Argon2id "
                f"({ARGON2_MEM_MIN}–{ARGON2_MEM_MAX})"
            )
        if not (ARGON2_PAR_MIN <= slot.parallelism <= ARGON2_PAR_MAX):
            raise UsageError(
                f"parallelism={slot.parallelism} is outside §6's range for "
                f"Argon2id ({ARGON2_PAR_MIN}–{ARGON2_PAR_MAX})"
            )
        if slot.memory_kib < 8 * slot.parallelism:
            raise UsageError(
                f"Argon2id needs memory_kib >= 8 × parallelism; "
                f"{slot.memory_kib} < 8 × {slot.parallelism}"
            )


def check_write_policy(slot: Slot) -> None:
    """§6's lower bounds. Writing only — a reader stays permissive."""
    if slot.kdf_id == KDF_PBKDF2 and slot.iterations < PBKDF2_ITER_POLICY_MIN:
        raise UsageError(
            f"refusing to write PBKDF2 with {slot.iterations} iterations; "
            f"policy minimum is {PBKDF2_ITER_POLICY_MIN}"
        )
    if slot.kdf_id == KDF_ARGON2ID and slot.memory_kib < ARGON2_MEM_POLICY_MIN:
        raise UsageError(
            f"refusing to write Argon2id with memory_kib={slot.memory_kib}; "
            f"policy minimum is {ARGON2_MEM_POLICY_MIN}"
        )
    if slot.kdf_id == KDF_ARGON2ID and slot.time_cost < ARGON2_TIME_POLICY_MIN:
        raise UsageError(
            f"refusing to write Argon2id with time_cost={slot.time_cost}; "
            f"policy minimum is {ARGON2_TIME_POLICY_MIN}"
        )


def webcrypto_profile_violations(container: bytes) -> list[str]:
    """
    §7.2. The reasons a WebCrypto-only reader could not open this container.

    Empty means it can. Reasons rather than a bool because each one names a
    different thing the writer has to change — the cipher, the KDF, the key file
    — and "unsuitable" on its own tells a caller nothing they can act on.

    Everything here is a *write*-side policy question, so it raises nothing and
    reports freely. §6's rule about indistinguishable rejections governs readers
    holding someone else's file; this function is asked about a container by the
    person who just wrote it.
    """
    reasons: list[str] = []
    core, records, _ = parse_container(container)

    if core.cipher_id != CIPHER_AES:
        reasons.append(
            f"cipher_id 0x{core.cipher_id:02x} needs ChaCha20-Poly1305, which "
            "WebCrypto has never had; the subset is AES-256-GCM only"
        )

    if core.padded:
        reasons.append(
            "version 0x04 pads the payload (docs/FORMAT-V4-DESIGN.md §4), and "
            "v4 §6 keeps the page's reader at v3. The page carries its own "
            "container, separate from the backup, so write that one as v3"
        )

    # §4.4's skip rule applies here too: a slot this implementation cannot parse
    # is not evidence about the container, so an unparseable slot simply is not a
    # candidate. The question is whether *some* slot is in the subset.
    usable = False
    keyfile_only = False
    for record in records:
        slot = _attemptable(record)
        if slot is None:
            continue
        if slot.slot_type != SLOT_TYPE_PASSPHRASE or slot.kdf_id != KDF_PBKDF2:
            continue
        if slot.keyfile_used:
            keyfile_only = True
            continue
        usable = True

    if not usable:
        if keyfile_only:
            reasons.append(
                "every PBKDF2 passphrase slot declares a key file. Embedding it "
                "would put both factors in one file, which is the property a key "
                "file exists to deny; dropping it would write a weaker container "
                "than you think you have"
            )
        else:
            reasons.append(
                "no slot is a PBKDF2 passphrase slot. Argon2id needs WebAssembly, "
                "and a share set needs §4.6's share text — neither survives in a "
                "page with nobody to maintain it"
            )
    return reasons


def check_selfextract_policy(container: bytes) -> None:
    """§7.2, the writer's MUST. Refuses with every reason at once."""
    reasons = webcrypto_profile_violations(container)
    if reasons:
        raise UsageError(
            "this container is outside the WebCrypto-only subset (§7.2):\n  - "
            + "\n  - ".join(reasons)
        )


# =============================================================================
# §D  KEY DERIVATION AND THE ENVELOPE
# =============================================================================

def lp(x: bytes) -> bytes:
    """§4.1 ``LP(x) = uint32_be(len(x)) || x``."""
    return struct.pack(">I", len(x)) + x


def keyfile_digest(keyfile_bytes: bytes) -> bytes:
    """
    §4.2. 32 bytes regardless of the key file's size — this is what makes a
    large key file free, and it is the half of KM-05 that the length prefixes
    alone do not solve.
    """
    return hashlib.sha256(CTX_KEYFILE + keyfile_bytes).digest()


def build_kdf_input(password: str, keyfile_bytes: Optional[bytes]) -> bytes:
    """
    §4.1, the slot secret for ``slot_type = 0x00``. Injective over
    ``(password, key file)`` pairs.

    v1 used ``password_bytes || keyfile_bytes``, under which ("ab", "c") and
    ("a", "bc") are the same KDF input. Length prefixes remove that.

    "No key file" is ``LP(b"")`` rather than an omitted field — one shape, one
    code path, and the absent case explicitly encoded rather than implied. It
    cannot collide with a present-but-empty key file: that hashes to 32 bytes,
    and SHA-256 never outputs zero of them.
    """
    normalized = unicodedata.normalize("NFC", password).encode("utf-8")
    digest = keyfile_digest(keyfile_bytes) if keyfile_bytes is not None else b""
    return lp(CTX_KDF_INPUT) + lp(normalized) + lp(digest)


def build_shamir_input(share_secret: bytes) -> bytes:
    """
    §4.6, the slot secret for ``slot_type = 0x02``.

    Same shape as build_kdf_input and a different domain string, which is the
    entire reason a 32-byte passphrase and a 32-byte share secret cannot collide
    into the same slot key.
    """
    if len(share_secret) != SHARE_VALUE_LEN:
        raise UsageError("share secret must be 32 bytes")
    return lp(CTX_SHAMIR_INPUT) + lp(share_secret)


def derive_prf_salt(slot_salt: bytes) -> bytes:
    """
    §4.7. The salt handed to the authenticator, derived rather than stored.

    It is an *input* the authenticator needs before it will produce anything, so
    a reader must hold it before it can ask — but holding and storing are
    different things. The slot already carries 32 random bytes, and this spends
    no wire space to reach a value that is not secret anyway: without the
    credential the salt buys nothing.
    """
    if len(slot_salt) != SALT_LEN:
        raise UsageError("slot salt must be 32 bytes")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=PRF_OUTPUT_LEN,
        salt=b"",
        info=INFO_PRF_SALT,
    ).derive(slot_salt)


def build_passkey_input(prf_output: bytes) -> bytes:
    """
    §4.7, the slot secret for ``slot_type = 0x01``.

    Same shape as build_kdf_input and build_shamir_input, third domain string.
    The PRF output is 32 unguessable bytes from an authenticator, which is why
    §6 pairs this slot type with HKDF and nothing else.
    """
    if len(prf_output) != PRF_OUTPUT_LEN:
        raise UsageError(f"PRF output must be {PRF_OUTPUT_LEN} bytes")
    return lp(CTX_PASSKEY_INPUT) + lp(prf_output)


@dataclass(frozen=True)
class BothSecret:
    """
    §4.8's two inputs, held together until the slot key is derived: §4.1's
    kdf_input, which the slot's own KDF stretches, and §4.6's reconstructed
    share secret, which it does not.
    """

    kdf_input: bytes
    share_secret: bytes


def build_both_input(passphrase_key: bytes, share_secret: bytes) -> bytes:
    """
    §4.8. The HKDF input for ``slot_type = 0x03``: the stretched passphrase and
    the share secret, length-prefixed under their own domain string.
    """
    if len(passphrase_key) != SLOT_KEY_LEN:
        raise UsageError("passphrase key must be 32 bytes")
    if len(share_secret) != SHARE_VALUE_LEN:
        raise UsageError("share secret must be 32 bytes")
    return lp(CTX_BOTH_INPUT) + lp(passphrase_key) + lp(share_secret)


def derive_slot_key(slot: Slot, kdf_input: "bytes | BothSecret") -> bytes:
    """§4.3. Assumes `slot` came from parse_slot, i.e. is already bounded."""
    if slot.slot_type == SLOT_TYPE_PASSPHRASE_AND_SHARES:
        # §4.8. The slot's KDF stretches the passphrase, the guessable half;
        # HKDF then combines it with the share secret, which needs no
        # stretching. Two stages, and only the first is memory-hard.
        if not isinstance(kdf_input, BothSecret):
            raise _reject()
        passphrase_key = _stretch(slot, kdf_input.kdf_input)
        return HKDF(
            algorithm=hashes.SHA256(),
            length=SLOT_KEY_LEN,
            salt=slot.salt,
            info=INFO_SLOT_KEY,
        ).derive(build_both_input(passphrase_key, kdf_input.share_secret))
    if isinstance(kdf_input, BothSecret):
        raise _reject()
    return _stretch(slot, kdf_input)


def _stretch(slot: Slot, kdf_input: bytes) -> bytes:
    """§4.3, one slot's own KDF over its input."""
    if slot.kdf_id == KDF_HKDF:
        # §3.2. No cost parameters, because the secret this stretches is
        # already 32 CSPRNG bytes and 2^256 does not get larger when multiplied
        # by a work factor. parse_slot is what guarantees this branch is only
        # reachable for a slot type whose secret has that property.
        return HKDF(
            algorithm=hashes.SHA256(),
            length=SLOT_KEY_LEN,
            salt=slot.salt,
            info=INFO_SLOT_KEY,
        ).derive(kdf_input)

    if slot.kdf_id == KDF_PBKDF2:
        return PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=SLOT_KEY_LEN,
            salt=slot.salt,
            iterations=slot.iterations,
        ).derive(kdf_input)

    if slot.kdf_id == KDF_ARGON2ID:
        return hash_secret_raw(
            secret=kdf_input,
            salt=slot.salt,
            time_cost=slot.time_cost,
            memory_cost=slot.memory_kib,
            parallelism=slot.parallelism,
            hash_len=SLOT_KEY_LEN,
            type=Argon2Type.ID,
            version=0x13,  # RFC 9106 / Argon2 v1.3
        )

    raise _reject()


def _expand(cipher_id: int, key: bytes, info_aes: bytes,
            info_chacha: bytes) -> tuple[bytes, bytes]:
    """
    §4.3. For chained mode, two independent 32-byte subkeys.

    "Zero salt" is passed explicitly rather than as ``salt=None``. The two are
    identical by construction — RFC 5869 substitutes HashLen zeros for an absent
    salt, and HMAC pads any short key with zeros to the block size, so an empty
    salt and a 32-zero-byte salt produce the same PRK — but writing it out means
    a second implementer does not have to work that out to be sure they match.
    """
    if cipher_id != CIPHER_CHAINED:
        return key, key

    def expand(info: bytes) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"\x00" * 32,
            info=info,
        ).derive(key)

    return expand(info_aes), expand(info_chacha)


def payload_keys(cipher_id: int, master_key: bytes) -> tuple[bytes, bytes]:
    """§4.3. The keys the chunks are sealed under."""
    return _expand(cipher_id, master_key, INFO_AES, INFO_CHACHA)


def wrap_keys(cipher_id: int, slot_key: bytes) -> tuple[bytes, bytes]:
    """
    §4.3. The keys one slot's wrap is sealed under.

    Distinct info strings from ``payload_keys``. A collision would need the slot
    key and the master key to be equal, and they cannot be — one is a KDF output
    and the other is CSPRNG — but separating them costs nothing and means the
    property holds without needing that argument.
    """
    return _expand(cipher_id, slot_key, INFO_SLOT_AES, INFO_SLOT_CHACHA)


def slot_aad(core: CoreHeader, slot_prefix: bytes) -> bytes:
    """
    §5.3 ``slot_aad_j = core header || slot j's prefix``.

    Both halves are contiguous ranges of real container bytes, which is
    deliberate: an AAD assembled out of fields a reader has to reconstruct is an
    AAD two implementations can quietly disagree about.

    ``slot_count`` is not here, and not in the payload AAD either. §5.3 explains
    why — including it would mean adding a slot invalidates every other slot's
    wrap, and re-wrapping those requires their secrets.
    """
    if len(slot_prefix) != SLOT_PREFIX_LEN:
        raise _reject()
    return core.pack() + slot_prefix


def wrap_master_key(core: CoreHeader, slot_prefix: bytes, slot_key: bytes,
                    master_key: bytes) -> bytes:
    """§4.3. Seal the master key under one slot's key."""
    aes_key, chacha_key = wrap_keys(core.cipher_id, slot_key)
    return _seal(core.cipher_id, aes_key, chacha_key, WRAP_NONCE,
                 master_key, slot_aad(core, slot_prefix))


# argon2-cffi reports the C library's own error text for every failure, as a
# HashingError carrying only a string. Two of libargon2's codes mean the machine
# could not give it what it needs: ARGON2_MEMORY_ALLOCATION_ERROR (-22, "Memory
# allocation error": the allocator said no) and ARGON2_THREAD_FAIL (-33,
# "Threading failure": the memory was had, and a lane's thread could not be
# started, which is what a low process or address-space limit does at
# parallelism above 1). Every other code is the library refusing the parameters
# it was handed ("Memory cost is too small", "Not enough threads", ...), a
# programming error, or an encoding error, and none of those is a lack of
# resources. FORMAT-V2-DESIGN.md §6.2 lists them.
_ARGON2_RESOURCE_FAILURES = ("memory allocation error", "threading failure")


def _kdf_lacked_resources(slot: Slot, exc: BaseException) -> bool:
    """
    §6.2: did this slot's KDF fail because the machine could not give it memory
    or threads?

    Only an Argon2id slot can: PBKDF2 and HKDF hold nothing worth refusing.
    Positively identified or not at all. A failure that cannot be named as a
    lack of resources is a disqualified slot like any other, which keeps §6's
    rule that a refused parameter set stays indistinguishable from a wrong
    secret.
    """
    if slot.kdf_id != KDF_ARGON2ID:
        return False
    if isinstance(exc, MemoryError):
        return True
    return (isinstance(exc, HashingError)
            and any(text in str(exc).lower() for text in _ARGON2_RESOURCE_FAILURES))


def _derive_slot_key_for_write(slot: Slot, kdf_input: "bytes | BothSecret") -> bytes:
    """
    ``derive_slot_key`` for a slot being *written*. A KDF that could not run for
    lack of resources is reported as that, with the message that says nothing
    was written (§6.2, Writing), instead of leaving the library's own exception
    to be reported as an internal error. Anything else propagates as it did.
    """
    try:
        return derive_slot_key(slot, kdf_input)
    except Exception as exc:  # noqa: BLE001 - classified below, never swallowed
        if _kdf_lacked_resources(slot, exc):
            raise KdfMemoryUnavailable(slot.memory_kib, writing=True) from None
        raise


def unwrap_master_key_from_slot(core: CoreHeader, record: bytes, slot: Slot,
                                kdf_input: bytes) -> Optional[bytes]:
    """
    §4.3, one slot's attempt. None means "this slot did not open it", which is
    not yet a failure — the caller tries the next one.

    Raises KdfMemoryUnavailable (§6.2) when the slot's Argon2id could not get its
    memory: the slot was not tried, which is not the same as "did not open it",
    and the caller has to be told so that it can say so if nothing else opens
    the container.
    """
    # §4.4/F6: a slot that cannot be used disqualifies itself, never the walk.
    #
    # This is the live guard, not defence in depth. §6's range for memory_kib
    # starts at 1 (ARGON2_MEM_MIN), so parse_slot accepts the case that broke
    # the TypeScript reader: a slot declaring mem=1 with p=8, each inside §6's
    # independent ranges and together illegal for Argon2id, which raises inside
    # the KDF. check_writable_params refuses to *write* that pair; nothing
    # refuses to read it. In the TypeScript reader the exception escaped the
    # whole slot walk, so six rewritten bytes in slot 0 made a container
    # unopenable through an untouched, valid slot 1. The self-test builds that
    # container and fails if this try/except goes.
    #
    # Worth noting what that divergence means: the two implementations disagree
    # about whether such a container is readable at all, and the byte-for-byte
    # crosstest cannot see it, because it compares containers both sides agree
    # to write rather than hostile ones neither would.
    #
    # §6.2: one failure here is not the slot's fault and not the secret's. A
    # slot declaring 256 MiB of Argon2id memory is legal, and a machine that
    # cannot supply it has not found the slot wrong, it has not tried it. That
    # is raised as KdfMemoryUnavailable for the walk to remember, and the walk
    # reports it only if nothing else opens the container. Everything else stays
    # a quiet None, including argon2's own refusal of illegal parameters
    # ("Memory cost is too small"), which is a HashingError too and must NOT be
    # read as a lack of memory.
    try:
        slot_key = derive_slot_key(slot, kdf_input)
    except Exception as exc:  # noqa: BLE001 - classified below, never swallowed whole
        if _kdf_lacked_resources(slot, exc):
            raise KdfMemoryUnavailable(slot.memory_kib) from None
        return None
    aes_key, chacha_key = wrap_keys(core.cipher_id, slot_key)
    try:
        master = _open(core.cipher_id, aes_key, chacha_key, WRAP_NONCE,
                       slot.wrapped_key, slot_aad(core, record[:SLOT_PREFIX_LEN]))
    except KeymError:
        return None
    if len(master) != MASTER_KEY_LEN:
        return None
    return master


# =============================================================================
# §D1  SLOT TABLE AUTHENTICATION (v3 §5)
# =============================================================================
#
# What v3 adds, and the only thing it adds. A v2 slot table is authenticated
# slot-by-slot and never as a whole, so an attacker who can write the file can
# delete a slot and the container still opens for everyone else — silently, and
# permanently for whoever was enrolled in the deleted slot.
#
# The fix has to survive the constraint v2 §5.3 states at WRAP_NONCE: a slot
# table has to be mutable by someone holding one secret, or slots are not worth
# having. It does, because recomputing this MAC needs the *master key*, and
# unwrapping any one slot yields the master key. One secret still suffices, and
# no other slot is touched.

def slot_table_key(master_key: bytes) -> bytes:
    """
    v3 §5.1. ``HKDF-SHA-256(ikm=master_key, salt="", info="keymaker.v3.slot-table")``.

    The empty salt is written out rather than passed as ``salt=None``, for the
    same reason ``_expand`` writes out its zero salt: the two are identical by
    construction — RFC 5869 substitutes HashLen zeros for an absent salt, and
    HMAC zero-pads any short key to the block size, so an empty salt and a
    32-zero-byte salt produce the same PRK — and a second implementer should not
    have to derive that to be sure the two agree.
    """
    if len(master_key) != MASTER_KEY_LEN:
        raise UsageError("master key must be 32 bytes")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=SLOT_TABLE_MAC_LEN,
        salt=b"",
        info=INFO_SLOT_TABLE,
    ).derive(master_key)


def compute_slot_table_mac(core: CoreHeader, records: list[bytes],
                           master_key: bytes) -> bytes:
    """
    v3 §5.1. HMAC-SHA-256 over ``core_header || slot_count || every record``.

    Whole records, not just prefixes. The wrapped key and its tag are already
    authenticated by the slot itself, so covering them adds no cryptographic
    strength — it adds simplicity. "Every byte of the table, in order" has no
    edge cases, and it pins slot order as a side effect, which is why the
    reordering attack of §1.1 stops being possible even though it was inert.
    """
    if not core.authenticated_table:
        raise UsageError("slot_table_mac is a v3 field")
    if not (SLOT_COUNT_MIN <= len(records) <= SLOT_COUNT_MAX):
        raise UsageError(f"slot_count must be {SLOT_COUNT_MIN}..{SLOT_COUNT_MAX}")
    width = slot_len(core.cipher_id)
    for record in records:
        if len(record) != width:
            raise UsageError("slot record has the wrong width for this cipher")
    msg = core.pack() + bytes([len(records)]) + b"".join(records)
    return hmac.new(slot_table_key(master_key), msg, hashlib.sha256).digest()


def verify_slot_table(container: bytes, core: CoreHeader, records: list[bytes],
                      master_key: bytes) -> Optional[bool]:
    """
    v3 §5.2. True/False for a v3 container, None for a v2 one, which has no MAC
    to check and about which nothing is therefore claimed.

    Compared in constant time. Not because a timing signal here would be worth
    much — reaching this point at all requires having already unwrapped a slot —
    but because a MAC comparison written the other way is the kind of thing that
    gets copied into a place where it does matter.
    """
    if not core.authenticated_table:
        return None
    stored = read_slot_table_mac(container)
    assert stored is not None
    return hmac.compare_digest(stored, compute_slot_table_mac(core, records, master_key))


# =============================================================================
# §D2  SHAMIR SHARE SETS (§4.6)
# =============================================================================

#
# Nothing below touches the container layout. A share set is a slot whose secret
# is reconstructed from paper instead of typed; §4.3 onwards is unchanged.


def gf_mul(a: int, b: int) -> int:
    """
    §4.6. Multiply in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1.

    Carry-less multiply-and-reduce, with both conditionals expressed as
    arithmetic masks. §4.6 forbids the log/antilog table version: every value
    this multiplies is a share value or a coefficient, so a table indexed by one
    of them is a cache-timing oracle on the secret. ``-(x & 1)`` is 0 or -1, and
    -1 & v == v for the non-negative v used here.
    """
    p = 0
    for _ in range(8):
        p ^= a & -(b & 1)
        b >>= 1
        high = a & 0x80
        a = (a << 1) & 0xFF
        a ^= GF_REDUCTION & -(high >> 7)
    return p & 0xFF


def gf_inv(a: int) -> int:
    """
    §4.6. a^254 == a^-1 in GF(2^8), by Fermat: the multiplicative group has
    order 255.

    Square-and-multiply over the *public* constant 254, so branching on the
    exponent's bits is not a secret-dependent branch. gf_inv(0) is 0, which is
    never reached: the only inversions here are of ``x_i ^ x_m`` for indices
    that are distinct *as field elements*, which is what shamir_combine now
    checks. It previously compared the caller's numbers instead, so 257 and 1
    passed as distinct, ``x_i ^ x_m`` reduced to 0, and this was reached after
    all — returning an all-zero "secret".
    """
    result = 1
    for bit in (1, 1, 1, 1, 1, 1, 1, 0):   # 254, most significant bit first
        result = gf_mul(result, result)
        if bit:
            result = gf_mul(result, a)
    return result


def shamir_split(secret: bytes, k: int, n: int, *,
                 coefficients: Optional[bytes] = None) -> list[tuple[int, bytes]]:
    """
    §4.6. Split ``secret`` into ``n`` shares, any ``k`` of which reconstruct it.

    Returns [(index, value)], indices 1..n.

    ``coefficients`` exists for cross-implementation byte comparison and nothing
    else — §4.5 forbids caller-supplied values in any interface meant for real
    data, and here the reason is unusually direct: the coefficients *are* the
    only thing standing between one share and the secret. Layout is (k-1) blocks
    of 32 bytes, block c-1 holding a_{c,j} for every byte position j, which is
    the convention crosstest2.py drives both implementations with.
    """
    if not (SHAMIR_K_MIN <= k <= SHAMIR_K_MAX):
        raise UsageError(f"threshold must be {SHAMIR_K_MIN}..{SHAMIR_K_MAX}")
    if not (k <= n <= SHAMIR_N_MAX):
        raise UsageError(f"share count must be {k}..{SHAMIR_N_MAX}")
    if len(secret) != SHARE_VALUE_LEN:
        raise UsageError("share secret must be 32 bytes")

    width = SHARE_VALUE_LEN
    need = (k - 1) * width
    if coefficients is None:
        # §4.5: independently per byte position *and* per coefficient index.
        # One draw of (k-1)*32 bytes is exactly that; the failure mode the
        # section describes is drawing (k-1) bytes and reusing them across j.
        coefficients = os.urandom(need)
    elif len(coefficients) != need:
        raise UsageError(f"expected {need} coefficient bytes for k={k}")

    shares: list[tuple[int, bytes]] = []
    for x in range(1, n + 1):
        value = bytearray(width)
        for j in range(width):
            # Horner from the highest-degree coefficient down to the secret.
            acc = 0
            for c in range(k - 1, 0, -1):
                acc = gf_mul(acc, x) ^ coefficients[(c - 1) * width + j]
            value[j] = gf_mul(acc, x) ^ secret[j]
        shares.append((x, bytes(value)))
    return shares


def shamir_combine(shares: list[tuple[int, bytes]]) -> bytes:
    """
    §4.6. Lagrange interpolation at x = 0, per byte position.

    ``s_j = XOR_i  y_i,j * PROD_{m != i} x_m * inv(x_i ^ x_m)``

    Both subtractions from the textbook form vanished in characteristic 2:
    (0 - x_m) is x_m, and (x_i - x_m) is x_i ^ x_m. Transcribing the rational
    version and leaving a minus sign in place is the classic way to get an
    implementation that is wrong only for some inputs.

    Caller-side selection: this reconstructs from exactly the shares it is
    given. combine_shares applies §4.6's "k lowest-indexed distinct" rule.
    """
    if not shares:
        raise _reject()
    xs = [x for x, _ in shares]
    # §4.6: the bounds are on the *field element*. gf_mul reduces its operands
    # modulo 256, so a guard that compares whatever the caller handed us is
    # checking a different domain from the one the arithmetic uses. 256 and 0
    # are the same point; so are 257 and 1, and a non-integer index reaches
    # gf_mul's `b >> 1` and raises TypeError rather than rejecting. Every one of
    # those reconstructs a clean 32-byte value that is simply wrong, which is
    # the outcome §4.6 requires be refused instead.
    if any(not isinstance(x, int) or isinstance(x, bool) for x in xs):
        raise _reject()
    if any(x < 1 or x > 255 for x in xs):
        raise _reject()
    if len(set(xs)) != len(xs):
        raise _reject()
    width = len(shares[0][1])
    if any(len(v) != width for _, v in shares):
        raise _reject()

    out = bytearray(width)
    for x_i, y_i in shares:
        num, den = 1, 1
        for x_m, _ in shares:
            if x_m == x_i:
                continue
            num = gf_mul(num, x_m)
            den = gf_mul(den, x_i ^ x_m)
        basis = gf_mul(num, gf_inv(den))
        for j in range(width):
            out[j] ^= gf_mul(y_i[j], basis)
    return bytes(out)


def share_set_id(slot_salt: bytes) -> bytes:
    """
    §4.6. Derived from the slot salt, not stored.

    The salt is already in the container in the clear, so this lets a reader
    reject a share from a different set before doing any field arithmetic —
    mixing two sets otherwise reconstructs a perfectly clean secret that happens
    to be the wrong one, and fails at the unwrap with the same generic error as
    a wrong password.
    """
    if len(slot_salt) != SALT_LEN:
        raise UsageError("slot salt must be 32 bytes")
    return hashlib.sha256(CTX_SHARE_SET + slot_salt).digest()[:SHARE_SET_ID_LEN]


def _share_checksum(body: bytes) -> bytes:
    """§4.6. Four bytes of SHA-256 over share bytes [0, 38)."""
    return hashlib.sha256(CTX_SHARE_CHECKSUM + body).digest()[:SHARE_CHECKSUM_LEN]


@dataclass(frozen=True)
class Share:
    """§4.6's 42-byte share record, parsed and validated."""

    set_id: bytes
    threshold: int
    index: int
    value: bytes

    def pack(self) -> bytes:
        if len(self.set_id) != SHARE_SET_ID_LEN:
            raise UsageError("share set id must be 4 bytes")
        if len(self.value) != SHARE_VALUE_LEN:
            raise UsageError("share value must be 32 bytes")
        if not (SHAMIR_K_MIN <= self.threshold <= SHAMIR_K_MAX):
            raise UsageError(f"threshold must be {SHAMIR_K_MIN}..{SHAMIR_K_MAX}")
        if not (1 <= self.index <= 255):
            raise UsageError("share index must be 1..255")
        body = self.set_id + bytes([self.threshold, self.index]) + self.value
        assert len(body) == SHARE_BODY_LEN
        return body + _share_checksum(body)


def parse_share(record: bytes) -> Share:
    """§4.6 and §6, for one share. Parsing is validation, as with Slot."""
    if len(record) != SHARE_LEN:
        raise _reject()
    body, checksum = record[:SHARE_BODY_LEN], record[SHARE_BODY_LEN:]
    # Public data, but compared in constant time so that nobody has to work out
    # whether it is public before deciding the comparison is safe.
    if not hmac.compare_digest(checksum, _share_checksum(body)):
        raise _reject()

    threshold = body[SHARE_SET_ID_LEN]
    index = body[SHARE_SET_ID_LEN + 1]
    if not (SHAMIR_K_MIN <= threshold <= SHAMIR_K_MAX):
        raise _reject()
    if index == 0:
        raise _reject()
    return Share(
        set_id=body[:SHARE_SET_ID_LEN],
        threshold=threshold,
        index=index,
        value=body[SHARE_SET_ID_LEN + 2:],
    )


def _b32_encode(data: bytes) -> str:
    """§4.6. Crockford base32, no padding character, zero padding bits."""
    nchars = (len(data) * 8 + 4) // 5
    pad = nchars * 5 - len(data) * 8
    bits = int.from_bytes(data, "big") << pad
    return "".join(B32_ALPHABET[(bits >> (5 * i)) & 31] for i in range(nchars - 1, -1, -1))


def _b32_decode(text: str, nbytes: int) -> bytes:
    """
    §4.6. Case-insensitive over ASCII, I/L map to 1, O maps to 0, hyphens and
    §7's IGNORABLE characters ignored, everything else rejected.

    Non-zero padding bits in the final character are rejected so that one share
    has exactly one encoding — without that check, 16 texts decode to each share
    and a printed share is no longer something two people can compare by eye.
    """
    cleaned: list[int] = []
    for ch in text:
        if ch == "-" or ch in IGNORABLE:
            continue
        # §7: folding is ASCII-only. str.upper() maps U+0131 to "I" (so to "1")
        # and U+017F to "S", which the alphabet then accepted.
        if ord(ch) > 0x7F:
            raise _reject()
        u = _ascii_upper(ch)
        if u in ("I", "L"):
            u = "1"
        elif u == "O":
            u = "0"
        pos = B32_ALPHABET.find(u)
        if pos < 0:
            raise _reject()
        cleaned.append(pos)

    nchars = (nbytes * 8 + 4) // 5
    if len(cleaned) != nchars:
        raise _reject()

    bits = 0
    for pos in cleaned:
        bits = (bits << 5) | pos
    pad = nchars * 5 - nbytes * 8
    if bits & ((1 << pad) - 1):
        raise _reject()
    return (bits >> pad).to_bytes(nbytes, "big")


def encode_share(share: Share) -> str:
    """§4.6 ``KMSHARE1:`` plus Crockford base32 in groups of four."""
    body = _b32_encode(share.pack())
    groups = [body[i:i + SHARE_GROUP] for i in range(0, len(body), SHARE_GROUP)]
    return SHARE_PREFIX + "-".join(groups)


def decode_share(text: str) -> Share:
    """§4.6. The inverse, with every rejection in §6 applied."""
    stripped = _strip_ignorable(text)
    if not _ascii_upper(stripped).startswith(SHARE_PREFIX):
        raise _reject()
    return parse_share(_b32_decode(stripped[len(SHARE_PREFIX):], SHARE_LEN))


def combine_shares(texts: list[str], expected_set_id: Optional[bytes] = None) -> bytes:
    """
    §4.6 and §6. Decode, validate as a set, and reconstruct the share secret.

    The set-level rules live here rather than in parse_share because none of
    them are properties of one share: agreement on k, distinct indices, and
    "exactly the k lowest-indexed distinct shares".

    That last rule is why this sorts. With genuine shares every k-subset gives
    the same answer, so it looks like it does not matter — but with one corrupt
    share the subsets give *different* wrong answers, and two implementations
    that disagree about which wrong answer they produce cannot be compared by
    the person trying to work out which share is bad.
    """
    if not texts:
        raise _reject()
    decoded = [decode_share_any(t) for t in texts]

    # §6 as amended: a record identical to one already supplied is that share
    # supplied twice, and counts once. A strip pasted or scanned twice used to
    # fail a set that held k genuine shares, with the generic message telling
    # the person to check strips that were all correct. Compared as decoded
    # records, so two spellings of one strip are one share, and in constant
    # time because a share value is key material.
    shares: list[Share] = []
    for s in decoded:
        if not any(s.index == u.index and s.threshold == u.threshold
                   and hmac.compare_digest(s.set_id, u.set_id)
                   and hmac.compare_digest(s.value, u.value) for u in shares):
            shares.append(s)

    thresholds = {s.threshold for s in shares}
    if len(thresholds) != 1:
        raise _reject()
    k = thresholds.pop()

    if len({s.set_id for s in shares}) != 1:
        raise _reject()
    # §6: the share's whole set id must match the one derived from the slot. The
    # caller passes the widest id (share_set_id_v2), of which the v1 id is the
    # first four bytes, and each share is compared over its own full length:
    # four bytes for KMSHARE1, all sixteen for KMSHARE2. This used to compare
    # only the first four bytes of either, which discarded the twelve bytes the
    # v2 record exists to add.
    set_id = shares[0].set_id
    if expected_set_id is not None and (
            len(expected_set_id) < len(set_id)
            or not hmac.compare_digest(expected_set_id[:len(set_id)], set_id)):
        raise _reject()

    indices = [s.index for s in shares]
    if len(set(indices)) != len(indices):
        raise _reject()
    if len(shares) < k:
        raise _reject()

    chosen = sorted(shares, key=lambda s: s.index)[:k]
    return shamir_combine([(s.index, s.value) for s in chosen])


# ---------------------------------------------------------------------------
# The v2 share record (§4.6, "The v2 share record" / KMSHARE2)
# ---------------------------------------------------------------------------
#
# The envelope only: set id and checksum widen to 128 bits, the value, the field
# arithmetic and the slot are §4.6's, untouched. New shares are v2; both are read.

SHARE2_SET_ID_LEN = 16
SHARE2_CHECKSUM_LEN = 16
SHARE2_BODY_LEN = SHARE2_SET_ID_LEN + 1 + 1 + SHARE_VALUE_LEN   # 50, checksummed
SHARE2_LEN = SHARE2_BODY_LEN + SHARE2_CHECKSUM_LEN              # 66
SHARE2_PREFIX = "KMSHARE2:"


def share_set_id_v2(slot_salt: bytes) -> bytes:
    """
    §4.6 v2. The §4.6 derivation, truncated to 128 bits.

    The first four bytes are byte-identical to ``share_set_id``: both are a
    prefix of the same hash of the same ``slot_salt``, so a v1 set and a v2 set
    that open the same container never disagree about which container that is.
    """
    if len(slot_salt) != SALT_LEN:
        raise UsageError("slot salt must be 32 bytes")
    return hashlib.sha256(CTX_SHARE_SET + slot_salt).digest()[:SHARE2_SET_ID_LEN]


SET_CODE_CHARS = 8


def share_set_code(slot_salt: bytes) -> str:
    """
    §4.6 "The set code". The first eight base32 characters of the v2 set id,
    as two groups of four.

    Forty bits, which is exactly the first two groups of every KMSHARE2 strip
    in the set, since the strip's text is base32 of a record that starts with
    the set id. For people to compare by eye; a reader still compares all
    sixteen bytes (§6).
    """
    code = _b32_encode(share_set_id_v2(slot_salt))[:SET_CODE_CHARS]
    return code[:SHARE_GROUP] + "-" + code[SHARE_GROUP:]


def share_text_set_code(text: str) -> Optional[str]:
    """
    §4.6 "The set code", read off a KMSHARE2 strip's text: its first eight
    base32 characters, with §4.6's folding. No checksum, as the section says —
    this is what a person comparing by eye sees. None for anything that is not
    KMSHARE2 text, including a KMSHARE1 strip, which carries only six of them.
    """
    stripped = _strip_ignorable(text)
    if not _ascii_upper(stripped).startswith(SHARE2_PREFIX):
        return None
    code = ""
    for ch in stripped[len(SHARE2_PREFIX):]:
        if ch == "-" or ch in IGNORABLE:
            continue
        # _ascii_upper folds ASCII only, so a non-ASCII look-alike stays
        # outside the alphabet and is refused below (§7).
        u = _ascii_upper(ch)
        u = "1" if u in ("I", "L") else "0" if u == "O" else u
        if u not in B32_ALPHABET:
            return None
        code += u
        if len(code) == SET_CODE_CHARS:
            return code[:SHARE_GROUP] + "-" + code[SHARE_GROUP:]
    return None


def _share_checksum_v2(body: bytes) -> bytes:
    """§4.6 v2. Sixteen bytes of SHA-256 over v2 share bytes [0, 50)."""
    return hashlib.sha256(CTX_SHARE_CHECKSUM + body).digest()[:SHARE2_CHECKSUM_LEN]


def _pack_share_v2(share: Share) -> bytes:
    if len(share.set_id) != SHARE2_SET_ID_LEN:
        raise UsageError("v2 share set id must be 16 bytes")
    if len(share.value) != SHARE_VALUE_LEN:
        raise UsageError("share value must be 32 bytes")
    if not (SHAMIR_K_MIN <= share.threshold <= SHAMIR_K_MAX):
        raise UsageError(f"threshold must be {SHAMIR_K_MIN}..{SHAMIR_K_MAX}")
    if not (1 <= share.index <= 255):
        raise UsageError("share index must be 1..255")
    body = share.set_id + bytes([share.threshold, share.index]) + share.value
    assert len(body) == SHARE2_BODY_LEN
    return body + _share_checksum_v2(body)


def parse_share_v2(record: bytes) -> Share:
    """§4.6 v2. Parsing is validation, exactly as ``parse_share``."""
    if len(record) != SHARE2_LEN:
        raise _reject()
    body, checksum = record[:SHARE2_BODY_LEN], record[SHARE2_BODY_LEN:]
    if not hmac.compare_digest(checksum, _share_checksum_v2(body)):
        raise _reject()
    threshold = body[SHARE2_SET_ID_LEN]
    index = body[SHARE2_SET_ID_LEN + 1]
    if not (SHAMIR_K_MIN <= threshold <= SHAMIR_K_MAX):
        raise _reject()
    if index == 0:
        raise _reject()
    return Share(
        set_id=body[:SHARE2_SET_ID_LEN],
        threshold=threshold,
        index=index,
        value=body[SHARE2_SET_ID_LEN + 2:],
    )


def encode_share_v2(share: Share) -> str:
    """§4.6 v2. ``KMSHARE2:`` plus Crockford base32 in groups of four."""
    body = _b32_encode(_pack_share_v2(share))
    groups = [body[i:i + SHARE_GROUP] for i in range(0, len(body), SHARE_GROUP)]
    return SHARE2_PREFIX + "-".join(groups)


def decode_share_v2(text: str) -> Share:
    """§4.6 v2. The inverse, with every rejection in §6 applied."""
    stripped = _strip_ignorable(text)
    if not _ascii_upper(stripped).startswith(SHARE2_PREFIX):
        raise _reject()
    return parse_share_v2(_b32_decode(stripped[len(SHARE2_PREFIX):], SHARE2_LEN))


def decode_share_any(text: str) -> Share:
    """Dispatch on the version digit: §4.6 ``KMSHARE1`` or its v2 ``KMSHARE2``."""
    if _ascii_upper(_strip_ignorable(text)).startswith(SHARE2_PREFIX):
        return decode_share_v2(text)
    return decode_share(text)


def is_share_text(text: str) -> bool:
    """§7 as amended: a share of either version is not a container."""
    upper = _ascii_upper(_strip_ignorable(text))
    return upper.startswith(SHARE_PREFIX) or upper.startswith(SHARE2_PREFIX)


def build_passkey_slot(
    core: CoreHeader,
    master_key: bytes,
    prf_output: bytes,
    *,
    salt: Optional[bytes] = None,
) -> bytes:
    """
    §4.7. Build one ``slot_type = 0x01`` record.

    Note what this does *not* take: any identifier for the credential. §4.7
    stores nothing about it, so this record is the same 48-byte prefix as every
    other slot and differs only in its type byte and where its secret came from.

    ``prf_output`` is the 32 bytes WebAuthn's PRF extension returned when asked
    for ``derive_prf_salt(salt)``. This module cannot obtain it — there is no
    authenticator behind a Python process — so it is a parameter, which is also
    what makes the derivation testable without one.
    """
    if salt is None:
        salt = os.urandom(SALT_LEN)
    if len(salt) != SALT_LEN:
        raise UsageError("slot salt must be 32 bytes")
    if len(master_key) != MASTER_KEY_LEN:
        raise UsageError("master key must be 32 bytes")

    draft = Slot(
        slot_type=SLOT_TYPE_PASSKEY_PRF,
        kdf_id=KDF_HKDF,
        slot_flags=0,
        salt=salt,
        wrapped_key=b"",
    )
    prefix = draft.pack_prefix()
    # The same round-trip through the reader's own validator that the other two
    # builders do: a writer that can emit a slot its own parser rejects is worth
    # catching here rather than in someone's hands.
    parse_slot(prefix + b"\x00" * (MASTER_KEY_LEN + core.tag_overhead))

    slot_key = derive_slot_key(draft, build_passkey_input(prf_output))
    return prefix + wrap_master_key(core, prefix, slot_key, master_key)


def build_shamir_slot(
    core: CoreHeader,
    master_key: bytes,
    k: int,
    n: int,
    *,
    salt: Optional[bytes] = None,
    share_secret: Optional[bytes] = None,
    coefficients: Optional[bytes] = None,
) -> tuple[bytes, list[str]]:
    """
    §4.6. Build one ``slot_type = 0x02`` record and the ``n`` shares that open
    it. Returns (slot record, share texts).

    The salt has to be chosen before the shares exist, because share_set_id is
    derived from it — which is also why enrolling a share set cannot reuse an
    existing slot's salt without reusing its share set id.

    ``share_secret`` and ``coefficients`` are for byte comparison only (§4.5).
    """
    if salt is None:
        salt = os.urandom(SALT_LEN)
    if len(salt) != SALT_LEN:
        raise UsageError("slot salt must be 32 bytes")
    if len(master_key) != MASTER_KEY_LEN:
        raise UsageError("master key must be 32 bytes")
    if share_secret is None:
        share_secret = os.urandom(SHARE_VALUE_LEN)

    draft = Slot(
        slot_type=SLOT_TYPE_SHAMIR,
        kdf_id=KDF_HKDF,
        slot_flags=0,
        salt=salt,
        wrapped_key=b"",
    )
    prefix = draft.pack_prefix()
    # Same round-trip through the reader's own validator as the passphrase path:
    # a writer that can emit a slot its own parser rejects is worth catching
    # here rather than in someone's hands.
    parse_slot(prefix + b"\x00" * (MASTER_KEY_LEN + core.tag_overhead))

    slot_key = derive_slot_key(draft, build_shamir_input(share_secret))
    record = prefix + wrap_master_key(core, prefix, slot_key, master_key)

    # New share sets are written v2 (KMSHARE2), as §4.6 v2 requires: a 128-bit
    # set id and checksum. The slot record above is unchanged, so the id's first
    # four bytes still equal share_set_id(salt) and either version opens the slot.
    set_id = share_set_id_v2(salt)
    texts = [
        encode_share_v2(Share(set_id=set_id, threshold=k, index=x, value=value))
        for x, value in shamir_split(share_secret, k, n, coefficients=coefficients)
    ]
    return record, texts


# =============================================================================
# §E  PAYLOAD
# =============================================================================

def nonce_for(index: int, is_final: bool) -> bytes:
    """
    §5.2 ``nonce_i = uint88_be(i) || final_flag``.

    11 bytes of counter and one flag byte. The counter cannot overflow within
    any container this implementation will accept: 2^88 chunks of 1 MiB is
    2^108 bytes, so the checklist's "no counter overflow reachable" holds by an
    enormous margin rather than by an argument.

    Deterministic counter nonces are safe because the payload key is per
    container: the master key is fresh CSPRNG for every container (§4.5), so no
    (key, nonce) pair is ever reused. Before the slot amendment this rested on
    the salt being fresh instead — see the document's §11.1.
    """
    if index < 0 or index >= (1 << 88):
        raise _reject()
    return index.to_bytes(11, "big") + (b"\x01" if is_final else b"\x00")


def _chunk_layout(payload_len: int, tag: int) -> list[int]:
    """
    Recover the plaintext length of each chunk from the payload length alone.

    §6: "reject a payload whose length is not a valid chunk sequence for the
    declared cipher's tag overhead."

    A payload is chunks 0..m-1, m >= 1, where chunks 0..m-2 each carry
    CHUNK_SIZE plaintext bytes and chunk m-1 carries r, 0 <= r <= CHUNK_SIZE:

        payload_len = (m-1) * (CHUNK_SIZE + tag) + r + tag

    so with ``q, rem = divmod(payload_len - tag, CHUNK_SIZE + tag)`` we get
    m-1 = q and r = rem, valid exactly when rem <= CHUNK_SIZE. A remainder in
    (CHUNK_SIZE, CHUNK_SIZE + tag) is a truncated or padded payload.

    This parse accepts both encodings described in finding A1, and does so
    unambiguously — which is why A1 is a writer-side gap that a round-trip test
    inside a single implementation cannot detect.
    """
    if payload_len < tag:
        raise _reject()
    q, rem = divmod(payload_len - tag, CHUNK_SIZE + tag)
    if rem > CHUNK_SIZE:
        raise _reject()
    return [CHUNK_SIZE] * q + [rem]


def _split_plaintext(plaintext: bytes) -> list[bytes]:
    """
    §5.1, resolved per finding A1: the fewest chunks that can hold it.

    A zero-length plaintext is one chunk of zero bytes; a plaintext that is a
    positive multiple of CHUNK_SIZE ends with a *full* final chunk and no empty
    trailing chunk.
    """
    if not plaintext:
        return [b""]
    count = math.ceil(len(plaintext) / CHUNK_SIZE)
    return [plaintext[i * CHUNK_SIZE:(i + 1) * CHUNK_SIZE] for i in range(count)]


# v4 §4. The payload of a v4 container seals a *stream*, not the plaintext:
#
#     stream = uint64_be(L) || plaintext || zero bytes, to padded_len(8 + L)
#
# so that the container's length no longer states L. The chunking below is
# untouched; it simply sees the stream.
PAD_PREFIX_LEN = 8       # v4 §4.1, uint64_be(L)
PAD_FLOOR = 256          # v4 §4.3, the smallest stream


def padded_len(n: int) -> int:
    """
    v4 §4.2. The stream length for a prefixed plaintext of ``n = 8 + L`` bytes.

    At or below the floor, the floor. Above it, Padmé: ``n`` rounded up to a
    multiple of ``2^(E - S)`` with ``E = floor(log2 n)`` and
    ``S = floor(log2 E) + 1``, so each doubling admits only ``2^S`` distinct
    lengths. A function of the format, like the chunk size: a reader verifies
    it (§4.4) rather than trusting the writer's arithmetic.
    """
    if n < PAD_PREFIX_LEN:
        raise UsageError("a padded stream carries at least its 8-byte prefix")
    if n <= PAD_FLOOR:
        return PAD_FLOOR
    e = n.bit_length() - 1          # floor(log2 n)
    s = e.bit_length()              # floor(log2 e) + 1
    unit = 1 << (e - s)
    return (n + unit - 1) // unit * unit


def pad_stream(plaintext: bytes) -> bytes:
    """v4 §4.1. Prefix, plaintext, zeros."""
    n = PAD_PREFIX_LEN + len(plaintext)
    return len(plaintext).to_bytes(PAD_PREFIX_LEN, "big") + plaintext \
        + bytes(padded_len(n) - n)


def unpad_stream(stream: bytes) -> bytes:
    """
    v4 §4.4, its six steps in its order. Every failure is §6's generic
    rejection: a v4 reader says no more about a bad prefix than about a bad
    tag.

    Step 3 runs before step 4 so ``8 + L`` is only formed once it is known to
    fit; Python's integers cannot overflow, but the order is the document's
    and an implementation that copies this one should not be taught the wrong
    one.

    The zero check has no cryptographic job — the AEAD already covers every
    byte — and exists so that the two implementations agree on every input.
    A writer that emitted anything but zeros is not a conforming writer, and a
    reader that opened its output while the other refused it would be the
    disagreement §4.5 was written to rule out.
    """
    if len(stream) < PAD_PREFIX_LEN:
        raise _reject()
    length = int.from_bytes(stream[:PAD_PREFIX_LEN], "big")
    if length > len(stream) - PAD_PREFIX_LEN:
        raise _reject()
    if len(stream) != padded_len(PAD_PREFIX_LEN + length):
        raise _reject()
    end = PAD_PREFIX_LEN + length
    if stream[end:].count(0) != len(stream) - end:
        raise _reject()
    return stream[PAD_PREFIX_LEN:end]


def _seal(cipher_id: int, aes_key: bytes, chacha_key: bytes,
          nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """§5.4. Chained is AES inner, ChaCha outer — both under the same nonce,
    which is not a reuse because the keys are independently derived."""
    if cipher_id == CIPHER_AES:
        return AESGCM(aes_key).encrypt(nonce, plaintext, aad)
    if cipher_id == CIPHER_CHACHA:
        return ChaCha20Poly1305(chacha_key).encrypt(nonce, plaintext, aad)
    inner = AESGCM(aes_key).encrypt(nonce, plaintext, aad)
    return ChaCha20Poly1305(chacha_key).encrypt(nonce, inner, aad)


def _open(cipher_id: int, aes_key: bytes, chacha_key: bytes,
          nonce: bytes, blob: bytes, aad: bytes) -> bytes:
    """§5.4. Chained verifies the outer layer before the inner one."""
    try:
        if cipher_id == CIPHER_AES:
            return AESGCM(aes_key).decrypt(nonce, blob, aad)
        if cipher_id == CIPHER_CHACHA:
            return ChaCha20Poly1305(chacha_key).decrypt(nonce, blob, aad)
        inner = ChaCha20Poly1305(chacha_key).decrypt(nonce, blob, aad)
        return AESGCM(aes_key).decrypt(nonce, inner, aad)
    except KeymError:
        raise
    except Exception:
        raise _reject() from None


def build_passphrase_slot(
    core: CoreHeader,
    master_key: bytes,
    password: str,
    *,
    kdf_id: int = KDF_ARGON2ID,
    keyfile_bytes: Optional[bytes] = None,
    iterations: int = 1_000_000,
    time_cost: int = 3,
    memory_kib: int = 65_536,
    parallelism: int = 4,
    salt: Optional[bytes] = None,
    enforce_write_policy: bool = True,
) -> bytes:
    """
    §4.3 / §4.4. Build one ``slot_type = 0x00`` record wrapping ``master_key``.

    The prefix is built first because it is part of its own wrap's AAD (§5.3),
    so the bytes have to exist before the seal that authenticates them.
    """
    if salt is None:
        salt = os.urandom(SALT_LEN)
    if len(salt) != SALT_LEN:
        raise UsageError("slot salt must be 32 bytes")
    if len(master_key) != MASTER_KEY_LEN:
        raise UsageError("master key must be 32 bytes")

    draft = Slot(
        slot_type=SLOT_TYPE_PASSPHRASE,
        kdf_id=kdf_id,
        slot_flags=SLOT_FLAG_KEYFILE if keyfile_bytes is not None else 0,
        salt=salt,
        wrapped_key=b"",
        iterations=iterations,
        time_cost=time_cost,
        memory_kib=memory_kib,
        parallelism=parallelism,
    )
    check_writable_params(draft)
    if enforce_write_policy:
        check_write_policy(draft)

    prefix = draft.pack_prefix()
    # Round-trip the prefix through the reader's own validator before using it.
    # A writer that can emit a slot its own parser rejects is a bug worth
    # catching here rather than in a user's hands.
    parse_slot(prefix + b"\x00" * (MASTER_KEY_LEN + core.tag_overhead))

    slot_key = _derive_slot_key_for_write(draft, build_kdf_input(password, keyfile_bytes))
    return prefix + wrap_master_key(core, prefix, slot_key, master_key)


def build_both_slot(
    core: CoreHeader,
    master_key: bytes,
    password: str,
    k: int,
    n: int,
    *,
    kdf_id: int = KDF_ARGON2ID,
    keyfile_bytes: Optional[bytes] = None,
    iterations: int = 1_000_000,
    time_cost: int = 3,
    memory_kib: int = 65_536,
    parallelism: int = 4,
    salt: Optional[bytes] = None,
    share_secret: Optional[bytes] = None,
    coefficients: Optional[bytes] = None,
    enforce_write_policy: bool = True,
) -> tuple[bytes, list[str]]:
    """
    §4.8. Build one ``slot_type = 0x03`` record and the ``n`` shares that,
    together with ``password``, open it. Returns (slot record, share texts).

    The prefix is a passphrase slot's in every field but the type, and goes
    through the same writer checks, because its parameters bound the same KDF.
    The shares are §4.6's, named by this slot's salt.

    ``salt``, ``share_secret`` and ``coefficients`` are for byte comparison only
    (§4.5).
    """
    if salt is None:
        salt = os.urandom(SALT_LEN)
    if len(salt) != SALT_LEN:
        raise UsageError("slot salt must be 32 bytes")
    if len(master_key) != MASTER_KEY_LEN:
        raise UsageError("master key must be 32 bytes")
    if share_secret is None:
        share_secret = os.urandom(SHARE_VALUE_LEN)

    draft = Slot(
        slot_type=SLOT_TYPE_PASSPHRASE_AND_SHARES,
        kdf_id=kdf_id,
        slot_flags=SLOT_FLAG_KEYFILE if keyfile_bytes is not None else 0,
        salt=salt,
        wrapped_key=b"",
        iterations=iterations,
        time_cost=time_cost,
        memory_kib=memory_kib,
        parallelism=parallelism,
    )
    check_writable_params(draft)
    if enforce_write_policy:
        check_write_policy(draft)

    prefix = draft.pack_prefix()
    parse_slot(prefix + b"\x00" * (MASTER_KEY_LEN + core.tag_overhead))

    # Split first: shamir_split validates k and n, and a refused split should
    # cost nothing, not an Argon2id derivation.
    parts = shamir_split(share_secret, k, n, coefficients=coefficients)
    slot_key = _derive_slot_key_for_write(
        draft, BothSecret(build_kdf_input(password, keyfile_bytes), share_secret))
    record = prefix + wrap_master_key(core, prefix, slot_key, master_key)

    set_id = share_set_id_v2(salt)
    texts = [encode_share_v2(Share(set_id=set_id, threshold=k, index=x, value=value))
             for x, value in parts]
    return record, texts


def assemble(core: CoreHeader, slots: list[bytes], payload: bytes,
             master_key: Optional[bytes] = None) -> bytes:
    """
    §3. Core header, slot count, slot table, payload — plus, for v3, the
    slot-table MAC between the count and the table.

    ``master_key`` is required for v3 and refused for v2. That asymmetry is v3
    §5.3 made unavoidable: "an implementation that cannot recompute the MAC —
    because it holds no slot secret — MUST NOT write a slot table at all." A
    default of None would let a caller emit a v3 container with a zero or stale
    MAC, which is exactly the file a stripping attacker produces.
    """
    if not (SLOT_COUNT_MIN <= len(slots) <= SLOT_COUNT_MAX):
        raise UsageError(f"slot_count must be {SLOT_COUNT_MIN}..{SLOT_COUNT_MAX}")
    width = slot_len(core.cipher_id)
    for record in slots:
        if len(record) != width:
            raise UsageError("slot record has the wrong width for this cipher")

    head = core.pack() + bytes([len(slots)])
    if core.authenticated_table:
        if master_key is None:
            raise UsageError(
                "writing a v3 slot table needs the master key to recompute "
                "slot_table_mac (v3 §5.3); there is no partial edit")
        head += compute_slot_table_mac(core, slots, master_key)
    elif master_key is not None:
        raise UsageError("v2 containers have no slot_table_mac")
    return head + b"".join(slots) + payload


def encrypt_payload(core: CoreHeader, master_key: bytes, plaintext: bytes) -> bytes:
    """§5. The chunk sequence, sealed under the master key. For v4 the thing
    chunked is §4.1's padded stream; the sealing is the same."""
    return _seal_stream(core, master_key,
                        pad_stream(plaintext) if core.padded else plaintext)


def _seal_stream(core: CoreHeader, master_key: bytes, stream: bytes) -> bytes:
    """§5 on exactly these bytes. Split out from encrypt_payload so the
    selftest can seal a stream a conforming v4 writer would never produce and
    watch the reader refuse it."""
    aes_key, chacha_key = payload_keys(core.cipher_id, master_key)
    aad = core.pack()
    chunks = _split_plaintext(stream)
    out = []
    for i, chunk in enumerate(chunks):
        out.append(_seal(core.cipher_id, aes_key, chacha_key,
                         nonce_for(i, i == len(chunks) - 1), chunk, aad))
    return b"".join(out)


def encrypt(
    plaintext: bytes,
    password: str,
    *,
    kdf_id: int = KDF_ARGON2ID,
    cipher_id: int = CIPHER_AES,
    keyfile_bytes: Optional[bytes] = None,
    iterations: int = 1_000_000,
    time_cost: int = 3,
    memory_kib: int = 65_536,
    parallelism: int = 4,
    salt: Optional[bytes] = None,
    master_key: Optional[bytes] = None,
    enforce_write_policy: bool = True,
    version: int = VERSION,
    container_id: Optional[bytes] = None,
) -> bytes:
    """
    Write a single-slot container, v3 by default, v2 or v4 on request.

    The default is ``VERSION`` above, which moved to v3 once the TypeScript core
    was held to the same bytes. ``version=VERSION_V2`` still writes v2, for the
    frozen corpus or a reader that predates v3.

    ``salt``, ``master_key`` and ``container_id`` exist for cross-implementation
    byte comparison and nothing else. §4.5 forbids caller-supplied values for
    the first two in any interface meant for real data: reusing a master key
    reuses every (key, nonce) pair in the container, which for an AEAD means
    recoverable plaintext and forgeable tags. The CLI exposes them behind
    ``--salt`` / ``--master-key`` with the same warning. ``container_id`` is not
    secret (v3 §4), so pinning it leaks nothing — but pinning it across two
    different containers defeats the one thing it is for.
    """
    if cipher_id not in (CIPHER_AES, CIPHER_CHACHA, CIPHER_CHAINED):
        raise UsageError(f"unknown cipher_id {cipher_id}")
    if version not in SUPPORTED_VERSIONS:
        raise UsageError(f"unknown version {version}")

    if version in (VERSION_V3, VERSION_V4):
        if container_id is None:
            container_id = os.urandom(CONTAINER_ID_LEN)
    elif container_id is not None:
        raise UsageError("container_id is a v3 and v4 field")
    core = CoreHeader(cipher_id=cipher_id, version=version,
                      container_id=container_id or b"")

    if master_key is None:
        master_key = os.urandom(MASTER_KEY_LEN)
    elif len(master_key) != MASTER_KEY_LEN:
        raise UsageError("master key must be 32 bytes")

    record = build_passphrase_slot(
        core, master_key, password,
        kdf_id=kdf_id, keyfile_bytes=keyfile_bytes, iterations=iterations,
        time_cost=time_cost, memory_kib=memory_kib, parallelism=parallelism,
        salt=salt, enforce_write_policy=enforce_write_policy,
    )
    return assemble(core, [record], encrypt_payload(core, master_key, plaintext),
                    master_key if core.authenticated_table else None)


def encrypt_both(
    plaintext: bytes,
    password: str,
    k: int,
    n: int,
    *,
    kdf_id: int = KDF_ARGON2ID,
    cipher_id: int = CIPHER_AES,
    keyfile_bytes: Optional[bytes] = None,
    iterations: int = 1_000_000,
    time_cost: int = 3,
    memory_kib: int = 65_536,
    parallelism: int = 4,
    salt: Optional[bytes] = None,
    master_key: Optional[bytes] = None,
    share_secret: Optional[bytes] = None,
    coefficients: Optional[bytes] = None,
    enforce_write_policy: bool = True,
    version: int = VERSION,
    container_id: Optional[bytes] = None,
) -> tuple[bytes, list[str]]:
    """
    §4.8. A container whose only slot takes the passphrase **and** k of the n
    shares returned. Returns (container, share texts).

    §4.8 permits the 0x03 slot to stand alone, and this is the writer for that
    case, because it is the case the type exists for: with a plain passphrase
    slot beside it the shares would be decoration. What it costs is §4.8's to
    state and the caller's to show: a forgotten passphrase, or fewer than k
    strips, loses the backup.

    ``salt``, ``master_key``, ``share_secret``, ``coefficients`` and
    ``container_id`` are for byte comparison only, as in ``encrypt``.
    """
    if cipher_id not in (CIPHER_AES, CIPHER_CHACHA, CIPHER_CHAINED):
        raise UsageError(f"unknown cipher_id {cipher_id}")
    if version not in SUPPORTED_VERSIONS:
        raise UsageError(f"unknown version {version}")
    if version in (VERSION_V3, VERSION_V4):
        if container_id is None:
            container_id = os.urandom(CONTAINER_ID_LEN)
    elif container_id is not None:
        raise UsageError("container_id is a v3 and v4 field")
    core = CoreHeader(cipher_id=cipher_id, version=version,
                      container_id=container_id or b"")
    if master_key is None:
        master_key = os.urandom(MASTER_KEY_LEN)
    elif len(master_key) != MASTER_KEY_LEN:
        raise UsageError("master key must be 32 bytes")

    record, texts = build_both_slot(
        core, master_key, password, k, n,
        kdf_id=kdf_id, keyfile_bytes=keyfile_bytes, iterations=iterations,
        time_cost=time_cost, memory_kib=memory_kib, parallelism=parallelism,
        salt=salt, share_secret=share_secret, coefficients=coefficients,
        enforce_write_policy=enforce_write_policy,
    )
    container = assemble(core, [record], encrypt_payload(core, master_key, plaintext),
                         master_key if core.authenticated_table else None)
    return container, texts


def shares_need_password(container: bytes, shares: list[str]) -> bool:
    """
    §4.8's MAY: do these shares belong to a slot that also takes the password?

    True when their set id matches a 0x03 slot's. Computed from the slot salt,
    which is in the clear, so saying so tells the holder nothing anyone holding
    the container could not work out, and it saves them from being told
    "decryption failed" about strips that were never wrong.
    """
    try:
        _core, records, _payload = parse_container(container)
        ids = {decode_share_any(t).set_id for t in shares}
    except (KeymError, UsageError):
        return False
    for record in records:
        slot = _attemptable(record)
        if slot is None or slot.slot_type != SLOT_TYPE_PASSPHRASE_AND_SHARES:
            continue
        wide = share_set_id_v2(slot.salt)
        if any(hmac.compare_digest(wide[:len(i)], i) for i in ids):
            return True
    return False


def slot_secret_for(
    slot: Slot,
    *,
    password: Optional[str],
    keyfile_bytes: Optional[bytes],
    shares: Optional[list[str]],
    prf_output: Optional[bytes],
) -> "Optional[bytes | BothSecret]":
    """
    §4.1 / §4.6. The slot secret this caller can offer *this* slot, or None if
    it holds nothing of the kind the slot wants.

    This is the whole of what the Shamir slot changed about the read path: the
    walk below is unchanged, and only the question "what secret does this slot
    take" grew a second answer.
    """
    if slot.slot_type == SLOT_TYPE_PASSPHRASE:
        if password is None:
            return None
        return build_kdf_input(password, keyfile_bytes)

    if slot.slot_type == SLOT_TYPE_SHAMIR:
        if not shares:
            return None
        try:
            # The set id is checked against *this* slot's salt, so a share set
            # belonging to a different Shamir slot declines rather than
            # reconstructing a clean secret that is simply the wrong one.
            secret = combine_shares(shares, expected_set_id=share_set_id_v2(slot.salt))
        except KeymError:
            return None
        return build_shamir_input(secret)

    if slot.slot_type == SLOT_TYPE_PASSPHRASE_AND_SHARES:
        # §4.8: both, or this slot is not attempted. The set id is compared,
        # in full, before anything is stretched, so shares for some other slot
        # decline here rather than after an Argon2id derivation on their behalf.
        if password is None or not shares:
            return None
        try:
            secret = combine_shares(shares, expected_set_id=share_set_id_v2(slot.salt))
        except KeymError:
            return None
        return BothSecret(build_kdf_input(password, keyfile_bytes), secret)

    if slot.slot_type == SLOT_TYPE_PASSKEY_PRF:
        if prf_output is None:
            return None
        # No equivalent of the Shamir set-id check exists, and cannot: §4.7
        # stores nothing identifying the credential, so there is no way to ask
        # "is this the right passkey" before trying it. A PRF output from the
        # wrong credential simply fails to unwrap, which by §6 is
        # indistinguishable from a wrong password — deliberately, and at the
        # cost of never being able to say "wrong passkey".
        try:
            return build_passkey_input(prf_output)
        except KeymError:
            return None

    return None


def recover_master_key(
    container: bytes,
    password: Optional[str] = None,
    *,
    keyfile_bytes: Optional[bytes] = None,
    shares: Optional[list[str]] = None,
    prf_output: Optional[bytes] = None,
) -> tuple[CoreHeader, list[bytes], bytes, bytes]:
    """
    Walk the slot table until one opens, returning everything the caller needs
    to either decrypt or rewrite the container.

    §4.4 and finding A5: a slot is passed over when its type is not implemented,
    when its parameters are out of bounds, when the caller holds no secret of
    the kind it wants, or when the secret it does hold is the wrong one. All
    four are the same event from here — this slot did not open it — and only
    exhausting the table is a failure.
    """
    core, records, payload = parse_container(container)
    if password is None and not shares and prf_output is None:
        raise UsageError("need a password, a set of shares, or a PRF output")

    # §6.2: the most memory any slot asked for and this machine would not give.
    # Zero means no slot failed that way.
    memory_short_kib = 0
    # §6.2, Precedence: has any slot unwrapped? A slot's wrap is an AEAD under
    # the key derived from the secret supplied, so an unwrap proves the secret
    # right for that slot. If the master key it yielded then fails to open the
    # payload, the file is what is wrong, and a lack of memory elsewhere must not
    # be reported over that.
    unwrapped = False

    for record in records:
        slot = _attemptable(record)
        if slot is None:
            continue
        secret = slot_secret_for(
            slot, password=password, keyfile_bytes=keyfile_bytes, shares=shares,
            prf_output=prf_output)
        if secret is None:
            continue
        try:
            master = unwrap_master_key_from_slot(core, record, slot, secret)
        except KdfMemoryUnavailable as short:
            # Slot-scoped, like every other per-slot failure (§4.4): remember
            # it and keep walking, because another slot may still open this.
            memory_short_kib = max(memory_short_kib, short.memory_kib)
            continue
        # §4.4, "A master key is recovered only when it opens the payload". A
        # slot spliced in from another container unwraps to *that* container's
        # key. Returning it rejected a container whose own slot was valid, and
        # every enrolment built on it (add-shares, add-passkey, rewrap) wrapped
        # the new slot around the wrong key.
        if master is not None:
            unwrapped = True
            if _opens_first_chunk(core, payload, master):
                return core, records, payload, master

    # Exhausted. §6.2: if a slot was not tried for want of memory and no slot
    # unwrapped, nothing has judged the file, and the secret has not been
    # checked against every way in, so saying "decryption failed" would be
    # telling the caller something nobody checked. If a slot did unwrap, the
    # secret was right and the file is not, which is the ordinary failure.
    if memory_short_kib and not unwrapped:
        raise KdfMemoryUnavailable(memory_short_kib)
    raise _reject()


def _opens_first_chunk(core: CoreHeader, payload: bytes, master: bytes) -> bool:
    """§4.4: does this candidate master key open chunk 0 of this payload?"""
    tag = core.tag_overhead
    try:
        sizes = _chunk_layout(len(payload), tag)
    except KeymError:
        return False
    blob = payload[:sizes[0] + tag]
    if len(blob) != sizes[0] + tag:
        return False
    aes_key, chacha_key = payload_keys(core.cipher_id, master)
    try:
        _open(core.cipher_id, aes_key, chacha_key, nonce_for(0, len(sizes) == 1),
              blob, core.pack())
    except KeymError:
        return False
    return True


SLOT_TABLE_CHANGED = (
    "the slot table has changed since this backup was created: a recovery "
    "option may have been added or removed. The data below is intact and "
    "authentic; only the list of secrets that can open it is in question."
)

SLOT_TABLE_CHANGED_WRITE = (
    "refusing to edit the slot table: it has changed since this backup was "
    "created (v3 \u00a75.3). Writing now would recompute slot_table_mac over the "
    "altered table and permanently destroy the evidence that it was altered. "
    "The container is untouched and still opens: decrypt it and encrypt a "
    "fresh one instead."
)


def require_authentic_slot_table(container: bytes, core: CoreHeader,
                                 records: list[bytes], master_key: bytes) -> None:
    """
    v3 §5.3 step 2. Refuse to rewrite a slot table that does not verify.

    The counterpart to §5.2, and deliberately the opposite answer. A *reader*
    that refuses costs someone their plaintext, so it reports instead. A
    *writer* that refuses costs nothing at all — the container is not modified
    and still opens by every path it did a moment ago — while a writer that
    proceeds is irreversible: it signs the attacker's table with the real key,
    and every reader afterwards is correctly told the table is authentic.

    That is the whole strip attack completed by the victim. The owner is the
    one person still able to open a container whose heir slot was removed, so
    the owner is the one whose next enrolment launders it.

    ``is False`` and not ``not ...``: ``verify_slot_table`` answers ``None`` for
    v2, which claims nothing and must not block an edit v2 always allowed.
    """
    if verify_slot_table(container, core, records, master_key) is False:
        raise UsageError(SLOT_TABLE_CHANGED_WRITE)


@dataclass(frozen=True)
class DecryptResult:
    """What a v3-aware reader knows after opening a container.

    ``slot_table_authentic`` is None for a v2 container. That is not "fine", it
    is "unknown, and unknowable" — v2 has no MAC, and the §1.1 stripping attack
    against it remains possible and undetectable. Three states rather than a
    bool because collapsing None into True would make every v2 container claim
    an assurance the format cannot give.
    """

    plaintext: bytes
    slot_table_authentic: Optional[bool]

    @property
    def slot_table_tampered(self) -> bool:
        return self.slot_table_authentic is False


def decrypt_report(
    container: bytes,
    password: Optional[str] = None,
    *,
    keyfile_bytes: Optional[bytes] = None,
    shares: Optional[list[str]] = None,
    prf_output: Optional[bytes] = None,
) -> DecryptResult:
    """
    Decrypt, and report on the slot table rather than judging it.

    v3 §5.2 is normative and counter-intuitive: on a MAC mismatch the reader
    **MUST still return the plaintext**, and **MUST report** that the table is
    not authentic. Refusing would convert detectable tampering into a lost
    backup, which is the more severe outcome and the one this project declines
    to cause. The payload is independently authenticated and unaffected; what
    changed is the *recovery options*, not the data.

    This is the single exception to §6's generic-error rule, and it does not
    leak: the check runs only after a secret has already unwrapped a slot, so
    reaching it proves the caller holds valid key material. An attacker who
    cannot open the container never sees this result, so there is no oracle.

    The report does not say *which* slot changed, because it cannot — the MAC
    covers the table as a whole and the sealed table is not recoverable from the
    tampered one. "Something changed" is the whole of what is known.
    """
    core, records, payload, master = recover_master_key(
        container, password, keyfile_bytes=keyfile_bytes, shares=shares,
        prf_output=prf_output)
    authentic = verify_slot_table(container, core, records, master)


    tag = core.tag_overhead
    sizes = _chunk_layout(len(payload), tag)
    aes_key, chacha_key = payload_keys(core.cipher_id, master)
    aad = core.pack()

    out = []
    offset = 0
    last = len(sizes) - 1
    for i, size in enumerate(sizes):
        blob = payload[offset:offset + size + tag]
        if len(blob) != size + tag:
            raise _reject()
        offset += len(blob)
        # §5.2, normative: the last chunk consumed must carry final_flag = 1.
        #
        # Enforced by *construction* rather than by inspection — there is no
        # flag to read, only a nonce to get right. Chunk `last` is opened with
        # final_flag = 1, so a truncated container (whose surviving last chunk
        # was sealed with 0) fails authentication. Truncation exactly on a chunk
        # boundary is the case this catches that a length check cannot.
        out.append(_open(core.cipher_id, aes_key, chacha_key,
                         nonce_for(i, i == last), blob, aad))

    if offset != len(payload):
        raise _reject()
    stream = b"".join(out)
    # v4 §4.4: only once every chunk has verified and the final flag has been
    # seen. The prefix and the padding are inside the AEAD, so nothing here is
    # attacker-controlled; the checks are for a writer that got §4 wrong.
    plaintext = unpad_stream(stream) if core.padded else stream
    return DecryptResult(plaintext=plaintext, slot_table_authentic=authentic)


def decrypt(
    container: bytes,
    password: Optional[str] = None,
    *,
    keyfile_bytes: Optional[bytes] = None,
    shares: Optional[list[str]] = None,
    prf_output: Optional[bytes] = None,
    on_slot_table_change: Optional[object] = None,
) -> bytes:
    """
    Decrypt a container, or raise KeymError with a single generic message.

    §5.5's hazard is why this returns bytes rather than yielding them: "a prefix
    of verified chunks is not a verified prefix of the file". Nothing is
    returned until the final chunk has verified *and* carried final_flag, so a
    caller cannot accidentally treat 899 good chunks out of 900 as a result.

    v3 §5.2 requires the slot-table report to reach somebody, and a function
    returning only bytes has nowhere to put it. So the default here is to write
    one line to stderr — a library printing is a small rudeness, and a reader
    that silently swallows "your recovery options changed" is a larger one.
    Pass ``on_slot_table_change`` to route it somewhere else; use
    ``decrypt_report`` to get the flag as a value and print nothing.
    """
    result = decrypt_report(
        container, password, keyfile_bytes=keyfile_bytes, shares=shares,
        prf_output=prf_output)
    if result.slot_table_tampered:
        if on_slot_table_change is not None:
            on_slot_table_change(container)
        else:
            print(f"warning: {SLOT_TABLE_CHANGED}", file=sys.stderr)
    return result.plaintext


# =============================================================================
# §F  SLOT MUTATION

# =============================================================================
#
# The document's §4.3 and §5.3 both turn on one requirement: a slot table must
# be editable by someone holding exactly one slot's secret. It is why the wrap
# nonce is a constant rather than the slot index, and why slot_count is outside
# both AADs. A requirement that shapes two design decisions should be executed
# rather than asserted, so these three functions exist and the selftest uses
# them.
#
# Note what none of them need: any other slot's password, and any access to the
# payload. The payload bytes are copied through untouched.

def add_slot(
    container: bytes,
    unlock_password: Optional[str],
    new_password: str,
    *,
    unlock_keyfile: Optional[bytes] = None,
    unlock_shares: Optional[list[str]] = None,
    unlock_prf_output: Optional[bytes] = None,
    new_keyfile: Optional[bytes] = None,
    kdf_id: int = KDF_ARGON2ID,
    iterations: int = 1_000_000,
    time_cost: int = 3,
    memory_kib: int = 65_536,
    parallelism: int = 4,
    salt: Optional[bytes] = None,
    enforce_write_policy: bool = True,
) -> bytes:
    """Enrol a second secret, holding only the first. §5.3."""
    core, records, payload, master = recover_master_key(
        container, unlock_password, keyfile_bytes=unlock_keyfile,
        shares=unlock_shares, prf_output=unlock_prf_output)
    require_authentic_slot_table(container, core, records, master)
    if len(records) >= SLOT_COUNT_MAX:
        raise UsageError(f"container already has {SLOT_COUNT_MAX} slots")

    record = build_passphrase_slot(
        core, master, new_password,
        kdf_id=kdf_id, keyfile_bytes=new_keyfile, iterations=iterations,
        time_cost=time_cost, memory_kib=memory_kib, parallelism=parallelism,
        salt=salt, enforce_write_policy=enforce_write_policy,
    )
    return assemble(core, records + [record], payload,
                    master if core.authenticated_table else None)


def add_shamir_slot(
    container: bytes,
    unlock_password: Optional[str],
    k: int,
    n: int,
    *,
    unlock_keyfile: Optional[bytes] = None,
    unlock_shares: Optional[list[str]] = None,
    unlock_prf_output: Optional[bytes] = None,
    salt: Optional[bytes] = None,
    share_secret: Optional[bytes] = None,
    coefficients: Optional[bytes] = None,
) -> tuple[bytes, list[str]]:
    """
    §4.6. Enrol a share set on an existing container, holding one other secret.
    Returns (container, share texts).

    This is the composition the envelope was built for: slot 0 stays the
    passphrase the owner uses daily, slot 1 becomes k-of-n shares for whoever
    inherits it, neither knows the other exists, and the payload is not
    re-encrypted however large it is.

    The share texts are returned once and are not recoverable afterwards. The
    share secret is discarded here; the only way back to it is k shares.
    """
    core, records, payload, master = recover_master_key(
        container, unlock_password, keyfile_bytes=unlock_keyfile,
        shares=unlock_shares, prf_output=unlock_prf_output)
    require_authentic_slot_table(container, core, records, master)
    if len(records) >= SLOT_COUNT_MAX:
        raise UsageError(f"container already has {SLOT_COUNT_MAX} slots")

    record, texts = build_shamir_slot(
        core, master, k, n,
        salt=salt, share_secret=share_secret, coefficients=coefficients)
    return (assemble(core, records + [record], payload,
                     master if core.authenticated_table else None), texts)


def add_both_slot(
    container: bytes,
    unlock_password: Optional[str],
    new_password: str,
    k: int,
    n: int,
    *,
    unlock_keyfile: Optional[bytes] = None,
    unlock_shares: Optional[list[str]] = None,
    unlock_prf_output: Optional[bytes] = None,
    new_keyfile: Optional[bytes] = None,
    kdf_id: int = KDF_ARGON2ID,
    iterations: int = 1_000_000,
    time_cost: int = 3,
    memory_kib: int = 65_536,
    parallelism: int = 4,
    salt: Optional[bytes] = None,
    share_secret: Optional[bytes] = None,
    coefficients: Optional[bytes] = None,
) -> tuple[bytes, list[str]]:
    """
    §4.8. Enrol a passphrase-and-shares slot on an existing container, holding
    one other secret. Returns (container, share texts).

    On its own this adds a way in that needs more than the existing ones, which
    is only useful once those are removed (``remove_slot``): the point of 0x03
    is a container nothing weaker opens.
    """
    core, records, payload, master = recover_master_key(
        container, unlock_password, keyfile_bytes=unlock_keyfile,
        shares=unlock_shares, prf_output=unlock_prf_output)
    require_authentic_slot_table(container, core, records, master)
    if len(records) >= SLOT_COUNT_MAX:
        raise UsageError(f"container already has {SLOT_COUNT_MAX} slots")
    record, texts = build_both_slot(
        core, master, new_password, k, n,
        kdf_id=kdf_id, keyfile_bytes=new_keyfile, iterations=iterations,
        time_cost=time_cost, memory_kib=memory_kib, parallelism=parallelism,
        salt=salt, share_secret=share_secret, coefficients=coefficients)
    return (assemble(core, records + [record], payload,
                     master if core.authenticated_table else None), texts)


def _passkey_only(records: list[bytes]) -> bool:
    """
    True when every slot a reader could attempt is a passkey slot.

    Unparseable records are counted as *not* passkey slots, which is the
    conservative direction: a slot this build cannot read may be a passphrase
    slot a newer one can, and refusing to write on the strength of a record we
    do not understand would block a legitimate container.
    """
    attemptable = [_attemptable(r) for r in records]
    return bool(attemptable) and all(
        s is not None and s.slot_type == SLOT_TYPE_PASSKEY_PRF for s in attemptable)


def add_passkey_slot(
    container: bytes,
    unlock_password: Optional[str],
    prf_output: bytes,
    *,
    unlock_keyfile: Optional[bytes] = None,
    unlock_shares: Optional[list[str]] = None,
    unlock_prf_output: Optional[bytes] = None,
    salt: Optional[bytes] = None,
) -> bytes:
    """
    §4.7. Enrol a passkey on an existing container, holding one other secret.

    There is no ``encrypt(..., passkey=...)`` counterpart, and that is the
    never-travels-alone rule expressed as an API rather than as a warning: a
    container is created with a passphrase, and a passkey is added to one that
    already opens some other way. A writer cannot reach the forbidden state by
    following the obvious path, which is the only kind of rule that holds.
    """
    core, records, payload, master = recover_master_key(
        container, unlock_password, keyfile_bytes=unlock_keyfile,
        shares=unlock_shares, prf_output=unlock_prf_output)
    require_authentic_slot_table(container, core, records, master)
    if len(records) >= SLOT_COUNT_MAX:
        raise UsageError(f"container already has {SLOT_COUNT_MAX} slots")

    record = build_passkey_slot(core, master, prf_output, salt=salt)
    out = records + [record]

    # §4.7's one normative rule that is not about bytes. Checked on the result
    # rather than the input, so it cannot be walked around by ordering.
    if _passkey_only(out):
        raise UsageError(
            "refusing to write a container whose only slot is a passkey slot: "
            "a passkey is hardware, and a container only a lost key opens is "
            "lost data (§4.7)"
        )
    return assemble(core, out, payload, master if core.authenticated_table else None)


def remove_slot(
    container: bytes,
    index: int,
    *,
    unlock_password: Optional[str] = None,
    unlock_keyfile: Optional[bytes] = None,
    unlock_shares: Optional[list[str]] = None,
    unlock_prf_output: Optional[bytes] = None,
) -> bytes:
    """
    Drop a slot by position.

    For v2 this needs no secret at all, and that is correct for v2: removing an
    unlock path is not a privileged operation on a file you already hold, and
    the remaining slots are untouched because no wrap depends on its position.

    For v3 it needs one, and that difference *is* the format change. A v3 slot
    table carries a MAC only the master key can recompute, so v3 §5.3 says an
    implementation that holds no slot secret "MUST NOT write a slot table at
    all. There is no partial edit." Authorised revocation and the §1.1 stripping
    attack produce different files — the first carries a valid MAC, the second
    does not — and that distinction only exists if this function declines to
    forge the first when it cannot.

    An attacker is of course not obliged to call this function; they can edit
    the bytes directly, and v3 does not stop them. What v3 does is make the
    result detectable, which is all §5.2 ever claimed.

    This is not revocation against an older copy. The master key and the payload
    are unchanged, so a copy made before the removal still opens with the removed
    secret (v3 §5.3, "What revocation does not do").
    """
    core = parse_core_header(container)
    master: Optional[bytes] = None
    if core.authenticated_table:
        if (unlock_password is None and not unlock_shares
                and unlock_prf_output is None):
            raise UsageError(
                "removing a slot from a v3 container needs a secret that opens "
                "it, to recompute slot_table_mac (v3 §5.3)")
        core, records, payload, master = recover_master_key(
            container, unlock_password, keyfile_bytes=unlock_keyfile,
            shares=unlock_shares, prf_output=unlock_prf_output)
        require_authentic_slot_table(container, core, records, master)
    else:
        if (unlock_password is not None or unlock_shares
                or unlock_prf_output is not None):
            raise UsageError("v2 slot removal takes no unlock secret")
        core, records, payload = parse_container(container)

    if not (0 <= index < len(records)):
        raise UsageError(f"no slot at index {index}")
    if len(records) == 1:
        raise UsageError("refusing to remove the last slot; the container would be unopenable")


    remaining = records[:index] + records[index + 1:]
    # §4.7 again, and this is the path that would otherwise walk around it:
    # removing the passphrase from a {passphrase, passkey} container leaves a
    # container only a piece of hardware opens. The rule is about the resulting
    # file, so every operation that produces one has to ask.
    if _passkey_only(remaining):
        raise UsageError(
            f"refusing to remove slot {index}: it would leave a container whose "
            "only slot is a passkey slot, and a passkey is hardware (§4.7). "
            "Add another unlock path first."
        )
    return assemble(core, remaining, payload, master)


def rewrap_slot(
    container: bytes,
    index: int,
    unlock_password: Optional[str],
    new_password: str,
    *,
    unlock_keyfile: Optional[bytes] = None,
    unlock_shares: Optional[list[str]] = None,
    unlock_prf_output: Optional[bytes] = None,
    new_keyfile: Optional[bytes] = None,
    kdf_id: int = KDF_ARGON2ID,
    iterations: int = 1_000_000,
    time_cost: int = 3,
    memory_kib: int = 65_536,
    parallelism: int = 4,
    salt: Optional[bytes] = None,
    enforce_write_policy: bool = True,
    replace_slot_type: bool = False,
) -> bytes:
    """
    Re-password in place. The payload is not re-encrypted — §4's first
    consequence, and the cheapest thing the envelope buys.

    ``replace_slot_type`` is finding F8. Rewrapping always writes a passphrase
    slot, so aiming it at a Shamir slot silently converts one and every printed
    share for that set becomes scrap. Replacing a share set with a password is a
    legitimate thing to want; arriving at it by asking to re-password is not.

    The master key is unchanged, so the old password still opens any copy made
    before this call (v3 §5.3, "What revocation does not do").
    """
    core, records, payload, master = recover_master_key(
        container, unlock_password, keyfile_bytes=unlock_keyfile,
        shares=unlock_shares, prf_output=unlock_prf_output)
    require_authentic_slot_table(container, core, records, master)
    if not (0 <= index < len(records)):
        raise UsageError(f"no slot at index {index}")

    existing = _attemptable(records[index])
    if (existing is not None and existing.slot_type != SLOT_TYPE_PASSPHRASE
            and not replace_slot_type):
        raise UsageError(
            f"slot {index} is type 0x{existing.slot_type:02x}, not a passphrase "
            f"slot; rewrapping writes a passphrase slot, which would invalidate "
            f"every secret already issued for this one. Pass "
            f"replace_slot_type=True if that is the intent."
        )

    record = build_passphrase_slot(
        core, master, new_password,
        kdf_id=kdf_id, keyfile_bytes=new_keyfile, iterations=iterations,
        time_cost=time_cost, memory_kib=memory_kib, parallelism=parallelism,
        salt=salt, enforce_write_policy=enforce_write_policy,
    )
    return assemble(core, records[:index] + [record] + records[index + 1:], payload,
                    master if core.authenticated_table else None)


# =============================================================================
# §G  ARMOR AND FORMAT DETECTION
# =============================================================================

def armor(container: bytes, columns: int = ARMOR_COLUMNS) -> str:
    """
    §7 ``keym2:<base64url-unpadded>``, wrapped at ``columns``.

    Line breaks are not part of the encoding — ``dearmor`` strips whitespace,
    and so does every other reader — so this is presentation only. Matching the
    TypeScript matters anyway: two implementations of one format that emit
    different text for the same container is the drift this project spends its
    conformance suite preventing.

    ``columns=0`` emits one line, for channels where every byte costs.
    """
    body = base64.urlsafe_b64encode(container).decode().rstrip("=")
    if columns > 0:
        body = "\n".join(body[i:i + columns] for i in range(0, len(body), columns))
    return ARMOR_PREFIX.decode() + body


def dearmor(text: str) -> bytes:
    """
    §7, case-sensitive per finding A2.

    Accepting ``KEYM2:`` would put back the exact collision the section removes:
    a reader sniffing four bytes would see the binary magic again.
    """
    raw = _strip_ignorable(text).encode("utf-8", errors="strict")
    if not raw.startswith(ARMOR_PREFIX):
        raise _reject()

    # Whitespace inside the body is removed before anything else, because the
    # padding below is computed from the body's length. A backup that arrived
    # line-wrapped — which is how most of them arrive, having been stored in a
    # notes app or printed — would otherwise have its newlines counted as
    # base64 characters, and the padding would come out wrong.
    #
    # docs/RECOVERY.md tells people line breaks are fine. This is the line that
    # makes that true, and the TypeScript's dearmorKeym2 has always done it;
    # the two had quietly diverged here.
    body = _drop_ignorable(raw[len(ARMOR_PREFIX):].decode("utf-8")).encode("utf-8")
    try:
        # `validate=True`, because the default silently *discards* every
        # character outside the alphabet before decoding. `keym2:AAAA!!!!BBBB`
        # came back as six bytes here and threw `Invalid character` in the
        # browser — the oracle was laxer than the implementation it exists to
        # check, which is the one direction a reference must never diverge in.
        #
        # `altchars` rather than `urlsafe_b64decode` so the accepted set is
        # exactly the TypeScript's. `fromBase64Url` maps `-_` onto `+/` and
        # hands the result to `atob`, so both alphabets decode there; altchars
        # translates first and validates after, which admits the same union and
        # rejects the same rest. Verified byte-for-byte against the browser on
        # `AAAA++++BBBB`, `abc-_123` and `AAAA//AA` (accepted, identical bytes)
        # and on `AAAA!!!!BBBB` and `AA*A` (both rejected).
        return base64.b64decode(body + b"=" * (-len(body) % 4),
                                altchars=b"-_", validate=True)
    except Exception:
        raise _reject() from None


PART_PREFIX = "KMPART1:"

# KMPART1:<index>/<total>:<body>. Anchored, and the counts are bounded to four
# digits: a part claiming 90000 siblings is not a backup anyone printed, and the
# reassembler below iterates over `total`.
_PART_RE = re.compile(r"^KMPART1:([0-9]{1,4})/([0-9]{1,4}):([A-Za-z0-9_-]+)$")


def encode_parts(container: bytes, capacity: int) -> list[str]:
    """
    §7.1. Split a container across paper parts of at most ``capacity`` raw bytes.

    ``capacity`` is in *container* bytes, not encoded characters, because the
    caller's real constraint is a QR symbol's byte capacity and base64 inflates
    by 4/3. The prefix has to fit inside the symbol too — ``paper_capacity``
    does that arithmetic.

    A single-part backup is still ``1/1`` rather than plain armor: §7.1 on why
    special-casing it buys an untested branch and a drawer search.
    """
    if capacity < 1:
        raise ValueError("capacity must be at least one byte")
    if not container:
        raise ValueError("refusing to write paper parts for an empty container")

    slices = [container[i:i + capacity] for i in range(0, len(container), capacity)]
    total = len(slices)
    if total > 9999:
        raise ValueError(f"{total} parts is not a paper backup anyone will reassemble")
    return [
        f"{PART_PREFIX}{i}/{total}:" + base64.urlsafe_b64encode(s).decode().rstrip("=")
        for i, s in enumerate(slices, start=1)
    ]


def decode_parts(parts: Iterable[str]) -> bytes:
    """
    §7.1. Reassemble paper parts into the container, byte for byte.

    Every failure here is a *reassembly* failure and says so. The alternative —
    concatenating whatever arrived and letting the AEAD reject it — is
    indistinguishable to the user from a wrong password, and that is the report
    they will act on, by retyping a password they already know is right.

    No checksum, per §7.1: the AEAD covers the container, and a second integrity
    mechanism would only create a case where the two disagree.
    """
    seen: dict[int, bytes] = {}
    totals: set[int] = set()

    for raw in parts:
        text = _drop_ignorable(raw)
        if not text:
            continue
        m = _PART_RE.match(text)
        if not m:
            raise ValueError(
                f"not a paper part: {text[:24]!r}. Parts look like "
                f"{PART_PREFIX}1/4:… — check the whole symbol scanned."
            )
        index, total = int(m.group(1)), int(m.group(2))
        if total < 1:
            raise ValueError("a part claims to be one of zero parts")
        if not 1 <= index <= total:
            raise ValueError(f"part {index} of {total} is out of range")
        if index in seen:
            raise ValueError(f"part {index} was supplied twice")
        totals.add(total)
        body = m.group(3).encode()
        seen[index] = base64.urlsafe_b64decode(body + b"=" * (-len(body) % 4))

    if not seen:
        raise ValueError("no parts supplied")
    if len(totals) != 1:
        raise ValueError(
            f"parts disagree about how many there are ({sorted(totals)}) — "
            "they are from different backups"
        )

    total = totals.pop()
    missing = [i for i in range(1, total + 1) if i not in seen]
    if missing:
        raise ValueError(
            f"missing part(s) {', '.join(map(str, missing))} of {total}. "
            "Every part is needed — this is not a k-of-n share set."
        )
    return b"".join(seen[i] for i in range(1, total + 1))


# ---------------------------------------------------------------------------
# Paper parts, version 2 (§7.3, KMPART2)
# ---------------------------------------------------------------------------
#
# The AEAD stays the only authority on integrity. KMPART2 adds a container
# fingerprint, a total length and a per-part checksum so a mis-scan, a mixed set
# or a truncated tail is diagnosed by name before the KDF, instead of surfacing
# as a generic "decryption failed" a person reads as a wrong password.

PART2_PREFIX = "KMPART2:"
CTX_PART_CHECKSUM = b"keymaker.v2.part-checksum"

# KMPART2:<index>/<total>:<cid>:<length>:<slice>:<part_checksum>. Every field
# after the counts is base64url or decimal, none of which contains a colon, so
# the fixed field split is unambiguous. cid is 22 chars (16 bytes), the checksum
# 6 (4 bytes); both lengths are pinned so a truncated field cannot masquerade as
# a short slice.
_PART2_RE = re.compile(
    r"^KMPART2:([0-9]{1,4})/([0-9]{1,4}):([A-Za-z0-9_-]{22}):([0-9]{1,10}):"
    r"([A-Za-z0-9_-]+):([A-Za-z0-9_-]{6})$"
)


_B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def _b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _b64url_bytes(text: str) -> bytes:
    return base64.urlsafe_b64decode(text.encode() + b"=" * (-len(text) % 4))


def _container_fingerprint(container: bytes) -> bytes:
    """§7.3. The 128-bit fingerprint that is both the id and the whole digest."""
    return hashlib.sha256(container).digest()[:16]


def _part_checksum(chunk: bytes) -> bytes:
    """§7.3. Four bytes localising a corrupt part. A diagnosis, not a guarantee."""
    return hashlib.sha256(CTX_PART_CHECKSUM + chunk).digest()[:4]


def encode_parts_v2(container: bytes, capacity: int) -> list[str]:
    """
    §7.3. Split a container across KMPART2 paper parts of at most ``capacity``
    raw bytes each. Every part carries the container fingerprint and total
    length, so a lone part names its backup and a truncated set is caught early.
    """
    if capacity < 1:
        raise ValueError("capacity must be at least one byte")
    if not container:
        raise ValueError("refusing to write paper parts for an empty container")
    cid = _b64url_nopad(_container_fingerprint(container))
    length = len(container)
    slices = [container[i:i + capacity] for i in range(0, len(container), capacity)]
    total = len(slices)
    if total > 9999:
        raise ValueError(f"{total} parts is not a paper backup anyone will reassemble")
    return [
        f"{PART2_PREFIX}{i}/{total}:{cid}:{length}:"
        f"{_b64url_nopad(s)}:{_b64url_nopad(_part_checksum(s))}"
        for i, s in enumerate(slices, start=1)
    ]


def decode_parts_v2(parts: Iterable[str]) -> bytes:
    """
    §7.3. Reassemble KMPART2 parts, naming what is wrong before the container
    reader sees anything. The order of the checks is the order a person can act
    on: a wrong-shaped line, then a mixed set, then a corrupt part, then a
    missing or truncated one, then the fingerprint over the whole.
    """
    seen: dict[int, bytes] = {}
    totals: set[int] = set()
    cids: set[str] = set()
    lengths: set[int] = set()
    corrupt: list[int] = []

    for raw in parts:
        text = _drop_ignorable(raw)
        if not text:
            continue
        m = _PART2_RE.match(text)
        if not m:
            raise ValueError(
                f"not a v2 paper part: {text[:24]!r}. Parts look like "
                f"{PART2_PREFIX}1/4:... check the whole symbol scanned."
            )
        index, total = int(m.group(1)), int(m.group(2))
        chunk = _b64url_bytes(m.group(5))
        if total < 1:
            raise ValueError("a part claims to be one of zero parts")
        if not 1 <= index <= total:
            raise ValueError(f"part {index} of {total} is out of range")
        if index in seen:
            raise ValueError(f"part {index} was supplied twice")
        # §7.3: compared as text, so a checksum has one spelling. Decoding it
        # first accepted any of sixteen, the four spare bits of the sixth
        # character, where the TypeScript accepted one.
        if not hmac.compare_digest(m.group(6), _b64url_nopad(_part_checksum(chunk))):
            corrupt.append(index)
        totals.add(total)
        cids.add(m.group(3))
        lengths.add(int(m.group(4)))
        seen[index] = chunk

    if not seen:
        raise ValueError("no parts supplied")
    if len(cids) != 1 or len(totals) != 1 or len(lengths) != 1:
        raise ValueError(
            "these parts disagree about the backup they belong to. "
            "They are from different backups."
        )
    if corrupt:
        raise ValueError(
            f"part(s) {', '.join(map(str, sorted(corrupt)))} look corrupted: "
            "the part checksum does not match. Re-scan or re-key them."
        )

    total = totals.pop()
    missing = [i for i in range(1, total + 1) if i not in seen]
    if missing:
        raise ValueError(
            f"missing part(s) {', '.join(map(str, missing))} of {total}. "
            "Every part is needed. This is not a k-of-n share set."
        )

    container = b"".join(seen[i] for i in range(1, total + 1))
    length = lengths.pop()
    if len(container) != length:
        raise ValueError(
            f"the reassembled backup is {len(container)} bytes but should be "
            f"{length}. A part is truncated."
        )
    if _b64url_nopad(_container_fingerprint(container)) != cids.pop():
        raise ValueError("the reassembled backup does not match its fingerprint.")
    return container


def decode_parts_any(parts: Iterable[str]) -> bytes:
    """Dispatch on the version digit: §7.1 ``KMPART1`` or its v2 ``KMPART2``."""
    items = [t for t in (_drop_ignorable(p) for p in parts) if t]
    if any(t.startswith(PART2_PREFIX) for t in items):
        return decode_parts_v2(items)
    return decode_parts(items)


# §7.3 "Symbol size". What a writer fills, not what a reader accepts: a version-25
# symbol at level M holds 997 bytes, printed at 0.38 mm a module where a full
# version-40 symbol (2,331 bytes) is 0.254 mm.
PAPER_QR_VERSION = 25
PAPER_QR_MAX_BYTES = 997


def paper_capacity_v2(qr_byte_capacity: int, total_hint: int = 9999) -> int:
    """
    §7.3. Raw container bytes that fit one KMPART2 symbol of
    ``qr_byte_capacity`` bytes, reserving the widest overhead a run can emit:
    the prefix, four-digit counts, the 22-character fingerprint, a ten-digit
    length, the 6-character checksum and the five separators.
    """
    overhead = (len(PART2_PREFIX) + 2 * len(str(total_hint)) + 22 + 10 + 6 + 5)
    usable = qr_byte_capacity - overhead
    if usable < 4:
        raise ValueError("symbol too small to hold a v2 part")
    return (usable // 4) * 3


def paper_capacity(qr_byte_capacity: int, total_hint: int = 9999) -> int:
    """
    Raw container bytes that fit in one symbol of ``qr_byte_capacity`` bytes.

    Subtracts the widest prefix this run can produce, then reverses base64's 4/3
    inflation. ``total_hint`` keeps a small backup from being charged for the
    four-digit counts it will never print.
    """
    prefix = len(PART_PREFIX) + 2 * len(str(total_hint)) + 2  # index "/" total ":"
    usable = qr_byte_capacity - prefix
    if usable < 4:
        raise ValueError("symbol too small to hold a part")
    return (usable // 4) * 3


def embed_selfextract(container: bytes, columns: int = ARMOR_COLUMNS) -> str:
    """
    §7.2. The sentinel block a self-extracting page carries.

    This is the whole of what the *format* says about that artefact. The page
    around it — the decryptor, the prose, the password box — belongs to whoever
    builds it, and pinning it here would make the specification a description of
    one implementation's HTML.

    The policy check is not optional and not the caller's to skip: a page built
    around a ChaCha or Argon2id container is a file whose own decryptor cannot
    open it, and the person who finds that out is an heir with no other copy.
    """
    check_selfextract_policy(container)
    return f"{SELFEXTRACT_BEGIN}\n{armor(container, columns)}\n{SELFEXTRACT_END}"


def extract_selfextract(data: bytes | str) -> bytes:
    """
    §7.2. Recover the container from a self-extracting page.

    Decoded with ``errors="replace"`` deliberately. Both the sentinels and the
    armor are ASCII, so a stray byte anywhere else in a decade-old page — a
    mojibake filename in a comment, a smart quote saved by some editor — must
    not be what stops a backup opening.

    Zero pairs or more than one is a rejection rather than a guess. Two pairs
    means either two backups in one page or a page quoting another, and picking
    one of them is how a reader hands someone the wrong container with a
    perfectly ordinary "decryption failed" to explain it.
    """
    text = data.decode("utf-8", errors="replace") if isinstance(data, bytes) else data

    if text.count(SELFEXTRACT_BEGIN) != 1:
        raise ValueError(
            f"expected exactly one {SELFEXTRACT_BEGIN} marker, found "
            f"{text.count(SELFEXTRACT_BEGIN)}"
        )
    start = text.index(SELFEXTRACT_BEGIN) + len(SELFEXTRACT_BEGIN)
    end = text.find(SELFEXTRACT_END, start)
    if end == -1:
        raise ValueError(f"{SELFEXTRACT_BEGIN} is not closed by {SELFEXTRACT_END}")

    # Only the ends, and only so the prefix check below sees the prefix — the
    # sentinels sit on their own lines. Whitespace *inside* the armor is
    # dearmor's business, and stripping it twice was a redundancy that made a
    # negative control here impossible to write: removing this loop changed
    # nothing observable, because dearmor did the same work again.
    body = body_raw.strip(ASCII_WHITESPACE) if (body_raw := text[start:end]) else ""

    # Structural failures are ValueError and crypto failures are KeymError, and
    # the split is load-bearing rather than tidy. dearmor would reject the line
    # below on its own — with "decryption failed", which a user reads as a wrong
    # password and acts on by retyping one they already know is right. The real
    # problem is that the page does not contain what it claims to. §7.1 made the
    # same argument for a short set of paper parts.
    if not body.startswith(ARMOR_PREFIX.decode()):
        raise ValueError("the marked region is not keym2: armor")
    return dearmor(body)


# -----------------------------------------------------------------------------
# The KAUD1 audio carrier, docs/FORMAT-AUDIO-STEGO.md
# -----------------------------------------------------------------------------
#
# A transport for a container, like a paper part (§7.1) or a page (§7.2), and
# here for the reason `join` and `extract` are: a backup only the app can
# unpack is not a backup. The app's Audio tab writes these, and until this
# reader existed the kit had nothing that opened one. `keym2.py decrypt` on a
# carrier said "decryption failed", which an heir reads as a wrong password.
#
# Written from the document's "Reading a carrier without the app" alone. The
# writer below exists for the self-test and the conformance suite, which
# compare its bytes with the app's; the CLI does not expose it.

KAUD_MAGIC = b"KAUD"
KAUD_VERSION = 0x01
KAUD_LSB_DEPTH = 0x01
KAUD_HEADER_BYTES = 10
_WAVE_FORMAT_PCM = 0x0001
_WAVE_FORMAT_IEEE_FLOAT = 0x0003
_WAVE_FORMAT_EXTENSIBLE = 0xFFFE
# The 14 bytes after the format code in a KSDATAFORMAT_SUBTYPE_* GUID.
_KSDATAFORMAT_SUFFIX = bytes.fromhex("000000001000800000aa00389b71")


class CarrierError(ValueError):
    """
    A carrier problem, never a crypto one.

    A ValueError, like every other structural failure in this file, so that
    nothing upstream can mistake it for a KeymError and print the one fixed
    message §6 reserves for secrets. A carrier with no KAUD header is the
    normal case of an ordinary music file, and "decryption failed" is the one
    answer it must never get.
    """


def looks_like_wav(data: bytes) -> bool:
    """"Recognise the file": RIFF at byte 0 and WAVE at byte 8, by bytes alone."""
    return len(data) >= 12 and data[0:4] == b"RIFF" and data[8:12] == b"WAVE"


def compressed_audio_name(data: bytes) -> Optional[str]:
    """
    "Audio that is not a WAV": what a converted copy of a carrier is, by its
    leading bytes, or None.

    The likeliest damaged copy of a carrier is one a messenger re-encoded or
    someone saved as MP3. Treated as a container, it got a password prompt and
    then "decryption failed", which an heir reads as a wrong password for a file
    that never held a backup this reader could find.
    """
    if data[:3] == b"ID3" or (len(data) >= 2 and data[0] == 0xFF
                              and data[1] in (0xE2, 0xE3, 0xF2, 0xF3, 0xFA, 0xFB)):
        return "MP3"
    if len(data) >= 2 and data[0] == 0xFF and data[1] in (0xF1, 0xF9):
        return "AAC"
    if data[:4] == b"OggS":
        return "Ogg"
    if data[:4] == b"fLaC":
        return "FLAC"
    if data[4:8] == b"ftyp":
        return "MP4 or M4A"
    if data[:4] == b"FORM" and data[8:12] in (b"AIFF", b"AIFC"):
        return "AIFF"
    if data[:4] in (b"RF64", b"RIFX") and data[8:12] == b"WAVE":
        return data[:4].decode("ascii") + " WAV"
    if data[:4] == b"\x1aE\xdf\xa3":
        return "WebM or Matroska"
    if data[:5] == b"#!AMR":
        return "AMR"
    return None


def _converted_copy(name: str) -> str:
    return (f"this is {name} audio, not the WAV the Audio tab writes. A lossy copy "
            "(MP3, AAC, Ogg, Opus, WebM, AMR) has lost the hidden data for good. A "
            "lossless one (FLAC, AIFF, Apple Lossless) still holds it once converted "
            "back to 16-bit WAV at its own sample rate, without resampling. The "
            "original keymaker-audio.wav is the file to look for")


def _round_half_up(x: float) -> int:
    """
    The document's R(x): the nearest integer, a half going to the larger one.

    JavaScript's Math.round, which the app uses. Python's round() goes to the
    even neighbour instead, and for a 24-bit sample that ends in exactly half
    a 16-bit step that is the opposite answer and a flipped payload bit.
    floor(x + 0.5) looks equivalent and is not: for the largest double below
    one half the addition rounds up to 1. The int16 clamp comes first so an
    infinite x never reaches math.floor, and the document shows the order
    makes no difference to the result.
    """
    if not math.isfinite(x):
        return 32767 if x > 0 else -32768
    x = min(max(x, -32768.0), 32767.0)
    r = math.floor(x)
    return r + 1 if x - r >= 0.5 else r


@dataclass(frozen=True)
class _WavLayout:
    """What "Read the samples" learns from the chunks, before any sample is read."""

    encoding: int
    bits: int
    channels: int
    sample_rate: int
    data_offset: int
    data_length: int

    @property
    def sample_count(self) -> int:
        return self.data_length // (self.bits // 8)


def _wav_layout(data: bytes) -> _WavLayout:
    """
    "Read the samples", the chunk walk. Every refusal is a CarrierError that
    says what is wrong with the file; none of them is a crypto failure.
    """
    if len(data) < 44 or not looks_like_wav(data):
        name = compressed_audio_name(data)
        raise CarrierError(_converted_copy(name) if name else "this is not a WAV file")
    encoding = channels = rate = bits = 0
    data_offset, data_length = -1, 0
    p = 12
    while p + 8 <= len(data):
        chunk_id = data[p:p + 4]
        size = struct.unpack_from("<I", data, p + 4)[0]
        body = p + 8
        if chunk_id == b"fmt ":
            if size < 16 or body + 16 > len(data):
                raise CarrierError("the WAV's format chunk is malformed or truncated")
            encoding, channels, rate = struct.unpack_from("<HHI", data, body)
            bits = struct.unpack_from("<H", data, body + 14)[0]
            if encoding == _WAVE_FORMAT_EXTENSIBLE:
                if size < 40 or body + 40 > len(data):
                    raise CarrierError("the WAV's format chunk is malformed or truncated")
                encoding = (struct.unpack_from("<H", data, body + 24)[0]
                            if data[body + 26:body + 40] == _KSDATAFORMAT_SUFFIX else 0)
        elif chunk_id == b"data":
            data_offset = body
            data_length = min(size, len(data) - body)
        # Chunks are word-aligned: an odd size is followed by one pad byte.
        p = body + size + (size & 1)

    if data_offset < 0:
        raise CarrierError("the WAV has no audio data")
    integer = encoding == _WAVE_FORMAT_PCM and bits in (8, 16, 24, 32)
    floating = encoding == _WAVE_FORMAT_IEEE_FLOAT and bits in (32, 64)
    if not (integer or floating):
        raise CarrierError(
            "the WAV's encoding cannot be read; a carrier is PCM (8, 16, 24 or "
            "32-bit) or float WAV, and a compressed or re-encoded copy has lost "
            "the hidden data")
    if channels < 1:
        raise CarrierError("the WAV declares no channels")
    return _WavLayout(encoding, bits, channels, rate, data_offset, data_length)


def _wav_samples16(data: bytes, layout: _WavLayout, start: int, count: int) -> list[int]:
    """Samples ``start`` to ``start + count`` as signed 16-bit values, by the document's table."""
    width = layout.bits // 8
    off = layout.data_offset + start * width
    if layout.encoding == _WAVE_FORMAT_PCM and width == 2:
        return list(struct.unpack_from(f"<{count}h", data, off))
    out = []
    for i in range(count):
        at = off + i * width
        if layout.encoding == _WAVE_FORMAT_IEEE_FLOAT:
            f = struct.unpack_from("<f" if width == 4 else "<d", data, at)[0]
            v = _round_half_up(f * 32768) if math.isfinite(f) else 0
        elif width == 1:
            v = (data[at] - 128) * 256  # 8-bit WAV is unsigned
        elif width == 3:
            u = data[at] | (data[at + 1] << 8) | (data[at + 2] << 16)
            v = _round_half_up((u - 0x1000000 if u & 0x800000 else u) / 256)
        else:
            v = _round_half_up(struct.unpack_from("<i", data, at)[0] / 65536)
        out.append(max(-32768, min(32767, v)))
    return out


def _lsb_bytes(samples: list[int]) -> bytes:
    """Each sample's low bit, most-significant first within each byte."""
    out = bytearray(len(samples) // 8)
    for i in range(len(out)):
        byte = 0
        for s in samples[8 * i:8 * i + 8]:
            byte = (byte << 1) | (s & 1)
        out[i] = byte
    return bytes(out)


# For 16-bit PCM the payload bit of a sample is bit 0 of its low byte, the first
# of its two little-endian bytes, so a byte slice with step 2 holds every bit and
# this table turns each into an ASCII digit for int(..., 2). No int object per
# sample: a carrier of n samples costs about n bytes to read, not 24n.
_LSB_ASCII = bytes(0x30 + (b & 1) for b in range(256))
# Payload bytes per block, so the working set stays bounded on any carrier: a
# block reads 16 bytes of 16-bit samples per payload byte and holds two 8-byte
# copies of them, about 128 KiB at this size whatever the carrier's length.
_CARRIER_BLOCK = 1 << 13


def _carrier_bytes(data: bytes, layout: _WavLayout, first: int, nbytes: int) -> bytes:
    """``nbytes`` bytes from the low bits of the samples from ``first`` on."""
    out = bytearray()
    pcm16 = layout.encoding == _WAVE_FORMAT_PCM and layout.bits == 16
    for done in range(0, nbytes, _CARRIER_BLOCK):
        n = min(_CARRIER_BLOCK, nbytes - done)
        start = first + 8 * done
        if pcm16:
            at = layout.data_offset + 2 * start
            low = data[at:at + 16 * n:2]
            out += int(low.translate(_LSB_ASCII), 2).to_bytes(n, "big")
        else:
            out += _lsb_bytes(_wav_samples16(data, layout, start, 8 * n))
    return bytes(out)


def extract_audio(data: bytes) -> bytes:
    """
    The container a KAUD1 carrier holds: "Read the header and the payload".

    Only the samples the payload occupies are read, a block at a time, so a
    three-minute carrier holding a few hundred bytes costs a few thousand
    samples and a large one costs about its own size. The length is checked
    against the samples before anything is allocated for the payload, because
    payloadLen is a uint32 whoever made the file chose.
    """
    layout = _wav_layout(data)
    total = layout.sample_count
    header_bits = KAUD_HEADER_BYTES * 8
    if total < header_bits:
        raise CarrierError(
            "the hidden data runs past the end of this audio; the file is "
            "truncated or is not a Keymaker carrier")
    header = _carrier_bytes(data, layout, 0, KAUD_HEADER_BYTES)
    if header[:4] != KAUD_MAGIC:
        raise CarrierError(
            "no hidden Keymaker data was found in this audio. A lossy copy "
            "(MP3, AAC, Ogg) loses it; use the original WAV")
    if header[4] != KAUD_VERSION:
        raise CarrierError(f"this carrier is KAUD version {header[4]}, which this "
                           "reader cannot read")
    if header[5] != KAUD_LSB_DEPTH:
        raise CarrierError(f"this carrier uses {header[5]} bits per sample, which "
                           "this reader cannot read")
    length = struct.unpack_from(">I", header, 6)[0]
    if length == 0:
        raise CarrierError("the carrier's header claims an empty payload")
    if header_bits + 8 * length > total:
        raise CarrierError(
            "the hidden data runs past the end of this audio; the file is "
            "truncated or is not a Keymaker carrier")
    return _carrier_bytes(data, layout, header_bits, length)


def embed_audio(samples: list[int], container: bytes) -> list[int]:
    """
    The writer, for the self-test and the conformance suite only: the samples
    with the KAUD1 header and ``container`` in their low bits. The input list
    is not modified.
    """
    if not container:
        raise ValueError("refusing to hide an empty container")
    capacity = max(0, len(samples) // 8 - KAUD_HEADER_BYTES)
    if len(container) > capacity:
        raise ValueError(f"the container needs {len(container)} bytes and the "
                         f"carrier holds {capacity}")
    stream = (KAUD_MAGIC + bytes((KAUD_VERSION, KAUD_LSB_DEPTH))
              + struct.pack(">I", len(container)) + container)
    out = list(samples)
    i = 0
    for byte in stream:
        for shift in range(7, -1, -1):
            out[i] = (out[i] & ~1) | ((byte >> shift) & 1)
            i += 1
    return out


def pcm16_wav(samples: list[int], sample_rate: int, channels: int) -> bytes:
    """Interleaved 16-bit samples as a canonical 44-byte-header PCM WAV."""
    body = struct.pack(f"<{len(samples)}h", *samples)
    return (b"RIFF" + struct.pack("<I", 36 + len(body)) + b"WAVE"
            + b"fmt " + struct.pack("<IHHIIHH", 16, _WAVE_FORMAT_PCM, channels,
                                    sample_rate, sample_rate * channels * 2,
                                    channels * 2, 16)
            + b"data" + struct.pack("<I", len(body)) + body)


def looks_like_selfextract(data: bytes | str) -> bool:
    """§7.2's wrong-box paste, answered without committing to the page being valid."""
    text = data.decode("utf-8", errors="replace") if isinstance(data, bytes) else data
    return SELFEXTRACT_BEGIN in text


def detect(data: bytes) -> str:
    """
    §7 / §10's last checklist item: distinguish the encodings by inspecting
    bytes alone, with no dependence on the order the checks are written in.

    §7 as amended by §4.6 and §7.1: the cases are disjoint on the first *two*
    bytes — ``ke`` for v2 armor, ``KE`` for the binary magic and the legacy
    ``KEYM1:`` armor (separated from each other at byte 4), ``KM`` for an
    auxiliary artefact, ``IB`` for legacy IBTZ. ``KM`` is a family: byte 2
    separates a share (``KMS``) from a paper part (``KMP``). So this returns the same answer under any permutation of the
    branches, which is the property §7 was written to buy.

    It was one byte until the share prefix arrived. ``KMSHARE1:`` deliberately
    does not begin ``KEYM``, because that is v1's bug — ``KEYM1:`` shares all
    four magic bytes with the binary magic, so a text backup pasted into the app
    reported ``unsupported version 49``.

    A share is included here even though it is not a container, because the
    wrong-box paste is the whole reason this function exists and "this is a
    share, not a container" is the only useful thing to say about it.

    §7.2's self-extracting page is the exception to "prefix", and the comment at
    that branch explains why the exception costs nothing.

    FORMAT-AUDIO-STEGO.md adds a carrier WAV and audio that is not a WAV. Both
    are binary and recognised by leading bytes, and both are tested before the
    §7.2 substring search; the comment at those branches explains why.

    The text encodings are sniffed after leading IGNORABLE characters (§7,
    "Characters a reader ignores": whitespace and a byte order mark). A backup
    saved with a blank first line, a stray space or a BOM was "unknown" here,
    so `decrypt` handed the text to the binary parser and printed "decryption
    failed": a wrong-password message for a file the app opens. No IGNORABLE
    character starts any of the prefixes, so this keeps the cases disjoint. The
    binary checks still read the raw bytes: nothing is ignorable in a binary
    format.
    """
    text = _lstrip_ignorable_bytes(data)
    if text.startswith(ARMOR_PREFIX):
        return "keym2-armor"
    if text.startswith(b"KEYM1:"):
        return "keym1-armor"
    # Both share versions route the same: the label is what the reader does with
    # it, and §4.6's KMSHARE1 and §4.6-v2's KMSHARE2 are the same box.
    if text.startswith(SHARE_PREFIX.encode()) or text.startswith(SHARE2_PREFIX.encode()):
        return "keym2-share"
    # §7.1. A part is the likeliest wrong-box paste of them all: reassembling a
    # paper backup means scanning symbols one at a time, and the first one has
    # to go somewhere. Naming it is the only useful thing to say. KMPART2 (§7.3)
    # is the same box.
    if text.startswith(PART_PREFIX.encode()) or text.startswith(PART2_PREFIX.encode()):
        return "keym2-part"
    if data.startswith(MAGIC):
        return f"keym-binary-v{data[4]}" if len(data) > 4 else "keym-binary"
    if data.startswith(b"IBTZ"):
        return "ibtz"
    # §7.2. The one case detected by a substring rather than a prefix, because
    # the artefact is a whole HTML document and the container sits inside it.
    #
    # Its position in this function is not load-bearing, which is the property
    # §7 bought and this case had to keep: "<" and "!" are outside base64url,
    # outside Crockford base32, and outside all four prefixes above, so no input
    # can match both this and one of them. _selftest checks that rather than
    # trusting the paragraph.
    # FORMAT-AUDIO-STEGO.md, "Recognise the file". Binary, so the raw bytes,
    # and none of these shares its first two bytes with a case above. They do
    # have to come before the page, which is found by a substring search: a WAV
    # can hold the sentinel in a metadata chunk or by chance in its samples, and
    # was then refused as a damaged page. A page is HTML and cannot begin with
    # any of these, so this order costs it nothing. _selftest checks both.
    if looks_like_wav(data):
        return "kaud-wav"
    if compressed_audio_name(data):
        return "audio-not-wav"
    if looks_like_selfextract(data):
        return "keym2-selfextract"
    return "unknown"


# =============================================================================
# §H  CLI AND SELF-TEST
# =============================================================================

def _describe_slot(index: int, record: bytes) -> list[str]:
    slot = _attemptable(record)
    if slot is None:
        # Finding A6: a reader does not validate slots it cannot attempt, so
        # inspect does not pretend to know more about one than a reader would.
        return [f"  slot {index}     type 0x{record[0]:02x}, not usable by this implementation"]
    if slot.slot_type == SLOT_TYPE_PASSKEY_PRF:
        # Nothing identifies the credential, so there is nothing to print about
        # it. That absence is the §4.7 design, not missing support, and saying
        # so here is cheaper than someone concluding inspect is incomplete.
        return [
            f"  slot {index}       type 0x{slot.slot_type:02x} (passkey / WebAuthn PRF)",
            f"    kdf         HKDF-SHA-256",
            f"    salt        {slot.salt.hex()}",
            f"    credential  not stored — §4.7 keeps no identifier, so which "
            f"passkey opens this is not knowable from the file",
        ]
    if slot.slot_type == SLOT_TYPE_PASSPHRASE_AND_SHARES:
        # §4.8. Both halves described: the passphrase's KDF and key file, and
        # the share set's id and set code, so an heir can see from the file
        # alone that the strips and the password are needed together.
        kdf = (
            f"PBKDF2-HMAC-SHA-256, iterations={slot.iterations}"
            if slot.kdf_id == KDF_PBKDF2
            else f"Argon2id, t={slot.time_cost} m={slot.memory_kib}KiB p={slot.parallelism}"
        )
        return [
            f"  slot {index}       type 0x{slot.slot_type:02x} (password and share set, both needed)",
            f"    kdf         {kdf}, then HKDF-SHA-256 with the shares",
            f"    key file    {'required' if slot.keyfile_used else 'not used'}",
            f"    set code    {share_set_code(slot.salt)}",
            f"    salt        {slot.salt.hex()}",
        ]
    if slot.slot_type == SLOT_TYPE_SHAMIR:
        # No threshold and no share count: §4.6 keeps both out of the container,
        # so inspect reports what is actually there rather than inventing it.
        # k comes off a share when one is presented.
        return [
            f"  slot {index}       type 0x{slot.slot_type:02x} (Shamir share set)",
            f"    kdf         HKDF-SHA-256",
            f"    set id      {share_set_id(slot.salt).hex()}",
            # §4.6 "The set code": what every strip of this set starts with,
            # so a strip can be matched to this file by eye.
            f"    set code    {share_set_code(slot.salt)}",
            f"    salt        {slot.salt.hex()}",
        ]
    kdf = (
        f"PBKDF2-HMAC-SHA-256, iterations={slot.iterations}"
        if slot.kdf_id == KDF_PBKDF2
        else f"Argon2id, t={slot.time_cost} m={slot.memory_kib}KiB p={slot.parallelism}"
    )
    return [
        f"  slot {index}       type 0x{slot.slot_type:02x} (passphrase)",
        f"    kdf         {kdf}",
        # "required" / "not used", matching keym.py word for word.
        # docs/RECOVERY.md's troubleshooting tells a stuck user to look for
        # `required`, and that instruction has to hold for whichever of the two
        # scripts they ended up running.
        f"    key file    {'required' if slot.keyfile_used else 'not used'}",
        f"    salt        {slot.salt.hex()}",
    ]


def _inspect(container: bytes) -> str:
    core, records, payload = parse_container(container)
    sizes = _chunk_layout(len(payload), core.tag_overhead)
    cipher = {
        CIPHER_AES: "AES-256-GCM",
        CIPHER_CHACHA: "ChaCha20-Poly1305",
        CIPHER_CHAINED: "chained (AES-256-GCM then ChaCha20-Poly1305)",
    }[core.cipher_id]
    lines = [
        f"KEYM v{core.version}",
        f"  cipher      {cipher}",
    ]
    if core.authenticated_table:
        lines.append(f"  container   {core.container_id.hex()}")
        # Deliberately not "mac ok" / "mac bad": whether the MAC is *correct* is
        # not knowable here. inspect holds no secret, so it cannot derive
        # K_table, and v3 §5.2 puts the answer behind having already unwrapped a
        # slot. Printing the stored bytes says what is on disk and claims
        # nothing about them.
        mac = read_slot_table_mac(container)
        assert mac is not None
        lines.append(f"  table mac   {mac.hex()} (unverified: needs a secret)")
    lines.append(f"  slots       {len(records)}")

    for i, record in enumerate(records):
        lines.extend(_describe_slot(i, record))
    if core.padded:
        # v4 §5: without the secret, the stream length is all that is knowable
        # about the plaintext's, and inspect holds no secret.
        lines.append(f"  chunks      {len(sizes)} ({sum(sizes)} padded bytes; "
                     f"v4 hides the length of what is inside)")
    else:
        lines.append(f"  chunks      {len(sizes)} ({sum(sizes)} plaintext bytes)")
    return "\n".join(lines)


def _selftest() -> int:
    """
    Round-trips, plus the questions in §10's checklist that can be answered by
    execution rather than by reading.

    Cheap parameters throughout: this exercises the *format*, and paying for
    real Argon2id costs would only make it something nobody runs.
    """
    checks: list[tuple[str, bool]] = []

    def check(name: str, ok: bool) -> None:
        checks.append((name, ok))

    def rejects(name: str, fn) -> None:
        try:
            fn()
            check(f"reject {name}", False)
        except KeymError:
            check(f"reject {name}", True)

    def opens(name: str, fn, expected: bytes) -> None:
        """Like check(), but a rejection is a failed check rather than a crash.

        Negative controls need this. A control that breaks slot skipping should
        report *which* checks noticed; without this it aborts the run on the
        first KeymError and leaves the rest of the suite unmeasured, which reads
        as "the control bit" while proving nothing about coverage.
        """
        try:
            check(name, fn() == expected)
        except KeymError:
            check(name, False)

    def reports(name: str, fn, expected: Optional[bool]) -> None:
        """Like check(), for the slot-table verdict.

        A KeymError here is a failed check rather than a crash, for the reason
        opens() gives: v3 §5.2 says a reader must *not* raise on a table that
        does not verify, so a reader that raises has to be measured doing it. If
        it were allowed to abort the run instead, the negative control that
        introduced the bug would print no failures at all and read as though
        nothing noticed.
        """
        try:
            check(name, fn() is expected)
        except KeymError:
            check(name, False)

    def _raises_keym(fn) -> bool:

        try:
            fn()
        except KeymError:
            return True
        return False

    def _raises_usage(fn) -> bool:
        try:
            fn()
        except UsageError:
            return True
        return False

    def _unwraps_but_fails(container: bytes, password: str) -> bool:
        """The v2 transplant: the slot's tag verifies, and the payload then does
        not. Both halves are asserted, because either alone is the wrong claim."""
        core, records, _payload = parse_container(container)
        slot = _attemptable(records[0])
        if slot is None:
            return False
        master = unwrap_master_key_from_slot(
            core, records[0], slot, build_kdf_input(password, None))
        return master is not None and _raises_keym(lambda: decrypt(container, password))

    def _slot_never_unwraps(container: bytes, password: str) -> bool:
        """The v3 transplant: the tag does not verify, so the walk finds nothing."""
        core, records, _payload = parse_container(container)
        slot = _attemptable(records[0])
        if slot is None:
            return False
        master = unwrap_master_key_from_slot(
            core, records[0], slot, build_kdf_input(password, None))
        return master is None and _raises_keym(lambda: decrypt(container, password))

    pw = "correct horse battery staple"
    pw2 = "a second, entirely different secret"

    kf = b"\x01\x02\x03" * 100
    fast = dict(iterations=1000, time_cost=1, memory_kib=8, parallelism=1,
                enforce_write_policy=False)

    # --- round-trips across every combination ---
    for kdf_id, kdf_name in ((KDF_PBKDF2, "pbkdf2"), (KDF_ARGON2ID, "argon2id")):
        for cipher_id, c_name in ((CIPHER_AES, "aes"), (CIPHER_CHACHA, "chacha"),
                                  (CIPHER_CHAINED, "chained")):
            for keyfile in (None, kf):
                msg = b"attack at dawn \xf0\x9f\x94\x91" * 3
                blob = encrypt(msg, pw, kdf_id=kdf_id, cipher_id=cipher_id,
                               keyfile_bytes=keyfile, **fast)
                got = decrypt(blob, pw, keyfile_bytes=keyfile)
                label = f"{kdf_name}+{c_name}{'+keyfile' if keyfile else ''}"
                check(f"round-trip {label}", got == msg)

    # --- boundary sizes, including the one finding A1 is about ---
    for n in (0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 2 * CHUNK_SIZE,
              2 * CHUNK_SIZE + 7):
        msg = bytes((i * 7 + 13) & 0xFF for i in range(n))
        blob = encrypt(msg, pw, kdf_id=KDF_PBKDF2, cipher_id=CIPHER_CHAINED, **fast)
        check(f"round-trip {n} bytes", decrypt(blob, pw) == msg)

    # A1: an exact multiple must be the minimum chunk count, not a full chunk
    # plus an empty one. Asserted on the container length, which is the thing
    # two implementations have to agree on.
    one_slot_aes = SLOT_TABLE_OFFSET + slot_len(CIPHER_AES)
    # Measured against the version this implementation writes, which is what a
    # second implementation has to match. Spelled `slot_table_offset(VERSION)`
    # rather than a constant so that moving the default cannot quietly turn this
    # into an assertion about a layout nothing emits any more.
    one_slot_written = slot_table_offset(VERSION) + slot_len(CIPHER_AES)
    check("A1: exact multiple is one chunk",
          len(encrypt(b"\x00" * CHUNK_SIZE, pw, kdf_id=KDF_PBKDF2,
                      cipher_id=CIPHER_AES, **fast))
          == one_slot_written + CHUNK_SIZE + TAG_LEN)
    check("A1: one chunk over is two chunks",
          len(encrypt(b"\x00" * (CHUNK_SIZE + 1), pw, kdf_id=KDF_PBKDF2,
                      cipher_id=CIPHER_AES, **fast))
          == one_slot_written + CHUNK_SIZE + TAG_LEN + 1 + TAG_LEN)

    # --- §3: the layout constants two implementations must agree on ---
    check("slot is 96 bytes for aes", slot_len(CIPHER_AES) == 96)
    check("slot is 96 bytes for chacha", slot_len(CIPHER_CHACHA) == 96)
    check("slot is 112 bytes for chained", slot_len(CIPHER_CHAINED) == 112)
    check("core header is 8 bytes", len(CoreHeader(CIPHER_AES).pack()) == CORE_HEADER_LEN)
    check("wrap nonce is outside the payload nonce space",
          WRAP_NONCE[-1] not in (0x00, 0x01)
          and WRAP_NONCE != nonce_for(0, False) and WRAP_NONCE != nonce_for(0, True))

    # §4.3's domain separation between the wrap's subkeys and the payload's.
    # This restates a pair of constants rather than exercising a behaviour, and
    # it is here for exactly that reason: reusing the payload's info strings for
    # the wrap is self-consistent, so every round-trip in this file passes with
    # the separation removed. A negative control confirmed it — nothing else in
    # the suite noticed. Cross-implementation byte equality is the other place
    # this is caught, and that lives in crosstest2.py.
    _probe = bytes(range(32))
    check("wrap and payload subkeys are domain-separated",
          wrap_keys(CIPHER_CHAINED, _probe) != payload_keys(CIPHER_CHAINED, _probe))

    # --- checklist: is kdf_input injective? ---
    #
    # Tested at the layer that actually carries the property. Comparing two
    # build_kdf_input() results is not that layer: §4.2 hashes the key file to a
    # fixed 32 bytes, and a fixed-width field cannot slide, so the classic
    # ("ab","c") vs ("a","bc") collision is already closed by the digest alone.
    # A negative control proved it: stubbing lp() to the identity left every
    # check green.
    check("injective: lp() concatenation cannot be re-split",
          lp(b"ab") + lp(b"c") != lp(b"a") + lp(b"bc"))
    check("injective: lp() distinguishes empty from absent",
          lp(b"") + lp(b"x") != lp(b"x") + lp(b""))
    check("injective: password/keyfile split cannot collide",
          build_kdf_input("ab", b"c") != build_kdf_input("a", b"bc"))
    check("injective: no key file differs from empty key file",
          build_kdf_input("x", None) != build_kdf_input("x", b""))
    check("injective: empty password differs from no password bytes",
          build_kdf_input("", b"k") != build_kdf_input("\x00", b"k"))

    # --- checklist: does the final-chunk rule reject every truncation? ---
    #
    # Measured from the payload offset of the version actually written. These
    # cuts once used the v2 offset against a v3 container, so "on a chunk
    # boundary" landed 48 bytes short of one and only proved that a tag check
    # refuses a torn chunk. A reader that accepted either final flag on the
    # chunks after the first passed every case. Each cut is asserted to land on
    # the boundary it names, for v2 and v3 (v4's length prefix sits inside the
    # AEAD and is covered by its own cases).
    msg = b"z" * (2 * CHUNK_SIZE + 500)
    for ver in (VERSION_V2, VERSION_V3):
        blob = encrypt(msg, pw, kdf_id=KDF_PBKDF2, cipher_id=CIPHER_AES, version=ver, **fast)
        start = slot_table_offset(ver) + slot_len(CIPHER_AES)
        check(f"v{ver}: the payload is three chunks after the slot table",
              len(blob) == start + 2 * (CHUNK_SIZE + TAG_LEN) + 500 + TAG_LEN)
        for label, cut in (
            ("truncated mid-chunk", len(blob) - 100),
            ("truncated on a chunk boundary, two whole chunks left", start + 2 * (CHUNK_SIZE + TAG_LEN)),
            ("truncated to one chunk", start + CHUNK_SIZE + TAG_LEN),
            ("payload removed entirely", start),
        ):
            rejects(f"v{ver}: {label}", lambda c=cut, b=blob: decrypt(b[:c], pw))

    # Appending a plausible extra chunk must fail too — the previously-final
    # chunk was sealed with final_flag = 1 and is now opened with 0.
    rejects("appended chunk", lambda: decrypt(blob + b"\x00" * (CHUNK_SIZE + TAG_LEN), pw))

    # --- checklist: can a chunk from container A verify inside container B? ---
    #
    # Both halves matter now. The core headers of two same-cipher containers are
    # byte-identical since the salt moved into the slot table, so the only thing
    # standing between them is that the master keys are independent randoms —
    # which is why the document's §5.3 dropped the "the headers differ" clause.
    a = encrypt(b"A" * 64, pw, kdf_id=KDF_PBKDF2, cipher_id=CIPHER_AES, **fast)
    b = encrypt(b"B" * 64, pw, kdf_id=KDF_PBKDF2, cipher_id=CIPHER_AES, **fast)
    check("two containers share a core header",
          a[:CORE_HEADER_LEN] == b[:CORE_HEADER_LEN])
    # At the offsets of the version written (these once used v2's against
    # these v3 containers, so neither splice was the splice it named).
    _slots = slot_table_offset(VERSION)
    rejects("payload spliced between containers",
            lambda: decrypt(b[:one_slot_written] + a[one_slot_written:], pw))
    rejects("slot table spliced between containers",
            lambda: decrypt(a[:_slots] + b[_slots:one_slot_written]
                            + a[one_slot_written:], pw))

    # --- §4.4: a master key is recovered only when it opens the payload ---
    #
    # v2 has no container_id in the slot AAD, so a slot spliced in from another
    # container whose password is the same unwraps, to the other container's
    # key. Put it ahead of the owner's own slot and a walk that stops at the
    # first unwrap refuses a container that opens, and an enrolment built on
    # that walk wraps new shares around the wrong key: the owner still opens
    # the backup, and every share printed for it opens nothing.
    a2 = encrypt(b"A" * 64, pw, kdf_id=KDF_PBKDF2, cipher_id=CIPHER_AES, version=2, **fast)
    b2 = encrypt(b"B" * 64, pw, kdf_id=KDF_PBKDF2, cipher_id=CIPHER_AES, version=2, **fast)
    core_a2, slots_a2, payload_a2 = parse_container(a2)
    _core_b2, slots_b2, _payload_b2 = parse_container(b2)
    spliced = assemble(core_a2, [slots_b2[0], slots_a2[0]], payload_a2)

    def _opens(fn):
        try:
            return fn()
        except (KeymError, UsageError):
            return None
    check("a v2 container with a foreign slot spliced in ahead still opens with its own",
          _opens(lambda: decrypt(spliced, pw)) == b"A" * 64)
    _enrolled = _opens(lambda: add_shamir_slot(spliced, pw, 2, 3))
    check("enrolling shares on it wraps them around this container's key",
          _enrolled is not None
          and _opens(lambda: decrypt(_enrolled[0], shares=_enrolled[1][:2])) == b"A" * 64)

    # --- §5.3: the split byte-flip sweep ---
    #
    # v1 had one AAD and one sweep. There are two AADs now, so the sweep is
    # split to match: every byte of the core header must be caught by the
    # payload, every byte of every slot prefix by that slot's own wrap. The one
    # byte deliberately covered by neither is slot_count, and it gets its own
    # check below rather than being quietly excluded from this one.
    # Pinned to v2, because everything from here to the v3 section reads the
    # container at v2's offsets (SLOT_TABLE_OFFSET, SLOT_COUNT_OFFSET) and
    # asserts v2's semantics — including that a slot can be removed with no
    # secret at all, which §5.3 deliberately stops being true in v3. Left on the
    # default it would silently become a v3 container tested with v2 arithmetic,
    # which is a suite that still runs and no longer means anything. v3's
    # equivalents live in the v3 section below.
    base = encrypt(b"tamper me", pw, kdf_id=KDF_PBKDF2, cipher_id=CIPHER_AES,
                   version=VERSION_V2, **fast)

    def survives(index: int) -> bool:
        mutated = bytearray(base)
        mutated[index] ^= 0x01
        try:
            decrypt(bytes(mutated), pw)
            return True
        except KeymError:
            return False

    core_survivors = [i for i in range(CORE_HEADER_LEN) if survives(i)]
    check(f"every core header byte is authenticated (survivors: {core_survivors})",
          not core_survivors)

    prefix_survivors = [
        i for i in range(SLOT_TABLE_OFFSET, SLOT_TABLE_OFFSET + SLOT_PREFIX_LEN)
        if survives(i)
    ]
    check(f"every slot prefix byte is authenticated (survivors: {prefix_survivors})",
          not prefix_survivors)

    wrap_survivors = [
        i for i in range(SLOT_TABLE_OFFSET + SLOT_PREFIX_LEN, one_slot_aes)
        if survives(i)
    ]
    check(f"every wrapped-key byte is authenticated (survivors: {wrap_survivors})",
          not wrap_survivors)

    # --- §5.3: slot_count is outside both AADs, and that is bounded to DoS ---
    #
    # The document concedes this byte is unauthenticated. The claim it makes in
    # exchange is specific — no tampered slot_count can ever yield a master key
    # — so that is what gets tested, rather than the weaker "it fails somehow".
    def with_slot_count(value: int) -> bytes:
        m = bytearray(base)
        m[SLOT_COUNT_OFFSET] = value
        return bytes(m)

    for value in (0, 2, 3, 8, 9, 0xFF):
        rejects(f"tampered slot_count = {value}",
                lambda v=value: decrypt(with_slot_count(v), pw))
        try:
            recover_master_key(with_slot_count(value), pw)
            check(f"tampered slot_count = {value} yields no master key", False)
        except KeymError:
            check(f"tampered slot_count = {value} yields no master key", True)

    # --- §4.4: unknown slot types are skipped, not rejected ---
    #
    # The data-loss case. A container carrying a slot type from a later version
    # must still open through the passphrase slot it already had, or enrolling a
    # passkey in Phase 4 bricks every container for every reader shipped before
    # it.
    two_slot = add_slot(base, pw, pw2, **fast)
    opens("second slot opens the same container",
          lambda: decrypt(two_slot, pw2), b"tamper me")
    opens("first slot still opens it",
          lambda: decrypt(two_slot, pw), b"tamper me")

    def retype(container: bytes, index: int, new_type: int) -> bytes:
        """Rewrite one slot's type byte in place, leaving everything else."""
        m = bytearray(container)
        m[SLOT_TABLE_OFFSET + index * slot_len(CIPHER_AES)] = new_type
        return bytes(m)

    # Slot 0 becomes a type nothing implements. Slot 1 is untouched and valid.
    alien_first = retype(two_slot, 0, 0x7F)
    opens("unknown slot type is skipped, later slot still opens",
          lambda: decrypt(alien_first, pw2), b"tamper me")
    # And the reverse order, so the result does not depend on the alien slot
    # happening to come first.
    alien_second = retype(two_slot, 1, 0x7F)
    opens("unknown slot type is skipped, earlier slot still opens",
          lambda: decrypt(alien_second, pw), b"tamper me")
    # Every slot unusable is the only case that is a failure (finding A5).
    rejects("container whose every slot type is unknown",
            lambda: decrypt(retype(alien_first, 1, 0x7F), pw2))

    # §4.4/F6, the case that broke the TypeScript reader: slot 0 declares
    # Argon2id with memory_kib=1 and parallelism=8. Each value is inside §6's
    # independent ranges (ARGON2_MEM_MIN is 1), so parse_slot accepts the slot,
    # and the pair is illegal for Argon2id, so the KDF raises. The try/except in
    # unwrap_master_key_from_slot is the only thing keeping that exception out
    # of the walk. Caught broadly here, because what escapes without it is the
    # argon2 library's own error rather than a KeymError.
    argon_first = add_slot(
        encrypt(b"tamper me", pw, kdf_id=KDF_ARGON2ID, cipher_id=CIPHER_AES,
                version=VERSION_V2, **fast),
        pw, pw2, kdf_id=KDF_PBKDF2, **fast)
    bad_pair = bytearray(argon_first)
    struct.pack_into(">HIB", bad_pair, SLOT_TABLE_OFFSET + 40, 1, 1, 8)
    bad_slot = _attemptable(bytes(bad_pair[SLOT_TABLE_OFFSET:SLOT_TABLE_OFFSET + slot_len(CIPHER_AES)]))
    check("a slot declaring memory_kib=1, parallelism=8 is inside §6's ranges",
          bad_slot is not None and bad_slot.memory_kib == 1 and bad_slot.parallelism == 8)
    try:
        opened = decrypt(bytes(bad_pair), pw2)
    except Exception as e:  # noqa: BLE001 - the point is to report, not crash
        opened = f"{type(e).__name__}: {e}"
    check("an Argon2id slot with memory_kib < 8 × parallelism does not stop the "
          "walk reaching a valid slot", opened == b"tamper me")

    # §6.2: a slot whose Argon2id cannot get its memory is not a wrong password.
    #
    # The allocator cannot be made to fail on demand inside a test, so the one
    # call that allocates is replaced, and replaced the way the real library
    # behaves: it validates its parameters first and only then allocates, so a
    # pair the library refuses (the F6 pair above) still raises *its* error, not
    # the allocation one. A stub that threw for everything would make the F6
    # control below meaningless.
    @contextlib.contextmanager
    def argon2_allocation_fails(exc: BaseException):
        real = globals()["hash_secret_raw"]

        def stub(**kw):
            if kw["memory_cost"] >= 8 * kw["parallelism"]:
                raise exc
            return real(**kw)

        globals()["hash_secret_raw"] = stub
        try:
            yield
        finally:
            globals()["hash_secret_raw"] = real

    def outcome(fn) -> str:
        """Which of the three answers a decrypt gives, by name, so that a
        disagreement is one line rather than a traceback."""
        try:
            fn()
            return "opened"
        except KdfMemoryUnavailable as short:
            return f"memory:{short.memory_kib}"
        except KeymError:
            return "generic"

    one_argon = encrypt(b"tamper me", pw, kdf_id=KDF_ARGON2ID, cipher_id=CIPHER_AES,
                        version=VERSION_V2, **fast)
    two_argon = add_slot(one_argon, pw, pw2, kdf_id=KDF_ARGON2ID,
                         **{**fast, "memory_kib": 16})
    # Three failures that are a lack of what the machine must give the KDF: the
    # allocator saying no, and, at parallelism above 1, the memory having been
    # had and a lane's thread not starting (libargon2's ARGON2_THREAD_FAIL).
    resource_faults = (
        ("MemoryError", MemoryError()),
        ("argon2's 'Memory allocation error'", HashingError("Memory allocation error")),
        ("argon2's 'Threading failure'", HashingError("Threading failure")),
    )
    for fault_name, fault in resource_faults:
        with argon2_allocation_fails(fault):
            check(f"§6.2: {fault_name} on the only slot is reported as a lack of "
                  "memory, naming the memory it declared",
                  outcome(lambda: decrypt(one_argon, pw)) == "memory:8")
            check(f"§6.2: {fault_name} is the same answer for a wrong password "
                  "(no oracle: the secret was never used)",
                  outcome(lambda: decrypt(one_argon, "not it")) == "memory:8")
            check(f"§6.2: {fault_name} on every slot names the largest memory",
                  outcome(lambda: decrypt(two_argon, pw2)) == "memory:16")
            # The failing slot is slot 0; slot 1 is PBKDF2 and has no memory to
            # refuse. §4.4: it disqualifies slot 0 alone.
            check(f"§6.2: {fault_name} on slot 0 does not stop a later slot opening it",
                  outcome(lambda: decrypt(argon_first, pw2)) == "opened")
            check(f"§6.2: ...and the slot that could not be tried is reported when "
                  "nothing else opens the container",
                  outcome(lambda: decrypt(argon_first, pw)) == "memory:8")

    # Not a lack of memory, so not reported as one. The first is the F6 pair;
    # the other two are argon2 failures this reader cannot name as an allocation
    # refusal, which §6.2 says to treat as an ordinary disqualified slot.
    single_bad_pair = bytearray(one_argon)
    struct.pack_into(">HIB", single_bad_pair, SLOT_TABLE_OFFSET + 40, 1, 1, 8)
    with argon2_allocation_fails(HashingError("Memory allocation error")):
        check("§6.2: a slot the library refuses (memory_kib < 8 × parallelism) is "
              "still an ordinary failure, not a lack of memory",
              outcome(lambda: decrypt(bytes(single_bad_pair), pw)) == "generic")
        check("§6.2: ...and still skipped, so a later slot opens the container",
              outcome(lambda: decrypt(bytes(bad_pair), pw2)) == "opened")
    for other_name, other in (
        ("a parameter refusal", HashingError("Memory cost is too small")),
        ("a refusal of the thread count", HashingError("Not enough threads")),
        ("a refusal of the thread count (too many)", HashingError("Too many threads")),
        ("a refusal of the memory (too large)", HashingError("Memory cost is too large")),
        ("an unrelated exception", RuntimeError("boom")),
    ):
        with argon2_allocation_fails(other):
            check(f"§6.2: {other_name} from the KDF is an ordinary failure",
                  outcome(lambda: decrypt(one_argon, pw)) == "generic")
            check(f"§6.2: {other_name} from the KDF still lets a later slot open it",
                  outcome(lambda: decrypt(argon_first, pw2)) == "opened")
    check("§6.2: with memory available, a wrong password is the ordinary failure",
          outcome(lambda: decrypt(one_argon, "not it")) == "generic")
    check("§6.2: with memory available, the right password still opens it",
          outcome(lambda: decrypt(one_argon, pw)) == "opened")
    # PBKDF2 never reports a lack of memory, whatever the stub would do to Argon2.
    with argon2_allocation_fails(MemoryError()):
        check("§6.2: a PBKDF2 container is unaffected",
              outcome(lambda: decrypt(base, pw)) == "opened")

    # ...and not even when PBKDF2 itself is what raises. The stub above is never
    # called for a PBKDF2 slot, so it cannot show that the reader keeps the
    # classification to Argon2id slots: this does, by making the PBKDF2 backend
    # raise exactly what an Argon2id allocation failure raises. Without the
    # Argon2-only gate in _kdf_lacked_resources this would be reported as a lack
    # of memory.
    @contextlib.contextmanager
    def pbkdf2_raises(exc: BaseException):
        real_pbkdf2 = globals()["PBKDF2HMAC"]

        class _Failing:
            def __init__(self, **_kw):
                pass

            def derive(self, _material):
                raise exc

        globals()["PBKDF2HMAC"] = _Failing
        try:
            yield
        finally:
            globals()["PBKDF2HMAC"] = real_pbkdf2

    # The whole-container answer above cannot see the gate by itself: a PBKDF2 slot
    # declares no memory (memory_kib 0), so a lack of memory wrongly recorded for it
    # is a recorded zero, and the walk still ends in the ordinary failure. So the
    # gate is also held where it is made: the classifier, and the one slot's unwrap.
    _core_b, _records_b, _payload_b = parse_container(base)
    _slot_b = _attemptable(_records_b[0])
    for pbkdf2_fault in (MemoryError(), HashingError("Memory allocation error"),
                         HashingError("Threading failure")):
        _label = f"{type(pbkdf2_fault).__name__} ({str(pbkdf2_fault) or 'no text'})"
        with pbkdf2_raises(pbkdf2_fault):
            check(f"§6.2: {_label} raised by a PBKDF2 slot is an "
                  "ordinary failure, never a lack of memory",
                  outcome(lambda: decrypt(base, pw)) == "generic")
            try:
                _unwrapped = unwrap_master_key_from_slot(
                    _core_b, _records_b[0], _slot_b, build_kdf_input(pw, None))
                _got = "none" if _unwrapped is None else "opened"
            except KdfMemoryUnavailable:
                _got = "reported"
            check(f"§6.2: {_label} raised by a PBKDF2 slot leaves that slot quietly "
                  "unopened, and is not reported", _got == "none")
        check(f"§6.2: the classifier does not call {_label} from a PBKDF2 slot a lack "
              "of resources", _kdf_lacked_resources(_slot_b, pbkdf2_fault) is False)

    # The largest need, with the largest slot FIRST. Every other case here puts it
    # last, which a reader that kept the last failure instead of the largest
    # passes; this one does not.
    big_first = add_slot(
        encrypt(b"tamper me", pw, kdf_id=KDF_ARGON2ID, cipher_id=CIPHER_AES,
                version=VERSION_V2, **{**fast, "memory_kib": 16}),
        pw, pw2, kdf_id=KDF_ARGON2ID, **fast)
    for fault_name, fault in resource_faults:
        with argon2_allocation_fails(fault):
            check(f"§6.2: {fault_name} on every slot names the largest memory "
                  "when the largest slot comes first",
                  outcome(lambda: decrypt(big_first, pw2)) == "memory:16")

    # §6.2 Precedence. A slot that unwrapped proves the secret right for it, so if
    # the payload then does not open, the file is what is wrong, and a lack of
    # memory in another slot must not be reported over that. Both orders: the slot
    # that could not run first and the one that unwrapped second, and the reverse.
    def flip_last_byte(blob: bytes) -> bytes:
        return blob[:-1] + bytes([blob[-1] ^ 0x01])

    argon_then_pbkdf2_bad = flip_last_byte(argon_first)  # slot 0 Argon2id, slot 1 PBKDF2 (pw2)
    pbkdf2_then_argon = add_slot(
        encrypt(b"tamper me", pw2, kdf_id=KDF_PBKDF2, cipher_id=CIPHER_AES,
                version=VERSION_V2, **fast),
        pw2, pw, kdf_id=KDF_ARGON2ID, **fast)
    pbkdf2_then_argon_bad = flip_last_byte(pbkdf2_then_argon)  # slot 0 PBKDF2 (pw2), slot 1 Argon2id
    for fault_name, fault in resource_faults:
        with argon2_allocation_fails(fault):
            check(f"§6.2 precedence: {fault_name} on slot 0, slot 1 unwraps, payload "
                  "damaged: the ordinary failure",
                  outcome(lambda: decrypt(argon_then_pbkdf2_bad, pw2)) == "generic")
            check(f"§6.2 precedence: {fault_name} on slot 1, slot 0 unwraps, payload "
                  "damaged: the ordinary failure",
                  outcome(lambda: decrypt(pbkdf2_then_argon_bad, pw2)) == "generic")
            check(f"§6.2 precedence: {fault_name}, payload damaged, but nothing "
                  "unwrapped (the secret reaches only the slot that could not run): "
                  "still a lack of memory",
                  outcome(lambda: decrypt(argon_then_pbkdf2_bad, pw)) == "memory:8")
            check(f"§6.2 precedence: {fault_name}, intact container, slot 1 opens it: "
                  "unaffected",
                  outcome(lambda: decrypt(argon_first, pw2)) == "opened")

    # The command line gives it its own status and says it in words.
    with tempfile.TemporaryDirectory() as _d:
        _path = os.path.join(_d, "short.keym2")
        with open(_path, "wb") as _fh:
            _fh.write(one_argon)
        _err = io.StringIO()
        with argon2_allocation_fails(MemoryError()), contextlib.redirect_stderr(_err):
            _status = main(["decrypt", "--in", _path, "--password", pw])
        _msg = _err.getvalue()
        check("§6.2: the CLI exits with its own status for a lack of memory",
              _status == EXIT_MEMORY_UNAVAILABLE == 3)
        check("§6.2: the CLI says what was supplied could not be fully checked, does "
              "not say it was not tested, and does not call it a failed decryption",
              "could not be fully checked" in _msg and "more memory" in _msg
              and "not tested" not in _msg and DECRYPT_FAILED not in _msg)
        _err = io.StringIO()
        with contextlib.redirect_stderr(_err):
            _status = main(["decrypt", "--in", _path, "--password", "not it"])
        check("§6.2: the CLI still exits 1 with the ordinary message for a wrong password",
              _status == 1 and DECRYPT_FAILED in _err.getvalue())
        _help = io.StringIO()
        try:
            with contextlib.redirect_stdout(_help):
                main(["--help"])
        except SystemExit:
            pass
        except Exception as exc:  # noqa: BLE001 - a divergence is one line, not a traceback
            _help.write(f"raised {type(exc).__name__}")
        _helptext = " ".join(_help.getvalue().split())
        check("§6.2: --help lists the exit statuses, 3 being a lack of memory or threads",
              "Exit status:" in _helptext and "3 this machine could not provide the "
              "memory or threads" in _helptext)

    # §6.2 Writing. A slot being written whose KDF cannot run says so, says
    # nothing was written, and says what to do, in each function that derives an
    # Argon2id slot key for a write. (The unlock inside add_slot/add_both_slot
    # reads, so those start from a PBKDF2 container whose unlock cannot fail.)
    def write_outcome(fn) -> str:
        try:
            fn()
            return "written"
        except KdfMemoryUnavailable as short:
            return f"memory:{short.memory_kib}:{'writing' if short.writing else 'reading'}"
        except KeymError:
            return "generic"
        except Exception as exc:  # noqa: BLE001 - named, so a divergence is one line
            return type(exc).__name__

    policy = dict(time_cost=2, memory_kib=19_456, parallelism=1)
    write_cases = (
        ("encrypt", lambda: encrypt(b"x", pw, kdf_id=KDF_ARGON2ID, **fast), 8),
        ("add_slot", lambda: add_slot(base, pw, pw2, kdf_id=KDF_ARGON2ID, **fast), 8),
        ("encrypt_both", lambda: encrypt_both(b"x", pw, 2, 3, kdf_id=KDF_ARGON2ID, **fast), 8),
        ("add_both_slot", lambda: add_both_slot(base, pw, pw2, 2, 3, kdf_id=KDF_ARGON2ID, **policy),
         19_456),
    )
    for fault_name, fault in resource_faults:
        for fn_name, fn, kib in write_cases:
            with argon2_allocation_fails(fault):
                check(f"§6.2 writing: {fault_name} in {fn_name} is reported as a lack of "
                      "memory, on the write side",
                      write_outcome(fn) == f"memory:{kib}:writing")
    with argon2_allocation_fails(MemoryError()):
        try:
            encrypt(b"x", pw, kdf_id=KDF_ARGON2ID, **fast)
            _wmsg = ""
        except KdfMemoryUnavailable as short:
            _wmsg = str(short)
        except Exception as exc:  # noqa: BLE001 - a divergence is one line, not a traceback
            _wmsg = f"raised {type(exc).__name__}"
    check("§6.2 writing: the message says nothing was written and to lower the setting, "
          "and is not the reading message",
          "Nothing was written" in _wmsg
          and "Lower the memory or parallelism setting" in _wmsg
          and "not tested" not in _wmsg and "fully checked" not in _wmsg)
    with argon2_allocation_fails(HashingError("Memory cost is too small")):
        check("§6.2 writing: a parameter refusal is not claimed as a lack of memory",
              write_outcome(lambda: encrypt(b"x", pw, kdf_id=KDF_ARGON2ID, **fast))
              == "HashingError")
    with tempfile.TemporaryDirectory() as _d:
        _src, _dst = os.path.join(_d, "in.bin"), os.path.join(_d, "out.keym2")
        with open(_src, "wb") as _fh:
            _fh.write(b"x")
        _err = io.StringIO()
        with argon2_allocation_fails(MemoryError()), contextlib.redirect_stderr(_err):
            try:
                _status = main(["encrypt", "--in", _src, "--out", _dst, "--password", pw,
                                "--kdf", "argon2id", "--time-cost", "2", "--memory-kib", "19456",
                                "--parallelism", "1"])
            except Exception as exc:  # noqa: BLE001 - a divergence is one line, not a traceback
                _status = f"raised {type(exc).__name__}"
        check("§6.2 writing: the CLI exits 3, says nothing was written, and left no output file",
              _status == 3 and "Nothing was written" in _err.getvalue()
              and not os.path.exists(_dst))
        check("§6.2 writing, through the atomic writer: no temporary file is left beside --out",
              not [_n for _n in os.listdir(_d) if _n.startswith(".keym-")])
        # An --out that already exists is the case the atomic write is for: a refused
        # write must leave it byte for byte as it was, and no temporary beside it.
        with open(_dst, "wb") as _fh:
            _fh.write(b"the previous output")
        _err = io.StringIO()
        with argon2_allocation_fails(MemoryError()), contextlib.redirect_stderr(_err):
            try:
                _status = main(["encrypt", "--in", _src, "--out", _dst, "--password", pw,
                                "--kdf", "argon2id", "--time-cost", "2", "--memory-kib", "19456",
                                "--parallelism", "1"])
            except Exception as exc:  # noqa: BLE001 - a divergence is one line, not a traceback
                _status = f"raised {type(exc).__name__}"
        with open(_dst, "rb") as _fh:
            _kept = _fh.read()
        check("§6.2 writing, through the atomic writer: an existing --out is left as it was, "
              "with exit 3 and no temporary file",
              _status == 3 and _kept == b"the previous output"
              and not [_n for _n in os.listdir(_d) if _n.startswith(".keym-")])

    # Finding A6: a per-slot failure is scoped to the slot, never to the
    # container.
    #
    # The obvious test here — set a reserved byte inside the *alien* slot — is
    # worthless, and a negative control said so: that slot is skipped for its
    # type before its reserved bytes are ever looked at, so the check passes
    # whichever rule the reader follows. The case that separates §3.3's
    # "reject" from §4.4's "skip" is a reserved byte in a slot whose type the
    # reader *does* implement, in a container that has another slot to fall
    # back to.
    slot1 = SLOT_TABLE_OFFSET + slot_len(CIPHER_AES)
    reserved_in_known = bytearray(two_slot)
    reserved_in_known[SLOT_TABLE_OFFSET + 3] = 0xAB
    opens("a reserved byte in one slot does not condemn the container",
          lambda: decrypt(bytes(reserved_in_known), pw2), b"tamper me")
    rejects("that slot's own password once it is unusable",
            lambda: decrypt(bytes(reserved_in_known), pw))

    flags_in_known = bytearray(two_slot)
    flags_in_known[slot1 + 2] = 0x02
    opens("a reserved slot_flags bit in one slot does not condemn the container",
          lambda: decrypt(bytes(flags_in_known), pw), b"tamper me")

    # --- §4.3 / §5.3: a slot table is editable holding one secret ---
    #
    # This is the requirement that forced the constant wrap nonce and
    # slot_count's absence from the AAD. Both decisions are only justified if
    # this actually works, so it is executed rather than asserted.
    check("add_slot leaves the payload byte-identical",
          two_slot[SLOT_TABLE_OFFSET + 2 * slot_len(CIPHER_AES):]
          == base[SLOT_TABLE_OFFSET + slot_len(CIPHER_AES):])
    check("add_slot did not touch the first slot",
          two_slot[SLOT_TABLE_OFFSET:SLOT_TABLE_OFFSET + slot_len(CIPHER_AES)]
          == base[SLOT_TABLE_OFFSET:SLOT_TABLE_OFFSET + slot_len(CIPHER_AES)])

    dropped = remove_slot(two_slot, 0)
    opens("removing a slot needs no secret and leaves the other working",
          lambda: decrypt(dropped, pw2), b"tamper me")
    rejects("removed slot's password", lambda: decrypt(dropped, pw))

    repassworded = rewrap_slot(base, 0, pw, pw2, **fast)
    opens("re-passworded container opens with the new password",
          lambda: decrypt(repassworded, pw2), b"tamper me")
    rejects("old password after re-passwording", lambda: decrypt(repassworded, pw))
    check("re-passwording leaves the payload byte-identical",
          repassworded[one_slot_aes:] == base[one_slot_aes:])

    # --- §6: slot_count's cap is a bound, not a side effect of the length check
    #
    # Every tampered-slot_count case above is on a 130-byte container, where an
    # inflated count is caught because the file is too short to hold the slots
    # it claims. That proves nothing about the cap: a negative control removing
    # the 1..8 range check left the whole suite green. The bound exists to cap
    # worst-case KDF work (§3.1), so the case that tests it is a container long
    # enough to actually contain the slots it declares.
    eight = base
    for i in range(SLOT_COUNT_MAX - 1):
        eight = add_slot(eight, pw, f"{pw2}#{i}", **fast)
    check("eight slots is the maximum slot_count", eight[SLOT_COUNT_OFFSET] == 8)
    opens("a full slot table still opens on the first slot",
          lambda: decrypt(eight, pw), b"tamper me")
    opens("a full slot table still opens on the last slot",
          lambda: decrypt(eight, f"{pw2}#{SLOT_COUNT_MAX - 2}"), b"tamper me")

    try:
        add_slot(eight, pw, "one too many", **fast)
        check("refuse to write a ninth slot", False)
    except UsageError:
        check("refuse to write a ninth slot", True)

    # The ninth slot has to be the *only* way in, or the test passes for the
    # wrong reason. Padding a container and bumping its count was the first
    # attempt and it was worthless: the reader opened slot 0 exactly as before
    # and then failed on a payload that had moved, so the check went green with
    # the cap removed. A control caught that.
    #
    # This version builds a genuinely well-formed nine-slot container whose
    # ninth slot wraps the real master key. Nothing rejects it except the cap.
    core9, records9, payload9, master9 = recover_master_key(eight, pw)
    pw9 = "the ninth slot"
    ninth = build_passphrase_slot(core9, master9, pw9, kdf_id=KDF_PBKDF2, **fast)

    # assemble() refuses to write nine, which is the writer half of the bound,
    # so the reader half has to be tested against hand-built bytes.
    over_count = core9.pack() + bytes([9]) + b"".join(records9) + ninth + payload9
    check("the over-cap container is structurally well-formed",
          len(over_count) == SLOT_TABLE_OFFSET + 9 * slot_len(CIPHER_AES) + len(payload9))
    opens("the ninth slot is a valid slot when it is within the cap",
          lambda: decrypt(assemble(core9, records9[:7] + [ninth], payload9), pw9),
          b"tamper me")
    rejects("slot_count above the cap, with the ninth slot the only way in",
            lambda: decrypt(over_count, pw9))

    # --- §6: reserved fields and bounds are rejected ---
    def mutate(index: int, value: int) -> bytes:
        m = bytearray(base)
        m[index] = value
        return bytes(m)

    slot0 = SLOT_TABLE_OFFSET

    # A crafted container that is *internally consistent*: the reserved field is
    # non-zero and everything is sealed under that exact header, so the AADs
    # match and authentication would succeed.
    #
    # This is the only way to test §3.3's fail-closed rule. Simply flipping a
    # reserved bit in a finished container proves nothing — it fails on the tag
    # whether or not the reader checks reserved fields at all. A negative
    # control proved that against the first draft: removing both reserved-field
    # checks left every check green.
    def forge(core_bytes: bytes, slot_prefix: bytes) -> bytes:
        """Seal a container under a header this implementation refuses to write.

        Both AADs are the *literal* forged bytes, not a re-packed CoreHeader.
        Re-packing would silently zero the very reserved field under test, and
        the container would then fail on a mismatched AAD rather than on the
        reserved-field check — passing the test for the wrong reason, which is
        the failure mode this whole helper exists to avoid.
        """
        cipher_id = core_bytes[5]
        master = os.urandom(MASTER_KEY_LEN)
        draft = Slot(slot_type=slot_prefix[0], kdf_id=slot_prefix[1],
                     slot_flags=slot_prefix[2],
                     salt=slot_prefix[SLOT_SALT_OFFSET:SLOT_SALT_OFFSET + SALT_LEN],
                     wrapped_key=b"",
                     iterations=struct.unpack(">I", slot_prefix[40:44])[0])
        slot_key = derive_slot_key(draft, build_kdf_input(pw, None))
        wk_aes, wk_chacha = wrap_keys(cipher_id, slot_key)
        wrapped = _seal(cipher_id, wk_aes, wk_chacha, WRAP_NONCE, master,
                        core_bytes + slot_prefix)
        pk_aes, pk_chacha = payload_keys(cipher_id, master)
        payload = _seal(cipher_id, pk_aes, pk_chacha, nonce_for(0, True),
                        b"forged", core_bytes)
        return core_bytes + b"\x01" + slot_prefix + wrapped + payload

    good_core = bytearray(base[:CORE_HEADER_LEN])
    good_prefix = bytearray(base[slot0:slot0 + SLOT_PREFIX_LEN])

    core_flags_set = bytearray(good_core); core_flags_set[6] = 0x01
    core_pad_set = bytearray(good_core); core_pad_set[7] = 0x01
    slot_reserved_set = bytearray(good_prefix); slot_reserved_set[3] = 0x01
    slot_flags_set = bytearray(good_prefix); slot_flags_set[2] = 0x02
    slot_kdf_reserved = bytearray(good_prefix); slot_kdf_reserved[44] = 0x01

    for label, forged in (
        ("sealed container with a reserved core flag bit",
         forge(bytes(core_flags_set), bytes(good_prefix))),
        ("sealed container with a non-zero core pad byte",
         forge(bytes(core_pad_set), bytes(good_prefix))),
        ("sealed container with non-zero slot reserved bytes",
         forge(bytes(good_core), bytes(slot_reserved_set))),
        ("sealed container with a reserved slot_flags bit",
         forge(bytes(good_core), bytes(slot_flags_set))),
        ("sealed container with non-zero KDF reserved bytes",
         forge(bytes(good_core), bytes(slot_kdf_reserved))),
    ):
        rejects(label, lambda f=forged: decrypt(f, pw))

    for label, blob2 in (
        ("reserved core flag bit", mutate(6, 0x02)),
        ("non-zero core pad byte", mutate(7, 0x01)),
        ("reserved slot_flags bit", mutate(slot0 + 2, 0x02)),
        ("non-zero slot reserved byte", mutate(slot0 + 3, 0x01)),
        ("PBKDF2 reserved bytes", mutate(slot0 + 44, 0x01)),
        ("iterations = 0",
         base[:slot0 + 40] + b"\x00\x00\x00\x00" + base[slot0 + 44:]),
        ("iterations over cap",
         base[:slot0 + 40] + struct.pack(">I", 10_000_001) + base[slot0 + 44:]),
        ("unknown cipher_id", mutate(5, 0x09)),
        ("unknown slot kdf_id", mutate(slot0 + 1, 0x09)),
        ("wrong version", mutate(4, 0x03)),
        ("truncated to the core header", base[:CORE_HEADER_LEN]),
        ("empty container", b""),
    ):
        rejects(label, lambda x=blob2: decrypt(x, pw))

    # §6's per-slot bounds: an out-of-bounds slot is unusable, not fatal to a
    # container that has another slot (finding A5).
    over_cap = bytearray(two_slot)
    over_cap[slot0 + 40:slot0 + 44] = struct.pack(">I", 10_000_001)
    opens("out-of-bounds slot is skipped, not fatal",
          lambda: decrypt(bytes(over_cap), pw2), b"tamper me")
    rejects("out-of-bounds slot's own password",
            lambda: decrypt(bytes(over_cap), pw))

    # --- §7: armor round-trip and order-independent detection ---
    check("armor round-trips", dearmor(armor(base)) == base)
    check("armor is unpadded base64url", "=" not in armor(base))
    check("armor prefix is case-sensitive", detect(b"KEYM2:abc") != "keym2-armor")
    check("armor after a blank line and spaces is armor (§7 strips ASCII whitespace)",
          detect(b"\n  \r\n\tkeym2:AAAA") == "keym2-armor")
    check("a share after leading whitespace is a share",
          detect(b"\n" + SHARE2_PREFIX.encode() + b"AAAA") == "keym2-share")
    check("whitespace before the binary magic is not a binary container",
          not detect(b"\n" + MAGIC + b"\x03").startswith("keym-binary"))
    check("v2 armor detected", detect(armor(base).encode()) == "keym2-armor")
    check("binary detected", detect(base) == "keym-binary-v2")
    check("v1 armor no longer collides with the magic",
          detect(b"KEYM1:AAAA") == "keym1-armor")
    check("armor and magic differ at byte 0", armor(base).encode()[0] != MAGIC[0])

    # --- §7.1: paper parts ---
    long_container = encrypt(os.urandom(5_000), pw, kdf_id=KDF_PBKDF2,
                             cipher_id=CIPHER_AES, **fast)
    parts = encode_parts(long_container, 1_734)
    check("a real container spans several paper parts", len(parts) > 1)
    check("paper parts round-trip", decode_parts(parts) == long_container)
    # The order they come off a scanner is the order someone picked them up in.
    check("parts reassemble out of order",
          decode_parts(list(reversed(parts))) == long_container)
    check("a part is recognised as a part, not as a container",
          detect(parts[0].encode()) == "keym2-part")
    check("§7.1 parts are disjoint from shares at byte 2",
          PART_PREFIX[:2] == SHARE_PREFIX[:2] and PART_PREFIX[2] != SHARE_PREFIX[2])
    check("a one-part backup still says 1/1",
          encode_parts(b"tiny", 1_734)[0].startswith("KMPART1:1/1:"))

    # Each of these produces the same symptom if it is not caught here — an
    # AEAD failure, which reads to a user as a wrong password.
    for bad, why in (
        (parts[:-1], "a missing part"),
        (parts + [parts[0]], "a duplicated part"),
        (["KMPART1:1/2:AAAA", "KMPART1:2/3:AAAA"], "parts from different backups"),
        (["KMPART1:0/1:AAAA"], "a zero index"),
        (["KMPART1:2/1:AAAA"], "an index past the total"),
        (["keym2:AAAA"], "armor supplied as a part"),
        ([], "no parts at all"),
    ):
        try:
            decode_parts(bad)
            check(f"reassembly refuses {why}", False)
        except ValueError:
            check(f"reassembly refuses {why}", True)

    check("paper_capacity leaves room for the prefix",
          len(encode_parts(long_container, paper_capacity(2_331))[0]) <= 2_331)

    # §7.3 "Symbol size": a full part fills a version-25 symbol and no more,
    # for both envelopes, and the capacities are the section's figures.
    check("§7.3 symbol size: 702 bytes a KMPART2 part, 732 a KMPART1 part",
          paper_capacity_v2(PAPER_QR_MAX_BYTES) == 702
          and paper_capacity(PAPER_QR_MAX_BYTES) == 732)
    _big = os.urandom(20_000)
    check("a full KMPART2 part fits a version-25 level-M symbol",
          max(len(x) for x in encode_parts_v2(_big, paper_capacity_v2(PAPER_QR_MAX_BYTES)))
          <= PAPER_QR_MAX_BYTES)
    check("a full KMPART1 part fits one too",
          max(len(x) for x in encode_parts(_big, paper_capacity(PAPER_QR_MAX_BYTES)))
          <= PAPER_QR_MAX_BYTES)

    # --- §7.3: paper parts, version 2 (KMPART2) ---
    parts2 = encode_parts_v2(long_container, 1_734)
    check("v2 paper parts round-trip", decode_parts_v2(parts2) == long_container)
    check("v2 parts reassemble out of order",
          decode_parts_v2(list(reversed(parts2))) == long_container)
    check("decode_parts_any reads a v2 set", decode_parts_any(parts2) == long_container)
    check("a v2 part is recognised as a part, not a container",
          detect(parts2[0].encode()) == "keym2-part")
    check("a one-part v2 backup still says 1/1",
          encode_parts_v2(b"tiny", 1_734)[0].startswith("KMPART2:1/1:"))
    check("every v2 part carries the same fingerprint",
          len({p.split(":")[2] for p in parts2}) == 1)
    check("§7.1 stays frozen: v1 pages still reassemble through the v1 reader",
          decode_parts(parts) == long_container)

    # A corrupt part is named, so the reader points at the page rather than the set.
    corrupt = list(parts2)
    f = corrupt[1].split(":")
    f[4] = ("A" if f[4][0] != "A" else "B") + f[4][1:]
    corrupt[1] = ":".join(f)
    try:
        decode_parts_v2(corrupt)
        check("a corrupt v2 part is named by index", False)
    except ValueError as e:
        check("a corrupt v2 part is named by index", "part(s) 2" in str(e))

    # A truncated tail whose per-part checksum was recomputed still cannot pass:
    # the length and the whole-container fingerprint are the guarantees, the
    # per-part checksum is only a localiser.
    t = parts2[-1].split(":")
    short = _b64url_bytes(t[4])[:-1]
    t[4], t[5] = _b64url_nopad(short), _b64url_nopad(_part_checksum(short))
    forged = parts2[:-1] + [":".join(t)]
    try:
        decode_parts_v2(forged)
        check("a truncated v2 tail is caught by length or fingerprint", False)
    except ValueError as e:
        check("a truncated v2 tail is caught by length or fingerprint",
              "truncated" in str(e) or "fingerprint" in str(e))

    # Two backups' parts do not silently merge: the fingerprints differ.
    other2 = encode_parts_v2(
        encrypt(os.urandom(2_000), pw, kdf_id=KDF_PBKDF2, cipher_id=CIPHER_AES, **fast),
        1_734)
    try:
        decode_parts_v2([parts2[0], other2[1]])
        check("v2 parts from different backups are refused", False)
    except ValueError:
        check("v2 parts from different backups are refused", True)

    # --- §7.2: the WebCrypto-only subset and the self-extracting page ---
    subset = encrypt(b"read this when I am gone", pw, kdf_id=KDF_PBKDF2,
                     cipher_id=CIPHER_AES, **fast)
    check("a PBKDF2/AES container is in the subset",
          webcrypto_profile_violations(subset) == [])

    def page(block: str) -> bytes:
        """A page shaped like the real one: the block is not the whole file."""
        return (
            "<!doctype html><html><head><title>Keymaker backup</title></head>\n"
            "<body><h1>Encrypted backup</h1>\n"
            "<p>Type the password. Nothing leaves this page.</p>\n"
            f'<pre id="keym2-container">{block}</pre>\n'
            "<p>Or run: <code>python3 keym2.py decrypt --in backup.html</code></p>\n"
            "<script>/* the decryptor */</script></body></html>\n"
        ).encode()

    embedded = page(embed_selfextract(subset))
    check("a self-extracting page round-trips",
          extract_selfextract(embedded) == subset)
    check("the extracted container decrypts",
          decrypt(extract_selfextract(embedded), pw) == b"read this when I am gone")
    check("a page is detected as a page", detect(embedded) == "keym2-selfextract")

    # §7.2's disjointness claim, checked rather than asserted in prose. If any
    # prefixed encoding could contain the sentinel, detect() would depend on the
    # order its branches are written in — which is the property §7 exists to buy.
    check("no prefixed encoding can contain the sentinel",
          not any(looks_like_selfextract(x) for x in (
              armor(subset).encode(),
              base,
              b"KEYM1:AAAA",
              encode_parts(subset, 1_734)[0].encode(),
              SHARE_PREFIX.encode() + b"ABCD-EFGH",
          )))

    # The prose says the armor stays reachable with a text editor when the
    # JavaScript does not run. That is only true if it is *text* in the page.
    check("the armor is visible text in the page, not an attribute or a script",
          armor(subset).split("\n")[0].encode() in embedded)

    # Every one of these is a page that would open its own container wrongly or
    # not at all, discovered by an heir with no second copy.
    for bad_kwargs, why in (
        (dict(kdf_id=KDF_ARGON2ID, cipher_id=CIPHER_AES), "an Argon2id slot"),
        (dict(kdf_id=KDF_PBKDF2, cipher_id=CIPHER_CHACHA), "a ChaCha20 payload"),
        (dict(kdf_id=KDF_PBKDF2, cipher_id=CIPHER_CHAINED), "a chained payload"),
    ):
        outside = encrypt(b"x", pw, **bad_kwargs, **fast)
        check(f"the subset excludes {why}", webcrypto_profile_violations(outside) != [])
        try:
            embed_selfextract(outside)
            check(f"embedding refuses {why}", False)
        except UsageError:
            check(f"embedding refuses {why}", True)

    # A key file is the one exclusion that is a choice rather than WebCrypto's
    # limit, so it gets its own check and its own reason.
    kf_container = encrypt(b"x", pw, kdf_id=KDF_PBKDF2, cipher_id=CIPHER_AES,
                           keyfile_bytes=kf, **fast)
    check("the subset excludes a key-file slot",
          any("key file" in r for r in webcrypto_profile_violations(kf_container)))

    # ValueError specifically, never KeymError. An extraction failure reported as
    # a decryption failure sends someone to retype a password that was never the
    # problem — §7.1's argument about a short set of paper parts, and the reason
    # the armor check in extract_selfextract is not redundant with dearmor's.
    for bad, why in (
        (page("").replace(SELFEXTRACT_BEGIN.encode(), b""), "a page with no marker"),
        (embedded + embedded, "two backups in one page"),
        (embedded.replace(SELFEXTRACT_END.encode(), b""), "an unclosed marker"),
        (page(f"{SELFEXTRACT_BEGIN}KMSHARE1:ABCD{SELFEXTRACT_END}"),
         "a share where the container should be"),
        (page(f"{SELFEXTRACT_BEGIN}{SELFEXTRACT_END}"), "a marked region with nothing in it"),
        (b"<html>nothing here</html>", "a page that is not one of ours"),
    ):
        try:
            extract_selfextract(bad)
            check(f"extraction refuses {why}", False)
        except ValueError:
            check(f"extraction refuses {why}", True)
        except KeymError:
            check(f"extraction refuses {why} as a page problem, not a password one",
                  False)

    # A decade-old page will not have survived unedited. None of this is allowed
    # to be what stops a backup opening.
    check("extraction survives a mojibake byte elsewhere in the page",
          extract_selfextract(embedded.replace(b"Keymaker backup",
                                               b"Sicherheitskopie \xff")) == subset)
    check("extraction survives the armor being re-wrapped",
          extract_selfextract(page(embed_selfextract(subset, columns=20))) == subset)
    check("extraction survives an unwrapped one-line armor",
          extract_selfextract(page(embed_selfextract(subset, columns=0))) == subset)

    # --- FORMAT-AUDIO-STEGO.md: the KAUD1 carrier, read without the app ---
    # The carrier signal is the conformance suite's (37 i mod 65536, offset),
    # so a failure here and one there point at the same samples.
    carrier_pcm = [((i * 37) % 65536) - 32768 for i in range(4000)]
    wav = pcm16_wav(embed_audio(carrier_pcm, subset), 8000, 2)

    def _extracts_early(data: bytes) -> Optional[bytes]:
        try:
            return extract_audio(data)
        except Exception:  # noqa: BLE001
            return None

    check("a carrier is detected as a carrier", detect(wav) == "kaud-wav")
    check("a carrier gives back its container", _extracts_early(wav) == subset)
    # Guarded, like every carrier check below: a reader that breaks must fail
    # the check that names it, not crash the run and hide the rest.
    try:
        check("a carrier opens wherever a container does",
              decrypt(unwrap_container(wav, "carrier.wav"), pw) == b"read this when I am gone")
    except Exception:  # noqa: BLE001
        check("a carrier opens wherever a container does", False)

    def _carrier_refused(name: str, data: bytes, words: str) -> None:
        """A CarrierError saying ``words``, and nothing a reader takes for a
        wrong password: unwrap_container must turn it into a UsageError."""
        try:
            extract_audio(data)
            check(f"carrier refused: {name}", False)
        except CarrierError as e:
            check(f"carrier refused: {name}", words in str(e))
        except Exception:  # noqa: BLE001
            check(f"carrier refused: {name}", False)
        try:
            usage = _raises_usage(lambda: unwrap_container(data, "x.wav"))
        except Exception:  # noqa: BLE001
            usage = False
        check(f"carrier refusal is a usage error, not a crypto one: {name}", usage)

    def _wav(fmt_body: bytes, payload: bytes, extra: bytes = b"") -> bytes:
        body = (b"WAVE" + b"fmt " + struct.pack("<I", len(fmt_body)) + fmt_body
                + extra + b"data" + struct.pack("<I", len(payload)) + payload)
        return b"RIFF" + struct.pack("<I", len(body)) + body

    def _fmt(code: int, bits: int, channels: int = 2) -> bytes:
        width = bits // 8
        return struct.pack("<HHIIHH", code, channels, 8000,
                           8000 * channels * width, channels * width, bits)

    def _extensible(sub_code: int, bits: int, suffix: bytes = _KSDATAFORMAT_SUFFIX,
                    valid_bits: Optional[int] = None) -> bytes:
        return (_fmt(_WAVE_FORMAT_EXTENSIBLE, bits)
                + struct.pack("<HHI", 22, bits if valid_bits is None else valid_bits, 3)
                + struct.pack("<H", sub_code) + suffix)

    # "Read the samples": a 16-bit carrier re-saved at a greater depth without
    # loss gives back its exact samples. The integer cases sit each sample
    # exactly half a step low, so they open only under R(x) as the document
    # defines it. Python's round() sends half of them to the even neighbour.
    stego = embed_audio(carrier_pcm, subset)

    def _i24(v: int) -> bytes:
        return (v & 0xFFFFFF).to_bytes(3, "little")

    def _tie(s: int, step: int) -> int:
        """s widened by ``step``, then half a 16-bit step lower where that fits."""
        return s * step - (step // 2 if s > -32768 else 0)

    wide = {
        "24-bit": _wav(_fmt(_WAVE_FORMAT_PCM, 24),
                       b"".join(_i24(_tie(s, 256)) for s in stego)),
        "32-bit": _wav(_fmt(_WAVE_FORMAT_PCM, 32),
                       b"".join(struct.pack("<i", _tie(s, 65536)) for s in stego)),
        "32-bit float": _wav(_fmt(_WAVE_FORMAT_IEEE_FLOAT, 32),
                             b"".join(struct.pack("<f", s / 32768) for s in stego)),
        "64-bit float": _wav(_fmt(_WAVE_FORMAT_IEEE_FLOAT, 64),
                             b"".join(struct.pack("<d", s / 32768) for s in stego)),
        "24-bit EXTENSIBLE": _wav(_extensible(_WAVE_FORMAT_PCM, 24),
                                  b"".join(_i24(_tie(s, 256)) for s in stego)),
        # The sub-format code decides the encoding, and wValidBitsPerSample does
        # not: a float re-save above 16 bits is usually written this way.
        "32-bit float EXTENSIBLE": _wav(_extensible(_WAVE_FORMAT_IEEE_FLOAT, 32),
                                        b"".join(struct.pack("<f", s / 32768) for s in stego)),
        "64-bit float EXTENSIBLE": _wav(_extensible(_WAVE_FORMAT_IEEE_FLOAT, 64),
                                        b"".join(struct.pack("<d", s / 32768) for s in stego)),
        "32-bit EXTENSIBLE declaring 24 valid bits": _wav(
            _extensible(_WAVE_FORMAT_PCM, 32, valid_bits=24),
            b"".join(struct.pack("<i", _tie(s, 65536)) for s in stego)),
        # Float samples half a step low, so a float branch that truncates or
        # rounds half to even reads them back wrong, as the integer ties do.
        "32-bit float, half a step low": _wav(_fmt(_WAVE_FORMAT_IEEE_FLOAT, 32), b"".join(
            struct.pack("<f", ((s - 0.5) if s > -32768 else s) / 32768) for s in stego)),
        "64-bit float, half a step low": _wav(_fmt(_WAVE_FORMAT_IEEE_FLOAT, 64), b"".join(
            struct.pack("<d", ((s - 0.5) if s > -32768 else s) / 32768) for s in stego)),
    }
    for name, data in wide.items():
        try:
            check(f"a carrier re-saved as {name} gives back its container",
                  extract_audio(data) == subset)
        except Exception:  # noqa: BLE001
            check(f"a carrier re-saved as {name} gives back its container", False)

    # R(x) itself, at the points that separate it from its look-alikes.
    def _r(x: float) -> Optional[int]:
        try:
            return _round_half_up(x)
        except Exception:  # noqa: BLE001
            return None

    check("R rounds a half up, not to even",
          [_r(x) for x in (0.5, 1.5, 2.5, -0.5, -1.5, -2.5)] == [1, 2, 3, 0, -1, -2])
    check("R is not floor(x + 0.5), and the largest double below a half is 0",
          _r(0.49999999999999994) == 0)
    check("R clamps before it floors, so infinity is not an OverflowError",
          _r(float("inf")) == 32767 and _r(float("-inf")) == -32768)
    check("R clamps a finite value past the int16 range", _r(1e20) == 32767 and _r(-1e20) == -32768)
    def _first_samples(data: bytes, n: int) -> Optional[list[int]]:
        try:
            return _wav_samples16(data, _wav_layout(data), 0, n)
        except Exception:  # noqa: BLE001
            return None

    check("float samples clamp, and a non-finite one reads as 0",
          _first_samples(_wav(_fmt(_WAVE_FORMAT_IEEE_FLOAT, 64, 1),
                              struct.pack("<4d", 1.0, -1.0, 1e308, float("nan"))), 4)
          == [32767, -32768, 32767, 0])
    check("8-bit samples are unsigned and widen by 256",
          _first_samples(_wav(_fmt(_WAVE_FORMAT_PCM, 8, 1), bytes((0, 128, 255, 1))), 4)
          == [-32768, 0, 32512, -32512])

    # Chunks: a pad byte after an odd-sized chunk, and the later of two data chunks.
    odd = b"LIST" + struct.pack("<I", 3) + b"abc" + b"\x00"
    def _extracts(data: bytes) -> Optional[bytes]:
        try:
            return extract_audio(data)
        except Exception:  # noqa: BLE001
            return None

    check("an odd-sized chunk's pad byte is skipped",
          _extracts(_wav(_fmt(_WAVE_FORMAT_PCM, 16), struct.pack(f"<{len(stego)}h", *stego),
                             extra=odd)) == subset)
    decoy = b"data" + struct.pack("<I", 160) + bytes(160)
    check("when two chunks share an id the later one is used",
          _extracts(_wav(_fmt(_WAVE_FORMAT_PCM, 16), struct.pack(f"<{len(stego)}h", *stego),
                             extra=decoy)) == subset)

    # "Read the header and the payload", every refusal by name.
    _carrier_refused("a WAV with nothing hidden in it", pcm16_wav(carrier_pcm, 8000, 2),
                     "no hidden Keymaker data")

    def _with_header(header: bytes) -> bytes:
        bits = [(b >> s) & 1 for b in header for s in range(7, -1, -1)]
        out = list(carrier_pcm)
        for i, bit in enumerate(bits):
            out[i] = (out[i] & ~1) | bit
        return pcm16_wav(out, 8000, 2)

    _carrier_refused("a KAUD version 2 carrier",
                     _with_header(b"KAUD\x02\x01" + struct.pack(">I", 8)), "version 2")
    _carrier_refused("two bits per sample",
                     _with_header(b"KAUD\x01\x02" + struct.pack(">I", 8)), "2 bits per sample")
    _carrier_refused("an empty payload",
                     _with_header(b"KAUD\x01\x01" + struct.pack(">I", 0)), "empty payload")
    _carrier_refused("a length past the last sample",
                     _with_header(b"KAUD\x01\x01" + struct.pack(">I", 0xFFFFFFFF)),
                     "runs past the end")
    _carrier_refused("fewer than 80 samples", pcm16_wav(carrier_pcm[:79], 8000, 1),
                     "runs past the end")
    _carrier_refused("a file shorter than 44 bytes", b"RIFF" + bytes(4) + b"WAVE" + bytes(20),
                     "not a WAV file")
    _carrier_refused("a format chunk of 15 bytes",
                     _wav(_fmt(_WAVE_FORMAT_PCM, 16)[:15], bytes(200)), "malformed")
    _carrier_refused("an EXTENSIBLE chunk too short for its GUID",
                     _wav(_extensible(_WAVE_FORMAT_PCM, 16)[:39], bytes(200)), "malformed")
    _carrier_refused("an EXTENSIBLE chunk with a foreign GUID",
                     _wav(_extensible(_WAVE_FORMAT_PCM, 16, bytes(14)), bytes(200)),
                     "cannot be read")
    _carrier_refused("ADPCM", _wav(_fmt(0x0002, 4), bytes(200)), "cannot be read")
    # At a depth the reader can read, so only the format-code check refuses them.
    _carrier_refused("8-bit mu-law", _wav(_fmt(0x0007, 8), bytes(200)), "cannot be read")
    _carrier_refused("8-bit A-law", _wav(_fmt(0x0006, 8), bytes(200)), "cannot be read")
    # The fmt body's first 16 bytes past the end of the file, which in the app's
    # reader once threw a raw RangeError (scripts/audio-wav-bounds-test.mjs).
    _carrier_refused("a fmt chunk the file does not hold",
                     b"RIFF" + struct.pack("<I", 44) + b"WAVE" + b"JUNK" + struct.pack("<I", 20)
                     + bytes(20) + b"fmt " + struct.pack("<I", 16) + bytes(8), "malformed")
    # A carrier cut off inside its payload, its declared sizes left as they were.
    cut = pcm16_wav(stego, 8000, 2)
    _carrier_refused("a carrier cut off inside its payload", cut[:44 + 2 * (80 + 8 * 20)],
                     "runs past the end")
    full_samples = carrier_pcm[:8 * (len(subset) + KAUD_HEADER_BYTES)]
    check("a carrier filled exactly to capacity gives back its container",
          _extracts(pcm16_wav(embed_audio(full_samples, subset), 8000, 1)) == subset)
    unsized = bytearray(pcm16_wav(stego, 8000, 2))
    unsized[4:8] = b"\xff\xff\xff\xff"
    unsized[40:44] = b"\xff\xff\xff\xff"
    check("RIFF and data sizes left at 0xFFFFFFFF (a writer that cannot seek) are cut to the file",
          _extracts(bytes(unsized)) == subset)
    _carrier_refused("12-bit PCM", _wav(_fmt(_WAVE_FORMAT_PCM, 12), bytes(200)),
                     "cannot be read")
    _carrier_refused("a WAV with no data chunk",
                     b"RIFF" + struct.pack("<I", 40) + b"WAVE" + b"fmt "
                     + struct.pack("<I", 16) + _fmt(_WAVE_FORMAT_PCM, 16)
                     + b"LIST" + struct.pack("<I", 8) + bytes(8),
                     "no audio data")
    _carrier_refused("a WAV declaring no channels",
                     _wav(_fmt(_WAVE_FORMAT_PCM, 16, channels=0), bytes(200)), "no channels")

    # "Recognise the file": disjoint from every encoding §7 defines, in both
    # directions, so detect() still does not depend on the order of its cases.
    check("RIFF/WAVE is none of the prefixed encodings",
          not any(wav.startswith(x) for x in (ARMOR_PREFIX, b"KEYM1:", MAGIC, b"IBTZ",
                                              SHARE_PREFIX.encode(), SHARE2_PREFIX.encode(),
                                              PART_PREFIX.encode(), PART2_PREFIX.encode()))
          and not looks_like_selfextract(wav))
    check("no other encoding looks like a WAV",
          not any(looks_like_wav(x) for x in (subset, armor(subset).encode(), embedded,
                                              b"KEYM1:AAAA", b"IBTZ" + bytes(12))))

    # The §7.2 search is for a substring, so a WAV holding the sentinel in a
    # metadata chunk matched it and was refused as a damaged page. A WAV is
    # recognised first now, and the page loses nothing by that order.
    sentinel_chunk = b"LIST" + struct.pack("<I", 26) + b"INFO" + SELFEXTRACT_BEGIN.encode()[:22]
    noted = wav[:4] + struct.pack("<I", len(wav) - 8 + len(sentinel_chunk)) + wav[8:] + sentinel_chunk
    check("a carrier holding the page sentinel is still a carrier",
          looks_like_selfextract(noted) and detect(noted) == "kaud-wav")
    try:
        check("and it opens", decrypt(unwrap_container(noted, "noted.wav"), pw)
              == b"read this when I am gone")
    except Exception:  # noqa: BLE001
        check("and it opens", False)

    # "Audio that is not a WAV": a converted copy is named before any password
    # is asked for, never handed to the AEAD as a container.
    converted = {
        "MP3": [b"ID3\x04\x00\x00\x00\x00\x00\x00", b"\xff\xfb\x90\x00", b"\xff\xf3\x48\xc4"],
        "AAC": [b"\xff\xf1\x50\x80"],
        "Ogg": [b"OggS\x00\x02"],
        "FLAC": [b"fLaC\x00\x00\x00\x22"],
        "MP4 or M4A": [b"\x00\x00\x00\x20ftypM4A "],
        "AIFF": [b"FORM\x00\x00\x10\x00AIFF"],
        "RF64 WAV": [b"RF64\xff\xff\xff\xffWAVE"],
        "WebM or Matroska": [b"\x1aE\xdf\xa3\x01"],
        "AMR": [b"#!AMR\n"],
    }
    for name, heads in converted.items():
        for head in heads:
            copy = head + bytes(400)
            check(f"the {name} copy is recognised as {name}",
                  compressed_audio_name(copy) == name and detect(copy) == "audio-not-wav")
            try:
                unwrap_container(copy, "copy")
                check(f"the {name} copy is refused before any password", False)
            except UsageError as e:
                check(f"the {name} copy is refused before any password",
                      name in str(e) and "lossy" in str(e))
            except Exception:  # noqa: BLE001
                check(f"the {name} copy is refused before any password", False)
    check("no KEYM encoding is taken for compressed audio",
          not any(compressed_audio_name(x) for x in (
              subset, armor(subset).encode(), embedded, wav, b"KEYM1:AAAA", b"IBTZ" + bytes(12),
              MAGIC + bytes((2,)) + bytes(40), MAGIC + bytes((3,)) + bytes(40),
              MAGIC + bytes((4,)) + bytes(40))))

    # Memory. The reader once built a Python int for every payload sample and
    # copied the list again, about 24 bytes for every byte of carrier, so a large
    # carrier the app can write ran a small machine out of memory. Measured on a
    # carrier whose payload crosses a block boundary, against the file's size.
    import tracemalloc
    big_payload = bytes((i * 131 + 7) & 0xFF for i in range(3 * _CARRIER_BLOCK + 1000))
    big = pcm16_wav(embed_audio([0] * (8 * (len(big_payload) + KAUD_HEADER_BYTES)), big_payload),
                    8000, 1)
    tracemalloc.start()
    try:
        got = extract_audio(big)
        peak = tracemalloc.get_traced_memory()[1]
    except Exception:  # noqa: BLE001
        got, peak = None, -1
    finally:
        tracemalloc.stop()
    check("a large carrier gives back its payload across a block boundary", got == big_payload)
    check("and reading it costs less than half the file's own size",
          0 <= peak < len(big) // 2)

    # --- wrong credentials ---
    with_kf = encrypt(b"x", pw, kdf_id=KDF_PBKDF2, cipher_id=CIPHER_AES,
                      keyfile_bytes=kf, **fast)
    for label, password, keyfile in (
        ("wrong password", "nope", kf),
        ("missing key file", pw, None),
        ("wrong key file", pw, b"different"),
    ):
        try:
            decrypt(with_kf, password, keyfile_bytes=keyfile)
            check(f"reject {label}", False)
        except KeymError as e:
            check(f"reject {label}", str(e) == DECRYPT_FAILED)

    # --- §4.5: the conformance entry point is the only way to fix either ---
    fixed_salt = bytes(range(32))
    fixed_mk = bytes(range(32, 64))
    # Three pinned inputs, not two. v3 §4 draws container_id from the CSPRNG for
    # every container, so leaving it out makes two otherwise identical v3
    # containers differ — which is the field working, not a determinism bug.
    #
    # The version is stated rather than defaulted, and that is about the *next*
    # person to change the default: `container_id` is rejected outright on v2,
    # so left implicit this raises instead of failing, and a run that dies here
    # prints no failing checks at all. A control that kills the suite looks
    # exactly like a control that never fired.
    fixed_cid = bytes(range(64, 80))
    twice = [
        encrypt(b"determinism", pw, kdf_id=KDF_PBKDF2, cipher_id=CIPHER_AES,
                salt=fixed_salt, master_key=fixed_mk, container_id=fixed_cid,
                version=VERSION_V3, **fast)
        for _ in range(2)
    ]
    check("fixed salt and master key give byte-identical containers",
          twice[0] == twice[1])
    check("default encryption does not repeat itself",
          encrypt(b"x", pw, kdf_id=KDF_PBKDF2, **fast)
          != encrypt(b"x", pw, kdf_id=KDF_PBKDF2, **fast))
    # The property the envelope bought: a reused salt no longer reuses the
    # payload key, so two containers written with the same salt and password
    # still differ in every payload byte (§11.1).
    same_salt = [
        encrypt(b"same salt", pw, kdf_id=KDF_PBKDF2, cipher_id=CIPHER_AES,
                salt=fixed_salt, **fast)
        for _ in range(2)
    ]
    check("a reused salt does not reuse the payload key",
          same_salt[0][one_slot_written:] != same_salt[1][one_slot_written:])

    # =========================================================================
    # §4.6 — Shamir share sets
    # =========================================================================

    secret32 = bytes(range(32))

    # --- the field, against AES's own published products -------------------
    check("gf_mul matches AES's worked example 0x57*0x83=0xc1",
          gf_mul(0x57, 0x83) == 0xC1)
    check("gf_mul matches AES's worked example 0x57*0x13=0xfe",
          gf_mul(0x57, 0x13) == 0xFE)
    check("gf_inv inverts every non-zero element",
          all(gf_mul(a, gf_inv(a)) == 1 for a in range(1, 256)))
    # Not a stylistic preference: §4.6 forbids the log/antilog version because
    # every value multiplied here is a share value or a coefficient, so a table
    # indexed by one is a cache-timing oracle. No test can see this, so this
    # asserts the shape of the code instead of its behaviour.
    check("gf_mul holds no lookup table",
          not any(isinstance(c, (bytes, tuple, list)) and len(c) > 16
                  for c in (gf_mul.__code__.co_consts or ())))

    # --- round-trips over the useful (k, n) space ---------------------------
    for k, n in ((2, 2), (2, 3), (3, 5), (5, 5), (8, 12), (16, 16)):
        parts = shamir_split(secret32, k, n)
        check(f"{k}-of-{n} reconstructs from the first k",
              shamir_combine(parts[:k]) == secret32)
        check(f"{k}-of-{n} reconstructs from the last k",
              shamir_combine(parts[-k:]) == secret32)

    # --- §10: k-1 shares must yield nothing ---------------------------------
    #
    # By subsets, not by citing the theorem. The theorem is about the scheme;
    # this is about the code in this file.
    import itertools
    parts35 = shamir_split(secret32, 3, 5)
    short = [shamir_combine(list(sub)) for sub in itertools.combinations(parts35, 2)]
    check("no 2-subset of a 3-of-5 split reveals the secret",
          all(s != secret32 for s in short))
    check("each 2-subset of a 3-of-5 split gives a different wrong answer",
          len(set(short)) == len(short))

    # --- §4.5's negative control: coefficients reused across byte positions --
    #
    # The failure mode is invisible to round-trip testing, so the control has to
    # be an attack. With one coefficient set shared across all 32 positions,
    # share i is the secret XOR a single repeated byte, so 256 candidates
    # exhaust it — from *one* share.
    shared_coeffs = os.urandom(32)          # 32 bytes = a_1 for one position...
    bad_split = shamir_split(               # ...reused for all 32 of them
        secret32, 3, 5,
        coefficients=bytes(shared_coeffs[c] for c in range(2) for _ in range(32)))
    check("the degenerate split still round-trips, which is why it is dangerous",
          shamir_combine(bad_split[:3]) == secret32)

    def one_share_attack(share_value: bytes) -> bool:
        """True if XOR-ing one repeated byte over a single share finds it."""
        return any(bytes(b ^ c for b in share_value) == secret32 for c in range(256))

    check("CONTROL: reusing coefficients across byte positions breaks it from one share",
          one_share_attack(bad_split[0][1]))
    check("independent coefficients survive the same attack",
          not one_share_attack(parts35[0][1]))

    # --- the share record and its text encoding -----------------------------
    set_id = share_set_id(fixed_salt)
    sh = Share(set_id=set_id, threshold=3, index=2, value=secret32)
    text = encode_share(sh)
    check("a share is 42 bytes", len(sh.pack()) == SHARE_LEN)
    check("share text is the documented shape",
          text.startswith("KMSHARE1:") and len(text) == len(SHARE_PREFIX) + 68 + 16)
    check("share text round-trips", decode_share(text) == sh)
    check("share text is entirely QR-alphanumeric",
          all(c in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:" for c in text))
    # Crockford's whole point: the characters a human confuses are accepted as
    # what they were meant to be, and case does not matter.
    # Only the body is mangled: the prefix contains a "1" of its own, and
    # KMSHAREL: is not this format.
    confusable = text[len(SHARE_PREFIX):].lower().replace("1", "l").replace("0", "o")
    check("Crockford confusables and case decode to the same share",
          decode_share(SHARE_PREFIX + confusable) == sh)
    check("whitespace and hyphens are insignificant",
          decode_share(SHARE_PREFIX + " \n".join(text[len(SHARE_PREFIX):].split("-"))) == sh)

    rejects("a share with a flipped character",
            lambda: decode_share(text[:-2] + ("Z" if text[-2] != "Z" else "Y") + text[-1]))
    rejects("a share truncated by one character", lambda: decode_share(text[:-1]))
    rejects("a share with a character outside Crockford's alphabet",
            lambda: decode_share(text[:-1] + "U"))
    # §4.6: one share, one encoding. Without this the last character has 16
    # spellings and two people cannot compare printed shares by eye.
    rejects("a share whose final character carries non-zero padding bits",
            lambda: decode_share(
                text[:-1] + B32_ALPHABET[B32_ALPHABET.index(text[-1]) | 1]))

    # --- set-level rules (§6) -----------------------------------------------
    known_secret = bytes(range(200, 232))
    # v1 shares on purpose. These are §4.6's set-level rules for the frozen
    # KMSHARE1 reader, and several checks below mix in a v1 share forged by hand.
    # build_shamir_slot now writes KMSHARE2 (§4.6 v2, "a new set is KMSHARE2"),
    # so drawing texts35 from it would make those a mixed-version set, refused
    # for the wrong reason. The v2 section below covers the v2 writer.
    texts35 = [encode_share(Share(set_id=share_set_id(fixed_salt), threshold=3,
                                  index=x, value=v))
               for x, v in shamir_split(known_secret, 3, 5)]
    check("combine_shares recovers the secret it was built from",
          combine_shares(texts35[:3]) == known_secret)
    check("combine_shares accepts more than k",
          combine_shares(texts35) == known_secret)
    rejects("fewer shares than the threshold", lambda: combine_shares(texts35[:2]))

    # §4.6's "exactly the k lowest-indexed distinct shares", made observable.
    #
    # With genuine shares every k-subset agrees, so the rule looks like it
    # cannot be tested. Corrupt one high-indexed share — with a *valid*
    # checksum, so nothing upstream catches it — and the rule becomes the
    # difference between recovering the secret and not.
    corrupt_body = set_id + bytes([3, 5]) + bytes(32)
    corrupt5 = encode_share(parse_share(corrupt_body + _share_checksum(corrupt_body)))
    check("a corrupt high share is ignored when k good ones are present",
          combine_shares(texts35[:3] + [corrupt5]) == known_secret)
    check("...and that same corrupt share does change the answer if it is used",
          shamir_combine([(1, decode_share(texts35[0]).value),
                          (2, decode_share(texts35[1]).value),
                          (3, decode_share(texts35[2]).value),
                          (5, decode_share(corrupt5).value)]) != known_secret)
    # §6 as amended: the same share twice counts once, so k genuine shares with
    # one repeated still open, and a repeat does not stand in for a missing share.
    # Guarded: a reader that refused the repeat would otherwise end the self-test
    # with a traceback instead of naming the check it failed.
    def _opens35(texts: list[str]) -> bool:
        try:
            return combine_shares(texts) == known_secret
        except Exception:
            return False
    check("the same share supplied twice counts once",
          _opens35([texts35[0], texts35[0], texts35[1], texts35[2]]))
    check("the same share in two spellings counts once",
          _opens35([texts35[0], texts35[0].lower().replace("-", " "),
                    texts35[1], texts35[2]]))
    rejects("a share supplied twice does not count as two of k",
            lambda: combine_shares([texts35[0], texts35[0], texts35[1]]))
    dup_body = set_id + bytes([3, 1]) + bytes(32)
    other1 = encode_share(parse_share(dup_body + _share_checksum(dup_body)))
    rejects("two different shares with the same index",
            lambda: combine_shares([texts35[0], other1, texts35[1], texts35[2]]))
    # A repeat is an identical record. One that differs only in k, or only in
    # its set id, is a different share at index 1, and both checksums are valid,
    # so only the comparison of all four fields refuses it.
    first35 = decode_share(texts35[0])
    # ...and one that differs only in its index is a different share at an index
    # nobody supplied, so three distinct points are interpolated. Dropping it
    # as a repeat would leave two and refuse a set the format accepts.
    _moved = encode_share(Share(set_id=set_id, threshold=3, index=4, value=first35.value))
    def _combined(texts: list[str]) -> Optional[bytes]:
        try:
            return combine_shares(texts)
        except KeymError:
            return None
    check("a copy of share 1 with only its index changed is a different share",
          _combined([texts35[0], _moved, texts35[1]])
          == shamir_combine([(1, first35.value), (2, decode_share(texts35[1]).value),
                             (4, first35.value)]))
    for what, sid, k in (("k", set_id, 4), ("set id", bytes(4), 3)):
        body = sid + bytes([k, 1]) + first35.value
        near = encode_share(parse_share(body + _share_checksum(body)))
        for order, texts in (("after", [texts35[0], near, texts35[1], texts35[2]]),
                             ("before", [near, texts35[0], texts35[1], texts35[2]])):
            rejects(f"a copy of share 1 with only its {what} changed, {order} it",
                    lambda texts=texts: combine_shares(texts))
    # §6 as amended: each share is checked on its own before a repeat is
    # dropped, so a damaged copy is refused as damaged, in either order.
    padded = texts35[0][:-1] + B32_ALPHABET[B32_ALPHABET.index(texts35[0][-1]) | 1]
    bad_ck = bytearray(first35.pack())
    bad_ck[-1] ^= 1
    for what, damaged in (("non-zero padding bits", padded),
                          ("a wrong checksum", SHARE_PREFIX + _b32_encode(bytes(bad_ck)))):
        for order, texts in (("after", [texts35[0], damaged, texts35[1], texts35[2]]),
                             ("before", [damaged, texts35[0], texts35[1], texts35[2]])):
            rejects(f"a copy of share 1 with {what}, {order} it",
                    lambda texts=texts: combine_shares(texts))

    # §7, one item per line: U+000A only, ends stripped, blank and "#" skipped.
    check("text_lines splits at U+000A and strips each line",
          text_lines("a\r\n \ufeffb\u0085\n\n# c\n\u0085\n  #d\ne") == ["a", "b", "e"])
    check("text_lines keeps a line holding U+2028, U+0085, U+000B or U+000C whole",
          text_lines("a\u2028b\nc\u0085d\ne\vf\x0cg") == ["a\u2028b", "c\u0085d", "e\vf\x0cg"])
    check("text_lines ends a line at a lone U+000D, as a browser's text box does",
          text_lines("# c\ra\rb\r\rc") == ["a", "b", "c"])

    other_salt = bytes(32)
    other_texts = [encode_share(Share(set_id=share_set_id(other_salt), threshold=3,
                                      index=x, value=v))
                   for x, v in shamir_split(os.urandom(32), 3, 5)]
    rejects("shares from two different sets mixed together",
            lambda: combine_shares([texts35[0], texts35[1], other_texts[2]]))
    rejects("a complete share set from the wrong slot",
            lambda: combine_shares(other_texts[:3], expected_set_id=share_set_id(fixed_salt)))

    forged = Share(set_id=set_id, threshold=4, index=4, value=secret32)
    rejects("a share set whose members disagree about k",
            lambda: combine_shares(texts35[:2] + [encode_share(forged)]))

    # Reader-side, so the bytes are forged directly with a *valid* checksum.
    # Going through Share.pack() would only prove the writer refuses to build
    # one, which is a different and much weaker claim than the reader refusing
    # to accept one somebody else built.
    def _forge_share(threshold: int, index: int) -> bytes:
        body = set_id + bytes([threshold, index]) + secret32
        return body + _share_checksum(body)

    for bad_k in (0, 1, 17, 255):
        rejects(f"a forged share declaring threshold {bad_k}",
                lambda bad_k=bad_k: parse_share(_forge_share(bad_k, 1)))
    rejects("a forged share with index zero", lambda: parse_share(_forge_share(3, 0)))
    check("a forged share that stays in bounds is still accepted",
          parse_share(_forge_share(3, 7)).index == 7)

    # Writer-side bounds raise UsageError rather than KeymError, because "you
    # asked for a 1-of-3 split" is a caller mistake and not untrusted input.
    def refuses(name: str, fn) -> None:
        try:
            fn()
            check(f"refuse {name}", False)
        except UsageError:
            check(f"refuse {name}", True)

    refuses("splitting with a threshold above the share count",
            lambda: shamir_split(secret32, 4, 3))
    refuses("splitting into more shares than the bound allows",
            lambda: shamir_split(secret32, 2, SHAMIR_N_MAX + 1))
    refuses("a 1-of-n split", lambda: shamir_split(secret32, 1, 3))
    refuses("a split of something that is not 32 bytes",
            lambda: shamir_split(secret32[:16], 2, 3))
    refuses("the wrong number of explicit coefficients",
            lambda: shamir_split(secret32, 3, 5, coefficients=os.urandom(32)))

    # §4.6: the index bound is on the field element, not on the number the
    # caller happens to be holding. gf_mul reduces modulo 256, so each of these
    # is a legal point wearing an illegal number — and each one used to
    # reconstruct a clean 32-byte value that was simply wrong. The TypeScript
    # agreed with every one of those wrong values byte for byte, which is why
    # crosstest2.py could not see it: parity establishes agreement, not
    # correctness.
    _p23 = shamir_split(secret32, 2, 3)
    _v0, _v1 = _p23[0][1], _p23[1][1]
    for _label, _idx, _other in (
        ("an index of 0", 0, 1),
        ("an index of 256, which is the point 0", 256, 1),
        ("an index of 512, also the point 0", 512, 1),
        ("a negative index", -1, 1),
        ("index 257 beside index 1 — one point, two numbers", 257, 1),
        ("a non-integer index", 1.5, 1),
        ("a boolean index", True, 2),
    ):
        # Not `rejects`: before the guard existed, a non-integer index reached
        # `x_i ^ x_m` and raised TypeError. rejects() only catches KeymError, so
        # the traceback escaped and aborted the run — the suite crashed instead
        # of printing the one line naming the disagreement, which is exactly the
        # shape CLAUDE.md warns makes a negative control look like it did not
        # bite. Any exception that is not the documented §6 rejection is
        # recorded as a failed check rather than allowed to escape.
        def _rejects_cleanly(name: str, i: object, o: int) -> None:
            try:
                shamir_combine([(i, _v0), (o, _v1)])   # type: ignore[list-item]
            except KeymError:
                check(f"reject {name}", True)
            except Exception as exc:                    # noqa: BLE001
                check(f"reject {name} (raised {type(exc).__name__}, not KeymError)", False)
            else:
                check(f"reject {name}", False)

        _rejects_cleanly(f"{_label} in shamir_combine", _idx, _other)
    # ...while the top of the legal range still reconstructs. n is capped at 16
    # by the print kit, so the point at x=255 is taken off the polynomial.
    _coeffs = os.urandom(32)
    _p2 = shamir_split(secret32, 2, 2, coefficients=_coeffs)
    _at255 = bytes(secret32[j] ^ gf_mul(_coeffs[j], 255) for j in range(32))
    check("index 255 is field-legal and still reconstructs",
          shamir_combine([(255, _at255), (1, _p2[0][1])]) == secret32)

    # --- §4.6 v2 share record (KMSHARE2) -------------------------------------
    v2_salt = bytes(range(32))
    v2_sid = share_set_id_v2(v2_salt)
    check("a v2 set id is 16 bytes and extends the v1 id",
          len(v2_sid) == 16 and v2_sid[:SHARE_SET_ID_LEN] == share_set_id(v2_salt))
    v2_parts = shamir_split(secret32, 2, 3, coefficients=os.urandom(32))
    v2_shares = [encode_share_v2(Share(set_id=v2_sid, threshold=2, index=x, value=v))
                 for x, v in v2_parts]
    check("a v2 share carries its version in the prefix",
          v2_shares[0].startswith(SHARE2_PREFIX))
    check("v2 shares round-trip through combine_shares",
          combine_shares(v2_shares[:2]) == secret32)
    check("decode_share_any reads a v2 share",
          decode_share_any(v2_shares[0]).index == 1)
    check("a v2 share is recognised as a share, not a container",
          detect(v2_shares[0].encode()) == "keym2-share")
    _c = list(v2_shares[0])
    _p = len(SHARE2_PREFIX) + 2
    _c[_p] = "0" if _c[_p] != "0" else "1"
    rejects("a corrupt v2 share fails its 128-bit checksum",
            lambda: decode_share_v2("".join(_c)))
    _v1_share = encode_share(Share(set_id=share_set_id(v2_salt), threshold=2,
                                   index=1, value=v2_parts[0][1]))
    rejects("a set mixing KMSHARE1 and KMSHARE2 is refused",
            lambda: combine_shares([_v1_share, v2_shares[1]]))

    # --- §4.6 "The set code" --------------------------------------------------
    check("the set code matches §4.6's vector",
          share_set_code(v2_salt) == "47S0-JZGX")
    _code = share_set_code(v2_salt)
    check("every KMSHARE2 strip of the set begins with its set code",
          all(s.startswith(SHARE2_PREFIX + _code + "-") for s in v2_shares))
    check("a KMSHARE1 strip matches the set code in its first six characters only",
          _v1_share[len(SHARE_PREFIX):].replace("-", "")[:6] == _code.replace("-", "")[:6]
          and _v1_share[len(SHARE_PREFIX):].replace("-", "")[:8] != _code.replace("-", ""))
    check("a strip's own text reports its set code, however it was copied",
          share_text_set_code(v2_shares[0]) == _code
          and share_text_set_code(v2_shares[1].lower().replace("-", " ")) == _code
          and share_text_set_code("\ufeff" + v2_shares[2].replace("0", "o")) == _code)
    # Set codes of all 0s and all 1s, copied with the look-alikes §4.6 folds.
    # A random set code rarely contains either character.
    _zeros = encode_share_v2(Share(set_id=bytes(16), threshold=2, index=1, value=bytes(32)))
    _ones = encode_share_v2(Share(set_id=bytes([0x08, 0x42, 0x10, 0x84, 0x21]) + bytes(11),
                                  threshold=2, index=1, value=bytes(32)))
    check("a set code copied with O for 0 and I, i, L, l for 1 reads the same",
          share_text_set_code(_zeros.replace("0000-0000", "oOo0-O0oo", 1)) == "0000-0000"
          and share_text_set_code(_ones.replace("1111-1111", "lIi1-L1il", 1)) == "1111-1111")
    check("a dotless i is not folded into a 1",
          share_text_set_code(_ones.replace("1111", "\u0131111", 1)) is None)
    check("a KMSHARE1 strip, or a truncated one, reports no set code",
          share_text_set_code(_v1_share) is None
          and share_text_set_code(SHARE2_PREFIX + _code[:4]) is None)
    # --- §4.8 passphrase-and-shares slot (0x03) -------------------------------
    _both_draft = Slot(slot_type=SLOT_TYPE_PASSPHRASE_AND_SHARES, kdf_id=KDF_PBKDF2,
                       slot_flags=0, salt=bytes(range(32)), wrapped_key=b"", iterations=1)
    check("§4.8's vector: the slot key from a password, a salt and a share secret",
          derive_slot_key(_both_draft, BothSecret(build_kdf_input("correct horse", None),
                                                  bytes(range(0x40, 0x60)))).hex()
          == "558d5bd0d8e944df524cfefacad4bf4f76602ba84ebe315d29044af809be9f8c")
    _pp_draft = Slot(slot_type=SLOT_TYPE_PASSPHRASE, kdf_id=KDF_PBKDF2, slot_flags=0,
                     salt=bytes(range(32)), wrapped_key=b"", iterations=1)
    check("a 0x03 slot key is not the 0x00 key for the same password and salt",
          derive_slot_key(_pp_draft, build_kdf_input("correct horse", None))
          != derive_slot_key(_both_draft, BothSecret(build_kdf_input("correct horse", None),
                                                     bytes(range(0x40, 0x60)))))
    rejects("a 0x03 slot declaring HKDF is refused (§6 pairing)",
            lambda: parse_slot(bytes([SLOT_TYPE_PASSPHRASE_AND_SHARES, KDF_HKDF, 0])
                               + bytes(5) + bytes(32) + bytes(8) + bytes(48)))

    _pt = b"needs the executor and the family"
    for _ver in (VERSION_V2, VERSION_V3):
        _both, _strips = encrypt_both(_pt, "executor password", 2, 3, kdf_id=KDF_PBKDF2,
                                      iterations=600_000, version=_ver)
        _tag = f"v{_ver}"
        check(f"{_tag}: a 0x03 container opens with the password and two strips",
              decrypt(_both, "executor password", shares=[_strips[0], _strips[2]]) == _pt)
        rejects(f"{_tag}: the password alone does not open it",
                lambda: decrypt(_both, "executor password"))
        rejects(f"{_tag}: the strips alone do not open it",
                lambda: decrypt(_both, shares=_strips))
        rejects(f"{_tag}: a wrong password with the right strips does not",
                lambda: decrypt(_both, "not the password", shares=_strips[:2]))
        rejects(f"{_tag}: one strip with the password does not",
                lambda: decrypt(_both, "executor password", shares=_strips[:1]))
    # A share set for some other slot is declined before the KDF runs, so a
    # heap of the wrong strips costs nothing.
    _other_container, _other_strips = add_shamir_slot(
        encrypt(b"other", "other password", kdf_id=KDF_PBKDF2, iterations=600_000),
        "other password", 2, 3)
    _both_slot = parse_slot(parse_container(_both)[1][0])
    check("strips for a different slot are declined before any stretching",
          slot_secret_for(_both_slot, password="executor password", keyfile_bytes=None,
                          shares=_other_strips[:2], prf_output=None) is None)
    check("shares_need_password knows a 0x03 slot's strips",
          shares_need_password(_both, _strips[:2])
          and not shares_need_password(_other_container, _other_strips[:2]))
    check("inspect says both are needed, and gives the set code",
          "password and share set, both needed" in _inspect(_both)
          and f"set code    {share_set_code(_both_slot.salt)}" in _inspect(_both))
    # Enrolled beside a passphrase, then the passphrase removed: the path an
    # app takes to turn an existing backup into one that needs both.
    _plain = encrypt(_pt, "old password", kdf_id=KDF_PBKDF2, iterations=600_000)
    _added, _add_strips = add_both_slot(_plain, "old password", "executor password", 2, 3,
                                        kdf_id=KDF_PBKDF2, iterations=600_000)
    _only = remove_slot(_added, 0, unlock_password="old password")
    check("add_both_slot then remove_slot leaves a container that needs both",
          decrypt(_only, "executor password", shares=_add_strips[1:])
          == _pt and decrypt_report(_only, "executor password",
                                    shares=_add_strips[1:]).slot_table_authentic)
    rejects("and the old password no longer opens it",
            lambda: decrypt(_only, "old password"))
    # §4.4: a reader that predates §4.8 skips 0x03. Beside a passphrase slot
    # it opens as before; alone, it is refused like any other unopenable file.
    _saved = IMPLEMENTED_SLOT_TYPES
    try:
        globals()["IMPLEMENTED_SLOT_TYPES"] = _saved - {SLOT_TYPE_PASSPHRASE_AND_SHARES}
        check("a pre-§4.8 reader still opens {passphrase, 0x03} by passphrase",
              decrypt(_added, "old password") == _pt)
        rejects("a pre-§4.8 reader refuses a container whose only slot is 0x03",
                lambda: decrypt(_only, "executor password", shares=_add_strips[1:]))
    finally:
        globals()["IMPLEMENTED_SLOT_TYPES"] = _saved

    _other_code = share_set_code(bytes(range(1, 33)))
    check("a different slot salt gives a different set code", _other_code != _code)

    # --- §7 "Characters a reader ignores", and the full v2 set id -----------
    # A v2 share from a different set whose id shares only the first four
    # bytes. Its own checksum is valid, so only the set-id comparison can
    # refuse it, and it must, over all sixteen bytes.
    _near_sid = v2_sid[:SHARE_SET_ID_LEN] + bytes(b ^ 0xFF for b in v2_sid[SHARE_SET_ID_LEN:])
    _near = [encode_share_v2(Share(set_id=_near_sid, threshold=2, index=x, value=v))
             for x, v in v2_parts]
    rejects("a v2 set that matches the container's id only in its first four bytes is refused",
            lambda: combine_shares(_near[:2], expected_set_id=v2_sid))
    check("the right v2 set still passes the full comparison",
          combine_shares(v2_shares[:2], expected_set_id=v2_sid) == secret32)
    check("a v1 set is compared over its own four bytes of the wide id",
          combine_shares([encode_share(Share(set_id=share_set_id(v2_salt), threshold=2,
                                             index=x, value=v)) for x, v in v2_parts[:2]],
                         expected_set_id=v2_sid) == secret32)
    def _or_none(fn):
        # Guarded, so a regression is reported by name rather than as a crash
        # that hides which check bit (CLAUDE.md, "an unguarded call").
        try:
            return fn()
        except (KeymError, ValueError, UnicodeError):
            return None
    check("a share with a byte order mark and no-break spaces decodes",
          getattr(_or_none(lambda: decode_share_any(
              "\ufeff\u00a0" + v2_shares[0] + "\u00a0\u3000")), "index", None) == 1)
    check("a no-break space typed between share groups is ignored",
          getattr(_or_none(lambda: decode_share_any(
              v2_shares[0].replace("-", "\u00a0", 1))), "index", None) == 1)
    _body_at = len(SHARE2_PREFIX)
    _one_at = v2_shares[0].find("1", _body_at)
    if _one_at >= 0:
        rejects("U+0131 is not folded into the alphabet as I, so not as 1",
                lambda: decode_share_v2(v2_shares[0][:_one_at] + "\u0131" + v2_shares[0][_one_at + 1:]))
    rejects("a prefix spelled with U+017F is not KMSHARE2",
            lambda: decode_share_v2("KM\u017fHARE2:" + v2_shares[0][len(SHARE2_PREFIX):]))
    rejects("U+001C is a control character, not whitespace, and is refused",
            lambda: decode_share_v2(v2_shares[0] + "\x1c"))
    _arm = armor(b"KEYM\x03 not a real container but armor is armor")
    check("armor after a byte order mark and ends of U+0085 and U+00A0 decodes",
          _or_none(lambda: dearmor("\ufeff\u0085" + _arm + "\u00a0\n"))
          == b"KEYM\x03 not a real container but armor is armor")
    check("no-break spaces inside the armor body are ignored",
          _or_none(lambda: dearmor(_arm[:10] + "\u00a0" + _arm[10:]))
          == b"KEYM\x03 not a real container but armor is armor")
    rejects("U+001F at the end of armor is refused",
            lambda: dearmor(_arm + "\x1f"))
    check("armor after a byte order mark is detected as armor",
          detect("\ufeff".encode() + _arm.encode()) == "keym2-armor")
    _cont = b"KEYM\x03" + bytes(range(200))
    _p2 = encode_parts_v2(_cont, 64)
    check("KMPART2 parts round-trip", decode_parts_v2(_p2) == _cont)
    _ck = _p2[0][-1]
    _alt = _B64URL_ALPHABET[_B64URL_ALPHABET.index(_ck) ^ 1]
    try:
        decode_parts_v2([_p2[0][:-1] + _alt] + _p2[1:])
        _alt_ok = True
    except ValueError:
        _alt_ok = False
    check("a part checksum spelled with a spare bit set is not the checksum (one spelling)",
          not _alt_ok)
    try:
        decode_parts_v2([_p2[0].replace("KMPART2:1/", "KMPART2:\u0661/", 1)] + _p2[1:])
        _digit_ok = True
    except ValueError:
        _digit_ok = False
    check("a part index in Arabic-Indic digits is not a part index", not _digit_ok)
    check("parts with a byte order mark and no-break spaces reassemble",
          _or_none(lambda: decode_parts_v2(["\ufeff" + _p2[0] + "\u00a0"] + _p2[1:])) == _cont)

    # --- the slot, in a container -------------------------------------------
    for cipher_id, c_name in ((CIPHER_AES, "aes"), (CIPHER_CHACHA, "chacha"),
                              (CIPHER_CHAINED, "chained")):
        msg = b"an inheritance, in " + c_name.encode()
        base = encrypt(msg, pw, kdf_id=KDF_PBKDF2, cipher_id=cipher_id, **fast)
        enrolled, share_texts = add_shamir_slot(base, pw, 3, 5)
        opens(f"{c_name}: the passphrase still opens a container after enrolment",
              lambda: decrypt(enrolled, pw), msg)
        opens(f"{c_name}: three shares open it with no password",
              lambda: decrypt(enrolled, shares=share_texts[:3]), msg)
        opens(f"{c_name}: a different three shares open it",
              lambda: decrypt(enrolled, shares=share_texts[2:5]), msg)
        rejects(f"{c_name}: two shares",
                lambda: decrypt(enrolled, shares=share_texts[:2]))
        check(f"{c_name}: the payload was not re-encrypted by enrolment",
              enrolled.endswith(
                  base[slot_table_offset(parse_core_header(base).version)
                       + slot_len(cipher_id):]))

    # The composition the envelope exists for, exercised rather than described:
    # enrol shares holding only the password, then re-password holding only the
    # shares. Neither operation has the other's secret at any point.
    base = encrypt(b"succession", pw, kdf_id=KDF_PBKDF2, **fast)
    enrolled, share_texts = add_shamir_slot(base, pw, 2, 3)
    repassworded = rewrap_slot(enrolled, 0, None, pw2,
                               unlock_shares=share_texts[:2],
                               kdf_id=KDF_PBKDF2, **fast)
    opens("shares can re-password a slot whose password nobody has",
          lambda: decrypt(repassworded, pw2), b"succession")
    rejects("the replaced password stops working",
            lambda: decrypt(repassworded, pw))
    opens("the shares still open the re-passworded container",
          lambda: decrypt(repassworded, shares=share_texts[1:3]), b"succession")

    # Finding F8. Rewrapping writes a passphrase slot, so pointing it at the
    # share slot converts one and turns n printed papers into scrap. Refused by
    # default, because "re-password" is not a request to do that.
    refuses("rewrapping a Shamir slot without saying so",
            lambda: rewrap_slot(enrolled, 1, pw, pw2, kdf_id=KDF_PBKDF2, **fast))
    converted = rewrap_slot(enrolled, 1, pw, pw2, replace_slot_type=True,
                            kdf_id=KDF_PBKDF2, **fast)
    opens("...and does it when asked explicitly",
          lambda: decrypt(converted, pw2), b"succession")
    rejects("the shares stop working once their slot is deliberately replaced",
            lambda: decrypt(converted, shares=share_texts[:2]))

    # --- §4.4's skip rule, with a real slot type behind it for the first time
    #
    # Simulating a reader shipped before §4.6 by narrowing the implemented set.
    # The claim being tested is a data-loss claim: enrolling shares must not
    # make the container unopenable by the passphrase sitting in slot 0.
    two_slot, _ = add_shamir_slot(encrypt(b"skip me", pw, kdf_id=KDF_PBKDF2, **fast),
                                  pw, 2, 3)
    saved_types = IMPLEMENTED_SLOT_TYPES
    try:
        globals()["IMPLEMENTED_SLOT_TYPES"] = frozenset({SLOT_TYPE_PASSPHRASE})
        opens("a reader without Shamir skips the share slot and uses the passphrase",
              lambda: decrypt(two_slot, pw), b"skip me")
    finally:
        globals()["IMPLEMENTED_SLOT_TYPES"] = saved_types

    # --- §6's KDF/slot-type pairing, in both directions ----------------------
    def _prefix(slot_type: int, kdf_id: int, params: bytes) -> bytes:
        return bytes([slot_type, kdf_id, 0]) + b"\x00" * 5 + fixed_salt + params

    rejects("a passphrase slot declaring HKDF",
            lambda: parse_slot(_prefix(SLOT_TYPE_PASSPHRASE, KDF_HKDF, bytes(8))
                               + b"\x00" * 48))
    rejects("a Shamir slot declaring Argon2id",
            lambda: parse_slot(_prefix(SLOT_TYPE_SHAMIR, KDF_ARGON2ID,
                                       struct.pack(">HIBx", 1, 8, 1)) + b"\x00" * 48))
    rejects("a Shamir slot declaring PBKDF2",
            lambda: parse_slot(_prefix(SLOT_TYPE_SHAMIR, KDF_PBKDF2,
                                       struct.pack(">I4x", 1000)) + b"\x00" * 48))
    rejects("an HKDF slot with a non-zero parameter block",
            lambda: parse_slot(_prefix(SLOT_TYPE_SHAMIR, KDF_HKDF,
                                       b"\x00" * 7 + b"\x01") + b"\x00" * 48))

    # --- determinism, for the cross-implementation comparison ----------------
    fixed_secret = bytes(range(100, 132))
    fixed_coeffs = bytes(range(64))
    twice_shamir = [
        build_shamir_slot(CoreHeader(cipher_id=CIPHER_AES), fixed_mk, 3, 5,
                          salt=fixed_salt, share_secret=fixed_secret,
                          coefficients=fixed_coeffs)
        for _ in range(2)
    ]
    check("explicit secret and coefficients give byte-identical slots and shares",
          twice_shamir[0] == twice_shamir[1])
    check("a share set does not repeat itself by default",
          build_shamir_slot(CoreHeader(cipher_id=CIPHER_AES), fixed_mk, 3, 5)[1]
          != build_shamir_slot(CoreHeader(cipher_id=CIPHER_AES), fixed_mk, 3, 5)[1])

    check("a share is recognised as a share and not as a container",
          detect(text.encode()) == "keym2-share")

    # --- §4.7, the passkey slot ---------------------------------------------
    fixed_prf = bytes(range(200, 232))
    other_prf = bytes(range(1, 33))

    # The derived salt, which is the whole of what replaced a stored field.
    check("the PRF salt is derived deterministically from the slot salt",
          derive_prf_salt(fixed_salt) == derive_prf_salt(fixed_salt))
    check("a different slot salt gives a different PRF salt",
          derive_prf_salt(fixed_salt) != derive_prf_salt(bytes(32)))
    check("the PRF salt is 32 bytes",
          len(derive_prf_salt(fixed_salt)) == PRF_OUTPUT_LEN)
    # The derivation must actually transform. "Simplifying" it to return
    # slot_salt would hand the authenticator a value that is stored in the file
    # and look entirely reasonable doing it.
    check("the derived PRF salt is not the slot salt passed through",
          derive_prf_salt(fixed_salt) != fixed_salt)

    # Domain separation, a third time: one 32-byte value must not reach the same
    # slot key through two different doors.
    check("a PRF output and a share secret of the same bytes give different inputs",
          build_passkey_input(fixed_prf) != build_shamir_input(fixed_prf))

    refuses("a PRF output that is not 32 bytes",
            lambda: build_passkey_input(fixed_prf[:31]))
    refuses("a slot salt that is not 32 bytes",
            lambda: derive_prf_salt(fixed_salt[:31]))

    # §6's pairing, refused before any KDF runs.
    rejects("a passkey slot declaring PBKDF2",
            lambda: parse_slot(_prefix(SLOT_TYPE_PASSKEY_PRF, KDF_PBKDF2,
                                       struct.pack(">I4x", 1_000_000)) + b"\x00" * 48))
    rejects("a passkey slot declaring Argon2id",
            lambda: parse_slot(_prefix(SLOT_TYPE_PASSKEY_PRF, KDF_ARGON2ID,
                                       struct.pack(">IHBx", 65536, 3, 4)) + b"\x00" * 48))

    # Round trip, on a container that already has a passphrase — the only way
    # §4.7 permits a passkey slot to exist at all.
    # v3 explicitly, for the same reason the determinism block states its
    # version: the two removals below pass an unlock secret, which v3 §5.3
    # requires and v2 rejects outright. Left on the default this region raises
    # the moment the default is anything but v3, and a suite that dies prints no
    # failing checks — the failure would look like nothing happening.
    pk_base = encrypt(b"opened by a passkey", pw, kdf_id=KDF_PBKDF2,
                      version=VERSION_V3, **fast)
    pk_container = add_passkey_slot(pk_base, pw, fixed_prf)
    check("a passkey slot opens the container with its PRF output",
          decrypt(pk_container, prf_output=fixed_prf) == b"opened by a passkey")
    check("the password that was already there still opens it",
          decrypt(pk_container, pw) == b"opened by a passkey")
    rejects("the wrong PRF output",
            lambda: decrypt(pk_container, prf_output=other_prf))
    rejects("a PRF output offered to a container with no passkey slot",
            lambda: decrypt(pk_base, prf_output=fixed_prf))
    check("a passkey slot adds exactly one slot",
          len(parse_container(pk_container)[1])
          == len(parse_container(pk_base)[1]) + 1)
    check("the payload was not re-encrypted",
          parse_container(pk_container)[2] == parse_container(pk_base)[2])

    # §4.7's normative rule, from both directions that could reach it.
    #
    # The secret is supplied because these containers are v3 now, and §5.3 makes
    # any slot-table edit need one. Without it the first check would still pass
    # and would no longer be testing §4.7 at all — `remove_slot` would refuse
    # for want of a secret, long before it got as far as noticing that the edit
    # would leave a container only a passkey opens.
    refuses("removing the last non-passkey slot",
            lambda: remove_slot(pk_container, 0, unlock_password=pw))
    check("removing the passkey slot itself is fine",
          len(parse_container(remove_slot(pk_container, 1, unlock_password=pw))[1]) == 1)

    # Determinism, for the cross-implementation comparison.
    check("an explicit salt gives a byte-identical passkey slot",
          build_passkey_slot(CoreHeader(cipher_id=CIPHER_AES), fixed_mk,
                             fixed_prf, salt=fixed_salt)
          == build_passkey_slot(CoreHeader(cipher_id=CIPHER_AES), fixed_mk,
                                fixed_prf, salt=fixed_salt))
    check("a passkey slot does not repeat itself by default",
          build_passkey_slot(CoreHeader(cipher_id=CIPHER_AES), fixed_mk, fixed_prf)
          != build_passkey_slot(CoreHeader(cipher_id=CIPHER_AES), fixed_mk, fixed_prf))
    check("a passkey slot is the same length as every other slot",
          len(build_passkey_slot(CoreHeader(cipher_id=CIPHER_AES), fixed_mk,
                                 fixed_prf, salt=fixed_salt))
          == slot_len(CIPHER_AES))

    # --- the CLI's handling of secrets on disk and in argv -------------------
    #
    # Placed above the summary deliberately. An earlier test in this project was
    # appended below `process.exit(1)`, printed FAIL and exited 0 — unreachable
    # code that read as a passing suite.

    # Armor decoding must be exactly as strict as the browser's. Python's
    # default b64 decoder *discards* characters outside the alphabet, so
    # `keym2:AAAA!!!!BBBB` used to come back as six bytes here while
    # `dearmorKeym2` threw. A reference that accepts more than the
    # implementation it checks cannot detect the implementation being too lax.
    #
    # Every rejection probe below is chosen so the *lax* decoder accepts it. `keym2:AA*A`
    # was the first attempt and proved nothing: discarding the `*` leaves three
    # characters, so the old decoder rejected it too — on length, never on
    # validation. A negative control caught that; the cases below leave a
    # legal-length body behind after the junk is discarded, which is the only
    # shape that separates the two decoders.
    rejects("armor with characters outside the alphabet",
            lambda: dearmor("keym2:AAAA!!!!BBBB"))
    rejects("armor with interleaved junk that leaves a legal length",
            lambda: dearmor("keym2:AA!!AA!!"))
    rejects("armor with junk before the body", lambda: dearmor("keym2:$$$$AAAA"))
    # The stricter decoder must not break the promise RECOVERY.md makes: a
    # backup stored in a notes app or printed comes back line-wrapped, and
    # those newlines are stripped before validation rather than rejected by it.
    check("line-wrapped armor still decodes",
          dearmor("keym2:AAAA\n++++\nBBBB") == bytes.fromhex("000000fbefbe041041"))
    # The other half: everything the browser accepts must still decode, and to
    # the same bytes. `atob` is reached through a `-_` → `+/` rewrite, so both
    # alphabets are legal there and must be legal here.
    check("armor accepts the urlsafe alphabet",
          dearmor("keym2:abc-_123") == bytes.fromhex("69b73eff5db7"))
    check("armor accepts the standard alphabet, as the browser does",
          dearmor("keym2:AAAA++++BBBB") == bytes.fromhex("000000fbefbe041041"))
    check("armor accepts a standard-alphabet slash, as the browser does",
          dearmor("keym2:AAAA//AA") == bytes.fromhex("000000fff000"))

    # `--out` must not leave a secret world-readable. The decrypt path
    # writes the plaintext through this helper, so on a shared machine the mode
    # is the only thing between an heir's seed phrase and every other account.
    import stat as _stat
    import tempfile as _tempfile
    import shutil

    with _tempfile.TemporaryDirectory() as _d:
        _fresh = os.path.join(_d, "fresh.txt")
        with open_private(_fresh) as _fh:
            _fh.write(b"seed phrase")
        _mode = _stat.S_IMODE(os.stat(_fresh).st_mode)
        check("a new --out file is not readable by group or other",
              _mode & 0o077 == 0)
        check("a new --out file is still readable by its owner", _mode & 0o400 != 0)
        check("open_private actually wrote the bytes",
              open(_fresh, "rb").read() == b"seed phrase")

        # O_CREAT's mode is ignored when the path already exists, so without the
        # fchmod this case keeps whatever bits were there. Decrypting twice to
        # the same filename is the ordinary way to hit it.
        _existing = os.path.join(_d, "existing.txt")
        open(_existing, "wb").write(b"old")
        os.chmod(_existing, 0o644)
        check("the 0644 precondition really was set",
              _stat.S_IMODE(os.stat(_existing).st_mode) == 0o644)
        with open_private(_existing) as _fh:
            _fh.write(b"new plaintext")
        check("an existing world-readable --out file is narrowed, not left alone",
              _stat.S_IMODE(os.stat(_existing).st_mode) & 0o077 == 0)

        # A pre-existing file that belongs to another user is theirs, and
        # O_NOFOLLOW says nothing about it. Only root can stage one, so this
        # runs where it can and says so where it cannot.
        _foreign = os.path.join(_d, "foreign.txt")
        open(_foreign, "wb").write(b"theirs")
        _staged = False
        if hasattr(os, "chown") and hasattr(os, "geteuid"):
            try:
                os.chown(_foreign, 65534, 65534)
                _staged = os.stat(_foreign).st_uid != os.geteuid()
            except OSError:
                _staged = False
        if _staged:
            _refused = False
            try:
                with open_private(_foreign) as _fh:
                    _fh.write(b"mine")
            except UsageError as _e:
                _refused = "another user" in str(_e)
            check("a --out file owned by another user is refused", _refused)
            check("and is left exactly as it was",
                  open(_foreign, "rb").read() == b"theirs")
        else:
            print("  skip a --out file owned by another user (cannot stage one here)")

        # A named pipe needs no privilege to plant and is neither a symlink
        # nor a file another user owns, so it passed every check above and
        # delivered the plaintext to whoever was reading it. Two shapes: with
        # nobody reading, the open must fail rather than block the tool for
        # ever; with a reader waiting, the open succeeds and fstat has to be
        # the thing that refuses, before any byte reaches the pipe.
        if hasattr(os, "mkfifo"):
            _pipe = os.path.join(_d, "pipe.txt")
            os.mkfifo(_pipe)
            _refused = False
            try:
                with open_private(_pipe) as _fh:
                    _fh.write(b"seed phrase")
            except UsageError as _e:
                _refused = "not a regular file" in str(_e)
            check("a --out that is a pipe with no reader is refused, not waited on",
                  _refused)

            # The read end is opened here, non-blocking, before open_private
            # runs. A reader thread raced it: when open_private won, it saw no
            # reader and refused, and the thread then waited for a writer that
            # never came. Opened first, the reader is certain to be there.
            _rfd = os.open(_pipe, os.O_RDONLY | os.O_NONBLOCK)
            _refused = False
            try:
                with open_private(_pipe) as _fh:
                    _fh.write(b"seed phrase")
            except UsageError as _e:
                _refused = "not a regular file" in str(_e)
            # With the writer closed, an empty read is end of file. A byte here
            # is a leak, and EAGAIN means the refused descriptor stayed open.
            try:
                _got = os.read(_rfd, 64)
            except BlockingIOError:
                _got = None
            finally:
                os.close(_rfd)
            check("a --out that is a pipe someone is reading is refused", _refused)
            check("and the reader received nothing", _got == b"")
        else:
            print("  skip a --out that is a pipe (no mkfifo here)")

        # /dev/null is a character device: not a regular file, but only root
        # can create one, so it must stay usable as a throwaway --out.
        #
        # The device's mode is recorded before its first use, here, and put
        # back in a finally whatever happened. The old open_private ran
        # `fchmod(fd, 0o600)` on any file it opened, and as root that succeeds
        # on /dev/null and leaves it unusable by everyone else on the machine.
        # This is the earliest place the device is used, so it is the only
        # place a "mode unchanged" check can be made to mean something.
        _devnull_mode0 = None
        if os.path.exists(os.devnull) and os.name == "posix":
            _devnull_mode0 = os.stat(os.devnull).st_mode
            _fchmods = []
            _real_fchmod = getattr(os, "fchmod", None)
            _ok = False
            try:
                if _real_fchmod is not None:
                    def _spy_fchmod(fd, mode):
                        _fchmods.append((os.fstat(fd).st_mode, mode))
                        return _real_fchmod(fd, mode)  # really done, so root sees it
                    os.fchmod = _spy_fchmod
                try:
                    with open_private(os.devnull) as _fh:
                        _fh.write(b"discard")
                    _ok = True
                except UsageError:
                    _ok = False
                finally:
                    if _real_fchmod is not None:
                        os.fchmod = _real_fchmod
                _devnull_mode1 = os.stat(os.devnull).st_mode
            finally:
                if os.stat(os.devnull).st_mode != _devnull_mode0:
                    try:
                        os.chmod(os.devnull, _stat.S_IMODE(_devnull_mode0))
                    except OSError:
                        pass
            check("--out /dev/null still works", _ok)
            # As root this fails against the old fchmod, because the mode really
            # changes. As anyone else the old fchmod was refused by the kernel
            # and the mode stayed, so this alone proves nothing there; the
            # next check does not depend on privilege.
            check("--out /dev/null leaves the device's mode as it was",
                  _devnull_mode1 == _devnull_mode0)
            check("and never asks for a mode change on a character device",
                  not any(_stat.S_ISCHR(m) for m, _mode in _fchmods))

    # Key material passed as an argument is in the shell history and was in the
    # process list. --password has said so since keym.py; a share and a PRF
    # output open the container just as directly and said nothing.
    import io as _io
    import contextlib as _contextlib

    def _warns_for(**kw) -> str:
        fields = {"shares": None, "prf_output": None}
        fields.update(kw)
        ns = argparse.Namespace(**fields)
        buf = _io.StringIO()
        with _contextlib.redirect_stderr(buf):
            warn_argv_secrets(ns)
        return buf.getvalue()

    check("--share on the command line warns", "--share" in _warns_for(shares=["KMSHARE1:x"]))
    check("--prf-output on the command line warns",
          "--prf-output" in _warns_for(prf_output="ab12"))
    check("the share warning points at the file-based alternative",
          "--shares-from" in _warns_for(shares=["KMSHARE1:x"]))
    # No secret, no warning — otherwise the warning is noise and gets ignored
    # on the run where it matters.
    check("no warning when neither was passed", _warns_for() == "")
    # The conformance-only inputs are the key material itself.
    check("--master-key on the command line warns",
          "--master-key" in _warns_for(master_key="00"))
    check("--share-secret on the command line warns",
          "--share-secret" in _warns_for(share_secret="00"))
    check("--share-coefficients on the command line warns",
          "--share-coefficients" in _warns_for(share_coefficients="00"))

    # The writer refuses an empty password; the reader does not, because a
    # container written with one elsewhere still has to open.
    _refused = False
    try:
        with _contextlib.redirect_stderr(_io.StringIO()):
            resolve_password("", confirm=True)
    except UsageError as _e:
        _refused = "empty password" in str(_e)
    check("encrypt refuses an empty password", _refused)
    with _contextlib.redirect_stderr(_io.StringIO()):
        check("decrypt still accepts an empty password",
              resolve_password("", confirm=False) == "")

    # A mistyped hex argument is a usage error with the flag's name in it,
    # not the "internal error" message reserved for this file's own bugs.
    check("hex_arg decodes a hex argument", hex_arg("--salt", "00ff") == b"\x00\xff")
    check("hex_arg treats an absent argument as None",
          hex_arg("--salt", None) is None and hex_arg("--salt", "") is None)
    _refused = False
    try:
        hex_arg("--salt", "zz")
    except UsageError as _e:
        _refused = "--salt" in str(_e)
    check("a mistyped hex argument names its flag as a usage error", _refused)

    # --- the CLI's own loader: what every command that reads a container
    # does with the file it is handed. Driven through main() rather than the
    # library, because the defects were all in main(): `inspect` refused a
    # self-extracting page that `decrypt` opened, `split` cut the HTML into
    # parts without noticing, and a page missing its END marker, the one
    # file an heir was left, edited once in a decade, escaped as a bare
    # ValueError and printed "internal error" with exit 2.
    def _cli(argv: list[str]) -> tuple:
        """
        (exit code, stdout, stderr), with a crash returned as the exception's
        type name in place of the code. Returned rather than raised because a
        crash *is* the defect under test here, and an unguarded one would abort
        the selftest instead of failing the one check that names it.
        """
        out, err = _io.StringIO(), _io.StringIO()
        try:
            with _contextlib.redirect_stdout(out), _contextlib.redirect_stderr(err):
                code = main(argv)
        except Exception as exc:  # deliberately broad: see the docstring
            return type(exc).__name__, out.getvalue(), err.getvalue()
        return code, out.getvalue(), err.getvalue()

    with _tempfile.TemporaryDirectory() as _d:
        _page = os.path.join(_d, "backup.html")
        open(_page, "wb").write(embedded)
        _code, _out, _err = _cli(["inspect", "--in", _page])
        check("inspect reads a self-extracting page",
              _code == 0 and _out.startswith("KEYM v") and "slots       1" in _out)
        # A shares file saved in a legacy encoding — Notepad, an accented name
        # in a "#" comment — used to escape as a UnicodeDecodeError and print
        # the message reserved for bugs. The shares are wrong for this
        # container, so the answer is an ordinary refusal, not a crash.
        _latin = os.path.join(_d, "shares.txt")
        open(_latin, "wb").write("# for Ren\xe9\nKMSHARE1:x\n".encode("latin-1"))
        _code, _out, _err = _cli(
            ["decrypt", "--in", _page, "--shares-from", _latin, "--password", "x"])
        check("a shares file in a legacy encoding is an ordinary refusal, not a crash",
              _code == 1 and "internal error" not in _err
              and "UnicodeDecodeError" not in str(_code))
        _code, _out, _err = _cli(["split", "--in", _page])
        check("split reads the container out of a page, not the page itself",
              _code == 0 and decode_parts_any(
                  [ln for ln in _out.splitlines() if ln and not ln.startswith("#")]
              ) == subset)

        # §7.3 "Symbol size", through the CLI: KMPART2 by default, every line
        # inside a version-25 level-M symbol, --v1 for the old envelope, and
        # the old --v2 flag still accepted rather than an error.
        _blob = os.path.join(_d, "big.keym")
        open(_blob, "wb").write(os.urandom(6000))
        _code, _out, _err = _cli(["split", "--in", _blob])
        _lines = [ln for ln in _out.splitlines() if ln and not ln.startswith("#")]
        check("split writes KMPART2 by default, each part inside a version-25 symbol",
              _code == 0 and len(_lines) > 1 and all(ln.startswith(PART2_PREFIX) for ln in _lines)
              and max(len(ln) for ln in _lines) <= PAPER_QR_MAX_BYTES)
        _code, _out, _err = _cli(["split", "--in", _blob, "--v1"])
        _lines = [ln for ln in _out.splitlines() if ln and not ln.startswith("#")]
        check("split --v1 writes KMPART1, also inside a version-25 symbol",
              _code == 0 and all(ln.startswith(PART_PREFIX) for ln in _lines)
              and max(len(ln) for ln in _lines) <= PAPER_QR_MAX_BYTES)
        _code, _out, _err = _cli(["split", "--in", _blob, "--v2"])
        check("split --v2 is still accepted", _code == 0 and PART2_PREFIX in _out)

        # §7's line rule at the two entry points an heir uses, not only in
        # text_lines: CR-only and CRLF files with a "#" first line, holding
        # characters §7 ignores inside a line (U+2028, U+0085).
        _enr, _strips = add_shamir_slot(
            encrypt(b"one line rule", pw, kdf_id=KDF_PBKDF2, **fast), pw, 2, 3)
        _cont = os.path.join(_d, "lines.keym")
        open(_cont, "wb").write(_enr)
        _sh = [_strips[0][:20] + "\u2028" + _strips[0][20:],
               _strips[1][:30] + "\u0085" + _strips[1][30:]]
        _parts = encode_parts_v2(_enr, 64)
        _parts[0] = _parts[0][:20] + "\u2028" + _parts[0][20:]
        _parts[-1] = _parts[-1][:15] + "\u0085" + _parts[-1][15:]
        for _eol, _name in (("\r", "CR-only"), ("\r\n", "CRLF")):
            _sf = os.path.join(_d, f"shares-{len(_eol)}.txt")
            with open(_sf, "w", encoding="utf-8", newline="") as _fh:
                _fh.write(_eol.join(["# strips 1 and 2", *_sh, ""]))
            _back = os.path.join(_d, f"lines-{len(_eol)}.out")
            _code, _out, _err = _cli(["decrypt", "--in", _cont, "--shares-from", _sf,
                                      "--out", _back])
            check(f"--shares-from reads a {_name} file whose shares hold U+2028 and U+0085",
                  _code == 0 and os.path.exists(_back)
                  and open(_back, "rb").read() == b"one line rule")
            _pf = os.path.join(_d, f"parts-{len(_eol)}.txt")
            with open(_pf, "w", encoding="utf-8", newline="") as _fh:
                _fh.write(_eol.join(["# parts", *_parts, ""]))
            _joined = os.path.join(_d, f"joined-{len(_eol)}.keym")
            _code, _out, _err = _cli(["join", "--in", _pf, "--out", _joined])
            check(f"join reads a {_name} file whose parts hold U+2028 and U+0085",
                  _code == 0 and os.path.exists(_joined)
                  and open(_joined, "rb").read() == _enr)

        # The marker an editor is likeliest to eat: the END one sits after the
        # armor, where a "trailing garbage" clean-up lands.
        _noend = os.path.join(_d, "noend.html")
        open(_noend, "wb").write(embedded.replace(SELFEXTRACT_END.encode(), b""))
        for _argv, _what in (
            (["decrypt", "--in", _noend, "--password", pw,
              "--out", os.path.join(_d, "never.bin")], "decrypt"),
            (["inspect", "--in", _noend], "inspect"),
        ):
            _code, _out, _err = _cli(_argv)
            check(f"{_what} on a page missing its END marker exits 1, not "
                  f"{_code if isinstance(_code, str) else 'a crash'}",
                  _code == 1)
            check(f"{_what} names the missing marker and the file",
                  SELFEXTRACT_END in _err and "noend.html" in _err
                  and "internal error" not in _err)

        # A binary blob where text was promised. The old path called
        # data.decode() bare, and UnicodeDecodeError is not a KeymError.
        _blob = os.path.join(_d, "blob.bin")
        open(_blob, "wb").write(b"\xff\xfe" * 16)
        for _argv, _what in (
            (["embed", "--in", _blob, "--armor"], "embed"),
            (["split", "--in", _blob, "--armor"], "split"),
            (["add-passkey", "--in", _blob, "--armor", "--password", pw,
              "--prf-output", "00" * 32, "--out", os.path.join(_d, "never.keym")],
             "add-passkey"),
        ):
            _code, _out, _err = _cli(_argv)
            check(f"{_what} --armor on a binary blob exits 1, not "
                  f"{_code if isinstance(_code, str) else 'a crash'}",
                  _code == 1)
            check(f"{_what} says the blob is not UTF-8 text, not that decryption failed",
                  "UTF-8" in _err and "blob.bin" in _err
                  and "decryption failed" not in _err)

        # Text that is not armor, handed to a command that decrypts nothing.
        _junk = os.path.join(_d, "junk.txt")
        open(_junk, "w").write("this is not a container\n")
        _code, _out, _err = _cli(["split", "--in", _junk, "--armor"])
        check("split --armor on plain text does not report a decryption failure",
              _code == 1 and "decryption failed" not in _err and "junk.txt" in _err)

        # A mistyped --key-file is as ordinary as a mistyped --in, and was
        # answered with "No such file or directory" and no path.
        _code, _out, _err = _cli(["decrypt", "--in", _page, "--password", pw,
                                  "--key-file", os.path.join(_d, "no-such.key"),
                                  "--out", os.path.join(_d, "never.bin")])
        check("a missing --key-file is named by path",
              _code == 1 and "no-such.key" in _err and "internal error" not in _err)

    # --- S-07: `--out` is never one of the command's own inputs, and a write is
    # all-or-nothing. Before this, `decrypt --in X --out X` replaced the
    # container with its plaintext and exited 0, and a write that failed
    # part-way through `add-shares --in X --out X` left the only container as a
    # fragment. Every assertion here is on bytes and on the directory listing,
    # because an exit code says nothing about what is left on the disk.
    _s7_plain = bytes(range(256)) + b"tail" * 11
    _s7_ct = encrypt(_s7_plain, pw, kdf_id=KDF_PBKDF2, cipher_id=CIPHER_AES, **fast)
    _s7_parts = encode_parts_v2(subset, 64)
    _s7_parts_text = "".join(
        f"# part {i} of {len(_s7_parts)}\n{p}\n" for i, p in enumerate(_s7_parts, 1)
    ).encode()
    _s7_wav = pcm16_wav(embed_audio(carrier_pcm, subset), 8000, 2)
    # (input bytes, argv for a given --in and --out). Every command that takes
    # both. encrypt runs at the policy minimum so the controls stay quick.
    _s7_cmds = {
        "encrypt": (_s7_plain, lambda i, o: [
            "encrypt", "--password", pw, "--kdf", "pbkdf2", "--iterations", "600000",
            "--in", i, "--out", o]),
        "decrypt": (_s7_ct, lambda i, o: ["decrypt", "--password", pw, "--in", i, "--out", o]),
        "split": (subset, lambda i, o: ["split", "--in", i, "--out", o]),
        "join": (_s7_parts_text, lambda i, o: ["join", "--in", i, "--out", o]),
        "extract": (embedded, lambda i, o: ["extract", "--in", i, "--out", o]),
        "unpack-audio": (_s7_wav, lambda i, o: ["unpack-audio", "--in", i, "--out", o]),
        "embed": (subset, lambda i, o: ["embed", "--in", i, "--out", o]),
        "add-shares": (subset, lambda i, o: [
            "add-shares", "--password", pw, "--in", i, "--out", o,
            "--threshold", "2", "--shares", "3"]),
        "add-passkey": (subset, lambda i, o: [
            "add-passkey", "--password", pw, "--prf-output", "11" * 32,
            "--in", i, "--out", o]),
    }

    def _s7_ls(directory: str) -> list:
        return sorted(os.listdir(directory))

    def _s7_alias_spellings(directory: str) -> list:
        """(label, --in, --out) for one input file, every way of naming it twice."""
        real = os.path.join(directory, "in.dat")
        sym = os.path.join(directory, "via.sym")
        hard = os.path.join(directory, "via.hard")
        cases = [
            ("same path", real, real),
            ("absolute --in, relative --out", real, "in.dat"),
            ("relative --in, absolute --out", "in.dat", real),
        ]
        try:
            os.symlink("in.dat", sym)
            cases += [("symlink to the input", real, sym),
                      ("--in through a symlink", sym, real)]
        except (OSError, NotImplementedError, AttributeError):
            print("  skip --out as a symlink to --in (cannot make one here)")
        try:
            os.link(real, hard)
            cases.append(("hard link to the input", real, hard))
        except (OSError, NotImplementedError, AttributeError):
            print("  skip --out as a hard link to --in (cannot make one here)")
        return cases

    def _s7_in_dir(directory: str, argv_fn, data: bytes) -> list:
        """Run each spelling in its own fresh directory; return what went wrong."""
        problems = []
        _cwd = os.getcwd()

        def fresh(n: int) -> str:
            sub_dir = os.path.join(directory, f"case-{n}")
            os.mkdir(sub_dir)
            with open(os.path.join(sub_dir, "in.dat"), "wb") as fh:
                fh.write(data)
            return sub_dir

        for n in range(len(_s7_alias_spellings(fresh(-1)))):
            sub_dir = fresh(n)
            label, in_arg, out_arg = _s7_alias_spellings(sub_dir)[n]
            before = _s7_ls(sub_dir)
            ino = os.stat(os.path.join(sub_dir, "in.dat")).st_ino
            try:
                os.chdir(sub_dir)
                _code, _out, _err = _cli(argv_fn(in_arg, out_arg))
            finally:
                os.chdir(_cwd)
            if _code != 1:
                problems.append(f"{label}: exit {_code}")
            elif "same file" not in _err:
                problems.append(f"{label}: no same-file message")
            if open(os.path.join(sub_dir, "in.dat"), "rb").read() != data:
                problems.append(f"{label}: input bytes changed")
            if os.stat(os.path.join(sub_dir, "in.dat")).st_ino != ino:
                problems.append(f"{label}: input was replaced")
            if _s7_ls(sub_dir) != before:
                problems.append(f"{label}: directory is now {_s7_ls(sub_dir)}")
            if _out:
                problems.append(f"{label}: wrote to stdout")
        return problems

    with _tempfile.TemporaryDirectory() as _d:
        for _name, (_data, _argv) in _s7_cmds.items():
            _sub = os.path.join(_d, f"alias-{_name}")
            os.mkdir(_sub)
            _problems = _s7_in_dir(_sub, _argv, _data)
            check(f"{_name} refuses --out naming its --in (same path, relative vs "
                  f"absolute, symlink, hard link) and leaves the input byte-identical"
                  f"{'' if not _problems else ' (' + '; '.join(_problems) + ')'}",
                  not _problems)

        # Everything else the command reads is an input too. A key file is often
        # the only copy; overwriting it with the output destroys the means of
        # opening the container that was just written.
        _s7_aux_cases = []
        for _name in ("encrypt", "decrypt", "add-shares", "add-passkey"):
            _data, _argv = _s7_cmds[_name]
            _s7_aux_cases.append((f"{_name} --key-file", _name, _data, _argv, "--key-file"))
        _s7_aux_cases.append(("decrypt --shares-from", "decrypt", _s7_ct, _s7_cmds["decrypt"][1],
                              "--shares-from"))
        for _label, _name, _data, _argv, _flag in _s7_aux_cases:
            _sub = os.path.join(_d, f"aux-{_label.replace(' ', '-')}")
            os.mkdir(_sub)
            _inp = os.path.join(_sub, "in.dat")
            _aux = os.path.join(_sub, "aux.dat")
            _aux_bytes = b"\x07key material that must survive\n" * 4
            open(_inp, "wb").write(_data)
            open(_aux, "wb").write(_aux_bytes)
            _before = _s7_ls(_sub)
            _code, _out, _err = _cli(_argv(_inp, _aux) + [_flag, _aux])
            check(f"{_label} naming --out is refused and the file is left as it was",
                  _code == 1 and "same file" in _err and _flag in _err
                  and open(_aux, "rb").read() == _aux_bytes
                  and open(_inp, "rb").read() == _data
                  and _s7_ls(_sub) == _before)

        # `decrypt --out X < X`: standard input is the input when there is no --in.
        _sub = os.path.join(_d, "stdin-redirect")
        os.mkdir(_sub)
        _inp = os.path.join(_sub, "in.dat")
        open(_inp, "wb").write(_s7_ct)
        import subprocess as _subprocess
        with open(_inp, "rb") as _stdin:
            _proc = _subprocess.run(
                [sys.executable, os.path.abspath(__file__), "decrypt", "--password", pw,
                 "--out", _inp],
                stdin=_stdin, capture_output=True, timeout=120)
        check("decrypt --out X < X is refused and X is left as it was",
              _proc.returncode == 1 and b"redirected" in _proc.stderr
              and open(_inp, "rb").read() == _s7_ct and _s7_ls(_sub) == ["in.dat"])

        # The refusal must not catch what is fine: a different file, an
        # existing different file (replaced and narrowed), and a device.
        _sub = os.path.join(_d, "fine")
        os.mkdir(_sub)
        _inp = os.path.join(_sub, "in.dat")
        _other = os.path.join(_sub, "other.dat")
        open(_inp, "wb").write(_s7_ct)
        open(_other, "wb").write(b"old contents")
        os.chmod(_other, 0o644)
        _code, _out, _err = _cli(["decrypt", "--password", pw, "--in", _inp, "--out", _other])
        check("a different existing --out is replaced with the output",
              _code == 0 and open(_other, "rb").read() == _s7_plain
              and open(_inp, "rb").read() == _s7_ct)
        check("and is narrowed to 0600, with no temporary file left",
              _stat.S_IMODE(os.stat(_other).st_mode) & 0o077 == 0
              and _s7_ls(_sub) == ["in.dat", "other.dat"])
        _code, _out, _err = _cli(["decrypt", "--password", pw, "--in", _inp,
                                  "--out", os.path.join(_sub, "fresh.dat")])
        check("a new --out beside the input is still written",
              _code == 0 and open(os.path.join(_sub, "fresh.dat"), "rb").read() == _s7_plain)
        if _devnull_mode0 is not None:
            try:
                _code, _out, _err = _cli(["decrypt", "--password", pw, "--in", _inp,
                                          "--out", os.devnull])
                _devnull_mode2 = os.stat(os.devnull).st_mode
            finally:
                if os.stat(os.devnull).st_mode != _devnull_mode0:
                    try:
                        os.chmod(os.devnull, _stat.S_IMODE(_devnull_mode0))
                    except OSError:
                        pass
            check("--out /dev/null with a real --in still works", _code == 0)
            check("and the CLI too leaves the device's mode as it was",
                  _devnull_mode2 == _devnull_mode0)

        # --- the write itself is atomic -----------------------------------
        def _s7_snapshot(path: str) -> tuple:
            st = os.stat(path)
            return (open(path, "rb").read(), st.st_ino, _stat.S_IMODE(st.st_mode))

        _sub = os.path.join(_d, "atomic")
        os.mkdir(_sub)
        _target = os.path.join(_sub, "target.keym")
        open(_target, "wb").write(b"the only copy" * 50)
        _snap = _s7_snapshot(_target)
        _listing = _s7_ls(_sub)

        def _fails_midway(exc: BaseException) -> bool:
            try:
                with open_private(_target) as _fh:
                    _fh.write(b"half of the new bytes")
                    raise exc
            except type(exc):
                return True
            return False

        check("a write that fails part-way leaves an existing target as it was",
              _fails_midway(OSError(errno.ENOSPC, "No space left on device"))
              and _s7_snapshot(_target) == _snap)
        check("and leaves no temporary file behind", _s7_ls(_sub) == _listing)
        check("an interrupt part-way (Ctrl-C) leaves the target as it was",
              _fails_midway(KeyboardInterrupt()) and _s7_snapshot(_target) == _snap
              and _s7_ls(_sub) == _listing)

        _absent = os.path.join(_sub, "absent.keym")
        try:
            with open_private(_absent) as _fh:
                _fh.write(b"never finished")
                raise OSError(errno.ENOSPC, "No space left on device")
        except OSError:
            pass
        check("a failed write to a path with nothing there creates nothing",
              not os.path.exists(_absent) and _s7_ls(_sub) == _listing)

        # The failure can also be at the end: the bytes are all written and the
        # sync or the rename fails. Same requirement.
        for _what in ("fsync", "replace"):
            _real = getattr(os, _what)

            def _broken(*_a, _what=_what, **_k):
                raise OSError(errno.EIO, f"injected {_what} failure")

            setattr(os, _what, _broken)
            try:
                with open_private(_target) as _fh:
                    _fh.write(b"complete new bytes")
                _raised = False
            except (OSError, UsageError):
                _raised = True
            finally:
                setattr(os, _what, _real)
            check(f"a failing {_what} is reported, the target is unchanged and no "
                  f"temporary file is left",
                  _raised and _s7_snapshot(_target) == _snap and _s7_ls(_sub) == _listing)

        # A rename that cannot be done, such as onto a file that is bind-mounted
        # over (EBUSY): it fails closed, naming the path and the reason, and does
        # not fall back to writing into the file in place. A real bind mount
        # needs root and CAP_SYS_ADMIN, so the errno is injected here.
        _real_replace = os.replace

        def _busy(*_a, **_k):
            raise OSError(errno.EBUSY, os.strerror(errno.EBUSY))

        os.replace = _busy
        _msg = ""
        try:
            with open_private(_target) as _fh:
                _fh.write(b"complete new bytes")
        except UsageError as _e:
            _msg = str(_e)
        finally:
            os.replace = _real_replace
        check("a target that cannot be renamed over is refused with its path and "
              "reason, and is not written in place",
              _target in _msg and "busy" in _msg.lower() and "bind mount" in _msg
              and _s7_snapshot(_target) == _snap and _s7_ls(_sub) == _listing)

        # An unwritable directory around a writable file: the message names the
        # directory, because that, not the file, is what has to change. Root
        # ignores directory permissions, so the failure is injected where the
        # temporary file is created.
        _real_open = os.open

        def _no_temp(p, flags, *a, **k):
            if os.path.basename(str(p)).endswith(".tmp"):
                raise OSError(errno.EACCES, os.strerror(errno.EACCES))
            return _real_open(p, flags, *a, **k)

        os.open = _no_temp
        _msg = ""
        try:
            with open_private(_target) as _fh:
                _fh.write(b"x")
        except UsageError as _e:
            _msg = str(_e)
        finally:
            os.open = _real_open
        check("a writable file in an unwritable directory is refused naming the "
              "directory as the cause",
              f"the directory {_sub}" in _msg and "must be writable" in _msg
              and _s7_snapshot(_target) == _snap and _s7_ls(_sub) == _listing)

        # The same failure for a file that does not exist yet. Nothing there
        # can be "writable even when the directory is not", so the message must
        # say that the directory could not be written and the new file was not
        # created, and must not talk about replacing a file or about a
        # temporary file.
        _newfile = os.path.join(_sub, "does-not-exist-yet.dat")
        for _errno in (errno.EACCES, errno.EPERM, errno.EROFS):
            def _no_new_temp(p, flags, *a, _errno=_errno, **k):
                if os.path.basename(str(p)).endswith(".tmp"):
                    raise OSError(_errno, os.strerror(_errno))
                return _real_open(p, flags, *a, **k)

            os.open = _no_new_temp
            _msg = ""
            try:
                with open_private(_newfile) as _fh:
                    _fh.write(b"x")
            except UsageError as _e:
                _msg = str(_e)
            finally:
                os.open = _real_open
            check(f"a new file in an unwritable directory "
                  f"({errno.errorcode[_errno]}) is refused saying the directory "
                  f"is not writable, the file was not created and nothing was "
                  f"written",
                  _msg == (f"cannot create {_newfile}: the directory {_sub} is "
                           f"not writable ({os.strerror(_errno)}), so the new "
                           f"file could not be created. Nothing was written.")
                  and not os.path.lexists(_newfile) and _s7_ls(_sub) == _listing)

        with open_private(_target) as _fh:
            _fh.write(b"complete new bytes")
        check("a write that completes replaces the target with exactly the new bytes",
              open(_target, "rb").read() == b"complete new bytes"
              and _stat.S_IMODE(os.stat(_target).st_mode) & 0o077 == 0
              and _s7_ls(_sub) == _listing)

        # The real thing, through the CLI: a file-size limit makes the kernel
        # refuse the write part-way, which is what a full disk or a quota does.
        # The same command without the limit must then succeed, or the failure
        # above would only be evidence that the command was broken.
        try:
            import resource as _resource
        except ImportError:
            _resource = None
        if _resource is None or not hasattr(_resource, "RLIMIT_FSIZE"):
            print("  skip the file-size-limit write failures (no RLIMIT_FSIZE here)")
        else:
            _soft, _hard = _resource.getrlimit(_resource.RLIMIT_FSIZE)
            for _name, (_data, _argv) in _s7_cmds.items():
                _sub = os.path.join(_d, f"fsize-{_name}")
                os.mkdir(_sub)
                _inp = os.path.join(_sub, "in.dat")
                _tgt = os.path.join(_sub, "out.dat")
                open(_inp, "wb").write(_data)
                _old = bytes(range(251)) * 17
                open(_tgt, "wb").write(_old)
                _snap = _s7_snapshot(_tgt)
                _listing = _s7_ls(_sub)
                # Smaller than every output here, and than the old target, which
                # is only ever read.
                _resource.setrlimit(_resource.RLIMIT_FSIZE, (64, _hard))
                try:
                    _code, _out, _err = _cli(_argv(_inp, _tgt))
                finally:
                    _resource.setrlimit(_resource.RLIMIT_FSIZE, (_soft, _hard))
                check(f"{_name}: a write that hits a size limit leaves an existing "
                      f"--out as it was, with no temporary file",
                      _code != 0 and _s7_snapshot(_tgt) == _snap
                      and _s7_ls(_sub) == _listing
                      and open(_inp, "rb").read() == _data)
                _code, _out, _err = _cli(_argv(_inp, _tgt))
                check(f"{_name}: the same command without the limit succeeds",
                      _code == 0 and open(_tgt, "rb").read() != _old)

        # --- standard output is a file the command must not overwrite ----------
        # `add-shares` prints the one-time shares to standard output, and every
        # command prints there without --out. Run as real processes, because a
        # redirect is a property of the process and not of an in-process call.
        import subprocess as _subprocess
        import signal as _signal
        import time as _time
        _s7_self = os.path.abspath(__file__)

        def _s7_proc(argv, stdout_path=None, stdout_mode="wb", stdin_path=None,
                     stderr_path=None, stderr_mode="wb", stderr_to_stdout=False):
            # stderr_path redirects standard error into a file the way `2>>f`
            # does; its text is then not captured and "" is returned for it.
            # stderr_to_stdout is `2>&1`: the same open file description.
            so = open(stdout_path, stdout_mode) if stdout_path else _subprocess.PIPE
            si = open(stdin_path, "rb") if stdin_path else _subprocess.DEVNULL
            se = (open(stderr_path, stderr_mode) if stderr_path
                  else _subprocess.STDOUT if stderr_to_stdout else _subprocess.PIPE)
            try:
                done = _subprocess.run([sys.executable, _s7_self, *argv], stdin=si,
                                       stdout=so, stderr=se, timeout=180)
            finally:
                if stdout_path:
                    so.close()
                if stdin_path:
                    si.close()
                if stderr_path:
                    se.close()
            return (done.returncode, (done.stdout or b""),
                    (done.stderr or b"").decode("utf-8", "replace"))

        def _s7_dir(tag: str, **files) -> str:
            sub = os.path.join(_d, tag)
            os.mkdir(sub)
            for fname, content in files.items():
                with open(os.path.join(sub, fname), "wb") as fh:
                    fh.write(content)
            return sub

        # `>` truncates what it names before this process starts, so there the
        # most that can be promised is that nothing more is done to the file.
        for _mode, _sym in (("wb", ">"), ("ab", ">>"), ("r+b", "1<>")):
            _b_old = b"B was here" * 30
            _sub = _s7_dir(f"so-shares-{_mode}", **{"in.dat": subset, "B": _b_old})
            _B = os.path.join(_sub, "B")
            _ino = os.stat(_B).st_ino
            _rc, _so, _err = _s7_proc(
                ["add-shares", "--password", pw, "--in", os.path.join(_sub, "in.dat"),
                 "--out", _B, "--threshold", "2", "--shares", "3"],
                stdout_path=_B, stdout_mode=_mode)
            check(f"add-shares --out B {_sym} B is refused: B is not replaced, so the "
                  f"shares are not printed into an unlinked file",
                  _rc == 1 and "standard output" in _err
                  and open(_B, "rb").read() == (b"" if _mode == "wb" else _b_old)
                  and os.stat(_B).st_ino == _ino and _s7_ls(_sub) == ["B", "in.dat"])

        for _mode, _sym in (("ab", ">>"), ("r+b", "1<>")):
            _sub = _s7_dir(f"so-in-{_mode}", **{"X": _s7_ct})
            _X = os.path.join(_sub, "X")
            _ino = os.stat(_X).st_ino
            _rc, _so, _err = _s7_proc(["decrypt", "--password", pw, "--in", _X],
                                      stdout_path=_X, stdout_mode=_mode)
            check(f"decrypt --in X {_sym} X is refused and X is byte-identical",
                  _rc == 1 and "standard output" in _err
                  and open(_X, "rb").read() == _s7_ct and os.stat(_X).st_ino == _ino)
        _rc, _so, _err = _s7_proc(["decrypt", "--password", pw, "--in", _X],
                                  stdout_path=_X, stdout_mode="wb")
        check("decrypt --in X > X is refused too (the shell had already emptied X)",
              _rc == 1 and "standard output" in _err)

        _sub = _s7_dir("so-aux", **{"X": _s7_ct, "K": b"key bytes" * 9})
        _K = os.path.join(_sub, "K")
        _rc, _so, _err = _s7_proc(
            ["decrypt", "--password", pw, "--in", os.path.join(_sub, "X"),
             "--key-file", _K, "--out", os.path.join(_sub, "Y")],
            stdout_path=_K, stdout_mode="ab")
        check("decrypt --key-file K --out Y >> K is refused and K is byte-identical",
              _rc == 1 and "--key-file" in _err and open(_K, "rb").read() == b"key bytes" * 9
              and not os.path.exists(os.path.join(_sub, "Y")))
        _sub = _s7_dir("so-inspect", **{"X": subset})
        _X = os.path.join(_sub, "X")
        _rc, _so, _err = _s7_proc(["inspect", "--in", _X], stdout_path=_X, stdout_mode="ab")
        check("inspect --in X >> X is refused and X is byte-identical",
              _rc == 1 and open(_X, "rb").read() == subset)

        # Standard error is the same: it carries the warnings and the errors, and
        # `2>> X` appends them to the container. The refusal itself must not be
        # written into the file it protects, so it goes to standard output
        # instead (and nowhere, with exit status 1, if that is protected too).
        # `--share` is used where a warning is wanted because
        # warn_argv_secrets prints it before anything else, which is the
        # order that has to stay behind the check.
        for _mode, _sym in (("ab", "2>>"), ("r+b", "2<>"), ("wb", "2>")):
            _sub = _s7_dir(f"se-in-{_mode}", **{"X": _s7_ct})
            _X = os.path.join(_sub, "X")
            _ino = os.stat(_X).st_ino
            _want = b"" if _mode == "wb" else _s7_ct
            for _extra in ([], ["--share", "KMSHARE1:AAAA"], ["--prf-output", "00" * 32]):
                _rc, _so, _err = _s7_proc(
                    ["decrypt", "--password", pw, "--in", _X, *_extra],
                    stderr_path=_X, stderr_mode=_mode)
                check(f"decrypt --in X {' '.join(_extra[:1] + [_sym])} X is refused, X is "
                      f"byte-identical and the refusal is not written into it",
                      _rc == 1 and open(_X, "rb").read() == _want
                      and os.stat(_X).st_ino == _ino
                      and b"standard error" in _so and _s7_ls(_sub) == ["X"])

        for _mode, _sym in (("ab", "2>>"), ("r+b", "2<>"), ("wb", "2>")):
            _o_old = b"the previous output" * 9
            _sub = _s7_dir(f"se-out-{_mode}", **{"in.dat": _s7_ct, "O": _o_old})
            _O = os.path.join(_sub, "O")
            _ino = os.stat(_O).st_ino
            _rc, _so, _err = _s7_proc(
                ["decrypt", "--password", pw, "--in", os.path.join(_sub, "in.dat"),
                 "--out", _O], stderr_path=_O, stderr_mode=_mode)
            check(f"decrypt --out O {_sym} O is refused: O is not replaced and the "
                  f"refusal is not written into it",
                  _rc == 1 and open(_O, "rb").read() == (b"" if _mode == "wb" else _o_old)
                  and os.stat(_O).st_ino == _ino and b"standard error" in _so
                  and _s7_ls(_sub) == ["O", "in.dat"])

        _sub = _s7_dir("se-both", **{"X": _s7_ct})
        _X = os.path.join(_sub, "X")
        _rc, _so, _err = _s7_proc(["decrypt", "--password", pw, "--in", _X],
                                  stdout_path=_X, stdout_mode="ab", stderr_to_stdout=True)
        check("decrypt --in X >> X 2>&1 is refused and prints nothing anywhere: both "
              "streams are the container",
              _rc == 1 and _so == b"" and open(_X, "rb").read() == _s7_ct)

        # `cmd < X > X` and its stderr twin: the shell has already emptied X
        # for `>`, so only "nothing more is done" can be promised.
        _sub = _s7_dir("se-stdin", **{"X": _s7_ct})
        _X, _Y = os.path.join(_sub, "X"), os.path.join(_sub, "Y")
        _rc, _so, _err = _s7_proc(["decrypt", "--password", pw, "--out", _Y],
                                  stdin_path=_X, stdout_path=_X, stdout_mode="ab")
        check("decrypt --out Y < X >> X is refused: standard input and output are one file",
              _rc == 1 and "standard output" in _err and open(_X, "rb").read() == _s7_ct
              and not os.path.exists(_Y))
        _rc, _so, _err = _s7_proc(["decrypt", "--password", pw, "--out", _Y],
                                  stdin_path=_X, stdout_path=_X, stdout_mode="wb")
        check("decrypt --out Y < X > X is refused too, and writes nothing more",
              _rc == 1 and open(_X, "rb").read() == b"" and not os.path.exists(_Y))
        open(_X, "wb").write(_s7_ct)
        _rc, _so, _err = _s7_proc(["decrypt", "--password", pw, "--out", _Y],
                                  stdin_path=_X, stderr_path=_X, stderr_mode="ab")
        check("decrypt --out Y < X 2>> X is refused: standard input and error are one file",
              _rc == 1 and b"standard error" in _so and open(_X, "rb").read() == _s7_ct
              and not os.path.exists(_Y))

        # What must keep working: standard error in a file of its own.
        _sub = _s7_dir("se-fine", **{"X": _s7_ct})
        _log = os.path.join(_sub, "log.txt")
        _rc, _so, _err = _s7_proc(
            ["decrypt", "--password", pw, "--in", os.path.join(_sub, "X"),
             "--share", "KMSHARE1:AAAA"], stderr_path=_log, stderr_mode="ab")
        check("standard error in a different file is not refused and still gets the warning",
              b"--share was read from the command line" in open(_log, "rb").read()
              and b"refusing" not in open(_log, "rb").read())

        # What must keep working: standard output in some other file.
        _sub = _s7_dir("so-fine", **{"in.dat": subset})
        _B = os.path.join(_sub, "B")
        _rc, _so, _err = _s7_proc(
            ["add-shares", "--password", pw, "--in", os.path.join(_sub, "in.dat"),
             "--out", _B, "--threshold", "2", "--shares", "3"],
            stdout_path=os.path.join(_sub, "shares.txt"), stdout_mode="wb")
        _shares_txt = open(os.path.join(_sub, "shares.txt"), "rb").read().decode()
        check("add-shares with standard output in a different file still works",
              _rc == 0 and _shares_txt.count("KMSHARE") >= 3
              and open(_B, "rb").read() != subset
              and _s7_ls(_sub) == ["B", "in.dat", "shares.txt"])
        _rc, _so, _err = _s7_proc(["decrypt", "--password", pw, "--in", os.path.join(_sub, "in.dat")],
                                  stdout_path=os.path.join(_sub, "plain.txt"), stdout_mode="wb")
        check("decrypt to standard output in a different file still works",
              _rc == 0 and open(os.path.join(_sub, "plain.txt"), "rb").read()
              == b"read this when I am gone")

        # `join --part ... --out X < X` reads nothing from standard input, so X
        # being what stdin is redirected from is no reason to refuse.
        _sub = _s7_dir("join-parts", **{"X": b"anything at all"})
        _X = os.path.join(_sub, "X")
        _argv = ["join", *sum((["--part", p] for p in _s7_parts), []), "--out", _X]
        _rc, _so, _err = _s7_proc(_argv, stdin_path=_X)
        check("join --part ... --out X < X is not refused: it reads no standard input",
              _rc == 0 and open(_X, "rb").read() == subset)
        _sub = _s7_dir("join-in", **{"X": b"anything at all", "parts.txt": _s7_parts_text})
        _X = os.path.join(_sub, "X")
        _rc, _so, _err = _s7_proc(["join", "--in", os.path.join(_sub, "parts.txt"), "--out", _X],
                                  stdin_path=_X)
        check("join --in parts --out X < X is not refused either: --in is what it reads",
              _rc == 0 and open(_X, "rb").read() == subset)

        # The refusal text must be true for every spelling, so it may not claim
        # the input is kept nowhere else (a hard link or a symlink is a second
        # name for it).
        _sub = _s7_dir("msg", **{"in.dat": _s7_ct})
        os.link(os.path.join(_sub, "in.dat"), os.path.join(_sub, "hard"))
        _rc, _so, _err = _s7_proc(["decrypt", "--password", pw, "--in",
                                   os.path.join(_sub, "in.dat"), "--out",
                                   os.path.join(_sub, "hard")])
        check("the same-file refusal makes no claim about copies that exist or not",
              _rc == 1 and "same file" in _err and "kept anywhere" not in _err)

        # --- the target is checked again just before it is replaced -------------
        # `main` checks before the KDF runs, and the KDF can take seconds: long
        # enough for something to point --out at an input. Two moments are
        # simulated: after the check and before the writer is opened, by
        # replacing --out's directory with a symlink to the input's; and after
        # the temporary file exists and before the rename, by making the target
        # name a symlink to the input.
        def _s7_main(argv):
            out, err = _io.StringIO(), _io.StringIO()
            try:
                with _contextlib.redirect_stdout(out), _contextlib.redirect_stderr(err):
                    code = main(argv)
            except (UsageError, KeymError) as exc:
                return exc, err.getvalue()
            return code, err.getvalue()

        def _s7_refused(res) -> bool:
            return res[0] == 1 or isinstance(res[0], UsageError)

        def _s7_race_dirs(tag: str):
            base = _s7_dir(tag)
            real_dir, out_dir = os.path.join(base, "real"), os.path.join(base, "out")
            os.mkdir(real_dir)
            os.mkdir(out_dir)
            with open(os.path.join(real_dir, "X"), "wb") as fh:
                fh.write(_s7_ct)
            return base, real_dir, out_dir

        def _s7_all_tmp(*dirs) -> list:
            return [os.path.join(dd, n) for dd in dirs if os.path.isdir(dd)
                    for n in os.listdir(dd) if n.endswith(".tmp")]

        # (1) after the check, before the writer is opened
        _base, _real, _outd = _s7_race_dirs("race-1")
        _inp = os.path.join(_real, "X")
        _ino = os.stat(_inp).st_ino
        _orig_dr = decrypt_report

        def _swap_dir_then_decrypt(*a, **k):
            os.rename(_outd, _outd + ".moved")
            os.symlink(_real, _outd)
            return _orig_dr(*a, **k)

        globals()["decrypt_report"] = _swap_dir_then_decrypt
        try:
            _res = _s7_main(["decrypt", "--password", pw, "--in", _inp,
                             "--out", os.path.join(_outd, "X")])
        finally:
            globals()["decrypt_report"] = _orig_dr
        check("--out's directory swapped for a symlink to the input's after the check "
              "is refused, and the input is untouched",
              _s7_refused(_res) and open(_inp, "rb").read() == _s7_ct
              and os.stat(_inp).st_ino == _ino and _s7_ls(_real) == ["X"]
              and _s7_all_tmp(_real, _outd + ".moved") == [])

        # (2) after the temporary file exists, before the rename
        _base, _real, _outd = _s7_race_dirs("race-2")
        _inp = os.path.join(_real, "X")
        _ino = os.stat(_inp).st_ino
        _real_fsync = os.fsync
        _fired = []

        def _link_target_then_fsync(fd):
            if not _fired:
                _fired.append(1)
                os.symlink(_inp, os.path.join(_outd, "X"))
            return _real_fsync(fd)

        os.fsync = _link_target_then_fsync
        try:
            _res = _s7_main(["decrypt", "--password", pw, "--in", _inp,
                             "--out", os.path.join(_outd, "X")])
        finally:
            os.fsync = _real_fsync
        check("--out turned into a symlink to the input just before the rename is "
              "refused, with the temporary file removed",
              bool(_fired) and _s7_refused(_res) and open(_inp, "rb").read() == _s7_ct
              and os.stat(_inp).st_ino == _ino and _s7_all_tmp(_real, _outd) == []
              and os.path.islink(os.path.join(_outd, "X")))

        # The pinned-directory path must not be silently dead: it was once, behind
        # a capability test that no platform passes.
        if sys.platform.startswith(("linux", "darwin")):
            check("descriptor-relative writes are in use on this platform", _DIR_FD)

        # (3) the directory itself swapped after the writer opened it: the
        # descriptor it holds still names the original, so the output goes
        # there, the input is untouched, and nothing is stranded anywhere.
        if _DIR_FD:
            _base, _real, _outd = _s7_race_dirs("race-3")
            _inp = os.path.join(_real, "X")
            _ino = os.stat(_inp).st_ino
            _fired = []

            def _swap_dir_then_fsync(fd):
                if not _fired:
                    _fired.append(1)
                    os.rename(_outd, _outd + ".moved")
                    os.symlink(_real, _outd)
                return _real_fsync(fd)

            os.fsync = _swap_dir_then_fsync
            try:
                _res = _s7_main(["decrypt", "--password", pw, "--in", _inp,
                                 "--out", os.path.join(_outd, "X")])
            finally:
                os.fsync = _real_fsync
            check("the output directory swapped for a symlink to the input's after the "
                  "writer opened it still leaves the input untouched and no temporary file",
                  bool(_fired) and open(_inp, "rb").read() == _s7_ct
                  and os.stat(_inp).st_ino == _ino and _s7_ls(_real) == ["X"]
                  and _s7_all_tmp(_real, _outd + ".moved") == [])
        else:
            print("  skip the swapped-directory write (no dir_fd support here)")

        # --- a killed process leaves the target alone; one Ctrl-C cleans up ------
        # There are no signal handlers. SIGTERM ends the process at once, as it
        # always did, so a temporary file may be left behind. What has to hold
        # is that the existing target is byte-identical, that nothing is
        # printed, that whatever is left is a 0600 `.keym-<12 hex>.tmp`, and
        # that a single Ctrl-C removes the temporary file. Real processes, run
        # through small wrappers that then run this file as the program.
        if os.name == "posix" and hasattr(_signal, "SIGTERM"):
            _wrapper_dir = _s7_dir("kill-wrapper")
            _stall = os.path.join(_wrapper_dir, "stall.py")
            with open(_stall, "w") as fh:
                # Stops in fsync, when the temporary file holds the whole
                # output and the rename has not happened.
                fh.write(
                    "import os, runpy, sys, time\n"
                    "marker, script = sys.argv[1], sys.argv[2]\n"
                    "real, fired = os.fsync, []\n"
                    "def stall(fd):\n"
                    "    if not fired:\n"
                    "        fired.append(1)\n"
                    "        open(marker, 'w').close()\n"
                    "        time.sleep(300)\n"
                    "    return real(fd)\n"
                    "os.fsync = stall\n"
                    "sys.argv = [script] + sys.argv[3:]\n"
                    "runpy.run_path(script, run_name='__main__')\n")
            _sub = _s7_dir("kill-sigterm", **{"in.dat": _s7_ct})
            _tgt = os.path.join(_sub, "out.dat")
            with open(_tgt, "wb") as fh:
                fh.write(b"the file that must survive" * 20)
            _snap = _s7_snapshot(_tgt)
            _listing = _s7_ls(_sub)
            _marker = os.path.join(_wrapper_dir, "stalled")
            _p = _subprocess.Popen(
                [sys.executable, _stall, _marker, _s7_self, "decrypt",
                 "--password", pw, "--in", os.path.join(_sub, "in.dat"), "--out", _tgt],
                stdin=_subprocess.DEVNULL, stdout=_subprocess.PIPE,
                stderr=_subprocess.PIPE)
            _t0 = _time.monotonic()
            while (not os.path.exists(_marker) and _p.poll() is None
                   and _time.monotonic() - _t0 < 120):
                _time.sleep(0.02)
            _mid = [n for n in _s7_ls(_sub) if n not in _listing]
            if _p.poll() is None:
                _p.send_signal(_signal.SIGTERM)
            try:
                _p.wait(timeout=60)
            except _subprocess.TimeoutExpired:
                _p.kill()
                _p.wait()
            _so, _se = _p.communicate()
            _left = [n for n in _s7_ls(_sub) if n not in _listing]
            # --password makes the command print one warning of its own; that is
            # all standard error may hold, and no traceback.
            _se_lines = [l for l in _se.decode("utf-8", "replace").splitlines()
                         if l and not l.startswith("warning: --password")]
            check("SIGTERM while the temporary file exists ends the process by the "
                  "signal, with nothing printed and no traceback",
                  len(_mid) == 1 and _p.returncode == -_signal.SIGTERM
                  and _so == b"" and _se_lines == [])
            check("and the existing target is byte-identical: same bytes, same file, "
                  "same mode", _s7_snapshot(_tgt) == _snap)
            check("and what is left is one .keym-<12 hex>.tmp readable only by its owner",
                  len(_left) == 1 and re.fullmatch(r"\.keym-[0-9a-f]{12}\.tmp", _left[0]) is not None
                  and _stat.S_IMODE(os.stat(os.path.join(_sub, _left[0])).st_mode) == 0o600)

            # One Ctrl-C part-way through the write, raised by injection (the
            # first write raises KeyboardInterrupt) so nothing depends on timing.
            # The exit status is what a Ctrl-C always gave: 130 and "interrupted".
            _interrupt = os.path.join(_wrapper_dir, "interrupt.py")
            with open(_interrupt, "w") as fh:
                fh.write(
                    "import os, runpy, sys\n"
                    "real = os.fdopen\n"
                    "class Proxy:\n"
                    "    def __init__(self, fh):\n"
                    "        self._fh = fh\n"
                    "    def write(self, data):\n"
                    "        raise KeyboardInterrupt\n"
                    "    def __getattr__(self, name):\n"
                    "        return getattr(self._fh, name)\n"
                    "os.fdopen = lambda *a, **k: Proxy(real(*a, **k))\n"
                    "script = sys.argv[1]\n"
                    "sys.argv = [script] + sys.argv[2:]\n"
                    "runpy.run_path(script, run_name='__main__')\n")
            _sub = _s7_dir("kill-ctrl-c", **{"in.dat": _s7_ct})
            _tgt = os.path.join(_sub, "out.dat")
            with open(_tgt, "wb") as fh:
                fh.write(b"the file that must survive" * 20)
            _snap = _s7_snapshot(_tgt)
            _listing = _s7_ls(_sub)
            _done = _subprocess.run(
                [sys.executable, _interrupt, _s7_self, "decrypt", "--password", pw,
                 "--in", os.path.join(_sub, "in.dat"), "--out", _tgt],
                stdin=_subprocess.DEVNULL, capture_output=True, timeout=120)
            _se_lines = [l for l in _done.stderr.decode("utf-8", "replace").splitlines()
                         if l and not l.startswith("warning: --password")]
            check("a single Ctrl-C part-way through the write ends as it always did "
                  "(status 130, \"interrupted\")",
                  _done.returncode == 130 and _done.stdout == b""
                  and _se_lines == ["interrupted"])
            check("and removes the temporary file and leaves the target as it was",
                  _s7_snapshot(_tgt) == _snap and _s7_ls(_sub) == _listing)
        else:
            print("  skip the kill and Ctrl-C tests (needs POSIX)")

        # --- the directory need not be readable ------------------------------
        # A directory that is writable and searchable but not readable (0333)
        # cannot be opened O_RDONLY. The writer falls back to O_PATH, and then
        # to paths. Injected here so it runs as root and off Linux too; the real
        # thing, as an unprivileged account, follows.
        _ro_open = os.open
        for _only_path in (False, True):
            _sub = _s7_dir(f"dir-unreadable-{'paths' if _only_path else 'opath'}")
            _tgt = os.path.join(_sub, "out.dat")
            _dir_opens = []

            def _dir_not_readable(p, flags, *a, _sub=_sub, _only_path=_only_path, **k):
                if p == _sub and flags & getattr(os, "O_DIRECTORY", 0):
                    _dir_opens.append(flags)
                    if _only_path or not (flags & getattr(os, "O_PATH", 0)):
                        raise OSError(errno.EACCES, os.strerror(errno.EACCES))
                return _ro_open(p, flags, *a, **k)

            os.open = _dir_not_readable
            try:
                with open_private(_tgt) as _fh:
                    _fh.write(b"written without reading the directory")
                _wrote = True
            except (OSError, UsageError):
                _wrote = False
            finally:
                os.open = _ro_open
            check(f"a directory that cannot be opened for reading "
                  f"({'and cannot be opened at all' if _only_path else 'O_PATH works'}) "
                  f"still gets the output",
                  _wrote and open(_tgt, "rb").read() == b"written without reading the directory"
                  and _s7_ls(_sub) == ["out.dat"])
            if _DIR_FD and hasattr(os, "O_PATH") and not _only_path:
                check("and it was opened O_PATH to do so",
                      any(f & os.O_PATH for f in _dir_opens))

        _can_drop = False
        if (sys.platform.startswith("linux") and hasattr(os, "geteuid")
                and os.geteuid() == 0 and shutil.which("setpriv")
                and os.path.isdir("/var/tmp")):
            # The unprivileged account has to be able to run this interpreter and
            # import its libraries (not true of a virtualenv under a private
            # home), or the run below would fail for a reason that is not the
            # writer's.
            _can_drop = _subprocess.run(
                ["setpriv", "--reuid", "1001", "--regid", "1001", "--clear-groups",
                 sys.executable, "-c", "import argon2, cryptography"],
                stdin=_subprocess.DEVNULL, capture_output=True, timeout=60,
            ).returncode == 0
        if _can_drop:
            _base = _tempfile.mkdtemp(prefix="keym2-s07-", dir="/var/tmp")
            try:
                os.chmod(_base, 0o755)
                _k = os.path.join(_base, "k.py")
                shutil.copy(_s7_self, _k)
                os.chmod(_k, 0o644)
                _in = os.path.join(_base, "in.dat")
                with open(_in, "wb") as fh:
                    fh.write(_s7_ct)
                os.chmod(_in, 0o644)
                _wd = os.path.join(_base, "wd")
                os.mkdir(_wd)
                os.chmod(_wd, 0o333)
                _drop = ["setpriv", "--reuid", "1001", "--regid", "1001",
                         "--clear-groups", "--bounding-set=-all", "--inh-caps=-all"]
                _outs = []
                for _round in (1, 2):
                    _done = _subprocess.run(
                        [*_drop, sys.executable, _k, "split", "--in", _in,
                         "--out", os.path.join(_wd, "parts.txt")],
                        stdin=_subprocess.DEVNULL, capture_output=True, timeout=120)
                    _outs.append((_done.returncode, _done.stderr.decode("utf-8", "replace")))
                try:
                    _st = os.stat(os.path.join(_wd, "parts.txt"))
                    _ok = (_outs == [(0, ""), (0, "")] and os.listdir(_wd) == ["parts.txt"]
                           and _st.st_uid == 1001 and _stat.S_IMODE(_st.st_mode) == 0o600)
                except OSError:
                    _ok = False
                if not _ok:
                    print(f"      setpriv run: {_outs} {os.listdir(_wd)}")
                check("an account with no read permission on the output directory (mode "
                      "0333, no capabilities) can write, and then replace, --out there",
                      _ok)
                _nx = os.path.join(_base, "nx")
                os.mkdir(_nx)
                os.chmod(_nx, 0o000)
                _done = _subprocess.run(
                    [*_drop, sys.executable, _k, "split", "--in", _in,
                     "--out", os.path.join(_nx, "parts.txt")],
                    stdin=_subprocess.DEVNULL, capture_output=True, timeout=120)
                _text = _done.stderr.decode("utf-8", "replace")
                check("a directory that cannot be searched is refused, and the error names "
                      "the directory as what to fix",
                      _done.returncode == 1 and f"the directory {_nx}" in _text
                      and "Traceback" not in _text)
            finally:
                os.chmod(_base, 0o755)
                for _sub_d in ("wd", "nx"):
                    try:
                        os.chmod(os.path.join(_base, _sub_d), 0o755)
                    except OSError:
                        pass
                shutil.rmtree(_base, ignore_errors=True)
        else:
            print("  skip the unprivileged unreadable-directory write (needs Linux, root, "
                  "setpriv, and an interpreter that account can run)")

        # --- a long, non-ASCII target name ---------------------------------------
        # The temporary file's name must not be built from the target's: 83
        # three-byte characters plus ".dat" is a valid 253-byte name, and a
        # temporary name that repeated it would be over the 255-byte limit.
        _long = "\u3042" * 83 + ".dat"
        _sub = _s7_dir("longname")
        _tgt = os.path.join(_sub, _long)
        try:
            open(_tgt, "wb").close()
            os.unlink(_tgt)
            _long_ok = True
        except OSError:
            _long_ok = False
            print("  skip the long-name write (this filesystem refuses a 253-byte name)")
        if _long_ok:
            for _round in (1, 2):  # creating, then replacing
                try:
                    with open_private(_tgt) as _fh:
                        _fh.write(b"long name %d" % _round)
                    _wrote = True
                except (OSError, UsageError):
                    _wrote = False
                check(f"a 253-byte non-ASCII target name is written ({'replaced' if _round == 2 else 'created'}), "
                      f"with no temporary file left",
                      _wrote and open(_tgt, "rb").read() == b"long name %d" % _round
                      and _s7_ls(_sub) == [_long])
            _inp = os.path.join(_sub, "in.txt")
            open(_inp, "wb").write(_s7_ct)
            _rc, _so, _err = _s7_proc(["split", "--in", _inp, "--out", _tgt])
            check("and so is the same name through the command line",
                  _rc == 0 and _err == "" and _s7_ls(_sub) == sorted([_long, "in.txt"]))

        # --- a temporary file that cannot be removed is reported, by name -------
        # Run once with descriptors and once forced onto paths, where there is
        # nothing pinning the directory and a failed unlink is more plausible.
        _real_unlink, _real_replace = os.unlink, os.replace
        _saved_dir_fd = globals()["_DIR_FD"]
        try:
            for _forced_paths in (False, True):
                globals()["_DIR_FD"] = False if _forced_paths else _saved_dir_fd
                _mode_name = "paths" if _forced_paths else "descriptors"
                _sub = _s7_dir(f"strand-{_mode_name}")
                _tgt = os.path.join(_sub, "t.keym")
                with open(_tgt, "wb") as fh:
                    fh.write(b"the only copy" * 50)
                _snap = _s7_snapshot(_tgt)

                def _no_unlink(p, *a, **k):
                    if str(p).endswith(".tmp"):
                        raise PermissionError(errno.EPERM, os.strerror(errno.EPERM))
                    return _real_unlink(p, *a, **k)

                def _bad_replace(*a, **k):
                    raise OSError(errno.EIO, os.strerror(errno.EIO))

                _err = _io.StringIO()
                _msg = ""
                os.unlink, os.replace = _no_unlink, _bad_replace
                try:
                    with _contextlib.redirect_stderr(_err):
                        with open_private(_tgt) as _fh:
                            _fh.write(b"new bytes")
                except UsageError as _e:
                    _msg = str(_e)
                finally:
                    os.unlink, os.replace = _real_unlink, _real_replace
                _left = [n for n in _s7_ls(_sub) if n.endswith(".tmp")]
                check(f"[{_mode_name}] a temporary file that cannot be removed is named in "
                      f"a warning",
                      len(_left) == 1 and os.path.join(_sub, _left[0]) in _err.getvalue()
                      and "warning" in _err.getvalue() and _s7_snapshot(_tgt) == _snap)
                check(f"[{_mode_name}] and the error says the target was not changed, "
                      f"not that nothing was written",
                      "was not changed" in _msg and "Nothing was written" not in _msg)
                for _n in _left:
                    _real_unlink(os.path.join(_sub, _n))

                # A temporary file that was never created is neither unlinked
                # nor reported (a read-only mount fails here, and a warning
                # about plaintext left behind would be false).
                _unlinked = []

                def _spy_unlink(p, *a, **k):
                    if str(p).endswith(".tmp"):
                        _unlinked.append(str(p))
                    return _real_unlink(p, *a, **k)

                def _no_create_temp(p, flags, *a, **k):
                    if str(p).endswith(".tmp"):
                        raise OSError(errno.EROFS, os.strerror(errno.EROFS))
                    return _ro_open(p, flags, *a, **k)

                _err = _io.StringIO()
                _msg = ""
                os.unlink, os.open = _spy_unlink, _no_create_temp
                try:
                    with _contextlib.redirect_stderr(_err):
                        with open_private(_tgt) as _fh:
                            _fh.write(b"new bytes")
                except UsageError as _e:
                    _msg = str(_e)
                finally:
                    os.unlink, os.open = _real_unlink, _ro_open
                check(f"[{_mode_name}] a temporary file that could not be created is not "
                      f"unlinked and not reported, and the error is the creation's",
                      _unlinked == [] and _err.getvalue() == ""
                      and "Read-only" in _msg and "Nothing was written" in _msg
                      and _s7_snapshot(_tgt) == _snap and _s7_ls(_sub) == [os.path.basename(_tgt)])

                # The same writer, building and not entering: it holds nothing.
                _sub = _s7_dir(f"unentered-{_mode_name}")
                _tgt = os.path.join(_sub, "t.keym")

                def _fd_count() -> int:
                    try:
                        return len(os.listdir("/proc/self/fd"))
                    except OSError:
                        return -1

                _fds0 = _fd_count()
                _loop_ok = True
                try:
                    for _ in range(1100):
                        _w = open_private(_tgt)
                        del _w
                except (OSError, UsageError):
                    _loop_ok = False
                check(f"[{_mode_name}] 1100 writers built and never entered leave no "
                      f"descriptor and no temporary file",
                      _loop_ok and _s7_ls(_sub) == [] and _fd_count() == _fds0)
        finally:
            globals()["_DIR_FD"] = _saved_dir_fd
            os.unlink, os.replace = _real_unlink, _real_replace

    # A crash anywhere in the v3 section would leave every check below it
    # unrecorded and print nothing at all, which is how a broken implementation
    # can look like a clean run. Running it inside a function and reporting the
    # abort as its own named check means a control that breaks v3 structurally
    # is measured rather than merely fatal.
    def _v3_section() -> None:
        # =====================================================================
        # KEYM v3 (docs/FORMAT-V3-DESIGN.md)
        # =====================================================================
        #
        # Only the delta: the widened core header, container_id, and the slot-table
        # MAC. Everything above this line is v2 and stays v2. v3 is the default
        # writer now (VERSION), but v2 is still written on request and read
        # forever, so those checks test a shipping path, not a legacy one.

        def strip_slot(container: bytes, index: int) -> bytes:
            """
            The §1.1 attack, written as an attacker would: drop a record, decrement
            slot_count, leave every other byte — the stored MAC included — alone.

            Deliberately not built on remove_slot(). remove_slot is the *authorised*
            edit and for v3 it recomputes the MAC, which is the very difference
            under test; using it here would test nothing. No secret is used, and the
            point of §1.1 is that none is needed.
            """
            core, records, payload = parse_container(container)
            table = slot_table_offset(core.version)
            keep = records[:index] + records[index + 1:]
            head = bytearray(container[:table])
            head[slot_count_offset(core.version)] = len(keep)
            return bytes(head) + b"".join(keep) + payload

        def reorder_slots(container: bytes) -> bytes:
            """Reverse the slot table, touching nothing else."""
            core, records, payload = parse_container(container)
            table = slot_table_offset(core.version)
            return container[:table] + b"".join(reversed(records)) + payload

        v3msg = b"the heir needs this in twenty years \xf0\x9f\x97\x9d" * 4
        v3one = encrypt(v3msg, pw, version=VERSION_V3, **fast)

        # --- §4.1.1, the vectors the spec publishes ---
        #
        # A documented vector that nothing executes goes stale, and this one is
        # aimed at implementers who will never run this file — so it has to be
        # right without them being able to tell that it is. Pinned here so the
        # hex in FORMAT-V2-DESIGN.md cannot drift away from the code.
        nfd_pw = "cafe" + chr(0x301) + " u" + chr(0x308)
        check("§4.1.1's NFD spelling really is decomposed",
              nfd_pw != unicodedata.normalize("NFC", nfd_pw))
        check("§4.1.1's published kdf_input vector reproduces",
              build_kdf_input(nfd_pw, None).hex()
              == "000000156b65796d616b65722e76322e6b64662d696e707574"
                 "00000008636166c3a920c3bc"
                 "00000000")
        check("...and normalizing is what makes the middle field 8 bytes, not 10",
              len(unicodedata.normalize("NFC", nfd_pw).encode()) == 8
              and len(nfd_pw.encode()) == 10)
        CTX_HEX = "000000156b65796d616b65722e76322e6b64662d696e707574"  # LP(ctx)
        PW_HEX = "0000000270 77".replace(" ", "")                       # LP("pw")
        check("§4.1.1's present-but-empty key file vector reproduces",
              build_kdf_input("pw", b"").hex()
              == CTX_HEX + PW_HEX + "00000020"
                 + "527d3a283a4235b357fe4952a4478aa0015cb8f475523f1f2bf8d637ae7faa97")
        check("§4.1.1's absent key file vector reproduces",
              build_kdf_input("pw", None).hex() == CTX_HEX + PW_HEX + "00000000")
        check("§4.1.1: the two key-file cases are different inputs",
              build_kdf_input("pw", b"") != build_kdf_input("pw", None))

        # --- §3, header geometry ---
        check("a v3 container declares version 3", v3one[4] == VERSION_V3)
        check("the v3 core header is 24 bytes",
              len(CoreHeader(CIPHER_AES, version=VERSION_V3,
                             container_id=b"\x11" * CONTAINER_ID_LEN).pack())
              == CORE_HEADER_LEN_V3)
        check("the v3 slot table starts at 57", slot_table_offset(VERSION_V3) == 57)
        check("v2's offsets are untouched by v3 existing",
              slot_table_offset(VERSION_V2) == SLOT_TABLE_OFFSET == 9)
        v3core, v3records, v3payload = parse_container(v3one)
        check("a v3 container's payload starts after the MAC and the table",
              len(v3one) - len(v3payload)
              == SLOT_TABLE_OFFSET_V3 + len(v3records) * slot_len(CIPHER_AES))

        # --- §4, container_id ---
        check("container_id is 16 bytes", len(v3core.container_id) == CONTAINER_ID_LEN)
        check("container_id is the core header's second half",
              v3one[8:24] == v3core.container_id)
        check("a second container gets a different container_id",
              encrypt(v3msg, pw, version=VERSION_V3, **fast)[8:24] != v3one[8:24])
        check("a v2 container has no container_id",
              parse_core_header(
                  encrypt(v3msg, pw, version=VERSION_V2, **fast)).container_id == b"")

        # --- §5, the round trip ---
        opens("a v3 container round-trips", lambda: decrypt(v3one, pw), v3msg)
        reports("a freshly written v3 slot table is authentic",
                lambda: decrypt_report(v3one, pw).slot_table_authentic, True)
        reports("a v2 container reports the table as unknown, not as authentic",
                lambda: decrypt_report(
                    encrypt(v3msg, pw, version=VERSION_V2, **fast), pw).slot_table_authentic,
                None)

        # --- §1.1, the attack this format revision exists for ---
        v3two = add_slot(v3one, pw, pw2, **fast)
        check("both secrets open the two-slot v3 container",
              decrypt(v3two, pw) == v3msg and decrypt(v3two, pw2) == v3msg)
        reports("enrolling a slot leaves the table authentic",
                lambda: decrypt_report(v3two, pw).slot_table_authentic, True)
        check("enrolling a slot did not re-encrypt the payload",
              v3two[SLOT_TABLE_OFFSET_V3 + 2 * slot_len(CIPHER_AES):]
              == v3one[SLOT_TABLE_OFFSET_V3 + slot_len(CIPHER_AES):])

        stripped = strip_slot(v3two, 1)
        # §5.2 is normative and counter-intuitive, so it gets both halves as
        # separate checks: the plaintext MUST come back, *and* the table MUST be
        # reported. A reader that refused here would satisfy neither.
        opens("a stripped v3 container still returns the plaintext",
              lambda: decrypt(stripped, pw), v3msg)
        reports("a stripped v3 container reports the table as not authentic",
                lambda: decrypt_report(stripped, pw).slot_table_authentic, False)
        check("the stripped slot's owner is locked out — the harm being reported",
              _raises_keym(lambda: decrypt(stripped, pw2)))
        check("stripping is what an attacker can still do: the file is well-formed",
              parse_container(stripped)[0].version == VERSION_V3)

        # The contrast that motivates the whole revision. Same attack, v2 container,
        # and nothing anywhere can tell.
        v2two = add_slot(encrypt(v3msg, pw, version=VERSION_V2, **fast), pw, pw2, **fast)
        v2stripped = strip_slot(v2two, 1)
        opens("the same attack on v2 also returns the plaintext",
              lambda: decrypt(v2stripped, pw), v3msg)
        reports("on v2 the attack is undetectable — there is nothing to check",
                lambda: decrypt_report(v2stripped, pw).slot_table_authentic, None)

        # --- §5.1, order is pinned as a side effect ---
        reordered = reorder_slots(v3two)
        opens("a reordered v3 table still opens with the first secret",
              lambda: decrypt(reordered, pw), v3msg)
        reports("a reordered v3 table is reported as not authentic",
                lambda: decrypt_report(reordered, pw).slot_table_authentic, False)

        # --- §5.3, authorised revocation and stripping produce different files ---
        revoked = remove_slot(v3two, 1, unlock_password=pw)
        reports("authorised removal produces an authentic table",
                lambda: decrypt_report(revoked, pw).slot_table_authentic, True)
        check("revocation and stripping differ only in the MAC",
              len(revoked) == len(stripped)
              and revoked[SLOT_TABLE_MAC_OFFSET_V3 + SLOT_TABLE_MAC_LEN:]
              == stripped[SLOT_TABLE_MAC_OFFSET_V3 + SLOT_TABLE_MAC_LEN:]
              and revoked[SLOT_TABLE_MAC_OFFSET_V3:
                          SLOT_TABLE_MAC_OFFSET_V3 + SLOT_TABLE_MAC_LEN]
              != stripped[SLOT_TABLE_MAC_OFFSET_V3:
                          SLOT_TABLE_MAC_OFFSET_V3 + SLOT_TABLE_MAC_LEN])
        check("v2 removal still needs no secret at all",
              decrypt(remove_slot(v2two, 1), pw) == v3msg)

        # --- §5.3 step 2: a writer must not re-seal a table it cannot verify ---
        #
        # The attack these checks close is the strip attack *finished by the
        # victim*. After a strip, the owner is the one person who can still open
        # the container — their slot is the one left — so the owner is the one
        # whose next enrolment recomputes the MAC over the attacker's table and
        # signs it with the real key. Every reader afterwards is told the table
        # is authentic, correctly: this implementation said so. Detection is not
        # missed, it is destroyed.
        #
        # Each write path is asked separately. They do not share a code path to
        # the guard, and a rule enforced in four places out of five is a rule an
        # attacker picks the fifth for.
        v3three, _v3texts = add_shamir_slot(
            add_slot(v3one, pw, pw2, **fast), pw, 2, 3)
        clipped = strip_slot(v3three, 2)
        reports("the setup is a real strip: the table reports as not authentic",
                lambda: decrypt_report(clipped, pw).slot_table_authentic, False)

        check("enrolling a passphrase on a stripped table is refused",
              _raises_usage(lambda: add_slot(clipped, pw, "third", **fast)))
        check("enrolling a share set on a stripped table is refused",
              _raises_usage(lambda: add_shamir_slot(clipped, pw, 2, 3)))
        check("enrolling a passkey on a stripped table is refused",
              _raises_usage(lambda: add_passkey_slot(clipped, pw, b"\x7e" * PRF_OUTPUT_LEN)))
        check("revoking a slot from a stripped table is refused",
              _raises_usage(lambda: remove_slot(clipped, 1, unlock_password=pw)))
        check("rewrapping a slot in a stripped table is refused",
              _raises_usage(lambda: rewrap_slot(clipped, 0, pw, "third", **fast)))

        # The refusal is the cheap half of the trade, and this is what makes it
        # cheap: §5.2 still applies, so nothing was lost by declining the edit.
        # A reader refusing here would cost the plaintext; a writer refusing here
        # costs one edit that can be done another way.
        opens("a refused edit leaves the container readable",
              lambda: decrypt(clipped, pw), v3msg)
        check("a refused edit leaves the container byte-identical",
              clipped == strip_slot(v3three, 2))

        # What the guard is standing in front of. `assemble` is the primitive
        # underneath every write path, and it will seal whatever it is handed —
        # it has to, since it is also how an authorised edit is written. Reached
        # directly it launders the strip, which is precisely the outcome above.
        _cc, _cr, _cp = parse_container(clipped)
        _cmaster = recover_master_key(clipped, pw)[3]
        laundered = assemble(_cc, _cr, _cp, _cmaster)
        reports("re-sealing a stripped table by hand does launder it — hence the guard",
                lambda: decrypt_report(laundered, pw).slot_table_authentic, True)
        check("and the laundered container still cannot be opened by the stripped slot",
              _raises_keym(lambda: decrypt(laundered, "third")))

        check("a v2 table, which claims nothing, is still freely editable",
              len(parse_container(add_slot(v2two, pw, "third", **fast))[1]) == 3)

        # --- §5.3, no partial edits ---
        check("assemble refuses to write a v3 table without the master key",
              _raises_usage(lambda: assemble(v3core, v3records, v3payload)))
        check("removing a v3 slot without a secret is refused, not guessed at",
              _raises_usage(lambda: remove_slot(v3two, 1)))
        check("a v2 container refuses a master key it has nowhere to put",
              _raises_usage(lambda: assemble(
                  CoreHeader(CIPHER_AES), [v3records[0]], v3payload, b"\x00" * 32)))

        # --- §1.1's transplant, now refused a step earlier ---
        #
        # Same password and same slot salt, so in v2 the two containers' slot AADs
        # are byte-identical and a transplanted record verifies — uselessly, because
        # it unwraps to the wrong master key. v3's container_id makes the AAD
        # differ, so it does not verify at all.
        shared_salt = b"\x5a" * SALT_LEN
        a2 = encrypt(b"container A", pw, version=VERSION_V2, salt=shared_salt, **fast)
        b2 = encrypt(b"container B", pw, version=VERSION_V2, salt=shared_salt, **fast)
        w = slot_len(CIPHER_AES)
        transplant2 = (b2[:SLOT_TABLE_OFFSET] + a2[SLOT_TABLE_OFFSET:SLOT_TABLE_OFFSET + w]
                       + b2[SLOT_TABLE_OFFSET + w:])
        check("in v2 a transplanted slot verifies and still opens nothing",
              _unwraps_but_fails(transplant2, pw))

        a3 = encrypt(b"container A", pw, version=VERSION_V3, salt=shared_salt, **fast)
        b3 = encrypt(b"container B", pw, version=VERSION_V3, salt=shared_salt, **fast)
        transplant3 = (b3[:SLOT_TABLE_OFFSET_V3]
                       + a3[SLOT_TABLE_OFFSET_V3:SLOT_TABLE_OFFSET_V3 + w]
                       + b3[SLOT_TABLE_OFFSET_V3 + w:])
        check("in v3 a transplanted slot does not even unwrap",
              _slot_never_unwraps(transplant3, pw))

        # --- §8, the published test vector ---
        #
        # Pinned so the specification and this implementation cannot drift
        # apart quietly. §8 prints these bytes as the thing the TypeScript core
        # must reproduce in phase 3; if a header field or the MAC construction
        # moves, the failure should surface here rather than as a puzzled reader
        # comparing hex by hand six months from now.
        #
        # The one place in this selftest that pays real Argon2id costs, against
        # the cheap-parameters rule at the top. Deliberate: a vector written
        # with parameters the writer's own policy rejects would document a
        # container this project refuses to produce. It measures at well under a
        # tenth of a second, which is not the kind of cost that rule is about.
        vec_pw = "correct horse battery staple — test only"
        vec_pt = b"Keymaker fixture - KEYM v3 / argon2id / aes-256-gcm"
        vec_salt = bytes.fromhex(
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
        vec_mk = bytes.fromhex(
            "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
        vec_cid = bytes.fromhex("0123456789abcdef0123456789abcdef")
        vec = encrypt(vec_pt, vec_pw, salt=vec_salt, master_key=vec_mk,
                      container_id=vec_cid, version=VERSION_V3)
        check("the §8 test vector reproduces byte for byte", vec.hex() == (
            "4b45594d030000000123456789abcdef0123456789abcdef015ff0c0fb11b440"
            "58abe6be48b590178d0752bc88f0f3954de69c98a68007c41800010000000000"
            "0000112233445566778899aabbccddeeff00112233445566778899aabbccddee"
            "ff00030001000004008e7b9e001250f449d30882f58e5d93c85bb8a8e6459ea5"
            "8ebba4ecc919f86d5c86811a5e72ed5e5b7f66708362672c51f8cb0a5cf3cd81"
            "3330ece0b1f8961f08f3750ad2414b298413cc7e6e30ae646ca833cfd9c4d76d"
            "55180fb835a8d743ab2900b4543989f311892569c7f62c755f03c23e"))
        check("the §8 K_table intermediate matches", slot_table_key(vec_mk).hex()
              == "351351be1b09b978ae98feede32b49f98af1acd365aeda6943178985395e7cf6")
        check("the §8 core header is 24 bytes of the documented layout",
              vec[:CORE_HEADER_LEN_V3].hex()
              == "4b45594d030000000123456789abcdef0123456789abcdef")
        check("the §8 vector's stored MAC is the documented one",
              read_slot_table_mac(vec).hex()
              == "5ff0c0fb11b44058abe6be48b590178d0752bc88f0f3954de69c98a68007c418")

        # --- §6, migration ---

        # §6, and the premise every explicit `version=VERSION_V2` above depends
        # on. Without this nothing here would notice the default sliding back to
        # v2: the pinned containers would still be v2 and still pass, the v3
        # section passes its version explicitly and would still pass, and the
        # suite would go green while the format being written was the one with
        # the strippable slot table. Asserted on the wire as well as on the
        # constant, because they are two different ways to be wrong.
        check("this implementation writes v3 by default", VERSION == VERSION_V3)
        check("a container written with no version says v3 on the wire",
              encrypt(v3msg, pw, **fast)[4] == VERSION_V3)

        check("an unknown version (5) is still rejected",
              _raises_keym(lambda: decrypt(bytes([v3one[0], v3one[1], v3one[2],
                                                  v3one[3], 5]) + v3one[5:], pw)))
        check("v1 and v2 magic dispatch is unchanged by v3",
              detect(v3one) == "keym-binary-v3" and detect(a2) == "keym-binary-v2")

    v3_crash = None
    try:
        _v3_section()
    except (KeymError, UsageError, AssertionError, ValueError) as exc:
        v3_crash = f"{type(exc).__name__}: {exc}"
    check(f"the v3 section ran to completion{'' if v3_crash is None else f' ({v3_crash})'}",
          v3_crash is None)

    def _v4_section() -> None:
        # =====================================================================
        # KEYM v4 (docs/FORMAT-V4-DESIGN.md)
        # =====================================================================
        #
        # Only the delta: the padded stream. Header, MAC, slots and chunking are
        # v3's and are tested above; what is checked here is that the length
        # stops saying what v2 §8 said it says, that §4.4's reader refuses every
        # stream a conforming writer cannot produce, and that nothing else moved.

        # §4.2's worked values, pinned so the table in the document cannot drift
        # from the arithmetic.
        for n, want in ((8, 256), (256, 256), (257, 272), (300, 304),
                        (1000, 1024), (1025, 1088), (65544, 67584),
                        (1048584, 1081344), (100000008, 100663296)):
            check(f"v4 §4.2: padded_len({n}) == {want}", padded_len(n) == want)
        check("v4 §4.2: a stream shorter than its prefix is not a length",
              _raises_usage(lambda: padded_len(7)))
        check("v4 §4.2: padded_len never shrinks and never steps down",
              all(padded_len(n) >= n and padded_len(n + 1) >= padded_len(n)
                  for n in range(PAD_PREFIX_LEN, 70000)))
        check("v4 §5: the overhead above the floor stays under 7% up to 256 KiB",
              all((padded_len(n) - n) * 100 < 7 * n for n in range(257, 1 << 18)))
        check("v4 §4.3: the two branches meet without a step",
              padded_len(256) == 256 and padded_len(257) == 272)

        v4msg = b"what is inside must not show through the length"
        v4one = encrypt(v4msg, pw, version=VERSION_V4, **fast)
        check("v4 §3: a v4 container declares version 4", v4one[4] == VERSION_V4)
        check("v4 §3: the header geometry is v3's",
              core_header_len(VERSION_V4) == CORE_HEADER_LEN_V3 == 24
              and slot_table_offset(VERSION_V4) == SLOT_TABLE_OFFSET_V3 == 57)
        check("v4 §2: container_id and the table MAC are present",
              len(parse_container(v4one)[0].container_id) == CONTAINER_ID_LEN
              and read_slot_table_mac(v4one) is not None)
        opens("v4: round trip", lambda: decrypt(v4one, pw), v4msg)
        reports("v4 §2: a fresh v4 table is reported authentic",
                lambda: decrypt_report(v4one, pw).slot_table_authentic, True)
        check("v4 §6: this implementation still writes v3 by default",
              VERSION == VERSION_V3 and encrypt(v4msg, pw, **fast)[4] == VERSION_V3)
        check("v4: detect names the version", detect(v4one) == "keym-binary-v4")

        # §1.1 and §4.3: the leak, closed. Every plaintext up to 248 bytes gives
        # the same container; v2 §8's "byte for byte" is no longer true of v4.
        floor_len = SLOT_TABLE_OFFSET_V3 + slot_len(CIPHER_AES) + PAD_FLOOR + TAG_LEN
        lens = {L: len(encrypt(bytes(L), pw, version=VERSION_V4, **fast))
                for L in (0, 1, 75, 150, 170, 247, 248)}
        check(f"v4 §4.3: every plaintext up to 248 bytes is a {floor_len}-byte container",
              set(lens.values()) == {floor_len})
        check("v4 §4.3: 249 bytes is the first plaintext past the floor",
              len(encrypt(bytes(249), pw, version=VERSION_V4, **fast)) == floor_len + 16)
        v3_lens = {L: len(encrypt(bytes(L), pw, version=VERSION_V3, **fast))
                   for L in (75, 150)}
        check("v2 §8 still holds for v3: its lengths differ by the plaintext's",
              v3_lens[150] - v3_lens[75] == 75)

        # Round trips across every boundary the stream can sit on: the floor,
        # one full chunk, and the first byte that needs a second chunk.
        for L in (0, 1, 248, 249, 256, 257, CHUNK_SIZE - 8, CHUNK_SIZE - 7, CHUNK_SIZE):
            msg = os.urandom(L)
            c = encrypt(msg, pw, version=VERSION_V4, **fast)
            opens(f"v4: a {L}-byte plaintext round-trips", lambda c=c: decrypt(c, pw), msg)
            _, _, payload = parse_container(c)
            want_chunks = max(1, math.ceil(padded_len(PAD_PREFIX_LEN + L) / CHUNK_SIZE))
            check(f"v4 §4.1: a {L}-byte plaintext is sealed as {want_chunks} chunk(s)",
                  len(_chunk_layout(len(payload), TAG_LEN)) == want_chunks)

        # §4.4, each step, against streams a conforming writer never produces.
        # Built with the writer's own sealer on a pinned master key, so the
        # only thing wrong with each container is the stream inside it.
        mk = bytes(range(32))
        base = encrypt(v4msg, pw, version=VERSION_V4, master_key=mk, **fast)
        core4, _recs4, pay4 = parse_container(base)
        head4 = base[:len(base) - len(pay4)]

        def with_stream(stream: bytes) -> bytes:
            return head4 + _seal_stream(core4, mk, stream)

        good = pad_stream(v4msg)
        opens("v4 §4.4: the writer's own stream opens (the control for the rest)",
              lambda: decrypt(with_stream(good), pw), v4msg)
        rejects("v4 §4.4 step 1: a stream shorter than the prefix",
                lambda: decrypt(with_stream(b"\x00" * 4), pw))
        rejects("v4 §4.4 step 3: a prefix claiming more bytes than the stream holds",
                lambda: decrypt(with_stream((1 << 40).to_bytes(8, "big") + good[8:]), pw))
        rejects("v4 §4.4 step 4: a stream padded by another rule, even with zeros",
                lambda: decrypt(with_stream(good + b"\x00"), pw))
        rejects("v4 §4.4 step 4: a stream one byte short of its bucket",
                lambda: decrypt(with_stream(good[:-1]), pw))
        rejects("v4 §4.4 step 5: a non-zero padding byte at the end",
                lambda: decrypt(with_stream(good[:-1] + b"\x01"), pw))
        rejects("v4 §4.4 step 5: a non-zero padding byte right after the plaintext",
                lambda: decrypt(with_stream(good[:8 + len(v4msg)] + b"\x80"
                                            + good[9 + len(v4msg):]), pw))
        rejects("v4 §4.4 step 5: the prefix undercounting, so plaintext reads as padding",
                lambda: decrypt(with_stream((len(v4msg) - 1).to_bytes(8, "big") + good[8:]), pw))
        # The version byte is in the AAD (§2), so neither relabelling opens.
        rejects("v4 §2: a v4 container relabelled v3 fails on every chunk",
                lambda: decrypt(base[:4] + bytes([VERSION_V3]) + base[5:], pw))
        v3one4 = encrypt(v4msg, pw, version=VERSION_V3, **fast)
        rejects("v4 §2: a v3 container relabelled v4 fails on every chunk",
                lambda: decrypt(v3one4[:4] + bytes([VERSION_V4]) + v3one4[5:], pw))

        # §2, §6: slot editing is v3's and leaves the container v4.
        pw2, pw3 = "second holder", "new password"
        two = add_slot(v4one, pw, pw2, **fast)
        check("v4 §2: enrolling a slot keeps the version", two[4] == VERSION_V4)
        opens("v4 §2: the enrolled slot opens the padded payload",
              lambda: decrypt(two, pw2), v4msg)
        check("v4 §2: enrolment did not touch the payload",
              parse_container(two)[2] == parse_container(v4one)[2])
        one_again = remove_slot(two, 1, unlock_password=pw)
        check("v4 §2: revocation keeps the version and the payload",
              one_again[4] == VERSION_V4
              and parse_container(one_again)[2] == parse_container(v4one)[2])
        rewrapped = rewrap_slot(v4one, 0, pw, pw3, **fast)
        opens("v4 §2: a re-wrapped slot opens the padded payload",
              lambda: decrypt(rewrapped, pw3), v4msg)
        check("v4 §2: re-wrapping keeps the version", rewrapped[4] == VERSION_V4)
        # v3 §1.1's strip attack is still announced on v4.
        _c, recs2, pay2 = parse_container(two)
        stripped = (bytearray(two[:SLOT_TABLE_OFFSET_V3]))
        stripped[SLOT_COUNT_OFFSET_V3] = 1
        reports("v4 §2: a stripped v4 table is still reported",
                lambda: decrypt_report(bytes(stripped) + recs2[0] + pay2,
                                       pw).slot_table_authentic, False)

        # §8's published vector. v3 §8's inputs with the version and one word
        # of the plaintext changed, real Argon2id cost and all, so the hex in
        # the document cannot drift from what this file writes.
        vec_pw = "correct horse battery staple \u2014 test only"
        vec_pt = b"Keymaker fixture - KEYM v4 / argon2id / aes-256-gcm"
        vec_mk = bytes.fromhex("404142434445464748494a4b4c4d4e4f"
                               "505152535455565758595a5b5c5d5e5f")
        vec = encrypt(vec_pt, vec_pw, kdf_id=KDF_ARGON2ID, cipher_id=CIPHER_AES,
                      time_cost=3, memory_kib=65536, parallelism=4,
                      salt=bytes.fromhex("00112233445566778899aabbccddeeff"
                                         "00112233445566778899aabbccddeeff"),
                      master_key=vec_mk,
                      container_id=bytes.fromhex("0123456789abcdef0123456789abcdef"),
                      version=VERSION_V4)
        check("v4 §8: the published vector is 425 bytes", len(vec) == 425)
        check("v4 §8: the published core header reproduces",
              vec[:24].hex() == "4b45594d040000000123456789abcdef0123456789abcdef")
        check("v4 §8: K_table is v3 §8's, since only the master key feeds it",
              slot_table_key(vec_mk).hex()
              == "351351be1b09b978ae98feede32b49f98af1acd365aeda6943178985395e7cf6")
        check("v4 §8: the published slot_table_mac reproduces",
              vec[25:57].hex()
              == "2b57f2b782ba97fe97cf4f18455c21e27d9286d749ce5aa5ff9c76a1fed44c11")
        check("v4 §8: the published container reproduces byte for byte",
              vec.hex() ==
              "4b45594d040000000123456789abcdef0123456789abcdef012b57f2b782ba97"
              "fe97cf4f18455c21e27d9286d749ce5aa5ff9c76a1fed44c1100010000000000"
              "0000112233445566778899aabbccddeeff00112233445566778899aabbccddee"
              "ff00030001000004008e7b9e001250f449d30882f58e5d93c85bb8a8e6459ea5"
              "8ebba4ecc919f86d5c31a2e4a961d80c1b34957112c55e92ddb3ae733192a6e4"
              "725beff0a4ed88081ff33e43e1706716c145d27e0a55965b2bb169dd9f809630"
              "121604f971fec25aa62f06aac5737bd0c139e7a07d41a6a48edcf2868f64b1f9"
              "e31146e75116808c42530044fa45aa06db4459dda1d22ef646d4790d3769ba81"
              "26b022115b28841829f1f40096ebc4acf10b9dad99fada24566f1b6ba0604336"
              "5d5a508c80572e3c1486888e3f4cafcbe3a225b1bafe3fd211dcecfd635f2b32"
              "c5de3ffe575d3c696e8cb27777cb148bdf285d75e8464065939853297de066e2"
              "dbe384123dda057182fb2656f5c735cbc975e8fd07b1d019807174fc25b084fd"
              "3ad0326314c796dde9346618e2ec7e29768b432206d2a99d212e17be19e8fb44"
              "420bacf2a03e69291d")
        opens("v4 §8: the published vector opens to its plaintext",
              lambda: decrypt(vec, vec_pw), vec_pt)

        # §5: inspect says what is knowable and not what is not.
        text = _inspect(v4one)
        check("v4: inspect names the version and the padded stream, not the plaintext length",
              text.startswith("KEYM v4") and "padded bytes" in text
              and f"{len(v4msg)} plaintext bytes" not in text)

        # §6: the §7.2 subset excludes v4, and the writer says so.
        v4page = encrypt(v4msg, pw, version=VERSION_V4, kdf_id=KDF_PBKDF2, **fast)
        check("v4 §6: the WebCrypto profile names v4 as outside the subset",
              any("0x04" in r for r in webcrypto_profile_violations(v4page)))
        check("v4 §6: the self-extract writer refuses a v4 container",
              _raises_usage(lambda: check_selfextract_policy(v4page)))
        check("...and a v3 container with the same slot is inside it",
              webcrypto_profile_violations(
                  encrypt(v4msg, pw, version=VERSION_V3, kdf_id=KDF_PBKDF2, **fast)) == [])

        # The CLI: --pad writes v4, decrypt opens it, and --v2 with --pad is
        # one choice too many.
        with _tempfile.TemporaryDirectory() as d:
            src, dst, back = (os.path.join(d, n) for n in ("in.bin", "out.keym", "back.bin"))
            open(src, "wb").write(v4msg)
            code, _o, err = _cli(["encrypt", "--kdf", "pbkdf2", "--iterations", "600000",
                                  "--pad", "--password", pw, "--in", src, "--out", dst])
            check("v4 CLI: encrypt --pad writes a v4 container",
                  code == 0 and open(dst, "rb").read()[4] == VERSION_V4)
            code, out, _e = _cli(["inspect", "--in", dst])
            check("v4 CLI: inspect reads it as v4", code == 0 and out.startswith("KEYM v4"))
            code, _o, _e = _cli(["decrypt", "--password", pw, "--in", dst, "--out", back])
            check("v4 CLI: decrypt recovers the bytes",
                  code == 0 and open(back, "rb").read() == v4msg)
            code, _o, err = _cli(["encrypt", "--kdf", "pbkdf2", "--iterations", "600000",
                                  "--pad", "--v2", "--password", pw, "--in", src,
                                  "--out", dst + ".2"])
            check("v4 CLI: --pad with --v2 is refused in a sentence",
                  code == 1 and "choose one" in err and not os.path.exists(dst + ".2"))

    v4_crash = None
    try:
        _v4_section()
    except (KeymError, UsageError, AssertionError, ValueError) as exc:
        v4_crash = f"{type(exc).__name__}: {exc}"
    check(f"the v4 section ran to completion{'' if v4_crash is None else f' ({v4_crash})'}",
          v4_crash is None)

    # --- the multi-secret matrix -------------------------------------------
    #
    # password x key file x share set x passkey, over both versions, all three
    # ciphers and both KDFs. Each of those axes is covered somewhere above; the
    # combinations mostly were not, and a container carrying every kind of slot
    # at once is the one an heir is most likely to be holding — it is what the
    # app writes when every option is switched on.
    #
    # Cheap parameters throughout, as everywhere else here: this is about the
    # format's behaviour under combination, not about KDF cost.
    def _matrix_section() -> None:
        m_pw, m_kf, m_prf = "matrix password", b"\xa5" * 512, bytes(range(200, 232))
        m_msg = b"every kind of slot at once"
        for m_ver in (VERSION_V2, VERSION_V3):
            for m_cid, m_cn in ((CIPHER_AES, "aes"), (CIPHER_CHACHA, "chacha"),
                                (CIPHER_CHAINED, "chained")):
                for m_kid, m_kn in ((KDF_PBKDF2, "pbkdf2"), (KDF_ARGON2ID, "argon2id")):
                    for m_use_kf in (False, True):
                        kf = m_kf if m_use_kf else None
                        tag = f"v{m_ver}/{m_cn}/{m_kn}/{'keyfile' if m_use_kf else 'no keyfile'}"
                        base = encrypt(m_msg, m_pw, kdf_id=m_kid, cipher_id=m_cid,
                                       keyfile_bytes=kf, version=m_ver, **fast)
                        enrolled, m_shares = add_shamir_slot(base, m_pw, 2, 3,
                                                             unlock_keyfile=kf)
                        enrolled = add_passkey_slot(enrolled, m_pw, m_prf,
                                                    unlock_keyfile=kf)
                        opens(f"{tag}: the password still opens it",
                              lambda c=enrolled, k=kf: decrypt(c, m_pw, keyfile_bytes=k), m_msg)
                        opens(f"{tag}: two shares open it with no other secret",
                              lambda c=enrolled, sh=m_shares: decrypt(c, None, shares=sh[:2]),
                              m_msg)
                        # Not the lowest-indexed pair: §4.6 selects the k lowest
                        # of whatever it is given, so any two must reconstruct.
                        opens(f"{tag}: shares 2 and 3 open it too",
                              lambda c=enrolled, sh=m_shares: decrypt(c, None, shares=sh[1:3]),
                              m_msg)
                        opens(f"{tag}: the passkey opens it alone",
                              lambda c=enrolled: decrypt(c, None, prf_output=m_prf), m_msg)
                        opens(f"{tag}: holding every secret at once still opens it",
                              lambda c=enrolled, k=kf, sh=m_shares: decrypt(
                                  c, m_pw, keyfile_bytes=k, shares=sh[:2], prf_output=m_prf),
                              m_msg)
                        rejects(f"{tag}: one share is not two",
                                lambda c=enrolled, sh=m_shares: decrypt(c, None, shares=sh[:1]))
                        rejects(f"{tag}: a wrong PRF output",
                                lambda c=enrolled: decrypt(c, None, prf_output=bytes(32)))
                        if m_use_kf:
                            # The flag describes the slot, not the container:
                            # the passphrase slot needs the key file and the
                            # HKDF slots must not claim to.
                            rejects(f"{tag}: the password without the key file",
                                    lambda c=enrolled: decrypt(c, m_pw))
                            table = (SLOT_TABLE_OFFSET if m_ver == VERSION_V2
                                     else SLOT_TABLE_OFFSET_V3)
                            width = slot_len(m_cid)
                            flags = [enrolled[table + i * width + 2] for i in range(3)]
                            check(f"{tag}: only the passphrase slot flags a key file",
                                  bool(flags[0] & SLOT_FLAG_KEYFILE)
                                  and not (flags[1] & SLOT_FLAG_KEYFILE)
                                  and not (flags[2] & SLOT_FLAG_KEYFILE))

    matrix_crash = None
    try:
        _matrix_section()
    except (KeymError, UsageError, AssertionError, ValueError) as exc:
        matrix_crash = f"{type(exc).__name__}: {exc}"
    check(f"the multi-secret matrix ran to completion"
          f"{'' if matrix_crash is None else f' ({matrix_crash})'}",
          matrix_crash is None)

    failed = [name for name, ok in checks if not ok]

    for name, ok in checks:
        print(f"  {'ok  ' if ok else 'FAIL'} {name}")
    print()
    if failed:
        print(f"{len(failed)} of {len(checks)} checks FAILED")
        return 1
    print(f"All {len(checks)} checks passed.")
    return 0


# `dir_fd` support: with it the writer holds the target's directory open and
# does every step relative to that descriptor, so replacing the directory with
# a symlink while the command runs cannot move the output to somewhere else.
_DIR_FD = (
    hasattr(os, "O_DIRECTORY")
    and os.open in os.supports_dir_fd
    and os.rename in os.supports_dir_fd  # os.replace takes the same arguments
    and os.unlink in os.supports_dir_fd
    and os.stat in os.supports_dir_fd
)


def _refuse_protected(path: str, st: os.stat_result, protected) -> None:
    """Raise when `st` is one of the files the command reads or prints into."""
    for label, ident in protected:
        if (st.st_dev, st.st_ino) == ident:
            raise UsageError(
                f"refusing to write {path}: it is the same file as {label}. "
                f"It was not when this command started, so something changed "
                f"it while the command ran. The target was not changed."
            )


class _AtomicPrivateWriter:
    """
    What `open_private` returns for a regular file or a path with nothing at it:
    a context manager over a 0600 temporary file in the target's own directory.

    Constructing one touches nothing. The directory descriptor and the
    temporary file are acquired in `__enter__`, so a writer that is built and
    never entered holds no descriptor and leaves no file, and a failure while
    acquiring them is cleaned up there, since `__exit__` is not called when
    `__enter__` raises.

    Leaving the block cleanly flushes, fsyncs, closes and `os.replace`s the
    temporary file over the target, so the target is either the old bytes or
    the complete new ones and never a prefix of them. Leaving it with an
    exception, including a write that failed part-way and a Ctrl-C, closes and
    unlinks the temporary file and leaves the target exactly as it was. That
    is an ordinary `__exit__`, best effort.

    The temporary file has to be in the same directory because `os.replace` is
    only atomic within one filesystem. It is named `.keym-<random>.tmp`: a
    short fixed name, not one built from the target's, so its length in bytes
    cannot exceed the filesystem's limit however long or non-ASCII the target
    name is. It is only ever unlinked, and only ever reported, once it has
    actually been created; a failure to create it leaves nothing to clean up.
    A single Ctrl-C unwinds as KeyboardInterrupt and removes it. A second one
    that lands while the first is being cleaned up can skip the removal, and a
    process that is killed (SIGTERM, SIGHUP, SIGKILL), or loses power, never
    runs the cleanup at all: the temporary file then stays, mode 0600, beside
    the target, and may hold plaintext. The target is untouched either way,
    because it is only ever replaced by the rename. If the temporary file was
    created and cannot be removed, a warning on standard error names it.

    The directory is opened O_RDONLY, else O_PATH (Linux, which needs no read
    permission on it, so a directory that is only writable and searchable, mode
    0333, works), else the writer falls back to paths. The fallback has no
    descriptor to pin the directory with, so it is the weaker of the three; and
    an O_PATH descriptor cannot be fsynced, so the rename is then not forced to
    disk by this tool.

    Just before the rename the target is looked at once more, and the write is
    abandoned, temporary file removed, if it has become one of the files this
    command reads (`protected`). That narrows the window in which something
    can swap the target for an input after `main` checked; it does not close
    it, because nothing in the filesystem API makes "check, then rename" one
    step. What the descriptor-relative calls below do close is the swap of the
    target's parent directory after the writer was entered.
    """

    def __init__(self, path: str, directory: str, name: str, protected) -> None:
        self._path = path
        self._directory = directory
        self._name = name
        self._protected = list(protected)
        self._dirfd: Optional[int] = None
        self._fh = None
        self._tmpname = ""
        # Set only once the temporary file exists; `None` means there is
        # nothing to unlink and nothing to warn about.
        self._tmp_ref: Optional[str] = None
        self._tmp_display = ""

    def __enter__(self):
        try:
            self._dirfd = self._open_dir()
            self._create_temp()
        except BaseException:
            self._abort()
            raise
        return self._fh

    def _open_dir(self) -> Optional[int]:
        if not _DIR_FD:
            return None
        for access in (os.O_RDONLY, getattr(os, "O_PATH", None)):
            if access is None:
                continue
            try:
                return os.open(self._directory, access | os.O_DIRECTORY
                               | getattr(os, "O_CLOEXEC", 0))
            except OSError:
                continue
        return None

    def _create_temp(self) -> None:
        path, directory = self._path, self._directory
        flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
        fd = -1
        try:
            for _ in range(64):
                tmpname = ".keym-" + secrets.token_hex(6) + ".tmp"
                ref = (tmpname if self._dirfd is not None
                       else os.path.join(directory, tmpname))
                try:
                    fd = os.open(ref, flags, 0o600, dir_fd=self._dirfd)
                except FileExistsError:
                    continue
                self._tmpname, self._tmp_ref = tmpname, ref
                self._tmp_display = os.path.join(directory, tmpname)
                break
            else:
                raise UsageError(f"cannot write {path}: could not find an unused "
                                 f"temporary file name in {directory}")
            if hasattr(os, "fchmod"):
                try:
                    os.fchmod(fd, 0o600)
                except OSError as e:
                    raise UsageError(
                        f"cannot make {path} readable only by you: {e.strerror}. "
                        f"The output would be readable by other accounts, so "
                        f"nothing was written. Pick another path."
                    ) from None
            self._fh = os.fdopen(fd, "wb")
        except OSError as e:
            raise UsageError(_cannot_create_message(path, directory, e)) from None
        finally:
            if fd >= 0 and self._fh is None:
                try:
                    os.close(fd)
                except OSError:
                    pass

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc_type is not None:
            self._abort()
            return False
        try:
            self._fh.flush()
            os.fsync(self._fh.fileno())
            self._fh.close()
            self._recheck()
            self._replace()
        except BaseException:
            self._abort()
            raise
        # The rename is only durable once the directory entry is. Best effort:
        # Windows cannot open a directory, some filesystems refuse fsync on
        # one, and an O_PATH descriptor cannot be fsynced at all. The file's
        # own bytes were already synced above.
        try:
            if self._dirfd is not None:
                os.fsync(self._dirfd)
            else:
                dfd = os.open(os.path.dirname(self._path) or ".", os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
        except OSError:
            pass
        self._close_dir()
        return False

    def _recheck(self) -> None:
        if not self._protected:
            return
        try:
            st = (os.stat(self._name, dir_fd=self._dirfd) if self._dirfd is not None
                  else os.stat(self._path))
        except OSError:
            return  # nothing there, so it is not an input
        _refuse_protected(self._path, st, self._protected)

    def _replace(self) -> None:
        try:
            if self._dirfd is not None:
                os.replace(self._tmpname, self._name,
                           src_dir_fd=self._dirfd, dst_dir_fd=self._dirfd)
            else:
                os.replace(self._tmp_ref, self._path)
        except OSError as e:
            hint = ""
            if e.errno == errno.EBUSY:
                hint = (" A file that is mounted over (a bind mount, or a "
                        "container's single-file mount) cannot be replaced by "
                        "a rename, and this tool will not fall back to "
                        "writing into it in place.")
            raise UsageError(
                f"cannot replace {self._path}: {e.strerror}.{hint} The target "
                f"was not changed. Write to another path."
            ) from None
        self._tmp_ref = None

    def _discard_temp(self) -> None:
        """Unlink the temporary file if one was created, once."""
        ref, self._tmp_ref = self._tmp_ref, None
        if ref is None:
            return
        try:
            os.unlink(ref, dir_fd=self._dirfd)
        except FileNotFoundError:
            pass
        except OSError as e:
            self._strand(e)

    def _strand(self, e: OSError) -> None:
        try:
            print(
                f"warning: could not remove the temporary file "
                f"{self._tmp_display}: {e.strerror}. It may hold the output, "
                f"plaintext included, and is readable only by you. Delete it "
                f"yourself.",
                file=sys.stderr,
            )
        except Exception:
            pass

    def _close_dir(self) -> None:
        dfd, self._dirfd = self._dirfd, None
        if dfd is not None:
            try:
                os.close(dfd)
            except OSError:
                pass

    def _abort(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            except (OSError, ValueError):
                pass
        self._discard_temp()
        self._close_dir()


def _cannot_create_message(path: str, directory: str, e: OSError) -> str:
    if e.errno in (errno.EACCES, errno.EPERM, errno.EROFS):
        if not os.path.lexists(path):
            # A new file: there is no existing file whose permissions could be
            # the problem, so say plainly that the directory is.
            return (
                f"cannot create {path}: the directory {directory} is not "
                f"writable ({e.strerror}), so the new file could not be "
                f"created. Nothing was written."
            )
        return (
            f"cannot write {path}: {e.strerror} in the directory {directory}. "
            f"Output is written to a temporary file there and then moved into "
            f"place, so the directory must be writable even when the file "
            f"itself is. Nothing was written."
        )
    return f"cannot write {path}: {e.strerror} (in the directory {directory})"


def open_private(path: str, protected=()):
    """
    Open `path` for writing, readable only by its owner, and replace it
    atomically.

    `open(path, "wb")` creates at 0666 & ~umask, which on a stock Linux or
    macOS account is 0644 — world-readable. On the decrypt path that file is
    the plaintext, so an heir following RECOVERY.md on a shared machine writes
    a seed phrase every other account can read, and nothing tells them.

    Applied to every `--out` write, not only the plaintext one. A container
    is not secret, so this is stricter than it needs to be there; one rule with
    no exceptions is the version that survives the next subcommand being added,
    where a conditional is the thing someone forgets. Widening afterwards is
    one `chmod`, and it is the user's call to make.

    Four things are refused, all for the shared machine this function exists
    for. A symlink at `--out`: writing through it puts the plaintext wherever
    whoever planted it chose. A regular file that already exists and belongs to
    another user: `O_NOFOLLOW` does nothing for that, the file is theirs, and
    writing into it hands them the plaintext. A regular file whose mode cannot
    be narrowed to 0600: the write would be readable by other accounts, which
    is the one outcome this helper exists to prevent. And anything that is not
    a regular file, a character device aside: a named pipe is the one thing an
    unprivileged account can leave at a path that is not a symlink and not a
    file it owns, and writing into it hands the plaintext straight to whoever
    is reading the other end. `/dev/null` and a terminal are character devices,
    which only root can create, so they stay allowed and are opened as they
    always were, with no temporary file and no mode change: there are no mode
    bits to narrow on a device, and `chmod 600 /dev/null` as root, which this
    used to do, is not a thing a writer of containers should be doing.

    A regular file, or no file at all, is written through a temporary file and
    replaced atomically; see `_AtomicPrivateWriter`. The target is never opened
    for writing for real, so it is never truncated: a write that fails part-way
    (a full disk, a quota, a single Ctrl-C, a kill) leaves an existing target as
    it was. The temporary file is removed on an exception, a single Ctrl-C
    included; a process that is killed (SIGTERM, SIGHUP, SIGKILL) or loses
    power leaves it behind, mode 0600, and it may hold plaintext. The new file
    is 0600 whatever the old one was, which is also what narrows an existing
    world-readable target. What that costs, all of it deliberate:
      * the target's directory must be writable, even when the file is; it
        need not be readable;
      * a nearly full filesystem needs room for the old file and the new one
        together until the rename;
      * the new file is a new inode: other hard links to the old target keep
        the old bytes, and its group, ACLs and extended attributes are the
        defaults for a new file, not the old file's;
      * a target that cannot be renamed over, such as a single file mounted
        over with a bind mount, is refused with its reason and is never
        written in place instead.
    A read-only existing target is still refused, as it was before, by probing
    it for write access first.

    This function itself creates nothing and holds nothing when it returns the
    writer: the directory descriptor and the temporary file are acquired when
    the `with` block is entered, and an error there (an unwritable directory,
    say) is raised from the `with` statement.

    `protected` is a list of (description, (st_dev, st_ino)) for the files the
    command reads or prints into. A target that is one of them is refused, once
    when it is probed and once more just before the rename.

    O_EXCL is deliberately not used on the target. Refusing to overwrite would
    strand the ordinary case of re-running a command after a typo, and this is
    a recovery tool. The temporary file does use it, so two runs never share one.

    The probe opens the target O_WRONLY, with neither O_CREAT nor O_TRUNC, so
    it can fail for a read-only file but changes nothing about it; what it
    gives is `fstat`, for the type, owner and identity checks. It is also
    non-blocking so that the pipe check can happen at all: opening a FIFO for
    writing with no reader blocks until one arrives, which would hang the tool
    before `fstat` ever ran. With no reader the open fails instead, and with
    one waiting it succeeds and `fstat` names the pipe. The descriptor is
    closed again before this returns for a regular file, and has the flag
    cleared first for a device.

    This function does not know what the command reads beyond `protected`.
    Refusing an `--out` that names one of the command's inputs is
    `_refuse_output_aliasing`, which `main` runs before anything is read,
    prompted for or created.
    """
    directory = os.path.dirname(path) or "."
    name = os.path.basename(path)
    if name in ("", ".", ".."):
        raise UsageError(f"cannot write {path}: Is a directory")
    flags = (
        os.O_WRONLY
        | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    )
    not_a_file = (
        f"refusing to write {path}: it is not a regular file (a pipe, a "
        f"socket or a directory). On a shared machine that is something "
        f"someone else put there, and writing into it would hand them the "
        f"output. Remove it, or pick another path."
    )
    symlink = (
        f"refusing to write {path}: it is a symbolic link. Writing "
        f"through it would put the output somewhere chosen by whoever "
        f"created the link. Remove it, or pick another path."
    )
    probe: Optional[int]
    try:
        probe = os.open(path, flags)
    except FileNotFoundError:
        # Nothing there to probe. A dangling symlink looks the same to
        # open() without O_CREAT on some platforms, so ask lstat before
        # creating.
        try:
            is_link = stat.S_ISLNK(os.lstat(path).st_mode)
        except OSError:
            is_link = False
        if is_link:
            raise UsageError(symlink) from None
        probe = None
    except OSError as e:
        # ELOOP here means O_NOFOLLOW did its job, and the generic strerror
        # for it ("Too many levels of symbolic links") describes a
        # completely different problem. ENXIO is a FIFO with nobody
        # reading it, or a socket: "No such device or address" says
        # nothing an heir can act on. Everything else — no write
        # permission on an existing file, a read-only filesystem — is an
        # ordinary mistake that was answering with a traceback.
        if e.errno == errno.ELOOP:
            raise UsageError(symlink) from None
        if e.errno == errno.ENXIO:
            raise UsageError(not_a_file) from None
        hint = ""
        if e.errno in (errno.EACCES, errno.EPERM):
            hint = (f" (it needs write permission on the file and search "
                    f"permission on the directory {directory})")
        raise UsageError(f"cannot write {path}: {e.strerror}{hint}") from None

    if probe is not None:
        try:
            st = os.fstat(probe)
            if stat.S_ISCHR(st.st_mode):
                if hasattr(os, "O_NONBLOCK"):
                    import fcntl
                    fcntl.fcntl(probe, fcntl.F_SETFL,
                                fcntl.fcntl(probe, fcntl.F_GETFL)
                                & ~os.O_NONBLOCK)
                return os.fdopen(probe, "wb")
            if not stat.S_ISREG(st.st_mode):
                raise UsageError(not_a_file)
            if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                raise UsageError(
                    f"refusing to write {path}: it already exists and belongs "
                    f"to another user. On a shared machine that is a file "
                    f"someone else put there, and writing into it would hand "
                    f"them the output. Remove it, or pick another path."
                )
            _refuse_protected(path, st, protected)
        except BaseException:
            os.close(probe)
            raise
        os.close(probe)

    return _AtomicPrivateWriter(path, directory, name, protected)


def warn_argv_secrets(args: argparse.Namespace) -> None:
    """
    Say so when key material arrived as a command-line argument.

    `--password` has warned about this since keym.py and the reason is
    unchanged for the other two: an argument is written to the shell's history
    file and is visible in `ps` to every other account on the machine for as
    long as the process runs. What differs is only how directly the argument
    opens the container. A Shamir share is one of the k pieces that
    reconstruct the master key, and a PRF output unwraps a passkey slot on its
    own — neither is a hint about a secret, both are the secret.

    `--shares-from` is the way out for shares, so the warning names it. There
    is no file-based equivalent for `--prf-output`: it comes from an
    authenticator, one invocation at a time.
    """
    if getattr(args, "shares", None):
        print(
            "warning: --share was read from the command line, so it is now in "
            "your shell history and was visible in the process list. A share is "
            "key material. Prefer --shares-from with a file only you can read.",
            file=sys.stderr,
        )
    if getattr(args, "prf_output", None):
        print(
            "warning: --prf-output was read from the command line, so it is now "
            "in your shell history and was visible in the process list. It "
            "unwraps a passkey slot on its own.",
            file=sys.stderr,
        )
    # The conformance-only inputs are the key material itself, or reconstruct
    # it, and were the one kind of secret this never mentioned.
    for flag, attr in (
        ("--master-key", "master_key"),
        ("--share-secret", "share_secret"),
        ("--share-coefficients", "share_coefficients"),
    ):
        if getattr(args, attr, None):
            print(
                f"warning: {flag} was read from the command line, so it is now "
                f"in your shell history and was visible in the process list. "
                f"It is the key material itself; it exists for conformance "
                f"testing, not for real backups.",
                file=sys.stderr,
            )


def resolve_password(supplied: Optional[str], confirm: bool = False) -> str:
    """
    Prefer an interactive prompt over --password.

    Identical in behaviour to keym.py's, and identical for the same reason: a
    password passed as an argument lands in shell history and is visible in the
    process list to every other user on the machine, for as long as the KDF runs
    — which for Argon2id is seconds, by design. That is the wrong default for a
    tool whose entire job is handling someone's real secret.
    """
    if supplied is not None:
        print(
            "warning: --password was read from the command line, so it is now in "
            "your shell history and was visible in the process list. Prefer the "
            "interactive prompt for real secrets.",
            file=sys.stderr,
        )
        pw = supplied
    else:
        import getpass

        pw = getpass.getpass("Password: ")
        if confirm and pw != getpass.getpass("Confirm password: "):
            raise UsageError("passwords did not match")
    # `confirm` is the writer's call. A container written with an empty
    # password opens for anyone who finds it, and this script is the
    # reference writer; the app refuses the same thing at its password
    # policy. Reading is left alone: a container that was written with one
    # elsewhere still has to open.
    if confirm and not pw:
        raise UsageError(
            "refusing to encrypt with an empty password: the container would "
            "open for anyone who found it"
        )
    return pw


def hex_arg(flag: str, value: Optional[str]) -> Optional[bytes]:
    """
    A conformance-only hex argument, or None when it was not given.

    `bytes.fromhex` raises ValueError, which the command handlers do not
    catch, so a mistyped `--salt` was answered with the "internal error"
    message this file reserves for its own bugs.
    """
    if not value:
        return None
    try:
        return bytes.fromhex(value)
    except ValueError:
        raise UsageError(f"{flag} must be hexadecimal") from None


# The subcommands whose input *is* a container, in any of the encodings §7
# defines. `encrypt` takes plaintext, `join` takes parts and `extract` is the
# encoding step itself, so none of them belong here: unwrapping a plaintext that
# happens to contain the §7.2 sentinel would encrypt the wrong bytes.
CONTAINER_COMMANDS = frozenset(
    {"inspect", "split", "embed", "add-shares", "add-passkey", "decrypt"})


def _read_input(args) -> bytes:
    """
    ``--in`` or stdin, as bytes.

    The open() is guarded because a mistyped path is the most ordinary thing a
    person does, and an unguarded one answered with a FileNotFoundError
    traceback. To an heir following RECOVERY.md, a Python traceback is
    indistinguishable from "the backup is destroyed".
    """
    if not args.infile:
        return sys.stdin.buffer.read()
    try:
        with open(args.infile, "rb") as fh:
            return fh.read()
    except OSError as e:
        raise UsageError(f"cannot read {args.infile}: {e.strerror}") from None


def unwrap_container(data: bytes, source: str, armor_expected: bool = False) -> bytes:
    """
    The container inside whatever ``source`` turned out to be: a §7.2 page, §7
    armor, or the bytes themselves.

    Every command in CONTAINER_COMMANDS goes through here, so that a page opens
    under `inspect` exactly as it does under `decrypt`. It did not: `decrypt`
    unwrapped a page and `inspect` said "not a KEYM container", and RECOVERY.md
    sends the heir to `inspect` first. `split` was worse, it cut the HTML into
    paper parts without noticing.

    Every failure is a UsageError that names the file and the problem. The
    library raises ValueError for a page whose markers are damaged and
    UnicodeDecodeError for bytes that are not text, and neither is anything
    `main` catches, so a page with its END marker edited out, the one file an
    heir was left, after a decade, reached the "internal error" branch and
    exited 2. A KeymError would be wrong here too: §6's one fixed message is
    for rejections that involve a secret, and no secret has been touched yet.
    "decryption failed" from `split` sends a person to retype a password that
    the command never asked for.
    """
    kind = detect(data)
    # FORMAT-AUDIO-STEGO.md, "Hand over the container". Unwrapped here for the
    # reason a page is: RECOVERY.md sends an heir to `inspect` and `decrypt`,
    # and both have to work on the file they were left. Every failure names the
    # file and the problem, and none of them is "decryption failed".
    if kind == "kaud-wav":
        try:
            return extract_audio(data)
        except CarrierError as e:
            raise UsageError(f"{source} is a WAV file, and {e}") from None
    if kind == "audio-not-wav":
        raise UsageError(f"{source}: {_converted_copy(compressed_audio_name(data))}")
    if kind == "keym2-selfextract":
        try:
            return extract_selfextract(data)
        except ValueError as e:
            raise UsageError(
                f"the marked region of {source} is not intact: {e}. "
                "Recover from another copy") from None
        except KeymError:
            raise UsageError(
                f"the marked region of {source} is not intact: the keym2: "
                "text between the markers does not decode. Recover from "
                "another copy") from None
    if not (armor_expected or kind == "keym2-armor"):
        return data
    if kind.startswith("keym-binary"):
        raise UsageError(
            f"{source} is a binary container, not keym2: text. Run this "
            "without --armor")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise UsageError(
            f"{source} is not keym2: text: it contains bytes that are not "
            "UTF-8") from None
    if not _strip_ignorable(text).startswith(ARMOR_PREFIX.decode()):
        raise UsageError(
            f"{source} does not start with keym2: so it is not a KEYM v2 text "
            "backup (the prefix is case-sensitive)")
    try:
        return dearmor(text)
    except KeymError:
        raise UsageError(
            f"the keym2: text in {source} is not intact: a character that is "
            "not base64url. Recover from another copy") from None


def _load_container(args) -> bytes:
    """``--in`` or stdin, unwrapped. See unwrap_container."""
    return unwrap_container(_read_input(args), args.infile or "stdin",
                            armor_expected=bool(getattr(args, "armor", False)))


# Exit status. 0 success; 1 an ordinary refusal (a wrong password, a damaged file,
# a missing or unreadable input: UsageError, KeymError and OSError, in the guard
# at the foot of this file); 2 argparse's own refusal of the command line, or an
# internal error this build has no message for (it prints that it has none);
# 3 this machine could not supply
# the memory or threads an Argon2id slot needs, so what was supplied could not be
# fully checked, or a slot being written could not be derived (§6.2). Three is its
# own number so a script, or a person reading `$?`, can tell "try a bigger
# machine" from "that password is wrong".
EXIT_MEMORY_UNAVAILABLE = 3


_STDOUT_LABEL = "standard output (redirected to a file)"
_STDERR_LABEL = "standard error (redirected to a file)"
_STD_LABELS = (_STDOUT_LABEL, _STDERR_LABEL)


def _identity(path: str) -> Optional[tuple]:
    """
    (st_dev, st_ino) of what `path` names, following symlinks, or None.

    This is what `os.path.samefile` compares, so a relative and an absolute
    spelling, a symlink and a hard link all give the same pair. None for a path
    that does not exist and for a character device: `--out /dev/null` is a
    throwaway and nothing is truncated or replaced there. A filesystem that
    reports st_ino as 0 for everything is the one case this over-reports;
    refusing there is the safe direction.
    """
    try:
        st = os.stat(path)
    except OSError:
        return None
    if stat.S_ISCHR(st.st_mode):
        return None
    return (st.st_dev, st.st_ino)


def _stream_identity(stream) -> Optional[tuple]:
    """(st_dev, st_ino) of a standard stream, only when it is a regular file."""
    try:
        st = os.fstat(stream.fileno())
    except (OSError, ValueError, AttributeError):
        return None  # closed, or replaced in-process by something with no fd
    return (st.st_dev, st.st_ino) if stat.S_ISREG(st.st_mode) else None


def _reads_stdin(args: argparse.Namespace) -> bool:
    """
    Whether the command takes its data from standard input: no `--in`, and not
    `join` given only `--part`s, the one form that reads nothing.
    """
    if getattr(args, "infile", None):
        return False
    return not (args.cmd == "join" and getattr(args, "parts", None))


def _protected_files(args: argparse.Namespace) -> list:
    """
    [(description, (st_dev, st_ino))] for every file this command reads, and for
    the files standard output and standard error go to when those are regular
    files. `--out` must be none of them. Taken once, before anything is read, and handed to
    `open_private` so it can check again just before the rename.
    """
    found = []
    for flag, path in (
        ("--in", getattr(args, "infile", None)),
        ("--key-file", getattr(args, "key_file", None)),
        ("--shares-from", getattr(args, "shares_from", None)),
    ):
        ident = _identity(path) if path else None
        if ident:
            found.append((f"{flag} {path}", ident))
    if _reads_stdin(args):
        ident = _stream_identity(sys.stdin)
        if ident:
            found.append(("standard input (redirected from a file)", ident))
    ident = _stream_identity(sys.stdout)
    if ident:
        found.append((_STDOUT_LABEL, ident))
    ident = _stream_identity(sys.stderr)
    if ident:
        found.append((_STDERR_LABEL, ident))
    return found


def _refuse_output_aliasing(args: argparse.Namespace, protected: list) -> Optional[str]:
    """
    The error to print when the command would write over a file it reads, else
    None.

    Run by `main` before anything is read, prompted for, derived or created, so
    a refusal leaves every file exactly as it was.

    `--out` equal to `--in` used to be accepted. `open_private` truncated it, and
    a failed write left the only container as a fragment; `decrypt` with both
    the same replaced the container with its own plaintext and exited 0. The
    atomic write in `open_private` stops the first from losing bytes, but it
    cannot make the second right: the run would still succeed and the container
    would be gone. So the aliasing itself is refused.

    Every file the command reads is checked, not only `--in`, because the
    argument for `--in` holds for each of them: `--key-file` and `--shares-from`
    hold key material, and a command that overwrote one with its output would
    destroy the means of opening the very container it just wrote. A key file is
    often the only copy. `--part` is not a file and is not checked. With no
    `--in` the command reads standard input, and `decrypt --out X < X` is the
    same mistake spelled with a redirect, so a standard input that is a regular
    file is checked too, for the commands and argument forms that read it.

    Standard output and standard error are checked as well, when they are
    regular files. Standard output is where `add-shares` prints the one-time
    shares and where every command writes without `--out`: `add-shares --out B
    > B` would print them into the old inode of B after the rename had unlinked
    it, and `decrypt --in X >> X` or `1<>X` would write the plaintext into the
    container. Standard error is where the warnings and the one-line errors
    go: `decrypt --in X 2>> X` would append them to the container, and `--out X
    2> X` would lose them to the rename. Each is refused when it is the same
    file as `--out` or as any input.

    What this can see: `cmd < X > X` and `cmd < X 2> X` are refused, because
    standard input and standard output (or error) are then one file. The shell
    truncated X before this process started, so the refusal cannot bring its
    bytes back; it only stops the command from going on to write into it.

    What it cannot see, and does not try to: a pipe. `cat X | keym2.py decrypt
    --out X` and `--in <(cat X) --out X` hand this process an anonymous pipe
    that says nothing about the file behind it.
    """
    out = getattr(args, "outfile", None)
    out_id = _identity(out) if out else None
    stdout_id = next((i for label, i in protected if label == _STDOUT_LABEL), None)
    stderr_id = next((i for label, i in protected if label == _STDERR_LABEL), None)
    inputs = [(label, i) for label, i in protected if label not in _STD_LABELS]
    if out_id:
        for label, ident in inputs:
            if ident == out_id:
                return (
                    f"refusing to write {out}: it is the same file as {label}. "
                    f"Writing there would replace the input with the output. "
                    f"Write to a new path, check it, then move it into place "
                    f"yourself."
                )
        if stdout_id == out_id:
            return (
                f"refusing to write {out}: standard output is redirected to "
                f"the same file. The output would be moved over it and "
                f"anything printed to standard output, such as the shares "
                f"add-shares prints once, would be lost. Redirect standard "
                f"output to a different file."
            )
        if stderr_id == out_id:
            return (
                f"refusing to write {out}: standard error is redirected to "
                f"the same file. The output would be moved over it and "
                f"anything printed to standard error, such as warnings, "
                f"would be lost. Redirect standard error to a different file."
            )
    for stream, ident, what in (("standard output", stdout_id, "Send the output"),
                                ("standard error", stderr_id, "Send standard error")):
        if ident:
            for label, in_ident in inputs:
                if in_ident == ident:
                    return (
                        f"refusing to run: {stream} is redirected to the "
                        f"same file as {label}. Writing there would overwrite "
                        f"the input. (If the redirect truncated it, the file "
                        f"is already empty.) {what} to a different file."
                    )
    return None


def _report_refusal(message: str, args: argparse.Namespace, protected: list) -> None:
    """
    Print a refusal on standard error, unless standard error is one of the files
    the refusal is protecting: then the message would be written into it, which
    is the very thing being refused. It goes to standard output instead, and if
    that is protected too nothing is printed and the exit status is all there
    is. Stated plainly in the docs: a refusal is never written into a file this
    command was refused for.
    """
    unsafe = {i for label, i in protected if label not in _STD_LABELS}
    out = getattr(args, "outfile", None)
    out_id = _identity(out) if out else None
    if out_id:
        unsafe.add(out_id)
    for stream in (sys.stderr, sys.stdout):
        ident = _stream_identity(stream)
        if ident is None or ident not in unsafe:
            try:
                print(f"error: {message}", file=stream)
            except (OSError, ValueError):
                pass
            return


def main(argv: Optional[list[str]] = None) -> int:
    """`_main`, with §6.2's one extra answer. Every command that opens a
    container walks the slot table, so the answer is given here once."""
    try:
        return _main(argv)
    except KdfMemoryUnavailable as e:
        print(f"error: {e}", file=sys.stderr)
        return EXIT_MEMORY_UNAVAILABLE


def _main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="keym2.py",
        description="Independent reference implementation of the KEYM v2 container format.",
        epilog=("Exit status: 0 worked; 1 refused (wrong password, damaged file, "
                "missing input, or an --out that names a file being read); 2 the "
                "command line was wrong, or an internal error; 3 this machine could "
                "not provide the memory or threads needed, reading or writing; "
                "130 interrupted. See docs/RECOVERY.md."),
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    for name in ("encrypt", "decrypt"):
        p = sub.add_parser(name, help=f"{name} a KEYM v2 container")
        # Optional, and deliberately so — see resolve_password. This mirrors
        # keym.py, and docs/RECOVERY.md tells people to use the prompt; a
        # required flag here would have made that instruction false for exactly
        # the containers the app now writes.
        p.add_argument("--password")
        p.add_argument("--key-file", help="path to the key file, if one was used")
        p.add_argument("--in", dest="infile", help="input path (default: stdin)")
        p.add_argument("--out", dest="outfile", help="output path (default: stdout)")
        p.add_argument("--armor", action="store_true",
                       help="encrypt: emit keym2: text. decrypt: expect it.")
        if name == "decrypt":
            # §4.6. Repeatable, and enough of them means no password is needed
            # at all — which is the entire point of a share set and the thing an
            # heir will be doing with this script.
            p.add_argument("--share", action="append", dest="shares", metavar="KMSHARE1:...",
                           help="a share; repeat until you have the threshold")
            p.add_argument("--shares-from", metavar="PATH",
                           help="read shares from a file, one per line")
            # §4.7. Same role as --share: a secret that is not a password, so
            # holding it means the password prompt is skipped entirely.
            p.add_argument("--prf-output", metavar="HEX",
                           help="32-byte hex WebAuthn PRF output, for a passkey slot")
        if name == "encrypt":
            p.add_argument("--kdf", choices=["pbkdf2", "argon2id"], default="argon2id")
            p.add_argument("--cipher", choices=["aes", "chacha", "chained"], default="aes")
            p.add_argument("--iterations", type=int, default=1_000_000)
            p.add_argument("--time-cost", type=int, default=3)
            p.add_argument("--memory-kib", type=int, default=65_536)
            p.add_argument("--parallelism", type=int, default=4)
            # Conformance only, both of them. Byte-equality against the
            # TypeScript is the only check that catches a chunking, nonce or
            # slot-layout disagreement — the two implementations decode each
            # other's output happily even when they disagree about how to write
            # it — and comparing bytes needs both values pinned.
            #
            # §4.5 forbids either on real data. Reusing a master key reuses
            # every (key, nonce) pair in the container.
            p.add_argument("--salt", help="32-byte hex slot salt (conformance testing only)")
            p.add_argument("--master-key",
                           help="32-byte hex master key (conformance testing only)")
            # v3 §6: writers SHOULD emit v3, and everything else here now does
            # — the library default is VERSION_V3 and so is the app's. This
            # parser was the last thing still opting *in*, which had the CLI
            # quietly writing the one format §1.1's strip attack works on,
            # while the browser tool beside it wrote the one that detects it.
            # A reference implementation that is the least safe way to make a
            # container is not a reference for anything.
            #
            # --v2 replaces --v3 rather than joining it. Two flags for one
            # choice is one flag too many, and the direction that needs to be
            # explicit is the one that gives something up.
            p.add_argument("--v2", action="store_true",
                           help="write a KEYM v2 container instead of v3 "
                                "(older readers only; the slot table is then "
                                "unauthenticated — see docs/FORMAT-V3-DESIGN.md §1.1)")
            # v4 §6: MAY, not SHOULD, so the direction that costs bytes is the
            # explicit one here too.
            p.add_argument("--pad", action="store_true",
                           help="write a KEYM v4 container: the payload is padded so "
                                "the file's length does not state the length of what "
                                "is inside (docs/FORMAT-V4-DESIGN.md). Costs up to 248 "
                                "bytes plus under 7%%, and a reader older than v4 "
                                "cannot open it")
            p.add_argument("--container-id",
                           help="16-byte hex container id, v3 and v4 only "
                                "(conformance testing only)")


    insp = sub.add_parser("inspect", help="describe a container without decrypting it")
    insp.add_argument("--in", dest="infile", help="input path (default: stdin)")

    # §7.1. Paper parts, both directions. `split` is a convenience — the app
    # prints the kit — but `join` is the one that matters: a paper backup only
    # anyone with the app can reassemble is not a paper backup.
    spl = sub.add_parser("split", help="split a container into paper parts (§7.1)")
    spl.add_argument("--in", dest="infile", help="input path (default: stdin)")
    spl.add_argument("--out", dest="outfile", help="output path (default: stdout)")
    spl.add_argument("--armor", action="store_true", help="input is keym2: text")
    spl.add_argument("--capacity", type=int, default=None, metavar="BYTES",
                     help="container bytes per part (default: what fits a "
                          "version-25 QR at ECC level M, §7.3 \"Symbol size\": "
                          f"{paper_capacity_v2(PAPER_QR_MAX_BYTES)} for KMPART2, "
                          f"{paper_capacity(PAPER_QR_MAX_BYTES)} with --v1)")
    spl.add_argument("--v1", action="store_true",
                     help="write §7.1's KMPART1 for an older reader. The default "
                          "is §7.3's KMPART2, which carries a container "
                          "fingerprint, length and per-part checksum so a "
                          "mis-scan or mixed set is diagnosed by name")
    # Accepted and ignored: KMPART2 is the default now. A script written when it
    # had to be asked for must not start failing on an unknown flag.
    spl.add_argument("--v2", action="store_true", help=argparse.SUPPRESS)

    jn = sub.add_parser(
        "join", help="reassemble paper parts into a container (§7.1)")
    jn.add_argument("--in", dest="infile", help="file of parts, one per line (default: stdin)")
    jn.add_argument("--out", dest="outfile", help="output path (default: stdout)")
    jn.add_argument("--part", action="append", dest="parts", metavar="KMPART1:...",
                    help="a part; repeatable, and mixable with --in")
    jn.add_argument("--armor", action="store_true",
                    help="write keym2: text instead of a binary container")

    # §7.2. `extract` is the one that matters and the reason both exist: a
    # self-extracting page whose JavaScript no longer runs is still a file with a
    # container in it, and this is how it comes back out without a browser.
    ext = sub.add_parser(
        "extract",
        help="recover the container from a self-extracting page (§7.2)")
    ext.add_argument("--in", dest="infile", help="the .html page (default: stdin)")
    ext.add_argument("--out", dest="outfile", help="output path (default: stdout)")
    ext.add_argument("--armor", action="store_true",
                     help="write keym2: text instead of a binary container")

    # FORMAT-AUDIO-STEGO.md. `inspect` and `decrypt` already read a carrier;
    # this writes the container out on its own, to keep beside the WAV or hand
    # to another tool, as `extract` does for a page.
    aud = sub.add_parser(
        "unpack-audio",
        help="recover the container from an Audio-tab carrier WAV")
    aud.add_argument("--in", dest="infile", help="the .wav carrier (default: stdin)")
    aud.add_argument("--out", dest="outfile", help="output path (default: stdout)")
    aud.add_argument("--armor", action="store_true",
                     help="write keym2: text instead of a binary container")

    emb = sub.add_parser(
        "embed",
        help="emit the §7.2 sentinel block for a container, checking the subset")
    emb.add_argument("--in", dest="infile", help="input path (default: stdin)")
    emb.add_argument("--out", dest="outfile", help="output path (default: stdout)")
    emb.add_argument("--armor", action="store_true", help="input is keym2: text")

    shr = sub.add_parser(
        "add-shares",
        help="enrol a k-of-n Shamir share set on an existing container (§4.6)")
    shr.add_argument("--password", help="a password that already opens the container")
    shr.add_argument("--key-file")
    shr.add_argument("--in", dest="infile", help="input path (default: stdin)")
    shr.add_argument("--out", dest="outfile", required=True,
                     help="where to write the container with the new slot")
    shr.add_argument("--threshold", type=int, required=True, metavar="K")
    shr.add_argument("--shares", type=int, required=True, metavar="N")
    shr.add_argument("--armor", action="store_true", help="input is keym2: text")
    # Conformance only, and more directly dangerous than --salt: the
    # coefficients are the only thing between one share and the secret (§4.5).
    shr.add_argument("--salt", help="32-byte hex slot salt (conformance testing only)")
    shr.add_argument("--share-secret",
                     help="32-byte hex share secret (conformance testing only)")
    shr.add_argument("--share-coefficients",
                     help="(k-1)*32 hex coefficient bytes (conformance testing only)")

    pk = sub.add_parser(
        "add-passkey",
        help="enrol a passkey slot on an existing container (§4.7)")
    pk.add_argument("--password", help="a password that already opens the container")
    pk.add_argument("--key-file")
    pk.add_argument("--in", dest="infile", help="input path (default: stdin)")
    pk.add_argument("--out", dest="outfile", required=True,
                    help="where to write the container with the new slot")
    # Not optional, and there is no way for this script to obtain it: a PRF
    # output comes from an authenticator, and Python is not a browser. The
    # recovery story for a passkey slot is the *other* slot §4.7 requires —
    # this subcommand exists so the format is exercisable and so a container
    # written by the app can be opened here given the PRF output, not because
    # a shell is a sensible place to tap a security key.
    pk.add_argument("--prf-output", required=True, metavar="HEX",
                    help="32-byte hex WebAuthn PRF output for this slot's derived salt")
    pk.add_argument("--armor", action="store_true", help="input is keym2: text")
    pk.add_argument("--salt", help="32-byte hex slot salt (conformance testing only)")

    prf = sub.add_parser(
        "prf-salt",
        help="print the PRF salt a passkey slot derives from its slot salt (§4.7)")
    prf.add_argument("--slot-salt", required=True, metavar="HEX",
                     help="32-byte hex slot salt")

    sub.add_parser("selftest", help="round-trip this implementation against itself")

    args = ap.parse_args(argv)

    # Before anything is read, prompted for or created, and before the first
    # thing is printed to standard error: a refused command must leave every
    # file as it found it, and the warning below is written to standard error,
    # which may itself be the container (`2>> X`). selftest and prf-salt take
    # no container and no --out, so there is nothing for them to protect.
    # See _refuse_output_aliasing.
    protected: list = []
    if args.cmd not in ("selftest", "prf-salt"):
        protected = _protected_files(args)
        aliasing = _refuse_output_aliasing(args, protected)
        if aliasing:
            _report_refusal(aliasing, args, protected)
            return 1

    # Before any work, so the warning is on screen while the KDF runs rather
    # than after the secret has already been used.
    warn_argv_secrets(args)

    if args.cmd == "selftest":
        return _selftest()

    # Before the unconditional read below: like selftest, this takes no
    # container. It exists so an implementer can check their own derivation
    # against this one without building a container first.
    if args.cmd == "prf-salt":
        try:
            print(derive_prf_salt(bytes.fromhex(args.slot_salt)).hex())
        except (ValueError, KeymError, UsageError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        return 0

    # `join --part … --part …` is a complete command line that needs no input
    # stream: every part is already on it. Reading stdin unconditionally made
    # that command hang until interrupted, which at a terminal looks like the
    # tool having crashed rather than like it waiting. The condition mirrors
    # the one in the join branch below, which is where `data` stops being read.
    #
    # Read here, before any password prompt, so a container on stdin is
    # consumed before the prompt reads from it.
    try:
        if args.cmd == "join" and args.parts and not args.infile:
            data = b""
        elif args.cmd in CONTAINER_COMMANDS:
            data = _load_container(args)
        else:
            data = _read_input(args)
    except UsageError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    if args.cmd == "inspect":
        # `inspect` is the command someone reaches for when they are *unsure*
        # what a file is, so being handed something that is not a container is
        # its normal case, not an exceptional one. It answered with a KeymError
        # traceback.
        try:
            print(_inspect(data))
        except (KeymError, UsageError, ValueError):
            print(f"error: {args.infile or 'stdin'} is not a KEYM container",
                  file=sys.stderr)
            return 1
        return 0

    # §7.1, before the key-file lookup: neither of these takes a credential.
    if args.cmd == "split":
        try:
            # §7.3: "a writer emits KMPART2", and this was the one writer that
            # did not. Its default capacity was also 1,734 bytes, the KMPART1
            # figure for a version-40 symbol, which as KMPART2 made a 2,359-char
            # line that no level-M symbol holds. Both now follow §7.3 "Symbol
            # size". `join` reads either version.
            if args.v1:
                capacity = args.capacity or paper_capacity(PAPER_QR_MAX_BYTES)
                parts = encode_parts(data, capacity)
            else:
                capacity = args.capacity or paper_capacity_v2(PAPER_QR_MAX_BYTES)
                parts = encode_parts_v2(data, capacity)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        text = "".join(f"# part {i} of {len(parts)}\n{p}\n"
                       for i, p in enumerate(parts, 1))
        if args.outfile:
            with open_private(args.outfile, protected) as fh:
                fh.write(text.encode("utf-8"))
        else:
            sys.stdout.write(text)
        return 0

    if args.cmd == "join":
        supplied = list(args.parts or [])
        if args.infile or not supplied:
            supplied += text_lines(data.decode("utf-8", "replace"))
        try:
            # Dispatch on the version digit so a set printed by either the v1
            # (§7.1) or the v2 (§7.3) writer reassembles here.
            container = decode_parts_any(supplied)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        if args.armor:
            out_text = armor(container) + "\n"
            if args.outfile:
                with open_private(args.outfile, protected) as fh:
                    fh.write(out_text.encode("utf-8"))
            else:
                sys.stdout.write(out_text)
        elif args.outfile:
            with open_private(args.outfile, protected) as fh:
                fh.write(container)
        else:
            sys.stdout.buffer.write(container)
        return 0

    # §7.2, and beside split/join for the same reason: neither takes a credential.
    if args.cmd == "extract":
        try:
            container = extract_selfextract(data)
        except (ValueError, KeymError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        if args.armor:
            out_text = armor(container) + "\n"
            if args.outfile:
                with open_private(args.outfile, protected) as fh:
                    fh.write(out_text.encode("utf-8"))
            else:
                sys.stdout.write(out_text)
        elif args.outfile:
            with open_private(args.outfile, protected) as fh:
                fh.write(container)
        else:
            sys.stdout.buffer.write(container)
        return 0

    # FORMAT-AUDIO-STEGO.md, and beside extract for the same reason: no credential.
    if args.cmd == "unpack-audio":
        try:
            container = extract_audio(data)
        except CarrierError as e:
            print(f"error: {args.infile or 'stdin'}: {e}", file=sys.stderr)
            return 1
        if args.armor:
            out_text = armor(container) + "\n"
            if args.outfile:
                with open_private(args.outfile, protected) as fh:
                    fh.write(out_text.encode("utf-8"))
            else:
                sys.stdout.write(out_text)
        elif args.outfile:
            with open_private(args.outfile, protected) as fh:
                fh.write(container)
        else:
            sys.stdout.buffer.write(container)
        return 0

    if args.cmd == "embed":
        try:
            text = embed_selfextract(data) + "\n"
        except (UsageError, KeymError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        if args.outfile:
            with open_private(args.outfile, protected) as fh:
                fh.write(text.encode("utf-8"))
        else:
            sys.stdout.write(text)
        return 0

    # Guarded for the same reason --in is: a mistyped path answered with
    # "No such file or directory" and nothing to say which file.
    keyfile = None
    if args.key_file:
        try:
            with open(args.key_file, "rb") as fh:
                keyfile = fh.read()
        except OSError as e:
            print(f"error: cannot read key file {args.key_file}: {e.strerror}",
                  file=sys.stderr)
            return 1

    if args.cmd == "add-shares":
        try:
            container, texts = add_shamir_slot(
                data, resolve_password(args.password), args.threshold, args.shares,
                unlock_keyfile=keyfile,
                salt=hex_arg("--salt", args.salt),
                share_secret=hex_arg("--share-secret", args.share_secret),
                coefficients=hex_arg("--share-coefficients", args.share_coefficients),
            )
        except (KeymError, UsageError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        with open_private(args.outfile, protected) as fh:
            fh.write(container)
        # To stdout, so the shares can be piped or redirected, and never into
        # the container file. They are printed exactly once: the share secret is
        # gone by the time this returns, and nothing can reissue them.
        print(f"# {args.threshold} of these {args.shares} shares open the container.")
        print("# Each is as sensitive as the password. Anyone holding "
              f"{args.threshold} of them needs nothing else.")
        for i, t in enumerate(texts, 1):
            print(f"# share {i} of {args.shares}")
            print(t)
        return 0

    if args.cmd == "add-passkey":
        try:
            container = add_passkey_slot(
                data, resolve_password(args.password),
                bytes.fromhex(args.prf_output),
                unlock_keyfile=keyfile,
                salt=hex_arg("--salt", args.salt),
            )
        except ValueError:
            print("error: --prf-output must be hex", file=sys.stderr)
            return 1
        except (KeymError, UsageError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 1
        with open_private(args.outfile, protected) as fh:
            fh.write(container)
        print("# A passkey slot was added. The container still opens with the "
              "password it already had —", file=sys.stderr)
        print("# §4.7 requires that, because a passkey is hardware and hardware "
              "gets lost.", file=sys.stderr)
        return 0

    shares: Optional[list[str]] = None
    prf_output: Optional[bytes] = None
    if args.cmd == "decrypt":
        shares = list(args.shares or [])
        if args.shares_from:
            try:
                # errors="replace": a file saved in a legacy encoding, with
                # an accented name in a "#" comment, used to escape as a
                # UnicodeDecodeError and print the message reserved for bugs.
                # The share decoder drops anything outside its alphabet, so a
                # replacement character in a comment or a share is harmless.
                # newline="": text_lines applies §7's line ends itself.
                with open(args.shares_from, encoding="utf-8", errors="replace",
                          newline="") as fh:
                    # §7's IGNORABLE, so a file saved with a byte order mark
                    # (Windows Notepad) does not turn its first line, often a
                    # "# shares" comment, into a share that fails the set.
                    shares += text_lines(fh.read())
            except OSError as e:
                print(f"error: cannot read {args.shares_from}: {e.strerror}",
                      file=sys.stderr)
                return 1
        if args.prf_output:
            try:
                prf_output = bytes.fromhex(args.prf_output)
            except ValueError:
                print("error: --prf-output must be hex", file=sys.stderr)
                return 1

    try:
        # With enough shares in hand the password *prompt* would be a dead end —
        # an heir does not have one. Skipping it is the difference between this
        # script being usable for inheritance and merely supporting it.
        #
        # Skipping the prompt is not the same as discarding a password, and this
        # used to do both: `--password P --share …` set password to None, so the
        # slot walk never tried the passphrase slot and a *correct* password came
        # back as "decryption failed". The person most likely to pass both is
        # someone holding a password and a handful of shares they are not sure
        # about — and the answer they got was that the backup does not open.
        #
        # A password and a share set are not alternatives to choose between.
        # §4.4's walk tries every slot against every secret it holds, so
        # supplying both is exactly how you find out which one still works.
        if args.cmd == "encrypt" and args.v2 and args.pad:
            raise UsageError("--v2 writes v2 and --pad writes v4; choose one")
        password = (args.password if (shares or prf_output)
                    else resolve_password(args.password,
                                          confirm=(args.cmd == "encrypt")))
        # §4.8. Strips for a slot that takes the password as well: they alone
        # can never open it, so asking is the only useful next step, and the
        # sentence says why rather than leaving a bare prompt to be puzzled over.
        if (args.cmd == "decrypt" and shares and password is None
                and shares_need_password(data, shares)):
            print("These strips open this backup together with its password.",
                  file=sys.stderr)
            password = resolve_password(None)
    except UsageError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    try:
        if args.cmd == "encrypt":
            out = encrypt(
                data, password,
                kdf_id=KDF_PBKDF2 if args.kdf == "pbkdf2" else KDF_ARGON2ID,
                cipher_id={"aes": CIPHER_AES, "chacha": CIPHER_CHACHA,
                           "chained": CIPHER_CHAINED}[args.cipher],
                keyfile_bytes=keyfile,
                iterations=args.iterations,
                time_cost=args.time_cost,
                memory_kib=args.memory_kib,
                parallelism=args.parallelism,
                salt=hex_arg("--salt", args.salt),
                master_key=hex_arg("--master-key", args.master_key),
                version=(VERSION_V2 if args.v2
                         else VERSION_V4 if args.pad else VERSION),
                container_id=hex_arg("--container-id", args.container_id),
            )

            if args.armor:
                out = armor(out).encode()
        else:
            # §7.2. Handing this script the page itself is the obvious thing for
            # an heir to try — it is the file they were left — so it works,
            # rather than reporting a corrupt container at the one person least
            # able to work out why. `data` is already the container: every
            # encoding was unwrapped by _load_container above, the same way
            # for every command that reads one.
            #
            # decrypt_report rather than decrypt, so the v3 §5.2 report is
            # something this CLI states deliberately rather than a side effect
            # of the library printing. The plaintext still goes to stdout in
            # full: refusing to hand it over is precisely what §5.2 forbids,
            # and a person recovering a backup years from now needs the data
            # first and the warning second.
            result = decrypt_report(data, password, keyfile_bytes=keyfile,
                                    shares=shares, prf_output=prf_output)
            out = result.plaintext
            if result.slot_table_tampered:
                print(f"warning: {SLOT_TABLE_CHANGED}", file=sys.stderr)

    except (KeymError, UsageError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    if args.outfile:
        # 0600. On the decrypt branch `out` is the plaintext.
        with open_private(args.outfile, protected) as fh:
            fh.write(out)
    else:
        sys.stdout.buffer.write(out)
    return 0


if __name__ == "__main__":
    # The guard belongs here and not inside `main`, so that importing this
    # module still raises: `crosstest2.py` and the selftest need the exception,
    # and a library that swallows its own errors is worse than a CLI that
    # prints them.
    #
    # UsageError and KeymError are this module's two answers to "that did not
    # work" and both carry a message written to be read. OSError reaches here
    # from a path nothing anticipated.
    #
    # The last clause is the one that matters for who uses this. A traceback in
    # front of someone opening a dead relative's backup reads as "the file is
    # destroyed", and they may act on that — so an unexpected failure says what
    # is actually known about their file, and says how to get the details that
    # would let it be fixed. It exits 2 rather than 1 to stay distinguishable
    # from an ordinary refusal.
    #
    try:
        sys.exit(main())
    except (UsageError, KeymError) as _e:
        print(f"error: {_e}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        sys.exit(130)
    except OSError as _e:
        print(f"error: {_e.strerror or _e}", file=sys.stderr)
        sys.exit(1)
    except Exception:
        if os.environ.get("KEYM2_TRACEBACK"):
            raise
        print(
            "error: this build hit an internal error it does not have a message "
            "for.\n"
            "Your input files have not been written to, and an existing --out "
            "file is replaced only once the new one is completely written, so "
            "it is left as it was if this stopped part-way.\n"
            "Re-run the same command with KEYM2_TRACEBACK=1 to get the details "
            "worth reporting.",
            file=sys.stderr,
        )
        sys.exit(2)
