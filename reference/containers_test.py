#!/usr/bin/env python3
"""
Container differential: keym2.py and the shipping TypeScript reach the same
verdict on containers nobody wrote by hand.

properties_test.py does this for text (armor, shares, parts). This does it for
whole containers, handing every case to both readers in one batch through the
bridge's `containerverdicts` command. A run has two parts.

The fixed part, built on every run (its bytes come from the seed, its shape
does not):

  §6 slots   slots that break one of §6's per-slot read rules, hand-built so
             that their wrap is VALID over the offending record: the slot key
             is derived from the declared parameters and the master key sealed
             under it, and the v3 MAC recomputed over the table. A reader that
             skipped the rule would open the container through that slot, so
             the rule itself decides the verdict, not the wrap. Each rule, on v2
             and v3: alone (the only slot the credential fits) it is refused;
             in front of a good slot the same credential fits, the container
             opens. Slots exactly at a bound open. See SECTION6 for the list and
             the sentence of the design document each answer comes from.
  splice     a slot from another container under the same password, put first,
             on v2 (it unwraps, to the other container's key), v3 with another
             container id (it does not unwrap) and v3 with the same id (it
             unwraps): §4.4, the walk goes on to the real slot.
  table      on a three-slot v2 and v3 container: the MAC damaged, two slots
             swapped, a slot removed and duplicated, a slot overwritten by
             another container's, each where the credential's slot survives and
             where it does not.
  chunks     a multi-chunk v2, v3 and v4 container: the last chunk dropped (on
             v2 and v3 only §5.2's final flag notices), the first dropped, the
             first repeated. KEYM stores no nonce: §5.2 derives it from the
             chunk's position and the final flag, so this is the nonce class.
  one of each drawn mutation below, and every core-header field at every
  boundary value, on fixed containers.

The drawn part, KEYMAKER_CONTAINER_CASES cases (at least MIN_CASES): real v2,
v3 and v4 containers from keym2.py (passphrase, Shamir, passkey and
passphrase-and-shares slots in six shapes; all three ciphers; PBKDF2 and
Argon2id at the cheapest parameters), each with:

  control    unmutated, with each credential that opens it (a decomposed
             spelling of the password included, §4.1.1);
  wrong      unmutated, with a credential that opens nothing;
  flip       one bit, anywhere or in a chosen region;
  overwrite  two to four bytes, each in a chosen region;
  truncate   cut short anywhere, and at every structural boundary;
  extend     bytes appended, including a copy of the last chunk;
  header     a core-header field set to a boundary value;
  slot       one slot field rewritten: type, KDF id, flags, a reserved byte,
             salt, wrapped key, wrap tag, a reserved parameter byte, or one KDF
             parameter set to a value drawn from: PBKDF2 iterations 0, 2, 4,
             10,000,001, 2^32-1; Argon2id time_cost 0, 2, 11, memory_kib 0, 7,
             32, 262,145, parallelism 0, 2, 8, 9. These rewrites break the wrap
             as well, so they test agreement, not §6; §6 is the fixed part's;
  table      one of the table edits above;
  payload    a byte of one chunk's ciphertext or tag.

Every verdict is compared exactly: one side opening and the other refusing,
plaintext hashes, and v3 §5.2's slot-table flag (true, false, or null for v2;
an opened verdict without the flag is a failure). §6 pins the refusal class for
every rejection ("an ordinary decryption failure, with no detail that
distinguishes which check failed"), so both refusals must be that class. Two
credential shapes are exceptions, where the prose names a different report; for
those each side's class must be the generic one or the one named (NAMED below),
and anything else fails. An exception that escapes either reader is recorded as
a crash, its own failure that never passes as a refusal. Both readers have
internal catch-alls that turn some library errors into a skipped slot or a
refusal, and this cannot see behind those.

Where the right answer follows from the format, each verdict must also be that
answer. And the run must hold every property in PROPERTIES with at least its
minimum number of cases, and of opened cases where the property is about
opening, so a property cannot pass by having no cases.

Drawn mutations that would make a slot declare a KDF cost above ITER_CAP or
ARGON_CAP are redrawn, so a run stays cheap. Each Python verdict runs under
VERDICT_LIMIT_S and the TypeScript batch under bridge_limit(), so a reader that
lost a cost bound fails instead of hanging.

The seed is printed first. KEYMAKER_CONTAINER_SEED=<seed> replays a run exactly,
which the run checks by building its cases again in two child processes with
different hash seeds. KEYMAKER_CONTAINER_ONLY=<n> judges only case n and writes
it to a fresh temporary directory, as a reproducer. `--digest` prints the digest
of the cases (and their expected answers) a seed draws.
"""

from __future__ import annotations

import hashlib
import json
import multiprocessing
import os
import random
import secrets
import shutil
import subprocess
import sys
import tempfile
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from argon2.low_level import Type as Argon2Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import keym2  # noqa: E402

BRIDGE = HERE / "bridge.mjs"
MIN_CASES = 100
CASES = int(os.environ.get("KEYMAKER_CONTAINER_CASES") or 400)
ONLY = os.environ.get("KEYMAKER_CONTAINER_ONLY")

PER_BASE = 20

# A drawn slot declaring more than this is redrawn (see the module docstring).
ITER_CAP = 50_000
ARGON_CAP = 8_192          # time_cost * memory_kib

# Seconds one Python verdict may take, and the TypeScript batch.
VERDICT_LIMIT_S = 30


def bridge_limit(n: int) -> float:
    return 60 + n / 100


# The layout, written out from the design documents rather than read from
# keym2.py, so that a negative control against the reference cannot also move
# the expected answers. v2 §3/§4.4, v3 §3 (v4 §3 keeps v3's).
CHUNK = 1024 * 1024
SLOT_PREFIX = 48
TAG = 16


def core_len(version: int) -> int:
    return 8 if version == 2 else 24


def table_off(version: int) -> int:
    return 9 if version == 2 else 57


def mac_range(version: int) -> range:
    return range(0) if version == 2 else range(25, 57)


def tag_of(cipher: int) -> int:
    return 2 * TAG if cipher == 2 else TAG


def width_of(cipher: int) -> int:
    return SLOT_PREFIX + 32 + tag_of(cipher)


DECRYPTION_FAILED = "decryption-failed"
REFUSE = {"ok": False, "class": DECRYPTION_FAILED}

# The two credential shapes where the prose names a report other than §6's
# generic one. Neither names a code, so each gets a token here; a reader that
# starts emitting a class for one of them has to be mapped onto its token,
# which is a decision for the design document, not for this file.
NAMED = {
    # §4.8: "A reader holding shares whose set id matches a 0x03 slot, but no
    # passphrase, MAY say that these shares open this backup together with the
    # password."
    "shares without the password (§4.8 MAY)": "shares-need-the-password",
    # §4.6 (KMSHARE2): "it turns the named 'share from a different set'
    # rejection back into a generic failure", against §6's generic rule.
    "shares of another set (§4.6 names it)": "share-from-a-different-set",
}


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


@dataclass
class Cred:
    """What a case hands both readers. `openers` is the slots it opens."""

    name: str
    password: Optional[str] = None
    keyfile: Optional[bytes] = None
    shares: Optional[list[str]] = None
    prf: Optional[bytes] = None
    openers: frozenset = frozenset()

    @property
    def classes(self) -> set[str]:
        """The refusal classes either reader may give with this credential."""
        return {DECRYPTION_FAILED} | ({NAMED[self.name]} if self.name in NAMED else set())

    def wire(self) -> dict:
        out: dict = {}
        if self.password is not None:
            out["password"] = self.password
        if self.keyfile is not None:
            out["keyfile"] = self.keyfile.hex()
        if self.shares is not None:
            out["shares"] = self.shares
        if self.prf is not None:
            out["prf"] = self.prf.hex()
        return out


@dataclass
class Base:
    label: str
    version: int
    cipher: int
    container: bytes
    sha: str
    password: str
    keyfile: Optional[bytes]
    kdf: dict
    creds: list[Cred] = field(default_factory=list)
    wrong: list[Cred] = field(default_factory=list)

    @property
    def n_slots(self) -> int:
        return self.container[core_len(self.version)]

    @property
    def payload_off(self) -> int:
        return table_off(self.version) + self.n_slots * width_of(self.cipher)

    def slot_range(self, i: int) -> range:
        start = table_off(self.version) + i * width_of(self.cipher)
        return range(start, start + width_of(self.cipher))

    def chunks(self) -> list[tuple[int, int]]:
        """(offset, plaintext size) of each chunk, from the payload length (§5.1)."""
        tag = tag_of(self.cipher)
        payload = len(self.container) - self.payload_off
        q, rem = divmod(payload - tag, CHUNK + tag)
        sizes = [CHUNK] * q + [rem]
        out, at = [], self.payload_off
        for s in sizes:
            out.append((at, s))
            at += s + tag
        return out

    def opened(self, authentic: Optional[bool]) -> dict:
        return {"ok": True, "sha256": self.sha, "slotTableAuthentic": authentic}

    def changed_table(self) -> Optional[bool]:
        """The flag a reader reports once the slot table is not the sealed one."""
        return None if self.version == 2 else False

    def sealed(self) -> Optional[bool]:
        return None if self.version == 2 else True


@dataclass
class Case:
    prop: str
    label: str
    container: bytes
    cred: Cred
    want: dict
    origin: str = ""


# ------------------------------------------------------------------ the bases

SHAPES = ["pass", "pass+shamir", "pass+passkey", "pass+shamir+passkey", "both", "both+pass"]


def pick_shares(rng: random.Random, texts: list[str], k: int) -> list[str]:
    chosen = rng.sample(texts, rng.randint(k, len(texts)))
    if rng.random() < 0.25:
        chosen.append(rng.choice(chosen))   # §6: a repeat is the same share
    rng.shuffle(chosen)
    return chosen


def build_base(rng: random.Random, i: int, multichunk: bool = False,
               version: Optional[int] = None, shape: Optional[str] = None) -> Base:
    version = version or rng.choice([2, 3, 4])
    cipher = rng.choice([keym2.CIPHER_AES, keym2.CIPHER_CHACHA, keym2.CIPHER_CHAINED])
    if rng.random() < 0.5:
        kdf = {"kdf_id": keym2.KDF_PBKDF2, "iterations": rng.randint(1, 3)}
    else:
        kdf = {"kdf_id": keym2.KDF_ARGON2ID, "time_cost": 1,
               "memory_kib": rng.choice([8, 16]), "parallelism": 1}
    # Sometimes a password whose NFC and NFD spellings differ, so the control
    # can present the decomposed one (§4.1.1).
    password = rng.choice(["pw-", "pässwörd-", "Ångström-"]) + rng.randbytes(4).hex()
    keyfile = rng.randbytes(rng.choice([0, 1, 32, 64])) if rng.random() < 0.3 else None
    if multichunk:
        size = CHUNK + rng.randint(1, 2048)
    else:
        size = rng.choice([0, 1, 247, 248, 249, rng.randint(2, 3000)])
    plaintext = rng.randbytes(size)
    shape = shape or (rng.choice(SHAPES) if multichunk else SHAPES[i % len(SHAPES)])
    common = dict(kdf, cipher_id=cipher, keyfile_bytes=keyfile,
                  salt=rng.randbytes(32), master_key=rng.randbytes(32),
                  enforce_write_policy=False, version=version,
                  container_id=rng.randbytes(16) if version != 2 else None)
    unlock = dict(unlock_keyfile=keyfile)

    shares: Optional[list[str]] = None
    k = rng.randint(2, 4)
    n = rng.randint(k, k + 2)
    if shape.startswith("both"):
        container, shares = keym2.encrypt_both(
            plaintext, password, k, n, share_secret=rng.randbytes(32),
            coefficients=rng.randbytes((k - 1) * 32), **common)
    else:
        container = keym2.encrypt(plaintext, password, **common)
    prf = None
    if "shamir" in shape:
        container, shares = keym2.add_shamir_slot(
            container, password, k, n, salt=rng.randbytes(32),
            share_secret=rng.randbytes(32), coefficients=rng.randbytes((k - 1) * 32),
            **unlock)
    if "passkey" in shape:
        prf = rng.randbytes(32)
        container = keym2.add_passkey_slot(container, password, prf,
                                           salt=rng.randbytes(32), **unlock)
    if shape == "both+pass":
        container = keym2.add_slot(container, password, password, unlock_shares=shares,
                                   new_keyfile=keyfile, salt=rng.randbytes(32), **kdf,
                                   enforce_write_policy=False, **unlock)

    label = (f"v{version} {['aes', 'chacha', 'chained'][cipher]} "
             f"{'pbkdf2' if kdf['kdf_id'] == keym2.KDF_PBKDF2 else 'argon2id'} {shape}"
             f"{' keyfile' if keyfile is not None else ''} {size} B")
    base = Base(label, version, cipher, container, sha(plaintext), password, keyfile, kdf)
    slots = shape.split("+")
    pw_slots = frozenset(j for j, s in enumerate(slots) if s == "pass")
    both_slots = frozenset(j for j, s in enumerate(slots) if s == "both")

    if pw_slots:
        base.creds.append(Cred("password", password=password, keyfile=keyfile, openers=pw_slots))
        nfd = unicodedata.normalize("NFD", password)
        if nfd != password:
            base.creds.append(Cred("password, decomposed", password=nfd, keyfile=keyfile,
                                   openers=pw_slots))
        base.wrong.append(Cred("wrong password", password=password + "x", keyfile=keyfile))
        if keyfile is None:
            # §4.1: no key file and an empty one are different secrets.
            base.wrong.append(Cred("an empty key file where none was used",
                                   password=password, keyfile=b""))
        else:
            base.wrong.append(Cred("key file missing", password=password))
            base.wrong.append(Cred("key file one byte different", password=password,
                                   keyfile=keyfile + b"\x00"))
    if both_slots:
        given = pick_shares(rng, shares, k)
        base.creds.append(Cred("password and shares", password=password, keyfile=keyfile,
                               shares=given, openers=both_slots | pw_slots))
        if not pw_slots:
            base.wrong.append(Cred("password without the shares", password=password,
                                   keyfile=keyfile))
            base.wrong.append(Cred("password and k-1 shares", password=password,
                                   keyfile=keyfile, shares=rng.sample(sorted(set(given)), k - 1)))
        base.wrong.append(Cred("shares without the password (§4.8 MAY)", shares=given))
    if "shamir" in slots:
        at = frozenset([slots.index("shamir")])
        base.creds.append(Cred("shares", shares=pick_shares(rng, shares, k), openers=at))
        base.wrong.append(Cred("k-1 shares", shares=rng.sample(shares, k - 1)))
        other = keym2.build_shamir_slot(
            keym2.CoreHeader(cipher_id=cipher, version=version,
                             container_id=container[8:24] if version != 2 else b""),
            rng.randbytes(32), k, n, salt=rng.randbytes(32),
            share_secret=rng.randbytes(32), coefficients=rng.randbytes((k - 1) * 32))[1]
        base.wrong.append(Cred("shares of another set (§4.6 names it)", shares=other[:k]))
    if "passkey" in slots:
        at = frozenset([slots.index("passkey")])
        base.creds.append(Cred("passkey", prf=prf, openers=at))
        wrong = bytearray(prf)
        wrong[rng.randrange(32)] ^= 1 << rng.randrange(8)
        base.wrong.append(Cred("passkey, one bit different", prf=bytes(wrong)))
    return base


def wrong_want(cred: Cred) -> dict:
    return REFUSE if cred.name not in NAMED else {"ok": False}


# ------------------------------------------------------------ drawn mutations

def declared_cost_ok(data: bytes) -> bool:
    """False when a slot, read as the header declares it, costs more than the caps."""
    if len(data) < 9 or data[:4] != b"KEYM" or data[4] not in (2, 3, 4):
        return True
    v, cipher = data[4], data[5]
    if cipher not in (0, 1, 2) or len(data) <= core_len(v):
        return True
    count = data[core_len(v)]
    if not 1 <= count <= 8:
        return True
    w = width_of(cipher)
    for i in range(count):
        rec = data[table_off(v) + i * w: table_off(v) + i * w + SLOT_PREFIX]
        if len(rec) < SLOT_PREFIX:
            break
        p = rec[40:48]
        if rec[1] == keym2.KDF_PBKDF2:
            it = int.from_bytes(p[:4], "big")
            if ITER_CAP < it <= 10_000_000:
                return False
        elif rec[1] == keym2.KDF_ARGON2ID:
            t, m, par = int.from_bytes(p[0:2], "big"), int.from_bytes(p[2:6], "big"), p[6]
            if 1 <= t <= 10 and 1 <= m <= 262_144 and 1 <= par <= 8 and t * m > ARGON_CAP:
                return False
    return True


def edit_want(base: Base, data: bytes, positions: list[int], cred: Cred) -> dict:
    """The verdict a same-length edit at `positions` must get, from the layout."""
    changed = [p for p in positions if data[p] != base.container[p]]
    if not changed:
        return base.opened(base.sealed())
    v = base.version
    if any(p < core_len(v) or p == core_len(v) or p >= base.payload_off for p in changed):
        return REFUSE   # core header, slot_count, payload: all authenticated
    t0, w = table_off(v), width_of(base.cipher)
    damaged = {(p - t0) // w for p in changed if p >= t0}
    if not (cred.openers - damaged):
        return REFUSE   # a slot record is its wrap's AAD and ciphertext
    return base.opened(base.changed_table())


def setbyte(data: bytes, at: int, value: int) -> bytes:
    return data[:at] + bytes([value & 0xFF]) + data[at + 1:]


def xor_byte(rng: random.Random, data: bytes, at: int) -> bytes:
    return setbyte(data, at, data[at] ^ rng.randint(1, 255))


def regions(base: Base) -> list[tuple[str, range]]:
    v = base.version
    out = [("core header", range(0, core_len(v))), ("slot_count", range(core_len(v), core_len(v) + 1))]
    if v != 2:
        out.append(("slot table MAC", mac_range(v)))
    for i in range(base.n_slots):
        out.append((f"slot {i}", base.slot_range(i)))
    out.append(("payload", range(base.payload_off, len(base.container))))
    return out


P_FLIP = "flip: one bit"
P_OVERWRITE = "overwrite: two to four bytes"
P_TRUNCATE = "truncate: cut short anywhere is refused"
P_EXTEND = "extend: anything appended is refused"
P_HEADER = "header: a core-header field changed is refused"
P_SLOT = "slot: one slot field changed"
P_PAYLOAD = "payload: a ciphertext or tag byte changed is refused"
P_CHUNKS = "chunks: a chunk dropped or repeated is refused (the nonce class)"
P_MAC = "table: the MAC damaged opens, reported not authentic"
P_SWAP = "table: two slots swapped open, reported not authentic"
P_REMOVE = "table: a slot removed (the v3 strip)"
P_DUPLICATE = "table: a slot duplicated opens, reported not authentic"
P_SPLICE_FIRST = "table: a slot from another container, first, is passed over (§4.4)"
P_SPLICE_OVER = "table: a slot replaced by another container's"
P_CONTROL = "control: unmutated, each credential opens it"
P_WRONG = "wrong: a credential that opens nothing is refused"
P6_ALONE = "§6: a slot breaking a read rule, the only one the credential fits, is refused"
P6_BESIDE = "§6: a slot breaking a read rule is passed over for a good slot behind it"
P6_BOUND = "§6: a slot exactly at a bound opens"
P_REPLAY = "the seed replays the run exactly"


def m_flip(rng, base, cred):
    data = base.container
    if rng.random() < 0.5:
        name, where = "anywhere", range(len(data))
    else:
        name, where = rng.choice(regions(base))
    at = rng.choice(where)
    bit = rng.randrange(8)
    out = setbyte(data, at, data[at] ^ (1 << bit))
    return P_FLIP, f"{name}, byte {at} bit {bit}", out, edit_want(base, out, [at], cred)


def m_overwrite(rng, base, cred):
    out = base.container
    picked = []
    for _ in range(rng.randint(2, 4)):
        name, where = rng.choice(regions(base))
        at = rng.choice(where)
        out = setbyte(out, at, rng.randrange(256))
        picked.append((name, at))
    return (P_OVERWRITE, ", ".join(f"{n}@{a}" for n, a in picked), out,
            edit_want(base, out, [a for _, a in picked], cred))


def m_truncate(rng, base, cred):
    data = base.container
    tag = tag_of(base.cipher)
    v = base.version
    cuts = [rng.randrange(len(data)), core_len(v), core_len(v) + 1, table_off(v),
            base.payload_off, base.payload_off + tag - 1, base.payload_off + tag,
            len(data) - 1, len(data) - tag, 4, 5]
    cut = rng.choice([c for c in cuts if 0 <= c < len(data)])
    return P_TRUNCATE, f"to {cut} of {len(data)}", data[:cut], REFUSE


def m_extend(rng, base, cred):
    data = base.container
    at, size = base.chunks()[-1]
    choice = rng.randrange(3)
    if choice == 0:
        extra, what = rng.randbytes(rng.randint(1, 64)), "random bytes"
    elif choice == 1:
        extra, what = bytes(tag_of(base.cipher)), "a tag's width of zeros"
    else:
        extra, what = data[at:], "a copy of the last chunk"
    return P_EXTEND, f"{len(extra)} B, {what}", data + extra, REFUSE


def header_edits(rng, base) -> list[tuple[str, int, int]]:
    """Every core-header field at each of its boundary values, as (name, offset, value)."""
    data = base.container
    v = base.version
    fields = [("magic", rng.randrange(4), [0x00, ord("k"), 0xFF]),
              ("version", 4, [0x01, 0x02, 0x03, 0x04, 0x05, 0xFF]),
              ("cipher", 5, [0, 1, 2, 3, 0xFF]),
              ("flags", 6, [0x01, 0x80, 0xFF]),
              ("reserved", 7, [0x01, 0xFF]),
              ("slot_count", core_len(v), [0, base.n_slots - 1, base.n_slots + 1, 8, 9, 255])]
    if v != 2:
        at = rng.randrange(8, 24)
        fields.append(("container_id", at, [data[at] ^ 0x5A]))
    return [(name, at, x) for name, at, values in fields
            for x in sorted(set(values)) if 0 <= x <= 255 and x != data[at]]


def m_header(rng, base, cred, edit=None):
    name, at, value = edit or rng.choice(header_edits(rng, base))
    out = setbyte(base.container, at, value)
    return P_HEADER, f"{name} = {value:#04x}", out, REFUSE


def m_slot(rng, base, cred):
    data = base.container
    i = rng.randrange(base.n_slots)
    s = base.slot_range(i).start
    rec = data[s:s + width_of(base.cipher)]
    kdf = rec[1]
    edits: list[tuple[str, int, Optional[bytes]]] = [
        ("slot_type", 0, bytes([rng.choice([x for x in (0, 1, 2, 3, 4, 0xFF) if x != rec[0]])])),
        ("slot_kdf_id", 1, bytes([rng.choice([x for x in (0, 1, 2, 3, 0xFF) if x != rec[1]])])),
        ("slot_flags", 2, bytes([rec[2] ^ rng.choice([0x01, 0x02, 0x80])])),
        ("reserved", rng.randrange(3, 8), b"\x01"),
        ("salt", rng.randrange(8, 40), None),
        ("wrapped key", rng.randrange(48, 80), None),
        ("wrap tag", rng.randrange(80, len(rec)), None),
    ]
    if kdf == keym2.KDF_PBKDF2:
        it = rng.choice([0, 2, 4, 10_000_001, 0xFFFFFFFF])
        edits += [(f"iterations = {it}", 40, it.to_bytes(4, "big")),
                  ("pbkdf2 reserved", rng.randrange(44, 48), b"\x01")]
    elif kdf == keym2.KDF_ARGON2ID:
        t = rng.choice([0, 2, 11])
        m = rng.choice([0, 7, 32, 262_145])
        p = rng.choice([0, 2, 8, 9])
        edits += [(f"time_cost = {t}", 40, t.to_bytes(2, "big")),
                  (f"memory_kib = {m}", 42, m.to_bytes(4, "big")),
                  (f"parallelism = {p}", 46, bytes([p])),
                  ("argon2id reserved", 47, b"\x01")]
    else:
        edits.append(("hkdf reserved parameter", rng.randrange(40, 48), b"\x01"))
    name, off, value = rng.choice(edits)
    if value is None:
        value = bytes([rec[off] ^ rng.randint(1, 255)])
    out = data[:s + off] + value + data[s + off + len(value):]
    positions = list(range(s + off, s + off + len(value)))
    return P_SLOT, f"slot {i} {name}", out, edit_want(base, out, positions, cred)


def rebuild(base: Base, records: list[bytes]) -> bytes:
    """The container with another slot table, the stored MAC kept as it was."""
    v = base.version
    data = base.container
    head = data[:core_len(v)] + bytes([len(records)]) + data[core_len(v) + 1:table_off(v)]
    return head + b"".join(records) + data[base.payload_off:]


def donor_slot(rng, base: Base, same_id: bool = False) -> bytes:
    """Slot 0 of another container written under this base's password and key file."""
    cid = None
    if base.version != 2:
        cid = base.container[8:24] if same_id else rng.randbytes(16)
    donor = keym2.encrypt(
        b"", base.password, cipher_id=base.cipher, keyfile_bytes=base.keyfile,
        salt=rng.randbytes(32), master_key=rng.randbytes(32), enforce_write_policy=False,
        version=base.version, container_id=cid, **base.kdf)
    return donor[table_off(base.version):table_off(base.version) + width_of(base.cipher)]


TABLE_KINDS = ["mac", "swap", "remove", "duplicate", "splice first", "splice over"]


def table_kinds(base: Base) -> list[str]:
    n = base.n_slots
    kinds = ["splice first", "splice over"] + (["mac"] if base.version != 2 else [])
    if n >= 2:
        kinds += ["swap", "remove"]
    if n < 8:
        kinds.append("duplicate")
    if not any(c.password is not None and c.shares is None for c in base.creds):
        kinds = [k for k in kinds if not k.startswith("splice")]
    return kinds


def m_table(rng, base, cred, kind=None, i=None):
    data = base.container
    n = base.n_slots
    records = [data[r.start:r.stop] for r in (base.slot_range(j) for j in range(n))]
    kind = kind or rng.choice(table_kinds(base))
    flag = base.changed_table()
    if kind == "mac":
        at = rng.choice(mac_range(base.version))
        out = xor_byte(rng, data, at)
        return P_MAC, f"MAC byte {at}", out, edit_want(base, out, [at], cred)
    if kind == "swap":
        a, b = rng.sample(range(n), 2)
        records[a], records[b] = records[b], records[a]
        return P_SWAP, f"slots {a} and {b}", rebuild(base, records), base.opened(flag)
    if kind == "remove":
        i = rng.randrange(n) if i is None else i
        del records[i]
        left = cred.openers - {i}
        return (P_REMOVE, f"slot {i} of {n}", rebuild(base, records),
                base.opened(flag) if left else REFUSE)
    if kind == "duplicate":
        i = rng.randrange(n) if i is None else i
        records.insert(rng.randrange(n + 1), records[i])
        return P_DUPLICATE, f"slot {i}", rebuild(base, records), base.opened(flag)
    # §4.4: a slot from another container under the same password unwraps
    # (in v2, whose core header the two share) to that container's key, which
    # does not open this payload, and the walk must go on.
    spliced = donor_slot(rng, base)
    if kind == "splice first" and n < 8:
        records.insert(0, spliced)
        return (P_SPLICE_FIRST, "donor slot inserted at 0", rebuild(base, records),
                base.opened(flag))
    i = rng.randrange(n) if i is None else i
    records[i] = spliced
    left = cred.openers - {i}
    return (P_SPLICE_OVER, f"slot {i}", rebuild(base, records),
            base.opened(flag) if left else REFUSE)


def m_payload(rng, base, cred):
    chunks = base.chunks()
    c = rng.randrange(len(chunks))
    at, size = chunks[c]
    if size and rng.random() < 0.5:
        where, pos = "ciphertext", at + rng.randrange(size)
    else:
        where, pos = "tag", at + size + rng.randrange(tag_of(base.cipher))
    out = xor_byte(rng, base.container, pos)
    return P_PAYLOAD, f"chunk {c} {where} byte {pos}", out, REFUSE


CHUNK_EDITS = ["drop last", "drop first", "repeat first"]


def m_chunks(rng, base, cred, kind=None):
    data = base.container
    chunks = base.chunks()
    tag = tag_of(base.cipher)
    kind = kind or rng.choice(CHUNK_EDITS)
    first_at, _ = chunks[0]
    first_end = first_at + CHUNK + tag
    if kind == "drop last":
        out = data[:chunks[-1][0]]
    elif kind == "drop first":
        out = data[:first_at] + data[first_end:]
    else:
        out = data[:first_end] + data[first_at:]
    return P_CHUNKS, kind, out, REFUSE


MUTATIONS = [(m_flip, 3), (m_overwrite, 1), (m_truncate, 1.5), (m_extend, 1), (m_header, 1.5),
             (m_slot, 2.5), (m_table, 2), (m_payload, 1.5)]


def draw(rng: random.Random, base: Base) -> Optional[Case]:
    fns = [f for f, _ in MUTATIONS]
    weights = [w for _, w in MUTATIONS]
    for _ in range(10):
        fn = rng.choices(fns, weights)[0]
        cred = rng.choice(base.creds)
        prop, label, data, want = fn(rng, base, cred)
        if declared_cost_ok(data):
            return Case(prop, label, data, cred, want, base.label)
    return None


# ------------------------------------------------------- §6, hand-built slots
#
# A slot that breaks one of §6's read rules, with a wrap that is valid over the
# offending record. Nothing here goes through keym2.py's writers, which refuse
# most of these: the slot key is derived from the declared parameters by the
# KDF libraries directly, and only the AEAD seal and the MAC are keym2.py's.

def pb(iterations: int, reserved: bytes = bytes(4)) -> bytes:
    return iterations.to_bytes(4, "big") + reserved


def ar(t: int, m: int, p: int, reserved: int = 0) -> bytes:
    return t.to_bytes(2, "big") + m.to_bytes(4, "big") + bytes([p, reserved])


HK = bytes(8)
PBKDF2, ARGON2ID, HKDF_ID = keym2.KDF_PBKDF2, keym2.KDF_ARGON2ID, keym2.KDF_HKDF

# The password and salts of the three slots whose KDF is too costly to run on
# every build. Their slot keys were derived once, with the same libraries
# natural_key() uses, and are written here; a wrong constant would only make
# its case unable to bite, and the negative controls show each one bites.
BOUND_PW = "bound-pw"
_SALT_ITER = hashlib.sha256(b"containers_test pbkdf2 10000001").digest()
_SALT_MEM_OVER = hashlib.sha256(b"containers_test argon2id m=262145").digest()
_SALT_MEM_AT = hashlib.sha256(b"containers_test argon2id m=262144").digest()
PRECOMPUTED = {
    (PBKDF2, pb(10_000_001), _SALT_ITER):
        bytes.fromhex("be7b476295f51e65ac80bd615c06a097158338551b8eb4b2a8b2065c36ab7f53"),
    (ARGON2ID, ar(1, 262_145, 1), _SALT_MEM_OVER):
        bytes.fromhex("550356bee41d6756c284add85807839cfd8272d4c9f66d39a20f0eaecd441b10"),
    (ARGON2ID, ar(1, 262_144, 1), _SALT_MEM_AT):
        bytes.fromhex("5b42adbe466f96f509a2af2c47bb86c8f929e51d64d051ec3407dfec8bd29b44"),
}


def natural_key(kdf_id: int, params: bytes, salt: bytes, secret: bytes) -> bytes:
    """The slot key a reader that ran this slot's KDF as declared would derive."""
    if (kdf_id, params, salt) in PRECOMPUTED:
        assert secret == keym2.build_kdf_input(BOUND_PW, None)
        return PRECOMPUTED[(kdf_id, params, salt)]
    if kdf_id == HKDF_ID:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                    info=keym2.INFO_SLOT_KEY).derive(secret)
    if kdf_id == PBKDF2:
        return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                          iterations=int.from_bytes(params[:4], "big")).derive(secret)
    return hash_secret_raw(secret=secret, salt=salt, time_cost=int.from_bytes(params[0:2], "big"),
                           memory_cost=int.from_bytes(params[2:6], "big"),
                           parallelism=params[6], hash_len=32, type=Argon2Type.ID, version=0x13)


def hand_slot(core, master: bytes, slot_type: int, kdf_id: int, params: bytes, salt: bytes,
              secret: bytes, *, flags: int = 0, reserved: bytes = bytes(5),
              both_share: Optional[bytes] = None) -> bytes:
    prefix = bytes([slot_type, kdf_id, flags]) + reserved + salt + params
    assert len(prefix) == SLOT_PREFIX
    key = natural_key(kdf_id, params, salt, secret)
    if both_share is not None:   # §4.8, the second stage
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt,
                   info=keym2.INFO_SLOT_KEY).derive(keym2.build_both_input(key, both_share))
    return prefix + keym2.wrap_master_key(core, prefix, key, master)


# (label, the secret the slot takes, slot_type, slot_kdf_id, params, flags,
#  reserved bytes 3..7, fixed salt or None, the sentence the answer comes from)
SECTION6 = [
    ("Argon2id time_cost = 11", "pass", 0x00, ARGON2ID, ar(11, 8, 1), 0, bytes(5), None,
     "§6 table: Argon2id time_cost, reading MUST reject outside 1 .. 10"),
    ("Argon2id parallelism = 9, memory_kib = 72", "pass", 0x00, ARGON2ID, ar(1, 72, 9), 0,
     bytes(5), None, "§6 table: Argon2id parallelism, reading MUST reject outside 1 .. 8"),
    ("Argon2id memory_kib = 262,145", "pass", 0x00, ARGON2ID, ar(1, 262_145, 1), 0, bytes(5),
     _SALT_MEM_OVER, "§6 table: Argon2id memory_kib, reading MUST reject outside 1 .. 262,144"),
    ("PBKDF2 iterations = 10,000,001", "pass", 0x00, PBKDF2, pb(10_000_001), 0, bytes(5),
     _SALT_ITER, "§6 table: PBKDF2 iterations, reading MUST reject outside 1 .. 10,000,000"),
    ("slot byte 3 (reserved) = 0x01", "pass", 0x00, PBKDF2, pb(1), 0, b"\x01" + bytes(4), None,
     "§4.4 slot record: bytes 3..7 reserved, MUST be zero; §6: reject non-zero reserved "
     "fields (§3.2, §3.3, §4.4) in any slot it attempts"),
    ("slot byte 7 (reserved) = 0x80", "pass", 0x00, PBKDF2, pb(1), 0, bytes(4) + b"\x80", None,
     "§4.4 bytes 3..7 reserved; §6 reserved-fields rule"),
    ("slot_flags bit 1 set", "pass", 0x00, PBKDF2, pb(1), 0x02, bytes(5), None,
     "§4.4 slot_flags: bits 1-7 reserved, MUST be zero; §6 reserved-fields rule"),
    ("slot_flags bit 7 set", "pass", 0x00, PBKDF2, pb(1), 0x80, bytes(5), None,
     "§4.4 slot_flags bits 1-7 reserved; §6 reserved-fields rule"),
    ("PBKDF2 parameter byte 4 (reserved) set", "pass", 0x00, PBKDF2, pb(1, b"\x01" + bytes(3)),
     0, bytes(5), None, "§3.2 reserved parameter bytes; §6 reserved-fields rule"),
    ("Argon2id parameter byte 7 (reserved) set", "pass", 0x00, ARGON2ID, ar(1, 8, 1, 1), 0,
     bytes(5), None, "§3.2 reserved parameter byte; §6 reserved-fields rule"),
    ("passphrase slot declaring HKDF", "pass", 0x00, HKDF_ID, HK, 0, bytes(5), None,
     "§6: 0x00 passphrase, legal slot_kdf_id 0x00, 0x01, never 0x02; a reader MUST "
     "disqualify a slot that violates either direction, before invoking any KDF"),
    ("passphrase-and-shares slot declaring HKDF", "both", 0x03, HKDF_ID, HK, 0, bytes(5), None,
     "§6: 0x03 passphrase and shares, legal 0x00, 0x01, never 0x02 (§4.8)"),
    ("Shamir slot declaring Argon2id", "shamir", 0x02, ARGON2ID, ar(1, 8, 1), 0, bytes(5), None,
     "§6: 0x02 Shamir, legal slot_kdf_id 0x02 only; MUST disqualify either direction"),
    ("Shamir slot declaring PBKDF2", "shamir", 0x02, PBKDF2, pb(1), 0, bytes(5), None,
     "§6: 0x02 Shamir, 0x02 only"),
    ("Shamir slot with HKDF parameter byte 3 set", "shamir", 0x02, HKDF_ID,
     bytes(3) + b"\x01" + bytes(4), 0, bytes(5), None,
     "§6: slot_kdf_id 0x02 has no cost parameters: its eight parameter bytes are reserved "
     "and the reject non-zero reserved fields rule is the whole of its validation"),
    ("passkey slot declaring PBKDF2", "passkey", 0x01, PBKDF2, pb(1), 0, bytes(5), None,
     "§4.7: the KDF is HKDF only, by the same §6 rule that binds a Shamir slot"),
    ("unassigned slot_type 0x04", "pass", 0x04, PBKDF2, pb(1), 0, bytes(5), None,
     "§4.4: a reader MUST ignore any slot whose slot_type it does not implement"),
]

# Exactly at a bound: each MUST open. (label, params, fixed salt, versions, sentence)
BOUNDS = [
    ("Argon2id time_cost = 10", ARGON2ID, ar(10, 8, 1), None, (2, 3),
     "§6 table: Argon2id time_cost 1 .. 10"),
    ("Argon2id parallelism = 8, memory_kib = 64", ARGON2ID, ar(1, 64, 8), None, (2, 3),
     "§6 table: Argon2id parallelism 1 .. 8"),
    ("Argon2id time_cost = 1, parallelism = 1", ARGON2ID, ar(1, 8, 1), None, (2, 3),
     "§6 table: time_cost 1 .., parallelism 1 .."),
    ("PBKDF2 iterations = 1", PBKDF2, pb(1), None, (2, 3), "§6 table: PBKDF2 iterations 1 .."),
    ("Argon2id memory_kib = 262,144", ARGON2ID, ar(1, 262_144, 1), _SALT_MEM_AT, (3,),
     "§6 table: Argon2id memory_kib .. 262,144"),
]


def carrier(rng: random.Random, version: int):
    """A core header, master key and payload for hand-built slot tables to go in."""
    cipher = rng.choice([keym2.CIPHER_AES, keym2.CIPHER_CHACHA, keym2.CIPHER_CHAINED])
    plaintext = rng.randbytes(rng.randint(0, 600))
    master = rng.randbytes(32)
    c = keym2.encrypt(plaintext, "carrier", kdf_id=PBKDF2, iterations=1, cipher_id=cipher,
                      salt=rng.randbytes(32), master_key=master, enforce_write_policy=False,
                      version=version,
                      container_id=rng.randbytes(16) if version != 2 else None)
    core = keym2.parse_core_header(c)
    payload = c[table_off(version) + width_of(cipher):]
    return core, master, payload, sha(plaintext)


def assemble_raw(core, master: bytes, records: list[bytes], payload: bytes) -> bytes:
    head = core.pack() + bytes([len(records)])
    if core.version != 2:
        head += keym2.compute_slot_table_mac(core, records, master)
    return head + b"".join(records) + payload


def section6_cases(rng: random.Random) -> list[Case]:
    out: list[Case] = []
    for version in (2, 3):
        for label, kind, stype, kdf_id, params, flags, reserved, fixed_salt, cite in SECTION6:
            core, master, payload, psha = carrier(rng, version)
            salt = fixed_salt or rng.randbytes(32)
            pw = BOUND_PW
            share_secret = rng.randbytes(32)
            prf = rng.randbytes(32)
            shares = [keym2.encode_share_v2(keym2.Share(set_id=keym2.share_set_id_v2(salt),
                                                         threshold=2, index=x, value=v))
                      for x, v in keym2.shamir_split(share_secret, 2, 3,
                                                     coefficients=rng.randbytes(32))]
            both = None
            if kind == "pass":
                secret, cred = keym2.build_kdf_input(pw, None), Cred("password", password=pw)
            elif kind == "both":
                secret, both = keym2.build_kdf_input(pw, None), share_secret
                cred = Cred("password and shares", password=pw, shares=shares[:2])
            elif kind == "shamir":
                secret, cred = keym2.build_shamir_input(share_secret), Cred("shares", shares=shares[:2])
            else:
                secret, cred = keym2.build_passkey_input(prf), Cred("passkey", prf=prf)
            bad = hand_slot(core, master, stype, kdf_id, params, salt, secret, flags=flags,
                            reserved=reserved, both_share=both)
            # The same credential, through a slot that breaks nothing.
            if kind == "pass":
                good = hand_slot(core, master, 0x00, PBKDF2, pb(1), rng.randbytes(32), secret)
            elif kind == "both":
                good = hand_slot(core, master, 0x03, PBKDF2, pb(1), salt, secret, both_share=both)
            else:
                good = hand_slot(core, master, 0x02 if kind == "shamir" else 0x01, HKDF_ID, HK,
                                 salt if kind == "shamir" else rng.randbytes(32), secret)
            # A slot the credential does not fit, so the bad one is not alone
            # in the table, only alone among the slots this credential opens.
            other = hand_slot(core, master, 0x00, PBKDF2, pb(1), rng.randbytes(32),
                              keym2.build_kdf_input("unrelated-" + rng.randbytes(4).hex(), None))
            flag = None if version == 2 else True
            origin = f"hand-built v{version} {['aes', 'chacha', 'chained'][core.cipher_id]}: {cite}"
            out.append(Case(P6_ALONE, label, assemble_raw(core, master, [bad, other], payload),
                            cred, REFUSE, origin))
            out.append(Case(P6_BESIDE, label, assemble_raw(core, master, [bad, good], payload),
                            cred, {"ok": True, "sha256": psha, "slotTableAuthentic": flag}, origin))
        for label, kdf_id, params, fixed_salt, versions, cite in BOUNDS:
            if version not in versions:
                continue
            core, master, payload, psha = carrier(rng, version)
            secret = keym2.build_kdf_input(BOUND_PW, None)
            slot = hand_slot(core, master, 0x00, kdf_id, params, fixed_salt or rng.randbytes(32),
                             secret)
            other = hand_slot(core, master, 0x00, PBKDF2, pb(1), rng.randbytes(32),
                              keym2.build_kdf_input("unrelated", None))
            out.append(Case(P6_BOUND, label, assemble_raw(core, master, [other, slot], payload),
                            Cred("password", password=BOUND_PW),
                            {"ok": True, "sha256": psha,
                             "slotTableAuthentic": None if version == 2 else True},
                            f"hand-built v{version}: {cite}"))
    return out


# ------------------------------------------------------------- the whole run

def base_cases(base: Base, with_wrong: bool = True) -> list[Case]:
    out = [Case(P_CONTROL, "", base.container, c, base.opened(base.sealed()), base.label)
           for c in base.creds]
    if with_wrong:
        out += [Case(P_WRONG, "", base.container, c, wrong_want(c), base.label) for c in base.wrong]
    return out


def as_case(base: Base, cred: Cred, result) -> Case:
    prop, label, data, want = result
    return Case(prop, label, data, cred, want, base.label)


def fixed_cases(rng: random.Random) -> list[Case]:
    """The part of a run that does not depend on how many cases are drawn."""
    cases = section6_cases(rng)
    for version in (2, 3):
        # §4.4, keep walking: v2 (the donor unwraps to its own key), v3 with
        # another container id (it does not unwrap), v3 with the same id (it
        # unwraps). Always with a password credential.
        for same_id in ((False,) if version == 2 else (False, True)):
            base = build_base(rng, 0, version=version, shape="pass")
            cred = base.creds[0]
            data = rebuild(base, [donor_slot(rng, base, same_id)] +
                           [base.container[base.slot_range(0).start:base.slot_range(0).stop]])
            cases.append(Case(P_SPLICE_FIRST, "donor slot first" + (", same container id" if same_id else ""),
                              data, cred, base.opened(base.changed_table()), base.label))
        # Every table edit, every core-header edit and one of each drawn
        # mutation, on a three-slot container, with the password.
        base = build_base(rng, 0, version=version, shape="pass+shamir+passkey")
        pw = base.creds[0]
        cases += base_cases(base)
        if version != 2:
            cases.append(as_case(base, pw, m_table(rng, base, pw, "mac")))
        cases.append(as_case(base, pw, m_table(rng, base, pw, "swap")))
        cases.append(as_case(base, pw, m_table(rng, base, pw, "remove", 2)))   # survives
        cases.append(as_case(base, pw, m_table(rng, base, pw, "remove", 0)))   # does not
        cases.append(as_case(base, pw, m_table(rng, base, pw, "duplicate", 1)))
        cases.append(as_case(base, pw, m_table(rng, base, pw, "splice over", 1)))
        cases.append(as_case(base, pw, m_table(rng, base, pw, "splice over", 0)))
        for edit in header_edits(rng, base):
            cases.append(as_case(base, pw, m_header(rng, base, pw, edit)))
        for fn, _ in MUTATIONS:
            if fn not in (m_table, m_header):
                cred = rng.choice(base.creds)
                cases.append(as_case(base, cred, fn(rng, base, cred)))
    # A multi-chunk container of every version, each chunk edit on each.
    for version in (2, 3, 4):
        base = build_base(rng, 0, multichunk=True, version=version)
        cases += base_cases(base, with_wrong=False)
        for kind in CHUNK_EDITS:
            cred = rng.choice(base.creds)
            cases.append(as_case(base, cred, m_chunks(rng, base, cred, kind)))
    return cases


def build(rng: random.Random) -> list[Case]:
    cases = fixed_cases(rng)
    drawn, i = 0, 0
    while drawn < CASES:
        base = build_base(rng, i)
        more = base_cases(base)
        while len(more) < PER_BASE:
            c = draw(rng, base)
            if c is not None:
                more.append(c)
        cases += more
        drawn += len(more)
        i += 1
    return cases


# Every property a run must hold: (minimum cases, minimum of them that open).
# A property missing from a run, under its minimum, or not listed here fails.
PROPERTIES = {
    P_REPLAY: (1, 0),
    P_CONTROL: (10, 10),
    P_WRONG: (5, 0),
    P_FLIP: (2, 0), P_OVERWRITE: (2, 0), P_TRUNCATE: (2, 0), P_EXTEND: (2, 0),
    P_HEADER: (40, 0), P_SLOT: (2, 0), P_PAYLOAD: (2, 0),
    P_CHUNKS: (9, 0),
    P_MAC: (1, 1), P_SWAP: (2, 2), P_REMOVE: (4, 2), P_DUPLICATE: (2, 2),
    P_SPLICE_FIRST: (3, 3), P_SPLICE_OVER: (4, 2),
    P6_ALONE: (2 * len(SECTION6), 0),
    P6_BESIDE: (2 * len(SECTION6), 2 * len(SECTION6)),
    P6_BOUND: (sum(len(b[4]) for b in BOUNDS), sum(len(b[4]) for b in BOUNDS)),
}
# Of every case judged, at least this share must open.
MIN_OPEN_SHARE = 0.15


def digest(cases: list[Case]) -> str:
    """What a replay must reproduce: every case's class, label, bytes, credential and answer."""
    rows = [[c.origin, c.prop, c.label, sha(c.container), c.cred.name, c.cred.wire(), c.want]
            for c in cases]
    return hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()


# ------------------------------------------------------------- the verdicts

def py_verdict(container: bytes, cred: Cred) -> dict:
    """The reference's verdict, in the shape the bridge writes."""
    try:
        r = keym2.decrypt_report(container, cred.password, keyfile_bytes=cred.keyfile,
                                 shares=cred.shares, prf_output=cred.prf)
        return {"ok": True, "sha256": sha(r.plaintext), "slotTableAuthentic": r.slot_table_authentic}
    except keym2.KeymError as e:
        if str(e) == keym2.DECRYPT_FAILED:
            return {"ok": False, "class": DECRYPTION_FAILED}
        return {"ok": False, "class": "other", "detail": str(e)}
    except keym2.UsageError as e:
        return {"ok": False, "class": "usage", "detail": str(e)}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "crash": repr(e)}


def _verdict_worker(conn, cases: list[Case], start: int) -> None:
    for k in range(start, len(cases)):
        conn.send((k, py_verdict(cases[k].container, cases[k].cred)))
    conn.close()


def py_verdicts(cases: list[Case]) -> list[dict]:
    """Every Python verdict, each within VERDICT_LIMIT_S.

    In a forked worker, because a KDF call does not return to the interpreter
    until it finishes, so nothing in this process could interrupt it. A case
    that runs out of time is recorded as a crash and the worker is replaced.
    """
    ctx = multiprocessing.get_context("fork")
    out: list[Optional[dict]] = [None] * len(cases)
    k = 0
    while k < len(cases):
        parent, child = ctx.Pipe(duplex=False)
        proc = ctx.Process(target=_verdict_worker, args=(child, cases, k), daemon=True)
        proc.start()
        child.close()
        while k < len(cases):
            if not parent.poll(VERDICT_LIMIT_S):
                out[k] = {"ok": False, "crash": f"no verdict within {VERDICT_LIMIT_S}s"}
                proc.kill()
                k += 1
                break
            try:
                idx, v = parent.recv()
            except EOFError:
                out[k] = {"ok": False, "crash": "the reference's worker process died"}
                k += 1
                break
            out[idx] = v
            k = idx + 1
        proc.join()
        parent.close()
    return out  # type: ignore[return-value]


def run_bridge(tmp: Path, cases: list[Case]) -> list[dict]:
    blob, manifest, out = tmp / "containers.bin", tmp / "containers.json", tmp / "verdicts.json"
    rows, at = [], 0
    with open(blob, "wb") as f:
        for c in cases:
            f.write(c.container)
            rows.append({"at": at, "len": len(c.container), **c.cred.wire()})
            at += len(c.container)
    manifest.write_text(json.dumps({"blob": str(blob), "cases": rows}))
    limit = bridge_limit(len(cases))
    try:
        proc = subprocess.run(["node", str(BRIDGE), "containerverdicts", "--in", str(manifest),
                               "--out", str(out)], capture_output=True, cwd=ROOT, timeout=limit)
    except subprocess.TimeoutExpired as e:
        last = [l for l in (e.stderr or b"").decode(errors="replace").splitlines()
                if l.startswith("case ")]
        raise RuntimeError(f"no answer within {limit:.0f}s"
                           + (f", stopped on {last[-1]}" if last else "")) from None
    if proc.returncode != 0:
        detail = [l for l in proc.stderr.decode(errors="replace").strip().splitlines()
                  if not l.startswith("case ")]
        raise RuntimeError(detail[-1] if detail else f"bridge exit {proc.returncode}")
    return json.loads(out.read_text())


def brief(v: dict) -> str:
    v = {k: x for k, x in v.items() if k != "detail"}
    if isinstance(v.get("sha256"), str):
        v["sha256"] = v["sha256"][:12]
    return json.dumps(v, ensure_ascii=True)


def shape_problem(v: dict, side: str) -> Optional[str]:
    if not isinstance(v, dict) or not isinstance(v.get("ok"), bool):
        return f"{side} verdict has no ok"
    if v["ok"]:
        for key in ("sha256", "slotTableAuthentic"):
            if key not in v:
                return f"{side} opened without {key}"
    elif "crash" not in v and "class" not in v:
        return f"{side} refused without a class"
    return None


def disagreement(pv: dict, jv: dict, cred: Cred) -> Optional[str]:
    """The one line naming how the two verdicts differ, or None."""
    for v, side in ((pv, "python"), (jv, "typescript")):
        why = shape_problem(v, side)
        if why:
            return why
    if "crash" in pv or "crash" in jv:
        return "a crash"
    if pv["ok"] != jv["ok"]:
        return "python opens, typescript refuses" if pv["ok"] else "typescript opens, python refuses"
    if pv["ok"]:
        if pv["sha256"] != jv["sha256"]:
            return "different plaintext"
        if pv["slotTableAuthentic"] != jv["slotTableAuthentic"]:
            return "different slot-table flag"
        return None
    allowed = cred.classes
    for v, side in ((pv, "python"), (jv, "typescript")):
        if v["class"] not in allowed:
            return f"{side} refusal class {v['class']!r} is not one of {sorted(allowed)}"
    return None


def off_answer(v: dict, want: dict) -> bool:
    if want["ok"]:
        return not (v["ok"] and v["sha256"] == want["sha256"]
                    and v["slotTableAuthentic"] == want["slotTableAuthentic"])
    return v["ok"] or ("class" in want and v["class"] != want["class"])


def main() -> int:
    if shutil.which("node") is None:
        print("containers_test: node not found", file=sys.stderr)
        return 1
    seed = int(os.environ.get("KEYMAKER_CONTAINER_SEED") or secrets.randbits(32))
    print(f"Container differential, seed {seed}, {CASES} drawn cases and the fixed set "
          f"(replay with KEYMAKER_CONTAINER_SEED={seed} KEYMAKER_CONTAINER_CASES={CASES})",
          flush=True)
    try:
        cases = build(random.Random(seed))
    except Exception as e:  # noqa: BLE001
        print(f"FAIL keym2.py could not write the seeded containers: {e!r}")
        return 1

    by_prop: dict[str, list[str]] = {}
    counts: dict[str, int] = {}
    opens: dict[str, int] = {}

    # The promise the printed seed makes, checked as properties_test.py checks
    # its own: built again in two child processes with different hash seeds.
    mine = digest(cases)
    if ONLY is None:
        counts[P_REPLAY] = len(cases)
        by_prop[P_REPLAY] = []
        for hash_seed in ("1", "2"):
            child = subprocess.run(
                [sys.executable, str(Path(__file__).resolve()), "--digest"],
                env={**os.environ, "KEYMAKER_CONTAINER_SEED": str(seed),
                     "PYTHONHASHSEED": hash_seed},
                capture_output=True, text=True)
            theirs = child.stdout.strip()
            if theirs != mine:
                by_prop[P_REPLAY].append(f"seed {seed} built again with PYTHONHASHSEED={hash_seed} "
                                         f"gave {theirs[:16] or child.stderr.strip()[-120:]}, "
                                         f"this run {mine[:16]}")

    indexed = list(enumerate(cases))
    if ONLY is not None:
        indexed = [indexed[int(ONLY)]]
    tmp = Path(tempfile.mkdtemp(prefix="keym2-containers-"))
    try:
        js = run_bridge(tmp, [c for _, c in indexed])
    except (RuntimeError, OSError, ValueError) as e:
        print(f"FAIL the TypeScript side did not answer: {e}")
        return 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if not isinstance(js, list) or len(js) != len(indexed):
        print(f"FAIL {len(indexed)} cases, {len(js) if isinstance(js, list) else 'no'} verdicts")
        return 1
    py = py_verdicts([c for _, c in indexed])

    opened = 0
    for (n, case), pv, jv in zip(indexed, py, js):
        counts[case.prop] = counts.get(case.prop, 0) + 1
        problems = by_prop.setdefault(case.prop, [])
        where = (f"#{n} [{case.origin}] {case.label + ' ' if case.label else ''}"
                 f"cred '{case.cred.name}'")
        why = disagreement(pv, jv, case.cred)
        if why:
            problems.append(f"{where}: {why}: py={brief(pv)} js={brief(jv)}")
        elif off_answer(pv, case.want):
            problems.append(f"{where}: both said {brief(pv)}, expected {brief(case.want)}")
        if pv.get("ok") is True and jv.get("ok") is True:
            opened += 1
            opens[case.prop] = opens.get(case.prop, 0) + 1
        if ONLY is not None:
            keep = Path(tempfile.mkdtemp(prefix=f"keym2-container-case-{n}-"))
            (keep / "container.bin").write_bytes(case.container)
            (keep / "credential.json").write_text(json.dumps(case.cred.wire(), ensure_ascii=True))
            print(f"  case {where}")
            print(f"    container and credential written to {keep}")
            print(f"    python     {brief(pv)} {pv.get('detail', '')}")
            print(f"    typescript {brief(jv)} {jv.get('detail', '')}")
            print(f"    expected   {brief(case.want)}")

    if ONLY is None:
        # No property may pass by having no cases.
        for prop, (min_cases, min_open) in PROPERTIES.items():
            got, got_open = counts.get(prop, 0), opens.get(prop, 0)
            if got < min_cases or got_open < min_open:
                by_prop.setdefault(prop, []).append(
                    f"the run holds {got} cases ({got_open} opened), and must hold at least "
                    f"{min_cases} ({min_open} opened)")
        for prop in counts:
            if prop not in PROPERTIES:
                by_prop[prop].append("a property missing from PROPERTIES, so nothing checks "
                                     "that it keeps its cases")
        if opened < MIN_OPEN_SHARE * len(indexed):
            by_prop.setdefault("enough of the run opens", []).append(
                f"{opened} of {len(indexed)} opened, under {MIN_OPEN_SHARE:.0%}")

    failed = 0
    for prop, problems in by_prop.items():
        if problems:
            failed += 1
            short = [p for p in problems if p.startswith("the run holds")]
            print(f"  FAIL {prop}: {len(problems) - len(short)} of {counts.get(prop, 0)} wrong"
                  + (", and too few cases" if short else ""))
            problems = short + [p for p in problems if p not in short]
            for p in problems[:3]:
                print(f"         {p}")
        else:
            print(f"  ok   {prop} ({counts.get(prop, 0)} cases, {opens.get(prop, 0)} open)")
    unpinned = {}
    for _, c in indexed:
        if c.cred.name in NAMED:
            unpinned[c.cred.name] = unpinned.get(c.cred.name, 0) + 1
    print(f"  {opened} of {len(indexed)} cases open; a named refusal class allowed for: "
          + (", ".join(f"{k} x{v}" for k, v in sorted(unpinned.items())) or "none"))

    if failed:
        print(f"\n{failed} of {len(by_prop)} checks FAILED. "
              f"Replay with KEYMAKER_CONTAINER_SEED={seed} KEYMAKER_CONTAINER_CASES={CASES}"
              f" (add KEYMAKER_CONTAINER_ONLY=<#> for one case)")
        return 1
    print(f"\nAll {len(by_prop)} checks held over {len(indexed)} cases (seed {seed}).")
    return 0


if __name__ == "__main__":
    if CASES < MIN_CASES:
        print(f"containers_test: KEYMAKER_CONTAINER_CASES={CASES} is under the floor of "
              f"{MIN_CASES}; a smaller run cannot be told apart from a vacuous one",
              file=sys.stderr)
        sys.exit(2)
    if sys.argv[1:] == ["--digest"]:
        print(digest(build(random.Random(int(os.environ["KEYMAKER_CONTAINER_SEED"])))))
        sys.exit(0)
    sys.exit(main())
