#!/usr/bin/env python3
"""
KEYM v2 conformance — Python reference vs TypeScript implementation.

## Why this is a stricter test than crosstest.py

For v1, bidirectional round-trips are enough: each side encrypts, the other
decrypts, and agreement on the plaintext implies agreement on the format.

For v2 that is **not** enough, and the reference proved it before either
implementation existed. `FORMAT-V2-DESIGN.md` §5.1 originally admitted two
different chunkings for a plaintext that is an exact multiple of the chunk
size, and both of them decode correctly. Python could have written one and
TypeScript the other, round-tripped perfectly in both directions, and shipped
two mutually incompatible writers — each correctly citing the specification.

So the load-bearing check here is **byte equality**: given the same salt, master
key, password, key file and parameters, the two implementations must produce the
identical container. Both CLIs expose those two inputs only for this purpose and
both label them unsafe for real data (§4.5 — deterministic nonces make master
key reuse catastrophic).

Round-trips are still run, because byte equality alone would not catch a decoder
that disagrees with its own encoder.

## The multi-slot section is not decoration

Since the slot amendment, the rules two implementations are most likely to
diverge on are §4.4's — skip an unrecognised slot type, scope a per-slot failure
to that slot, fail only on exhaustion. Divergence there is a **data-loss** bug
rather than an interop bug: a reader that rejects instead of skipping refuses a
container whose passphrase slot is sitting valid beside the slot it did not
understand. The TypeScript has no slot-mutation API yet, so byte equality cannot
cover this; Python writes the awkward containers and TypeScript is made to read
them.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import shutil
import subprocess
import sys
import tempfile
import unicodedata
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

sys.path.insert(0, str(HERE))
import keym2  # noqa: E402

PASSWORD = "correct horse battery staple 2024!"
PASSWORD2 = "the second slot's entirely separate secret"
KEYFILE = bytes(range(256)) * 4  # 1 KiB, every byte value

# §4.5 forbids both of these on real data. Pinned here because byte equality is
# impossible without them: the salt fixes the slot key, the master key fixes
# every payload byte.
SALT = bytes(range(32))
MASTER_KEY = bytes(range(32, 64))

# Cheap on purpose. This exercises the format, not the KDF; paying real Argon2id
# costs on every combination would only make it something nobody runs.
PBKDF2_ITERS = 600_000
ARGON2 = dict(time_cost=1, memory_kib=8192, parallelism=1)

results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))


def check_call(name: str, fn, expected) -> None:
    """
    check(), for an assertion that has to *call the reference* to evaluate.

    A KeymError becomes a failed check rather than a crash. The reason is the
    one bridge() gives for raising BridgeError instead of CalledProcessError,
    and it generalises: results are printed only at the end of the run, so an
    exception anywhere in the middle prints nothing at all. A malformed
    container produced by a regression would abort the suite and show zero
    failing checks — indistinguishable, at a glance, from a clean run.
    """
    try:
        check(name, fn() == expected)
    except keym2.KeymError as e:
        check(name, False, f"the reference refused: {e}")



BRIDGE = HERE / "bridge.mjs"


class BridgeError(Exception):
    """The TypeScript side refused. Carries its stderr, not its argv."""


def bridge(*args: str) -> None:
    """
    Drive the TypeScript implementation as a black box.

    Through bridge.mjs, which esbuild-bundles bridge.mts first. Node's
    --experimental-strip-types cannot load the crypto core directly: it is
    strip-only, and `enum KdfId` is real emitted code rather than a type
    annotation. The core also lazy-imports hash-wasm and @noble/ciphers, which
    needs true ESM resolution.

    Raises BridgeError rather than CalledProcessError so a caller can report a
    disagreement as a named failing check. Using check=True meant the first
    round-trip mismatch aborted the whole run with a traceback whose argv
    included a 1 KiB key file in hex — several screens of noise in place of the
    one line saying which combination disagreed. Found by a negative control:
    reverting the v2 HKDF info strings to v1's produced exactly that.
    """
    proc = subprocess.run(
        ["node", str(BRIDGE), *args], capture_output=True, cwd=ROOT
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode(errors="replace").strip().splitlines()
        raise BridgeError(detail[-1] if detail else f"exit {proc.returncode}")


def bridge_stdout(*args: str) -> str:
    """As bridge(), but hands back what the command printed.

    Only `prfsalt` needs this: it produces 32 bytes and no container, and those
    32 bytes are the one thing both implementations must agree on before either
    can ask an authenticator anything at all.
    """
    proc = subprocess.run(
        ["node", str(BRIDGE), *args], capture_output=True, cwd=ROOT
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode(errors="replace").strip().splitlines()
        raise BridgeError(detail[-1] if detail else f"exit {proc.returncode}")
    return proc.stdout.decode().strip()


def kdf_flags(kdf: str) -> list[str]:
    if kdf == "argon2id":
        return ["--kdf", "argon2id", "--time", str(ARGON2["time_cost"]),
                "--mem", str(ARGON2["memory_kib"]), "--par", str(ARGON2["parallelism"])]
    return ["--kdf", "pbkdf2", "--iterations", str(PBKDF2_ITERS)]


CIPHER_IDS = {"aes": keym2.CIPHER_AES, "chacha": keym2.CIPHER_CHACHA,
              "chained": keym2.CIPHER_CHAINED}


def payload_offset(cipher: str, slots: int = 1) -> int:
    """§3. Where the chunks start — a function of two fields now, not a constant."""
    return keym2.SLOT_TABLE_OFFSET + slots * keym2.slot_len(CIPHER_IDS[cipher])


def py_encrypt(plaintext: bytes, kdf: str, cipher: str, keyfile: bytes | None,
               salt: bytes, master_key: bytes = MASTER_KEY) -> bytes:
    """
    A **v2** container, pinned rather than defaulted.

    Both implementations write v3 by default now, and the v2 section below is
    still worth running: v2 containers exist, and the two implementations have
    to keep agreeing about them byte for byte for as long as anyone holds one.
    `bridge.mts` selects v2 whenever no --container-id is given, so this side
    says v2 out loud to match. Left on the default the two would be compared
    across versions and every case would fail at byte 4 — which looks like a
    header disagreement and is really just both sides writing what was asked.
    """
    return keym2.encrypt(
        plaintext,
        PASSWORD,
        kdf_id=keym2.KDF_ARGON2ID if kdf == "argon2id" else keym2.KDF_PBKDF2,
        cipher_id=CIPHER_IDS[cipher],
        keyfile_bytes=keyfile,
        iterations=PBKDF2_ITERS,
        salt=salt,
        master_key=master_key,
        version=keym2.VERSION_V2,
        **ARGON2, enforce_write_policy=False,
    )


def main() -> int:
    if shutil.which("node") is None:
        print("crosstest2: node not found", file=sys.stderr)
        return 1

    tmp = Path(tempfile.mkdtemp(prefix="keym2-cross-"))
    try:
        keyfile_path = tmp / "key.bin"
        keyfile_path.write_bytes(KEYFILE)
        keyfile_hex = KEYFILE.hex()

        # ---------------------------------------------------------------
        # 0. Frozen v2 fixtures, read by the independent implementation
        # ---------------------------------------------------------------
        #
        # The other half of crosstest.py's section 1, which now filters the
        # corpus to v1 because the v1 reference cannot read a v2 container. The
        # v2 vectors would otherwise be written by the generator and checked by
        # nothing but the TypeScript that produced them.
        print("\nFrozen v2, v3 and v4 fixtures decrypted by the Python reference:")
        corpus = ROOT / "scripts" / "fixtures" / "keymaker"
        meta = json.loads((corpus / "fixtures.json").read_text())
        fx_pw, fx_kf = meta["password"], bytes.fromhex(meta["keyFileHex"])
        v2_fixtures = [f for f in meta["fixtures"] if f.get("version") == 2]
        v3_fixtures = [f for f in meta["fixtures"] if f.get("version") == 3]
        v4_fixtures = [f for f in meta["fixtures"] if f.get("version") == 4]
        for f in v2_fixtures + v3_fixtures + v4_fixtures:
            blob = (corpus / f["file"]).read_bytes()
            # §7.2. A page is a container wearing an HTML document; unwrap it and
            # it takes exactly the same checks as every other frozen vector.
            if f.get("selfextract"):
                blob = keym2.extract_selfextract(blob)
            # FORMAT-AUDIO-STEGO.md, the same argument: a carrier is a container
            # wearing a WAV, and once unwrapped it takes every check below.
            if f.get("audio"):
                # Guarded: a reader regression must fail this vector by name,
                # not end the run with a traceback that reports nothing.
                try:
                    blob = keym2.extract_audio(blob)
                except Exception as e:  # noqa: BLE001
                    check(f["name"], False, f"carrier: {e}")
                    continue
            try:
                # decrypt_report rather than decrypt, because for a v3 vector the
                # verdict is half of what the fixture promises. §5.2 makes the
                # two inseparable: a stripped container that opens is only
                # correct if the reader also says the table changed, and one that
                # says so but refuses to open is worse than v2.
                # §4.8's vectors open with the password and their shares both.
                both_shares = (f["both"]["shares"][-f["both"]["threshold"]:]
                               if "both" in f else None)
                got = keym2.decrypt_report(blob, fx_pw,
                                           keyfile_bytes=fx_kf if f["keyFile"] else None,
                                           shares=both_shares)
                check(f["name"], got.plaintext.decode() == f["plaintext"])
                # `slotTableAuthentic` is recorded only on v3 entries, which are
                # the only containers carrying a slot_table_mac. Absent means the
                # format makes no claim, and `None` is the answer the reference
                # must give — not False, which would call every v2 vector here
                # tampered with.
                expected_verdict = f.get("slotTableAuthentic")
                check(f"{f['name']}: slot table reported as "
                      f"{'not claimed' if expected_verdict is None else expected_verdict}",
                      got.slot_table_authentic is expected_verdict)
            except keym2.KeymError as e:
                check(f["name"], False, str(e))

            # v3 §1.1. The credential that was cut out of this container's
            # table. Both implementations have to agree that it no longer opens
            # the file — the lock-out is the damage the MAC exists to announce,
            # and a reference that still let this key in would mean the strip
            # had not actually removed anything.
            if "strippedPasskey" in f:
                gone = bytes.fromhex(f["strippedPasskey"]["prfOutputHex"])
                try:
                    keym2.decrypt(blob, prf_output=gone)
                    check(f"{f['name']}: the stripped heir's passkey is refused", False)
                except keym2.KeymError:
                    check(f"{f['name']}: the stripped heir's passkey is refused", True)

            # §4.6. The share strings in the corpus were written by the
            # TypeScript. Nothing else in this project checks that the *other*
            # implementation can use them, and that is the whole promise a share
            # fixture makes — the paper outlives whichever implementation
            # printed it.
            # §4.7. The PRF output in the corpus was written by the TypeScript.
            # Same promise as a share: the container outlives whichever
            # implementation enrolled the key, and the only way to hold anyone
            # to that is for the other implementation to open it.
            if "passkey" in f:
                prf = bytes.fromhex(f["passkey"]["prfOutputHex"])
                try:
                    got = keym2.decrypt(blob, prf_output=prf)
                    check(f"{f['name']}: python opens it with the js-written PRF output",
                          got.decode() == f["plaintext"])
                except keym2.KeymError as e:
                    check(f"{f['name']}: python opens it with the js-written PRF output",
                          False, str(e))
                try:
                    keym2.decrypt(blob, prf_output=bytes(32))
                    check(f"{f['name']}: a wrong PRF output is still refused", False)
                except keym2.KeymError:
                    check(f"{f['name']}: a wrong PRF output is still refused", True)

            # §4.8. The TypeScript wrote these; the reference must refuse each
            # half alone, as well as open the two together above.
            if "both" in f:
                both_all = f["both"]["shares"]
                for half, attempt in (
                        ("the password alone", lambda: keym2.decrypt(blob, fx_pw)),
                        ("the js-written shares alone", lambda: keym2.decrypt(blob, shares=both_all[:3]))):
                    try:
                        attempt()
                        check(f"{f['name']}: {half} is refused", False)
                    except keym2.KeymError:
                        check(f"{f['name']}: {half} is refused", True)

            if "shamir" in f:
                k = f["shamir"]["threshold"]
                shares = f["shamir"]["shares"]
                try:
                    got = keym2.decrypt(blob, shares=shares[-k:])
                    check(f"{f['name']}: python reconstructs from js-written shares",
                          got.decode() == f["plaintext"])
                except keym2.KeymError as e:
                    check(f"{f['name']}: python reconstructs from js-written shares",
                          False, str(e))
                try:
                    keym2.decrypt(blob, shares=shares[:k - 1])
                    check(f"{f['name']}: k-1 js-written shares still refused", False)
                except keym2.KeymError:
                    check(f"{f['name']}: k-1 js-written shares still refused", True)

        # The corpus is pinned by bytes as well as counted. A fixture replaced
        # by a container written today opens with the same password and
        # plaintext, so every check above passes while the file is no longer
        # evidence that an old backup still opens. SHA256SUMS has one line per
        # fixture file; scripts/keymaker-regression.mts asserts the same pins.
        fixture_dir = ROOT / "scripts/fixtures/keymaker"
        pins = {}
        for line in (fixture_dir / "SHA256SUMS").read_text().splitlines():
            if line.strip():
                digest, _, pinned_name = line.partition(" ")
                pins[pinned_name.lstrip(" *")] = digest
        on_disk = sorted(p.name for p in fixture_dir.iterdir()
                         if p.name not in ("fixtures.json", "SHA256SUMS"))
        changed = [n for n in on_disk if n in pins
                   and hashlib.sha256((fixture_dir / n).read_bytes()).hexdigest() != pins[n]]
        check("no frozen fixture's bytes have changed", not changed, ", ".join(changed))
        check("every fixture file is pinned in SHA256SUMS and every pin has its file",
              set(on_disk) == set(pins),
              f"unpinned: {sorted(set(on_disk) - set(pins))}; pinned but absent: {sorted(set(pins) - set(on_disk))}")

        modern = v2_fixtures + v3_fixtures + v4_fixtures
        shamir_fixtures = [f for f in modern if "shamir" in f]
        passkey_fixtures = [f for f in modern if "passkey" in f]
        stripped_fixtures = [f for f in modern if "strippedPasskey" in f]
        both_fixtures = [f for f in modern if "both" in f]
        # Counted rather than assumed, because the corpus is append-only and a
        # fixture that silently stopped being listed would otherwise just stop
        # being tested. Update deliberately when the corpus grows.
        audio_carriers = [f for f in modern if f.get("audio")]
        check("v2+v3+v4 corpus has all forty vectors: nine share sets, nine "
              "passkeys (three of each in the one-write vectors that carry both), "
              "three password-and-shares, one page, one audio carrier, one stripped "
              "table, seven padded",
              len(v2_fixtures) == 13 and len(v3_fixtures) == 20 and len(v4_fixtures) == 7
              and len(shamir_fixtures) == 9 and len(passkey_fixtures) == 9
              and len(both_fixtures) == 3
              and len([f for f in v2_fixtures if f.get("selfextract")]) == 1
              and len(audio_carriers) == 1
              and len(stripped_fixtures) == 1,
              f"found {len(v2_fixtures)} v2, {len(v3_fixtures)} v3, {len(v4_fixtures)} v4, "
              f"{len(shamir_fixtures)} shamir, {len(passkey_fixtures)} passkey, "
              f"{len(both_fixtures)} both, {len(audio_carriers)} audio, "
              f"{len(stripped_fixtures)} stripped")

        # ---------------------------------------------------------------
        # 1. Byte equality — the check that catches a writer disagreement
        # ---------------------------------------------------------------
        print("\nByte equality (same salt and master key => identical container):")
        salt = SALT
        for kdf in ("pbkdf2", "argon2id"):
            for cipher in ("aes", "chacha", "chained"):
                for keyfile in (None, KEYFILE):
                    label = f"{kdf} + {cipher}" + (" + keyfile" if keyfile else "")
                    plaintext = b"conformance payload \xf0\x9f\x94\x91 " * 40

                    src = tmp / "pt.bin"
                    src.write_bytes(plaintext)
                    js_out = tmp / "js.keym2"
                    bridge("encrypt2", "--password", PASSWORD, "--in", str(src),
                           "--out", str(js_out), "--cipher", cipher, "--salt", salt.hex(),
                           "--master-key", MASTER_KEY.hex(), *kdf_flags(kdf),
                           *(["--keyfile", keyfile_hex] if keyfile else []))

                    py_bytes = py_encrypt(plaintext, kdf, cipher, keyfile, salt)
                    js_bytes = js_out.read_bytes()

                    if py_bytes == js_bytes:
                        check(label, True)
                    else:
                        # Name the first divergence — "they differ" is not
                        # actionable when the container is 2 KB of ciphertext.
                        n = min(len(py_bytes), len(js_bytes))
                        at = next((i for i in range(n) if py_bytes[i] != js_bytes[i]), n)
                        off = payload_offset(cipher)
                        if at < keym2.CORE_HEADER_LEN:
                            where = "core header"
                        elif at < keym2.SLOT_TABLE_OFFSET:
                            where = "slot_count"
                        elif at < off:
                            where = f"slot+{at - keym2.SLOT_TABLE_OFFSET}"
                        else:
                            where = f"payload+{at - off}"
                        check(label, False,
                              f"len py={len(py_bytes)} js={len(js_bytes)}, "
                              f"first difference at byte {at} ({where})")

        # ---------------------------------------------------------------
        # 2. Chunk-boundary sizes — where finding F1 lived
        # ---------------------------------------------------------------
        print("\nChunk boundaries (F1: the exact-multiple case):")
        C = keym2.CHUNK_SIZE
        for n, why in (
            (0, "empty"),
            (1, "one byte"),
            (C - 1, "one below the chunk size"),
            (C, "exactly the chunk size"),
            (C + 1, "one above the chunk size"),
            (2 * C, "exactly two chunks"),
        ):
            plaintext = bytes((i * 31 + 7) & 0xFF for i in range(n))
            src = tmp / "pt.bin"
            src.write_bytes(plaintext)
            js_out = tmp / "js.keym2"
            bridge("encrypt2", "--password", PASSWORD, "--in", str(src),
                   "--out", str(js_out), "--cipher", "aes", "--salt", salt.hex(),
                   "--master-key", MASTER_KEY.hex(), *kdf_flags("pbkdf2"))
            py_bytes = py_encrypt(plaintext, "pbkdf2", "aes", None, salt)
            js_bytes = js_out.read_bytes()
            check(f"{why} ({n} B)", py_bytes == js_bytes,
                  f"py={len(py_bytes)} js={len(js_bytes)}")

        # ---------------------------------------------------------------
        # 3. Round-trips in both directions
        # ---------------------------------------------------------------
        print("\nRound-trips (py -> js and js -> py):")
        for kdf in ("pbkdf2", "argon2id"):
            for cipher in ("aes", "chacha", "chained"):
                plaintext = f"round trip {kdf}/{cipher} éèê".encode()

                # Python writes, TypeScript reads.
                blob = tmp / "py.keym2"
                blob.write_bytes(py_encrypt(plaintext, kdf, cipher, KEYFILE,
                                            os.urandom(32), os.urandom(32)))
                got = tmp / "got.bin"
                try:
                    bridge("decrypt2", "--password", PASSWORD, "--keyfile", keyfile_hex,
                           "--in", str(blob), "--out", str(got))
                    check(f"py->js {kdf}/{cipher}", got.read_bytes() == plaintext)
                except BridgeError as e:
                    check(f"py->js {kdf}/{cipher}", False, f"js refused: {e}")

                # TypeScript writes, Python reads.
                src = tmp / "pt.bin"
                src.write_bytes(plaintext)
                js_out = tmp / "js.keym2"
                bridge("encrypt2", "--password", PASSWORD, "--keyfile", keyfile_hex,
                       "--in", str(src), "--out", str(js_out), "--cipher", cipher,
                       "--salt", os.urandom(32).hex(),
                       "--master-key", os.urandom(32).hex(), *kdf_flags(kdf))
                try:
                    check(f"js->py {kdf}/{cipher}",
                          keym2.decrypt(js_out.read_bytes(), PASSWORD, keyfile_bytes=KEYFILE)
                          == plaintext)
                except keym2.KeymError as e:
                    check(f"js->py {kdf}/{cipher}", False, f"python refused: {e}")

        # ---------------------------------------------------------------
        # 3b. Unicode normalization (§4.1)
        # ---------------------------------------------------------------
        #
        # `build_kdf_input` normalizes to NFC in both implementations, and until
        # now nothing here exercised it: every password in this file is ASCII,
        # and for ASCII the NFC and NFD forms are the same string. The step that
        # matters most for the promise "open this in twenty years with an
        # implementation nobody has written yet" was the one step never
        # compared across the boundary.
        #
        # It matters because the two spellings arrive from different places
        # through no fault of the user. macOS hands out NFD from its
        # filesystem; most Linux and Windows input methods produce NFC; an iOS
        # keyboard and a password manager can disagree about the same typed
        # character. Someone who sets a password with an accent in it on one
        # machine and types the identical password on another must get in.
        #
        # Four cases, because NFC is four mechanisms and an implementation can
        # get some and miss others. A hand-rolled composer that only handles
        # the Latin-1 precomposed table passes the first and fails the rest.
        def _refuses(fn) -> bool:
            try:
                fn()
            except keym2.KeymError:
                return True
            return False

        NFC_CASES = [
            # Canonical composition: base + combining acute -> precomposed.
            ("composition", "cafe\u0301 u\u0308", "caf\u00e9 \u00fc"),
            # Canonical *ordering*: two combining marks supplied in the wrong
            # class order. Composition alone does not fix this; reordering does.
            ("reordering", "q\u0307\u0323w", "q\u0323\u0307w"),
            # Hangul composition, which is algorithmic rather than table-driven.
            ("hangul", "\u1100\u1161\u11a8pw", "\uac01pw"),
            # A singleton mapping: ANGSTROM SIGN -> LATIN CAPITAL A WITH RING.
            ("singleton", "\u212bngstr\u00f6m", "\u00c5ngstr\u00f6m"),
        ]
        print("\nUnicode normalization (§4.1 — NFC, across the boundary):")
        nfc_salt = bytes(range(32))
        for label, decomposed, composed in NFC_CASES:
            # Precondition. Without it a case where the two spellings are the
            # same string proves nothing, and a source file that got normalized
            # by an editor on the way in would make every check below vacuous
            # while still passing.
            check(f"{label}: the two spellings are actually different strings",
                  decomposed != composed,
                  f"both are {decomposed!a}")
            check(f"{label}: Python agrees on the NFC form",
                  unicodedata.normalize("NFC", decomposed) == composed,
                  f"got {unicodedata.normalize('NFC', decomposed)!a}")

            # The conformance claim: same pinned salt and master key, one side
            # given the decomposed spelling and the other the composed one, and
            # the containers must be byte-identical. Anything less than equal
            # bytes means the two derived different keys from what a user would
            # call the same password.
            src = tmp / "nfc-pt.bin"
            src.write_bytes(b"normalization vector")
            js_out = tmp / "nfc-js.keym2"
            bridge("encrypt2", "--password", decomposed, "--in", str(src),
                   "--out", str(js_out), "--cipher", "aes", "--salt", nfc_salt.hex(),
                   "--master-key", MASTER_KEY.hex(), *kdf_flags("pbkdf2"))
            py_bytes = keym2.encrypt(
                b"normalization vector", composed,
                kdf_id=keym2.KDF_PBKDF2, cipher_id=keym2.CIPHER_AES,
                iterations=PBKDF2_ITERS, salt=nfc_salt, master_key=MASTER_KEY,
                version=keym2.VERSION_V2,
            )
            check(f"{label}: js(NFD) and py(NFC) are byte-identical",
                  js_out.read_bytes() == py_bytes,
                  f"js={len(js_out.read_bytes())} py={len(py_bytes)}")

            # And both directions open, which is the property a person
            # experiences: set it on one machine, type it on another.
            try:
                check(f"{label}: python opens the js container with the other spelling",
                      keym2.decrypt(js_out.read_bytes(), composed) == b"normalization vector")
            except keym2.KeymError as e:
                check(f"{label}: python opens the js container with the other spelling",
                      False, f"python refused: {e}")

            py_blob = tmp / "nfc-py.keym2"
            py_blob.write_bytes(py_bytes)
            got = tmp / "nfc-got.bin"
            try:
                bridge("decrypt2", "--password", decomposed, "--in", str(py_blob),
                       "--out", str(got))
                check(f"{label}: js opens the python container with the other spelling",
                      got.read_bytes() == b"normalization vector")
            except BridgeError as e:
                check(f"{label}: js opens the python container with the other spelling",
                      False, f"js refused: {e}")

        # The control on all of the above. If normalization were implemented as
        # "strip anything non-ASCII" — which passes every check so far — this
        # fails: two passwords that are not normalization variants of each other
        # must still be different passwords.
        confusable = tmp / "nfc-confusable.keym2"
        confusable.write_bytes(keym2.encrypt(
            b"normalization vector", "caf\u00e9",
            kdf_id=keym2.KDF_PBKDF2, cipher_id=keym2.CIPHER_AES,
            iterations=PBKDF2_ITERS, salt=nfc_salt, master_key=MASTER_KEY,
            version=keym2.VERSION_V2,
        ))
        for other in ("cafe", "caf", "caf\u00e8"):
            check(f"a password that is not a normalization variant is still refused ({other!a})",
                  _refuses(lambda: keym2.decrypt(confusable.read_bytes(), other)))

        # ---------------------------------------------------------------
        # 3c. The empty key file (§4.1)
        # ---------------------------------------------------------------
        #
        # §4.1 encodes "no key file" as LP(b"") and a present-but-empty one as
        # LP(sha256(b"")) — 32 bytes — specifically so the two cannot collide.
        # Both implementations say so in a comment. Neither had been asked.
        #
        # It could not be asked: `bridge.mts` tested `keyfileHex ? … : null`,
        # and "" is falsy, so an empty key file arrived on the TypeScript side
        # as no key file at all. The one property §4.1 goes out of its way to
        # provide was the one property this harness was structurally unable to
        # check. That is fixed above; this is the check it was blocking.
        #
        # Not a hypothetical input, either. A key file is a file someone
        # chooses, and "the file I picked is zero bytes" happens — a truncated
        # copy, a sync that created the entry before the contents, a
        # placeholder someone meant to fill in. It must not silently become
        # "no key file", because the container it opens is a different one.
        print("\nThe empty key file (§4.1 — present-but-empty is not absent):")
        ek_salt = bytes(range(31, -1, -1))
        ek_pt = b"empty key file vector"

        def py_ek(keyfile):
            return keym2.encrypt(
                ek_pt, PASSWORD, kdf_id=keym2.KDF_PBKDF2,
                cipher_id=keym2.CIPHER_AES, keyfile_bytes=keyfile,
                iterations=PBKDF2_ITERS, salt=ek_salt, master_key=MASTER_KEY,
                version=keym2.VERSION_V2,
            )

        py_none, py_empty = py_ek(None), py_ek(b"")
        check("python: an empty key file is not the same container as no key file",
              py_none != py_empty)
        check("python: only the empty-key-file container sets the key-file flag",
              keym2.parse_slot(
                  py_empty[keym2.SLOT_TABLE_OFFSET:
                           keym2.SLOT_TABLE_OFFSET + keym2.slot_len(keym2.CIPHER_AES)]
              ).keyfile_used
              and not keym2.parse_slot(
                  py_none[keym2.SLOT_TABLE_OFFSET:
                          keym2.SLOT_TABLE_OFFSET + keym2.slot_len(keym2.CIPHER_AES)]
              ).keyfile_used)

        src = tmp / "ek-pt.bin"
        src.write_bytes(ek_pt)
        for label, extra, expected in (
            ("no key file", [], py_none),
            ("an empty key file", ["--keyfile", ""], py_empty),
        ):
            js_out = tmp / "ek-js.keym2"
            bridge("encrypt2", "--password", PASSWORD, "--in", str(src),
                   "--out", str(js_out), "--cipher", "aes", "--salt", ek_salt.hex(),
                   "--master-key", MASTER_KEY.hex(), *kdf_flags("pbkdf2"), *extra)
            check(f"js and py agree byte for byte on {label}",
                  js_out.read_bytes() == expected,
                  f"js={len(js_out.read_bytes())} py={len(expected)}")

        # And the property that makes the distinction worth having: the two are
        # not interchangeable at unlock time, in either implementation.
        check("python refuses the empty-key-file container when given no key file",
              _refuses(lambda: keym2.decrypt(py_empty, PASSWORD)))
        check("python refuses the no-key-file container when given an empty key file",
              _refuses(lambda: keym2.decrypt(py_none, PASSWORD, keyfile_bytes=b"")))

        blob = tmp / "ek-py.keym2"
        blob.write_bytes(py_empty)
        got = tmp / "ek-got.bin"
        try:
            bridge("decrypt2", "--password", PASSWORD, "--keyfile", "",
                   "--in", str(blob), "--out", str(got))
            check("js opens the empty-key-file container with an empty key file",
                  got.read_bytes() == ek_pt)
        except BridgeError as e:
            check("js opens the empty-key-file container with an empty key file",
                  False, f"js refused: {e}")
        js_refused = False
        try:
            bridge("decrypt2", "--password", PASSWORD, "--in", str(blob),
                   "--out", str(tmp / "ek-nope.bin"))
        except BridgeError:
            js_refused = True
        check("js refuses that same container when given no key file", js_refused)

        # ---------------------------------------------------------------
        # 4. Rejection agrees across implementations
        # ---------------------------------------------------------------
        print("\nRejection agrees (both refuse, neither leaks which check failed):")
        # Deliberately larger than one chunk. A single-chunk container cannot
        # exercise boundary truncation at all — slicing it at
        # HEADER + CHUNK + tag returns the whole container unchanged, and the
        # case passes for the wrong reason. Caught by the test failing here
        # while the implementations were in fact correct.
        off = payload_offset("aes")
        good = py_encrypt(b"tamper me" * 250_000, "pbkdf2", "aes", None,
                          os.urandom(32), os.urandom(32))
        assert len(good) > off + 2 * (keym2.CHUNK_SIZE + 16), "need >2 chunks"

        def js_rejects(blob: bytes) -> bool:
            path = tmp / "bad.keym2"
            path.write_bytes(blob)
            try:
                bridge("decrypt2", "--password", PASSWORD, "--in", str(path),
                       "--out", str(tmp / "out.bin"))
                return False
            except BridgeError:
                return True

        def py_rejects(blob: bytes) -> bool:
            try:
                keym2.decrypt(blob, PASSWORD)
                return False
            except keym2.KeymError:
                return True

        def flip(blob: bytes, index: int, mask: int = 0x01) -> bytes:
            return blob[:index] + bytes([blob[index] ^ mask]) + blob[index + 1:]

        slot0 = keym2.SLOT_TABLE_OFFSET
        cases = {
            # Covered by the payload AAD (§5.3): the core header.
            "flipped cipher_id": flip(good, 5),
            "reserved core flag bit": good[:6] + b"\x02" + good[7:],
            "non-zero core reserved byte": flip(good, 7),
            "unknown cipher_id": good[:5] + b"\x09" + good[6:],
            # Covered by that slot's own wrap AAD (§5.3): its 48-byte prefix.
            "flipped slot reserved byte": flip(good, slot0 + 3),
            "flipped slot salt byte": flip(good, slot0 + 20),
            "flipped KDF parameter byte": flip(good, slot0 + 43),
            "flipped wrapped-key byte": flip(good, slot0 + 60),
            # Covered by neither, deliberately. §5.3's claim is not that this is
            # authenticated — it is that tampering with it can never yield a
            # master key, so the exposure stops at denial of service.
            "tampered slot_count": good[:8] + b"\x03" + good[9:],
            # The payload itself. Truncation exactly on a chunk boundary is the
            # case the final-chunk flag exists for: the payload length stays
            # valid, so only the nonce catches it.
            "flipped ciphertext byte": good[:-1] + bytes([good[-1] ^ 0x01]),
            "truncated on a chunk boundary": good[: off + keym2.CHUNK_SIZE + 16],
        }
        for label, blob in cases.items():
            check(f"{label}: both reject", js_rejects(blob) and py_rejects(blob))

        check("untampered still opens (python)", not py_rejects(good))
        check("untampered still opens (js)", not js_rejects(good))

        # ---------------------------------------------------------------
        # 5. Multi-slot: Python writes the awkward containers, TypeScript reads
        # ---------------------------------------------------------------
        #
        # §4.4's rules are the ones a second implementation is most likely to
        # get differently, and getting them differently loses data rather than
        # merely failing to interoperate: a reader that rejects an unrecognised
        # slot type instead of skipping it refuses containers whose passphrase
        # slot is valid and untouched.
        #
        # Byte equality cannot reach this — the TypeScript has no slot-mutation
        # API yet — so Python builds the containers and both sides are asked the
        # same question about each.
        print("\nMulti-slot (§4.4: skip what you cannot use, fail only on exhaustion):")
        MULTI = b"two ways in"

        def js_opens(blob: bytes, password: str) -> bool:
            path = tmp / "multi.keym2"
            path.write_bytes(blob)
            out = tmp / "multi.out"
            if out.exists():
                out.unlink()
            try:
                bridge("decrypt2", "--password", password, "--in", str(path),
                       "--out", str(out))
            except BridgeError:
                return False
            return out.read_bytes() == MULTI

        def py_opens(blob: bytes, password: str) -> bool:
            try:
                return keym2.decrypt(blob, password) == MULTI
            except keym2.KeymError:
                return False

        def retype(blob: bytes, index: int, new_type: int) -> bytes:
            at = keym2.SLOT_TABLE_OFFSET + index * keym2.slot_len(keym2.CIPHER_AES)
            return blob[:at] + bytes([new_type]) + blob[at + 1:]

        one_slot = py_encrypt(MULTI, "pbkdf2", "aes", None, os.urandom(32), os.urandom(32))
        two_slot = keym2.add_slot(one_slot, PASSWORD, PASSWORD2,
                                  kdf_id=keym2.KDF_PBKDF2, iterations=PBKDF2_ITERS)

        # §6's pairing rule, made observable.
        #
        # Editing a slot's kdf_id byte does not test this. A slot wrapped under
        # a PBKDF2-derived key cannot open through HKDF regardless of the rule,
        # so "disqualified before the KDF" and "derived the wrong key" produce
        # the same answer and the case passes with the rule deleted. That is not
        # hypothetical: it is what the first version of this test did, and the
        # negative control is what caught it.
        #
        # So the slot is *built*: slot_type = passphrase, kdf_id = HKDF, and the
        # master key genuinely sealed under HKDF(build_kdf_input(password)).
        # With the rule, both implementations refuse it before deriving
        # anything. Without the rule it opens on a password that was never
        # stretched, which is the vulnerability §6 exists to prevent, and the
        # control confirms exactly that.
        HKDF_PASSWORD = "a password nothing stretched"
        _core, _records, _payload, _master = keym2.recover_master_key(two_slot, PASSWORD)
        _hkdf_slot = keym2.Slot(
            slot_type=keym2.SLOT_TYPE_PASSPHRASE, kdf_id=keym2.KDF_HKDF,
            slot_flags=0, salt=bytes(range(32)), wrapped_key=b"")
        _prefix = _hkdf_slot.pack_prefix()
        _records2 = _records + [
            _prefix + keym2.wrap_master_key(
                _core, _prefix,
                keym2.derive_slot_key(_hkdf_slot, keym2.build_kdf_input(HKDF_PASSWORD, None)),
                _master)
        ]
        unstretched = (two_slot[:keym2.SLOT_TABLE_OFFSET - 1] + bytes([len(_records2)])
                       + b"".join(_records2) + _payload)

        def rekdf(blob: bytes, index: int, kdf_id: int, params: bytes) -> bytes:
            """Rewrite a slot's kdf_id *and* its 8-byte parameter block.

            Both together, deliberately. Flipping kdf_id alone would leave
            PBKDF2's parameters behind, and §4.6 already refuses an HKDF slot
            whose parameter block is non-zero — so the case would be refused for
            a reason that has nothing to do with the pairing, and would keep
            passing if the pairing rule were deleted. Zeroing the block leaves
            the §6 pairing as the only thing standing between the slot and a
            derivation.
            """
            at = keym2.SLOT_TABLE_OFFSET + index * keym2.slot_len(keym2.CIPHER_AES)
            return (blob[:at + 1] + bytes([kdf_id]) + blob[at + 2:at + 40]
                    + params + blob[at + 48:])

        HKDF_NO_PARAMS = b"\x00" * 8

        params_at = keym2.SLOT_TABLE_OFFSET + 40
        over_cap = (two_slot[:params_at] + (10_000_001).to_bytes(4, "big")
                    + two_slot[params_at + 4:])

        for label, blob, password, expected in (
            ("two slots, slot 0's password", two_slot, PASSWORD, True),
            ("two slots, slot 1's password", two_slot, PASSWORD2, True),
            ("unknown slot type in slot 0, slot 1 still opens",
             retype(two_slot, 0, 0x7F), PASSWORD2, True),
            ("unknown slot type in slot 1, slot 0 still opens",
             retype(two_slot, 1, 0x7F), PASSWORD, True),
            ("every slot an unknown type is the only rejection",
             retype(retype(two_slot, 0, 0x7F), 1, 0x7F), PASSWORD2, False),
            ("out-of-bounds slot 0, slot 1 still opens", over_cap, PASSWORD2, True),
            ("out-of-bounds slot 0, its own password fails", over_cap, PASSWORD, False),
            # §6's pairing, in the direction that is a vulnerability rather
            # than merely wasteful. See `unstretched` above for why the slot is
            # built rather than edited: only a slot that *would* open makes the
            # rule observable.
            ("a passphrase slot wrapped under HKDF does not open, whatever it declares",
             unstretched, HKDF_PASSWORD, False),
            ("...and the honest slots in that same container still do",
             unstretched, PASSWORD, True),
            # Disqualified is not the same as fatal. §4.4 still applies: a slot
            # nobody can use must cost the container nothing.
            ("a slot edited to declare HKDF is skipped, not fatal",
             rekdf(two_slot, 0, keym2.KDF_HKDF, HKDF_NO_PARAMS), PASSWORD2, True),
        ):
            js = js_opens(blob, password)
            py = py_opens(blob, password)
            check(label, js == expected and py == expected,
                  f"js={js} py={py} expected={expected}")

        check("the payload survived slot addition byte for byte",
              two_slot[payload_offset("aes", 2):] == one_slot[payload_offset("aes", 1):])

        # ---------------------------------------------------------------
        # 6. Shamir share sets (§4.6) — byte equality, both directions
        # ---------------------------------------------------------------
        #
        # Round-trips would not settle this. Two implementations can decode each
        # other's shares perfectly while disagreeing about how to *write* them —
        # a different Horner order, a different coefficient layout, base32 padded
        # the other way — and every one of those disagreements is silent until
        # someone tries to reconstruct a set written by the other side.
        #
        # So every random input is pinned and the bytes are compared: the slot
        # record, the container, and all five share strings.
        print("\nShamir share sets (§4.6):")
        SHAMIR_MSG = b"an inheritance, byte for byte"
        SH_SALT = bytes(range(32))
        SH_SECRET = bytes(range(100, 132))
        SH_COEFFS = bytes(range(64))          # k-1 = 2 blocks of 32
        K, N = 3, 5

        base = py_encrypt(SHAMIR_MSG, "pbkdf2", "aes", None, os.urandom(32), os.urandom(32))
        base_path = tmp / "shamir-base.keym2"
        base_path.write_bytes(base)

        py_container, py_shares = keym2.add_shamir_slot(
            base, PASSWORD, K, N,
            salt=SH_SALT, share_secret=SH_SECRET, coefficients=SH_COEFFS)

        js_container_path = tmp / "shamir-js.keym2"
        js_shares_path = tmp / "shamir-js.txt"
        bridge("addshares", "--password", PASSWORD, "--in", str(base_path),
               "--out", str(js_container_path), "--shares-out", str(js_shares_path),
               "--threshold", str(K), "--shares", str(N),
               "--salt", SH_SALT.hex(), "--share-secret", SH_SECRET.hex(),
               "--share-coefficients", SH_COEFFS.hex())
        js_container = js_container_path.read_bytes()
        js_shares = [ln for ln in js_shares_path.read_text().split("\n") if ln.strip()]

        check("the enrolled container is byte-identical",
              py_container == js_container,
              f"py={len(py_container)}B js={len(js_container)}B")
        check("all five shares are byte-identical", py_shares == js_shares,
              f"first mismatch: {next((f'{a} != {b}' for a, b in zip(py_shares, js_shares) if a != b), 'none')}")
        share_slot_at = keym2.SLOT_TABLE_OFFSET + keym2.slot_len(keym2.CIPHER_AES)
        check("the new slot declares type 0x02 and kdf 0x02",
              py_container[share_slot_at] == 0x02 and py_container[share_slot_at + 1] == 0x02)
        check("its parameter block is eight reserved zero bytes",
              py_container[share_slot_at + 40:share_slot_at + 48] == bytes(8))
        check("the payload survived enrolment byte for byte",
              py_container[payload_offset("aes", 2):] == base[payload_offset("aes", 1):])

        def js_opens_with_shares(blob: bytes, shares: list[str]) -> bool:
            path = tmp / "shamir-in.keym2"
            path.write_bytes(blob)
            sf = tmp / "shamir-in.txt"
            sf.write_text("\n".join(shares) + "\n")
            out = tmp / "shamir.out"
            if out.exists():
                out.unlink()
            try:
                # No --password at all. An heir has none, and a bridge that
                # quietly supplied one would test a path nobody will walk.
                bridge("decrypt2", "--share-file", str(sf), "--in", str(path),
                       "--out", str(out))
            except BridgeError:
                return False
            return out.read_bytes() == SHAMIR_MSG

        def py_opens_with_shares(blob: bytes, shares: list[str]) -> bool:
            try:
                return keym2.decrypt(blob, shares=shares) == SHAMIR_MSG
            except keym2.KeymError:
                return False

        # Each side reads the other's output, which is the claim byte equality
        # is a proxy for and worth checking directly anyway.
        check("js opens the python container with python's shares",
              js_opens_with_shares(py_container, py_shares))
        check("python opens the js container with js's shares",
              py_opens_with_shares(js_container, js_shares))
        check("js opens with a different k of the n",
              js_opens_with_shares(py_container, py_shares[2:5]))
        check("python opens with a different k of the n",
              py_opens_with_shares(js_container, py_shares[2:5]))

        # §6 as amended: a share supplied twice counts once. Both readers must
        # open k genuine shares with one repeated (in either spelling), and both
        # must refuse a repeat standing in for a missing share and a different
        # share at a repeated index. One reader deduplicating and the other not
        # is exactly a set that opens in the app and fails in the recovery kit.
        dup_twice = [py_shares[0], py_shares[0], *py_shares[1:K]]
        dup_spelt = [py_shares[0], py_shares[0].lower().replace("-", " "), *py_shares[1:K]]
        dup_short = [py_shares[0], py_shares[0], *py_shares[1:K - 1]]
        for label, texts, want in [
                ("one share supplied twice", dup_twice, True),
                ("one share in two spellings", dup_spelt, True),
                ("a repeat in place of a missing share", dup_short, False)]:
            js_ok = js_opens_with_shares(py_container, texts)
            py_ok = py_opens_with_shares(py_container, texts)
            check(f"{label}: both {'open' if want else 'fail to open'} the container",
                  js_ok == want and py_ok == want, f"js={js_ok} py={py_ok}")

        # Refusal, not merely failing to open. A reader that interpolated
        # garbage also fails the slot, so the container checks above cannot
        # tell a refusal from a wrong answer. Each case goes to both
        # combiners, in both orders where order could decide which copy a
        # reader keeps. A near copy differs from share 1 in one field only and
        # carries a valid checksum; a damaged copy fails its own checks.
        # The pinned secret, so the reference under test is not its own oracle.
        _secret_hex = SH_SECRET.hex()
        combine_cases = [("one share supplied twice", dup_twice, _secret_hex),
                         ("one share in two spellings", dup_spelt, _secret_hex),
                         ("a repeat in place of a missing share", dup_short, None)]
        try:
            _first = keym2.decode_share_any(py_shares[0])
            _v2 = py_shares[0].upper().startswith(keym2.SHARE2_PREFIX)
            _encode = keym2.encode_share_v2 if _v2 else keym2.encode_share
            # Differs only in its last byte: past the four a v1-width
            # comparison would look at.
            _other_sid = _first.set_id[:-1] + bytes([_first.set_id[-1] ^ 1])
            near = {
                "a different value": _encode(keym2.Share(set_id=_first.set_id, threshold=K,
                                                         index=_first.index, value=bytes(32))),
                "only its k changed": _encode(keym2.Share(set_id=_first.set_id, threshold=K + 1,
                                                          index=_first.index,
                                                          value=_first.value)),
                "only its set id changed": _encode(keym2.Share(set_id=_other_sid, threshold=K,
                                                               index=_first.index,
                                                               value=_first.value)),
            }
            _flat = py_shares[0].replace("-", "")
            _alpha = keym2.B32_ALPHABET
            near["non-zero padding bits"] = _flat[:-1] + _alpha[_alpha.index(_flat[-1]) | 1]
            _rec = bytearray(keym2._pack_share_v2(_first) if _v2 else _first.pack())
            _rec[-1] ^= 1
            near["a wrong checksum"] = ((keym2.SHARE2_PREFIX if _v2 else keym2.SHARE_PREFIX)
                                        + keym2._b32_encode(bytes(_rec)))
            for what, copy in near.items():
                combine_cases.append((f"a copy of share 1 with {what}, after it",
                                      [py_shares[0], copy, *py_shares[1:K]], None))
                combine_cases.append((f"a copy of share 1 with {what}, before it",
                                      [copy, *py_shares[:K]], None))
            # Only its index changed: a different share at an index nobody
            # supplied, so three distinct points are interpolated, not refused.
            _second = keym2.decode_share_any(py_shares[1])
            _moved = _encode(keym2.Share(set_id=_first.set_id, threshold=K, index=7,
                                         value=_first.value))
            combine_cases.append((
                "a copy of share 1 with only its index changed, beside share 2",
                [py_shares[0], _moved, py_shares[1]],
                keym2.shamir_combine([(1, _first.value), (2, _second.value),
                                      (7, _first.value)]).hex()))
        except Exception as e:  # noqa: BLE001
            check("the duplicate-share cases could be built", False, repr(e))
        dup_in, dup_out = tmp / "dup-cases.json", tmp / "dup-verdicts.json"
        dup_in.write_text(json.dumps([{"kind": "combine", "text": "\n".join(t)}
                                      for _, t, _ in combine_cases]))
        try:
            bridge("textverdicts", "--in", str(dup_in), "--out", str(dup_out))
            dup_js = json.loads(dup_out.read_text())
        except BridgeError as e:
            dup_js = [{"bridge": str(e)}] * len(combine_cases)
        for (label, texts, want_hex), js in zip(combine_cases, dup_js):
            try:
                py = {"ok": True, "hex": keym2.combine_shares(texts).hex()}
            except keym2.KeymError:
                py = {"ok": False}
            except Exception as e:  # noqa: BLE001
                py = {"ok": False, "crash": repr(e)}
            want = {"ok": True, "hex": want_hex} if want_hex else {"ok": False}
            check(f"{label}: both combiners {'open' if want_hex else 'refuse'}",
                  py == js == want, f"py={py} js={js}")

        check("neither opens on k-1 shares",
              not js_opens_with_shares(py_container, py_shares[:2])
              and not py_opens_with_shares(py_container, py_shares[:2]))

        # The passphrase slot is untouched by enrolment, on both sides. This is
        # the data-loss claim: enrolling shares must not cost the owner the way
        # in they already had.
        def js_opens_with_password(blob: bytes, password: str) -> bool:
            path = tmp / "shamir-pw.keym2"
            path.write_bytes(blob)
            out = tmp / "shamir-pw.out"
            out.unlink(missing_ok=True)
            try:
                bridge("decrypt2", "--password", password, "--in", str(path), "--out", str(out))
            except BridgeError:
                return False
            return out.read_bytes() == SHAMIR_MSG

        check("the original password still opens it (js)",
              js_opens_with_password(py_container, PASSWORD))
        check("the original password still opens it (python)",
              py_opens_with_shares(py_container, py_shares)
              and keym2.decrypt(py_container, PASSWORD) == SHAMIR_MSG)

        # A share is not a container, and both sides must say so rather than
        # reporting a version error — §7 as amended by §4.6.
        check("py classifies a share as a share",
              keym2.detect(py_shares[0].encode()) == "keym2-share")

        # KMSHARE2 (§4.6 v2): the same string-equality promise as v1. Same
        # setId derivation and same coefficients, so any disagreement about how
        # to *write* the wider record shows up here rather than after the KDF.
        v2_parts = keym2.shamir_split(SH_SECRET, K, N, coefficients=SH_COEFFS)
        v2_sid = keym2.share_set_id_v2(SH_SALT)
        py_v2_shares = [
            keym2.encode_share_v2(keym2.Share(set_id=v2_sid, threshold=K, index=x, value=v))
            for x, v in v2_parts]
        js_v2_shares = [
            bridge_stdout("sharev2", "--salt", SH_SALT.hex(), "--threshold", str(K),
                          "--index", str(x), "--value", v.hex()).strip()
            for x, v in v2_parts]
        check("python and js emit byte-identical KMSHARE2 strings",
              py_v2_shares == js_v2_shares,
              f"first mismatch: {next((f'{a} != {b}' for a, b in zip(py_v2_shares, js_v2_shares) if a != b), 'none')}")
        check("a v2 set id is 16 bytes and extends the v1 id",
              len(v2_sid) == 16 and v2_sid[:keym2.SHARE_SET_ID_LEN] == keym2.share_set_id(SH_SALT))
        check_call("a v2 share set combines back to the secret",
                   lambda: keym2.combine_shares(py_v2_shares[:K]), SH_SECRET)
        # The envelope is cosmetic to the crypto: v2 shares of the same secret
        # open a container whose slot was enrolled with v1 shares.
        check("v2 shares of the same secret open the v1-enrolled container (js)",
              js_opens_with_shares(py_container, py_v2_shares[:K]))
        check("v2 shares of the same secret open the v1-enrolled container (py)",
              py_opens_with_shares(py_container, py_v2_shares[:K]))
        check("a v2 share is a share to detect(), like v1",
              keym2.detect(py_v2_shares[0].encode()) == "keym2-share")

        # ---------------------------------------------------------------
        # 6b. Passkey slots (§4.7) — byte equality, both directions
        # ---------------------------------------------------------------
        #
        # Neither side can reach an authenticator, and that turns out not to
        # matter: everything §4.7 specifies happens either side of the PRF call.
        # Pinning the PRF output stands in for the key, and what is left — the
        # derived salt, the slot secret, the wrap — is exactly the part two
        # implementations can disagree about silently.
        #
        # The derived salt is checked *first* and on its own. If the two sides
        # computed different PRF salts they would ask the authenticator
        # different questions, get different answers, and every byte after that
        # would differ for a reason no container comparison would name.
        print("\nPasskey slots (§4.7):")
        PK_MSG = b"opened by a key you can hold"
        PK_SALT = bytes(range(40, 72))
        PK_PRF = bytes(range(200, 232))
        PK_WRONG_PRF = bytes(range(1, 33))

        check("both derive the same PRF salt from the same slot salt",
              bridge_stdout("prfsalt", "--slot-salt", PK_SALT.hex())
              == keym2.derive_prf_salt(PK_SALT).hex(),
              f"js={bridge_stdout('prfsalt', '--slot-salt', PK_SALT.hex())} "
              f"py={keym2.derive_prf_salt(PK_SALT).hex()}")

        pk_base = py_encrypt(PK_MSG, "pbkdf2", "aes", None, os.urandom(32), os.urandom(32))
        pk_base_path = tmp / "passkey-base.keym2"
        pk_base_path.write_bytes(pk_base)

        py_pk = keym2.add_passkey_slot(pk_base, PASSWORD, PK_PRF, salt=PK_SALT)

        js_pk_path = tmp / "passkey-js.keym2"
        bridge("addpasskey", "--password", PASSWORD, "--in", str(pk_base_path),
               "--out", str(js_pk_path), "--prf-output", PK_PRF.hex(),
               "--salt", PK_SALT.hex())
        js_pk = js_pk_path.read_bytes()

        check("the enrolled container is byte-identical", py_pk == js_pk,
              f"py={len(py_pk)}B js={len(js_pk)}B")
        pk_slot_at = keym2.SLOT_TABLE_OFFSET + keym2.slot_len(keym2.CIPHER_AES)
        check("the new slot declares type 0x01 and kdf 0x02",
              py_pk[pk_slot_at] == 0x01 and py_pk[pk_slot_at + 1] == 0x02)
        check("its parameter block is eight reserved zero bytes",
              py_pk[pk_slot_at + 40:pk_slot_at + 48] == bytes(8))
        check("the slot carries no credential id — it is the same length as any other",
              len(py_pk) == len(pk_base) + keym2.slot_len(keym2.CIPHER_AES))
        check("the payload survived enrolment byte for byte",
              py_pk[payload_offset("aes", 2):] == pk_base[payload_offset("aes", 1):])

        def js_opens_with_prf(blob: bytes, prf: bytes) -> bool:
            path = tmp / "passkey-in.keym2"
            path.write_bytes(blob)
            out = tmp / "passkey.out"
            out.unlink(missing_ok=True)
            try:
                # No --password. Someone unlocking with a passkey has none, and
                # a bridge that quietly supplied one would test a path nobody
                # walks.
                bridge("decrypt2", "--prf-output", prf.hex(),
                       "--in", str(path), "--out", str(out))
            except BridgeError:
                return False
            return out.read_bytes() == PK_MSG

        def py_opens_with_prf(blob: bytes, prf: bytes) -> bool:
            try:
                return keym2.decrypt(blob, prf_output=prf) == PK_MSG
            except keym2.KeymError:
                return False

        check("js opens the python container with the PRF output",
              js_opens_with_prf(py_pk, PK_PRF))
        check("python opens the js container with the PRF output",
              py_opens_with_prf(js_pk, PK_PRF))
        check("neither opens on the wrong PRF output",
              not js_opens_with_prf(py_pk, PK_WRONG_PRF)
              and not py_opens_with_prf(py_pk, PK_WRONG_PRF))

        # The passphrase slot is untouched, which is §4.7's whole premise: the
        # passkey is the convenient path, never the only one.
        def js_opens_passkey_container_with_password(blob: bytes) -> bool:
            # Not the Shamir block's helper: that one compares against
            # SHAMIR_MSG, so reusing it here failed for the plaintext rather
            # than for anything about passkeys.
            path = tmp / "passkey-pw.keym2"
            path.write_bytes(blob)
            out = tmp / "passkey-pw.out"
            out.unlink(missing_ok=True)
            try:
                bridge("decrypt2", "--password", PASSWORD, "--in", str(path), "--out", str(out))
            except BridgeError:
                return False
            return out.read_bytes() == PK_MSG

        check("the original password still opens it (js)",
              js_opens_passkey_container_with_password(py_pk))
        check("the original password still opens it (python)",
              keym2.decrypt(py_pk, PASSWORD) == PK_MSG)

        # §4.7's normative rule, on the side that can express it. The bridge
        # cannot reach this state either — addPasskeySlotKeym2 refuses — so the
        # check is that both refuse rather than that one does.
        pk_only_base = keym2.add_passkey_slot(pk_base, PASSWORD, PK_PRF, salt=PK_SALT)
        try:
            keym2.remove_slot(pk_only_base, 0)
            check("python refuses to leave a passkey as the only slot", False)
        except (keym2.KeymError, keym2.UsageError):
            check("python refuses to leave a passkey as the only slot", True)

        # ---------------------------------------------------------------
        # 7. Armor agrees
        # ---------------------------------------------------------------
        print("\nText armor:")
        check("py armor round-trips", keym2.dearmor(keym2.armor(good)) == good)
        check("armor is unpadded base64url", "=" not in keym2.armor(good))
        check("armor starts with lowercase k", keym2.armor(good)[0] == "k")

        # ---------------------------------------------------------------
        # 8. §7.1 paper parts agree — on the strings, not just the bytes
        # ---------------------------------------------------------------
        print("\nPaper parts (§7.1):")
        # `good` is one of the containers built above, so this is a real
        # container rather than a synthetic buffer.
        long_src = tmp / "paper-src.bin"
        long_src.write_bytes(good)

        py_parts = keym2.encode_parts(good, 1_734)
        js_parts_file = tmp / "js-parts.txt"
        bridge("split", "--in", str(long_src), "--out", str(js_parts_file),
               "--capacity", "1734")
        js_parts = [ln for ln in js_parts_file.read_text().splitlines() if ln.strip()]

        # The whole reason this compares strings: transposing a slice boundary
        # leaves both sides reassembling correctly while their printed pages are
        # mutually unusable. A container-only comparison would pass.
        check("python and js emit byte-identical paper parts", py_parts == js_parts,
              f"py {len(py_parts)} parts, js {len(js_parts)}")

        check("py reassembles js's parts", keym2.decode_parts(js_parts) == good)

        # What `keym2.py split` actually writes, comments and all.
        #
        # The hand-built file below is bare parts, and `bridge.mts`'s join had a
        # private `#` filter, so between them this suite handed the decoder a
        # text no heir ever holds. The one artefact that matters — the file the
        # CLI produced — had never crossed the boundary. It does now, through
        # the same splitPaperParts the app uses.
        cli_parts_file = tmp / "cli-parts.txt"
        subprocess.run(
            [sys.executable, str(HERE / "keym2.py"), "split",
             "--in", str(long_src), "--out", str(cli_parts_file),
             "--capacity", "1734"],
            check=True,
        )
        cli_text = cli_parts_file.read_text()
        check("the CLI's split output carries # comment lines",
              "# part 1 of" in cli_text, cli_text[:60])
        js_from_cli = tmp / "js-from-cli.bin"
        # Guarded: a divergence here makes the bridge *raise*, and an unguarded
        # call would abort the suite with a traceback instead of printing the
        # one line that names the disagreement — which reads exactly like a
        # negative control that did not fire. It is how this check behaved the
        # first time its control was run.
        try:
            bridge("join", "--in", str(cli_parts_file), "--out", str(js_from_cli))
            joined = js_from_cli.read_bytes()
        except BridgeError as exc:
            joined = None
            js_join_detail = str(exc)
        else:
            js_join_detail = ""
        check("js reassembles the CLI's own split output, comments and all",
              joined == good, js_join_detail)
        check("py reassembles it too, from the same file",
              keym2.decode_parts_any([ln for ln in cli_text.splitlines()
                                  if ln.strip() and not ln.lstrip().startswith("#")]) == good)

        py_parts_file = tmp / "py-parts.txt"
        py_parts_file.write_text("\n".join(py_parts) + "\n")
        js_rejoined = tmp / "js-rejoined.bin"
        bridge("join", "--in", str(py_parts_file), "--out", str(js_rejoined))
        check("js reassembles python's parts", js_rejoined.read_bytes() == good)

        # A part is not a container, and §7.1 requires both sides to say which.
        check("py classifies a part as a part",
              keym2.detect(py_parts[0].encode()) == "keym2-part")

        # §7.3 KMPART2: the same string-equality promise as §7.1, plus a
        # container fingerprint, a length and a per-part checksum. `split --v2`
        # drives the js side; `join` dispatches on the version digit.
        py_parts2 = keym2.encode_parts_v2(good, 1_734)
        js_parts2_file = tmp / "js-parts2.txt"
        bridge("split", "--in", str(long_src), "--out", str(js_parts2_file),
               "--capacity", "1734", "--v2")
        js_parts2 = [ln for ln in js_parts2_file.read_text().splitlines() if ln.strip()]
        check("python and js emit byte-identical KMPART2 parts",
              py_parts2 == js_parts2, f"py {len(py_parts2)} js {len(js_parts2)}")
        check("py reassembles js's v2 parts", keym2.decode_parts_v2(js_parts2) == good)
        py_parts2_file = tmp / "py-parts2.txt"
        py_parts2_file.write_text("\n".join(py_parts2) + "\n")
        js_rejoined2 = tmp / "js-rejoined2.bin"
        bridge("join", "--in", str(py_parts2_file), "--out", str(js_rejoined2))
        check("js reassembles python's v2 parts (join dispatches on version)",
              js_rejoined2.read_bytes() == good)
        check("a v2 part is a part to detect(), like v1",
              keym2.detect(py_parts2[0].encode()) == "keym2-part")

        # §7.3 "Symbol size": what the paper vault prints and what `keym2.py
        # split` writes by default are the same strings, so a sheet reprinted
        # from the CLI is the sheet the app would have printed. A container big
        # enough for several symbols, so a boundary disagreement would show.
        big_src = tmp / "paper-big.bin"
        big_src.write_bytes(good[:5000] if len(good) >= 5000 else good * (1 + 5000 // len(good)))
        cli_default = subprocess.run(
            [sys.executable, str(HERE / "keym2.py"), "split", "--in", str(big_src)],
            capture_output=True, text=True)
        cli_lines = [ln for ln in cli_default.stdout.splitlines() if ln and not ln.startswith("#")]
        js_print_file = tmp / "js-print-parts.txt"
        try:
            bridge("split", "--in", str(big_src), "--out", str(js_print_file), "--print")
            js_print = [ln for ln in js_print_file.read_text().splitlines() if ln.strip()]
        except BridgeError as e:
            js_print = [f"bridge: {e}"]
        check("keym2.py split's default parts are the paper vault's, string for string",
              cli_lines == js_print and len(cli_lines) > 1,
              f"py {len(cli_lines)} parts, js {len(js_print)}")
        check("every printed part fits a version-25 level-M symbol (997 bytes)",
              all(len(ln) <= keym2.PAPER_QR_MAX_BYTES == 997 for ln in js_print))

        # ---------------------------------------------------------------
        # 9. §7.2 self-extracting pages agree
        # ---------------------------------------------------------------
        #
        # The page's decryptor is JavaScript and cannot be run from here — that
        # is tests/browser/self-extract.spec.ts, in a browser, which is the only
        # environment where the claim means anything. What conformance owns is
        # the part both implementations must agree on: the *embedding*, and which
        # containers are allowed inside one.
        #
        # The failure this section exists to catch is the quiet one. A page whose
        # container the app can read and keym2.py cannot is a page that opens for
        # as long as the app exists and no longer — precisely the promise the
        # artefact was built to make, and the last thing anyone would think to
        # test.
        print("\nSelf-extracting pages (§7.2):")

        se_src = tmp / "se-pt.bin"
        se_src.write_bytes("read this when I am gone 🗝 ".encode() * 30)
        se_container = tmp / "se.keym2"
        bridge("encrypt2", "--password", PASSWORD, "--in", str(se_src),
               "--out", str(se_container), "--cipher", "aes", "--salt", SALT.hex(),
               "--master-key", MASTER_KEY.hex(), *kdf_flags("pbkdf2"))
        se_bytes = se_container.read_bytes()

        js_page = tmp / "js-page.html"
        bridge("selfextract", "--in", str(se_container), "--out", str(js_page),
               "--created-on", "2026-01-01", "--app-version", "0.0.0")
        page_text = js_page.read_text(encoding="utf-8")

        # Guarded, for the reason bridge() is: the disagreement this section
        # exists to catch — the two sides using different sentinels — makes
        # extraction *raise* rather than return a wrong answer. Unguarded, that
        # replaces the one line naming the disagreement with a traceback, and
        # skips every check below it. Found by a negative control that appeared
        # not to bite because the suite had already crashed.
        try:
            extracted = keym2.extract_selfextract(page_text)
        except (ValueError, keym2.KeymError) as e:
            extracted = None
            check("py extracts the container from a js-written page", False, str(e))
        if extracted is not None:
            check("py extracts the container from a js-written page", extracted == se_bytes)
            check("py decrypts what it extracted",
                  keym2.decrypt(extracted, PASSWORD) == se_src.read_bytes())
        check("py classifies a page as a page",
              keym2.detect(page_text.encode()) == "keym2-selfextract")

        # Both directions, and on the *string*, for the reason §7.1's parts are
        # compared as strings: two implementations that each read their own
        # embedding and not the other's would pass every round-trip test either
        # one ran against itself.
        py_block = keym2.embed_selfextract(se_bytes)
        js_block_file = tmp / "js-block.txt"
        bridge("embed", "--in", str(se_container), "--out", str(js_block_file))
        check("python and js emit byte-identical sentinel blocks",
              py_block == js_block_file.read_text(encoding="utf-8").rstrip("\n"))

        py_page = tmp / "py-page.html"
        py_page.write_text(
            "<!doctype html><html><body><pre>" + py_block + "</pre></body></html>",
            encoding="utf-8")
        js_extracted = tmp / "js-extracted.keym2"
        try:
            bridge("unselfextract", "--in", str(py_page), "--out", str(js_extracted))
            check("js extracts the container from a py-written page",
                  js_extracted.read_bytes() == se_bytes)
        except BridgeError as e:
            check("js extracts the container from a py-written page", False, str(e))

        # A page carrying two backups must be refused by both, and refused as a
        # *page* problem rather than surfacing as a decryption failure later.
        # Added because a negative control that relaxed the JS extractor's count
        # check changed nothing here — the suite only ever handed it valid pages.
        doubled = tmp / "doubled.html"
        doubled.write_text(page_text + page_text, encoding="utf-8")
        try:
            keym2.extract_selfextract(doubled.read_text(encoding="utf-8"))
            check("py refuses a page holding two backups", False)
        except ValueError:
            check("py refuses a page holding two backups", True)
        try:
            bridge("unselfextract", "--in", str(doubled), "--out", str(tmp / "no.bin"))
            check("js refuses a page holding two backups", False, "the bridge accepted it")
        except BridgeError:
            check("js refuses a page holding two backups", True)

        # The doubled page is one of four ways a page is structurally wrong, and
        # until now it was the only one either extractor was handed. The other
        # three — no marker at all, a marker never closed, a marked region that
        # is not keym2: armor — must be refused the same way: as a *page* problem
        # rather than routed through dearmor/AEAD, where the failure would read
        # as "decryption failed" and send an heir to retype a password that was
        # never wrong. §7.2, the argument §7.1 made for a short set of paper
        # parts. Python answers with ValueError and the TypeScript with a thrown
        # Error (a BridgeError here); a KeymError on the Python side would itself
        # be the defect, because it is exactly the crypto failure the structural
        # split exists to avoid.
        BEGIN, END = keym2.SELFEXTRACT_BEGIN, keym2.SELFEXTRACT_END
        structural = {
            "a page with no marker at all":
                "<!doctype html><html><body>not a backup</body></html>",
            "a marker that is never closed": page_text.replace(END, ""),
            "a marked region that is not keym2: armor":
                f"<!doctype html><pre>{BEGIN}\nthis is not base64 armor\n{END}</pre>",
        }
        for why, bad in structural.items():
            try:
                keym2.extract_selfextract(bad)
                check(f"py refuses {why}", False, "it returned a container")
            except ValueError:
                check(f"py refuses {why}", True)
            except keym2.KeymError as e:
                check(f"py refuses {why} as a page problem, not a crypto one",
                      False, f"raised KeymError: {e}")
            bad_path = tmp / "structural.html"
            bad_path.write_text(bad, encoding="utf-8")
            try:
                bridge("unselfextract", "--in", str(bad_path), "--out", str(tmp / "no.bin"))
                check(f"js refuses {why}", False, "the bridge accepted it")
            except BridgeError:
                check(f"js refuses {why}", True)

        # §7.2's subset, enforced identically on both sides. A disagreement here
        # means one implementation writes a page the other calls impossible.
        #
        # The key-file row is here for the same reason as the doubled page above:
        # a control that removed the JS key-file check went unnoticed, because
        # every container this section built was password-only.
        for cipher, kdf, keyfile, why in (
            ("chacha", "pbkdf2", None, "a ChaCha20 payload"),
            ("chained", "pbkdf2", None, "a chained payload"),
            ("aes", "argon2id", None, "an Argon2id slot"),
            ("aes", "pbkdf2", KEYFILE, "a key-file slot"),
        ):
            outside = tmp / f"outside-{cipher}-{kdf}{'-kf' if keyfile else ''}.keym2"
            bridge("encrypt2", "--password", PASSWORD, "--in", str(se_src),
                   "--out", str(outside), "--cipher", cipher, "--salt", SALT.hex(),
                   "--master-key", MASTER_KEY.hex(), *kdf_flags(kdf),
                   *(["--keyfile", keyfile.hex()] if keyfile else []))
            blob = outside.read_bytes()
            check(f"py refuses to embed {why}",
                  keym2.webcrypto_profile_violations(blob) != [])
            try:
                bridge("profile", "--in", str(outside), "--out", str(tmp / "why.txt"))
                check(f"js refuses to embed {why}", False, "the bridge accepted it")
            except BridgeError:
                check(f"js refuses to embed {why}", True)

        check("py accepts the one container the subset allows",
              keym2.webcrypto_profile_violations(se_bytes) == [])
        try:
            bridge("profile", "--in", str(se_container), "--out", str(tmp / "why.txt"))
            check("js accepts it too", True)
        except BridgeError as e:
            check("js accepts it too", False, str(e))

        # §4.4 for the artefact itself. A container may carry a slot the subset
        # cannot use — a passkey, a share — beside the passphrase slot it can,
        # and the page's reader must skip the one it cannot use and open through
        # the password, not refuse a recoverable backup for a slot it did not
        # understand. Every container embedded above had a single slot, so the
        # page reader's own skip was never exercised on this side. (The embedded
        # JavaScript reader's copy of the loop is a separate hand-written one,
        # covered by tests/browser/self-extract.spec.ts; this is the durable
        # Python path and the TypeScript extractor feeding its core.)
        MS_PRF = bytes(range(70, 102))
        MS_SALT = bytes(range(102, 134))
        ms_container = keym2.add_passkey_slot(se_bytes, PASSWORD, MS_PRF, salt=MS_SALT)
        check("a passphrase+passkey container is still inside the subset",
              keym2.webcrypto_profile_violations(ms_container) == [])
        ms_page = ("<!doctype html><html><body><pre>"
                   + keym2.embed_selfextract(ms_container) + "</pre></body></html>")
        try:
            ms_extracted = keym2.extract_selfextract(ms_page)
            check("py opens a multi-slot page through its password slot",
                  keym2.decrypt(ms_extracted, PASSWORD) == se_src.read_bytes())
        except (ValueError, keym2.KeymError) as e:
            check("py opens a multi-slot page through its password slot", False, str(e))
        ms_page_path = tmp / "multislot.html"
        ms_page_path.write_text(ms_page, encoding="utf-8")
        ms_out = tmp / "multislot.out"
        ms_extract_out = tmp / "multislot.keym2"
        try:
            bridge("unselfextract", "--in", str(ms_page_path), "--out", str(ms_extract_out))
            bridge("decrypt2", "--password", PASSWORD, "--in", str(ms_extract_out),
                   "--out", str(ms_out))
            check("js extracts that multi-slot page and opens it too",
                  ms_out.read_bytes() == se_src.read_bytes())
        except BridgeError as e:
            check("js extracts that multi-slot page and opens it too", False, str(e))

        # The frozen page from the corpus — the durability claim itself, which is
        # that a page written on a particular day still gives its container up.
        se_fixtures = [f for f in v2_fixtures if f.get("selfextract")]
        check("the corpus carries a frozen self-extracting page", len(se_fixtures) == 1)
        for f in se_fixtures:
            frozen = (corpus / f["file"]).read_text(encoding="utf-8")
            try:
                got = keym2.decrypt(keym2.extract_selfextract(frozen), fx_pw)
                check(f"{f['name']}: the frozen page still opens",
                      got.decode() == f["plaintext"])
            except (keym2.KeymError, ValueError) as e:
                check(f"{f['name']}: the frozen page still opens", False, str(e))

        # ---------------------------------------------------------------
        # 9a. The KAUD1 audio carrier agrees (docs/FORMAT-AUDIO-STEGO.md)
        # ---------------------------------------------------------------
        #
        # The carrier is a transport for a container, and the claim is the one
        # §7.2 makes: what the app writes, keym2.py opens. Bytes first, because
        # two readers that each read their own writer's carrier say nothing
        # about whether they read each other's. Then the reader cases a
        # round-trip cannot reach: a carrier re-saved at another depth, the
        # rounding rule that decides its low bit, and the refusals.
        print("\nAudio carrier (FORMAT-AUDIO-STEGO.md):")

        def carrier_signal(n: int) -> list[int]:
            # The bridge's audioembed computes the same: (37 i mod 65536) - 32768.
            return [((i * 37) % 65536) - 32768 for i in range(n)]

        def js_extract(wav: bytes, tag: str) -> bytes | None:
            src, out = tmp / f"carrier-{tag}.wav", tmp / f"carrier-{tag}.keym"
            src.write_bytes(wav)
            out.unlink(missing_ok=True)
            try:
                bridge("audioextract", "--in", str(src), "--out", str(out))
            except BridgeError:
                return None
            return out.read_bytes()

        def js_refuses(wav: bytes, tag: str) -> bool:
            src = tmp / f"carrier-{tag}.wav"
            src.write_bytes(wav)
            proc = subprocess.run(["node", str(BRIDGE), "audioextract", "--in", str(src),
                                   "--out", str(tmp / "carrier-refused.keym")],
                                  capture_output=True, cwd=ROOT)
            return proc.returncode == 3

        def py_extract(wav: bytes) -> bytes | None:
            # Guarded: a reader that disagrees must fail the check naming it.
            try:
                return keym2.extract_audio(wav)
            except Exception:  # noqa: BLE001
                return None

        # 16,000 samples hold 1,990 bytes, room for the ~1 KiB §7.2 container.
        js_wav_path = tmp / "js-carrier.wav"
        try:
            bridge("audioembed", "--in", str(se_container), "--out", str(js_wav_path),
                   "--samples", "16000", "--channels", "2", "--rate", "8000")
            js_wav = js_wav_path.read_bytes()
        except BridgeError as e:
            js_wav = b""
            check("js writes a carrier", False, str(e))
        py_wav = keym2.pcm16_wav(keym2.embed_audio(carrier_signal(16000), se_bytes), 8000, 2)
        check("the two writers emit the same carrier, byte for byte", py_wav == js_wav,
              f"py {len(py_wav)} bytes, js {len(js_wav)} bytes")
        check("python reads the app's carrier", py_extract(js_wav) == se_bytes)
        try:
            check("and the container inside it opens",
                  keym2.decrypt(keym2.unwrap_container(js_wav, "js-carrier.wav"), PASSWORD)
                  == se_src.read_bytes())
        except Exception as e:  # noqa: BLE001
            check("and the container inside it opens", False, str(e))
        mono = keym2.pcm16_wav(keym2.embed_audio(carrier_signal(18000), se_bytes), 44100, 1)
        check("the app reads python's carrier (mono, 44.1 kHz)",
              js_extract(mono, "py-mono") == se_bytes)

        # Re-saved at another depth. The integer cases sit every sample half a
        # 16-bit step low, which only the document's R(x) reads back exactly.
        stego = keym2.embed_audio(carrier_signal(16000), se_bytes)

        def wav_of(code: int, bits: int, payload: bytes, channels: int = 2,
                   extensible: bool = False, extra: bytes = b"",
                   guid_suffix: bytes = bytes.fromhex("000000001000800000aa00389b71"),
                   valid_bits: int | None = None) -> bytes:
            width = bits // 8
            head = struct.pack("<HHIIHH", 0xFFFE if extensible else code, channels, 8000,
                               8000 * channels * width, channels * width, bits)
            if extensible:
                head += (struct.pack("<HHI", 22, bits if valid_bits is None else valid_bits, 3)
                         + struct.pack("<H", code) + guid_suffix)
            body = (b"WAVE" + b"fmt " + struct.pack("<I", len(head)) + head + extra
                    + b"data" + struct.pack("<I", len(payload)) + payload)
            return b"RIFF" + struct.pack("<I", len(body)) + body

        def tie(s: int, step: int) -> int:
            return s * step - (step // 2 if s > -32768 else 0)

        def i24(v: int) -> bytes:
            return (v & 0xFFFFFF).to_bytes(3, "little")

        pcm16 = struct.pack(f"<{len(stego)}h", *stego)
        variants = {
            "24-bit, half a step low": wav_of(1, 24, b"".join(i24(tie(s, 256)) for s in stego)),
            "32-bit, half a step low": wav_of(1, 32, b"".join(struct.pack("<i", tie(s, 65536))
                                                              for s in stego)),
            "32-bit float": wav_of(3, 32, b"".join(struct.pack("<f", s / 32768) for s in stego)),
            "64-bit float": wav_of(3, 64, b"".join(struct.pack("<d", s / 32768) for s in stego)),
            "24-bit WAVE_FORMAT_EXTENSIBLE": wav_of(1, 24, b"".join(i24(tie(s, 256)) for s in stego),
                                                    extensible=True),
            "an odd-sized chunk before the data": wav_of(1, 16, pcm16,
                                                         extra=b"LIST" + struct.pack("<I", 3) + b"abc\x00"),
            "a decoy data chunk before the real one": wav_of(1, 16, pcm16,
                                                             extra=b"data" + struct.pack("<I", 160) + bytes(160)),
            "32-bit float EXTENSIBLE": wav_of(3, 32, b"".join(struct.pack("<f", s / 32768) for s in stego),
                                              extensible=True),
            "64-bit float EXTENSIBLE": wav_of(3, 64, b"".join(struct.pack("<d", s / 32768) for s in stego),
                                              extensible=True),
            "32-bit EXTENSIBLE declaring 24 valid bits": wav_of(
                1, 32, b"".join(struct.pack("<i", tie(s, 65536)) for s in stego),
                extensible=True, valid_bits=24),
            "32-bit float, half a step low": wav_of(3, 32, b"".join(
                struct.pack("<f", ((s - 0.5) if s > -32768 else s) / 32768) for s in stego)),
            "64-bit float, half a step low": wav_of(3, 64, b"".join(
                struct.pack("<d", ((s - 0.5) if s > -32768 else s) / 32768) for s in stego)),
        }
        # The chunk walk, through both readers rather than each against itself:
        # every rule "Read the samples" states about chunk order, repetition and
        # sizes, and the float clamp and non-finite paths carrying real bits.
        def riff(*chunks: tuple[bytes, bytes, int | None]) -> bytes:
            body = b"WAVE" + b"".join(
                cid + struct.pack("<I", len(data) if size is None else size) + data
                + (b"\x00" if len(data) % 2 and size is None else b"")
                for cid, data, size in chunks)
            return b"RIFF" + struct.pack("<I", len(body)) + body

        def fmt_body(code: int, bits: int, channels: int = 2) -> bytes:
            width = bits // 8
            return struct.pack("<HHIIHH", code, channels, 8000, 8000 * channels * width,
                               channels * width, bits)

        variants["the fmt chunk after the data"] = riff((b"data", pcm16, None),
                                                        (b"fmt ", fmt_body(1, 16), None))
        variants["two fmt chunks, float then PCM (the later wins)"] = riff(
            (b"fmt ", fmt_body(3, 32), None), (b"fmt ", fmt_body(1, 16), None), (b"data", pcm16, None))
        variants["a data size of 0xFFFFFFFF, cut to the file"] = riff(
            (b"fmt ", fmt_body(1, 16), None), (b"data", pcm16, 0xFFFFFFFF))
        variants["a last fmt chunk declaring more than the file holds"] = riff(
            (b"data", pcm16, None), (b"fmt ", fmt_body(1, 16), 100))
        unsized = bytearray(keym2.pcm16_wav(stego, 8000, 2))
        unsized[4:8] = unsized[40:44] = b"\xff\xff\xff\xff"
        variants["RIFF and data sizes left at 0xFFFFFFFF by a writer that cannot seek"] = bytes(unsized)
        # Exactly full: the app's writer accepts the boundary and both readers read it.
        exact = 8 * (len(se_bytes) + keym2.KAUD_HEADER_BYTES)
        variants["a carrier filled exactly to capacity"] = keym2.pcm16_wav(
            keym2.embed_audio(carrier_signal(exact), se_bytes), 8000, 1)
        try:
            bridge("audioembed", "--in", str(se_container), "--out", str(tmp / "full.wav"),
                   "--samples", str(exact), "--channels", "1", "--rate", "8000")
            check("the app's writer fills a carrier exactly to capacity, the same bytes",
                  (tmp / "full.wav").read_bytes() == variants["a carrier filled exactly to capacity"])
        except BridgeError as e:
            check("the app's writer fills a carrier exactly to capacity, the same bytes", False, str(e))
        # A non-finite sample reads as 0, so it can only carry a 0 bit. A finite
        # one whose product overflows (1e308 x 32768) clamps to 32767 and
        # carries a 1, as does 1.0, which lands one past the int16 range.
        odd_vals = (1e308, 1.0)
        even_vals = (float("nan"), float("inf"), float("-inf"))
        variants["64-bit float with infinities, NaN and overflowing values carrying the bits"] = wav_of(
            3, 64, b"".join(struct.pack("<d", odd_vals[j % 2] if s & 1 else even_vals[j % 3])
                            for j, s in enumerate(stego)))

        # The trap floor(x + 0.5) falls into: over a silent carrier every sample
        # is 0 or 1, and a 0 written as the largest double below a half must
        # still read as 0. JavaScript's Math.round gets this right.
        quiet = keym2.embed_audio([0] * 16000, se_bytes)
        variants["64-bit float, zeros as the largest double below a half"] = wav_of(
            3, 64, b"".join(struct.pack("<d", (0.49999999999999994 if s == 0 else s) / 32768)
                            for s in quiet))
        for i, (name, wav) in enumerate(variants.items()):
            got_py, got_js = py_extract(wav), js_extract(wav, f"variant-{i}")
            check(f"both readers give the container back from {name}",
                  got_py == se_bytes and got_js == se_bytes,
                  f"python {'ok' if got_py == se_bytes else 'differs'}, "
                  f"js {'ok' if got_js == se_bytes else 'differs'}")

        # The refusals, on both sides. A refusal the app makes and keym2.py does
        # not is a carrier that opens in one reader and not the other.
        def pcm16_head(n: int) -> bytes:
            return keym2.pcm16_wav(carrier_signal(100), 8000, 1)[:n]

        def header_wav(header: bytes) -> bytes:
            bits = [(b >> s) & 1 for b in header for s in range(7, -1, -1)]
            out = carrier_signal(8000)
            for j, bit in enumerate(bits):
                out[j] = (out[j] & ~1) | bit
            return keym2.pcm16_wav(out, 8000, 2)

        refusals = {
            "a WAV with nothing hidden in it": keym2.pcm16_wav(carrier_signal(8000), 8000, 2),
            "a KAUD version 2 header": header_wav(b"KAUD\x02\x01" + struct.pack(">I", 8)),
            "two bits per sample": header_wav(b"KAUD\x01\x02" + struct.pack(">I", 8)),
            "an empty payload": header_wav(b"KAUD\x01\x01" + struct.pack(">I", 0)),
            "a length past the last sample": header_wav(b"KAUD\x01\x01" + struct.pack(">I", 0xFFFFFFFF)),
            "ADPCM": wav_of(2, 4, bytes(400)),
            "an EXTENSIBLE chunk with a foreign GUID": wav_of(1, 16, pcm16, extensible=True,
                                                              guid_suffix=bytes(14)),
            "two fmt chunks, PCM then float (the later wins, and holds nothing)":
                riff((b"fmt ", fmt_body(1, 16), None), (b"fmt ", fmt_body(3, 32), None),
                     (b"data", pcm16, None)),
            "a format chunk of 15 bytes": riff((b"fmt ", fmt_body(1, 16)[:15], None), (b"data", pcm16, None)),
            "a malformed fmt chunk before a valid one": riff((b"fmt ", fmt_body(1, 16)[:15], None),
                                                             (b"fmt ", fmt_body(1, 16), None),
                                                             (b"data", pcm16, None)),
            "no data chunk": riff((b"fmt ", fmt_body(1, 16), None), (b"LIST", bytes(8), None)),
            "zero channels": riff((b"fmt ", fmt_body(1, 16, channels=0), None), (b"data", pcm16, None)),
            "79 samples": riff((b"fmt ", fmt_body(1, 16, channels=1), None), (b"data", pcm16[:158], None)),
            "a 43-byte file": pcm16_head(43),
            "8-bit mu-law": wav_of(7, 8, bytes(4000)),
            "8-bit A-law": wav_of(6, 8, bytes(4000)),
            "a carrier cut off inside its payload": keym2.pcm16_wav(stego, 8000, 2)[:44 + 2 * (80 + 8 * 20)],
            "an MP3 copy": b"ID3\x04\x00\x00\x00\x00\x00\x00\xff\xfb\x90\x00" + bytes(4000),
        }
        for i, (name, wav) in enumerate(refusals.items()):
            py_refused = False
            try:
                keym2.extract_audio(wav)
            except keym2.CarrierError:
                py_refused = True
            except Exception:  # noqa: BLE001
                pass
            check(f"both readers refuse {name}", py_refused and js_refuses(wav, f"refusal-{i}"))

        # The frozen carrier from the corpus: a WAV written on a particular day
        # still gives its container up to the reader an heir will have.
        audio_fixtures = [f for f in v2_fixtures + v3_fixtures + v4_fixtures if f.get("audio")]
        check("the corpus carries a frozen audio carrier", len(audio_fixtures) == 1)
        for f in audio_fixtures:
            frozen = (corpus / f["file"]).read_bytes()
            try:
                got = keym2.decrypt(keym2.unwrap_container(frozen, f["file"]), fx_pw)
                check(f"{f['name']}: the frozen carrier still opens", got.decode() == f["plaintext"])
            except Exception as e:  # noqa: BLE001
                check(f"{f['name']}: the frozen carrier still opens", False, str(e))
            frozen_py = py_extract(frozen)
            check(f"{f['name']}: and the app's reader agrees",
                  frozen_py is not None and js_extract(frozen, "frozen") == frozen_py)

        # ---------------------------------------------------------------
        # KEYM v3 (docs/FORMAT-V3-DESIGN.md)
        # ---------------------------------------------------------------
        #
        # Byte equality first, for the same reason §5.1 needed it in v2: the two
        # implementations decode each other's containers happily even when they
        # disagree about how to write one. A v3 container adds two things a
        # round-trip cannot pin — where container_id sits in the widened core
        # header, and what exactly the MAC covers — and both are invisible to
        # anything except comparing bytes.
        print("\nKEYM v3 byte equality (pinned salt, master key and container_id):")
        CONTAINER_ID = bytes.fromhex("0123456789abcdef0123456789abcdef")
        for kdf in ("pbkdf2", "argon2id"):
            for cipher in ("aes", "chacha", "chained"):
                label = f"v3: {kdf} + {cipher}"
                plaintext = b"v3 conformance payload \xf0\x9f\x97\x9d " * 40

                src = tmp / "pt3.bin"
                src.write_bytes(plaintext)
                js_out = tmp / "js3.keym2"
                # Caught, not allowed to propagate. A bridge that refuses to
                # write is a disagreement like any other, and letting it escape
                # aborts the run with no FAIL lines at all — which reads as
                # "nothing noticed" when in fact nothing got to look.
                try:
                    bridge("encrypt2", "--password", PASSWORD, "--in", str(src),
                           "--out", str(js_out), "--cipher", cipher, "--salt", SALT.hex(),
                           "--master-key", MASTER_KEY.hex(),
                           "--container-id", CONTAINER_ID.hex(), *kdf_flags(kdf))
                except BridgeError as e:
                    check(label, False, f"js refused to write: {e}")
                    continue


                py_bytes = keym2.encrypt(
                    plaintext, PASSWORD,
                    kdf_id=keym2.KDF_ARGON2ID if kdf == "argon2id" else keym2.KDF_PBKDF2,
                    cipher_id=CIPHER_IDS[cipher], iterations=PBKDF2_ITERS,
                    salt=SALT, master_key=MASTER_KEY, container_id=CONTAINER_ID,
                    version=keym2.VERSION_V3, enforce_write_policy=False, **ARGON2)
                js_bytes = js_out.read_bytes()

                if py_bytes == js_bytes:
                    check(label, True)
                else:
                    n = min(len(py_bytes), len(js_bytes))
                    at = next((i for i in range(n) if py_bytes[i] != js_bytes[i]), n)
                    if at < keym2.CORE_HEADER_LEN_V3:
                        where = "core header" if at < 8 else f"container_id+{at - 8}"
                    elif at < keym2.SLOT_TABLE_MAC_OFFSET_V3:
                        where = "slot_count"
                    elif at < keym2.SLOT_TABLE_OFFSET_V3:
                        where = f"slot_table_mac+{at - keym2.SLOT_TABLE_MAC_OFFSET_V3}"
                    elif at < keym2.SLOT_TABLE_OFFSET_V3 + keym2.slot_len(CIPHER_IDS[cipher]):
                        where = f"slot+{at - keym2.SLOT_TABLE_OFFSET_V3}"
                    else:
                        where = f"payload+{at - keym2.SLOT_TABLE_OFFSET_V3 - keym2.slot_len(CIPHER_IDS[cipher])}"
                    check(label, False,
                          f"first difference at byte {at} ({where}); "
                          f"py {len(py_bytes)}B, js {len(js_bytes)}B")

        # The §8 vector, pinned in both directions. The document publishes these
        # bytes as what a second implementation must reproduce, so the document
        # is what both are held to here rather than each other.
        print("\nKEYM v3 published test vector (docs/FORMAT-V3-DESIGN.md §8):")
        VEC_PW = "correct horse battery staple — test only"
        VEC_PT = b"Keymaker fixture - KEYM v3 / argon2id / aes-256-gcm"
        VEC_SALT = bytes.fromhex(
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
        VEC_MK = bytes.fromhex(
            "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
        VEC_CID = bytes.fromhex("0123456789abcdef0123456789abcdef")
        VEC_HEX = (
            "4b45594d030000000123456789abcdef0123456789abcdef015ff0c0fb11b440"
            "58abe6be48b590178d0752bc88f0f3954de69c98a68007c41800010000000000"
            "0000112233445566778899aabbccddeeff00112233445566778899aabbccddee"
            "ff00030001000004008e7b9e001250f449d30882f58e5d93c85bb8a8e6459ea5"
            "8ebba4ecc919f86d5c86811a5e72ed5e5b7f66708362672c51f8cb0a5cf3cd81"
            "3330ece0b1f8961f08f3750ad2414b298413cc7e6e30ae646ca833cfd9c4d76d"
            "55180fb835a8d743ab2900b4543989f311892569c7f62c755f03c23e")
        vec_src = tmp / "vec.bin"
        vec_src.write_bytes(VEC_PT)
        vec_js = tmp / "vec.keym2"
        try:
            bridge("encrypt2", "--password", VEC_PW, "--in", str(vec_src),
                   "--out", str(vec_js), "--cipher", "aes", "--salt", VEC_SALT.hex(),
                   "--master-key", VEC_MK.hex(), "--container-id", VEC_CID.hex(),
                   "--kdf", "argon2id", "--time", "3", "--mem", "65536", "--par", "4")
            check("the TypeScript reproduces the §8 vector",
                  vec_js.read_bytes().hex() == VEC_HEX)
        except BridgeError as e:
            check("the TypeScript reproduces the §8 vector", False, f"js refused: {e}")

        py_vec = keym2.encrypt(VEC_PT, VEC_PW, salt=VEC_SALT, master_key=VEC_MK,
                               container_id=VEC_CID, version=keym2.VERSION_V3)
        check("the reference reproduces the §8 vector", py_vec.hex() == VEC_HEX)

        # ---------------------------------------------------------------
        # KEYM v4 (docs/FORMAT-V4-DESIGN.md)
        # ---------------------------------------------------------------
        #
        # Byte equality is the whole test here. Two implementations that pad
        # to different buckets, or put the prefix in a different place, or
        # fill with something other than zeros, decode their own output
        # perfectly and disagree only about the bytes — the same shape as
        # §5.1's chunk-boundary defect, which is why the bytes are compared
        # first and the round-trips second.
        print("\nKEYM v4 byte equality (pinned salt, master key and container_id):")
        for kdf in ("pbkdf2", "argon2id"):
            for cipher in ("aes", "chacha", "chained"):
                label = f"v4: {kdf} + {cipher}"
                plaintext = b"v4 conformance payload \xf0\x9f\x97\x9d " * 40
                src = tmp / "pt4.bin"
                src.write_bytes(plaintext)
                js_out = tmp / "js4.keym2"
                try:
                    bridge("encrypt2", "--password", PASSWORD, "--in", str(src),
                           "--out", str(js_out), "--cipher", cipher, "--salt", SALT.hex(),
                           "--master-key", MASTER_KEY.hex(), "--version", "4",
                           "--container-id", CONTAINER_ID.hex(), *kdf_flags(kdf))
                except BridgeError as e:
                    check(label, False, f"js refused to write: {e}")
                    continue
                py_bytes = keym2.encrypt(
                    plaintext, PASSWORD,
                    kdf_id=keym2.KDF_ARGON2ID if kdf == "argon2id" else keym2.KDF_PBKDF2,
                    cipher_id=CIPHER_IDS[cipher], iterations=PBKDF2_ITERS,
                    salt=SALT, master_key=MASTER_KEY, container_id=CONTAINER_ID,
                    version=keym2.VERSION_V4, enforce_write_policy=False, **ARGON2)
                js_bytes = js_out.read_bytes()
                if py_bytes == js_bytes:
                    check(label, True)
                else:
                    n = min(len(py_bytes), len(js_bytes))
                    at = next((i for i in range(n) if py_bytes[i] != js_bytes[i]), n)
                    off = keym2.SLOT_TABLE_OFFSET_V3 + keym2.slot_len(CIPHER_IDS[cipher])
                    where = ("header or slot" if at < off else f"payload+{at - off}")
                    check(label, False,
                          f"first difference at byte {at} ({where}); "
                          f"py {len(py_bytes)}B, js {len(js_bytes)}B")

        # §4.2 and §4.3 at every boundary the stream can sit on. The bucket
        # arithmetic is where two writers would differ, and a plaintext just
        # past the floor, just under one chunk and just over it are the inputs
        # that tell padded_len's branches apart.
        print("\nKEYM v4 stream boundaries (both write the same bucket):")
        C = keym2.CHUNK_SIZE
        for n, why in ((0, "empty"), (1, "one byte"), (248, "the last plaintext at the floor"),
                       (249, "the first past the floor"), (300, "inside Padmé's first unit"),
                       (C - 8, "a stream of exactly one chunk"),
                       (C - 7, "the first stream needing two chunks"),
                       (C, "one chunk of plaintext")):
            plaintext = bytes((i * 31 + 7) & 0xFF for i in range(n))
            src = tmp / "pt4.bin"
            src.write_bytes(plaintext)
            js_out = tmp / "js4.keym2"
            bridge("encrypt2", "--password", PASSWORD, "--in", str(src),
                   "--out", str(js_out), "--cipher", "aes", "--salt", SALT.hex(),
                   "--master-key", MASTER_KEY.hex(), "--version", "4",
                   "--container-id", CONTAINER_ID.hex(), *kdf_flags("pbkdf2"))
            py_bytes = keym2.encrypt(
                plaintext, PASSWORD, kdf_id=keym2.KDF_PBKDF2, cipher_id=keym2.CIPHER_AES,
                iterations=PBKDF2_ITERS, salt=SALT, master_key=MASTER_KEY,
                container_id=CONTAINER_ID, version=keym2.VERSION_V4,
                enforce_write_policy=False)
            js_bytes = js_out.read_bytes()
            want = keym2.SLOT_TABLE_OFFSET_V3 + keym2.slot_len(keym2.CIPHER_AES)
            P = keym2.padded_len(keym2.PAD_PREFIX_LEN + n)
            want += P + keym2.TAG_LEN * max(1, -(-P // C))
            check(f"{why} ({n} B): identical, {want} bytes", py_bytes == js_bytes
                  and len(py_bytes) == want,
                  f"py={len(py_bytes)} js={len(js_bytes)} want={want}")

        # The §8 vector, pinned in both directions, as v3's is.
        print("\nKEYM v4 published test vector (docs/FORMAT-V4-DESIGN.md §8):")
        VEC4_PT = b"Keymaker fixture - KEYM v4 / argon2id / aes-256-gcm"
        VEC4_HEX = (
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
        vec4_src = tmp / "vec4.bin"
        vec4_src.write_bytes(VEC4_PT)
        vec4_js = tmp / "vec4.keym2"
        try:
            bridge("encrypt2", "--password", VEC_PW, "--in", str(vec4_src),
                   "--out", str(vec4_js), "--cipher", "aes", "--salt", VEC_SALT.hex(),
                   "--master-key", VEC_MK.hex(), "--container-id", VEC_CID.hex(),
                   "--version", "4",
                   "--kdf", "argon2id", "--time", "3", "--mem", "65536", "--par", "4")
            check("the TypeScript reproduces the v4 §8 vector",
                  vec4_js.read_bytes().hex() == VEC4_HEX)
        except BridgeError as e:
            check("the TypeScript reproduces the v4 §8 vector", False, f"js refused: {e}")
        py_vec4 = keym2.encrypt(VEC4_PT, VEC_PW, salt=VEC_SALT, master_key=VEC_MK,
                                container_id=VEC_CID, version=keym2.VERSION_V4)
        check("the reference reproduces the v4 §8 vector", py_vec4.hex() == VEC4_HEX)

        # Round trips across the boundary, both ways, every cipher. The
        # plaintext is random so a reader that returned a padding byte, or
        # one byte short, cannot pass by coincidence.
        print("\nKEYM v4 round-trips (py -> js and js -> py):")
        for cipher in ("aes", "chacha", "chained"):
            for n in (0, 200, 249, C - 7):
                msg = os.urandom(n)
                label = f"v4 {cipher}, {n} B"
                py_c = keym2.encrypt(msg, PASSWORD, kdf_id=keym2.KDF_PBKDF2,
                                     cipher_id=CIPHER_IDS[cipher], iterations=PBKDF2_ITERS,
                                     version=keym2.VERSION_V4, enforce_write_policy=False)
                py_path = tmp / "py4.keym2"
                py_path.write_bytes(py_c)
                js_pt = tmp / "js4.pt"
                try:
                    bridge("decrypt2", "--password", PASSWORD, "--in", str(py_path),
                           "--out", str(js_pt))
                    check(f"py -> js: {label}", js_pt.read_bytes() == msg,
                          f"js returned {js_pt.stat().st_size} B for {n}")
                except BridgeError as e:
                    check(f"py -> js: {label}", False, str(e))
                src = tmp / "pt4.bin"
                src.write_bytes(msg)
                js_c = tmp / "js4w.keym2"
                bridge("encryptapp", "--password", PASSWORD, "--in", str(src),
                       "--out", str(js_c), "--cipher", cipher, "--version", "4",
                       *kdf_flags("pbkdf2"))
                try:
                    check(f"js -> py: {label}", keym2.decrypt(js_c.read_bytes(), PASSWORD) == msg)
                except keym2.KeymError as e:
                    check(f"js -> py: {label}", False, str(e))

        # §4.4 across the boundary: streams the reference's own sealer builds
        # and no conforming writer emits. The reference's selftest shows it
        # refuses each of these; here the TypeScript must refuse the same
        # files, or the two readers disagree about which containers exist.
        print("\nKEYM v4 §4.4: the TypeScript refuses what the reference refuses:")
        mk4 = bytes(range(32))
        base4 = keym2.encrypt(b"a small secret", PASSWORD, kdf_id=keym2.KDF_PBKDF2,
                              iterations=PBKDF2_ITERS, master_key=mk4,
                              version=keym2.VERSION_V4, enforce_write_policy=False)
        core4, _r4, pay4 = keym2.parse_container(base4)
        head4 = base4[:len(base4) - len(pay4)]
        good4 = keym2.pad_stream(b"a small secret")

        def js_opens(container: bytes) -> bool:
            path = tmp / "bad4.keym2"
            path.write_bytes(container)
            try:
                bridge("decrypt2", "--password", PASSWORD, "--in", str(path),
                       "--out", str(tmp / "bad4.pt"))
                return True
            except BridgeError:
                return False

        def py_opens(container: bytes) -> bool:
            try:
                keym2.decrypt(container, PASSWORD)
                return True
            except keym2.KeymError:
                return False

        for why, stream in (
                ("the writer's own stream (the control)", good4),
                ("step 1: shorter than the prefix", b"\x00" * 4),
                ("step 3: a prefix past the stream", (1 << 40).to_bytes(8, "big") + good4[8:]),
                ("step 4: another rule's bucket, zeros and all", good4 + b"\x00"),
                ("step 4: one byte short of its bucket", good4[:-1]),
                ("step 5: a non-zero padding byte", good4[:-1] + b"\x01")):
            container = head4 + keym2._seal_stream(core4, mk4, stream)
            expected = why.startswith("the writer")
            py_ok, js_ok = py_opens(container), js_opens(container)
            check(f"{why}: both {'open' if expected else 'refuse'}",
                  py_ok == js_ok == expected,
                  f"python {'opened' if py_ok else 'refused'}, js {'opened' if js_ok else 'refused'}")
        check("a v4 container relabelled v3 is refused by both",
              not py_opens(base4[:4] + b"\x03" + base4[5:])
              and not js_opens(base4[:4] + b"\x03" + base4[5:]))

        # ---------------------------------------------------------------
        # v3 §5.2 — the report each implementation makes about the table
        # ---------------------------------------------------------------
        #
        # The attack the format revision exists for, driven across the boundary:
        # the reference writes and strips, the TypeScript reads and must reach
        # the same verdict. A disagreement here is worse than a byte mismatch —
        # it would mean one implementation tells an heir their recovery options
        # are intact when the other can see they are not.
        print("\nKEYM v3 slot-table verdicts (reference writes, TypeScript reads):")
        v3_pw, v3_heir = PASSWORD, PASSWORD2
        fast3 = dict(iterations=PBKDF2_ITERS, kdf_id=keym2.KDF_PBKDF2,
                     enforce_write_policy=False)
        v3_one = keym2.encrypt(b"an heir needs this", v3_pw,
                               version=keym2.VERSION_V3, **fast3)
        v3_two = keym2.add_slot(v3_one, v3_pw, v3_heir,
                                kdf_id=keym2.KDF_PBKDF2, iterations=PBKDF2_ITERS,
                                enforce_write_policy=False)
        v3_core, v3_recs, v3_pay = keym2.parse_container(v3_two)
        _head = bytearray(v3_two[:keym2.slot_table_offset(v3_core.version)])
        _head[keym2.slot_count_offset(v3_core.version)] = 1
        v3_stripped = bytes(_head) + v3_recs[0] + v3_pay
        v3_revoked = keym2.remove_slot(v3_two, 1, unlock_password=v3_pw)
        v2_plain = keym2.encrypt(b"an heir needs this", v3_pw,
                                 version=keym2.VERSION_V2, **fast3)

        for name, blob, want in (
            ("a fresh v3 container", v3_one, "authentic"),
            ("a v3 container with an enrolled second slot", v3_two, "authentic"),
            ("a v3 container whose slot was revoked with a secret", v3_revoked, "authentic"),

            ("a v3 container with a slot stripped", v3_stripped, "not-authentic"),
            ("a v2 container, which has no MAC to check", v2_plain, "absent"),
        ):
            blob_path = tmp / "verdict.keym2"
            blob_path.write_bytes(blob)
            out_path = tmp / "verdict.out"
            try:
                said = bridge_stdout("decrypt2", "--password", v3_pw,
                                     "--in", str(blob_path), "--out", str(out_path))
            except BridgeError as e:
                check(f"{name}: TypeScript reports {want}", False, str(e))
                continue
            check(f"{name}: TypeScript reports {want}",
                  said.strip() == f"slot-table: {want}", said.strip())
            # §5.2 is two requirements, and the second is the one an
            # implementation is most likely to get wrong by being cautious.
            check(f"{name}: the plaintext comes back regardless",
                  out_path.read_bytes() == b"an heir needs this")
            check_call(f"{name}: the reference agrees with the TypeScript",
                       lambda b=blob: {True: "authentic", False: "not-authentic",
                                       None: "absent"}[
                           keym2.decrypt_report(b, v3_pw).slot_table_authentic],
                       want)


        # ---------------------------------------------------------------
        # v3 §5.3 — enrolment re-seals the table, on both sides
        # ---------------------------------------------------------------
        #
        # The TypeScript's enrolment path recomputes slot_table_mac, and until
        # here nothing exercised it: every v3 container above was written and
        # mutated by the reference. Byte equality on the enrolled container
        # covers the MAC and the new slot together, and the verdict check
        # afterwards is what would catch a MAC that is merely *self*-consistent.
        print("\nKEYM v3 enrolment (both implementations add a slot to the same container):")
        SH3_SALT = bytes(range(64, 96))
        SH3_SECRET = bytes(range(96, 128))
        SH3_COEFFS = bytes(range(128, 160))
        K3, N3 = 2, 3

        v3_base = keym2.encrypt(b"v3 enrolment base", PASSWORD,
                                salt=SALT, master_key=MASTER_KEY,
                                container_id=CONTAINER_ID, version=keym2.VERSION_V3,
                                **fast3)
        v3_base_path = tmp / "v3-base.keym2"
        v3_base_path.write_bytes(v3_base)

        py_v3_enrolled, py_v3_shares = keym2.add_shamir_slot(
            v3_base, PASSWORD, K3, N3,
            salt=SH3_SALT, share_secret=SH3_SECRET, coefficients=SH3_COEFFS)

        js_v3_path = tmp / "v3-enrolled-js.keym2"
        js_v3_shares_path = tmp / "v3-enrolled-js.txt"
        try:
            bridge("addshares", "--password", PASSWORD, "--in", str(v3_base_path),
                   "--out", str(js_v3_path), "--shares-out", str(js_v3_shares_path),
                   "--threshold", str(K3), "--shares", str(N3),
                   "--salt", SH3_SALT.hex(), "--share-secret", SH3_SECRET.hex(),
                   "--share-coefficients", SH3_COEFFS.hex())
        except BridgeError as e:
            check("the enrolled v3 container is byte-identical", False,
                  f"js refused to enrol: {e}")
            js_v3_enrolled = None
        else:
            js_v3_enrolled = js_v3_path.read_bytes()


        if js_v3_enrolled is not None:
            check("the enrolled v3 container is byte-identical",
                  py_v3_enrolled == js_v3_enrolled,
                  f"py={len(py_v3_enrolled)}B js={len(js_v3_enrolled)}B")
            check("enrolling on v3 kept container_id unchanged",
                  js_v3_enrolled[8:24] == CONTAINER_ID)
            check("enrolling on v3 did not re-encrypt the payload",
                  js_v3_enrolled[keym2.SLOT_TABLE_OFFSET_V3 + 2 * keym2.slot_len(keym2.CIPHER_AES):]
                  == v3_base[keym2.SLOT_TABLE_OFFSET_V3 + keym2.slot_len(keym2.CIPHER_AES):])
            # A MAC the TypeScript merely agrees with itself about would pass byte
            # equality only if the reference computed the same bytes — which is the
            # point — but this asserts the reference will also *accept* it.
            check_call("the reference accepts the TypeScript's recomputed MAC",
                       lambda: keym2.decrypt_report(
                           js_v3_enrolled, PASSWORD).slot_table_authentic,
                       True)

            js_v3_shares = [ln for ln in js_v3_shares_path.read_text().split("\n") if ln.strip()]
            check("the v3 share set is byte-identical", py_v3_shares == js_v3_shares)
            check_call("the enrolled v3 container opens with the shares",
                       lambda: keym2.decrypt(js_v3_enrolled, shares=js_v3_shares[:K3]),
                       b"v3 enrolment base")

        # ------------------------------------------------------------------
        # §7 "Characters a reader ignores", §6's full set-id comparison, and
        # §4.4's confirmation of a master key against the payload.
        #
        # The readers are compared on verdict *and* on what they read, because
        # two readers that both accept a string can still decode it
        # differently. Every case below is one the two implementations used to
        # judge differently, or a control that neither may accept.
        # ------------------------------------------------------------------
        print("\n§7 text readers, §6 set id, §4.4 master-key confirmation:")
        base_t = keym2.encrypt(b"text readers", PASSWORD, kdf_id=keym2.KDF_PBKDF2,
                               cipher_id=keym2.CIPHER_AES, iterations=600_000)
        arm = keym2.armor(base_t)
        enrolled_t, shares_t = keym2.add_shamir_slot(base_t, PASSWORD, 2, 3)
        sh = shares_t[0]
        one_at = sh.find("1", len(keym2.SHARE2_PREFIX))
        parts_t = keym2.encode_parts_v2(base_t, 64)
        spare = keym2._B64URL_ALPHABET[keym2._B64URL_ALPHABET.index(parts_t[0][-1]) ^ 1]
        cases = [
            ("armor", arm), ("armor", "\ufeff" + arm), ("armor", "\u0085" + arm + "\u00a0"),
            ("armor", "\u3000" + arm + "\u2028"), ("armor", arm[:12] + "\u00a0" + arm[12:]),
            ("armor", arm[:12] + "\ufeff" + arm[12:]), ("armor", arm + "\x1c"),
            ("armor", arm + "\x1f"), ("armor", "\u200b" + arm), ("armor", arm[:12] + "\u200b" + arm[12:]),
            ("share", sh), ("share", "\ufeff" + sh), ("share", sh.lower()),
            ("share", sh.replace("-", "\u00a0", 1)), ("share", "\u2003" + sh + "\u0085"),
            ("share", sh + "\x1c"),
            ("share", sh[:one_at] + "\u0131" + sh[one_at + 1:] if one_at >= 0 else sh + "!"),
            ("share", "KM\u017fHARE2:" + sh[len(keym2.SHARE2_PREFIX):]),
            ("parts", "\n".join(parts_t)), ("parts", "\ufeff" + "\n".join(parts_t) + "\u00a0"),
            ("parts", "\n".join(parts_t) + "\u0085"),
            ("parts", "\n".join([parts_t[0][:12] + "\u0085" + parts_t[0][12:]] + parts_t[1:])),
            ("parts", "\n".join([parts_t[0][:-1] + spare] + parts_t[1:])),
            ("parts", "\n".join([parts_t[0].replace("KMPART2:1/", "KMPART2:\u0661/", 1)] + parts_t[1:])),
            ("isshare", "\ufeff" + sh), ("isshare", "KM\u017fHARE2:" + sh[len(keym2.SHARE2_PREFIX):]),
        ]

        def py_verdict(kind: str, text: str) -> dict:
            try:
                if kind == "armor":
                    return {"ok": True, "hex": keym2.dearmor(text).hex()}
                if kind == "share":
                    x = keym2.decode_share_any(text)
                    return {"ok": True,
                            "hex": f"{x.set_id.hex()}:{x.threshold}:{x.index}:{x.value.hex()}"}
                if kind == "parts":
                    return {"ok": True,
                            "hex": keym2.decode_parts_any(keym2.text_lines(text)).hex()}
                if kind == "isshare":
                    return {"ok": keym2.is_share_text(text)}
            except (keym2.KeymError, ValueError, UnicodeError):
                return {"ok": False}
            raise AssertionError(kind)

        cases_path, verdicts_path = tmp / "text-cases.json", tmp / "text-verdicts.json"
        cases_path.write_text(json.dumps([{"kind": k, "text": t} for k, t in cases]))
        try:
            bridge("textverdicts", "--in", str(cases_path), "--out", str(verdicts_path))
            js_verdicts = json.loads(verdicts_path.read_text())
        except BridgeError as e:
            js_verdicts = [{"bridge": str(e)}] * len(cases)
        for (kind, text), js in zip(cases, js_verdicts):
            py = py_verdict(kind, text)
            label = ascii(text[:3] + "…" + text[-3:])
            check(f"{kind} {label}: both {'accept' if py['ok'] else 'reject'}, and read the same",
                  py == js, f"py={py} js={js}")

        # §4.6 "The set code": from a salt and from a strip's text, compared as
        # the strings each implementation emits. The TypeScript's strips are
        # included, so the code both print is the code its strips start with.
        js_strips = js_v3_shares if js_v3_enrolled is not None else []
        # Strips whose set codes are all 0s and all 1s, then copied with the
        # look-alikes §4.6 folds. A random set code rarely contains either, so
        # without these the folding was never exercised: a negative control
        # that removed O-to-0 passed.
        zeros = keym2.encode_share_v2(keym2.Share(set_id=bytes(16), threshold=2, index=1,
                                                  value=bytes(32)))
        ones = keym2.encode_share_v2(keym2.Share(
            set_id=bytes([0x08, 0x42, 0x10, 0x84, 0x21]) + bytes(11), threshold=2, index=1,
            value=bytes(32)))
        folded = [zeros.replace("0000-0000", "oOo0-O0oo", 1),
                  ones.replace("1111-1111", "lIi1-L1il", 1)]
        code_cases: list[dict] = [{"salt": bytes(range(32)).hex()}]
        code_cases += [{"salt": os.urandom(32).hex()} for _ in range(16)]
        code_cases += [{"text": t} for t in (
            *shares_t, *js_strips, zeros, ones, *folded, sh.lower(), sh.replace("-", " "), "\ufeff" + sh,
            sh.replace("0", "o"), "\u00a0" + sh.replace("-", "\u00a0"),
            keym2.SHARE2_PREFIX + sh[len(keym2.SHARE2_PREFIX):][:6],
            keym2.encode_share(keym2.Share(set_id=bytes(4), threshold=2, index=1, value=bytes(32))),
            "KM\u017fHARE2:" + sh[len(keym2.SHARE2_PREFIX):], sh[:12] + "\u0131" + sh[13:],
            "not a share at all",
        )]
        py_codes = [keym2.share_set_code(bytes.fromhex(c["salt"])) if "salt" in c
                    else keym2.share_text_set_code(c["text"]) for c in code_cases]
        codes_in, codes_out = tmp / "setcode-cases.json", tmp / "setcodes.json"
        codes_in.write_text(json.dumps(code_cases))
        try:
            bridge("setcodes", "--in", str(codes_in), "--out", str(codes_out))
            js_codes = json.loads(codes_out.read_text())
        except BridgeError as e:
            js_codes = [f"bridge: {e}"] * len(code_cases)
        check("§4.6 set code: the vector, from both", py_codes[0] == js_codes[0] == "47S0-JZGX",
              f"py={py_codes[0]} js={js_codes[0]}")
        mismatched = [(c, p, j) for c, p, j in zip(code_cases, py_codes, js_codes) if p != j]
        check(f"§4.6 set code: {len(code_cases)} salts and strip texts, the same string from both",
              not mismatched, f"first disagreement {mismatched[:1]}")
        check("§4.6 set code: every strip either implementation issued starts with its set code",
              all(t.startswith(keym2.SHARE2_PREFIX + keym2.share_text_set_code(t) + "-")
                  for t in (*shares_t, *js_strips)) and len(js_strips) > 0)

        # §4.8: a container whose only slot takes the password and the shares.
        # Every random input pinned, so the two writers are compared on the
        # bytes they emit and the share strings they print, then each opens
        # the other's, and neither opens it with only one half.
        print("\n§4.8 password-and-shares slot:")
        for both_ver, both_cid in ((2, None), (3, os.urandom(16))):
            for both_cipher, both_cid_name in ((keym2.CIPHER_AES, "aes"), (keym2.CIPHER_CHACHA, "chacha"),
                                               (keym2.CIPHER_CHAINED, "chained")):
                for both_kdf in ("pbkdf2", "argon2id"):
                    tag = f"v{both_ver} {both_cid_name} {both_kdf}"
                    pins = dict(salt=os.urandom(32), master_key=os.urandom(32),
                                share_secret=os.urandom(32), coefficients=os.urandom(32 * 2))
                    pt = f"both halves, {tag}".encode()
                    kdf_kw = (dict(kdf_id=keym2.KDF_PBKDF2, iterations=600_000) if both_kdf == "pbkdf2"
                              else dict(kdf_id=keym2.KDF_ARGON2ID, time_cost=1, memory_kib=8192, parallelism=1))
                    py_c, py_s = keym2.encrypt_both(
                        pt, PASSWORD, 3, 5, cipher_id=both_cipher, version=both_ver,
                        container_id=both_cid, enforce_write_policy=False, **kdf_kw, **pins)
                    src, js_out, js_sh = tmp / "both-pt.bin", tmp / "both-js.keym", tmp / "both-js.txt"
                    src.write_bytes(pt)
                    args = ["encryptboth", "--password", PASSWORD, "--in", str(src), "--out", str(js_out),
                            "--shares-out", str(js_sh), "--threshold", "3", "--shares", "5",
                            "--cipher", both_cid_name, "--salt", pins["salt"].hex(),
                            "--master-key", pins["master_key"].hex(),
                            "--share-secret", pins["share_secret"].hex(),
                            "--share-coefficients", pins["coefficients"].hex()]
                    args += (["--kdf", "pbkdf2", "--iterations", "600000"] if both_kdf == "pbkdf2"
                             else ["--kdf", "argon2id", "--time", "1", "--mem", "8192", "--par", "1"])
                    if both_cid is not None:
                        args += ["--container-id", both_cid.hex()]
                    try:
                        bridge(*args)
                        js_c = js_out.read_bytes()
                        js_s = [ln for ln in js_sh.read_text().splitlines() if ln.strip()]
                    except BridgeError as e:
                        js_c, js_s = b"", [f"bridge: {e}"]
                    check(f"{tag}: the container is byte-identical", py_c == js_c,
                          f"py={len(py_c)}B js={len(js_c)}B")
                    check(f"{tag}: the five strips are the same strings", py_s == js_s)
                    check_call(f"{tag}: the reference opens it with the password and three strips",
                               lambda: keym2.decrypt(js_c, PASSWORD, shares=[js_s[0], js_s[2], js_s[4]]), pt)
                    share_file = tmp / "both-three.txt"
                    share_file.write_text("\n".join(py_s[1:4]) + "\n")
                    try:
                        bridge("decrypt2", "--in", str(js_out), "--out", str(tmp / "both.out"),
                               "--password", PASSWORD, "--share-file", str(share_file))
                        js_opened = (tmp / "both.out").read_bytes()
                    except BridgeError as e:
                        js_opened = str(e).encode()
                    check(f"{tag}: the TypeScript opens it with the password and three strips",
                          js_opened == pt, js_opened[:80])
                    for half_args, half in ((["--password", PASSWORD], "the password alone"),
                                            (["--share-file", str(share_file)], "the strips alone")):
                        try:
                            bridge("decrypt2", "--in", str(js_out), "--out", str(tmp / "half.out"), *half_args)
                            half_opened = True
                        except BridgeError:
                            half_opened = False
                        check(f"{tag}: the TypeScript refuses {half}", not half_opened)

        # §6: a share set whose id matches the container's only in its first
        # four bytes. The values are this set's own, so a reader comparing four
        # bytes reconstructs the right secret and opens the container.
        near_path = tmp / "near-shares.txt"
        near = []
        for text in shares_t[:2]:
            x = keym2.decode_share_v2(text)
            flipped = x.set_id[:4] + bytes(b ^ 0xFF for b in x.set_id[4:])
            near.append(keym2.encode_share_v2(keym2.Share(set_id=flipped, threshold=x.threshold,
                                                          index=x.index, value=x.value)))
        near_path.write_text("\n".join(near) + "\n")
        enrolled_t_path = tmp / "enrolled-t.keym"
        enrolled_t_path.write_bytes(enrolled_t)
        try:
            bridge("decrypt2", "--in", str(enrolled_t_path), "--out", str(tmp / "near.out"),
                   "--share-file", str(near_path))
            js_near_opened = True
        except BridgeError:
            js_near_opened = False
        check("the TypeScript refuses a v2 set whose id matches only its first four bytes",
              not js_near_opened)
        try:
            keym2.decrypt(enrolled_t, shares=near)
            py_near_opened = True
        except keym2.KeymError:
            py_near_opened = False
        check("the reference refuses it too", not py_near_opened)

        # §4.4: enrolment behind a spliced slot. Two v2 containers under one
        # password, B's slot spliced in ahead of A's. The TypeScript enrols a
        # share set on it; the reference must then open A with those shares.
        a_v2 = keym2.encrypt(b"A" * 64, PASSWORD, kdf_id=keym2.KDF_PBKDF2,
                             cipher_id=keym2.CIPHER_AES, iterations=600_000, version=2)
        b_v2 = keym2.encrypt(b"B" * 64, PASSWORD, kdf_id=keym2.KDF_PBKDF2,
                             cipher_id=keym2.CIPHER_AES, iterations=600_000, version=2)
        core_a, slots_a, payload_a = keym2.parse_container(a_v2)
        _core_b, slots_b, _payload_b = keym2.parse_container(b_v2)
        spliced = keym2.assemble(core_a, [slots_b[0], slots_a[0]], payload_a)
        spliced_path = tmp / "spliced.keym"
        spliced_path.write_bytes(spliced)
        js_sp_path, js_sp_shares = tmp / "spliced-enrolled.keym", tmp / "spliced-shares.txt"
        try:
            bridge("addshares", "--password", PASSWORD, "--in", str(spliced_path),
                   "--out", str(js_sp_path), "--shares-out", str(js_sp_shares),
                   "--threshold", "2", "--shares", "3",
                   "--salt", os.urandom(32).hex(), "--share-secret", os.urandom(32).hex(),
                   "--share-coefficients", os.urandom(32).hex())
            sp_enrolled = js_sp_path.read_bytes()
            sp_shares = [ln for ln in js_sp_shares.read_text().split("\n") if ln.strip()]
        except BridgeError as e:
            sp_enrolled, sp_shares = b"", []
            check("the TypeScript enrols on a container with a spliced slot", False, str(e))
        check_call("shares the TypeScript enrolled behind a spliced slot open the right container",
                   lambda: keym2.decrypt(sp_enrolled, shares=sp_shares[:2]) if sp_shares else None,
                   b"A" * 64)
        check_call("the reference opens the spliced container with its own slot",
                   lambda: keym2.decrypt(spliced, PASSWORD), b"A" * 64)

        # Roadmap 9.3. The app now writes a new backup's ways in with one
        # operation, deriving the password once. It claims the exact bytes of
        # writing the passphrase slot and enrolling the rest one at a time,
        # which is what the reference does here, so the two are compared byte
        # for byte, share strings included, for every cipher, both table
        # versions, with and without a key file.
        print("\nOne-operation creation of every initial slot (roadmap 9.3):")
        for tx_ver in (2, 3, 4):
            for tx_cipher, tx_name in ((keym2.CIPHER_AES, "aes"), (keym2.CIPHER_CHACHA, "chacha"),
                                       (keym2.CIPHER_CHAINED, "chained")):
                for combo in ("shares", "passkey", "shares+passkey"):
                    for tx_kf in (None, KEYFILE):
                        tag = f"v{tx_ver} {tx_name} {combo}{' +keyfile' if tx_kf else ''}"
                        pins = dict(salt=os.urandom(32), master_key=os.urandom(32))
                        cid = None if tx_ver == 2 else os.urandom(16)
                        sh = dict(salt=os.urandom(32), share_secret=os.urandom(32),
                                  coefficients=os.urandom(64))
                        prf, pk_salt = os.urandom(32), os.urandom(32)
                        pt = f"one write, {tag}".encode()
                        py_c = keym2.encrypt(pt, PASSWORD, kdf_id=keym2.KDF_PBKDF2, cipher_id=tx_cipher,
                                             keyfile_bytes=tx_kf, iterations=600_000, version=tx_ver,
                                             container_id=cid, **pins)
                        py_s: list[str] = []
                        if "shares" in combo:
                            py_c, py_s = keym2.add_shamir_slot(py_c, PASSWORD, 3, 5,
                                                               unlock_keyfile=tx_kf, **sh)
                        if "passkey" in combo:
                            py_c = keym2.add_passkey_slot(py_c, PASSWORD, prf,
                                                          unlock_keyfile=tx_kf, salt=pk_salt)
                        src, js_out, js_sh = tmp / "tx-pt.bin", tmp / "tx-js.keym", tmp / "tx-js.txt"
                        src.write_bytes(pt)
                        if js_sh.exists():
                            js_sh.unlink()
                        args = ["encryptslots", "--password", PASSWORD, "--in", str(src), "--out", str(js_out),
                                "--cipher", tx_name, "--kdf", "pbkdf2", "--iterations", "600000",
                                "--salt", pins["salt"].hex(), "--master-key", pins["master_key"].hex()]
                        if cid is not None:
                            args += ["--container-id", cid.hex()]
                            if tx_ver == 4:
                                args += ["--version", "4"]
                        if tx_kf is not None:
                            args += ["--keyfile", tx_kf.hex()]
                        if "shares" in combo:
                            args += ["--threshold", "3", "--shares", "5", "--shares-out", str(js_sh),
                                     "--share-salt", sh["salt"].hex(), "--share-secret", sh["share_secret"].hex(),
                                     "--share-coefficients", sh["coefficients"].hex()]
                        if "passkey" in combo:
                            args += ["--prf-output", prf.hex(), "--passkey-salt", pk_salt.hex()]
                        try:
                            bridge(*args)
                            js_c = js_out.read_bytes()
                            js_s = ([ln for ln in js_sh.read_text().splitlines() if ln.strip()]
                                    if js_sh.exists() else [])
                        except BridgeError as e:
                            js_c, js_s = b"", [f"bridge: {e}"]
                        check(f"{tag}: the container is byte-identical to the reference's three steps",
                              py_c == js_c, f"py={len(py_c)}B js={len(js_c)}B")
                        if "shares" in combo:
                            check(f"{tag}: the five strips are the same strings", py_s == js_s)

        # ---------------------------------------------------------------
        # The streaming entry points: encrypt2stream and decrypt2stream
        # ---------------------------------------------------------------
        #
        # The TypeScript's in-memory writers and decryptKeym2 are now its
        # streaming core over a memory source and a collecting sink, so every
        # section above already holds that core to the reference's bytes.
        # This holds the streaming *entry points* to them: the bytes a caller
        # that reads its plaintext from a Blob and appends each sink write to a
        # file actually ends up with, compared with what the reference writes,
        # at every chunk boundary and every v4 bucket boundary. Then the other
        # direction, and §5.5 as a streaming caller must apply it: output goes
        # to a temporary file that becomes --out only once drain resolves, so
        # a truncated or tampered container must leave no --out at all.
        #
        # Every bridge call is guarded: a divergence that makes the bridge
        # refuse has to print the one line naming the case, not a traceback.
        print("\nStreaming core: emitted bytes and commit-on-resolve (encrypt2stream, decrypt2stream):")
        C = keym2.CHUNK_SIZE
        st_src, st_js, st_out = tmp / "st-pt.bin", tmp / "st-js.keym2", tmp / "st-out.bin"

        def st_py_write(plaintext: bytes, cipher: str, version: int) -> bytes | None:
            try:
                return keym2.encrypt(
                    plaintext, PASSWORD, kdf_id=keym2.KDF_PBKDF2, cipher_id=CIPHER_IDS[cipher],
                    iterations=PBKDF2_ITERS, salt=SALT, master_key=MASTER_KEY,
                    container_id=None if version == 2 else CONTAINER_ID, version=version,
                    enforce_write_policy=False)
            except keym2.KeymError:
                return None

        def st_js_write(plaintext: bytes, cipher: str, version: int) -> tuple[bytes | None, str]:
            st_src.write_bytes(plaintext)
            if st_js.exists():
                st_js.unlink()
            args = ["encrypt2stream", "--password", PASSWORD, "--in", str(st_src), "--out", str(st_js),
                    "--cipher", cipher, "--salt", SALT.hex(), "--master-key", MASTER_KEY.hex(),
                    *kdf_flags("pbkdf2")]
            if version >= 3:
                args += ["--container-id", CONTAINER_ID.hex()]
            if version == 4:
                args += ["--version", "4"]
            try:
                bridge(*args)
                return st_js.read_bytes(), ""
            except BridgeError as e:
                return None, f"js refused to write: {e}"

        def st_js_read(container: bytes, password: str = PASSWORD) -> tuple[bytes | None, str]:
            """decrypt2stream: the plaintext if --out was committed, else None and why."""
            blob = tmp / "st-in.keym2"
            blob.write_bytes(container)
            for leftover in (st_out, st_out.with_name(st_out.name + ".tmp")):
                if leftover.exists():
                    leftover.unlink()
            try:
                bridge("decrypt2stream", "--password", password, "--in", str(blob), "--out", str(st_out))
            except BridgeError as e:
                return None, str(e)
            return (st_out.read_bytes() if st_out.exists() else None), "drain resolved but no --out"

        def st_compare(label: str, py_bytes: bytes | None, js_bytes: bytes | None, why: str, header: int) -> None:
            if py_bytes is None:
                check(label, False, "the reference refused to write")
            elif js_bytes is None:
                check(label, False, why)
            elif py_bytes == js_bytes:
                check(label, True)
            else:
                n = min(len(py_bytes), len(js_bytes))
                at = next((i for i in range(n) if py_bytes[i] != js_bytes[i]), n)
                where = "header or slot" if at < header else f"payload+{at - header}"
                check(label, False, f"first difference at byte {at} ({where}); "
                                    f"py {len(py_bytes)}B, js {len(js_bytes)}B")

        def st_header(cipher: str, version: int) -> int:
            table = keym2.SLOT_TABLE_OFFSET if version == 2 else keym2.SLOT_TABLE_OFFSET_V3
            return table + keym2.slot_len(CIPHER_IDS[cipher])

        st_written: dict[tuple[int, str, int], bytes] = {}
        st_cases = [(3, cipher, n, why) for cipher in ("aes", "chacha", "chained") for n, why in (
            (0, "empty"), (1, "one byte"), (C - 1, "one below the chunk size"),
            (C, "exactly the chunk size"), (C + 1, "one above the chunk size"), (2 * C, "exactly two chunks"))]
        st_cases += [(2, "aes", n, why) for n, why in (
            (C - 1, "one below the chunk size"), (C, "exactly the chunk size"), (C + 1, "one above the chunk size"))]
        st_cases += [(4, "aes", n, why) for n, why in (
            (0, "empty"), (1, "one byte"), (248, "the last plaintext at the floor"),
            (249, "the first past the floor"), (300, "inside Padmé's first unit"),
            (C - 8, "a stream of exactly one chunk"), (C - 7, "the first stream needing two chunks"),
            (C, "one chunk of plaintext"))]
        st_cases += [(4, "chained", n, why) for n, why in (
            (C - 8, "a stream of exactly one chunk"), (C - 7, "the first stream needing two chunks"))]
        for version, cipher, n, why in st_cases:
            plaintext = bytes((i * 31 + 7) & 0xFF for i in range(n))
            py_bytes = st_py_write(plaintext, cipher, version)
            js_bytes, err = st_js_write(plaintext, cipher, version)
            st_compare(f"v{version} {cipher} {why} ({n} B): encrypt2stream emits the reference's bytes",
                       py_bytes, js_bytes, err, st_header(cipher, version))
            if py_bytes is not None:
                st_written[(version, cipher, n)] = py_bytes

        # Python writes, the streaming reader reads: every cipher at the chunk
        # edges, and every v4 bucket boundary, where a reader that handed on a
        # padding byte or stopped one short would be caught.
        for (version, cipher, n), py_bytes in st_written.items():
            if not (version == 4 or n in (0, C, 2 * C)):
                continue
            want = bytes((i * 31 + 7) & 0xFF for i in range(n))
            got, why = st_js_read(py_bytes)
            check(f"v{version} {cipher} {n} B: decrypt2stream commits the plaintext of the reference's container",
                  got == want, why if got is None else f"got {len(got)} B for {n}")

        # §5.5. A three-chunk container from the reference, then the ways a
        # streaming reader is tempted to commit what it has already emitted.
        three = st_py_write(bytes((i * 13 + 5) & 0xFF for i in range(2 * C + 100)), "aes", 3)
        if three is None:
            check("the reference writes a three-chunk container for the §5.5 cases", False)
        else:
            off = st_header("aes", 3)
            stride = C + keym2.TAG_LEN
            got, why = st_js_read(three)
            check("the untouched three-chunk container commits --out (the checks below are not vacuous)",
                  got == bytes((i * 13 + 5) & 0xFF for i in range(2 * C + 100)), why)

            def flipped(at: int) -> bytes:
                b = bytearray(three)
                b[at] ^= 0x01
                return bytes(b)

            for why_bad, bad in (
                    ("truncated exactly at a chunk boundary (two whole chunks left)", three[:off + 2 * stride]),
                    ("truncated exactly at a chunk boundary (one whole chunk left)", three[:off + stride]),
                    ("a middle chunk flipped", flipped(off + stride + 100)),
                    ("the last chunk flipped", flipped(len(three) - 5))):
                got, detail = st_js_read(bad)
                leftover = [p.name for p in (st_out, st_out.with_name(st_out.name + ".tmp")) if p.exists()]
                check(f"§5.5 {why_bad}: decrypt2stream refuses and leaves no --out",
                      got is None and not leftover,
                      f"committed {len(got)} B" if got is not None else f"left {leftover}" if leftover else detail)

        # v4 §4.4 across the boundary, streaming: the reference's own sealer
        # builds the streams no conforming writer emits (as in the v4 section
        # above), and the streaming reader must commit none of them.
        try:
            mk_st = bytes(range(32))
            base_st = keym2.encrypt(b"a small secret", PASSWORD, kdf_id=keym2.KDF_PBKDF2,
                                    iterations=PBKDF2_ITERS, master_key=mk_st,
                                    version=keym2.VERSION_V4, enforce_write_policy=False)
            core_st, _r_st, pay_st = keym2.parse_container(base_st)
            head_st = base_st[:len(base_st) - len(pay_st)]
            good_st = keym2.pad_stream(b"a small secret")
            v4_bad = (
                ("step 3: a prefix past the stream", (1 << 40).to_bytes(8, "big") + good_st[8:]),
                ("step 4: another rule's bucket", good_st + b"\x00"),
                ("step 5: a non-zero padding byte", good_st[:-1] + b"\x01"),
                ("step 5: a non-zero byte in the second chunk's padding",
                 keym2.pad_stream(b"\x07" * (C - 7))[:-1] + b"\x01"),
            )
            for why_bad, stream in v4_bad:
                got, detail = st_js_read(head_st + keym2._seal_stream(core_st, mk_st, stream))
                leftover = [p.name for p in (st_out, st_out.with_name(st_out.name + ".tmp")) if p.exists()]
                check(f"v4 {why_bad}: decrypt2stream refuses and leaves no --out",
                      got is None and not leftover,
                      f"committed {len(got)} B" if got is not None else f"left {leftover}" if leftover else detail)
        except keym2.KeymError as e:
            check("the reference builds the v4 §4.4 streams for the streaming reader", False, str(e))

        # ---------------------------------------------------------------
        # 16. §6.2: a slot this machine cannot evaluate, classified the same way
        # ---------------------------------------------------------------
        #
        # The rule is about *classification*, which is exactly what a round-trip
        # cannot see: a reader that reports a lack of memory as a wrong password
        # and one that reports it correctly both open every container the other
        # writes. So the same containers are put to both readers with the same
        # injected Argon2id failure, and what is compared is the answer: opened,
        # a lack of memory (and how much), or the ordinary failure.
        #
        # Python writes every container here. Two of them have two passphrase
        # slots, which the TypeScript writer cannot produce and its reader must
        # still read, the same arrangement as the multi-slot section above.
        print("\n§6.2: a slot whose Argon2id cannot get its memory:")
        kdf_py = dict(iterations=1000, time_cost=ARGON2["time_cost"], memory_kib=ARGON2["memory_kib"],
                      parallelism=ARGON2["parallelism"], enforce_write_policy=False)

        # What each library raises for the three failures the bridge can inject.
        # "refusal" is the library declining parameters it was handed; in Python
        # that is argon2's "Memory cost is too small".
        def _py_faults():
            from argon2.exceptions import HashingError
            return {
                "allocation": lambda: HashingError("Memory allocation error"),
                "refusal": lambda: HashingError("Memory cost is too small"),
                "other": lambda: RuntimeError("boom"),
            }
        py_faults = _py_faults()

        def py_kdf_outcome(container: bytes, password: str, fault: str):
            """The reference's answer, as data: (outcome, plaintext-or-MiB).

            The stub validates before it raises, as the real library does, so a
            slot declaring memory below 8 x parallelism still reaches argon2's
            own refusal. Every call that could raise is guarded: a divergence
            has to be a named check, not a traceback that ends the run with
            nothing printed (bridge()'s docstring records why)."""
            real = keym2.hash_secret_raw

            def stub(**kw):
                if fault != "none" and kw["memory_cost"] >= 8 * kw["parallelism"]:
                    raise py_faults[fault]()
                return real(**kw)

            keym2.hash_secret_raw = stub
            try:
                return ("opened", keym2.decrypt(container, password))
            except keym2.KdfMemoryUnavailable as short:
                return ("memory", -(-short.memory_kib // 1024))
            except keym2.KeymError:
                return ("generic", None)
            finally:
                keym2.hash_secret_raw = real

        def js_kdf_outcome(container: bytes, password: str, fault: str, tag: str):
            src, dst = tmp / f"mem-{tag}.keym", tmp / f"mem-{tag}.json"
            src.write_bytes(container)
            try:
                bridge("kdfmemory", "--in", str(src), "--out", str(dst),
                       "--password", password, "--fault", fault)
                got = json.loads(dst.read_text())
            except (BridgeError, ValueError, OSError) as e:
                return ("bridge-failed", str(e))
            if got["outcome"] == "opened":
                return ("opened", bytes.fromhex(got["plaintextHex"]))
            if got["outcome"] == "memory":
                return ("memory", got["mib"])
            return (got["outcome"], None)

        mem_pt = b"a backup the device could not try"
        mem_one = keym2.encrypt(mem_pt, PASSWORD, kdf_id=keym2.KDF_ARGON2ID, cipher_id=keym2.CIPHER_AES,
                                version=keym2.VERSION_V2, **kdf_py)
        mem_pbkdf2_second = keym2.add_slot(mem_one, PASSWORD, PASSWORD2, kdf_id=keym2.KDF_PBKDF2, **kdf_py)
        mem_two_argon = keym2.add_slot(mem_one, PASSWORD, PASSWORD2, kdf_id=keym2.KDF_ARGON2ID,
                                       **{**kdf_py, "memory_kib": 2 * ARGON2["memory_kib"]})
        # The larger slot first. Every other fixture puts it last, which a reader that
        # keeps the last failure instead of the largest passes.
        mem_two_argon_big_first = keym2.add_slot(
            keym2.encrypt(mem_pt, PASSWORD, kdf_id=keym2.KDF_ARGON2ID, cipher_id=keym2.CIPHER_AES,
                          version=keym2.VERSION_V2, **{**kdf_py, "memory_kib": 2 * ARGON2["memory_kib"]}),
            PASSWORD, PASSWORD2, kdf_id=keym2.KDF_ARGON2ID, **kdf_py)

        # Precedence (§6.2): a slot that unwrapped proves the secret right for it, so a
        # payload that then does not open is the file's fault and not a lack of memory.
        # Both orders: the slot that cannot run first, and the slot that unwraps first.
        def _flip_last(blob: bytes) -> bytes:
            return blob[:-1] + bytes([blob[-1] ^ 0x01])

        mem_argon_then_pbkdf2_bad = _flip_last(mem_pbkdf2_second)
        mem_pbkdf2_then_argon_bad = _flip_last(keym2.add_slot(
            keym2.encrypt(mem_pt, PASSWORD2, kdf_id=keym2.KDF_PBKDF2, cipher_id=keym2.CIPHER_AES,
                          version=keym2.VERSION_V2, **kdf_py),
            PASSWORD2, PASSWORD, kdf_id=keym2.KDF_ARGON2ID, **kdf_py))
        mem_bent = bytearray(mem_one)
        struct.pack_into(">HIB", mem_bent, keym2.SLOT_TABLE_OFFSET + 40, 1, 1, 8)
        mem_mib = ARGON2["memory_kib"] // 1024
        mem_cases = (
            # (label, container, password, fault, expected, version tag)
            ("only slot cannot allocate", mem_one, PASSWORD, "allocation", ("memory", mem_mib)),
            ("only slot cannot allocate, wrong password", mem_one, "not it", "allocation", ("memory", mem_mib)),
            ("slot 0 cannot allocate, slot 1 (PBKDF2) opens it", mem_pbkdf2_second, PASSWORD2, "allocation",
             ("opened", mem_pt)),
            ("slot 0 cannot allocate and slot 0's password is the one given", mem_pbkdf2_second, PASSWORD,
             "allocation", ("memory", mem_mib)),
            ("two slots cannot allocate: the larger need is named", mem_two_argon, PASSWORD2, "allocation",
             ("memory", 2 * mem_mib)),
            ("two slots cannot allocate, the larger one first: the larger need is named", mem_two_argon_big_first,
             PASSWORD2, "allocation", ("memory", 2 * mem_mib)),
            ("slot 0 cannot allocate, slot 1 unwraps, the payload is damaged: ordinary failure",
             mem_argon_then_pbkdf2_bad, PASSWORD2, "allocation", ("generic", None)),
            ("slot 0 unwraps, the payload is damaged, slot 1 cannot allocate: ordinary failure",
             mem_pbkdf2_then_argon_bad, PASSWORD2, "allocation", ("generic", None)),
            ("the payload is damaged but no slot unwrapped (the secret reaches only the slot that cannot "
             "run): a lack of memory", mem_argon_then_pbkdf2_bad, PASSWORD, "allocation", ("memory", mem_mib)),
            ("the library refuses the parameters: ordinary failure", mem_one, PASSWORD, "refusal",
             ("generic", None)),
            ("the library refuses them, a later slot opens it", mem_pbkdf2_second, PASSWORD2, "refusal",
             ("opened", mem_pt)),
            ("an unrelated failure: ordinary failure", mem_one, PASSWORD, "other", ("generic", None)),
            ("an unrelated failure, a later slot opens it", mem_pbkdf2_second, PASSWORD2, "other",
             ("opened", mem_pt)),
            ("an illegal pair while allocation is failing: ordinary failure", bytes(mem_bent), PASSWORD,
             "allocation", ("generic", None)),
            ("memory available, wrong password: ordinary failure", mem_one, "not it", "none",
             ("generic", None)),
            ("memory available, right password: opens", mem_one, PASSWORD, "none", ("opened", mem_pt)),
        )
        for i, (label, blob, pw_given, fault, expected) in enumerate(mem_cases):
            try:
                py = py_kdf_outcome(blob, pw_given, fault)
            except Exception as e:  # noqa: BLE001 - report, never end the run
                py = ("python-raised", f"{type(e).__name__}: {e}")
            js = js_kdf_outcome(blob, pw_given, fault, str(i))
            check(f"§6.2 {label}: python says {expected[0]}"
                  + (f" ({expected[1]} MiB)" if expected[0] == "memory" else ""),
                  py == expected, f"python answered {py[0]} {py[1] if py[0] != 'opened' else ''}".strip())
            check(f"§6.2 {label}: typescript agrees",
                  js == expected, f"typescript answered {js[0]} {js[1] if js[0] != 'opened' else ''}".strip())

    finally:
        shutil.rmtree(tmp, ignore_errors=True)



    failed = [(n, d) for n, ok, d in results if not ok]
    for name, ok, detail in results:
        print(f"  {'ok  ' if ok else 'FAIL'} {name}" + (f"   {detail}" if detail and not ok else ""))
    print()
    print(f"{len(results) - len(failed)} passed, {len(failed)} failed")
    if failed:
        print("KEYM v2/v3 conformance FAILED — the implementations disagree.")
        return 1
    print("Conformance passed: independent implementations agree on KEYM v2, v3 and v4, "
          "byte for byte.")

    return 0


if __name__ == "__main__":
    sys.exit(main())
