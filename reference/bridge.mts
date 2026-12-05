/**
 * Thin CLI over the TypeScript KEYM implementation, so the Python reference
 * can drive it as a black box during cross-testing.
 *
 * This is the *only* point of contact between the two implementations. The
 * reference in keym.py imports nothing from here — it was written from
 * docs/FORMAT.md alone. This bridge exists so a cross-test can ask the real
 * implementation to encrypt or decrypt a byte string, nothing more.
 *
 *   bridge encrypt  --password P [--keyfile HEX] --kdf pbkdf2|argon2id
 *                   --cipher aes|chacha|chained --in FILE --out FILE
 *   bridge decrypt  --password P [--keyfile HEX] --in FILE --out FILE
 *   bridge encrypt2 ... --salt HEX --master-key HEX   (KEYM v2, deterministic)
 *   bridge encryptapp ...                             (KEYM v2, the real writer)
 *   bridge decrypt2 ...                               (KEYM v2)
 *   bridge encrypt2stream ...  same flags as encrypt2, through the streaming writer
 *   bridge decrypt2stream ...  same flags as decrypt2, through openKeym2Stream and drain
 *   bridge addshares --threshold K --shares N --salt HEX --share-secret HEX
 *                    --share-coefficients HEX --shares-out FILE  (§4.6)
 *   bridge decrypt2 --share-file FILE                 (§4.6, no password)
 *   bridge addpasskey --prf-output HEX --salt HEX     (§4.7)
 *   bridge decrypt2 --prf-output HEX                  (§4.7, no password)
 *   bridge prfsalt --slot-salt HEX                    (§4.7, prints hex)
 *   bridge audioembed --in CONTAINER --out WAV --samples N --channels C --rate R
 *   bridge audioextract --in WAV --out CONTAINER       (FORMAT-AUDIO-STEGO.md)
 *   bridge containerverdicts --in MANIFEST --out JSON  (decryptKeym2 over many
 *                    containers, for containers_test.py)
 *   bridge kdfmemory --in CONTAINER --password P --fault none|allocation|refusal|other
 *                    --out JSON   (§6.2: what decryptKeym2 answers when Argon2id
 *                    fails the way --fault says; never fails the process itself)
 *
 * `encryptapp` goes through `encryptContainer` — the function the worker and
 * the UI actually call, with real random secrets. `recovery_test.py` uses it,
 * because the promise docs/RECOVERY.md makes is about containers the *app*
 * wrote, and a conformance entry point with pinned secrets is not that.
 *
 * ## Why encrypt2 takes a salt *and* a master key
 *
 * For v1, bidirectional round-trips are a sufficient cross-check. For v2 they
 * are not, and the reference proved why: the original §5.1 admitted two
 * different chunkings for a plaintext that is an exact multiple of the chunk
 * size, and *both decode correctly*. Python writing one and TypeScript writing
 * the other would round-trip perfectly in both directions while producing
 * different files.
 *
 * Only comparing bytes catches that, and comparing bytes needs both random
 * inputs pinned. Before the slot amendment the salt was the only one; since
 * §4.3 the payload is encrypted under a random master key, so that has to be
 * fixed too or two runs differ in every payload byte.
 *
 * The v2 module keeps this behind a separately named export whose doc comment
 * spells out the hazard: §4.5 forbids caller-supplied values for either on real
 * data, because reusing a master key reuses every nonce in the container.
 */
import { closeSync, existsSync, openSync, readFileSync, renameSync, rmSync, writeFileSync, writeSync } from "node:fs";
import { createHash, webcrypto } from "node:crypto";
import {
  encryptData,
  encryptContainer,
  decryptData,
  CipherId,
  KdfId,
  KeymakerError,
  type KdfParams,
} from "../src/lib/keymaker-crypto.ts";
import {
  encryptKeym2,
  encryptKeym2WithExplicitSecrets,
  encryptKeym2WithExplicitSecretsToSink,
  encryptKeym2WithSharesRequired,
  openKeym2Stream,
  blobSource,
  type Keym2ByteSink,
  decryptKeym2,
  KEYM2_VERSION_V2,
  KEYM2_VERSION_V3,
  KEYM2_VERSION_V4,
  addShamirSlotKeym2,
  addPasskeySlotKeym2,
  encryptKeym2WithSlots,
  derivePrfSalt,
  dearmorKeym2,
  keym2PaddedLen,
} from "../src/lib/keym-v2.ts";
import {
  encodePaperParts,
  encodePaperPartsV2,
  encodePaperPartsForPrint,
  decodePaperParts,
  decodePaperPartsAny,
  splitPaperParts,
} from "../src/lib/keym-v2-paper.ts";
import {
  encodeShareV2,
  shareSetIdV2,
  decodeShareAny,
  combineShares,
  isKeym2Share,
  shareSetCode,
  shareTextSetCode,
} from "../src/lib/keym-v2-shamir.ts";
import {
  buildSelfExtractingPage,
  embedSelfExtract,
  extractSelfExtract,
  webcryptoProfileViolations,
} from "../src/lib/keym-v2-selfextract.ts";
import {
  AudioStegoError,
  embedContainer,
  extractContainer,
  parseWavToPcm16,
  writePcm16Wav,
} from "../src/lib/audio-stego.ts";
import { parseShareLines } from "../src/components/encryptor/shared.ts";

if (!globalThis.crypto) {
  (globalThis as { crypto?: Crypto }).crypto = webcrypto as unknown as Crypto;
}

/**
 * The explicit inputs with every unset flag left out. Under
 * exactOptionalPropertyTypes an optional field takes a value or no key at all,
 * never `undefined`; the writers read each one with `??`, so the two mean the
 * same at run time.
 */
function present<T extends object>(fields: T): { [K in keyof T]?: Exclude<T[K], undefined> } {
  return Object.fromEntries(Object.entries(fields).filter(([, v]) => v !== undefined)) as {
    [K in keyof T]?: Exclude<T[K], undefined>;
  };
}

function flag(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i === -1 ? undefined : process.argv[i + 1];
}

const cmd = process.argv[2];
const password = flag("password") ?? "";
const keyfileHex = flag("keyfile");
const inFile = flag("in")!;
const outFile = flag("out")!;

// `undefined` and `""` are different answers, and the truthiness test that used
// to be here collapsed them. §4.1 encodes "no key file" as LP("") and a
// present-but-empty one as LP(sha256(b"")) — 32 bytes — precisely so the two
// cannot collide, and this harness could not express the second case at all.
// So the one property §4.1 goes out of its way to provide was the one property
// crosstest2 structurally could not check.
//
// `--keyfile` absent  -> null, no key file.
// `--keyfile ""`      -> a present key file that happens to be zero bytes.
const keyFile =
  keyfileHex === undefined
    ? null
    : (() => {
        const b = Buffer.from(keyfileHex, "hex");
        return b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength) as ArrayBuffer;
      })();

// `prfsalt` and `sharev2` are the commands with no container: one derives 32
// bytes from a slot salt, the other prints one KMSHARE2 string from pinned
// inputs. Everything else reads its input here.
const input = cmd === "prfsalt" || cmd === "sharev2" ? Buffer.alloc(0) : readFileSync(inFile);
const inputBuf = input.buffer.slice(input.byteOffset, input.byteOffset + input.byteLength) as ArrayBuffer;

const CIPHERS: Record<string, CipherId> = {
  aes: CipherId.AES_256_GCM,
  chacha: CipherId.CHACHA20_POLY1305,
  chained: CipherId.CHAINED,
};

try {
  if (cmd === "encrypt") {
    const kdf: KdfParams =
      flag("kdf") === "argon2id"
        ? {
            kdf: KdfId.ARGON2ID,
            params: {
              timeCost: Number(flag("time") ?? 2),
              memoryKiB: Number(flag("mem") ?? 16384),
              parallelism: Number(flag("par") ?? 2),
            },
          }
        : { kdf: KdfId.PBKDF2, params: { iterations: Number(flag("iterations") ?? 600_000) } };

    // The conformance writers (encrypt, encrypt2, encryptboth, encryptslots)
    // opt out of the §6 write floor: the published vectors and the frozen
    // fixtures were written below it, and this bridge has to reproduce them
    // byte for byte. keym2.py does the same with enforce_write_policy=False.
    // `encryptapp` is the real writer and keeps the floor.
    const out = await encryptData(inputBuf, password, keyFile, {
      kdf,
      cipher: CIPHERS[flag("cipher") ?? "aes"]!,
      enforceWritePolicy: false,
    });
    writeFileSync(outFile, Buffer.from(out));
  } else if (cmd === "decrypt") {
    const out = await decryptData(inputBuf, password, keyFile);
    writeFileSync(outFile, Buffer.from(out.data));
  } else if (cmd === "encrypt2") {
    const kdf: KdfParams =
      flag("kdf") === "argon2id"
        ? {
            kdf: KdfId.ARGON2ID,
            params: {
              timeCost: Number(flag("time") ?? 2),
              memoryKiB: Number(flag("mem") ?? 16384),
              parallelism: Number(flag("par") ?? 2),
            },
          }
        : { kdf: KdfId.PBKDF2, params: { iterations: Number(flag("iterations") ?? 600_000) } };

    // v3 §3. Both pinned by the caller, because byte equality is the point:
    // a container_id drawn here would differ between the two implementations
    // and every comparison would fail for a reason that is not a disagreement.
    const containerId = flag("container-id");
    const out = await encryptKeym2WithExplicitSecrets(
      new Uint8Array(inputBuf),
      password,
      keyFile ? new Uint8Array(keyFile) : null,
      { kdf, cipher: CIPHERS[flag("cipher") ?? "aes"]!, enforceWritePolicy: false },
      Uint8Array.from(Buffer.from(flag("salt")!, "hex")),
      Uint8Array.from(Buffer.from(flag("master-key")!, "hex")),
      // `--version 4` writes v4 (padded); with a container id and no version
      // flag it is v3, and without either it is v2, as it always was.
      containerId === undefined ? KEYM2_VERSION_V2 : flag("version") === "4" ? KEYM2_VERSION_V4 : KEYM2_VERSION_V3,
      containerId === undefined ? new Uint8Array(0) : Uint8Array.from(Buffer.from(containerId, "hex"))
    );
    writeFileSync(outFile, Buffer.from(out));

  } else if (cmd === "encrypt2stream") {
    // encrypt2 through the streaming writer: the plaintext read a range at a
    // time from a Blob, the container appended to --out one sink write at a
    // time. crosstest2.py compares the bytes this emits with the reference's,
    // because the in-memory API being byte-identical says nothing about what a
    // streaming caller actually receives.
    const kdf: KdfParams =
      flag("kdf") === "argon2id"
        ? {
            kdf: KdfId.ARGON2ID,
            params: {
              timeCost: Number(flag("time") ?? 2),
              memoryKiB: Number(flag("mem") ?? 16384),
              parallelism: Number(flag("par") ?? 2),
            },
          }
        : { kdf: KdfId.PBKDF2, params: { iterations: Number(flag("iterations") ?? 600_000) } };
    const containerId = flag("container-id");
    const fd = openSync(outFile, "w");
    const sink: Keym2ByteSink = {
      async write(bytes) {
        writeSync(fd, bytes);
      },
    };
    try {
      await encryptKeym2WithExplicitSecretsToSink(
        blobSource(new Blob([input as BlobPart])),
        password,
        keyFile ? new Uint8Array(keyFile) : null,
        { kdf, cipher: CIPHERS[flag("cipher") ?? "aes"]!, enforceWritePolicy: false },
        Uint8Array.from(Buffer.from(flag("salt")!, "hex")),
        Uint8Array.from(Buffer.from(flag("master-key")!, "hex")),
        sink,
        containerId === undefined ? KEYM2_VERSION_V2 : flag("version") === "4" ? KEYM2_VERSION_V4 : KEYM2_VERSION_V3,
        containerId === undefined ? new Uint8Array(0) : Uint8Array.from(Buffer.from(containerId, "hex"))
      );
    } finally {
      closeSync(fd);
    }

  } else if (cmd === "encryptboth") {
    // §4.8. A container whose only slot takes the password and k of n shares,
    // every random input pinned (salt, master key, share secret, coefficients,
    // container id), so crosstest2.py can compare the bytes and the share
    // strings each implementation writes.
    const kdf: KdfParams =
      flag("kdf") === "argon2id"
        ? {
            kdf: KdfId.ARGON2ID,
            params: {
              timeCost: Number(flag("time") ?? 2),
              memoryKiB: Number(flag("mem") ?? 16384),
              parallelism: Number(flag("par") ?? 2),
            },
          }
        : { kdf: KdfId.PBKDF2, params: { iterations: Number(flag("iterations") ?? 600_000) } };
    const hex = (name: string) => {
      const v = flag(name);
      return v === undefined ? undefined : Uint8Array.from(Buffer.from(v, "hex"));
    };
    const containerId = hex("container-id");
    const { container, shares } = await encryptKeym2WithSharesRequired(
      new Uint8Array(inputBuf),
      password,
      keyFile ? new Uint8Array(keyFile) : null,
      { kdf, cipher: CIPHERS[flag("cipher") ?? "aes"]!, enforceWritePolicy: false },
      Number(flag("threshold")),
      Number(flag("shares")),
      // `--version 4` writes v4 (padded); with a container id and no version
      // flag it is v3, and without either it is v2, as it always was.
      containerId === undefined ? KEYM2_VERSION_V2 : flag("version") === "4" ? KEYM2_VERSION_V4 : KEYM2_VERSION_V3,
      present({
        salt: hex("salt"),
        masterKey: hex("master-key"),
        containerId,
        shareSecret: hex("share-secret"),
        coefficients: hex("share-coefficients"),
      })
    );
    writeFileSync(outFile, Buffer.from(container));
    writeFileSync(flag("shares-out")!, shares.join("\n") + "\n");

  } else if (cmd === "encryptslots") {
    // Roadmap 9.3. A backup with a passphrase and, besides it, a share set, a
    // passkey or both, written in one operation, with every random input
    // pinned so crosstest2.py can compare the bytes and the share strings with
    // the reference's three-step path (encrypt, add_shamir_slot,
    // add_passkey_slot). The one-operation writer claims those bytes exactly.
    const kdf: KdfParams =
      flag("kdf") === "argon2id"
        ? {
            kdf: KdfId.ARGON2ID,
            params: {
              timeCost: Number(flag("time") ?? 2),
              memoryKiB: Number(flag("mem") ?? 16384),
              parallelism: Number(flag("par") ?? 2),
            },
          }
        : { kdf: KdfId.PBKDF2, params: { iterations: Number(flag("iterations") ?? 600_000) } };
    const hex = (name: string) => {
      const v = flag(name);
      return v === undefined ? undefined : Uint8Array.from(Buffer.from(v, "hex"));
    };
    const containerId = hex("container-id");
    const prf = hex("prf-output");
    const { container, shares } = await encryptKeym2WithSlots(
      new Uint8Array(inputBuf),
      password,
      keyFile ? new Uint8Array(keyFile) : null,
      { kdf, cipher: CIPHERS[flag("cipher") ?? "aes"]!, enforceWritePolicy: false },
      {
        shamir: flag("threshold") === undefined
          ? undefined
          : { threshold: Number(flag("threshold")), count: Number(flag("shares")) },
        passkey: prf === undefined ? undefined : { prfOutput: prf, salt: hex("passkey-salt")! },
      },
      containerId === undefined ? KEYM2_VERSION_V2 : flag("version") === "4" ? KEYM2_VERSION_V4 : KEYM2_VERSION_V3,
      present({
        salt: hex("salt"),
        masterKey: hex("master-key"),
        containerId,
        shareSalt: hex("share-salt"),
        shareSecret: hex("share-secret"),
        coefficients: hex("share-coefficients"),
      })
    );
    writeFileSync(outFile, Buffer.from(container));
    if (shares) writeFileSync(flag("shares-out")!, shares.join("\n") + "\n");

  } else if (cmd === "encryptapp") {
    const kdf: KdfParams =
      flag("kdf") === "argon2id"
        ? {
            kdf: KdfId.ARGON2ID,
            params: {
              timeCost: Number(flag("time") ?? 2),
              memoryKiB: Number(flag("mem") ?? 19 * 1024),
              parallelism: Number(flag("par") ?? 2),
            },
          }
        : { kdf: KdfId.PBKDF2, params: { iterations: Number(flag("iterations") ?? 600_000) } };

    // `--version` exists for one caller: recovery_test.py, which has to be able
    // to produce an app-written container of a version the app no longer writes
    // by default. An heir opening a v2 backup is following the same document as
    // one opening a v3 backup, so the document has to be executed against both.
    // Omitted, this is exactly `encryptContainer` — what the worker and the UI
    // call, with real random secrets.
    const appVersion = flag("version");
    const out =
      appVersion === undefined
        ? await encryptContainer(inputBuf, password, keyFile, {
            kdf,
            cipher: CIPHERS[flag("cipher") ?? "aes"]!,
          })
        : (
            await encryptKeym2(
              new Uint8Array(inputBuf),
              password,
              keyFile ? new Uint8Array(keyFile) : null,
              { kdf, cipher: CIPHERS[flag("cipher") ?? "aes"]! },
              Number(appVersion)
            )
          ).buffer;
    writeFileSync(outFile, Buffer.from(out as ArrayBuffer));
  } else if (cmd === "addshares") {
    // §4.6. Every random input pinned, for the same reason encrypt2 pins the
    // salt and master key: the two implementations decode each other's shares
    // happily even if they disagree about how to *write* them, and only
    // comparing bytes catches that. The coefficients matter most — they are the
    // one input that changes every share byte.
    const { container, shares } = await addShamirSlotKeym2(
      new Uint8Array(inputBuf),
      { password, keyFile: keyFile ? new Uint8Array(keyFile) : null },
      Number(flag("threshold")),
      Number(flag("shares")),
      {
        salt: Uint8Array.from(Buffer.from(flag("salt")!, "hex")),
        shareSecret: Uint8Array.from(Buffer.from(flag("share-secret")!, "hex")),
        coefficients: Uint8Array.from(Buffer.from(flag("share-coefficients")!, "hex")),
      }
    );
    writeFileSync(outFile, Buffer.from(container));
    writeFileSync(flag("shares-out")!, shares.join("\n") + "\n");
  } else if (cmd === "addpasskey") {
    // §4.7. Both random inputs pinned, for the same reason addshares pins its
    // three: the salt, because the PRF salt derives from it and so does every
    // wrapped byte, and the PRF output, because it stands in for an
    // authenticator this process does not have.
    const out = await addPasskeySlotKeym2(
      new Uint8Array(inputBuf),
      { password, keyFile: keyFile ? new Uint8Array(keyFile) : null },
      Uint8Array.from(Buffer.from(flag("prf-output")!, "hex")),
      Uint8Array.from(Buffer.from(flag("salt")!, "hex"))
    );
    writeFileSync(outFile, Buffer.from(out));
  } else if (cmd === "prfsalt") {
    // §4.7. Printed rather than written to --out, because it is 32 bytes of
    // derivation with no container involved — the one thing the two
    // implementations must agree on before either can ask an authenticator
    // anything.
    const salt = await derivePrfSalt(Uint8Array.from(Buffer.from(flag("slot-salt")!, "hex")));
    process.stdout.write(Buffer.from(salt).toString("hex") + "\n");
  } else if (cmd === "split") {
    // §7.1 / §7.3. Emitted so crosstest2.py can compare the *strings*, not only
    // the reassembled container: transposing a slice boundary leaves reassembly
    // correct and the two implementations' printed pages mutually unusable.
    //
    // `--print` is the paper vault's own sizing, through the function the app
    // calls, so the cross-test compares what the sheet prints with what
    // `keym2.py split` writes by default (§7.3 "Symbol size").
    const cap = Number(flag("capacity") ?? 1734);
    const parts = process.argv.includes("--print")
      ? await encodePaperPartsForPrint(new Uint8Array(inputBuf))
      : process.argv.includes("--v2")
        ? await encodePaperPartsV2(new Uint8Array(inputBuf), cap)
        : encodePaperParts(new Uint8Array(inputBuf), cap);
    writeFileSync(outFile, parts.join("\n") + "\n");
  } else if (cmd === "sharev2") {
    // §4.6 v2. One KMSHARE2 string from pinned inputs, so crosstest2.py can
    // compare the emitted share bytes, the §4.6 lesson that a container-only
    // comparison misses a transposed coefficient layout, now for the v2 record.
    const share = await encodeShareV2({
      setId: await shareSetIdV2(Uint8Array.from(Buffer.from(flag("salt")!, "hex"))),
      threshold: Number(flag("threshold")),
      index: Number(flag("index")),
      value: Uint8Array.from(Buffer.from(flag("value")!, "hex")),
    });
    process.stdout.write(share + "\n");
  } else if (cmd === "selfextract") {
    // §7.2. The whole page, so the conformance suite can check that Python
    // extracts a container out of the artefact the app actually writes rather
    // than out of a hand-built approximation of it.
    //
    // The date and version are arguments rather than read from the clock, so
    // the same container always produces the same page — a fixture whose bytes
    // moved every run would be a fixture nobody could freeze.
    writeFileSync(
      outFile,
      buildSelfExtractingPage({
        container: new Uint8Array(inputBuf),
        createdOn: flag("created-on") ?? "2026-01-01",
        appVersion: flag("app-version") ?? "0.0.0",
      }),
      "utf8"
    );
  } else if (cmd === "embed") {
    // Just the sentinel block, which is the part the format actually specifies.
    writeFileSync(outFile, embedSelfExtract(new Uint8Array(inputBuf)) + "\n", "utf8");
  } else if (cmd === "unselfextract") {
    writeFileSync(outFile, Buffer.from(extractSelfExtract(readFileSync(inFile, "utf8"))));
  } else if (cmd === "profile") {
    // Exit code carries the verdict; stdout carries the reasons. Both matter —
    // the reasons are what a user is shown, and an empty list must mean the page
    // will actually open.
    const reasons = webcryptoProfileViolations(new Uint8Array(inputBuf));
    writeFileSync(outFile, reasons.join("\n") + (reasons.length ? "\n" : ""), "utf8");
    process.exit(reasons.length ? 3 : 0);
  } else if (cmd === "join") {
    // splitPaperParts, not a private copy. This filtered `#` comments itself
    // until now, which meant conformance handed the decoder text no user ever
    // produces and could not see that the app's own splitter kept them.
    const lines = splitPaperParts(readFileSync(inFile, "utf8"));
    // decodePaperPartsAny so join reads either §7.1 KMPART1 or §7.3 KMPART2.
    writeFileSync(outFile, Buffer.from(await decodePaperPartsAny(lines)));
  } else if (cmd === "decrypt2") {
    // Deliberately the v2 module directly rather than decryptData(), so a
    // failure here points at the format code instead of at the dispatch. The
    // dispatch has its own test.
    const shareFile = flag("share-file");
    const shares = shareFile
      ? readFileSync(shareFile, "utf8").split("\n").map((l) => l.trim()).filter(Boolean)
      : undefined;
    const prfFlag = flag("prf-output");
    const out = await decryptKeym2(
      new Uint8Array(inputBuf),
      password,
      keyFile ? new Uint8Array(keyFile) : null,
      shares,
      prfFlag ? Uint8Array.from(Buffer.from(prfFlag, "hex")) : undefined
    );
    writeFileSync(outFile, Buffer.from(out.data));
    // v3 §5.2's report, on stdout so the cross-test can assert it. Three
    // states, printed as three distinct words: "absent" is a v2 container with
    // no MAC to check, and is deliberately not spelled the same as "authentic".
    console.log(
      `slot-table: ${
        out.slotTableAuthentic === null ? "absent" : out.slotTableAuthentic ? "authentic" : "not-authentic"
      }`
    );

  } else if (cmd === "decrypt2stream") {
    // decrypt2 through openKeym2Stream and drain, applying §5.5 the way a
    // streaming caller must: the plaintext goes to `--out.tmp` as chunks
    // verify, and becomes `--out` only once drain resolves. On a rejection
    // the temporary file is removed, so a truncated or tampered container
    // leaves no --out behind, which crosstest2.py asserts.
    const shareFile = flag("share-file");
    const shares = shareFile
      ? readFileSync(shareFile, "utf8").split("\n").map((l) => l.trim()).filter(Boolean)
      : undefined;
    const prfFlag = flag("prf-output");
    const temporary = `${outFile}.tmp`;
    const stream = await openKeym2Stream(
      blobSource(new Blob([input as BlobPart])),
      password,
      keyFile ? new Uint8Array(keyFile) : null,
      shares,
      prfFlag ? Uint8Array.from(Buffer.from(prfFlag, "hex")) : undefined
    );
    const fd = openSync(temporary, "w");
    let committed = false;
    try {
      await stream.drain({
        async write(bytes) {
          writeSync(fd, bytes);
        },
      });
      closeSync(fd);
      renameSync(temporary, outFile);
      committed = true;
    } finally {
      stream.discard();
      if (!committed) {
        try {
          closeSync(fd);
        } catch {
          // already closed
        }
        if (existsSync(temporary)) rmSync(temporary);
      }
    }
    console.log(
      `slot-table: ${
        stream.slotTableAuthentic === null ? "absent" : stream.slotTableAuthentic ? "authentic" : "not-authentic"
      }`
    );

  } else if (cmd === "textverdicts") {
    // §7, "Characters a reader ignores". Every case the cross-test hands over,
    // judged by the shipping readers: accept or reject, and on accept the
    // bytes read, so the two implementations are compared on what they
    // decoded and not only on whether they decoded something.
    const cases = JSON.parse(readFileSync(inFile, "utf8")) as { kind: string; text: string }[];
    const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
    const verdicts: { ok: boolean; hex?: string; crash?: string }[] = [];
    for (const c of cases) {
      try {
        if (c.kind === "armor") {
          verdicts.push({ ok: true, hex: hex(dearmorKeym2(c.text)) });
        } else if (c.kind === "share") {
          const sh = await decodeShareAny(c.text);
          verdicts.push({
            ok: true,
            hex: hex(sh.setId) + ":" + sh.threshold + ":" + sh.index + ":" + hex(sh.value),
          });
        } else if (c.kind === "parts") {
          verdicts.push({ ok: true, hex: hex(await decodePaperPartsAny(splitPaperParts(c.text))) });
        } else if (c.kind === "isshare") {
          verdicts.push({ ok: isKeym2Share(c.text) });
        } else if (c.kind === "combine") {
          // §6 through §7's one-item-per-line rule, read by the shares box's
          // own parser, so the box is what the property suite holds.
          verdicts.push({ ok: true, hex: hex(await combineShares(parseShareLines(c.text))) });
        } else if (c.kind === "padlen") {
          // v4 §4.2, the decimal stream length for a decimal n.
          verdicts.push({ ok: true, hex: String(keym2PaddedLen(Number(c.text))) });
        } else {
          verdicts.push({ ok: false, crash: `unknown case kind ${c.kind}` });
          continue;
        }
      } catch (e) {
        // A crash is not a refusal. A TypeError or RangeError on a case both
        // readers should refuse used to come back as { ok: false } and match
        // the reference's refusal, so a reader that crashed instead of
        // refusing passed. Recorded so it can never match.
        const crashed = e instanceof TypeError || e instanceof RangeError
          || e instanceof ReferenceError || e instanceof SyntaxError;
        verdicts.push(crashed ? { ok: false, crash: String(e) } : { ok: false });
      }
    }
    writeFileSync(outFile, JSON.stringify(verdicts));
  } else if (cmd === "containerverdicts") {
    // Many containers in one call, each judged by decryptKeym2 with the
    // credentials the case names. containers_test.py hands over mutated
    // containers and compares what comes back with keym2.py's verdict.
    //
    // The containers sit back to back in one binary file (`blob`) and each
    // case names its slice, so a mebibyte-sized container is not re-encoded as
    // text once per case.
    //
    // A verdict is { ok: true, sha256, slotTableAuthentic } on open: a hash of
    // the recovered plaintext, and v3 §5.2's flag (null for v2). On refusal it
    // is { ok: false, class }: "decryption-failed" for §6's one generic
    // rejection, `keymaker:<code>` for a typed KeymakerError, and "other" for
    // any other Error, whose message goes in `detail` for the reader of a
    // failure and is never compared. A TypeError, RangeError, ReferenceError
    // or SyntaxError is a crash, recorded as such so it can never match a
    // refusal.
    const manifest = JSON.parse(readFileSync(inFile, "utf8")) as {
      blob: string;
      cases: { at: number; len: number; password?: string; keyfile?: string; shares?: string[]; prf?: string }[];
    };
    const blob = readFileSync(manifest.blob);
    // Buffer.from(h, "hex") stops at the first character that is not a hex
    // digit, and subarray clamps a range that runs past the end, so a malformed
    // manifest would be judged as some other case. Refused here instead.
    const unhex = (h: string) => {
      if (h.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(h)) throw new Error(`manifest: ${JSON.stringify(h.slice(0, 16))} is not even-length hex`);
      return Uint8Array.from(Buffer.from(h, "hex"));
    };
    let covered = 0;
    for (const [i, c] of manifest.cases.entries()) {
      if (!Number.isSafeInteger(c.at) || !Number.isSafeInteger(c.len) || c.len < 0 || c.at !== covered || c.at + c.len > blob.length) {
        throw new Error(`manifest: case ${i} names bytes [${c.at}, ${c.at + c.len}), expected a slice starting at ${covered} inside ${blob.length} bytes`);
      }
      covered += c.len;
      // Checked here, outside the per-case catch, so a bad credential is a
      // manifest error and never a verdict.
      if (c.keyfile !== undefined) unhex(c.keyfile);
      if (c.prf !== undefined) unhex(c.prf);
    }
    if (covered !== blob.length) throw new Error(`manifest: the cases cover ${covered} of the blob's ${blob.length} bytes`);
    const verdicts: {
      ok: boolean;
      sha256?: string;
      slotTableAuthentic?: boolean | null;
      class?: string;
      detail?: string;
      crash?: string;
    }[] = [];
    for (const [i, c] of manifest.cases.entries()) {
      // A copy, so a reader that erased or rewrote its input could not reach
      // the next case's bytes.
      const container = Uint8Array.from(blob.subarray(c.at, c.at + c.len));
      // Which case is running, so a caller that times this command out can
      // name the case it stopped on.
      process.stderr.write(`case ${i}\n`);
      try {
        const out = await decryptKeym2(
          container,
          c.password ?? "",
          c.keyfile === undefined ? null : unhex(c.keyfile),
          c.shares,
          c.prf === undefined ? undefined : unhex(c.prf)
        );
        verdicts.push({
          ok: true,
          sha256: createHash("sha256").update(out.data).digest("hex"),
          slotTableAuthentic: out.slotTableAuthentic,
        });
      } catch (e) {
        if (e instanceof TypeError || e instanceof RangeError || e instanceof ReferenceError || e instanceof SyntaxError) {
          verdicts.push({ ok: false, crash: String(e) });
        } else if (e instanceof KeymakerError) {
          verdicts.push({ ok: false, class: `keymaker:${e.code}`, detail: e.message });
        } else if (e instanceof Error && e.message === "Decryption failed.") {
          verdicts.push({ ok: false, class: "decryption-failed" });
        } else {
          verdicts.push({ ok: false, class: "other", detail: String(e) });
        }
      }
    }
    writeFileSync(outFile, JSON.stringify(verdicts));
  } else if (cmd === "setcodes") {
    // §4.6 "The set code". From a slot salt (what inspect and the owner's sheet
    // print) and from a strip's own text (what a person reads off the paper),
    // so the cross-test compares the string each emits, not a decode of it.
    const cases = JSON.parse(readFileSync(inFile, "utf8")) as { salt?: string; text?: string }[];
    const codes: (string | null)[] = [];
    for (const c of cases) {
      codes.push(
        c.salt !== undefined
          ? await shareSetCode(Uint8Array.from(Buffer.from(c.salt, "hex")))
          : shareTextSetCode(c.text ?? "")
      );
    }
    writeFileSync(outFile, JSON.stringify(codes));
  } else if (cmd === "kdfmemory") {
    // FORMAT-V2-DESIGN.md §6.2. The same container, the same password, the same
    // injected Argon2id failure, and the answer written as data so the suite
    // compares classifications rather than wording. Python's counterpart is
    // `py_kdf_outcome` in crosstest2.py; each side raises its own library's
    // version of the same three failures.
    const FAULTS: Record<string, (() => Error) | null> = {
      none: null,
      // Measured from hash-wasm: the view over memory that would not grow.
      allocation: () => new RangeError("Invalid typed array length: 268436480"),
      // hash-wasm's own refusal of the parameters, raised on parameters it accepts.
      refusal: () => new Error("Memory size should be at least 8 * parallelism."),
      other: () => new Error("boom"),
    };
    const fault = flag("fault") ?? "none";
    if (!(fault in FAULTS)) throw new Error(`unknown --fault: ${fault}`);
    (globalThis as { __keymakerArgon2Fault?: (() => Error) | null }).__keymakerArgon2Fault = FAULTS[fault]!;
    let verdict: { outcome: string; mib?: number; plaintextHex?: string };
    try {
      const opened = await decryptKeym2(new Uint8Array(inputBuf), password, keyFile ? new Uint8Array(keyFile) : null);
      verdict = { outcome: "opened", plaintextHex: Buffer.from(opened.data).toString("hex") };
    } catch (e) {
      if (e instanceof KeymakerError && e.code === "kdf-memory-unavailable") {
        verdict = { outcome: "memory", mib: Number(/about (\d+) MiB/.exec(e.message)?.[1]) };
      } else if (e instanceof KeymakerError) {
        verdict = { outcome: `typed:${e.code}` };
      } else {
        verdict = { outcome: "generic" };
      }
    }
    writeFileSync(outFile, JSON.stringify(verdict));
  } else if (cmd === "audioembed") {
    // FORMAT-AUDIO-STEGO.md. A carrier the app's own writer makes, over a
    // carrier signal both sides can compute (s_i = (37 i mod 65536) - 32768),
    // so crosstest2.py can compare the emitted WAV bytes and not only whether
    // each side reads the other's.
    const n = Number(flag("samples"));
    const samples = new Int16Array(n);
    for (let i = 0; i < n; i++) samples[i] = ((i * 37) % 65536) - 32768;
    const pcm = { sampleRate: Number(flag("rate")), channels: Number(flag("channels")), samples };
    writeFileSync(outFile, writePcm16Wav(embedContainer(pcm, new Uint8Array(inputBuf))));
  } else if (cmd === "audioextract") {
    // The app's reader, end to end: parseWavToPcm16 then extractContainer.
    // Exit 3 marks a carrier refusal so the suite can tell it from a crash.
    try {
      writeFileSync(outFile, extractContainer(parseWavToPcm16(new Uint8Array(inputBuf))));
    } catch (e) {
      if (!(e instanceof AudioStegoError)) throw e;
      console.error(`carrier refused: ${e.message}`);
      process.exit(3);
    }
  } else {
    throw new Error(`unknown command: ${cmd}`);
  }
} catch (e) {
  console.error(`bridge error: ${(e as Error).message}`);
  process.exit(1);
}
