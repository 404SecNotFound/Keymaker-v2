#!/usr/bin/env node
/**
 * Argon2id that cannot get its memory is not a wrong password (finding S-08,
 * FORMAT-V2-DESIGN.md section 6.2).
 *
 * A slot may legally declare 256 MiB of Argon2id memory. On a phone, or in a
 * tab whose WebAssembly memory will not grow that far, hash-wasm throws instead
 * of deriving, and the readers used to swallow that and report the generic
 * failure. The owner then retyped a correct password, or discarded a sound
 * backup. This holds the fix to these things:
 *
 *  1. **Typed.** An allocation failure from Argon2id, in either wording seen in
 *     the wild, surfaces as `kdf-memory-unavailable` on the v1 path and on the
 *     v2 path, for the right password and for a wrong one alike (it is not an
 *     oracle), naming the memory the container declares, saying what was
 *     entered could not be fully checked, and never saying the password may be
 *     incorrect, and never saying it "was not tested" (another slot may have
 *     tested and rejected it).
 *  2. **Still a walk.** A v2 container whose first slot cannot be allocated
 *     still opens through its second slot.
 *  3. **Still a failure.** With memory available, a wrong password gives the
 *     ordinary generic failure, and the right one opens.
 *  4. **Not over-claimed.** A slot the library refuses on its parameters (the
 *     "Memory size should be" refusal), a stack overflow that happens to be a
 *     RangeError, an unrelated exception, and a failure raised by PBKDF2 are
 *     all still ordinary, skipped slots, so a refused slot reads like a wrong
 *     password exactly as before.
 *  5. **The largest need is named** when several slots fail, whichever slot is
 *     the larger.
 *  6. **Across the worker boundary.** The shipping worker answers with the typed
 *     code and the message, which is what the page shows; it does not collapse
 *     it to "Decryption failed.".
 *  7. **Precedence.** A slot that unwrapped proves the secret right for it; if
 *     the payload then does not open, the file is what is wrong and the answer is
 *     the ordinary failure, not a lack of memory elsewhere, in either slot order.
 *  8. **Writing says so in its own words.** Every writer (v1, v2, with strips,
 *     with strips-and-password, streamed, and through the worker's encrypt and
 *     encrypt-stream) keeps the typed code and says that no backup was made and
 *     to lower the memory setting, not the reading sentence; nothing reaches the
 *     sink.
 *  9. **The rehearsal** lets that one failure through in the crypto core's own
 *     words and keeps its "check the strips" text for every other.
 * 10. **The Audio tab** has no Memory setting, so it says the same failure
 *     without "lower the Memory setting under Advanced". The whole choice of
 *     text lives in one pure helper that returns the final message for every
 *     case (a carrier problem, the lack of memory, any other typed error, and
 *     anything else), is tested with the real typed error, and is checked to
 *     answer the lack of memory before any typed error is shown as it is.
 * 11. **A v1 container has one password**, so its sentence does not speak of
 *     "ways in"; the v2 one still does.
 * 12. **PBKDF2 contributes no memory on v2, even when it raises the typed error
 *     itself.** The file is still not reported as a lack of memory for a slot
 *     that declares none, and a PBKDF2 slot ahead of an Argon2id slot that
 *     cannot allocate does not hide that report: the Argon2id slot's own MiB is
 *     named. What this holds is the number the reader takes from a slot (zero
 *     for PBKDF2, never a non-number), not the classifier, which cannot be
 *     reached alone on v2 because that number guards it.
 *
 * The allocator cannot be made to fail on demand, so hash-wasm's `argon2id` is
 * wrapped by a shim, and wrapped the way the library behaves: it checks the
 * parameters first and only then takes memory, so a pair it refuses still
 * reaches the library's own refusal. A shim that threw for everything would
 * make check 4 vacuous. The real library under a real memory limit is exercised
 * by hand (see the S-08 notes in the commit), because the V8 flag that does it
 * is not something to depend on in CI.
 */
import esbuild from "esbuild";
import { createRequire } from "node:module";
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join } from "node:path";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";

const HERE = dirname(fileURLToPath(import.meta.url));
const LIB = join(HERE, "..", "src", "lib");
const OUT = mkdtempSync(join(tmpdir(), "kdf-memory-"));
const require = createRequire(import.meta.url);

let failed = 0;
let passed = 0;
const ok = (cond, msg, detail = "") => {
  if (!cond) { console.error("FAIL:", msg, detail); failed++; }
  else { console.log("ok   ", msg); passed++; }
};

// ---------------------------------------------------------------------------
// The shim. `globalThis.__argon2Fault` is null (the real library) or
// `{ make(): Error }`, applied only to parameters the library would accept.
// ---------------------------------------------------------------------------
globalThis.__argon2Fault = null;
globalThis.__argon2Calls = 0;
const REAL_HASH_WASM = require.resolve("hash-wasm");
const faultingArgon2 = {
  name: "faulting-argon2",
  setup(build) {
    build.onResolve({ filter: /^hash-wasm$/ }, () => ({ path: "hash-wasm-faulting", namespace: "shim" }));
    build.onLoad({ filter: /.*/, namespace: "shim" }, () => ({
      contents:
        `import * as real from ${JSON.stringify(REAL_HASH_WASM)};\n` +
        `export * from ${JSON.stringify(REAL_HASH_WASM)};\n` +
        `export async function argon2id(options) {\n` +
        `  globalThis.__argon2Calls++;\n` +
        `  const fault = globalThis.__argon2Fault;\n` +
        `  if (fault && options.memorySize >= 8 * options.parallelism) throw fault.make();\n` +
        `  return real.argon2id(options);\n` +
        `}\n`,
      resolveDir: LIB,
      loader: "js",
    }));
  },
};

// The shipping worker, loaded as-is with a stand-in `self`, in the same bundle
// as the library so both share one module instance (and one shim).
let handler = null;
const posted = [];
globalThis.self = {
  addEventListener: (_type, h) => { handler = h; },
  postMessage: (message) => { posted.push(message); },
};
const outfile = join(OUT, "kdf-memory.mjs");
await esbuild.build({
  stdin: {
    contents: `import "./crypto-worker";
      export {
        encryptData, decryptData, KdfId, CipherId, isUserFacingError, KeymakerError, isKdfAllocationFailure,
        encryptContainer, encryptContainerWithSlots, encryptContainerWithSharesRequired, encryptContainerToSink,
      } from "./keymaker-crypto";
      export { rehearsalFailureMessage } from "../components/encryptor/rehearsal-message";
      export { audioPackFailureMessage, AUDIO_PACK_GENERIC_MESSAGE } from "../components/audio-pack-message";
      export { AudioStegoError } from "./audio-stego";
      export { kdfMemoryUnavailable, DEFAULT_ARGON2ID } from "./keymaker-crypto";
      export {
        encryptKeym2WithSlots, decryptKeym2, keym2SlotTableOffset, keym2SlotLen, keym2SlotCountOffset,
        KEYM2_VERSION_V2, KEYM2_VERSION_V3,
      } from "./keym-v2";`,
    resolveDir: LIB, loader: "ts", sourcefile: "kdf-memory.ts",
  },
  bundle: true, format: "esm", platform: "node", outfile, logLevel: "warning", plugins: [faultingArgon2],
});
const m = await import(pathToFileURL(outfile).href);

let nextId = 0;
async function send(req) {
  posted.length = 0;
  await handler({ data: { id: ++nextId, ...req } });
  return posted[0];
}

// The page probes the worker before it sends any work, and the probe runs the
// worker's startup self-test (roadmap 10.2). Its own Argon2id and HKDF calls
// are not what this file is about, so probe first, as the page does.
{
  const pong = await send({ op: "ping" });
  ok(pong?.ok === true && pong.selfTest?.ok === true, "the worker passed its startup self-test", JSON.stringify(pong?.selfTest));
}

const enc = new TextEncoder();
const PASSWORD = "synthetic kdf-memory password 51c2";
const PLAINTEXT = "synthetic kdf-memory payload: a slot the device could not try";
const ab = (u) => u.slice().buffer;
const ARGON = { kdf: m.KdfId.ARGON2ID, params: { timeCost: 2, memoryKiB: 19 * 1024, parallelism: 1 } };
const OPTS = { kdf: ARGON, cipher: m.CipherId.AES_256_GCM };

// The wordings of an allocation failure that were actually observed, from hash-wasm
// 4.13.0 on Node 22 (see isKdfAllocationFailure), plus one for an engine that does not
// use RangeError. Each must be recognised.
const ALLOCATION_FAILURES = {
  "RangeError: Invalid typed array length": () => new RangeError("Invalid typed array length: 268436480"),
  "RangeError: WebAssembly.instantiate(): Out of memory": () =>
    new RangeError("WebAssembly.instantiate(): Out of memory: Cannot allocate Wasm memory for new instance"),
  "plain Error that says it ran out of memory": () => new Error("Out of memory: cannot allocate wasm memory"),
};
// Failures that must NOT be read as a lack of memory.
const NOT_MEMORY = {
  "hash-wasm's parameter refusal": () => new Error("Memory size should be at least 8 * parallelism."),
  "a stack overflow (also a RangeError)": () => new RangeError("Maximum call stack size exceeded"),
  "an unrelated exception": () => new Error("boom"),
  "a WebAssembly bounds trap": () => new Error("memory access out of bounds"),
};

const withFault = async (make, fn) => {
  globalThis.__argon2Fault = make ? { make } : null;
  try { return await fn(); } finally { globalThis.__argon2Fault = null; }
};
const attempt = async (fn) => {
  try { return { opened: await fn() }; } catch (error) { return { error }; }
};
const isMemoryError = (r, mib) =>
  r.error instanceof m.KeymakerError && r.error.code === "kdf-memory-unavailable" &&
  (mib === undefined || r.error.message.includes(`${mib} MiB`));
const isGeneric = (r) =>
  r.error !== undefined && !(r.error instanceof m.KeymakerError) && /^Decryption failed/.test(r.error.message);
// The reading sentence: what was entered could not be fully checked here. Not "not
// tested" (false when another slot ran and rejected it), and no verdict on either.
const neverBlamesThePassword = (r) =>
  r.error !== undefined && /could not be fully checked/.test(r.error.message) &&
  /does not mean it is wrong/.test(r.error.message) &&
  !/not tested|may be incorrect|corrupted|Decryption failed/i.test(r.error.message);
// The writing sentence: no backup was made, and what to change. Not the reading one.
const isWriteMemoryError = (r, mib) =>
  r.error instanceof m.KeymakerError && r.error.code === "kdf-memory-unavailable" &&
  r.error.message.includes(`${mib} MiB`) && /no backup was made/.test(r.error.message) &&
  /Lower the Memory setting/.test(r.error.message) &&
  !/fully checked|not tested|check a password|ways in/.test(r.error.message);
const text = (u8) => new TextDecoder().decode(u8);

// ---------------------------------------------------------------------------
// Containers, written under the real KDF.
// ---------------------------------------------------------------------------
const v1 = await m.encryptData(ab(enc.encode(PLAINTEXT)), PASSWORD, null, OPTS);
const single = await m.encryptKeym2WithSlots(enc.encode(PLAINTEXT), PASSWORD, null, OPTS, {});
// Slot 0 is the Argon2id passphrase slot; slot 1 opens with two of the three strips.
const shared = await m.encryptKeym2WithSlots(enc.encode(PLAINTEXT), PASSWORD, null, OPTS, {
  shamir: { threshold: 2, count: 3 },
});
const strips = shared.shares.slice(0, 2);

// ---------------------------------------------------------------------------
// 1. Typed, on both paths, for either password.
// ---------------------------------------------------------------------------
for (const [name, make] of Object.entries(ALLOCATION_FAILURES)) {
  await withFault(make, async () => {
    const calls = globalThis.__argon2Calls;
    const v1Right = await attempt(() => m.decryptData(v1.slice(0), PASSWORD, null));
    ok(isMemoryError(v1Right, 19) && neverBlamesThePassword(v1Right) && globalThis.__argon2Calls > calls,
       `v1, ${name}: kdf-memory-unavailable naming 19 MiB, and the password is not blamed`,
       String(v1Right.error?.message ?? "opened"));
    const v1Wrong = await attempt(() => m.decryptData(v1.slice(0), "not the password", null));
    ok(isMemoryError(v1Wrong, 19), `v1, ${name}: the same answer for a wrong password (no oracle)`,
       String(v1Wrong.error?.message ?? "opened"));

    const v2Right = await attempt(() => m.decryptKeym2(single.container, PASSWORD, null));
    ok(isMemoryError(v2Right, 19) && neverBlamesThePassword(v2Right),
       `v2, ${name}: kdf-memory-unavailable naming 19 MiB, and the password is not blamed`,
       String(v2Right.error?.message ?? "opened"));
    const v2Wrong = await attempt(() => m.decryptKeym2(single.container, "not the password", null));
    ok(isMemoryError(v2Wrong, 19), `v2, ${name}: the same answer for a wrong password (no oracle)`,
       String(v2Wrong.error?.message ?? "opened"));
  });
}

// ---------------------------------------------------------------------------
// 2. Still a walk: a second slot opens it.
// ---------------------------------------------------------------------------
await withFault(ALLOCATION_FAILURES["RangeError: Invalid typed array length"], async () => {
  const viaStrips = await attempt(() => m.decryptKeym2(shared.container, PASSWORD, null, strips));
  ok(viaStrips.opened !== undefined && text(viaStrips.opened.data) === PLAINTEXT,
     "v2, slot 0 cannot allocate: the container still opens through slot 1 (strips)",
     String(viaStrips.error?.message ?? ""));
  ok(viaStrips.opened?.slot?.slotType === 0x02,
     "...and it was the strips' slot that opened it, not the one that could not be tried",
     String(viaStrips.opened?.slot?.slotType));
  const wrongPasswordButStrips = await attempt(() => m.decryptKeym2(shared.container, "not the password", null, strips));
  ok(wrongPasswordButStrips.opened !== undefined && text(wrongPasswordButStrips.opened.data) === PLAINTEXT,
     "...whatever the password field holds",
     String(wrongPasswordButStrips.error?.message ?? ""));
  const passwordOnly = await attempt(() => m.decryptKeym2(shared.container, PASSWORD, null));
  ok(isMemoryError(passwordOnly, 19),
     "v2, slot 0 cannot allocate and nothing else is offered: reported only once the table is exhausted",
     String(passwordOnly.error?.message ?? "opened"));
});

// ---------------------------------------------------------------------------
// 3. Still a failure, with memory available.
// ---------------------------------------------------------------------------
{
  const wrongV1 = await attempt(() => m.decryptData(v1.slice(0), "not the password", null));
  ok(isGeneric(wrongV1),
     "v1, memory available: a wrong password is the ordinary generic failure, untyped",
     String(wrongV1.error?.message ?? "opened"));
  const wrongV2 = await attempt(() => m.decryptKeym2(single.container, "not the password", null));
  ok(isGeneric(wrongV2), "v2, memory available: a wrong password is the ordinary generic failure, untyped",
     String(wrongV2.error?.message ?? "opened"));
  const rightV1 = await attempt(() => m.decryptData(v1.slice(0), PASSWORD, null));
  ok(rightV1.opened !== undefined, "v1, memory available: the right password opens it", String(rightV1.error?.message ?? ""));
  const rightV2 = await attempt(() => m.decryptKeym2(single.container, PASSWORD, null));
  ok(rightV2.opened !== undefined && text(rightV2.opened.data) === PLAINTEXT,
     "v2, memory available: the right password opens it", String(rightV2.error?.message ?? ""));
}

// ---------------------------------------------------------------------------
// 4. Not over-claimed. These stay ordinary, skipped slots.
// ---------------------------------------------------------------------------
for (const [name, make] of Object.entries(NOT_MEMORY)) {
  await withFault(make, async () => {
    const v2 = await attempt(() => m.decryptKeym2(single.container, PASSWORD, null));
    ok(isGeneric(v2), `v2, ${name}: an ordinary failure, not a lack of memory`, String(v2.error?.message ?? "opened"));
    const v1r = await attempt(() => m.decryptData(v1.slice(0), PASSWORD, null));
    ok(v1r.error !== undefined && !(v1r.error instanceof m.KeymakerError),
       `v1, ${name}: an ordinary failure, not a lack of memory`, String(v1r.error?.message ?? "opened"));
    const viaStrips = await attempt(() => m.decryptKeym2(shared.container, PASSWORD, null, strips));
    ok(viaStrips.opened !== undefined, `v2, ${name}: the slot is skipped and a later slot still opens it`,
       String(viaStrips.error?.message ?? ""));
  });
}
ok(Object.values(ALLOCATION_FAILURES).every((make) => m.isKdfAllocationFailure(make())) &&
   Object.values(NOT_MEMORY).every((make) => !m.isKdfAllocationFailure(make())) &&
   !m.isKdfAllocationFailure("a string") && !m.isKdfAllocationFailure(undefined),
   "the classifier recognises exactly the allocation failures");

// PBKDF2 raising what an allocation failure raises. The shim above is never reached for a
// PBKDF2 slot, so it cannot show that the classification belongs to Argon2id alone; this
// can, by making WebCrypto's PBKDF2 throw a RangeError of the same wording.
{
  const subtle = globalThis.crypto.subtle;
  const realDeriveBits = subtle.deriveBits.bind(subtle);
  const pb1 = await m.encryptData(ab(enc.encode(PLAINTEXT)), PASSWORD, null,
    { kdf: { kdf: m.KdfId.PBKDF2, params: { iterations: 1000 } }, cipher: m.CipherId.AES_256_GCM, enforceWritePolicy: false });
  const pb2 = (await m.encryptKeym2WithSlots(enc.encode(PLAINTEXT), PASSWORD, null,
    { kdf: { kdf: m.KdfId.PBKDF2, params: { iterations: 1000 } }, cipher: m.CipherId.AES_256_GCM, enforceWritePolicy: false }, {})).container;
  Object.defineProperty(subtle, "deriveBits", {
    configurable: true,
    value: (algorithm, ...rest) => {
      if (algorithm?.name === "PBKDF2") throw new RangeError("Invalid typed array length: 268436480");
      return realDeriveBits(algorithm, ...rest);
    },
  });
  try {
    const v1pb = await attempt(() => m.decryptData(pb1.slice(0), PASSWORD, null));
    ok(v1pb.error !== undefined && !(v1pb.error instanceof m.KeymakerError) && /^Decryption failed/.test(v1pb.error.message),
       "v1, a RangeError raised by PBKDF2: an ordinary failure, never a lack of memory", String(v1pb.error?.message ?? "opened"));
    const v2pb = await attempt(() => m.decryptKeym2(pb2, PASSWORD, null));
    ok(isGeneric(v2pb), "v2, a RangeError raised by PBKDF2: an ordinary failure, never a lack of memory",
       String(v2pb.error?.message ?? "opened"));
  } finally {
    delete subtle.deriveBits;
  }
  // The same slot raising the typed error itself. Nothing in the shipping code makes PBKDF2
  // do that, so this is what holds the reader's own Argon2id-only gate: with only the
  // classifier guarding, the typed error would be believed and the whole file reported as a
  // lack of memory, for a slot that declares none.
  Object.defineProperty(subtle, "deriveBits", {
    configurable: true,
    value: (algorithm, ...rest) => {
      if (algorithm?.name === "PBKDF2") throw m.kdfMemoryUnavailable(1024, "check");
      return realDeriveBits(algorithm, ...rest);
    },
  });
  try {
    const v2typed = await attempt(() => m.decryptKeym2(pb2, PASSWORD, null));
    ok(isGeneric(v2typed), "v2, a typed lack-of-memory error raised by a PBKDF2 slot: still an ordinary failure",
       String(v2typed.error?.message ?? "opened"));
  } finally {
    delete subtle.deriveBits;
  }
  const back = await attempt(() => m.decryptKeym2(pb2, PASSWORD, null));
  ok(back.opened !== undefined, "...and with PBKDF2 restored the container opens", String(back.error?.message ?? ""));
}

// A slot the library itself refuses (memory_kib < 8 x parallelism: the F6 pair,
// six rewritten bytes in slot 0) while the fault is armed. The shim lets the
// library see it first, as the real thing does, so this is the refusal and not
// the allocation.
{
  const bent = new Uint8Array(shared.container);
  const slot0 = m.keym2SlotTableOffset(bent[4]);
  const dv = new DataView(bent.buffer, bent.byteOffset, bent.byteLength);
  dv.setUint16(slot0 + 40, 1, false); // time_cost
  dv.setUint32(slot0 + 42, 1, false); // memory_kib
  bent[slot0 + 46] = 8;               // parallelism: 1 < 8 x 8
  await withFault(ALLOCATION_FAILURES["RangeError: Invalid typed array length"], async () => {
    const viaStrips = await attempt(() => m.decryptKeym2(bent, PASSWORD, null, strips));
    ok(viaStrips.opened !== undefined && text(viaStrips.opened.data) === PLAINTEXT,
       "an illegal-parameter slot is still skipped, with the fault armed: slot 1 opens it",
       String(viaStrips.error?.message ?? ""));
    const passwordOnly = await attempt(() => m.decryptKeym2(bent, PASSWORD, null));
    ok(isGeneric(passwordOnly),
       "an illegal-parameter slot is still the ordinary failure, not a lack of memory, with the fault armed",
       String(passwordOnly.error?.message ?? "opened"));
  });
}

// ---------------------------------------------------------------------------
// 5. The largest need is named. Two Argon2id passphrase slots (the app cannot
//    write that, the container allows it): slot 1 is slot 0's record with a
//    larger memory_kib, which cannot open anything but is attempted all the same.
// ---------------------------------------------------------------------------
{
  const base = (await m.encryptKeym2WithSlots(enc.encode(PLAINTEXT), PASSWORD, null, OPTS, {}, m.KEYM2_VERSION_V2)).container;
  const width = m.keym2SlotLen(m.CipherId.AES_256_GCM);
  const table = m.keym2SlotTableOffset(base[4]);
  const second = base.slice(table, table + width);
  new DataView(second.buffer, second.byteOffset, second.byteLength).setUint32(42, 32 * 1024, false);
  const two = new Uint8Array(base.length + width);
  two.set(base.subarray(0, table + width), 0);
  two.set(second, table + width);
  two.set(base.subarray(table + width), table + 2 * width);
  two[m.keym2SlotCountOffset(base[4])] = 2;

  const clean = await attempt(() => m.decryptKeym2(two, PASSWORD, null));
  ok(clean.opened !== undefined && text(clean.opened.data) === PLAINTEXT,
     "the two-slot container is sound: slot 0 opens it when memory is available", String(clean.error?.message ?? ""));
  await withFault(ALLOCATION_FAILURES["RangeError: Invalid typed array length"], async () => {
    const r = await attempt(() => m.decryptKeym2(two, PASSWORD, null));
    ok(isMemoryError(r, 32), "two slots cannot allocate: the larger need (32 MiB) is the one named", String(r.error?.message ?? "opened"));
  });
  // The same two records with the larger one FIRST. Every fixture that puts the larger
  // slot last is passed by a reader that keeps the last failure instead of the largest.
  const twoLargestFirst = two.slice();
  const dvFirst = new DataView(twoLargestFirst.buffer, twoLargestFirst.byteOffset, twoLargestFirst.byteLength);
  dvFirst.setUint32(table + 42, 32 * 1024, false);
  dvFirst.setUint32(table + width + 42, 19 * 1024, false);
  await withFault(ALLOCATION_FAILURES["RangeError: Invalid typed array length"], async () => {
    const r = await attempt(() => m.decryptKeym2(twoLargestFirst, PASSWORD, null));
    ok(isMemoryError(r, 32),
       "two slots cannot allocate, the larger FIRST: the larger need (32 MiB) is still the one named",
       String(r.error?.message ?? "opened"));
  });

  // -------------------------------------------------------------------------
  // 7. Precedence. A slot that unwrapped proves the secret right for it.
  // -------------------------------------------------------------------------
  const flipLast = (u8) => { const c = u8.slice(); c[c.length - 1] ^= 1; return c; };
  const appendSlot = (container, record) => {
    const w = record.length;
    const t = m.keym2SlotTableOffset(container[4]);
    const out = new Uint8Array(container.length + w);
    out.set(container.subarray(0, t + w), 0);
    out.set(record, t + w);
    out.set(container.subarray(t + w), t + 2 * w);
    out[m.keym2SlotCountOffset(container[4])] = 2;
    return out;
  };
  const PBKDF2_OPTS = {
    kdf: { kdf: m.KdfId.PBKDF2, params: { iterations: 1000 } },
    cipher: m.CipherId.AES_256_GCM,
    enforceWritePolicy: false,
  };
  const pbBase = (await m.encryptKeym2WithSlots(enc.encode(PLAINTEXT), PASSWORD, null, PBKDF2_OPTS, {}, m.KEYM2_VERSION_V2)).container;
  // Slot 0 is this container's PBKDF2 passphrase slot; slot 1 is an Argon2id record from
  // another container, which cannot unwrap here but whose KDF is run (and fails) all the same.
  const mixed = appendSlot(pbBase, second);
  const mixedBad = appendSlot(flipLast(pbBase), second);
  const sharedBad = flipLast(shared.container);
  const KIND = ALLOCATION_FAILURES["RangeError: Invalid typed array length"];
  await withFault(KIND, async () => {
    const intact = await attempt(() => m.decryptKeym2(mixed, PASSWORD, null));
    ok(intact.opened !== undefined && text(intact.opened.data) === PLAINTEXT,
       "precedence: an intact container whose slot 0 unwraps opens, with a later slot unable to allocate",
       String(intact.error?.message ?? ""));
    const slot0Unwraps = await attempt(() => m.decryptKeym2(mixedBad, PASSWORD, null));
    ok(isGeneric(slot0Unwraps),
       "precedence: slot 0 unwraps, the payload is damaged, slot 1 cannot allocate: the ordinary failure, not a lack of memory",
       String(slot0Unwraps.error?.message ?? "opened"));
    const slot1Unwraps = await attempt(() => m.decryptKeym2(sharedBad, PASSWORD, null, strips));
    ok(isGeneric(slot1Unwraps),
       "precedence: slot 0 cannot allocate, slot 1 unwraps through the strips, the payload is damaged: the ordinary failure",
       String(slot1Unwraps.error?.message ?? "opened"));
    const nothingUnwrapped = await attempt(() => m.decryptKeym2(sharedBad, PASSWORD, null));
    ok(isMemoryError(nothingUnwrapped, 19),
       "precedence: the same damaged container, but the secret reaches only the slot that cannot run: still a lack of memory",
       String(nothingUnwrapped.error?.message ?? "opened"));
  });

  // A PBKDF2 slot that raises the typed error itself, ahead of an Argon2id slot that cannot
  // allocate. The PBKDF2 slot declares no memory, so it must add none: a non-number taken from
  // it would win Math.max silently and the Argon2id slot's lack of memory would go unreported.
  {
    const subtle = globalThis.crypto.subtle;
    const realDeriveBits = subtle.deriveBits.bind(subtle);
    Object.defineProperty(subtle, "deriveBits", {
      configurable: true,
      value: (algorithm, ...rest) => {
        if (algorithm?.name === "PBKDF2") throw m.kdfMemoryUnavailable(1024, "check");
        return realDeriveBits(algorithm, ...rest);
      },
    });
    try {
      await withFault(KIND, async () => {
        const after = await attempt(() => m.decryptKeym2(mixedBad, PASSWORD, null));
        ok(isMemoryError(after, 32) && !/about 1 MiB/.test(after.error.message),
           "a PBKDF2 slot that raises the typed error, then an Argon2id slot that cannot allocate: the Argon2id slot's own 32 MiB is reported",
           String(after.error?.message ?? "opened"));
        const damaged = await attempt(() => m.decryptKeym2(mixed, PASSWORD, null));
        ok(isMemoryError(damaged, 32),
           "...and the same for the intact container, where the PBKDF2 slot cannot open it either", String(damaged.error?.message ?? "opened"));
      });
    } finally {
      delete subtle.deriveBits;
    }
  }
}

// ---------------------------------------------------------------------------
// 6. Across the worker boundary, which is what the page shows.
// ---------------------------------------------------------------------------
await withFault(ALLOCATION_FAILURES["RangeError: Invalid typed array length"], async () => {
  for (const [label, data] of [["v1", v1.slice(0)], ["v2", ab(single.container)]]) {
    const res = await send({ op: "decrypt", data, password: PASSWORD, keyFile: null });
    ok(res?.ok === false && res.code === "kdf-memory-unavailable" && /could not be fully checked/.test(res.message) &&
       !/not tested|may be incorrect|corrupted|Decryption failed/i.test(res.message),
       `the worker answers a ${label} decrypt with the typed code and a message that does not blame the password`,
       JSON.stringify(res));
  }
});
{
  const res = await send({ op: "decrypt", data: ab(single.container), password: "not the password", keyFile: null });
  ok(res?.ok === false && res.code === null && res.message === "Decryption failed.",
     "the worker still answers a wrong password with no code and the generic message", JSON.stringify(res));
}

// ---------------------------------------------------------------------------
// 8. Writing. The same failure while *making* a backup says so in its own words.
// ---------------------------------------------------------------------------
{
  const data = () => ab(enc.encode(PLAINTEXT));
  const file = () => new Blob([enc.encode(PLAINTEXT)]);
  const sinkWrites = [];
  const sink = { write: async (bytes) => { sinkWrites.push(bytes.length); } };
  const writers = {
    "v1 encryptData": () => m.encryptData(data(), PASSWORD, null, OPTS),
    "v2 encryptKeym2WithSlots, one slot": () => m.encryptKeym2WithSlots(enc.encode(PLAINTEXT), PASSWORD, null, OPTS, {}),
    "v2 encryptKeym2WithSlots, with strips": () =>
      m.encryptKeym2WithSlots(enc.encode(PLAINTEXT), PASSWORD, null, OPTS, { shamir: { threshold: 2, count: 3 } }),
    "encryptContainer": () => m.encryptContainer(data(), PASSWORD, null, OPTS),
    "encryptContainerWithSlots, with strips": () =>
      m.encryptContainerWithSlots(data(), PASSWORD, null, OPTS, { shamir: { threshold: 2, count: 3 } }),
    "encryptContainerWithSharesRequired (password and strips)": () =>
      m.encryptContainerWithSharesRequired(data(), PASSWORD, null, OPTS, 2, 3),
    "encryptContainerToSink (streamed)": () => m.encryptContainerToSink(file(), PASSWORD, null, OPTS, {}, sink),
  };
  for (const [wording, make] of Object.entries(ALLOCATION_FAILURES)) {
    for (const [name, write] of Object.entries(writers)) {
      sinkWrites.length = 0;
      await withFault(make, async () => {
        const r = await attempt(write);
        ok(isWriteMemoryError(r, 19), `${name}, ${wording}: kdf-memory-unavailable, written for a write (no backup made, lower the setting)`,
           String(r.error?.message ?? "opened"));
      });
      if (name.includes("Sink")) ok(sinkWrites.length === 0, `${name}, ${wording}: nothing reached the sink`, String(sinkWrites));
    }
  }
  // An unrelated failure is still the writers' own generic one.
  await withFault(NOT_MEMORY["an unrelated exception"], async () => {
    const r1 = await attempt(writers["v1 encryptData"]);
    ok(r1.error !== undefined && !(r1.error instanceof m.KeymakerError) && /^Encryption failed/.test(r1.error.message),
       "v1 encryptData, an unrelated failure: still 'Encryption failed. Please try again.'", String(r1.error?.message ?? "opened"));
    const r2 = await attempt(writers["encryptContainer"]);
    ok(r2.error !== undefined && !(r2.error instanceof m.KeymakerError) && /^Encryption failed/.test(r2.error.message),
       "encryptContainer, an unrelated failure: still 'Encryption failed. Please try again.'", String(r2.error?.message ?? "opened"));
  });
  // And with memory available every one of them writes.
  for (const [name, write] of Object.entries(writers)) {
    const r = await attempt(write);
    ok(r.opened !== undefined, `${name}: with memory available it writes`, String(r.error?.message ?? ""));
  }

  // Through the worker, which is what the page calls: the typed code and the writing
  // sentence cross the boundary, and the stream carries no chunk before it.
  const workerRequests = {
    "encrypt": { op: "encrypt", data: data(), password: PASSWORD, keyFile: null, options: OPTS },
    "encrypt with strips": { op: "encrypt", data: data(), password: PASSWORD, keyFile: null, options: OPTS, shamir: { threshold: 2, count: 3 } },
    "encrypt with password and strips": { op: "encrypt", data: data(), password: PASSWORD, keyFile: null, options: OPTS, shamir: { threshold: 2, count: 3, withPassword: true } },
    "encrypt-stream": { op: "encrypt-stream", file: file(), password: PASSWORD, keyFile: null, options: OPTS },
    "encrypt-stream with strips": { op: "encrypt-stream", file: file(), password: PASSWORD, keyFile: null, options: OPTS, shamir: { threshold: 2, count: 3 } },
  };
  for (const [name, req] of Object.entries(workerRequests)) {
    await withFault(ALLOCATION_FAILURES["RangeError: Invalid typed array length"], async () => {
      posted.length = 0;
      await handler({ data: { id: ++nextId, ...req } });
      const res = posted[posted.length - 1];
      ok(res?.ok === false && res.code === "kdf-memory-unavailable" && /no backup was made/.test(res.message) &&
         /Lower the Memory setting/.test(res.message) && !/fully checked|not tested/.test(res.message) &&
         !posted.some((x) => x.op === "chunk"),
         `the worker's ${name} answers with the typed code and the writing sentence, and posts no chunk`, JSON.stringify(res));
    });
    await withFault(NOT_MEMORY["an unrelated exception"], async () => {
      posted.length = 0;
      await handler({ data: { id: ++nextId, ...req } });
      const res = posted[posted.length - 1];
      ok(res?.ok === false && res.code === null && res.message === "Processing failed. Please try again.",
         `the worker's ${name}, an unrelated failure: no code, the generic message`, JSON.stringify(res));
    });
  }
}

// ---------------------------------------------------------------------------
// 9. The rehearsal's failure text. What it says for the typed error is the core's
//    own message; every other failure keeps "check the strips".
// ---------------------------------------------------------------------------
{
  const real = await withFault(ALLOCATION_FAILURES["RangeError: Invalid typed array length"], () =>
    attempt(() => m.decryptKeym2(single.container, PASSWORD, null)));
  ok(isMemoryError(real, 19), "(the failure the rehearsal would get, from the real reader)");
  const said = m.rehearsalFailureMessage(real.error, 2, 3, false);
  ok(said === real.error.message && !/These strips did not open/.test(said),
     "the rehearsal shows the lack-of-memory message as it is, and does not tell the person to re-read the sheet", said);
  const strip = m.rehearsalFailureMessage(new Error("Decryption failed."), 2, 3, false);
  ok(/^These strips did not open the backup\./.test(strip) && /at least 2 of the 3 are here\.$/.test(strip),
     "any other failure keeps the 'check each strip' text", strip);
  const stripPw = m.rehearsalFailureMessage(new Error("x"), 2, 3, true);
  ok(/the password is the one you set\.$/.test(stripPw), "...with the password clause when the backup needs one", stripPw);
  const otherTyped = m.rehearsalFailureMessage(new m.KeymakerError("invalid-input", "some other typed message"), 2, 3, undefined);
  ok(/^These strips did not open the backup\./.test(otherTyped),
     "a different typed error is not shown in place of the strips text", otherTyped);
}

// ---------------------------------------------------------------------------
// 10. The Audio tab. It seals with fixed defaults and shows no Memory control.
// ---------------------------------------------------------------------------
{
  const AUDIO_KIB = m.DEFAULT_ARGON2ID.memoryKiB;
  const failure = await withFault(ALLOCATION_FAILURES["RangeError: Invalid typed array length"], () =>
    attempt(() => m.encryptData(ab(enc.encode(PLAINTEXT)), PASSWORD, null, OPTS)));
  ok(isWriteMemoryError(failure, 19), "(the failure the Audio tab would get from the worker's writer)");
  const said = m.audioPackFailureMessage(failure.error, AUDIO_KIB);
  const mib = Math.ceil(AUDIO_KIB / 1024);
  ok(typeof said === "string" && said.includes(`${mib} MiB`) && /nothing was sealed/.test(said) &&
     /another device/.test(said),
     "the Audio tab says what was needed, that nothing was sealed, and to try another device", String(said));
  ok(typeof said === "string" && !/Lower the Memory|Memory setting|Advanced|lower the|setting/i.test(said) &&
     !/fully checked|not tested|ways in|no backup was made/.test(said),
     "...and does not send the person to a Memory setting the tab does not have", String(said));
  ok(said !== failure.error.message, "...which differs from the main tab's writing sentence", String(said));
  // The helper decides the whole message now, so each case is held to the final text.
  ok(said === m.kdfMemoryUnavailable(AUDIO_KIB, "write-fixed").message,
     "the real typed failure gets exactly the fixed-setting sentence, not the core's own text", String(said));
  ok(m.audioPackFailureMessage(new m.AudioStegoError("This audio file is too short."), AUDIO_KIB) === "This audio file is too short.",
     "a carrier problem keeps its own text");
  ok(m.audioPackFailureMessage(new m.KeymakerError("invalid-input", "another typed message"), AUDIO_KIB) === "another typed message",
     "any other typed error is shown as it is");
  ok(m.audioPackFailureMessage(new Error("Encryption failed."), AUDIO_KIB) === m.AUDIO_PACK_GENERIC_MESSAGE &&
     m.audioPackFailureMessage(undefined, AUDIO_KIB) === m.AUDIO_PACK_GENERIC_MESSAGE &&
     m.audioPackFailureMessage("a string", AUDIO_KIB) === m.AUDIO_PACK_GENERIC_MESSAGE,
     "anything else is the generic line");
  // The order is the point: a typed error is "user facing" too, and showing it as it is would put
  // the core's "Lower the Memory setting under Advanced" back in front of a tab with no such setting.
  ok(!/Memory setting|Advanced/.test(m.audioPackFailureMessage(failure.error, AUDIO_KIB)),
     "...and the typed lack of memory is answered before any typed error is shown as it is");
  // The main tab keeps its advice: the sentence above is the Audio tab's alone.
  ok(isWriteMemoryError(failure, 19) && /Lower the Memory setting under Advanced/.test(failure.error.message),
     "the main tab's writing sentence still points at the Memory setting under Advanced", failure.error.message);
}

// The tab's catch has to do nothing but display it: the choice is made in the helper above, and
// a catch that tested the error itself first would bring the wrong advice back. The component
// cannot be loaded here (it is a client component), so this reads its source, which is weaker than
// running it and is said to be.
{
  const tab = readFileSync(join(HERE, "..", "src", "components", "audio-stego-tool.tsx"), "utf8");
  const at = tab.indexOf('title: "Could not pack the secret"');
  const catchBlock = tab.slice(tab.lastIndexOf("} catch (e) {", at), at);
  ok(/from "@\/components\/audio-pack-message"/.test(tab) &&
     /const description = audioPackFailureMessage\(e, OPTIONS\.kdf\.params\.memoryKiB\);/.test(catchBlock) &&
     !/isUserFacingError|\be\.message|instanceof/.test(catchBlock),
     "the Audio tab's pack catch only displays what the helper returns, with the memory it seals with (source check)");
}

// ---------------------------------------------------------------------------
// 11. A v1 container has one password; a v2 slot table has ways in.
// ---------------------------------------------------------------------------
await withFault(ALLOCATION_FAILURES["RangeError: Invalid typed array length"], async () => {
  const one = await attempt(() => m.decryptData(v1.slice(0), PASSWORD, null));
  ok(isMemoryError(one, 19) && neverBlamesThePassword(one) && /to open,/.test(one.error.message) &&
     !/ways in/.test(one.error.message),
     "v1: the sentence does not speak of ways in, and still names 19 MiB and blames nothing", String(one.error?.message));
  const many = await attempt(() => m.decryptKeym2(single.container, PASSWORD, null));
  ok(isMemoryError(many, 19) && /at least one of its ways in/.test(many.error.message),
     "v2: the sentence still speaks of at least one of its ways in", String(many.error?.message));
});

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
