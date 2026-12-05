#!/usr/bin/env node
/**
 * Argon2id that cannot get its memory is not a wrong password (finding S-08,
 * FORMAT-V2-DESIGN.md section 6.2).
 *
 * A slot may legally declare 256 MiB of Argon2id memory. On a phone, or in a
 * tab whose WebAssembly memory will not grow that far, hash-wasm throws instead
 * of deriving, and the readers used to swallow that and report the generic
 * failure. The owner then retyped a correct password, or discarded a sound
 * backup. This holds the fix to six things:
 *
 *  1. **Typed.** An allocation failure from Argon2id, in either wording seen in
 *     the wild, surfaces as `kdf-memory-unavailable` on the v1 path and on the
 *     v2 path, for the right password and for a wrong one alike (it is not an
 *     oracle), naming the memory the container declares, saying the password
 *     was not tested, and never saying the password may be incorrect.
 *  2. **Still a walk.** A v2 container whose first slot cannot be allocated
 *     still opens through its second slot.
 *  3. **Still a failure.** With memory available, a wrong password gives the
 *     ordinary generic failure, and the right one opens.
 *  4. **Not over-claimed.** A slot the library refuses on its parameters (the
 *     "Memory size should be" refusal), a stack overflow that happens to be a
 *     RangeError, and an unrelated exception are all still ordinary, skipped
 *     slots, so a refused slot reads like a wrong password exactly as before.
 *  5. **The largest need is named** when several slots fail.
 *  6. **Across the worker boundary.** The shipping worker answers with the typed
 *     code and the message, which is what the page shows; it does not collapse
 *     it to "Decryption failed.".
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
import { mkdtempSync } from "node:fs";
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
      export { encryptData, decryptData, KdfId, CipherId, isUserFacingError, KeymakerError, isKdfAllocationFailure } from "./keymaker-crypto";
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
const neverBlamesThePassword = (r) =>
  r.error !== undefined && /not tested/.test(r.error.message) && !/may be incorrect|corrupted|Decryption failed/i.test(r.error.message);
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
}

// ---------------------------------------------------------------------------
// 6. Across the worker boundary, which is what the page shows.
// ---------------------------------------------------------------------------
await withFault(ALLOCATION_FAILURES["RangeError: Invalid typed array length"], async () => {
  for (const [label, data] of [["v1", v1.slice(0)], ["v2", ab(single.container)]]) {
    const res = await send({ op: "decrypt", data, password: PASSWORD, keyFile: null });
    ok(res?.ok === false && res.code === "kdf-memory-unavailable" && /not tested/.test(res.message) &&
       !/may be incorrect|corrupted|Decryption failed/i.test(res.message),
       `the worker answers a ${label} decrypt with the typed code and a message that does not blame the password`,
       JSON.stringify(res));
  }
});
{
  const res = await send({ op: "decrypt", data: ab(single.container), password: "not the password", keyFile: null });
  ok(res?.ok === false && res.code === null && res.message === "Decryption failed.",
     "the worker still answers a wrong password with no code and the generic message", JSON.stringify(res));
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
