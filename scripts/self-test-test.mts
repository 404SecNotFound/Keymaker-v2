/**
 * The startup self-tests (src/lib/self-test.ts) against their own controls.
 *
 *   node scripts/keymaker-test.mjs selftest
 *
 * The self-test is a security gate, so each check in it is shown to bite: every
 * primitive the app reaches is corrupted in turn, one bit of one answer, and
 * the run must fail and name the vectors of that primitive and no others. A
 * pack that runs nothing, or leaves a primitive out, must fail by name too:
 * a self-test that looked at nothing must not vouch for a browser.
 *
 * It also pins that the vectors the bundle runs are the published file's,
 * read from disk here and compared with what the bundled module holds.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  dependencyUnavailable,
  loadHashWasm,
  loadNoble,
  loadedDependencyCheck,
  setLoadedDependencyCheck,
  type LoadedDependency,
} from "../src/lib/keymaker-crypto.ts";
import {
  APP_PRIMITIVES,
  SelfTestError,
  checkLoadedDependency,
  SELF_TEST_PRIMITIVES,
  recordSelfTest,
  runSelfTests,
  selfTestState,
  selfTestVectors,
  type SelfTestPrimitives,
  type SelfTestReport,
} from "../src/lib/self-test.ts";

let failures = 0;
function check(ok: boolean, message: string, detail = ""): void {
  if (ok) console.log(`  ok    ${message}`);
  else {
    failures++;
    console.error(`  FAIL  ${message}${detail ? ` (${detail})` : ""}`);
  }
}

const PACK_PATH = join(dirname(fileURLToPath(import.meta.url)), "..", "docs", "vectors", "primitives.json");
const onDisk = JSON.parse(readFileSync(PACK_PATH, "utf8"));
const expectedIds: string[] = onDisk.vectors
  .filter((v: { erratum?: unknown; typescript?: unknown }) => v.erratum === undefined && v.typescript !== false)
  .map((v: { id: string }) => v.id);
const idsOf = (primitive: string): string[] =>
  onDisk.vectors
    .filter((v: { primitive: string; erratum?: unknown; typescript?: unknown }) =>
      v.primitive === primitive && v.erratum === undefined && v.typescript !== false)
    .map((v: { id: string }) => v.id);

const failedChecks = (r: SelfTestReport): string[] => (r.ok ? [] : r.failures.map((f) => f.check)).sort();
const same = (a: string[], b: string[]): boolean => JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());

// Before anything loads: self-test.ts registered its load-time check with the
// loaders, and the loaders call it. The spy delegates to the registered check,
// so the rest of this file still runs through it.
console.log("Every lazily loaded component passes the load-time check:");
const registered = loadedDependencyCheck();
check(registered === checkLoadedDependency, "importing self-test.ts registers checkLoadedDependency with the loaders");
const loadsSeen: LoadedDependency[] = [];
if (registered) {
  setLoadedDependencyCheck(async (which, mod) => {
    loadsSeen.push(which);
    await registered(which, mod);
  });
}

console.log("The published pack is what runs:");
check(
  JSON.stringify(selfTestVectors()) === JSON.stringify(onDisk.vectors.filter((v: { erratum?: unknown; typescript?: unknown }) =>
    v.erratum === undefined && v.typescript !== false)),
  "the bundled vectors equal docs/vectors/primitives.json as read from disk"
);
for (const p of SELF_TEST_PRIMITIVES) check(idsOf(p).length > 0, `the pack has a vector the TypeScript runs for ${p}`);

console.log("The app's primitives pass:");
const real = await runSelfTests();
check(real.ok, "every applicable vector agrees", JSON.stringify(real.ok ? [] : real.failures));
check(same(real.ran, expectedIds), `it ran exactly the ${expectedIds.length} applicable vectors`, real.ran.join(","));
check(!real.ran.includes("argon2id-rfc9106-5-3"), "it skips the vector marked typescript: false");
console.log(`  (took ${real.ms} ms in node)`);
check(loadsSeen.includes("noble") && loadsSeen.includes("hash-wasm"),
  "loading ChaCha20 and Argon2id went through the load-time check", loadsSeen.join(","));

console.log("Each primitive, corrupted, fails by name:");
const flip = (b: Uint8Array): Uint8Array => {
  const out = new Uint8Array(b);
  out[out.length - 1]! ^= 0x01;
  return out;
};
type Key = keyof SelfTestPrimitives;
const CORRUPTIONS: Array<[Key, string]> = [
  ["hkdf", "hkdf-sha256"],
  ["hmacSha256", "hkdf-sha256"],
  ["aesGcmSeal", "aes-256-gcm"],
  ["aesGcmOpen", "aes-256-gcm"],
  ["chachaSeal", "chacha20-poly1305"],
  ["chachaOpen", "chacha20-poly1305"],
  ["argon2id", "argon2id"],
];
for (const [key, primitive] of CORRUPTIONS) {
  const corrupted = {
    ...APP_PRIMITIVES,
    [key]: async (...args: unknown[]) => flip(await (APP_PRIMITIVES[key] as (...a: unknown[]) => Promise<Uint8Array>)(...args)),
  } as SelfTestPrimitives;
  const r = await runSelfTests(corrupted);
  check(!r.ok && same(failedChecks(r), idsOf(primitive)), `${key} corrupted: fails, naming only ${primitive}'s vectors`, failedChecks(r).join(","));
}
{
  const throwing = { ...APP_PRIMITIVES, chachaSeal: async () => { throw new Error("no cipher here"); } } as SelfTestPrimitives;
  const r = await runSelfTests(throwing);
  check(!r.ok && same(failedChecks(r), idsOf("chacha20-poly1305")) && r.failures.every((f) => /no cipher here/.test(f.reason)),
    "a primitive that throws fails its checks and the reason carries the error");
}
{
  // An opener that refuses the published ciphertext (a broken tag check).
  const refusing = { ...APP_PRIMITIVES, aesGcmOpen: async () => { throw new Error("OperationError"); } } as SelfTestPrimitives;
  const r = await runSelfTests(refusing);
  check(!r.ok && r.failures.some((f) => /refused to decrypt/.test(f.reason)), "an opener that refuses the published ciphertext fails");
}

// A broken opener can still read every authentic vector. Model it accepting
// just one kind of edit while rejecting the other two as usual.
for (const [key, primitive] of [["aesGcmOpen", "aes-256-gcm"], ["chachaOpen", "chacha20-poly1305"]] as const) {
  for (const edit of ["tag", "ciphertext", "associated data", "unexpected error"]) {
    const broken: SelfTestPrimitives = {
      ...APP_PRIMITIVES,
      [key]: async (k: Uint8Array, nonce: Uint8Array, aad: Uint8Array, sealed: Uint8Array) => {
        if (edit === "unexpected error") {
          try { return await APP_PRIMITIVES[key](k, nonce, aad, sealed); }
          catch { throw new TypeError("test fault"); }
        }
        const vector = selfTestVectors().find(v => v.primitive === primitive && v.nonce === Buffer.from(nonce).toString("hex"))!;
        const hex = Buffer.from(sealed).toString("hex");
        const altered = edit === "tag" ? hex.slice(-32) !== vector.tag :
          edit === "ciphertext" ? hex.slice(0, -32) !== vector.ciphertext : Buffer.from(aad).toString("hex") !== vector.aad;
        if (altered) return new Uint8Array();
        return APP_PRIMITIVES[key](k, nonce, aad, sealed);
      },
    };
    const r = await runSelfTests(broken);
    check(!r.ok && same(failedChecks(r), idsOf(primitive)) && r.failures.every(f => f.reason.includes(edit)),
      `${key} fails by vector for ${edit}`, failedChecks(r).join(","));
  }
}

console.log("A component that cannot be loaded is not a verdict:");
{
  const missing = {
    ...APP_PRIMITIVES,
    chachaSeal: async () => { throw dependencyUnavailable("the ChaCha20-Poly1305 cipher", new Error("chunk")); },
  } as SelfTestPrimitives;
  const bundled = await runSelfTests(missing);
  check(!bundled.ok && same(failedChecks(bundled), idsOf("chacha20-poly1305")),
    "an unavailable bundled cipher fails all its checks");
  const r = await runSelfTests(missing, onDisk, "hosted-page");
  check(r.ok && JSON.stringify(r.unavailable) === JSON.stringify(["chacha20-poly1305"]),
    "an unloadable ChaCha20 leaves the run passing, with chacha20-poly1305 listed as unavailable", JSON.stringify(r));
}

console.log("A run that checks nothing does not pass:");
{
  const r = await runSelfTests(APP_PRIMITIVES, { family: "primitives", format: 1, vectors: [] });
  check(!r.ok && same(failedChecks(r), [...SELF_TEST_PRIMITIVES]), "an empty pack fails, naming all four primitives", failedChecks(r).join(","));
}
{
  const r = await runSelfTests(APP_PRIMITIVES, { family: "containers", format: 1, vectors: onDisk.vectors });
  check(!r.ok && same(failedChecks(r), [...SELF_TEST_PRIMITIVES]), "a file of another family is not read as the pack");
}
{
  const noArgon = { ...onDisk, vectors: onDisk.vectors.filter((v: { primitive: string }) => v.primitive !== "argon2id") };
  const r = await runSelfTests(APP_PRIMITIVES, noArgon);
  check(!r.ok && same(failedChecks(r), ["argon2id"]), "a pack without Argon2id fails, naming argon2id", failedChecks(r).join(","));
}
{
  const unknown = { ...onDisk, vectors: [...onDisk.vectors, { id: "x-new", primitive: "x25519" }] };
  const r = await runSelfTests(APP_PRIMITIVES, unknown);
  check(!r.ok && same(failedChecks(r), ["x-new"]), "a vector of a primitive the self-test does not know fails by its id");
}
{
  const superseded = { ...onDisk, vectors: onDisk.vectors.map((v: object) => ({ ...v, erratum: "x" })) };
  const r = await runSelfTests(APP_PRIMITIVES, superseded);
  check(!r.ok && r.ran.length === 0, "vectors under an erratum are skipped, and skipping all of them fails");
}

for (const id of [undefined, "", onDisk.vectors[1].id]) {
  const vectors = [...onDisk.vectors];
  vectors[0] = { ...vectors[0], id };
  const r = await runSelfTests(APP_PRIMITIVES, { ...onDisk, vectors });
  check(!r.ok && failedChecks(r).includes("vector-pack"), "an absent, empty or duplicate vector id cannot pass");
}

console.log("The session's verdict:");
check(selfTestState().status === "checking", "it starts as checking");
recordSelfTest("worker", real);
check(selfTestState().status === "checking", "a worker pass alone does not open the app");
recordSelfTest("page", real);
check(selfTestState().status === "passed", "the page's pass opens it");
recordSelfTest("worker", { ok: false, ran: [], ms: 0, failures: [{ check: "aes256gcm-nist-cavp", primitive: "aes-256-gcm", reason: "x" }] });
{
  const s = selfTestState();
  check(s.status === "failed" && s.realm === "worker" && s.failures[0]?.check === "aes256gcm-nist-cavp",
    "a worker failure after the page passed closes it, naming the check and the realm");
}
recordSelfTest("page", real);
check(selfTestState().status === "failed", "nothing un-fails it");

console.log("A component is checked when it loads, on the module itself:");
{
  const noble = await loadNoble();
  const hashWasm = await loadHashWasm();
  let threw: unknown = null;
  try {
    await checkLoadedDependency("noble", noble);
    await checkLoadedDependency("hash-wasm", hashWasm);
  } catch (e) {
    threw = e;
  }
  check(threw === null, "the real modules pass their load-time check", String(threw));

  const badNoble = {
    ...noble,
    chacha20poly1305: (key: Uint8Array, nonce: Uint8Array, aad?: Uint8Array) => {
      const c = noble.chacha20poly1305(key, nonce, aad);
      return { encrypt: (p: Uint8Array) => flip(c.encrypt(p)), decrypt: (x: Uint8Array) => c.decrypt(x) };
    },
  };
  threw = null;
  try {
    await checkLoadedDependency("noble", badNoble);
  } catch (e) {
    threw = e;
  }
  check(threw instanceof SelfTestError && same(threw.failures.map((f) => f.check), idsOf("chacha20-poly1305")),
    "a ChaCha20 module that writes one wrong bit is refused at load, naming its vectors", String(threw));

  const badHash = { ...hashWasm, argon2id: async (o: Parameters<typeof hashWasm.argon2id>[0]) => flip(await hashWasm.argon2id({ ...o, outputType: "binary" })) };
  threw = null;
  try {
    await checkLoadedDependency("hash-wasm", badHash);
  } catch (e) {
    threw = e;
  }
  check(threw instanceof SelfTestError && same(threw.failures.map((f) => f.check), idsOf("argon2id")),
    "an Argon2id module that derives one wrong bit is refused at load, naming its vectors", String(threw));
}

if (failures > 0) {
  console.error(`\n${failures} self-test check(s) failed.`);
  process.exit(1);
}
console.log("\nAll self-test checks passed.");
