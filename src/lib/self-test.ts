/**
 * Startup self-tests: the primitives this browser will encrypt with, checked
 * against the published known answers before any input is wired (roadmap
 * 10.2, design in docs/design/STARTUP-SELF-TESTS.md).
 *
 * CI already holds the code to `docs/vectors/primitives.json`. Nothing held the
 * user's own browser to it: an engine that mis-executes the WASM, a bundler
 * that mangled a constant, or an old WebCrypto would encrypt with the wrong
 * function and say nothing until the backup did not open. This runs the same
 * vectors where the encryption actually runs, the page and the crypto worker,
 * and the app refuses to operate when any of them disagrees.
 *
 * ## The vectors are the published file, not a copy of it
 *
 * The pack is imported as JSON, so the bundler embeds `primitives.json` itself
 * at build time. There is no second copy that could drift from the one CI and
 * third-party readers check, and a vector appended to the pack is run here
 * from the next build with no edit to this file.
 *
 * ## The same code paths as the app
 *
 * Each primitive is reached the way the container code reaches it: AES-256-GCM
 * and HKDF through `crypto.subtle`, ChaCha20-Poly1305 through `loadNoble()`,
 * Argon2id through `runArgon2id()`. Every vector is sealed and then opened, so
 * an engine that writes correctly but reads wrongly is caught too. Each
 * authenticated cipher must also refuse changes to the message, tag and AAD.
 *
 * ## Fail closed
 *
 * A self-test that ran nothing is not a pass. Each of the four primitives must
 * have run at least one vector, so an empty, truncated or unrecognised pack
 * fails by name rather than vouching for a browser it never looked at.
 */
import pack from "../../docs/vectors/primitives.json";
import { portable } from "./portable-assets";
import {
  KeymakerError,
  loadNoble,
  runArgon2id,
  setLoadedDependencyCheck,
  type LoadedDependency,
  type NobleCiphers,
} from "./keymaker-crypto";

/** The four primitives the container format builds on. Each must be checked. */
export const SELF_TEST_PRIMITIVES = ["hkdf-sha256", "aes-256-gcm", "chacha20-poly1305", "argon2id"] as const;
export type SelfTestPrimitive = (typeof SELF_TEST_PRIMITIVES)[number];

/** Where a check ran. The page and the worker are separate engines' realms. */
export type SelfTestRealm = "page" | "worker";

export interface SelfTestFailure {
  /** The vector's id in `docs/vectors/primitives.json`, or the primitive's name. */
  check: string;
  primitive: string;
  /** What disagreed, in a sentence a person can pass on. */
  reason: string;
}

/**
 * `unavailable` names the primitives whose component could not be loaded, so
 * their vectors could not run. That is not a verdict on the browser, and the
 * component is checked when it does load (`setLoadedDependencyCheck`).
 */
export type SelfTestReport =
  | { ok: true; ran: string[]; ms: number; unavailable?: string[] }
  | { ok: false; ran: string[]; ms: number; failures: SelfTestFailure[]; unavailable?: string[] };

/** The refusal a primitive gets once its check has failed. Carries the failures. */
export class SelfTestError extends KeymakerError {
  readonly failures: SelfTestFailure[];
  constructor(failures: SelfTestFailure[], realm: SelfTestRealm) {
    super(
      "self-test-failed",
      `This browser failed Keymaker's self-test (${failures.map((f) => describeSelfTestFailure(f, realm)).join("; ")}), ` +
        "so nothing was encrypted or decrypted."
    );
    this.failures = failures;
  }
}

type Vector = Record<string, unknown> & { id: string; primitive: string };

/**
 * The primitive implementations the self-test exercises. The app's own by
 * default; a test passes a corrupted one to show each check bites.
 */
export interface SelfTestPrimitives {
  hkdf(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number): Promise<Uint8Array>;
  hmacSha256(key: Uint8Array, message: Uint8Array): Promise<Uint8Array>;
  aesGcmSeal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array>;
  aesGcmOpen(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, sealed: Uint8Array): Promise<Uint8Array>;
  chachaSeal(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): Promise<Uint8Array>;
  chachaOpen(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, sealed: Uint8Array): Promise<Uint8Array>;
  argon2id(o: {
    password: Uint8Array;
    salt: Uint8Array;
    timeCost: number;
    memoryKiB: number;
    parallelism: number;
    hashLength: number;
  }): Promise<Uint8Array>;
}

const buf = (b: Uint8Array): BufferSource => b as BufferSource;

export const APP_PRIMITIVES: SelfTestPrimitives = {
  async hkdf(ikm, salt, info, length) {
    const key = await crypto.subtle.importKey("raw", buf(ikm), "HKDF", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: buf(salt), info: buf(info) }, key, length * 8);
    return new Uint8Array(bits);
  },
  async hmacSha256(key, message) {
    const k = await crypto.subtle.importKey("raw", buf(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return new Uint8Array(await crypto.subtle.sign("HMAC", k, buf(message)));
  },
  async aesGcmSeal(key, nonce, aad, plaintext) {
    const k = await crypto.subtle.importKey("raw", buf(key), { name: "AES-GCM" }, false, ["encrypt"]);
    return new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: buf(nonce), additionalData: buf(aad) }, k, buf(plaintext)));
  },
  async aesGcmOpen(key, nonce, aad, sealed) {
    const k = await crypto.subtle.importKey("raw", buf(key), { name: "AES-GCM" }, false, ["decrypt"]);
    return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf(nonce), additionalData: buf(aad) }, k, buf(sealed)));
  },
  async chachaSeal(key, nonce, aad, plaintext) {
    const { chacha20poly1305 } = await loadNoble();
    return chacha20poly1305(key, nonce, aad).encrypt(plaintext);
  },
  async chachaOpen(key, nonce, aad, sealed) {
    const { chacha20poly1305 } = await loadNoble();
    return chacha20poly1305(key, nonce, aad).decrypt(sealed);
  },
  argon2id(o) {
    return runArgon2id({ ...o, operation: "check" });
  },
};

function fromHex(hex: unknown): Uint8Array<ArrayBuffer> {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex)) {
    throw new Error("the vector holds a value that is not lowercase hex");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function toHex(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s;
}

/** Make an altered copy of public test data, leaving the next trial intact. */
function flipBit(bytes: Uint8Array, index = 0): Uint8Array {
  const copy = bytes.slice();
  copy[index]! ^= 1;
  return copy;
}

function num(v: unknown): number {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) throw new Error("the vector holds a parameter that is not a whole number");
  return v;
}

/**
 * The vectors that apply here: not superseded by an erratum, and not one the
 * TypeScript's libraries cannot take (RFC 9106 §5.3 sets Argon2id's secret and
 * associated data, which hash-wasm does not accept and the format never uses).
 */
export function selfTestVectors(source: unknown = pack): Vector[] {
  const file = source as { family?: unknown; format?: unknown; vectors?: unknown };
  if (file?.family !== "primitives" || file.format !== 1 || !Array.isArray(file.vectors)) return [];
  return (file.vectors as Vector[]).filter((v) => v && v.erratum === undefined && v.typescript !== false);
}

/** Run one vector. Resolves with a reason when it disagrees, null when it agrees. */
async function runOne(v: Vector, p: SelfTestPrimitives): Promise<string | null> {
  switch (v.primitive) {
    case "hkdf-sha256": {
      const okm = await p.hkdf(fromHex(v.ikm), fromHex(v.salt), fromHex(v.info), num(v.length));
      if (toHex(okm) !== v.okm) return "HKDF-SHA-256 gave a different output key";
      // RFC 5869 §2.2: extract is HMAC keyed by the salt, HashLen zeros if absent.
      const salt = v.salt === "" ? new Uint8Array(32) : fromHex(v.salt);
      if (toHex(await p.hmacSha256(salt, fromHex(v.ikm))) !== v.prk) return "HMAC-SHA-256 (HKDF-Extract) gave a different key";
      return null;
    }
    case "aes-256-gcm":
    case "chacha20-poly1305": {
      const aes = v.primitive === "aes-256-gcm";
      const name = aes ? "AES-256-GCM" : "ChaCha20-Poly1305";
      const key = fromHex(v.key);
      const nonce = fromHex(v.nonce);
      const aad = fromHex(v.aad);
      const ciphertextLength = fromHex(v.ciphertext).length;
      if (fromHex(v.tag).length !== 16) return `${name} vector has an invalid tag length`;
      const expected = String(v.ciphertext) + String(v.tag);
      const sealed = await (aes ? p.aesGcmSeal : p.chachaSeal)(key, nonce, aad, fromHex(v.plaintext));
      if (toHex(sealed) !== expected) return `${name} encrypted to different bytes`;
      const open = aes ? p.aesGcmOpen : p.chachaOpen;
      const authentic = fromHex(expected);
      let opened: Uint8Array;
      try {
        opened = await open(key, nonce, aad, authentic);
      } catch {
        return `${name} refused to decrypt the published ciphertext`;
      }
      if (toHex(opened) !== v.plaintext) return `${name} decrypted to different bytes`;

      // Change one bit at a time after a successful open. Never accept a
      // resolved open on any of these inputs, even if it returns zero bytes.
      const edits: [string, Uint8Array, Uint8Array][] = [
        ["tag", aad, flipBit(authentic, authentic.length - 1)],
        ["associated data", aad.length ? flipBit(aad) : new Uint8Array([1]), authentic],
      ];
      if (ciphertextLength) edits.push(["ciphertext", aad, flipBit(authentic)]);
      for (const [field, metadata, message] of edits) {
        try {
          await open(key, nonce, metadata, message);
        } catch (e) {
          // An unrelated crash must not count as an authentication
          // failure. WebCrypto and the pinned noble implementation use
          // different errors, including in the worker's separate realm.
          const error = e as { name?: unknown; message?: unknown } | null;
          if (aes ? error?.name === "OperationError" : error?.message === "invalid tag") continue;
          return `${name} raised an unexpected error checking altered ${field}`;
        }
        return `${name} accepted altered ${field}`;
      }
      return null;
    }
    case "argon2id": {
      const out = await p.argon2id({
        password: fromHex(v.password),
        salt: fromHex(v.salt),
        timeCost: num(v.time_cost),
        memoryKiB: num(v.memory_kib),
        parallelism: num(v.parallelism),
        hashLength: num(v.length),
      });
      if (toHex(out) !== v.output) return "Argon2id derived a different key";
      return null;
    }
    default:
      return `the self-test does not know the primitive "${v.primitive}"`;
  }
}

/**
 * Run every applicable vector and report each disagreement by the vector's id.
 * Never throws: a primitive that throws has failed its check.
 */
export async function runSelfTests(
  primitives: SelfTestPrimitives = APP_PRIMITIVES,
  source: unknown = pack,
  mode: "bundled" | "hosted-page" = "bundled"
): Promise<SelfTestReport> {
  const started = typeof performance !== "undefined" ? performance.now() : Date.now();
  const ran: string[] = [];
  const failures: SelfTestFailure[] = [];
  const covered = new Set<string>();
  const unavailable = new Set<string>();
  const fail = (f: SelfTestFailure) => {
    if (!failures.some((g) => g.check === f.check && g.reason === f.reason)) failures.push(f);
  };
  for (const v of selfTestVectors(source)) {
    if (typeof v.id !== "string" || !v.id.trim() || ran.includes(v.id)) {
      fail({ check: "vector-pack", primitive: "pack", reason: "a published check has a missing or repeated identifier" });
      continue;
    }
    ran.push(v.id);
    let reason: string | null;
    try {
      reason = await runOne(v, primitives);
    } catch (e) {
      if (e instanceof SelfTestError) {
        // The load-time check of the component already failed, and says how.
        for (const f of e.failures) fail(f);
        continue;
      }
      if (e instanceof KeymakerError && e.code === "dependency-unavailable") {
        // Only the hosted page can retry a lazy chunk. The worker and
        // standalone file carry their own dependencies and must run them.
        if (mode === "hosted-page" && (v.primitive === "chacha20-poly1305" || v.primitive === "argon2id")) {
          unavailable.add(v.primitive);
        } else {
          fail({ check: v.id, primitive: v.primitive, reason: "the required component could not be loaded" });
        }
        continue;
      }
      const detail = e instanceof Error && e.message ? `: ${e.message}` : "";
      reason = `the check stopped with an error${detail}`;
    }
    if (reason === null) covered.add(v.primitive);
    else fail({ check: v.id, primitive: v.primitive, reason });
  }
  for (const primitive of SELF_TEST_PRIMITIVES) {
    if (!covered.has(primitive) && !unavailable.has(primitive) && !failures.some((f) => f.primitive === primitive)) {
      fail({ check: primitive, primitive, reason: "no published vector for it was run" });
    }
  }
  const ms = Math.round((typeof performance !== "undefined" ? performance.now() : Date.now()) - started);
  const extra = unavailable.size > 0 ? { unavailable: [...unavailable] } : {};
  return failures.length === 0 ? { ok: true, ran, ms, ...extra } : { ok: false, ran, ms, failures, ...extra };
}

// ---- The load-time check -------------------------------------------------

/** The realm this module is running in: a worker has no document. */
function currentRealm(): SelfTestRealm {
  return typeof document === "undefined" ? "worker" : "page";
}

/** The pack cut down to one primitive's vectors, in the pack's own shape. */
function packFor(primitive: SelfTestPrimitive, source: unknown = pack): unknown {
  return { family: "primitives", format: 1, vectors: selfTestVectors(source).filter((v) => v.primitive === primitive) };
}

/**
 * Check a component the moment it loads, on the module itself, so no caller
 * can receive it unchecked. Runs only that primitive's vectors; the coverage
 * rule then fails it if the pack holds none.
 */
export async function checkLoadedDependency(which: LoadedDependency, mod: unknown): Promise<void> {
  let primitive: SelfTestPrimitive;
  let primitives: SelfTestPrimitives;
  if (which === "noble") {
    const { chacha20poly1305 } = mod as NobleCiphers;
    primitive = "chacha20-poly1305";
    primitives = {
      ...APP_PRIMITIVES,
      chachaSeal: async (key, nonce, aad, plaintext) => chacha20poly1305(key, nonce, aad).encrypt(plaintext),
      chachaOpen: async (key, nonce, aad, sealed) => chacha20poly1305(key, nonce, aad).decrypt(sealed),
    };
  } else {
    const { argon2id } = mod as typeof import("hash-wasm");
    primitive = "argon2id";
    primitives = {
      ...APP_PRIMITIVES,
      argon2id: async (o) =>
        new Uint8Array(
          await argon2id({
            password: o.password,
            salt: o.salt,
            iterations: o.timeCost,
            memorySize: o.memoryKiB,
            parallelism: o.parallelism,
            hashLength: o.hashLength,
            outputType: "binary",
          })
        ),
    };
  }
  const report = await runSelfTests(primitives, packFor(primitive));
  // Only this primitive's coverage counts here; the others were not asked.
  const failures = report.ok ? [] : report.failures.filter((f) => f.primitive === primitive || f.check === "vector-pack");
  if (failures.length === 0) return;
  const realm = currentRealm();
  recordSelfTest(realm, { ok: false, ran: report.ran, ms: report.ms, failures });
  throw new SelfTestError(failures, realm);
}

setLoadedDependencyCheck(checkLoadedDependency);

/** One line naming a failed check, for the refusal and for a bug report. */
export function describeSelfTestFailure(f: SelfTestFailure, realm: SelfTestRealm): string {
  return `${f.check} (${realm === "worker" ? "background worker" : "page"}): ${f.reason}`;
}

/**
 * A structured-clone message has no TypeScript guarantees. Preserve useful
 * failure details, but only accept a pass for the complete published set.
 * The worker inlines both dependencies, so nothing can be deferred there.
 */
export function workerSelfTestFailures(value: unknown): SelfTestFailure[] {
  const invalid = (reason: string) => [{ check: "worker-self-test", primitive: "worker", reason }];
  if (!value || typeof value !== "object") return invalid("the background worker did not report a self-test");
  const report = value as Partial<SelfTestReport>;
  if (report.ok === false && Array.isArray(report.failures) && report.failures.length) {
    for (const f of report.failures) {
      if (!f || typeof f.check !== "string" || !f.check || typeof f.primitive !== "string" || !f.primitive ||
          typeof f.reason !== "string" || !f.reason) return invalid("the background worker sent an invalid failure report");
    }
    return report.failures;
  }
  if (report.ok !== true || "failures" in report || !Array.isArray(report.ran) ||
      typeof report.ms !== "number" || !Number.isSafeInteger(report.ms) || report.ms < 0 ||
      (report.unavailable !== undefined && (!Array.isArray(report.unavailable) || report.unavailable.length))) {
    return invalid("the background worker did not confirm a complete self-test");
  }
  const expected = selfTestVectors();
  const remaining = new Set(expected.map(v => v.id));
  if (!remaining.size || remaining.size !== expected.length || report.ran.length !== expected.length) {
    return invalid("the background worker reported a different number of checks");
  }
  for (const id of report.ran) {
    if (!remaining.delete(id)) return invalid("the background worker reported an unknown or repeated check");
  }
  return [];
}

// ---- The session's verdict ----------------------------------------------
//
// The page's run and the worker's run both land here. The first failure from
// either realm is the verdict for the rest of the visit: nothing un-fails.

export type SelfTestState =
  | { status: "checking" }
  | { status: "passed" }
  | { status: "failed"; realm: SelfTestRealm; failures: SelfTestFailure[] };

let state: SelfTestState = { status: "checking" };
const listeners = new Set<(s: SelfTestState) => void>();

function publish(next: SelfTestState): void {
  state = next;
  for (const l of [...listeners]) l(state);
}

export function selfTestState(): SelfTestState {
  return state;
}

export function onSelfTestState(listener: (s: SelfTestState) => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/** Record a realm's report. A failure always wins over a pass. */
export function recordSelfTest(realm: SelfTestRealm, report: SelfTestReport): void {
  if (state.status === "failed") return;
  if (!report.ok) {
    publish({ status: "failed", realm, failures: report.failures });
    if (typeof console !== "undefined") {
      for (const f of report.failures) console.error(`Keymaker self-test failed: ${describeSelfTestFailure(f, realm)}`);
    }
    return;
  }
  // Only the page's own run opens the app. The worker's pass adds nothing the
  // page has not already shown; its failure closes the app wherever it lands.
  if (realm === "page") publish({ status: "passed" });
}

/** True once a failure has been recorded in either realm. */
export function selfTestFailed(): boolean {
  return state.status === "failed";
}

let pageRun: Promise<SelfTestReport> | null = null;
/** The page's run, once per visit. */
export function runPageSelfTests(): Promise<SelfTestReport> {
  if (!pageRun) {
    pageRun = runSelfTests(APP_PRIMITIVES, pack, portable ? "bundled" : "hosted-page").then((report) => {
      recordSelfTest("page", report);
      return report;
    });
  }
  return pageRun;
}
