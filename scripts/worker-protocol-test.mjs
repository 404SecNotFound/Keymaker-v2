#!/usr/bin/env node
/**
 * The crypto worker answers every message, including the ones it does not
 * understand.
 *
 * Only the page can post to the worker, so a malformed message is a page bug
 * rather than an attack — but the failure mode matters: the listener is
 * `async`, so a throw inside it became a rejected promise nobody held. No
 * `error` event reached the page, no response was posted, and the client's
 * pending promise waited for ever. A `null` message did exactly that, and an
 * op the worker does not know fell through to the decrypt branch and answered
 * with "Valid data buffer is required." about a decrypt nobody asked for.
 *
 * This runs the worker bundle the way scripts/build-crypto-worker.mjs builds
 * it, inside a stand-in DedicatedWorkerGlobalScope, and posts the shapes a
 * confused page could send. Every one must get a response carrying its id
 * (or -1 when it had none) and `ok: false`; a well-formed ping must still get
 * `ok: true`. No throw may escape the listener, synchronously or as an
 * unhandled rejection.
 *
 * The control bites: with the shape guard removed, `null` gets no response
 * and the check for it fails; with the unknown-op throw removed, "bogus" is
 * answered as a failed decrypt rather than as an unknown operation.
 *
 * The ping answer also carries the worker's startup self-test (roadmap 10.2).
 * The same bundle in a realm whose AES-GCM writes one wrong bit must report
 * the failure by the vector's id and refuse real work with `self-test-failed`.
 * With the refusal removed from the worker, or the report left out of the
 * ping, those checks fail.
 */
import { build } from "esbuild";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import vm from "node:vm";

const HERE = dirname(fileURLToPath(import.meta.url));
const ENTRY = join(HERE, "..", "src", "lib", "crypto-worker.ts");
const out = join(mkdtempSync(join(tmpdir(), "km-worker-")), "crypto-worker.js");
await build({
  entryPoints: [ENTRY],
  outfile: out,
  bundle: true,
  format: "iife",
  platform: "browser",
  target: ["es2022"],
  define: { "process.env.NODE_ENV": '"production"' },
  logLevel: "error",
});

let failed = 0;
const ok = (cond, msg, detail = "") => {
  if (!cond) {
    console.error("FAIL:", msg, detail);
    failed++;
  } else console.log("ok   ", msg);
};

// A stand-in worker scope: the bundle registers its listener on `self`, and
// answers through `postMessage`. Everything else it reaches for is the
// platform's, unless a control hands it a different `crypto`.
function loadWorker(cryptoImpl = globalThis.crypto) {
  const listeners = [];
  const posted = [];
  const scope = {
    addEventListener: (type, fn) => listeners.push([type, fn]),
    postMessage: (message) => posted.push(message),
    crypto: cryptoImpl,
    performance: globalThis.performance,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    ArrayBuffer,
    Promise,
    setTimeout,
    console,
    WebAssembly: globalThis.WebAssembly,
    atob,
    btoa,
    Error,
    RangeError,
    TypeError,
    Object,
    Array,
    Math,
    Number,
    Symbol,
    Map,
    Set,
    DataView,
    Uint32Array,
    Int32Array,
    Uint16Array,
    BigInt,
    JSON,
    String,
    Reflect,
    Proxy,
    Blob,
    File,
    navigator: {},
  };
  scope.self = scope;
  scope.globalThis = scope;
  vm.createContext(scope);
  vm.runInContext(readFileSync(out, "utf8"), scope);
  return { listeners, posted };
}

const { listeners, posted } = loadWorker();
const onMessage = listeners.find(([type]) => type === "message")?.[1];
ok(typeof onMessage === "function", "the worker registered a message listener");

let unhandled = 0;
process.on("unhandledRejection", () => {
  unhandled++;
});

/** Post one message and collect what came back within a short wait. */
async function send(data) {
  let threw = null;
  try {
    const r = onMessage({ data });
    if (r && typeof r.then === "function") await r;
  } catch (e) {
    threw = e;
  }
  await new Promise((resolve) => setTimeout(resolve, 20));
  return { threw, responses: posted.splice(0) };
}

const cases = [
  [null, -1],
  [undefined, -1],
  [42, -1],
  ["ping", -1],
  [{}, -1],
  [{ id: 7 }, 7],
  [{ id: "7", op: "ping" }, -1],
  [{ id: 8, op: "bogus" }, 8],
  [{ id: 9, op: 11 }, 9],
  // The streaming ops. An ack is the one request a valid form of which gets
  // no answer, so every malformed form must get one, or a page bug stalls a
  // stream with nothing said.
  [{ id: 20, op: "ack" }, 20],
  [{ id: 21, op: "ack", stream: "20", seq: 0 }, 21],
  [{ id: 22, op: "ack", stream: 20, seq: 1.5 }, 22],
  [{ id: 23, op: "ack", stream: 20, seq: -1 }, 23],
  [{ id: 24, op: "ack", stream: 424242, seq: 0 }, 24],
  [{ id: "25", op: "ack", stream: 1, seq: 0 }, -1],
  [{ id: 26, op: "encrypt-stream" }, 26],
  [{ id: 27, op: "encrypt-stream", file: "not a file", password: "pw", keyFile: null, options: {} }, 27],
  [{ id: 28, op: "open-stream" }, 28],
  [{ id: 29, op: "open-stream", file: new Blob([new Uint8Array(64)]), password: "pw", keyFile: null, purpose: "decrypt", digest: false }, 29],
  [{ id: 30, op: "open-stream", file: new Blob([new Uint8Array(64)]), password: "pw", keyFile: null, digest: false }, 30],
  [{ id: 31, op: "open-stream", file: null, password: "pw", keyFile: null, purpose: "verify", digest: true }, 31],
];
for (const [data, id] of cases) {
  const { threw, responses } = await send(data);
  const label = JSON.stringify(data) ?? String(data);
  ok(threw === null, `${label}: nothing escaped the listener`, threw ? String(threw) : "");
  ok(responses.length === 1, `${label}: exactly one response`, `${responses.length} responses`);
  const r = responses[0];
  ok(r && r.ok === false && r.id === id, `${label}: answered with ok:false and id ${id}`, JSON.stringify(r));
  ok(r && typeof r.message === "string" && r.message.length > 0, `${label}: the response carries a message`);
}

{
  const { responses } = await send({ id: 8, op: "bogus" });
  ok(
    responses[0] && /unknown operation/i.test(responses[0].message),
    "an unknown op is named as unknown, not treated as a failed decrypt",
    JSON.stringify(responses[0])
  );
}

{
  const { threw, responses } = await send({ id: 3, op: "ping" });
  ok(threw === null && responses.length === 1 && responses[0].ok === true && responses[0].id === 3,
    "a well-formed ping is still answered ok:true with its id", JSON.stringify(responses[0]));
}

// An open-stream purpose the worker does not list is refused as such, before
// anything is read: it must not fall through to `verify`, nor to the streamed
// decrypt (`decrypt`, which exists since Stage C2 and is tested in
// worker-stream-test.mts). Matching is exact, so a near miss is unlisted.
for (const purpose of ["Decrypt", "bogus", undefined]) {
  const { responses } = await send({
    id: 40, op: "open-stream", file: new Blob([new Uint8Array(64)]), password: "pw", keyFile: null, purpose, digest: false,
  });
  ok(
    responses.length === 1 && responses[0].ok === false && /purpose/i.test(responses[0].message) &&
      !responses.some((r) => r.op === "chunk"),
    `open-stream with purpose ${JSON.stringify(purpose)} is refused by name, and posts no chunk`,
    JSON.stringify(responses)
  );
}

// A decrypt with the wrong shape of arguments stays a typed, user-facing
// refusal: the branch after the guard must not have become reachable with
// something the core cannot describe.
{
  const { threw, responses } = await send({ id: 4, op: "decrypt" });
  ok(threw === null && responses.length === 1 && responses[0].ok === false && responses[0].id === 4,
    "a decrypt with no buffer is refused as a response, not a crash", JSON.stringify(responses[0]));
}

// Roadmap 10.2. The ping answer carries this worker's own run of the startup
// self-tests, and it ran every published primitive vector the TypeScript
// takes.
{
  const pack = JSON.parse(readFileSync(join(HERE, "..", "docs", "vectors", "primitives.json"), "utf8"));
  const expected = pack.vectors.filter((v) => v.erratum === undefined && v.typescript !== false).map((v) => v.id);
  const { responses } = await send({ id: 5, op: "ping" });
  const st = responses[0]?.selfTest;
  ok(st && st.ok === true, "the ping answer reports a passing self-test", JSON.stringify(st));
  ok(st && JSON.stringify([...st.ran].sort()) === JSON.stringify([...expected].sort()),
    `the worker ran exactly the ${expected.length} published vectors`, JSON.stringify(st?.ran));
}

// The control: the same bundle in a realm whose AES-GCM writes one wrong bit.
// The ping must report the failure by the vector's id, and real work must be
// refused with the self-test's code rather than done with the broken cipher.
{
  const subtle = globalThis.crypto.subtle;
  const corrupted = {
    getRandomValues: (a) => globalThis.crypto.getRandomValues(a),
    randomUUID: () => globalThis.crypto.randomUUID(),
    subtle: new Proxy(subtle, {
      get(target, prop) {
        if (prop === "encrypt") {
          return async (alg, key, data) => {
            const outBuf = new Uint8Array(await target.encrypt(alg, key, data));
            if (alg?.name === "AES-GCM") outBuf[0] ^= 0x01;
            return outBuf.buffer;
          };
        }
        const v = Reflect.get(target, prop);
        return typeof v === "function" ? v.bind(target) : v;
      },
    }),
  };
  const bad = loadWorker(corrupted);
  const badMessage = bad.listeners.find(([type]) => type === "message")?.[1];
  await badMessage({ data: { id: 6, op: "ping" } });
  const pong = bad.posted.splice(0)[0];
  ok(pong?.ok === true && pong.selfTest?.ok === false &&
    pong.selfTest.failures.map((f) => f.check).join() === "aes256gcm-nist-cavp",
    "with AES-GCM corrupted, the ping reports the failure by the vector's id", JSON.stringify(pong?.selfTest));
  await badMessage({ data: { id: 7, op: "encrypt", data: new Uint8Array(8).buffer, password: "correct horse battery staple", keyFile: null, options: {} } });
  const refused = bad.posted.splice(0)[0];
  ok(refused?.ok === false && refused.code === "self-test-failed" && /aes256gcm-nist-cavp/.test(refused.message),
    "with AES-GCM corrupted, an encrypt is refused naming the failed check", JSON.stringify(refused));
}

await new Promise((resolve) => setTimeout(resolve, 50));
ok(unhandled === 0, "no unhandled rejection left the worker", `${unhandled} seen`);

if (failed) {
  console.error(`\n${failed} check(s) failed`);
  process.exit(1);
}
console.log("\nThe worker answers every message.");
