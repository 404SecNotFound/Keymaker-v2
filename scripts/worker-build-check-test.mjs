#!/usr/bin/env node
/**
 * The page uses a crypto worker only if it is the one built beside it, and
 * only accepts the answer to the request it sent.
 *
 * The service worker serves crypto-worker.js from its cache while it fetches
 * the HTML from the network, so a new page can run beside an old worker. A
 * worker from before 2026-09-23 ignored request fields it did not know: it
 * wrote a backup that the password alone or the strips alone could open after
 * the page had asked for "the password and the strips together", and it
 * dropped "hide size", while the page reported both applied. A worker from
 * before 2026-09-28 took a `verify` for a `decrypt` and sent the plaintext
 * back (WORKER-STREAMING-01 in the 2026-12-11 review).
 *
 * This bundles src/lib/crypto-client.ts with a page build id, the way
 * next.config.js does, and drives it against a stand-in Worker that answers
 * the probe with a chosen id and answers a request with a chosen `op`.
 */
import { build } from "esbuild";
import ids from "../tests/primitive-vectors.cjs";
import { webcrypto } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const PAGE_BUILD = "0123456789abcdef0123456789abcdef";

if (!globalThis.crypto) globalThis.crypto = webcrypto;

let failures = 0;
function check(ok, label, detail = "") {
  console.log(`  ${ok ? "ok  " : "FAIL"} ${label}${ok || !detail ? "" : ` — ${detail}`}`);
  if (!ok) failures++;
}

const work = mkdtempSync(join(tmpdir(), "keymaker-worker-build-"));
const outfile = join(work, "client.mjs");
await build({
  entryPoints: [join(ROOT, "src", "lib", "crypto-client.ts")],
  outfile,
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  logLevel: "warning",
  define: {
    "process.env.KEYMAKER_WORKER_BUILD": JSON.stringify(PAGE_BUILD),
    "process.env.KEYMAKER_BASE_PATH": '""',
  },
});

/**
 * A stand-in Worker. `pingBuild` is what its probe answer carries (undefined:
 * no field, as before the check); `answerOp` maps a request op to the op its
 * answer carries.
 */
function installWorker({ pingBuild, answerOp = {}, selfTest = { ok: true, ran: ids, ms: 0 }, pingError }) {
  const seen = [];
  globalThis.Worker = class {
    constructor() {
      this.listeners = { message: [], error: [] };
      this.terminated = false;
    }
    addEventListener(type, fn) {
      this.listeners[type]?.push(fn);
    }
    terminate() {
      this.terminated = true;
    }
    postMessage(req) {
      seen.push(req.op);
      const reply = (data) =>
        setTimeout(() => {
          if (!this.terminated) for (const fn of this.listeners.message) fn({ data });
        }, 1);
      if (req.op === "ping") {
        if (pingError) {
          reply({ id: req.id, ok: false, code: pingError, message: "probe failed" });
          return;
        }
        // A worker of this build always reports its startup self-test
        // (roadmap 10.2); `selfTest` overrides the passing report, and null
        // leaves the field out.
        reply(pingBuild === undefined ? { id: req.id, ok: true, op: "ping" } : { id: req.id, ok: true, op: "ping", build: pingBuild, ...(selfTest === null ? {} : { selfTest }) });
        return;
      }
      const op = answerOp[req.op] ?? req.op;
      reply({ id: req.id, ok: true, op, data: new TextEncoder().encode("PLAINTEXT").buffer, bytes: 9 });
    }
  };
  return seen;
}

let n = 0;
const freshClient = () => import(`${pathToFileURL(outfile).href}?instance=${++n}`);

try {
  {
    installWorker({ pingBuild: PAGE_BUILD });
    const client = await freshClient();
    check((await client.workerWillBeUsed()) === true, "a worker carrying the page's build id is used");
  }
  {
    const seen = installWorker({ pingBuild: "ffffffffffffffffffffffffffffffff" });
    const client = await freshClient();
    check((await client.workerWillBeUsed()) === false, "a worker from another build is not used");
    check(client.workerKnownUnavailable() === true, "and the verdict is settled, not retried per call");
    check(seen.every((op) => op === "ping"), "and it is sent nothing but the probe", seen.join(","));
  }
  {
    // Roadmap 10.2. A worker of this build whose self-test failed is not used,
    // and is not fallen back from either: the probe is refused with the
    // self-test's error naming the check, and the worker is sent nothing else.
    const seen = installWorker({
      pingBuild: PAGE_BUILD,
      selfTest: { ok: false, ran: [], ms: 0, failures: [{ check: "aes256gcm-nist-cavp", primitive: "aes-256-gcm", reason: "x" }] },
    });
    const client = await freshClient();
    let refused = null;
    try {
      await client.workerWillBeUsed();
    } catch (e) {
      refused = e;
    }
    check(refused?.code === "self-test-failed" && /aes256gcm-nist-cavp/.test(refused.message),
      "a worker of this build that failed its self-test is refused, naming the check", String(refused));
    check(seen.every((op) => op === "ping"), "and it is sent nothing but the probe", seen.join(","));
  }
  {
    // The page's own run comes first. With AES-GCM corrupted in this realm,
    // nothing is sent to any worker, not even the probe, and the refusal names
    // the check.
    const seen = installWorker({ pingBuild: PAGE_BUILD });
    const subtle = globalThis.crypto.subtle;
    const realEncrypt = subtle.encrypt;
    subtle.encrypt = async (alg, key, data) => {
      const out = new Uint8Array(await realEncrypt.call(subtle, alg, key, data));
      if (alg?.name === "AES-GCM") out[0] ^= 0x01;
      return out.buffer;
    };
    try {
      const client = await freshClient();
      let refused = null;
      try {
        await client.workerWillBeUsed();
      } catch (e) {
        refused = e;
      }
      check(refused?.code === "self-test-failed" && /aes256gcm-nist-cavp \(page\)/.test(refused.message),
        "with the page's AES-GCM corrupted, the client refuses, naming the page's check", String(refused));
      check(seen.length === 0, "and no worker is sent anything, not even the probe", seen.join(","));
    } finally {
      subtle.encrypt = realEncrypt;
    }
  }
  {
    // A probe answer from this build with no report is a failure, not a pass.
    installWorker({ pingBuild: PAGE_BUILD, selfTest: null });
    const client = await freshClient();
    let refused = null;
    try {
      await client.workerWillBeUsed();
    } catch (e) {
      refused = e;
    }
    check(refused?.code === "self-test-failed", "a worker of this build whose probe carries no self-test is refused", String(refused));
  }
  // No plausible-looking success flag may substitute for a complete run.
  const pass = { ok: true, ran: ids, ms: 1 };
  for (const [label, selfTest] of [
    ["no vectors", { ...pass, ran: [] }],
    ["missing vector", { ...pass, ran: ids.slice(1) }],
    ["duplicate replacing a vector", { ...pass, ran: [ids[1], ...ids.slice(1)] }],
    ["unknown vector", { ...pass, ran: ["unknown", ...ids.slice(1)] }],
    ["sparse list", { ...pass, ran: Array(ids.length) }],
    ["non-boolean pass", { ...pass, ok: "true" }],
    ["unavailable bundled primitive", { ...pass, unavailable: ["argon2id"] }],
    ["contradictory verdict", { ...pass, failures: [{ check: "x", primitive: "x", reason: "x" }] }],
    ["invalid duration", { ...pass, ms: -1 }],
    ["empty failure", { ...pass, ok: false, failures: [] }],
    ["malformed failure", { ...pass, ok: false, failures: [null] }],
  ]) {
    const seen = installWorker({ pingBuild: PAGE_BUILD, selfTest });
    const client = await freshClient();
    const refused = await client.workerWillBeUsed().catch(e => e);
    const again = await client.verifyViaWorker(new ArrayBuffer(8), "dummy", null).catch(e => e);
    check(refused?.code === "self-test-failed" && /worker-self-test/.test(refused.message) &&
      again?.code === "self-test-failed" && !client.workerProvenNow() && seen.join() === "ping",
      `a report with ${label} closes the session before a job or fallback`, seen.join());
  }
  {
    const seen = installWorker({ pingBuild: PAGE_BUILD, pingError: "self-test-failed" });
    const client = await freshClient();
    const error = await client.workerWillBeUsed().catch(e => e);
    const again = await client.workerWillBeUsed().catch(e => e);
    check(error?.code === "self-test-failed" && again?.code === error.code && seen.join() === "ping",
      "an explicit self-test error on the probe never enables the page fallback");
  }
  {
    installWorker({ pingBuild: undefined });
    const client = await freshClient();
    check((await client.workerWillBeUsed()) === false, "a worker older than the check (no build id) is not used");
  }
  {
    // A worker that answers a verify with a decrypt, as one from before
    // 2026-09-28 did. Its build id is faked to match so that this checks the
    // second line of defence on its own.
    installWorker({ pingBuild: PAGE_BUILD, answerOp: { verify: "decrypt" } });
    const client = await freshClient();
    let error = null;
    let result = null;
    try {
      result = await client.verifyViaWorker(new ArrayBuffer(8), "pw", null);
    } catch (e) {
      error = e;
    }
    check(error !== null && result === null, "an answer with the wrong op is refused", JSON.stringify(result));
    check(error?.code === "worker-failed", "as a worker failure", String(error?.code ?? error));
    check(client.workerKnownUnavailable() === true, "and that worker is not used again");
  }
  {
    // A streamed verify is an open-stream answered as a verify; that pairing
    // is the right one and must still be accepted.
    installWorker({ pingBuild: PAGE_BUILD, answerOp: { "open-stream": "verify" } });
    const client = await freshClient();
    let error = null;
    try {
      await client.verifyFileViaWorker(new Blob([new Uint8Array(8)]), "pw", null);
    } catch (e) {
      error = e;
    }
    check(error === null, "a streamed verify answered as a verify is accepted", String(error));
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}

console.log(failures === 0 ? "\nThe page uses only its own worker, and only the answer it asked for." : `\n${failures} check(s) FAILED.`);
process.exit(failures === 0 ? 0 : 1);
