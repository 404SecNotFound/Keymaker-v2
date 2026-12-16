"use client";

import { embeddedWorkerURL, portable } from "@/lib/portable";

/**
 * Main-thread client for the crypto worker.
 *
 * Presents the same shape as calling `encryptContainer`/`decryptData` directly,
 * so the UI does not have to know which side of the boundary the work happened on,
 * and adds the one thing the in-thread version could never offer: a cancel that
 * actually stops the derivation.
 *
 * ## Falling back is not optional
 *
 * If a Worker cannot be constructed — an unusual embedding, a policy that
 * blocks it, a browser we have not met — the app must keep working rather than
 * lose encryption entirely. Every call therefore falls back to the in-thread
 * implementation. That path is slower and freezes the tab, which is exactly
 * what we are trying to escape, but a frozen tab beats a broken tool.
 *
 * The fallback is deliberately *silent* in the crypto sense: same functions,
 * same bytes, same errors. Only the responsiveness differs.
 */

import {
  encryptContainer,
  encryptContainerWithSharesRequired,
  encryptContainerWithSlots,
  decryptData,
  secureErase,
  KeymakerError,
  type KeymakerErrorCode,
  type KeymakerOptions,
  type DetectedFormat,
  type OpenedBy,
} from "./keymaker-crypto";
import type { WriteStage } from "./keym-v2";
import type { CryptoRequest, CryptoResponse } from "./crypto-worker";
import { ProbePolicy, PROBE_TIMEOUT_MS } from "./worker-probe-policy";
import { calibrateArgon2, type Calibration } from "./kdf-calibration";
import {
  describeSelfTestFailure,
  recordSelfTest,
  runPageSelfTests,
  selfTestFailed,
  selfTestState,
  workerSelfTestFailures,
  type SelfTestFailure,
} from "./self-test";

export interface DecryptOutcome {
  data: ArrayBuffer;
  format: DetectedFormat;
  keyFileUsed: boolean;
  /** v3 §5.2. Null for every format that carries no `slot_table_mac`. */
  slotTableAuthentic: boolean | null;
  /** The weak-KDF advisory for the slot that actually opened it, or null. */
  weakKdf: string | null;
}

interface Pending {
  resolve: (value: never) => void;
  reject: (reason: unknown) => void;
  /** The `op` a successful answer to this request must carry. */
  expect: Extract<CryptoResponse, { ok: true }>["op"];
}

/**
 * The `op` a successful answer carries, for each request `op`. An answer with
 * any other `op` came from a worker that read the request differently, such as
 * an older one that took a `verify` for a `decrypt` and handed back the
 * plaintext, and is refused.
 */
const ANSWER_OP: Record<Exclude<CryptoRequest["op"], "ack">, Extract<CryptoResponse, { ok: true }>["op"]> = {
  ping: "ping",
  encrypt: "encrypt",
  decrypt: "decrypt",
  verify: "verify",
  calibrate: "calibrate",
  "encrypt-stream": "encrypt-stream",
  "open-stream": "opened",
  drain: "drain",
  "close-stream": "close-stream",
};

/**
 * The worker bundle this page was built beside (scripts/build-crypto-worker.mjs
 * via next.config.js). Empty when the worker was not bundled by that script,
 * which turns the check off.
 */
const EXPECTED_WORKER_BUILD = process.env.KEYMAKER_WORKER_BUILD || "";

let worker: Worker | null = null;
/** Set once the worker has proven unusable, so we stop retrying on every call. */
let workerUnavailable = false;
/**
 * Resolves true once the worker has answered a probe, false if it cannot.
 *
 * This exists because of an ordering hazard. Buffers are *transferred* to the
 * worker, which detaches them on this side — so if the worker turns out to be
 * broken after we have already posted, there is nothing left to retry with and
 * the operation is simply lost. Proving the worker answers *before* handing it
 * the only copy of a user's plaintext removes that failure mode entirely.
 *
 * The probe costs one round-trip at warm-up, off the critical path.
 */
let readiness: Promise<boolean> | null = null;
/**
 * True only while the worker that will run the next job has answered a probe.
 * Set when the answer arrives (and only if that worker is still the current
 * one), cleared by `terminate`, so it is never true of a worker that is gone or
 * has not yet proved itself. See `workerProvenNow`.
 */
let workerProven = false;
let nextId = 1;
const pending = new Map<number, Pending>();

/**
 * Streams in flight, by the id of the request that started them. A `chunk`
 * message goes here and not to `pending`: it is a piece of the output, not the
 * operation's answer, which arrives as an ordinary response after the last one.
 */
const streams = new Map<number, { chunk: (seq: number, data: ArrayBuffer) => void }>();

/**
 * The worker holding an opened backup (phase 1 of a streamed decrypt), or
 * null. The worker keeps one session and ends it on any request but a drain,
 * so this is cleared by every `post` and by `terminate`, and taken by
 * `drainOpenedFileViaWorker`: it is never true of a worker that no longer
 * holds one.
 */
let openedIn: Worker | null = null;
/** Counts every request that ends a session, so an open can tell whether one overtook it. */
let postEpoch = 0;

/**
 * Why a streaming call was refused on a browser with no worker.
 *
 * There is deliberately no page-thread fallback for streaming. The in-memory
 * calls fall back because losing encryption outright is worse than a frozen
 * tab; a gigabyte read, sealed and handed back on the page's own thread is a
 * tab that stops responding for minutes with no way to stop it, and the
 * in-memory path still covers every file up to its own limit.
 */
export const STREAM_NEEDS_WORKER =
  "Large files are encrypted, opened and checked in Keymaker's background worker, and this browser could not " +
  "start one, so nothing was read. Files up to 100 MB can still be processed on the page.";

/**
 * What every in-flight operation is failed with when the user stops the work.
 *
 * A class rather than a message, because the readiness probe has to tell a
 * cancellation apart from every other reason its request can fail. A worker
 * that dies fails the probe too, and *that* must resolve to "no worker" so the
 * operation falls back in-thread; a cancellation must not. See `ready()`.
 */
export class CryptoCancelled extends Error {
  constructor() {
    super("Cancelled.");
    this.name = "CryptoCancelled";
  }
}

/** True when the last operation ran off the main thread. Exposed for tests. */
export let lastRunUsedWorker = false;

/**
 * Will the next operation run off the main thread?
 *
 * Asked *before* starting, so the page can say what is about to happen rather
 * than discovering it afterwards. `lastRunUsedWorker` answers the same question
 * one operation too late to warn anybody.
 *
 * This shares `ready()`'s cached verdict, so it costs nothing once the warm-up
 * probe has settled and cannot disagree with what the operation then does.
 */
export function workerWillBeUsed(): Promise<boolean> {
  return ready();
}

/**
 * Has this page already proven it cannot use a worker? Synchronous, for the
 * one caller that may not await before asking: a streamed encrypt has to open
 * the save dialog as the first thing after the click, and must not open it at
 * all on a browser that will then refuse to stream.
 *
 * True only on a settled verdict (no `Worker`, a constructor that threw, a
 * script that failed, or two probes that timed out). A probe still in flight
 * is not a verdict, and `encryptFileViaWorker` still refuses with a typed
 * error if it ends badly.
 */
export function workerKnownUnavailable(): boolean {
  return workerUnavailable || typeof Worker === "undefined";
}

/**
 * Has the current worker answered a probe? Synchronous.
 *
 * `workerKnownUnavailable` answers "has it failed", and a probe still in
 * flight, or a worker just thrown away by Stop, is neither. For a streamed
 * encrypt that gap is the dangerous one: the save dialog is opened first, on
 * the click's activation, and a dialog opened for a worker that then turns out
 * not to load may leave the file the person chose empty before the job is
 * refused. That decision asks this instead, and cannot await it.
 */
export function workerProvenNow(): boolean {
  return worker !== null && workerProven && !workerUnavailable;
}

/**
 * Start (or join) the probe and wait up to `maxMs` for the current worker to
 * answer it. Resolves true only if that worker has answered when it resolves,
 * which is to say `workerProvenNow()` is true at that moment.
 *
 * Resolves false, and never rejects, when:
 *   - the wait runs out (the probe keeps going; this only stops listening),
 *   - the probe settles negative,
 *   - or the probe is cancelled, by a Stop, a wipe or a switch of input. The
 *     caller tells these apart from its own state, not from this answer.
 *
 * It does not report anything to `onWorkerUnavailable`: a wait that ran out
 * or a cancelled probe is not a verdict on the worker.
 */
export function waitForWorkerProven(maxMs: number): Promise<boolean> {
  if (workerProvenNow()) return Promise.resolve(true);
  if (workerKnownUnavailable()) return Promise.resolve(false);
  return new Promise<boolean>((resolve) => {
    const timer = setTimeout(() => resolve(false), maxMs);
    ready().then(
      (answered) => {
        clearTimeout(timer);
        // The probe answered, but for the worker it was posted to: ask again
        // whether that is the worker that exists now.
        resolve(answered && workerProvenNow());
      },
      () => {
        clearTimeout(timer);
        resolve(false);
      }
    );
  });
}

const unavailableListeners = new Set<() => void>();
/**
 * Be told when the client has given up on workers for good: the worker's
 * `error` event, a constructor that threw, or the second probe timeout. Never
 * told about one timeout, which the policy retries, or about a cancelled probe,
 * which is not a verdict. There is nothing to be told the other way: a
 * worker that has answered is `workerProvenNow`, and the page asks that.
 */
export function onWorkerUnavailable(listener: () => void): () => void {
  unavailableListeners.add(listener);
  return () => {
    unavailableListeners.delete(listener);
  };
}
function reportUnavailable() {
  for (const listener of [...unavailableListeners]) listener();
}

// Never silently move a portable job onto the page after cancellation,
// a stale probe or a failed worker. Keep the hosted fallback unchanged.
function workerForOperation(available: boolean): Worker | null {
  if (!portable) return available ? spawn() : null;
  if (!available || !workerProvenNow()) {
    throw new KeymakerError("worker-failed", "The offline worker is unavailable. Reopen this file and try again.");
  }
  return worker;
}

function spawn(): Worker | null {
  if (workerUnavailable) return null;
  if (worker) return worker;

  try {
    // Served from the origin root, like sw.js, and bundled by
    // scripts/build-crypto-worker.mjs rather than by Turbopack — see that file
    // for why the idiomatic `new Worker(new URL(...))` does not survive a
    // static export here.
    //
    // BASE is the deployment subdirectory ("" at a domain root,
    // "/Keymaker-v2" on a GitHub Pages project site). Without it the worker
    // would be requested from the domain root and 404.
    const base = (process.env.KEYMAKER_BASE_PATH || "").replace(/\/$/, "");
    // Keep the hosted path visible to the module graph check. The offline
    // builder embeds the very same script as a document-scoped Blob URL.
    worker = new Worker(portable ? embeddedWorkerURL() : `${base}/crypto-worker.js`, {
      name: "keymaker-crypto",
    });

    worker.addEventListener("message", (event: MessageEvent<CryptoResponse>) => {
      const res = event.data;
      if (res.ok === true && res.op === "chunk") {
        const stream = streams.get(res.id);
        // A chunk for no stream (a verify, which posts none, or one this page
        // has already abandoned) is dropped, and its bytes with it.
        if (stream) stream.chunk(res.seq, res.data);
        else secureErase(res.data);
        return;
      }
      const entry = pending.get(res.id);
      if (!entry) return;
      pending.delete(res.id);

      if (res.ok === true && res.op !== entry.expect) {
        // Not the answer to the question asked. Whatever it carries is erased
        // rather than handed on, and the worker is not trusted again.
        const carried = (res as { data?: unknown }).data;
        if (carried instanceof ArrayBuffer) secureErase(carried);
        workerUnavailable = true;
        readiness = Promise.resolve(false);
        entry.reject(
          new KeymakerError(
            "worker-failed",
            "The background worker answered a different request than the one sent, so its " +
              "answer was discarded. Reload the page to load a matching copy and try again."
          )
        );
        failAllPending(new KeymakerError("worker-failed", "The background worker was stopped after a mismatched answer."));
        terminate();
        return;
      }

      if (res.ok === false) {
        // Rebuild the typed error. Without this the Phase 1 distinction is lost
        // in transit and every structural fault reads as a wrong password.
        entry.reject(
          res.code
            ? new KeymakerError(res.code as KeymakerErrorCode, res.message)
            : new Error(res.message)
        );
        return;
      }
      entry.resolve(res as never);
    });

    // A worker that dies takes every in-flight operation with it. Reject them
    // rather than leaving the UI waiting on a promise that can never settle.
    //
    // A script that fails to load reaches here too, and in that case retrying
    // would fail identically every time — so the worker is marked unusable and
    // everything afterwards runs in-thread.
    worker.addEventListener("error", () => {
      workerUnavailable = true;
      readiness = Promise.resolve(false);
      reportUnavailable();
      // Typed, so it survives the UI's "is this message safe to show"
      // filter. As a plain Error it fell through to the generic decrypt
      // string, "the password or key file may be incorrect", for a
      // failure that never looked at either. The readiness probe is the one
      // pending entry this must not reach as a verdict, and it does not:
      // the probe's handler resolves "no worker" for any reason at all.
      failAllPending(
        new KeymakerError(
          "worker-failed",
          "The background worker stopped before it finished, so the file and password " +
            "were not checked. Try again; if it keeps happening, this browser may not have " +
            "enough memory for this file's key-derivation settings."
        )
      );
      terminate();
    });

    return worker;
  } catch {
    workerUnavailable = true;
    worker = null;
    reportUnavailable();
    return null;
  }
}

// How long a probe may take now lives in `worker-probe-policy.ts` beside the
// retry count: the two are one policy, and a browser test needs to derive its
// deadline from both without importing this module's browser globals.

/**
 * The retry decision lives in `worker-probe-policy.ts` so it can be tested in
 * node. See that file for the reasoning, and for what its tests do *not* cover.
 */
const probes = new ProbePolicy();

/**
 * Has the worker answered a probe?
 *
 * The docstring here used to say "deliberately not cached as unavailable on
 * timeout alone… cached as unavailable only when construction throws or the
 * script errors." The code did not do that. `readiness` *is* the cache, and
 * `if (readiness) return readiness` hands back a promise already resolved
 * `false` for the rest of the session — so one slow first probe disabled the
 * worker exactly as thoroughly as a script that failed to load, silently, with
 * a comment above it saying otherwise.
 *
 * That mattered more than it looks. Everything still worked: the in-thread
 * fallback writes an identical container and Stop is honest about what it did.
 * But with Argon2id the fallback derives on the main thread, which blocks the
 * event loop for the whole derivation — so the Stop button never renders and
 * the tab is frozen for as long as the KDF runs, which §6 permits to be
 * minutes. One transient hiccup at load bought that for the session.
 *
 * So a timeout now clears the cache and discards the worker, and the next call
 * spawns a fresh one and probes again. The worker is discarded rather than
 * re-probed because the likeliest cause is a script fetch that has not landed:
 * pinging the same half-loaded worker a second time waits for the same thing.
 *
 * ## Testing a timeout
 *
 * A timeout is driven by swallowing the `ping` the page posts, which leaves a
 * real worker that never answers (`tests/browser/worker-gate.spec.ts`).
 * Driving it by delaying the script from Playwright did not work, and the attempts are
 * recorded so nobody repeats them. Delaying `crypto-worker.js` with
 * `page.route` intercepts the warm-up request and then never sees the one the
 * next `new Worker()` makes — a worker starts executing while the intercepted
 * request is still held. That is not the service worker: deleting
 * `navigator.serviceWorker` before load changes nothing. Counting worker events
 * or script fetches does not distinguish the two builds either, because the fix
 * terminates the stalled worker before its script lands and the later
 * construction is served from cache.
 *
 * A test was written against main-thread responsiveness and **passed with this
 * fix reverted** — the probe never timed out, so the scenario never happened.
 * It was deleted rather than kept: a check that cannot fail is worse than none,
 * and this file has been bitten by exactly that before.
 *
 * What is established: the old behaviour was confirmed by instrumenting this
 * function in a real page — `readiness` is the cache, `if (readiness) return
 * readiness` hands back the settled promise, and `cancelAllCryptoWork()` is
 * what usually rescues it, which is why the fault is "until the next state
 * change" rather than "for the session".
 */
function ready(): Promise<boolean> {
  // A failed startup self-test, in either realm, closes every path: the worker
  // and the in-thread fallback alike. The page does not render the tool after
  // a failure, so this is the second wall, for anything that still calls in.
  if (selfTestFailed()) return Promise.reject(selfTestRefusal());
  // Nothing is sent anywhere, worker or in-thread fallback, before this page's
  // own run has passed. It is the run the gate already started, so this only
  // waits; then it asks again, and lands on one of the two lines above or the
  // probe below.
  if (selfTestState().status !== "passed") return runPageSelfTests().then(() => ready());
  if (readiness) return readiness;
  const w = spawn();
  if (!w) {
    readiness = Promise.resolve(false);
    return readiness;
  }
  const id = nextId++;
  readiness = new Promise<boolean>((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      if (probes.onTimeout() === "give-up") {
        // Twice is a pattern. Stop paying the probe on every call.
        workerUnavailable = true;
        terminate();
        reportUnavailable();
      } else {
        // Throw away the worker that did not answer and let the next call try
        // a fresh one. Assigning null here is safe: this runs on a later task,
        // by which time `readiness` holds the promise being resolved.
        terminate();
        readiness = null;
      }
      resolve(false);
    }, PROBE_TIMEOUT_MS);
    function refuseStartup(failures: SelfTestFailure[]) {
      recordSelfTest("worker", { ok: false, ran: [], ms: 0, failures });
      workerUnavailable = true;
      terminate();
      reportUnavailable();
      reject(selfTestRefusal());
    }
    pending.set(id, {
      expect: "ping",
      resolve: ((answer: { ok?: unknown; build?: unknown; selfTest?: unknown }) => {
        clearTimeout(timer);
        // A late answer clears the slate: the earlier timeout was the slow link
        // it was assumed to be, and should not count against a later hiccup.
        probes.onAnswer();
        if (EXPECTED_WORKER_BUILD && answer?.build !== EXPECTED_WORKER_BUILD) {
          // A worker from another build, typically an older crypto-worker.js
          // kept by the service worker under newer HTML. It would run, and
          // ignore every request field it does not know. Not a transient
          // fault: the page uses its in-thread code for the rest of the visit,
          // and this worker is never marked proven.
          workerUnavailable = true;
          terminate();
          resolve(false);
          return;
        }
        // The worker's own run of the startup self-tests. A worker of this
        // build always sends one, so an answer without it is treated as a
        // failure rather than as a pass nobody ran. Not a fallback case: the
        // engine that failed may be the one the page would fall back to.
        const failures = workerSelfTestFailures(answer?.ok === true ? answer.selfTest : undefined);
        if (failures.length) return refuseStartup(failures);
        // Only the worker that is still current. An answer that arrives after
        // its worker was thrown away must not vouch for the next one.
        if (worker === w) workerProven = true;
        resolve(true);
      }) as unknown as (v: never) => void,
      reject: (reason) => {
        clearTimeout(timer);
        // A worker can also reject the probe itself. Never translate an
        // explicit cryptographic failure into permission to run in-thread.
        if (reason instanceof KeymakerError && reason.code === "self-test-failed") {
          return refuseStartup([{ check: "worker-self-test", primitive: "worker", reason: "the background worker failed its self-test" }]);
        }
        // Stop, pressed while the probe was still out, used to land here as
        // "the worker is unavailable": the operation awaiting this promise
        // woke with `false`, took the no-worker branch and ran the whole
        // derivation on the main thread, uncancellable, with the UI having
        // just said "Stopped". A cancellation is not a verdict on the worker;
        // it is the end of the operation, so it is thrown to whoever was
        // waiting. Every other failure (the script erroring) still resolves
        // to "no worker", which is what the in-thread fallback is for.
        if (reason instanceof CryptoCancelled) reject(reason);
        else resolve(false);
      },
    });
    w.postMessage({ id, op: "ping" } satisfies CryptoRequest);
  });
  return readiness;
}

/** The typed refusal every operation gets after a failed self-test. */
function selfTestRefusal(): KeymakerError {
  const s = selfTestState();
  const named = s.status === "failed" && s.failures[0] ? ` (${describeSelfTestFailure(s.failures[0], s.realm)})` : "";
  return new KeymakerError(
    "self-test-failed",
    `This browser failed Keymaker's self-test${named}, so nothing was encrypted or decrypted.`
  );
}

function failAllPending(reason: unknown) {
  // Streams first: a chunk that arrives between the two must not be handed to
  // a writer whose operation has already been failed.
  streams.clear();
  for (const [, entry] of pending) entry.reject(reason);
  pending.clear();
}

function terminate() {
  // A terminated worker's heap is gone, and an opened backup with it.
  openedIn = null;
  workerProven = false;
  if (worker) {
    worker.terminate();
    worker = null;
  }
}

/**
 * Abandon every in-flight operation and stop the work.
 *
 * Terminating is the only way to actually halt a synchronous WASM derivation,
 * so the worker is thrown away and a fresh one spawned on the next call. That
 * is cheap relative to an Argon2id run, and it is the difference between a
 * cancel that stops burning the user's battery and one that merely stops
 * listening.
 *
 * **Returns whether work was actually stopped**, which is not the same question
 * as whether the caller should stop waiting. With no worker there is nothing to
 * terminate: the derivation is running in this realm, WebCrypto will finish it,
 * and all a caller can do is discard the result. That is still worth doing, but
 * it is not a cancellation and the UI must not claim it is — the meter that
 * certified a password it had not earned the right to certify is the same
 * mistake in a different place.
 */
export function cancelAllCryptoWork(): boolean {
  if (!worker) return false;
  failAllPending(new CryptoCancelled());
  terminate();
  // The next call spawns a fresh worker, which has to prove itself again.
  readiness = null;
  return true;
}

function post<T extends CryptoResponse>(
  w: Worker,
  request: CryptoRequest,
  transfer: Transferable[],
  display?: MessagePort
): Promise<T> {
  // The worker ends an opened backup's session on every request but a drain
  // (and an ack, which is never posted through here).
  if (request.op !== "drain") {
    openedIn = null;
    postEpoch++;
  }
  return new Promise<T>((resolve, reject) => {
    // A streamed verify is an `open-stream` whose purpose is "verify", and it
    // is answered as a verify.
    const expect =
      request.op === "open-stream" && (request as { purpose?: string }).purpose === "verify"
        ? "verify"
        : ANSWER_OP[request.op as keyof typeof ANSWER_OP];
    pending.set(request.id, { resolve: resolve as (v: never) => void, reject, expect });
    try {
      if (display) {
        try {
          w.postMessage(request, [...transfer, display]);
          return;
        } catch (error) {
          // Some hosts expose MessageChannel but cannot transfer a port.
          // Only a synchronous clone refusal precedes dispatch. Never retry
          // a job after the worker might have started it.
          if (!(error instanceof DOMException && error.name === "DataCloneError")) throw error;
        }
      }
      w.postMessage(request, transfer);
    } catch (error) {
      pending.delete(request.id);
      reject(error);
    }
  });
}

/**
 * Optional, single-job display channel. Keep the request, terminal response,
 * chunk acknowledgements and verify-only protocol unchanged. No port is ever
 * sent with a reader request. Its only possible inputs here are three names.
 */
async function postWrite<T extends CryptoResponse>(
  worker: Worker,
  request: Extract<CryptoRequest, { op: "encrypt" | "encrypt-stream" }>,
  transfer: Transferable[],
  observe?: (stage: WriteStage) => void
): Promise<T> {
  if (!observe || typeof MessageChannel === "undefined") return post<T>(worker, request, transfer);
  let display: MessageChannel;
  try {
    display = new MessageChannel();
  } catch {
    // A display channel is optional even when the constructor is exposed.
    return post<T>(worker, request, transfer);
  }
  const { port1, port2 } = display;
  port1.onmessage = ({ data }: MessageEvent<unknown>) => {
    if (data === "sealing") port1.close();
    if (data === "deriving" || data === "wrapping" || data === "sealing") observe?.(data);
  };
  try {
    return await post<T>(worker, request, transfer, port2);
  } catch (error) {
    port1.close();
    throw error;
  } finally {
    // The worker reply and the display port have separate queues. WebKit
    // can deliver success before the last stage. Let the port drain through
    // sealing, but release the UI immediately so it cannot regress from saved.
    observe = undefined;
    port2.close();
  }
}

export interface EncryptOutcome {
  data: ArrayBuffer;
  /** §4.6, present only when `shamir` was requested. Produced once, never again. */
  shares?: string[] | undefined;
}

export async function encryptViaWorker(
  data: ArrayBuffer,
  password: string,
  keyFile: ArrayBuffer | null,
  options: KeymakerOptions,
  shamir?: { threshold: number; count: number; withPassword?: boolean },
  passkey?: { prfOutput: Uint8Array; salt: Uint8Array },
  onWriteStage?: (stage: WriteStage) => void
): Promise<EncryptOutcome> {
  try {
    return await encryptViaWorkerInner(data, password, keyFile, options, shamir, passkey, onWriteStage);
  } finally {
    // §4.7. The page's own copy of the PRF output, which the worker's copy
    // (structured-cloned, not transferred) does not cover. Both halves have to
    // erase or neither is erased: this is a 32-byte secret that unwraps a slot
    // by itself, and it outlives the operation in whichever heap keeps it.
    //
    // Owned here rather than by `addPasskeySlotKeym2`, on the same reasoning
    // that put the master key's erase in the generator and not in
    // `encryptKeym2WithExplicitSecrets`: the conformance surface is called
    // repeatedly with the same fixture and must not consume its argument. The
    // boundary the secret entered by is the boundary that cleans it up.
    secureErase(passkey?.prfOutput);
  }
}

async function encryptViaWorkerInner(
  data: ArrayBuffer,
  password: string,
  keyFile: ArrayBuffer | null,
  options: KeymakerOptions,
  shamir?: { threshold: number; count: number; withPassword?: boolean },
  passkey?: { prfOutput: Uint8Array; salt: Uint8Array },
  onWriteStage?: (stage: WriteStage) => void
): Promise<EncryptOutcome> {
  const w = workerForOperation(await ready());
  if (!w) {
    lastRunUsedWorker = false;
    try {
      const localOptions = { ...options, onWriteStage };
      // The same three branches the worker takes, through the same calls, so a
      // browser without a Worker writes the same backup, slot for slot.
      if (shamir?.withPassword) {
        // §4.8: one slot that needs the password and the strips together, and
        // nothing beside it.
        if (passkey) {
          throw new KeymakerError(
            "invalid-input",
            "A passkey would open this backup on its own, and it was set to need the password and the strips together."
          );
        }
        return await encryptContainerWithSharesRequired(
          data, password, keyFile, localOptions, shamir.threshold, shamir.count
        );
      }
      if (shamir || passkey) {
        // Roadmap 9.3: every way in, in one write, so the password is derived
        // once. It used to be derived again for each slot enrolled after it.
        return await encryptContainerWithSlots(data, password, keyFile, localOptions, {
          shamir: shamir ? { threshold: shamir.threshold, count: shamir.count } : undefined,
          passkey,
        });
      }
      return { data: await encryptContainer(data, password, keyFile, localOptions) };
    } finally {
      // The worker path transfers `data`, which detaches it here and leaves
      // the worker holding the only copy; the worker erases that copy in its
      // own `finally`. The no-worker fallback never transfers it, and neither encryptContainer nor encryptKeym2 erases its
      // plaintext input (they erase the key file and master key, not this), so
      // the plaintext would otherwise outlive the operation in the page heap.
      // The caller hands `data` to this function as owned on both paths, so zero
      // it here to keep the fallback's cleanup identical to the worker path's.
      secureErase(data);
    }
  }
  lastRunUsedWorker = true;

  const id = nextId++;
  // Transferring detaches these buffers on this side, which is the point: one
  // copy of the plaintext, and of the key file, in the realm doing the work.
  //
  // The key file used to be structured-cloned when a share set or passkey was
  // enrolled, because the worker read it twice (once to write, once to reopen
  // the container for each enrolment) and the page erased its own copy
  // afterwards. The worker now writes every slot in one call and reads it once,
  // so it is transferred on every path and no copy stays here to erase.
  const transfer: Transferable[] = [data];
  if (keyFile) transfer.push(keyFile);

  const res = await postWrite<Extract<CryptoResponse, { op: "encrypt"; ok: true }>>(
    w,
    { id, op: "encrypt", data, password, keyFile, options, shamir, passkey },
    transfer,
    onWriteStage
  );
  return { data: res.data, shares: res.shares };
}

/**
 * Measure this device and choose Argon2id parameters for an unlock budget.
 *
 * Returns `null` when there is no Worker to measure in. That is deliberately
 * not a silent fallback to a main-thread measurement: every other operation
 * here degrades to the in-thread path because losing encryption entirely would
 * be worse than a frozen tab, and none of that reasoning applies to a
 * convenience that the user can simply decline. A second timing path, running
 * under conditions the solver was never given, is a worse answer than "not
 * available here" — so the caller is told, and the existing settings stand.
 */
export async function calibrateViaWorker(
  budgetMs: number,
  timeCost: number,
  parallelism: number
): Promise<Calibration | null> {
  const w = workerForOperation(await ready());
  if (!w) {
    lastRunUsedWorker = false;
    return null;
  }
  lastRunUsedWorker = true;

  const id = nextId++;
  const res = await post<Extract<CryptoResponse, { op: "calibrate"; ok: true }>>(
    w,
    { id, op: "calibrate", parallelism },
    []
  );
  return calibrateArgon2({ low: res.low, high: res.high, budgetMs, timeCost, parallelism });
}

export async function decryptViaWorker(
  data: ArrayBuffer,
  password: string,
  keyFile: ArrayBuffer | null,
  shares?: string[],
  prfOutput?: Uint8Array
): Promise<DecryptOutcome> {
  // The unlock counterpart of the erase in `encryptViaWorker`, and the one
  // that matters more: a failed unlock throws out of here, and failed unlocks
  // are what someone repeats. Without the `finally` every attempt left another
  // copy behind.
  try {
    const w = workerForOperation(await ready());
    if (!w) {
      lastRunUsedWorker = false;
      return await decryptData(data, password, keyFile, shares, prfOutput);
    }
    lastRunUsedWorker = true;

    const id = nextId++;
    const transfer: Transferable[] = [data];
    if (keyFile) transfer.push(keyFile);

    const res = await post<Extract<CryptoResponse, { op: "decrypt"; ok: true }>>(
      w,
      { id, op: "decrypt", data, password, keyFile, shares, prfOutput },
      transfer
    );
    return {
      data: res.data,
      format: res.format,
      keyFileUsed: res.keyFileUsed,
      slotTableAuthentic: res.slotTableAuthentic,
      weakKdf: res.weakKdf,
    };
  } finally {
    secureErase(prfOutput);
  }
}

export interface VerifyOutcome {
  format: DetectedFormat;
  /** The authenticated plaintext's length. The plaintext itself never arrives. */
  bytes: number;
  openedBy: OpenedBy;
  keyFileUsed: boolean;
  slotTable: "authentic" | "changed" | "not_available";
  weakKdf: string | null;
  /**
   * False when there was no worker and the check ran on this page's thread.
   *
   * The caller has to say so. Only the worker keeps the plaintext out of the
   * page, and a fallback that did the same work here without saying it would
   * be the confinement claim with the confinement removed.
   */
  inWorker: boolean;
}

/**
 * Prove a backup opens without handing its contents to the page (roadmap 9.2).
 *
 * The worker decrypts, counts, erases and answers with the count; the
 * response carries no buffer. `decryptViaWorker` is still the call for a
 * decrypt the user asked to see.
 *
 * ## With no worker
 *
 * The same reader runs here instead, and the plaintext it returns is erased
 * before this function returns — but it did exist in this heap, so the
 * outcome says `inWorker: false` and the page tells the user. Refusing to
 * verify at all would leave someone checking a backup on a browser without
 * workers no way to check it, and the fallback is the in-thread decrypt they
 * could run anyway; what it must not do is claim the worker's property.
 */
export async function verifyViaWorker(
  data: ArrayBuffer,
  password: string,
  keyFile: ArrayBuffer | null,
  shares?: string[],
  prfOutput?: Uint8Array
): Promise<VerifyOutcome> {
  try {
    const w = workerForOperation(await ready());
    if (!w) {
      lastRunUsedWorker = false;
      const result = await decryptData(data, password, keyFile, shares, prfOutput);
      const bytes = result.data.byteLength;
      secureErase(result.data);
      return {
        format: result.format,
        bytes,
        openedBy: result.openedBy,
        keyFileUsed: result.keyFileUsed,
        slotTable:
          result.slotTableAuthentic === null
            ? "not_available"
            : result.slotTableAuthentic
              ? "authentic"
              : "changed",
        weakKdf: result.weakKdf,
        inWorker: false,
      };
    }
    lastRunUsedWorker = true;

    const id = nextId++;
    const transfer: Transferable[] = [data];
    if (keyFile) transfer.push(keyFile);

    const res = await post<Extract<CryptoResponse, { op: "verify"; ok: true }>>(
      w,
      { id, op: "verify", data, password, keyFile, shares, prfOutput },
      transfer
    );
    return {
      format: res.format,
      bytes: res.bytes,
      openedBy: res.openedBy,
      keyFileUsed: res.keyFileUsed,
      slotTable: res.slotTable,
      weakKdf: res.weakKdf,
      inWorker: true,
    };
  } finally {
    // As in decryptViaWorker: the page's copy of the PRF output, on every exit.
    secureErase(prfOutput);
  }
}

// ---------------------------------------------------------------------------
// Streaming: a File read in the worker, the container written by the page
// ---------------------------------------------------------------------------

/**
 * Stop a stream whose writer failed, and fail its operation with that error.
 *
 * The worker is still sealing toward a writer that has stopped, and
 * terminating it is the only way to stop it — the same reason Stop terminates.
 * The operation is taken out of `pending` before anything else is failed, so
 * it alone is rejected with the writer's error (a full disk is what the person
 * needs to hear about, not "Cancelled."); anything else in flight dies with
 * the worker as a cancellation.
 */
function abortStream(id: number, reason: unknown): void {
  const entry = pending.get(id);
  pending.delete(id);
  streams.delete(id);
  failAllPending(new CryptoCancelled());
  terminate();
  readiness = null;
  entry?.reject(reason);
}

export interface StreamEncryptOutcome {
  /** The container's length: the sum of every chunk handed to `onChunk`. */
  bytes: number;
  /** The container's bytes before its first payload chunk, as handed to `onChunk` first. */
  head: Uint8Array;
  /** Lowercase hex SHA-256 of every byte handed to `onChunk`, computed in the worker as it sealed them. */
  digest: string;
  /** §4.6, present only when `shamir` was requested. Produced once, never again. */
  shares?: string[] | undefined;
}

/**
 * Encrypt a `File` of up to `MAX_STREAM_PLAINTEXT_SIZE` without holding it.
 *
 * The worker slices the file and seals it a chunk at a time; each piece of the
 * container reaches `onChunk` in order, and the next is acknowledged only once
 * `onChunk` has resolved, so at most `STREAM_WINDOW` pieces are ever waiting
 * on this side. The promise resolves once every piece has been written: until
 * then what `onChunk` has received is a prefix of a container, not a
 * container, and on a rejection it is the caller's to discard.
 *
 * - If `onChunk` rejects, the worker is terminated and this rejects with that
 *   error.
 * - Stop (`cancelAllCryptoWork`) terminates the worker; this rejects with
 *   `CryptoCancelled`.
 * - With no worker this is refused with a typed error and nothing is read:
 *   there is no page-thread fallback for streaming (`STREAM_NEEDS_WORKER`).
 *
 * The key file is transferred to the worker and the PRF output erased here on
 * every exit, as `encryptViaWorker` does; a key file that never reached the
 * worker (a refusal, a Stop during the readiness probe) is erased here too.
 */
export async function encryptFileViaWorker(
  file: File,
  password: string,
  keyFile: ArrayBuffer | null,
  options: KeymakerOptions,
  onChunk: (bytes: Uint8Array) => Promise<void>,
  shamir?: { threshold: number; count: number; withPassword?: boolean },
  passkey?: { prfOutput: Uint8Array; salt: Uint8Array },
  onWriteStage?: (stage: WriteStage) => void
): Promise<StreamEncryptOutcome> {
  try {
    const w = workerForOperation(await ready());
    if (!w) {
      lastRunUsedWorker = false;
      throw new KeymakerError("unsupported-config", STREAM_NEEDS_WORKER);
    }
    lastRunUsedWorker = true;

    const id = nextId++;
    // One write at a time, in order. Each chunk is acknowledged only after the
    // write before it and its own have resolved.
    let writes: Promise<void> = Promise.resolve();
    let writeFailure: { error: unknown } | null = null;
    streams.set(id, {
      chunk: (seq, data) => {
        writes = writes.then(async () => {
          if (writeFailure || !streams.has(id)) return;
          try {
            await onChunk(new Uint8Array(data));
          } catch (error) {
            writeFailure = { error };
            abortStream(id, error);
            return;
          }
          if (streams.has(id)) w.postMessage({ id: nextId++, op: "ack", stream: id, seq } satisfies CryptoRequest);
        });
      },
    });

    try {
      const transfer: Transferable[] = keyFile ? [keyFile] : [];
      const res = await postWrite<Extract<CryptoResponse, { op: "encrypt-stream"; ok: true }>>(
        w,
        { id, op: "encrypt-stream", file, password, keyFile, options, shamir, passkey },
        transfer,
        onWriteStage
      );
      // The worker answers only once every chunk is acknowledged, so this has
      // already settled; awaiting it keeps "resolved" meaning "all written"
      // even if that ever stops being true.
      await writes;
      if (writeFailure) throw (writeFailure as { error: unknown }).error;
      return { bytes: res.bytes, head: new Uint8Array(res.head), digest: res.digest, shares: res.shares };
    } catch (error) {
      // No further chunk is started, and the rejection waits for a write
      // already in progress (which never rejects: its failure is caught
      // above). So when this settles the caller's writer is idle and what it
      // holds can be discarded without racing a write still landing.
      streams.delete(id);
      await writes;
      throw error;
    } finally {
      streams.delete(id);
    }
  } finally {
    // Both no-ops when the buffer was transferred (a detached buffer has
    // nothing left to erase); both needed on every path where it was not.
    secureErase(passkey?.prfOutput);
    secureErase(keyFile);
  }
}

/**
 * `verifyViaWorker` for a `File` of up to `MAX_STREAM_CONTAINER_SIZE`: the
 * worker reads the container a chunk at a time, counts and erases the
 * plaintext, and answers with the count and what the reader established. No
 * chunk crosses. With `digest`, the answer carries the SHA-256 of exactly the
 * container bytes the reader read.
 *
 * KEYM v1 and the IttyBitz formats are refused (they cannot be read a chunk at
 * a time); with no worker the call is refused, unlike `verifyViaWorker`.
 * Erases the PRF output and any key file that did not reach the worker.
 */
export async function verifyFileViaWorker(
  file: File,
  password: string,
  keyFile: ArrayBuffer | null,
  shares?: string[],
  prfOutput?: Uint8Array,
  opts?: { digest?: boolean }
): Promise<VerifyOutcome & { digest: string | null }> {
  try {
    const w = workerForOperation(await ready());
    if (!w) {
      lastRunUsedWorker = false;
      throw new KeymakerError("unsupported-config", STREAM_NEEDS_WORKER);
    }
    lastRunUsedWorker = true;

    const id = nextId++;
    const transfer: Transferable[] = keyFile ? [keyFile] : [];
    const res = await post<Extract<CryptoResponse, { op: "verify"; ok: true }>>(
      w,
      {
        id,
        op: "open-stream",
        file,
        password,
        keyFile,
        shares,
        prfOutput,
        purpose: "verify",
        digest: opts?.digest === true,
      },
      transfer
    );
    return {
      format: res.format,
      bytes: res.bytes,
      openedBy: res.openedBy,
      keyFileUsed: res.keyFileUsed,
      slotTable: res.slotTable,
      weakKdf: res.weakKdf,
      inWorker: true,
      digest: res.digest,
    };
  } finally {
    secureErase(prfOutput);
    secureErase(keyFile);
  }
}

// ---------------------------------------------------------------------------
// Streamed decrypt: open, then drain to a file the page chose (§5.5)
// ---------------------------------------------------------------------------

/** What phase 1 of a streamed decrypt established. Not a result: nothing past chunk 0 is checked. */
export interface OpenedFileOutcome {
  format: DetectedFormat;
  /** The plaintext length the drain will hand over if every chunk verifies. */
  bytes: number;
  openedBy: OpenedBy;
  keyFileUsed: boolean;
  slotTable: "authentic" | "changed" | "not_available";
  weakKdf: string | null;
}

/** Why a drain was refused: nothing is open in the worker. */
export const NOTHING_OPENED = "There is no opened backup to save. Open it again, then save it.";

/**
 * Phase 1 of a streamed decrypt: open a KEYM v2, v3 or v4 container in a
 * `File` of up to `MAX_STREAM_CONTAINER_SIZE` in the worker (the slot walk
 * and chunk 0), and keep it open there for `drainOpenedFileViaWorker`.
 *
 * No plaintext crosses. The answer says what opened it and how large its
 * contents are, and that is all it can say: a container whose last chunk is
 * corrupt or missing opens here, and fails only when drained. So this is
 * never a result to show as one (§5.5).
 *
 * KEYM v1 and the IttyBitz formats are refused by name; with no worker the
 * call is refused (`STREAM_NEEDS_WORKER`). The key file is transferred and the
 * PRF output erased here on every exit, as `verifyFileViaWorker` does.
 */
export async function openFileViaWorker(
  file: File,
  password: string,
  keyFile: ArrayBuffer | null,
  shares?: string[],
  prfOutput?: Uint8Array
): Promise<OpenedFileOutcome> {
  try {
    const w = workerForOperation(await ready());
    if (!w) {
      lastRunUsedWorker = false;
      throw new KeymakerError("unsupported-config", STREAM_NEEDS_WORKER);
    }
    lastRunUsedWorker = true;

    const id = nextId++;
    const transfer: Transferable[] = keyFile ? [keyFile] : [];
    const answer = post<Extract<CryptoResponse, { op: "opened"; ok: true }>>(
      w,
      { id, op: "open-stream", file, password, keyFile, shares, prfOutput, purpose: "decrypt", digest: false },
      transfer
    );
    const posted = postEpoch;
    const res = await answer;
    // Only if nothing has been posted or terminated since: either would have
    // ended the session this answer describes.
    if (worker === w && postEpoch === posted) openedIn = w;
    return {
      format: res.format,
      bytes: res.bytes,
      openedBy: res.openedBy,
      keyFileUsed: res.keyFileUsed,
      slotTable: res.slotTable,
      weakKdf: res.weakKdf,
    };
  } finally {
    secureErase(prfOutput);
    secureErase(keyFile);
  }
}

/**
 * Phase 2 of a streamed decrypt: drain the backup `openFileViaWorker` opened.
 *
 * Each verified chunk of plaintext reaches `onChunk` in order, in a buffer
 * transferred from the worker, and is acknowledged only once `onChunk` has
 * resolved; it is erased here as soon as `onChunk` settles, so the caller
 * writes it and keeps nothing. At most `STREAM_WINDOW` chunks wait here.
 *
 * **Resolves only on the worker's final `drain` answer**, which it sends only
 * after the last chunk opened under `final_flag`, the payload was consumed
 * exactly, the v4 checks passed and every chunk was acknowledged. That is the
 * caller's one signal to commit (§5.5). Until then what `onChunk` received is
 * not a verified prefix of anything, and on a rejection the caller discards it.
 *
 * - If `onChunk` rejects, the worker is terminated and this rejects with that
 *   error.
 * - Stop (`cancelAllCryptoWork`) terminates the worker; this rejects with
 *   `CryptoCancelled`.
 * - With nothing open (never opened, already drained, discarded, or the worker
 *   since replaced) this is refused with a typed error and nothing is posted.
 */
export async function drainOpenedFileViaWorker(
  onChunk: (bytes: Uint8Array) => Promise<void>
): Promise<{ bytes: number }> {
  const w = openedIn;
  if (!w || w !== worker) {
    openedIn = null;
    throw new KeymakerError("invalid-input", NOTHING_OPENED);
  }
  // Single use: the worker ends the session when the drain settles.
  openedIn = null;
  lastRunUsedWorker = true;

  const id = nextId++;
  let writes: Promise<void> = Promise.resolve();
  let writeFailure: { error: unknown } | null = null;
  streams.set(id, {
    chunk: (seq, data) => {
      writes = writes.then(async () => {
        const bytes = new Uint8Array(data);
        if (writeFailure || !streams.has(id)) {
          secureErase(bytes);
          return;
        }
        try {
          await onChunk(bytes);
        } catch (error) {
          writeFailure = { error };
          abortStream(id, error);
          return;
        } finally {
          // Plaintext. The caller has written it, or failed to; either way
          // this page has no further use for its copy.
          secureErase(bytes);
        }
        if (streams.has(id)) w.postMessage({ id: nextId++, op: "ack", stream: id, seq } satisfies CryptoRequest);
      });
    },
  });

  try {
    const res = await post<Extract<CryptoResponse, { op: "drain"; ok: true }>>(w, { id, op: "drain" }, []);
    // The worker answers only once every chunk is acknowledged, and a chunk is
    // acknowledged only after its write resolved, so this has settled.
    await writes;
    if (writeFailure) throw (writeFailure as { error: unknown }).error;
    return { bytes: res.bytes };
  } catch (error) {
    // As in `encryptFileViaWorker`: no further chunk is started, and the
    // rejection waits for a write already in progress, so the caller's target
    // is idle when it is told to discard.
    streams.delete(id);
    await writes;
    throw error;
  } finally {
    streams.delete(id);
  }
}

/**
 * Does the worker still hold the backup `openFileViaWorker` opened? False once
 * anything else was posted to it, it was terminated, or the backup was drained
 * or discarded. Asked before phase 2 opens the save dialog, so a session that
 * has already ended never creates a file.
 */
export function openedFileHeld(): boolean {
  return openedIn !== null && openedIn === worker;
}

/**
 * End phase 1 without saving: the worker drops the opened backup and erases
 * the keys and chunk 0 it held. A no-op when nothing is open. Not for a drain
 * in progress; Stop (`cancelAllCryptoWork`) ends that.
 */
export function discardOpenedFile(): void {
  const w = openedIn;
  openedIn = null;
  if (!w || w !== worker) return;
  void post(w, { id: nextId++, op: "close-stream" }, []).catch(() => {
    // A worker that died has dropped the session with its heap.
  });
}

/**
 * Start the worker and let it pull in its lazy dependencies early.
 *
 * Same reasoning as the existing dependency warm-up: the first Argon2id call
 * would otherwise pay for fetching hash-wasm, and if that first call happens
 * offline the chunk has to already be cached. Spawning here means the worker
 * chunk is fetched during idle time rather than at the moment someone presses
 * Encrypt.
 */
export function warmCryptoWorker(): void {
  // A Stop pressed during the warm-up probe rejects it; nobody is waiting on
  // this one, so there is nothing to tell.
  void ready().catch(() => {});
}
