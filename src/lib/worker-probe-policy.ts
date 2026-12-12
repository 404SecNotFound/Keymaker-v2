/**
 * When to retry a worker readiness probe, and when to stop paying for it.
 *
 * Extracted from `crypto-client.ts` so it can be tested at all. The wiring in
 * `ready()` resisted every browser test attempted — `page.route` never sees the
 * request the second `new Worker()` makes, the fix terminates the stalled worker
 * before its script lands so no worker event fires, and the later construction
 * is served from cache so no fetch happens. A responsiveness test written
 * against it passed with the fix reverted and was deleted. See `ready()` for the
 * full account.
 *
 * **So this pins the policy, not the wiring.** That is a real gap and is stated
 * rather than papered over: these tests cannot tell you `ready()` calls this
 * correctly. What they can tell you is that the decision itself — the part with
 * an off-by-one in it, and the part whose reset rule is easy to forget — is what
 * it is supposed to be.
 *
 * ## The decision
 *
 * Two failures are indistinguishable from the page's side and want opposite
 * answers. A cold cache fetching the worker script over a slow link is
 * transient, and treating it as permanent costs every later Argon2id derivation
 * a frozen tab. A worker that will never answer is permanent, and re-probing it
 * costs 10 s of every operation forever.
 *
 * Retrying once separates them for a bounded worst case. A probe that *answers*
 * clears the count, because the earlier timeout was then the slow link it was
 * assumed to be and should not be held against a later, unrelated hiccup.
 */

/** Timeouts tolerated before the worker is abandoned for the session. */
export const MAX_PROBE_TIMEOUTS = 2;

/**
 * How long one probe may take before the worker is presumed not to be
 * answering.
 *
 * Lives here rather than in `crypto-client.ts` because the duration and the
 * retry count are one policy, not two, and because this module is pure: a test
 * can import it without pulling `Worker`, `window` or the crypto bundle into
 * node. `WORST_CASE_PROBE_MS` below is the number a test actually needs, and
 * deriving it is the point — a browser test that hard-codes its own deadline
 * silently becomes a race the moment either constant here changes.
 */
export const PROBE_TIMEOUT_MS = 10_000;

/**
 * How long a press of Encrypt File waits for a worker that has not yet
 * answered, before it gives up and says so.
 *
 * Bounded by the save dialog, which needs the click's transient user
 * activation, and the wait is spent *before* the dialog is called. Chromium
 * keeps that activation for about five seconds (an inference from its
 * documented behaviour, not something this repository measures; the browser
 * test asserts the dialog still opens, with activation, for an answer that
 * arrives 800 ms into the wait). One second
 * leaves four-fifths of it for the rest of the click, and still covers the
 * ordinary cost of starting a worker and getting its first answer, which is
 * tens to a few hundred milliseconds from a warm cache. It is also about as
 * long as a person will sit looking at a button that has apparently done
 * nothing. Never raise it past 1.5 s without re-reading both of those.
 */
export const SAVE_DIALOG_WAIT_MS = 1_000;

/**
 * The longest `workerWillBeUsed()` can take to answer `false` when the worker
 * script never loads and never errors: every probe runs its full timeout, and
 * the last one gives up.
 *
 * This bit the freeze-warning browser test. Its assertion window was 20 s and
 * this value is 20 s, so the deadline *equalled* the worst case and the test
 * was decided by which side of the boundary the run landed on. Chromium and
 * WebKit fire an error event on an aborted worker script and resolve in
 * milliseconds, never reaching the timeout path at all; Firefox takes the
 * timeout path, which is why one engine of three failed intermittently.
 */
export const WORST_CASE_PROBE_MS = PROBE_TIMEOUT_MS * MAX_PROBE_TIMEOUTS;

export type ProbeDecision = "retry" | "give-up";

/**
 * The probe outcome tally for one page session.
 *
 * Deliberately a tiny object rather than two module-level variables: module
 * state cannot be reset between test cases, and a policy that cannot be
 * exercised twice in one process is a policy nobody tests.
 */
export class ProbePolicy {
  private timeouts = 0;

  /** A probe timed out. Returns whether the next call should try again. */
  onTimeout(): ProbeDecision {
    this.timeouts += 1;
    return this.timeouts >= MAX_PROBE_TIMEOUTS ? "give-up" : "retry";
  }

  /** A probe answered. The slate is clean. */
  onAnswer(): void {
    this.timeouts = 0;
  }

  /** How many timeouts have gone unanswered. Exposed for assertions only. */
  get unanswered(): number {
    return this.timeouts;
  }
}
