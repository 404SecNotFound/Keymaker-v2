import { test, expect, type Browser, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { visible, selectCrypto, encryptText, STRONG_PASSWORD } from "./helpers";
import { PROBE_TIMEOUT_MS } from "../../src/lib/worker-probe-policy";
import { bridgeContainer, chosenFile, instrument, picker, toast, workerOps, writePlaintext } from "./stream-helpers";

/**
 * The page's idea of whether a crypto worker exists must follow the worker,
 * and a save dialog must not open for a worker that has not answered.
 *
 * `workerAvailable` in the encryptor state decides the dropzone's second line,
 * the largest file either picker accepts, and the wording of every size
 * refusal. It used to be asked once, at mount, from the warm-up probe. Ways
 * for that single answer to stop being true, each held here:
 *
 *  1. **The probe is cancelled.** The first click that switches input type
 *     calls `cancelAllCryptoWork`, which terminates the worker. A terminated
 *     worker delivers no `error` event, so when its script was going to fail
 *     the verdict never arrived and the state kept the optimistic `true` it
 *     starts with: "1 GB max, saved where you choose" on a page whose real
 *     limit is 100 MB.
 *  2. **A worker that was fine dies.** The client marks itself unavailable on
 *     the `error` event; the state did not hear. The test makes it happen by
 *     dispatching an `ErrorEvent` at the worker the page is using: a synthetic
 *     event, the same one a runtime fault in the script produces, not a worker
 *     that really crashed.
 *  3. **A probe times out once.** The policy treats one timeout as a hiccup
 *     and the next probe usually answers, so the page must neither call the
 *     worker gone nor leave it unasked: it asks again and reports what that
 *     says. Two timeouts are the client giving up, and only then is the
 *     browser described as having no worker.
 *  4. **The Worker constructor throws on a later spawn.**
 *
 * And the property that does not depend on the label: a streamed encrypt opens
 * its save dialog only for a worker that has answered a probe, because a probe
 * still in flight may be about to fail, and the file chosen in the dialog may
 * be emptied before the job is refused.
 *
 * ## How it is made deterministic
 *
 * Most tests use real workers. Where a worker has to fail to load, service
 * workers are blocked so `page.route` sees the script request, and the route
 * holds the request until the test releases it and then aborts it, so the
 * click that cancels the probe is *guaranteed* to land before the failure can
 * be reported. The precondition test releases the same route without clicking
 * and requires the label to follow the failure, so a route that stopped
 * failing the worker cannot let the rest pass for the wrong reason.
 *
 * Where a probe has to time out, the page's `ping` is swallowed in an init
 * script: the worker is real and loaded, and never answers. Delaying the
 * script with a route does not do that reliably (see `ready()`).
 *
 * The prerendered page says 100 MB until it hydrates, so a test that expects
 * the 100 MB label first expects the optimistic 1 GB one, or the 100 MB
 * assertion could be satisfied before anything ran.
 */

const LABEL_NO_WORKER = "or click to browse · 100 MB max in this browser";
const LABEL_WORKER = "or click to browse · 1 GB max, saved where you choose";
const DECRYPT_NO_WORKER = "a .keym container, or a QR image to scan · 100 MB max";
const DECRYPT_WORKER = "a .keym container, or a QR image to scan · 1 GB max, saved where you choose";
const STILL_STARTING = /still starting the background worker that large files need/;

/** A fresh context with service workers blocked, so the route sees every script request. */
async function blockedContext(browser: Browser) {
  return browser.newContext({ serviceWorkers: "block" });
}

/**
 * Hold `crypto-worker.js` until `release()`, then fail it (or let it through).
 * Every request is held on the same promise, so a worker the page spawns again
 * after a cancel is held too. `passFirst` lets that many requests through
 * untouched, for a page whose first worker works and whose replacement does not.
 */
async function holdWorkerScript(page: Page, then: "abort" | "continue", opts: { passFirst?: number } = {}) {
  let release: () => void = () => {};
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  let requests = 0;
  await page.route("**/crypto-worker.js", async (route) => {
    requests++;
    if (requests <= (opts.passFirst ?? 0)) {
      await route.continue();
      return;
    }
    await held;
    if (then === "abort") await route.abort();
    else await route.continue();
  });
  return { release, requests: () => requests };
}

/**
 * Swallow the page's pings: all of them, or those numbered in `which`
 * (1-based, counting every ping the page posts), or every one from a number
 * on. The worker is real and loads;
 * it just never hears the question.
 */
async function swallowPings(page: Page, which: number[] | "all" | { from: number }) {
  await page.addInitScript((spec: number[] | "all" | { from: number }) => {
    let pings = 0;
    const post = Worker.prototype.postMessage as (this: Worker, ...a: unknown[]) => void;
    Worker.prototype.postMessage = function (this: Worker, ...a: unknown[]) {
      if ((a[0] as { op?: unknown } | null)?.op === "ping") {
        pings++;
        (window as unknown as { __pings: number }).__pings = pings;
        if (spec === "all" || (Array.isArray(spec) ? spec.includes(pings) : pings >= spec.from)) return;
      }
      return post.apply(this, a);
    } as typeof Worker.prototype.postMessage;
  }, which);
}
const pingsPosted = (page: Page) => page.evaluate(() => (window as unknown as { __pings?: number }).__pings ?? 0);

/** Count the workers the page constructs and terminates. */
async function countWorkers(page: Page) {
  await page.addInitScript(() => {
    const w = window as unknown as { __spawned: number; __killed: number };
    w.__spawned = 0;
    w.__killed = 0;
    const Real = window.Worker;
    class Counting extends Real {
      constructor(url: string | URL, opts?: WorkerOptions) {
        super(url, opts);
        w.__spawned++;
      }
    }
    Object.defineProperty(window, "Worker", { value: Counting, configurable: true, writable: true });
    const terminate = Real.prototype.terminate;
    Real.prototype.terminate = function (this: Worker) {
      w.__killed++;
      return terminate.call(this);
    };
  });
}
const counts = (page: Page) =>
  page.evaluate(() => {
    const w = window as unknown as { __spawned: number; __killed: number };
    return { spawned: w.__spawned, killed: w.__killed };
  });

/** The guided tour is off in these tests, as in every browser spec. */
async function open(page: Page) {
  await page.addInitScript(() => {
    try {
      localStorage.setItem("keymaker.guided", "off");
    } catch {
      /* private mode */
    }
  });
  await page.goto("/");
}

const fileTab = (page: Page) => visible(page.getByRole("button", { name: "File", exact: true }));
const textTab = (page: Page) => visible(page.getByRole("button", { name: "Text", exact: true }));
const decryptTab = (page: Page) => visible(page.getByRole("tab", { name: "Decrypt", exact: true }));
const encryptButton = (page: Page) => visible(page.getByRole("button", { name: /^Encrypt File$/ }));

/** The first click, the one that cancels the probe: File mode to Text mode and back. */
async function switchInputTypeAndBack(page: Page) {
  await textTab(page).click();
  await fileTab(page).click();
}

/** Choose a file above 100 MB for Encrypt, with PBKDF2 and the shared password. */
async function readyToEncrypt(page: Page, plainPath: string) {
  await selectCrypto(page, "pbkdf2", "aes");
  await page.locator("#encrypt-file").setInputFiles(plainPath);
  await expect(visible(page.getByText("large-plain.bin"))).toBeVisible();
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
}

test.describe("the worker's availability reaches the page", () => {
  test("precondition: a failing worker script, left alone, changes the label", async ({ browser }) => {
    const context = await blockedContext(browser);
    const page = await context.newPage();
    try {
      const script = await holdWorkerScript(page, "abort");
      await open(page);
      await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
      await expect.poll(script.requests, { message: "the worker script was never requested" }).toBeGreaterThan(0);
      script.release();
      await expect(
        visible(page.getByText(LABEL_NO_WORKER)),
        "an aborted worker script did not reach the label even with nothing pressed: the route no longer fails the worker"
      ).toBeVisible();
    } finally {
      await context.close();
    }
  });

  test("a Stop-like click before the script fails does not leave the label claiming 1 GB", async ({ browser }) => {
    const context = await blockedContext(browser);
    const page = await context.newPage();
    try {
      const script = await holdWorkerScript(page, "abort");
      await open(page);
      await expect.poll(script.requests).toBeGreaterThan(0);
      await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();

      // The click lands while the script is still held, so it cancels the
      // probe before any verdict exists. This is the whole ordering.
      await switchInputTypeAndBack(page);

      script.release();
      await expect(
        visible(page.getByText(LABEL_NO_WORKER)),
        "the worker script failed after the click cancelled its probe, and the dropzone still advertises the streaming limit"
      ).toBeVisible();
      await expect(page.getByText(LABEL_WORKER)).toHaveCount(0);

      // Decrypt's line is built from the same state.
      await decryptTab(page).click();
      await expect(visible(page.getByText(DECRYPT_NO_WORKER))).toBeVisible();
    } finally {
      await context.close();
    }
  });

  test("the same click, when the worker then loads fine, keeps the streaming label and uses the worker", async ({
    browser,
  }) => {
    // The control on the test above: a repair that answered "no worker" after
    // every cancelled probe would pass that test and break this one.
    const context = await blockedContext(browser);
    const page = await context.newPage();
    try {
      await instrument(page);
      const script = await holdWorkerScript(page, "continue");
      await open(page);
      await expect.poll(script.requests).toBeGreaterThan(0);
      await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
      await switchInputTypeAndBack(page);
      script.release();
      // The worker the page spawned after the click answers, and a job runs in
      // it: that, not the label alone, is what "the worker was used" means.
      await textTab(page).click();
      await selectCrypto(page, "pbkdf2", "aes");
      await encryptText(page, "secret", STRONG_PASSWORD);
      expect(await workerOps(page), "the job did not run in the worker").toContain("encrypt");
      await decryptTab(page).click();
      await expect(visible(page.getByText(DECRYPT_WORKER))).toBeVisible();
      await expect(page.getByText(DECRYPT_NO_WORKER)).toHaveCount(0);
    } finally {
      await context.close();
    }
  });

  test("cancelling a held probe many times is asked again each time, and the failure still lands", async ({
    browser,
  }) => {
    // Five round trips is ten cancels. A re-ask that stopped after a few would
    // leave the last worker unasked and the label optimistic.
    const context = await blockedContext(browser);
    const page = await context.newPage();
    try {
      await countWorkers(page);
      const script = await holdWorkerScript(page, "abort");
      await open(page);
      await expect.poll(script.requests).toBeGreaterThan(0);
      await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
      for (let i = 0; i < 5; i++) await switchInputTypeAndBack(page);
      script.release();
      await expect(visible(page.getByText(LABEL_NO_WORKER))).toBeVisible();
      await expect(page.getByText(LABEL_WORKER)).toHaveCount(0);
      // Bounded by the clicks: one worker at load and one per cancel at most.
      const before = await counts(page);
      expect(before.spawned).toBeLessThanOrEqual(12);
      await page.waitForTimeout(2_000);
      expect(await counts(page), "workers kept being spawned after the failure").toEqual(before);
    } finally {
      await context.close();
    }
  });

  test("a file above 100 MB is refused when chosen, before any save dialog opens", async ({ browser }, testInfo) => {
    const plain = writePlaintext(testInfo);
    const context = await blockedContext(browser);
    const page = await context.newPage();
    try {
      await instrument(page);
      const script = await holdWorkerScript(page, "abort");
      await open(page);
      await expect.poll(script.requests).toBeGreaterThan(0);
      await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
      await switchInputTypeAndBack(page);
      script.release();
      await expect(visible(page.getByText(LABEL_NO_WORKER))).toBeVisible();

      await page.locator("#encrypt-file").setInputFiles(plain);
      await expect(
        toast(page, /Files over 100 MB are encrypted in Keymaker's background worker, and this browser could not start one/)
      ).toBeVisible();
      await expect(page.getByText("large-plain.bin")).toHaveCount(0);

      const record = await picker(page);
      expect(record.calls, "a save dialog opened for a file this browser cannot encrypt").toHaveLength(0);
      expect(await workerOps(page)).not.toContain("encrypt-stream");
    } finally {
      await context.close();
    }
  });

  test("a worker that dies after answering is reflected in the label and the picker", async ({ page }, testInfo) => {
    const plain = writePlaintext(testInfo);
    await instrument(page);
    // Remember the worker the page talks to, so the test can make it fail the
    // way a runtime fault in the script does: an `error` event at the Worker.
    await page.addInitScript(() => {
      const post = Worker.prototype.postMessage as (this: Worker, ...a: unknown[]) => void;
      Worker.prototype.postMessage = function (this: Worker, ...a: unknown[]) {
        (window as unknown as { __lastWorker: Worker }).__lastWorker = this;
        return post.apply(this, a);
      } as typeof Worker.prototype.postMessage;
    });
    await open(page);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
    await expect
      .poll(() => page.evaluate(() => Boolean((window as unknown as { __lastWorker?: Worker }).__lastWorker)))
      .toBe(true);
    // The probe has been answered: wait until the page has seen it, so the
    // death below is a later event and not a failed probe.
    await page.waitForTimeout(1_000);

    await page.evaluate(() => {
      const w = (window as unknown as { __lastWorker: Worker }).__lastWorker;
      w.dispatchEvent(new ErrorEvent("error", { message: "the worker's script threw" }));
    });

    await expect(
      visible(page.getByText(LABEL_NO_WORKER)),
      "the client marked the worker dead and the dropzone still advertises the streaming limit"
    ).toBeVisible();
    await page.locator("#encrypt-file").setInputFiles(plain);
    await expect(toast(page, /could not start one/)).toBeVisible();
    expect((await picker(page)).calls).toHaveLength(0);

    // A later job runs in-thread and probes nothing: the label must not go
    // back to 1 GB while anything is merely in flight.
    await textTab(page).click();
    await selectCrypto(page, "pbkdf2", "aes");
    await encryptText(page, "secret", STRONG_PASSWORD);
    await decryptTab(page).click();
    await expect(page.getByText(DECRYPT_WORKER)).toHaveCount(0);
    await expect(visible(page.getByText(DECRYPT_NO_WORKER))).toBeVisible();
  });

  test("a first probe that times out is asked again, and the label stays until the answer", async ({ page }, testInfo) => {
    test.setTimeout(PROBE_TIMEOUT_MS + 90_000);
    const plain = writePlaintext(testInfo);
    await instrument(page);
    await countWorkers(page);
    await swallowPings(page, [1]);
    await open(page);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();

    // Past the timeout. Nothing was pressed: the page asks on its own.
    await expect
      .poll(() => pingsPosted(page), { timeout: PROBE_TIMEOUT_MS + 15_000, message: "the page never asked again" })
      .toBeGreaterThanOrEqual(2);
    await page.waitForTimeout(1_000);
    await expect(
      page.getByText(LABEL_NO_WORKER),
      "one timed-out probe was reported as a worker that does not exist"
    ).toHaveCount(0);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
    const after = await counts(page);
    expect(after.spawned).toBe(2);
    expect(after.killed).toBe(1);

    // The replacement answered, so the save dialog may open for a large file.
    await readyToEncrypt(page, plain);
    await page.evaluate(() => {
      (window as unknown as { __picker: { mode: string } }).__picker.mode = "cancel";
    });
    await encryptButton(page).click();
    await expect.poll(async () => (await picker(page)).calls.length).toBe(1);
  });

  test("a probe that times out once, in a later job, does not make the page refuse a backup above 100 MB", async ({ page }, testInfo) => {
    // The first probe is answered. Switching input type drops that worker and
    // the page asks for another, whose ping is swallowed: the probe the next
    // job shares times out and that job runs in-thread. The page then asks
    // once more, the third worker answers, and a backup above 100 MB is
    // accepted. Before, that one timeout was reported as "no worker", which
    // refused the file even though the next job would have used a worker.
    test.setTimeout(PROBE_TIMEOUT_MS + 150_000);
    const plain = writePlaintext(testInfo);
    const container = bridgeContainer(testInfo, plain);
    await instrument(page);
    await swallowPings(page, [2]);
    await open(page);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
    await page.waitForTimeout(1_000);
    await textTab(page).click();
    await selectCrypto(page, "pbkdf2", "aes");
    await encryptText(page, "secret", STRONG_PASSWORD);
    await decryptTab(page).click();
    await expect(
      visible(page.getByText(DECRYPT_WORKER)),
      "one timed-out probe was reported as a worker that does not exist"
    ).toBeVisible();
    await page.locator("#decrypt-file").setInputFiles(container);
    await expect(
      visible(page.getByText("large-bridge.keym")),
      "a backup above 100 MB was refused although the worker answers"
    ).toBeVisible();
  });

  test("a script that never answers is given up on after two probes, and not asked again", async ({ page }, testInfo) => {
    test.setTimeout(PROBE_TIMEOUT_MS * 3 + 90_000);
    const plain = writePlaintext(testInfo);
    await instrument(page);
    await countWorkers(page);
    await swallowPings(page, "all");
    await open(page);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();

    // Probe 1 at load, probe 2 after its timeout, and the second timeout is
    // the client giving up.
    await expect(visible(page.getByText(LABEL_NO_WORKER))).toBeVisible({ timeout: PROBE_TIMEOUT_MS * 2 + 15_000 });
    const settled = await counts(page);
    expect(settled).toEqual({ spawned: 2, killed: 2 });
    await page.waitForTimeout(PROBE_TIMEOUT_MS + 3_000);
    expect(await counts(page), "workers kept being spawned after the page gave up").toEqual(settled);
    expect(await pingsPosted(page)).toBe(2);

    await page.locator("#encrypt-file").setInputFiles(plain);
    await expect(toast(page, /could not start one/)).toBeVisible();
    expect((await picker(page)).calls).toHaveLength(0);

    // A job after the give-up runs in-thread, and the label stays put.
    await textTab(page).click();
    await selectCrypto(page, "pbkdf2", "aes");
    await encryptText(page, "secret", STRONG_PASSWORD);
    await decryptTab(page).click();
    await expect(page.getByText(DECRYPT_WORKER)).toHaveCount(0);
    await expect(visible(page.getByText(DECRYPT_NO_WORKER))).toBeVisible();
    expect(await counts(page)).toEqual(settled);
  });

  test("a browser whose Worker constructor throws still says so", async ({ page }) => {
    await page.addInitScript(() => {
      class BlockedWorker {
        constructor() {
          throw new Error("Worker construction blocked by the test");
        }
      }
      Object.defineProperty(window, "Worker", { value: BlockedWorker, configurable: true });
    });
    await open(page);
    // Hydrated, as the optimistic label would otherwise have been seen: the
    // prerendered page also says 100 MB, so wait for something only the
    // running page does.
    await textTab(page).click();
    await fileTab(page).click();
    await expect(visible(page.getByText(LABEL_NO_WORKER))).toBeVisible();
    await page.waitForTimeout(1_000);
    await expect(page.getByText(LABEL_WORKER)).toHaveCount(0);
  });

  test("a Worker constructor that throws on a later spawn is reported", async ({ page }) => {
    await page.addInitScript(() => {
      const Real = window.Worker;
      let n = 0;
      class SecondThrows extends Real {
        constructor(url: string | URL, opts?: WorkerOptions) {
          if (++n >= 2) throw new Error("second construction blocked by the test");
          super(url, opts);
        }
      }
      Object.defineProperty(window, "Worker", { value: SecondThrows, configurable: true, writable: true });
    });
    await open(page);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
    await page.waitForTimeout(1_000);
    await textTab(page).click();
    await selectCrypto(page, "pbkdf2", "aes");
    await encryptText(page, "secret", STRONG_PASSWORD);
    await decryptTab(page).click();
    await expect(
      visible(page.getByText(DECRYPT_NO_WORKER)),
      "the client gave up on workers and the dropzone still advertises the streaming limit"
    ).toBeVisible();
  });
  test("Stop during a derivation that fell back to this thread does not claim to have cancelled it", async ({
    page,
  }) => {
    // The probe the job waits on times out, so the job runs on this thread,
    // and the page has by then spawned a replacement worker to find out
    // whether workers work. That worker is not what is deriving, and Stop
    // ending it must not be reported as ending the derivation.
    test.setTimeout(PROBE_TIMEOUT_MS + 90_000);
    const fixture = JSON.parse(
      readFileSync(join(process.cwd(), "tests/browser/fixtures/expensive-pbkdf2.json"), "utf8")
    ) as { password: string; armor: string };
    await swallowPings(page, { from: 2 });
    await open(page);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
    await page.waitForTimeout(1_000);
    await decryptTab(page).click();
    await textTab(page).click();
    await visible(page.getByPlaceholder("Enter text to decrypt")).fill(fixture.armor);
    await visible(page.getByPlaceholder("Enter decryption password")).fill(fixture.password);
    await visible(page.getByRole("button", { name: /^Decrypt Text$/i })).click({ timeout: 15_000 });

    // Every probe from the second on is swallowed, and which cancel a probe
    // belongs to does not matter: the job's probe times out at most ten
    // seconds after the click, the page asks again, and that one is given up
    // on ten seconds after that. Stop goes in between, with the derivation
    // on this thread and a replacement worker alive.
    await page.waitForTimeout(PROBE_TIMEOUT_MS + 1_000);
    await visible(page.getByTestId("cancel-operation")).click();
    await expect(
      page.getByText(/run to completion/i).first(),
      "Stop reported a cancellation of a derivation running on the page's own thread"
    ).toBeVisible({ timeout: 30_000 });
    await expect(page.getByText(/^The unlock was cancelled/)).toHaveCount(0);
  });
});

test.describe("a save dialog opens only for a worker that has answered", () => {
  test("while the first probe is still out, Encrypt opens no dialog and leaves no file", async ({ browser }, testInfo) => {
    const plain = writePlaintext(testInfo);
    const context = await blockedContext(browser);
    const page = await context.newPage();
    try {
      await instrument(page);
      const script = await holdWorkerScript(page, "abort");
      await open(page);
      await expect.poll(script.requests).toBeGreaterThan(0);
      await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
      await readyToEncrypt(page, plain);

      await encryptButton(page).click();
      // Whichever happens first: a dialog, or the page saying why not.
      await expect
        .poll(async () => (await picker(page)).calls.length + (await toast(page, STILL_STARTING).count()))
        .toBeGreaterThan(0);
      expect((await picker(page)).calls, "a save dialog opened for a worker that had not answered").toHaveLength(0);
      await expect(
        toast(page, STILL_STARTING),
        "Encrypt gave no reason for doing nothing while the worker had not answered"
      ).toBeVisible();

      // The script now fails. Still no dialog, and no file anywhere.
      script.release();
      // The file's name has replaced the dropzone's label, so what says the
      // verdict arrived is the refusal Encrypt now gives.
      await expect
        .poll(
          async () => {
            await encryptButton(page).click({ timeout: 2_000 }).catch(() => {});
            return toast(page, /could not start one/).count();
          },
          { intervals: [300] }
        )
        .toBeGreaterThan(0);
      expect((await picker(page)).calls).toHaveLength(0);
      const files = await page.evaluate(async () => {
        const names: string[] = [];
        const root = await navigator.storage.getDirectory();
        for await (const key of (root as unknown as { keys(): AsyncIterable<string> }).keys()) names.push(key);
        return names;
      });
      expect(files, "a file was created for a job that could not run").toEqual([]);
      expect(await workerOps(page)).not.toContain("encrypt-stream");
    } finally {
      await context.close();
    }
  });

  test("once the probe has answered, the same press opens the dialog and the job runs", async ({ browser }, testInfo) => {
    const plain = writePlaintext(testInfo);
    const context = await blockedContext(browser);
    const page = await context.newPage();
    try {
      await instrument(page);
      const script = await holdWorkerScript(page, "continue");
      await open(page);
      await expect.poll(script.requests).toBeGreaterThan(0);
      await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
      await readyToEncrypt(page, plain);

      await encryptButton(page).click();
      await expect
        .poll(async () => (await picker(page)).calls.length + (await toast(page, STILL_STARTING).count()))
        .toBeGreaterThan(0);
      expect((await picker(page)).calls, "a save dialog opened for a worker that had not answered").toHaveLength(0);
      await expect(toast(page, STILL_STARTING)).toBeVisible();

      script.release();
      // The probe answers within moments; press again until the page says go,
      // which is bounded by the answer and not by a sleep.
      await expect
        .poll(
          async () => {
            if ((await picker(page)).calls.length === 0) {
              await encryptButton(page).click({ timeout: 2_000 }).catch(() => {});
            }
            return (await picker(page)).calls.length;
          },
          { timeout: 20_000, intervals: [300] }
        )
        .toBe(1);
      const receipt = visible(page.getByTestId("seal-receipt"));
      await expect(receipt).toBeVisible({ timeout: 90_000 });
      expect((await picker(page)).calls[0]!.activation).toBe(true);
      expect(await workerOps(page)).toContain("encrypt-stream");
      expect((await chosenFile(page)).size).toBeGreaterThan(0);
    } finally {
      await context.close();
    }
  });

  test("switching input type and back does not leave a working worker unproven", async ({ page }, testInfo) => {
    // Every click that drops the worker must be followed by a probe of its
    // replacement, or a large file could never be encrypted after one.
    const plain = writePlaintext(testInfo);
    await instrument(page);
    await open(page);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
    await page.waitForTimeout(500);
    for (let i = 0; i < 3; i++) await switchInputTypeAndBack(page);
    await readyToEncrypt(page, plain);
    await page.evaluate(() => {
      (window as unknown as { __picker: { mode: string } }).__picker.mode = "cancel";
    });
    // The replacement answers in moments. Pressing before that is refused
    // politely; it must never stay refused.
    await expect
      .poll(
        async () => {
          await encryptButton(page).click({ timeout: 2_000 }).catch(() => {});
          return (await picker(page)).calls.length;
        },
        { timeout: 20_000, intervals: [300] }
      )
      .toBe(1);
  });
  test("a replacement worker that has not answered gets no dialog, though the one before it had", async ({
    browser,
  }, testInfo) => {
    // The first worker answers. Switching input type drops it, and the page's
    // replacement is held. What was true of the first must not be taken for
    // the second.
    const plain = writePlaintext(testInfo);
    const context = await blockedContext(browser);
    const page = await context.newPage();
    try {
      await instrument(page);
      const script = await holdWorkerScript(page, "abort", { passFirst: 1 });
      await open(page);
      await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
      await page.waitForTimeout(1_000); // the first worker has answered
      await switchInputTypeAndBack(page);
      await expect.poll(script.requests).toBeGreaterThan(1);
      await readyToEncrypt(page, plain);

      await encryptButton(page).click();
      await expect
        .poll(async () => (await picker(page)).calls.length + (await toast(page, STILL_STARTING).count()))
        .toBeGreaterThan(0);
      expect((await picker(page)).calls, "a save dialog opened for a worker that had not answered").toHaveLength(0);
      await expect(toast(page, STILL_STARTING)).toBeVisible();
      script.release();
    } finally {
      await context.close();
    }
  });
});
