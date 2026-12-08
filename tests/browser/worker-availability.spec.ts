import { test, expect, type Browser, type Page } from "@playwright/test";
import { visible, selectCrypto, encryptText, STRONG_PASSWORD } from "./helpers";
import { PROBE_TIMEOUT_MS } from "../../src/lib/worker-probe-policy";
import { instrument, picker, toast, workerOps, writePlaintext } from "./stream-helpers";

/**
 * The page's idea of whether a crypto worker exists must follow the worker.
 *
 * `workerAvailable` in the encryptor state decides the dropzone's second line,
 * the largest file either picker accepts, and the wording of every size
 * refusal. It used to be asked once, at mount, from the warm-up probe. Three
 * ways for that single answer to stop being true are held here, each against a
 * real worker rather than a stand-in for one.
 *
 *  1. **The probe is cancelled.** The first click that switches input type
 *     calls `cancelAllCryptoWork`, which terminates the worker. A terminated
 *     worker delivers no `error` event, so when its script was going to fail
 *     the verdict never arrived and the state kept the optimistic `true` it
 *     starts with: "1 GB max, saved where you choose" on a page whose real
 *     limit is 100 MB.
 *  2. **A worker that was fine dies.** The client marks itself unavailable on
 *     the `error` event; the state did not hear.
 *  3. **The first probe times out and a later one answers.** The state took
 *     the timeout's `false` and never took back the `true`: the reverse
 *     fault, a worker that works described as one that does not.
 *
 * ## How the first one is made deterministic
 *
 * Service workers are blocked so `page.route` sees the script request. The
 * route holds the request until the test releases it and then aborts it, so
 * the click that cancels the probe is *guaranteed* to land before the failure
 * can be reported: the order does not depend on timing. The precondition test
 * releases the same route without clicking and requires the label to follow
 * the failure, so a route that stopped failing the worker cannot let the rest
 * pass for the wrong reason.
 */

const LABEL_NO_WORKER = "or click to browse · 100 MB max in this browser";
const LABEL_WORKER = "or click to browse · 1 GB max, saved where you choose";

/** A fresh context with service workers blocked, so the route sees every script request. */
async function blockedContext(browser: Browser) {
  return browser.newContext({ serviceWorkers: "block" });
}

/**
 * Hold `crypto-worker.js` until `release()`, then fail it (or let it through).
 * Every request is held on the same promise, so the worker the page spawns
 * again after a cancel is held too.
 */
async function holdWorkerScript(page: Page, then: "abort" | "continue") {
  let release: () => void = () => {};
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  let requests = 0;
  await page.route("**/crypto-worker.js", async (route) => {
    requests++;
    await held;
    if (then === "abort") await route.abort();
    else await route.continue();
  });
  return { release, requests: () => requests };
}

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

/** The first click, the one that cancels the probe: File mode to Text mode and back. */
async function switchInputTypeAndBack(page: Page) {
  await textTab(page).click();
  await fileTab(page).click();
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
      await visible(page.getByRole("tab", { name: "Decrypt", exact: true })).click();
      await expect(visible(page.getByText("a .keym container, or a QR image to scan · 100 MB max"))).toBeVisible();
    } finally {
      await context.close();
    }
  });

  test("the same click, when the worker then loads fine, keeps the streaming label", async ({ browser }) => {
    // The control on the test above: a repair that answered "no worker" after
    // every cancelled probe would pass that test and break this one.
    const context = await blockedContext(browser);
    const page = await context.newPage();
    try {
      const script = await holdWorkerScript(page, "continue");
      await open(page);
      await expect.poll(script.requests).toBeGreaterThan(0);
      await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
      await switchInputTypeAndBack(page);
      script.release();
      // Give a wrongly-pessimistic repair time to act, then require the
      // worker to have really been used for something.
      await page.waitForTimeout(1_500);
      await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
      await expect(page.getByText(LABEL_NO_WORKER)).toHaveCount(0);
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
  });

  test("a worker that missed its first probe and answers the next is not described as missing", async ({ page }) => {
    test.setTimeout(PROBE_TIMEOUT_MS + 60_000);
    // The first ping is swallowed, so the first probe times out; the next
    // worker is untouched and answers. Both are real workers.
    await page.addInitScript(() => {
      let swallowed = 0;
      const post = Worker.prototype.postMessage as (this: Worker, ...a: unknown[]) => void;
      Worker.prototype.postMessage = function (this: Worker, ...a: unknown[]) {
        const op = (a[0] as { op?: unknown } | null)?.op;
        if (op === "ping" && swallowed === 0) {
          swallowed++;
          return;
        }
        return post.apply(this, a);
      } as typeof Worker.prototype.postMessage;
    });
    await open(page);
    // The prerendered page says 100 MB until it hydrates, so the optimistic
    // label has to be seen first or the line below could be satisfied by it.
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
    await expect(visible(page.getByText(LABEL_NO_WORKER))).toBeVisible({ timeout: PROBE_TIMEOUT_MS + 15_000 });

    // The next operation probes a fresh worker, and it answers.
    await textTab(page).click();
    await selectCrypto(page, "pbkdf2", "aes");
    await encryptText(page, "secret", STRONG_PASSWORD);

    // Not the File button: with a backup on the page, switching input type
    // asks first. The Decrypt dropzone is built from the same state.
    await visible(page.getByRole("tab", { name: "Decrypt", exact: true })).click();
    await expect(
      visible(page.getByText("a .keym container, or a QR image to scan · 1 GB max, saved where you choose")),
      "a worker answered a later probe and the dropzone still says there is none"
    ).toBeVisible();
  });
  test("a later probe that times out is reflected too", async ({ page }) => {
    test.setTimeout(PROBE_TIMEOUT_MS + 60_000);
    // The first probe is answered. The page then drops its worker (switching
    // input type is the first click anyone makes) and the next operation
    // probes a fresh one, whose ping is swallowed: that probe times out and
    // the page's own first answer is no longer the truth.
    await page.addInitScript(() => {
      let pings = 0;
      const post = Worker.prototype.postMessage as (this: Worker, ...a: unknown[]) => void;
      Worker.prototype.postMessage = function (this: Worker, ...a: unknown[]) {
        if ((a[0] as { op?: unknown } | null)?.op === "ping" && ++pings === 2) return;
        return post.apply(this, a);
      } as typeof Worker.prototype.postMessage;
    });
    await open(page);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
    await page.waitForTimeout(1_000); // the first probe has been answered
    await textTab(page).click();
    await selectCrypto(page, "pbkdf2", "aes");
    await encryptText(page, "secret", STRONG_PASSWORD);
    await visible(page.getByRole("tab", { name: "Decrypt", exact: true })).click();
    await expect(
      visible(page.getByText("a .keym container, or a QR image to scan · 100 MB max")),
      "a probe timed out and the dropzone still advertises the streaming limit"
    ).toBeVisible();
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
});
