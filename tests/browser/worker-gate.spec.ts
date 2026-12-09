import { test, expect, type Browser, type Page } from "@playwright/test";
import { visible, selectCrypto, encryptText, STRONG_PASSWORD } from "./helpers";
import { PROBE_TIMEOUT_MS } from "../../src/lib/worker-probe-policy";
import { chosenFile, instrument, picker, toast, workerOps, writePlaintext } from "./stream-helpers";

/**
 * A streamed encrypt opens its save dialog only for a worker that has answered,
 * and the page learns that there is no worker when the client gives up on it.
 *
 * Two things were wrong, and they compound. `workerAvailable` in the encryptor
 * state was asked once, at mount, from the warm-up probe, so a verdict that
 * arrived later (or never, because Stop terminated the worker whose script was
 * about to fail) left the page saying "1 GB max, saved where you choose" in a
 * browser whose real limit is 100 MB. And the save dialog was opened for any
 * file above 100 MB on that say-so, so the job was refused after the person had
 * chosen where to save: a file chosen to be overwritten may be emptied by the
 * browser before anything is written (Chromium issue 40711053; not observed
 * here, where the dialog is a stand-in over a file that did not exist).
 *
 * ## How it is made deterministic
 *
 * Where a worker has to fail to load, service workers are blocked so
 * `page.route` sees the script request, and the route holds it until the test
 * releases it and then aborts it, so a click that cancels the probe is
 * guaranteed to land before the failure can be reported. A probe that has to
 * time out has its `ping` swallowed in an init script: the worker is real and
 * loaded, and never hears the question.
 *
 * The prerendered page says 100 MB until it hydrates, so a test that expects
 * the 100 MB label first expects the optimistic 1 GB one, or the assertion
 * could be satisfied before anything ran.
 */

const LABEL_NO_WORKER = "or click to browse · 100 MB max in this browser";
const LABEL_WORKER = "or click to browse · 1 GB max, saved where you choose";
const DECRYPT_NO_WORKER = "a .keym container, or a QR image to scan · 100 MB max";
const DECRYPT_WORKER = "a .keym container, or a QR image to scan · 1 GB max, saved where you choose";
const GATE_TITLE = "Nothing was saved";
const GATE_BODY =
  "This page is still starting the background worker that large files need, so nothing was chosen " +
  "and nothing was read. Press Encrypt File again in a moment. Your password and file are still here.";
const STILL_STARTING = /still starting the background worker that large files need/;
const TOO_LARGE = /Files over 100 MB are encrypted in Keymaker's background worker, and this browser could not start one/;

async function blockedContext(browser: Browser) {
  return browser.newContext({ serviceWorkers: "block" });
}

/**
 * Hold `crypto-worker.js` until `release()`, then fail it (or let it through).
 * Every request is held on the same promise, so a worker the page spawns later
 * is held too until then, and after it every request is failed or passed.
 * `passFirst` lets that many requests through untouched, for a page whose
 * first worker works and whose replacement is held.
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

/** Swallow the page's pings, 1-based: those numbered in `which`. The worker is real and loads; it never hears. */
async function swallowPings(page: Page, which: number[]) {
  await page.addInitScript((spec: number[]) => {
    let pings = 0;
    const post = Worker.prototype.postMessage as (this: Worker, ...a: unknown[]) => void;
    Worker.prototype.postMessage = function (this: Worker, ...a: unknown[]) {
      if ((a[0] as { op?: unknown } | null)?.op === "ping") {
        pings++;
        if (spec.includes(pings)) return;
      }
      return post.apply(this, a);
    } as typeof Worker.prototype.postMessage;
  }, which);
}

/** Count workers constructed and terminated, and the ping answers that reached the page. */
async function countWorkers(page: Page) {
  await page.addInitScript(() => {
    const w = window as unknown as { __spawned: number; __killed: number; __pongs: number };
    w.__spawned = 0;
    w.__killed = 0;
    w.__pongs = 0;
    const Real = window.Worker;
    class Counting extends Real {
      constructor(url: string | URL, opts?: WorkerOptions) {
        super(url, opts);
        w.__spawned++;
        this.addEventListener("message", (e: MessageEvent) => {
          if ((e.data as { op?: unknown } | null)?.op === "ping") w.__pongs++;
        });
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
    const w = window as unknown as { __spawned: number; __killed: number; __pongs: number };
    return { spawned: w.__spawned, killed: w.__killed, pongs: w.__pongs };
  });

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

/** The click that cancels the probe, as Stop does: File mode to Text mode and back. */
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

/** Press until the "too large" refusal shows, which is the verdict having arrived. */
async function pressUntilRefused(page: Page, timeout = 5_000) {
  await expect
    .poll(
      async () => {
        await encryptButton(page).click({ timeout: 2_000 }).catch(() => {});
        return toast(page, TOO_LARGE).count();
      },
      { timeout, intervals: [300], message: "the page never refused the file as too large" }
    )
    .toBeGreaterThan(0);
}

const opfsNames = (page: Page) =>
  page.evaluate(async () => {
    const names: string[] = [];
    const root = await navigator.storage.getDirectory();
    for await (const key of (root as unknown as { keys(): AsyncIterable<string> }).keys()) names.push(key);
    return names;
  });

test.describe("a save dialog opens only for a worker that has answered", () => {
  test("precondition: a failing worker script, left alone, changes the label", async ({ browser }) => {
    // Without this a route that stopped failing the worker would let the
    // tests below pass for the wrong reason.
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

  test("while the first probe is out, Encrypt opens no dialog, says why, and refuses once the script fails", async ({ browser }, testInfo) => {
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
      await expect
        .poll(async () => (await picker(page)).calls.length + (await toast(page, STILL_STARTING).count()))
        .toBeGreaterThan(0);
      expect((await picker(page)).calls, "a save dialog opened for a worker that had not answered").toHaveLength(0);
      await expect(toast(page, STILL_STARTING), "Encrypt gave no reason for doing nothing").toBeVisible();
      // The wording is the owner's, word for word.
      await expect(toast(page, GATE_BODY)).toBeVisible();
      await expect(toast(page, GATE_TITLE).first()).toBeVisible();
      expect(await opfsNames(page), "a file was created for a job that had not started").toEqual([]);
      expect(await workerOps(page)).not.toContain("encrypt-stream");

      // The script now fails: the same press refuses the file as too large,
      // and still opens no dialog.
      script.release();
      await pressUntilRefused(page);
      expect((await picker(page)).calls).toHaveLength(0);
      expect(await opfsNames(page), "a file was created for a job that could not run").toEqual([]);
      expect(await workerOps(page)).not.toContain("encrypt-stream");
    } finally {
      await context.close();
    }
  });

  test("the toast's claims are true: the password and the file are still there", async ({ browser }, testInfo) => {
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
      await expect(toast(page, STILL_STARTING)).toBeVisible();
      await expect(visible(page.getByPlaceholder("Enter a strong password"))).toHaveValue(STRONG_PASSWORD);
      await expect(visible(page.getByText("large-plain.bin"))).toBeVisible();
      await expect(encryptButton(page)).toBeEnabled();
      script.release();
    } finally {
      await context.close();
    }
  });

  test("once the probe has answered, the same press opens the dialog and the job runs in the worker", async ({ browser }, testInfo) => {
    const plain = writePlaintext(testInfo);
    const context = await blockedContext(browser);
    const page = await context.newPage();
    try {
      await instrument(page);
      await countWorkers(page);
      const script = await holdWorkerScript(page, "continue");
      await open(page);
      await expect.poll(script.requests).toBeGreaterThan(0);
      await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
      await readyToEncrypt(page, plain);

      await encryptButton(page).click();
      await expect(toast(page, STILL_STARTING)).toBeVisible();
      expect((await picker(page)).calls, "a save dialog opened for a worker that had not answered").toHaveLength(0);

      script.release();
      await expect.poll(async () => (await counts(page)).pongs, { message: "the probe was never answered" }).toBeGreaterThan(0);
      await encryptButton(page).click();
      await expect.poll(async () => (await picker(page)).calls.length).toBe(1);
      await expect(visible(page.getByTestId("seal-receipt"))).toBeVisible({ timeout: 90_000 });
      expect((await picker(page)).calls[0]!.activation).toBe(true);
      const ops = await workerOps(page);
      expect(ops, "the job did not run in the worker").toContain("encrypt-stream");
      expect(ops.filter((op) => op === "ping")).toHaveLength(1);
      expect((await chosenFile(page)).size).toBeGreaterThan(0);
    } finally {
      await context.close();
    }
  });

  test("a Stop-like click cancels the first probe, the script then fails: no dialog, no empty file", async ({ browser }, testInfo) => {
    const plain = writePlaintext(testInfo);
    const context = await blockedContext(browser);
    const page = await context.newPage();
    try {
      await instrument(page);
      const script = await holdWorkerScript(page, "abort");
      await open(page);
      await expect.poll(script.requests).toBeGreaterThan(0);
      await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
      // Cancels the probe before any verdict exists. This is the whole ordering.
      await switchInputTypeAndBack(page);
      script.release();
      // The terminated worker delivers nothing, so the label may still say 1 GB
      // and the file is accepted: that is the known cost, and it is paid
      // without a dialog.
      await readyToEncrypt(page, plain);

      await encryptButton(page).click();
      await expect
        .poll(async () => (await picker(page)).calls.length + (await toast(page, STILL_STARTING).count()) + (await toast(page, TOO_LARGE).count()))
        .toBeGreaterThan(0);
      expect((await picker(page)).calls, "a save dialog opened for a worker that was never proven").toHaveLength(0);

      // The press started a probe, whose script fails: now the page knows.
      await pressUntilRefused(page);
      expect((await picker(page)).calls).toHaveLength(0);
      expect(await opfsNames(page), "a file was created for a job that could not run").toEqual([]);
      expect(await workerOps(page)).not.toContain("encrypt-stream");
    } finally {
      await context.close();
    }
  });

  test("a replacement worker that has not answered gets no dialog, though the one before it had", async ({ browser }, testInfo) => {
    // The first worker answers. Switching input type drops it, and the worker
    // the next press asks for is held. What was true of the first must not be
    // taken for whatever is spawned next.
    const plain = writePlaintext(testInfo);
    const context = await blockedContext(browser);
    const page = await context.newPage();
    try {
      await instrument(page);
      await countWorkers(page);
      const script = await holdWorkerScript(page, "continue", { passFirst: 1 });
      await open(page);
      await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
      await expect.poll(async () => (await counts(page)).pongs, { message: "the first probe was never answered" }).toBeGreaterThan(0);
      await switchInputTypeAndBack(page);
      await readyToEncrypt(page, plain);

      // The first press finds no worker and asks for one, which is held.
      await encryptButton(page).click();
      await expect(toast(page, STILL_STARTING)).toBeVisible();
      await expect.poll(script.requests, { message: "the press did not ask for a replacement worker" }).toBeGreaterThan(1);
      // The second finds a worker that exists and has not answered.
      await page.waitForTimeout(500);
      await encryptButton(page).click();
      // The dialog, if it opened, would have by now: it is called within the click's own task.
      await page.waitForTimeout(1_500);
      expect(
        (await picker(page)).calls,
        "a save dialog opened for a worker that had not answered, on the strength of the one before it"
      ).toHaveLength(0);
      script.release();
    } finally {
      await context.close();
    }
  });

  test("a healthy page is not held up: one press opens the dialog, no toast", async ({ page }, testInfo) => {
    const plain = writePlaintext(testInfo);
    await instrument(page);
    await countWorkers(page);
    await open(page);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
    await expect.poll(async () => (await counts(page)).pongs, { message: "the probe was never answered" }).toBeGreaterThan(0);
    await readyToEncrypt(page, plain);
    await encryptButton(page).click();
    await expect.poll(async () => (await picker(page)).calls.length).toBe(1);
    await expect(visible(page.getByTestId("seal-receipt"))).toBeVisible({ timeout: 90_000 });
    await expect(toast(page, STILL_STARTING)).toHaveCount(0);
    expect(await workerOps(page)).toContain("encrypt-stream");
  });

  test("after an input switch and back, the first press asks and the next one goes through", async ({ page }, testInfo) => {
    const plain = writePlaintext(testInfo);
    await instrument(page);
    await countWorkers(page);
    await open(page);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
    await expect.poll(async () => (await counts(page)).pongs).toBeGreaterThan(0);
    const before = (await counts(page)).pongs;
    for (let i = 0; i < 3; i++) await switchInputTypeAndBack(page);
    await readyToEncrypt(page, plain);

    // The worker was thrown away and nothing has asked again: this press says so and starts the probe.
    await encryptButton(page).click();
    await expect(toast(page, STILL_STARTING)).toBeVisible();
    expect((await picker(page)).calls).toHaveLength(0);
    await expect
      .poll(async () => (await counts(page)).pongs, { message: "the press did not start a probe" })
      .toBeGreaterThan(before);

    await encryptButton(page).click();
    await expect.poll(async () => (await picker(page)).calls.length).toBe(1);
    await expect(visible(page.getByTestId("seal-receipt"))).toBeVisible({ timeout: 90_000 });
    expect(await workerOps(page)).toContain("encrypt-stream");
  });
});

test.describe("the page is told when the client gives up on workers", () => {
  test("a worker that dies after answering is reflected in the label and the picker", async ({ page }, testInfo) => {
    const plain = writePlaintext(testInfo);
    await instrument(page);
    await countWorkers(page);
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
    await expect.poll(async () => (await counts(page)).pongs, { message: "the probe was never answered" }).toBeGreaterThan(0);

    await page.evaluate(() => {
      const w = (window as unknown as { __lastWorker: Worker }).__lastWorker;
      w.dispatchEvent(new ErrorEvent("error", { message: "the worker's script threw" }));
    });

    await expect(
      visible(page.getByText(LABEL_NO_WORKER)),
      "the client marked the worker dead and the dropzone still advertises the streaming limit"
    ).toBeVisible();
    await page.locator("#encrypt-file").setInputFiles(plain);
    await expect(toast(page, TOO_LARGE)).toBeVisible();
    expect((await picker(page)).calls).toHaveLength(0);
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

  test("a browser whose Worker constructor throws from the start still says so", async ({ page }) => {
    await page.addInitScript(() => {
      class BlockedWorker {
        constructor() {
          throw new Error("Worker construction blocked by the test");
        }
      }
      Object.defineProperty(window, "Worker", { value: BlockedWorker, configurable: true });
    });
    await open(page);
    // Hydrated: the prerendered page also says 100 MB.
    await textTab(page).click();
    await fileTab(page).click();
    await expect(visible(page.getByText(LABEL_NO_WORKER))).toBeVisible();
    await page.waitForTimeout(1_000);
    await expect(page.getByText(LABEL_WORKER)).toHaveCount(0);
  });

  test("a script that never answers is given up on after two probes, and then the label says 100 MB", async ({ page }) => {
    test.setTimeout(PROBE_TIMEOUT_MS * 3 + 90_000);
    await instrument(page);
    await countWorkers(page);
    await swallowPings(page, [1, 2]);
    await open(page);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();

    // The first timeout is a retry and says nothing.
    await expect
      .poll(async () => (await counts(page)).killed, { timeout: PROBE_TIMEOUT_MS + 15_000, message: "the first probe never timed out" })
      .toBeGreaterThanOrEqual(1);
    await page.waitForTimeout(500);
    await expect(
      page.getByText(LABEL_NO_WORKER),
      "one timed-out probe was reported as a worker that does not exist"
    ).toHaveCount(0);

    // A job asks again, its probe is swallowed too, and its timeout is the
    // second: the client gives up, runs the job in-thread, and says so.
    await textTab(page).click();
    await selectCrypto(page, "pbkdf2", "aes");
    await encryptText(page, "secret", STRONG_PASSWORD);
    await expect.poll(async () => (await counts(page)).killed).toBeGreaterThanOrEqual(2);
    await decryptTab(page).click();
    await expect(
      visible(page.getByText(DECRYPT_NO_WORKER)),
      "the client gave up after two timed-out probes and the page still advertises the streaming limit"
    ).toBeVisible();
  });

  test("one retry timeout followed by a worker that answers keeps the 1 GB label, and a large file goes through", async ({ page }, testInfo) => {
    test.setTimeout(PROBE_TIMEOUT_MS + 120_000);
    const plain = writePlaintext(testInfo);
    await instrument(page);
    await countWorkers(page);
    await swallowPings(page, [1]);
    await open(page);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();

    // Past the first probe's timeout: its worker was thrown away.
    await expect
      .poll(async () => (await counts(page)).killed, { timeout: PROBE_TIMEOUT_MS + 15_000, message: "the first probe never timed out" })
      .toBeGreaterThanOrEqual(1);
    await page.waitForTimeout(1_000);
    await expect(
      page.getByText(LABEL_NO_WORKER),
      "one timed-out probe was reported as a worker that does not exist"
    ).toHaveCount(0);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();

    await readyToEncrypt(page, plain);
    // Not proven, so this press asks; the replacement answers; the next goes through.
    await expect
      .poll(
        async () => {
          if ((await picker(page)).calls.length === 0) {
            await encryptButton(page).click({ timeout: 2_000 }).catch(() => {});
          }
          return (await picker(page)).calls.length;
        },
        { timeout: 20_000, intervals: [300], message: "a large file never went through although the replacement worker answers" }
      )
      .toBe(1);
    await expect(visible(page.getByTestId("seal-receipt"))).toBeVisible({ timeout: 90_000 });
    expect(await workerOps(page)).toContain("encrypt-stream");
    await expect(toast(page, TOO_LARGE)).toHaveCount(0);
  });
});
