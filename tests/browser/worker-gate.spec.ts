import { test, expect, type Browser, type Page } from "@playwright/test";
import { visible, selectCrypto, encryptText, STRONG_PASSWORD } from "./helpers";
import { PROBE_TIMEOUT_MS, SAVE_DIALOG_WAIT_MS } from "../../src/lib/worker-probe-policy";
import { chosenFile, instrument, MIB, picker, toast, workerOps, writePlaintext, writePlaintextAt } from "./stream-helpers";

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

// Every test here is about the save dialog (showSaveFilePicker) and the
// "1 GB max, saved where you choose" label that comes with it, which only
// Chromium ships. Firefox and WebKit stream nothing to disk, so the gate never
// runs there; stream-save.spec.ts and stream-open.spec.ts skip the same way.
test.skip(({ browserName }) => browserName !== "chromium", "no showSaveFilePicker in this browser, so no save dialog to gate");

const LABEL_NO_WORKER = "or click to browse · 100 MB max in this browser";
const LABEL_WORKER = "or click to browse · 1 GB max, saved where you choose";
const DECRYPT_NO_WORKER = "a .keym container, or a QR image to scan · 100 MB max";
const DECRYPT_WORKER = "a .keym container, or a QR image to scan · 1 GB max, saved where you choose";
const GATE_TITLE = "Nothing was saved";
const GATE_BODY =
  "This page is starting the background worker that large files need, so nothing was chosen " +
  "and nothing was read. Press Encrypt File again in a moment. Your password and file are still here.";
const STILL_STARTING = /starting the background worker that large files need/;
const FORM_CHANGED = /The form changed while Encrypt File was waiting for the background worker/;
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

/**
 * Hold the page's `ping`s, from the moment the test says (`holdPingsFromNow`)
 * until `releasePings`, or until `autoReleaseMs` after the first trusted click
 * on Encrypt File (`releasePingsAfterPress`), timed inside the page so the
 * margin does not include Playwright's own latency. The worker is real and
 * loaded; it simply is not asked until the release, so the probe is "out"
 * for exactly as long as the test wants.
 */
async function installPingHold(page: Page) {
  await page.addInitScript(() => {
    const w = window as unknown as {
      __hold: boolean;
      __held: Array<() => void>;
      __autoReleaseMs: number | null;
      __releasePings: () => void;
    };
    w.__hold = false;
    w.__held = [];
    w.__autoReleaseMs = null;
    w.__releasePings = () => {
      w.__hold = false;
      for (const go of w.__held.splice(0)) go();
    };
    const post = Worker.prototype.postMessage as (this: Worker, ...a: unknown[]) => void;
    Worker.prototype.postMessage = function (this: Worker, ...a: unknown[]) {
      if (w.__hold && (a[0] as { op?: unknown } | null)?.op === "ping") {
        w.__held.push(() => post.apply(this, a));
        return;
      }
      return post.apply(this, a);
    } as typeof Worker.prototype.postMessage;
    window.addEventListener(
      "click",
      (e) => {
        if (!e.isTrusted || w.__autoReleaseMs === null) return;
        const button = (e.target as Element | null)?.closest("button");
        if (!button || !/^\s*Encrypt File\s*$/.test(button.textContent ?? "")) return;
        const ms = w.__autoReleaseMs;
        w.__autoReleaseMs = null;
        setTimeout(() => w.__releasePings(), ms);
      },
      true
    );
  });
}
const holdPingsFromNow = (page: Page) => page.evaluate(() => ((window as unknown as { __hold: boolean }).__hold = true));
const releasePings = (page: Page) => page.evaluate(() => (window as unknown as { __releasePings: () => void }).__releasePings());
const releasePingsAfterPress = (page: Page, ms: number) =>
  page.evaluate((m: number) => ((window as unknown as { __autoReleaseMs: number }).__autoReleaseMs = m), ms);

/**
 * When, on the page's own clock, each trusted click and each call of the save
 * dialog happened, so a test can say how long a press took to open it.
 * Installed after `instrument`, so it wraps the stand-in and calls it in the
 * same task: the activation the stand-in reads is the click's own.
 */
async function installClock(page: Page) {
  await page.addInitScript(() => {
    const w = window as unknown as { __clicks: { t: number; text: string }[]; __pickerAt: number[] };
    w.__clicks = [];
    w.__pickerAt = [];
    window.addEventListener(
      "click",
      (e) => {
        if (!e.isTrusted) return;
        const button = (e.target as Element | null)?.closest("button");
        w.__clicks.push({ t: performance.now(), text: (button?.textContent ?? "").trim() });
      },
      true
    );
    const inner = (window as { showSaveFilePicker?: (...a: unknown[]) => unknown }).showSaveFilePicker;
    if (typeof inner === "function") {
      (window as { showSaveFilePicker?: unknown }).showSaveFilePicker = function (this: unknown, ...a: unknown[]) {
        w.__pickerAt.push(performance.now());
        return inner.apply(this, a);
      };
    }
  });
}
/** Milliseconds from the first press of Encrypt File to the first call of the save dialog, or null if it never opened. */
const pressToDialogMs = (page: Page) =>
  page.evaluate(() => {
    const w = window as unknown as { __clicks: { t: number; text: string }[]; __pickerAt: number[] };
    const press = w.__clicks.find((c) => c.text === "Encrypt File");
    if (!press || w.__pickerAt.length === 0) return null;
    return w.__pickerAt[0]! - press.t;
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

/**
 * The toast is not on screen *now*. A retrying `toHaveCount(0)` is not that:
 * it passes the moment a toast that was wrongly shown times out, which is how
 * a negative control once failed to bite. Read the count once, at the instant
 * that matters.
 */
async function expectNoToast(page: Page, text: string | RegExp, message?: string) {
  expect(await toast(page, text).count(), message ?? `a toast that should not have been shown is on screen: ${text}`).toBe(0);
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

  test("a healthy page is not held up: one press opens the dialog at once, no toast, no wait", async ({ page }, testInfo) => {
    const plain = writePlaintext(testInfo);
    await instrument(page);
    await installClock(page);
    await countWorkers(page);
    await open(page);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
    await expect.poll(async () => (await counts(page)).pongs, { message: "the probe was never answered" }).toBeGreaterThan(0);
    await readyToEncrypt(page, plain);
    await encryptButton(page).click();
    await expect.poll(async () => (await picker(page)).calls.length).toBe(1);
    // The default landing state has a proven worker, so there is nothing to
    // wait for. Half the wait bound is generous for a click handler.
    const took = await pressToDialogMs(page);
    expect(took, "the dialog never opened").not.toBeNull();
    expect(took!, "a press that needed no wait waited").toBeLessThan(SAVE_DIALOG_WAIT_MS / 2);
    await expectNoToast(page, STILL_STARTING);
    await expect(visible(page.getByTestId("seal-receipt"))).toBeVisible({ timeout: 90_000 });
    expect(await workerOps(page)).toContain("encrypt-stream");
  });

  test("after an input switch and back, one press goes through", async ({ page }, testInfo) => {
    const plain = writePlaintext(testInfo);
    await instrument(page);
    await countWorkers(page);
    await open(page);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
    await expect.poll(async () => (await counts(page)).pongs).toBeGreaterThan(0);
    const before = (await counts(page)).pongs;
    for (let i = 0; i < 3; i++) await switchInputTypeAndBack(page);
    await readyToEncrypt(page, plain);

    // The worker was thrown away and nothing has asked again: the press starts
    // the probe, waits for it, and goes on to the dialog.
    await encryptButton(page).click();
    await expect.poll(async () => (await picker(page)).calls.length, { message: "the press opened no dialog" }).toBe(1);
    await expectNoToast(page, STILL_STARTING);
    expect((await counts(page)).pongs, "the press did not start a probe").toBeGreaterThan(before);
    await expect(visible(page.getByTestId("seal-receipt"))).toBeVisible({ timeout: 90_000 });
    expect(await workerOps(page)).toContain("encrypt-stream");
  });
});

test.describe("a press waits briefly for a worker, then decides", () => {
  /** A page whose worker has answered once, then been thrown away by a tab round trip; pings held from here. */
  async function afterTabRoundTrip(page: Page, plain: string, opts: { hold?: boolean } = {}) {
    await instrument(page);
    await installClock(page);
    await countWorkers(page);
    await installPingHold(page);
    await open(page);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
    await expect.poll(async () => (await counts(page)).pongs, { message: "the probe was never answered" }).toBeGreaterThan(0);
    await decryptTab(page).click();
    await visible(page.getByRole("tab", { name: "Encrypt", exact: true })).click();
    await readyToEncrypt(page, plain);
    if (opts.hold) await holdPingsFromNow(page);
  }

  test("after a tab round trip the first press opens the dialog: no toast, one press", async ({ page }, testInfo) => {
    // Any cancelAllCryptoWork() throws away a healthy idle worker. A tab round
    // trip is the commonest way there, and used to cost two presses.
    const plain = writePlaintext(testInfo);
    await afterTabRoundTrip(page, plain);

    await encryptButton(page).click();
    await expect.poll(async () => (await picker(page)).calls.length, { message: "the first press opened no dialog" }).toBe(1);
    expect((await picker(page)).calls[0]!.activation).toBe(true);
    await expectNoToast(page, STILL_STARTING);
    await expect(visible(page.getByTestId("seal-receipt"))).toBeVisible({ timeout: 90_000 });
    expect(await workerOps(page)).toContain("encrypt-stream");
  });

  test("after a Wipe now the first press opens the dialog", async ({ page }, testInfo) => {
    const plain = writePlaintext(testInfo);
    await afterTabRoundTrip(page, plain);
    await visible(page.getByRole("button", { name: /Wipe now/i })).click();
    await readyToEncrypt(page, plain);

    await encryptButton(page).click();
    await expect.poll(async () => (await picker(page)).calls.length, { message: "the first press after a wipe opened no dialog" }).toBe(1);
    await expectNoToast(page, STILL_STARTING);
    await expect(visible(page.getByTestId("seal-receipt"))).toBeVisible({ timeout: 90_000 });
  });

  test("a worker that answers late in the wait still gets its dialog, on the same press and the same click's activation", async ({ page }, testInfo) => {
    // The probe is held and released 800 ms after the press, so the dialog is
    // called about 0.8 s after the click. The stand-in refuses without
    // transient activation, as the real dialog does; this is the test that
    // the wait does not spend it.
    const plain = writePlaintext(testInfo);
    await afterTabRoundTrip(page, plain, { hold: true });
    await releasePingsAfterPress(page, 800);

    await encryptButton(page).click();
    await expect.poll(async () => (await picker(page)).calls.length, { message: "the press opened no dialog after the wait" }).toBe(1);
    const calls = (await picker(page)).calls;
    expect(calls[0]!.activation, "the dialog was called without the click's activation").toBe(true);
    const took = await pressToDialogMs(page);
    expect(took!, "the dialog did not wait for the worker").toBeGreaterThanOrEqual(700);
    expect(took!).toBeLessThan(SAVE_DIALOG_WAIT_MS + 500);
    await expectNoToast(page, STILL_STARTING);
    await expect(visible(page.getByTestId("seal-receipt"))).toBeVisible({ timeout: 90_000 });
    expect(await workerOps(page)).toContain("encrypt-stream");
    expect((await chosenFile(page)).size).toBeGreaterThan(0);
  });

  test("a second press during the wait starts no second job and no second dialog", async ({ page }, testInfo) => {
    const plain = writePlaintext(testInfo);
    await afterTabRoundTrip(page, plain, { hold: true });
    await releasePingsAfterPress(page, 700);

    await encryptButton(page).click();
    await page.waitForTimeout(150);
    await encryptButton(page).click({ timeout: 2_000 }).catch(() => {});
    await page.waitForTimeout(150);
    await visible(page.getByPlaceholder("Enter a strong password")).press("Enter").catch(() => {});
    await expect.poll(async () => (await picker(page)).calls.length).toBeGreaterThan(0);
    await expectNoToast(page, STILL_STARTING);
    await expect(visible(page.getByTestId("seal-receipt"))).toBeVisible({ timeout: 90_000 });
    // Past the end of any second wait there might have been.
    await page.waitForTimeout(SAVE_DIALOG_WAIT_MS + 500);
    expect((await picker(page)).calls, "a second press opened a second dialog").toHaveLength(1);
    const ops = await workerOps(page);
    expect(ops.filter((op) => op === "encrypt-stream"), "a second press started a second job").toHaveLength(1);
  });

  test("a second press cannot extend the first one's wait", async ({ page }, testInfo) => {
    // Press at 0, press again at about 0.5 s, and the worker answers at 1.2 s:
    // after the first press gave up (1.0 s) and before a second wait would
    // have (about 1.5 s). The first press says so and nothing opens.
    const plain = writePlaintext(testInfo);
    await afterTabRoundTrip(page, plain, { hold: true });
    await releasePingsAfterPress(page, 1_200);

    await encryptButton(page).click();
    await page.waitForTimeout(500);
    await encryptButton(page).click({ timeout: 2_000 }).catch(() => {});
    await expect(toast(page, STILL_STARTING), "the press that waited gave no answer when its wait ran out").toBeVisible();
    await page.waitForTimeout(2_000);
    expect(
      (await picker(page)).calls,
      "a second press carried the first one's wait past its bound, and a dialog opened"
    ).toHaveLength(0);
    expect(await workerOps(page)).not.toContain("encrypt-stream");
  });

  for (const change of ["input switch", "tab switch", "wipe"] as const) {
    test(`${change} during the wait: nothing opens and the stale press says nothing`, async ({ page }, testInfo) => {
      const plain = writePlaintext(testInfo);
      await afterTabRoundTrip(page, plain, { hold: true });

      await encryptButton(page).click();
      if (change === "input switch") await switchInputTypeAndBack(page);
      else if (change === "tab switch") {
        await decryptTab(page).click();
        await visible(page.getByRole("tab", { name: "Encrypt", exact: true })).click();
      } else await visible(page.getByRole("button", { name: /Wipe now/i })).click();
      await releasePings(page);
      // Past the press's own deadline too.
      await page.waitForTimeout(SAVE_DIALOG_WAIT_MS + 800);
      expect((await picker(page)).calls, "a dialog opened for a press the person had moved on from").toHaveLength(0);
      await expectNoToast(page, STILL_STARTING, "a press the person had moved on from still told them to press again");
      await expectNoToast(page, FORM_CHANGED);
      expect(await workerOps(page)).not.toContain("encrypt-stream");
    });
  }

  for (const change of ["file", "password"] as const) {
    test(`the ${change} changed during the wait: the worker answers, and nothing opens on the old one`, async ({ page }, testInfo) => {
      const plain = writePlaintext(testInfo);
      const small = writePlaintextAt(testInfo.outputPath("other.bin"), 1 * MIB);
      await afterTabRoundTrip(page, plain, { hold: true });

      await encryptButton(page).click();
      if (change === "file") await page.locator("#encrypt-file").setInputFiles(small);
      else await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD + "y");
      await releasePings(page);
      await expect(
        toast(page, FORM_CHANGED),
        "the press neither opened a dialog nor said why it did not"
      ).toBeVisible();
      await page.waitForTimeout(500);
      expect(
        (await picker(page)).calls,
        `a dialog opened for the ${change} the person had already replaced`
      ).toHaveLength(0);
      expect(await workerOps(page)).not.toContain("encrypt-stream");
    });
  }

  test("a probe that never answers: the press gives up inside the bound with the toast, and a late answer opens nothing", async ({ page }, testInfo) => {
    const plain = writePlaintext(testInfo);
    await afterTabRoundTrip(page, plain, { hold: true });

    await encryptButton(page).click();
    // Bounded: the probe's own timeout is PROBE_TIMEOUT_MS, an order of magnitude longer.
    await expect(
      toast(page, STILL_STARTING),
      "the press was still waiting well after its bound"
    ).toBeVisible({ timeout: SAVE_DIALOG_WAIT_MS + 1_500 });
    await expectNoToast(page, TOO_LARGE, "one unanswered probe was reported as a missing worker");
    expect((await picker(page)).calls).toHaveLength(0);
    await releasePings(page);
    await page.waitForTimeout(1_000);
    expect((await picker(page)).calls, "a press that had given up opened a dialog when the answer came").toHaveLength(0);
    await expect(visible(page.getByPlaceholder("Enter a strong password"))).toHaveValue(STRONG_PASSWORD);
    // The next press finds the answer.
    await encryptButton(page).click();
    await expect.poll(async () => (await picker(page)).calls.length).toBe(1);
  });

  test("the probe fails during the wait: the same press refuses the file as too large, no dialog", async ({ browser }, testInfo) => {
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
      await page.waitForTimeout(200);
      script.release();
      await expect(
        toast(page, TOO_LARGE),
        "the probe failed inside the wait and the press showed something else"
      ).toBeVisible();
      await expectNoToast(page, STILL_STARTING);
      expect((await picker(page)).calls).toHaveLength(0);
      expect(await opfsNames(page)).toEqual([]);
    } finally {
      await context.close();
    }
  });

  test("a probe cancelled while it is out is not reported as a missing worker: the 1 GB label stays and a large file goes through", async ({ browser }, testInfo) => {
    // Cancelling a probe resolves nothing true or false for the page: a client
    // that took the cancellation for "no worker" would flip the label to
    // 100 MB and refuse the file. Cancel the probe, let the replacement load.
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
      await switchInputTypeAndBack(page);
      script.release();
      await page.waitForTimeout(1_500);
      await expect(page.getByText(LABEL_NO_WORKER), "a cancelled probe was reported as no worker").toHaveCount(0);
      await readyToEncrypt(page, plain);
      await expectNoToast(page, TOO_LARGE);
      await encryptButton(page).click();
      await expect.poll(async () => (await picker(page)).calls.length, { timeout: 20_000 }).toBe(1);
      await expectNoToast(page, TOO_LARGE);
      await expect(visible(page.getByTestId("seal-receipt"))).toBeVisible({ timeout: 90_000 });
      expect(await workerOps(page)).toContain("encrypt-stream");
    } finally {
      await context.close();
    }
  });

  test("Enter in the password field while the probe is out opens no dialog until the worker answers", async ({ browser }, testInfo) => {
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
      await visible(page.getByPlaceholder("Enter a strong password")).press("Enter");
      await expect(toast(page, STILL_STARTING)).toBeVisible();
      expect((await picker(page)).calls).toHaveLength(0);
      script.release();
    } finally {
      await context.close();
    }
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

test.describe("a press that waited acts on what is true after the wait", () => {
  async function setup(page: Page, plain: string) {
    await instrument(page);
    await installClock(page);
    await countWorkers(page);
    await installPingHold(page);
    await open(page);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
    await expect.poll(async () => (await counts(page)).pongs).toBeGreaterThan(0);
    await decryptTab(page).click();
    await visible(page.getByRole("tab", { name: "Encrypt", exact: true })).click();
    await readyToEncrypt(page, plain);
    await holdPingsFromNow(page);
  }

  for (const nav of ["Docs", "Recovery", "Workspace"] as const) {
    test(`moving to ${nav} during the wait: the worker answers, and no dialog opens over that view`, async ({ page }, testInfo) => {
      const plain = writePlaintext(testInfo);
      await setup(page, plain);
      await encryptButton(page).click();
      await visible(page.getByRole("tab", { name: nav, exact: true })).click();
      await releasePings(page);
      await page.waitForTimeout(SAVE_DIALOG_WAIT_MS + 800);
      const calls = (await picker(page)).calls;
      const encryptPanelVisible = await page.getByRole("button", { name: /^Encrypt File$/ }).filter({ visible: true }).count();
      expect(calls, `a dialog opened after the person navigated to ${nav}`).toHaveLength(0);
    });
  }



  test("the password cleared during a wait that times out: the toast says the form changed, not that the password is still here", async ({ page }, testInfo) => {
    const plain = writePlaintext(testInfo);
    await setup(page, plain);
    await encryptButton(page).click();
    await visible(page.getByPlaceholder("Enter a strong password")).fill("");
    await expect(toast(page, FORM_CHANGED)).toBeVisible({ timeout: SAVE_DIALOG_WAIT_MS + 1500 });
    await expect(toast(page, STILL_STARTING), "the toast said the password is still here, but it was cleared").toHaveCount(0);
    expect((await picker(page)).calls).toHaveLength(0);
  });

  test("the file removed during a wait that times out: the toast says the form changed, not that the file is still here", async ({ page }, testInfo) => {
    const plain = writePlaintext(testInfo);
    await setup(page, plain);
    await encryptButton(page).click();
    await visible(page.getByRole("button", { name: "Remove file" })).first().click();
    await expect(toast(page, FORM_CHANGED)).toBeVisible({ timeout: SAVE_DIALOG_WAIT_MS + 1500 });
    await expect(toast(page, STILL_STARTING), "the toast said the file is still here, but it was removed").toHaveCount(0);
    expect((await picker(page)).calls).toHaveLength(0);
  });

  test("the KDF switched during the wait: the worker answers, and nothing opens on the old setting", async ({ page }, testInfo) => {
    const plain = writePlaintext(testInfo);
    await setup(page, plain);
    await encryptButton(page).click();
    await visible(page.getByRole("button").filter({ hasText: "Argon2id" })).click();
    await releasePings(page);
    await page.waitForTimeout(SAVE_DIALOG_WAIT_MS + 500);
    const calls = (await picker(page)).calls;
    expect(calls).toHaveLength(0);
    await expect(toast(page, FORM_CHANGED)).toBeVisible();
  });

  test("a key file turned on during the wait: the worker answers, and nothing opens on the old setting", async ({ page }, testInfo) => {
    const plain = writePlaintext(testInfo);
    await setup(page, plain);
    await encryptButton(page).click();
    await visible(page.locator("#use-keyfile")).click();
    await releasePings(page);
    await page.waitForTimeout(SAVE_DIALOG_WAIT_MS + 500);
    const calls = (await picker(page)).calls;
    expect(calls).toHaveLength(0);
  });

});

test.describe("a stale press does not block the next one", () => {
  test("after a press made stale by an input switch, the next press still opens the dialog", async ({ page }, testInfo) => {
    const plain = writePlaintext(testInfo);
    await instrument(page);
    await countWorkers(page);
    await installPingHold(page);
    await open(page);
    await expect(visible(page.getByText(LABEL_WORKER))).toBeVisible();
    await expect.poll(async () => (await counts(page)).pongs).toBeGreaterThan(0);
    await readyToEncrypt(page, plain);
    await switchInputTypeAndBack(page);
    await holdPingsFromNow(page);
    await encryptButton(page).click();
    await page.locator("#encrypt-file").setInputFiles([]).catch(() => {});
    await textTab(page).click();
    await fileTab(page).click();
    await releasePings(page);
    await page.waitForTimeout(SAVE_DIALOG_WAIT_MS + 500);
    await readyToEncrypt(page, plain);
    await encryptButton(page).click();
    await expect.poll(async () => (await picker(page)).calls.length, { message: "the press after a stale one was ignored", timeout: 5_000 }).toBe(1);
  });
});
