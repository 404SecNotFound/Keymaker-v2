import { test, expect, type Page } from "@playwright/test";
import { spawn, type ChildProcess } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { appPath, appReady, BASE_PATH, visible, useTextMode, selectCrypto, STRONG_PASSWORD } from "./helpers";

/**
 * Service-worker update semantics.
 *
 * The worker used to call skipWaiting() on install and clients.claim() on
 * activate, so a deployment replaced the running version underneath any open
 * tab and evicted the old cache on the way out. This app's crypto libraries are
 * lazily imported, so a tab part-way through an Argon2id derivation could go
 * looking for a content-hashed chunk that the new cache does not contain —
 * offline, which is the supported way to use the tool, that import simply
 * fails, mid-encryption.
 *
 * The property under test is therefore not "the user is told about updates".
 * It is that **nothing about the running version changes until the user says
 * so**: the old cache is intact for as long as the new worker waits, and the
 * swap happens on the click and not before.
 *
 * Simulating a deployment means changing the bytes the origin serves for
 * sw.js. Playwright's request interception does not reach the browser's
 * service-worker script fetch (verified: the route handler is never called and
 * the browser re-reads the real file), so this test runs its own static server
 * over a private copy of out/ on its own port. That also isolates it from the
 * shared suite: a different port is a different origin, so no other test's
 * registration or cache is touched.
 */

const BUILD_DIR = resolve(process.cwd(), "out");
const PORT = 4322;
const ORIGIN = `http://127.0.0.1:${PORT}`;
const NEW_CACHE = "keymaker-test-next-version";

const CACHE_VERSION_RE = /const CACHE_VERSION = '([^']*)';/;

/** Serve a private, writable copy of the production export. */
async function startOwnOrigin(): Promise<{ dir: string; server: ChildProcess }> {
  const dir = mkdtempSync(join(tmpdir(), "keymaker-sw-"));
  cpSync(BUILD_DIR, dir, { recursive: true });

  const server = spawn("node", [resolve(process.cwd(), "scripts/static-server.mjs"), dir, String(PORT), BASE_PATH], {
    stdio: "ignore",
  });

  const deadline = Date.now() + 30_000;
  for (;;) {
    try {
      const res = await fetch(`${ORIGIN}${appPath("/sw.js")}`);
      if (res.ok) break;
    } catch {
      // not listening yet
    }
    if (Date.now() > deadline) throw new Error(`static server did not come up on ${PORT}`);
    await new Promise((r) => setTimeout(r, 200));
  }
  return { dir, server };
}

/** Rewrite the served worker so the browser sees a new release. */
function deployNextVersion(dir: string): string {
  const path = join(dir, "sw.js");
  const original = readFileSync(path, "utf8");
  const match = original.match(CACHE_VERSION_RE);
  if (!match) throw new Error("no CACHE_VERSION in sw.js — has the worker changed shape?");

  const next = original.replace(match[0], `const CACHE_VERSION = '${NEW_CACHE}';`);
  expect(next, "the simulated update must differ from the deployed worker").not.toBe(original);
  writeFileSync(path, next);
  return match[1]!;
}

/**
 * Read something out of the page, yielding null if the page is mid-navigation.
 *
 * Accepting the update reloads the tab, which destroys the execution context
 * under any evaluate in flight. Returning null instead of throwing lets
 * expect.poll ride through that window and settle on the post-reload state.
 */
async function probe<T>(page: Page, fn: () => Promise<T> | T): Promise<T | null> {
  try {
    return await page.evaluate(fn);
  } catch {
    return null;
  }
}

const cacheNames = (page: Page) => probe(page, () => caches.keys());

// Ask the actual controller, even when two worker caches coexist.
const controllerCache = (page: Page) =>
  probe(page, () => new Promise<string | null>((resolve) => {
    const worker = navigator.serviceWorker.controller;
    if (!worker) return resolve(null);
    const channel = new MessageChannel();
    const timer = setTimeout(() => { channel.port1.close(); resolve(null); }, 1500);
    channel.port1.onmessage = event => {
      clearTimeout(timer);
      channel.port1.close();
      resolve(event.data.cacheName);
    };
    worker.postMessage({ type: "WHICH_CACHE" }, [channel.port2]);
  }));

const skipUnsupportedWorker = (browserName: string) =>
  test.skip(browserName === "webkit" && process.platform !== "darwin",
    "Live update checks use the macOS WebKit service worker");

/**
 * Registration state, read in one round trip.
 *
 * Deliberately not `page.waitForFunction(() => ...getRegistration().then(...))`:
 * that predicate returns a pending Promise, which waitForFunction treats as
 * truthy, so the wait passes immediately having asserted nothing. `expect.poll`
 * awaits the evaluate properly.
 */
const swState = (page: Page) =>
  probe(page, async () => {
    const reg = await navigator.serviceWorker.getRegistration();
    return {
      waiting: reg?.waiting?.state ?? null,
      active: reg?.active?.state ?? null,
      controlled: navigator.serviceWorker.controller !== null,
    };
  });

/**
 * The update script does not reload a tab that carries this mark (the
 * multi-tab test below). An unsaved backup keeps the mark after an
 * encryption has cleared the original text and password.
 */
test("a backup that has not been saved marks the tab as holding work", async ({ page }) => {
  const holding = () => page.evaluate(() => document.documentElement.hasAttribute("data-keymaker-holding"));
  await page.goto("/");
  expect(await holding()).toBe(false);
  await useTextMode(page);
  await selectCrypto(page, "pbkdf2", "aes");
  await visible(page.getByPlaceholder("Enter text to encrypt")).fill("not saved yet");
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Encrypt Text$/i })).click();
  await expect(visible(page.getByRole("button", { name: /Download \.keym/ }))).toBeVisible({ timeout: 90_000 });
  await expect.poll(holding, { message: "an unsaved backup did not mark the tab" }).toBe(true);

  const download = page.waitForEvent("download");
  await visible(page.getByRole("button", { name: /Download \.keym/ })).click();
  await download;
  await expect.poll(holding, { message: "the mark stayed after the backup was downloaded" }).toBe(false);
});

// Deliver the registration snapshots that depend on browser scheduling.
// Keep the real app, inline listener and layout, including on Linux WebKit.
test.describe("first install and waiting replacements", () => {
  test.use({ storageState: { cookies: [], origins: [] }, viewport: { width: 320, height: 568 }, hasTouch: true });

  for (const stage of ["waiting", "claimed", "replacing", "already waiting", "installing", "early update"] as const) {
    test("worker registration at " + stage, async ({ page }) => {
      const errors: string[] = [];
      page.on("pageerror", error => errors.push(error.message));
      await page.addInitScript(stage => {
        const worker = Object.assign(new EventTarget(), { state: "installed" });
        const previous = stage === "waiting" || stage === "claimed" ? null : { state: "activated" };
        const registration = Object.assign(new EventTarget(), {
          active: previous as { state: string } | null,
          waiting: stage === "waiting" || stage === "already waiting" || stage === "early update" ? worker : null,
          installing: stage === "installing" ? worker : null,
        });
        const sw = Object.assign(new EventTarget(), {
          controller: previous as { state: string } | null,
          register: async () => {
            if (stage !== "early update") {
              await new Promise(resolve => window.addEventListener("test:register", resolve, { once: true }));
            }
            setTimeout(() => {
              if (stage === "claimed" || stage === "replacing" || stage === "installing") {
                if (!registration.installing) {
                  registration.installing = worker;
                  registration.dispatchEvent(new Event("updatefound"));
                }
                registration.installing = null;
                if (stage === "claimed") {
                  sw.controller = registration.active = worker;
                  sw.dispatchEvent(new Event("controllerchange"));
                } else {
                  registration.waiting = worker;
                }
                worker.dispatchEvent(new Event("statechange"));
              }
              document.documentElement.dataset.registrationChecked = "yes";
            }, 0);
            return registration;
          },
        });
        Object.defineProperty(navigator, "serviceWorker", { value: sw });
      }, stage);
      await page.goto("/");
      await appReady(page);
      await page.evaluate(() => window.dispatchEvent(new Event("test:register")));
      await expect(page.locator("html")).toHaveAttribute("data-registration-checked", "yes");
      const banner = page.locator("#sw-update-banner");
      if (stage === "waiting" || stage === "claimed") {
        await page.getByRole("tab", { name: "Decrypt", exact: true }).click();
        await expect(page.locator(".kc-panel")).toHaveAttribute("data-mode", "decrypt");
        await expect(page.locator(".kc-board img")).toBeInViewport({ ratio: 0.5, timeout: 3000 });
        await expect(banner).toHaveCount(0);
      } else {
        await expect(banner).toBeEnabled();
        await expect(banner).toContainText("Reload now");
      }
      expect(errors).toEqual([]);
    });
  }
});

test.describe("service worker updates wait for the user", () => {
  test("a waiting update leaves the running version untouched until accepted", async ({
    browser,
    browserName,
  }) => {
    skipUnsupportedWorker(browserName);

    const { dir, server } = await startOwnOrigin();
    const context = await browser.newContext();
    const page = await context.newPage();

    try {
      await page.goto(`${ORIGIN}${appPath("/")}`);
      await expect.poll(() => swState(page)).toMatchObject({ controlled: true, active: "activated" });

      const oldCache = readFileSync(join(dir, "sw.js"), "utf8").match(CACHE_VERSION_RE)![1]!;
      await expect.poll(() => cacheNames(page)).toEqual([oldCache]);
      await expect.poll(() => controllerCache(page)).toBe(oldCache);

      // Nothing pending, so nothing should be asking the user to reload.
      await expect(page.locator("#sw-update-banner")).toHaveCount(0);

      // A release lands while the tab is open.
      deployNextVersion(dir);
      await page.evaluate(async () => {
        const reg = await navigator.serviceWorker.getRegistration();
        await reg?.update();
      });

      // The new worker installs, then stops.
      await expect
        .poll(() => swState(page), { message: "the replacement installs and waits" })
        .toMatchObject({ waiting: "installed", active: "activated", controlled: true });

      // The assertion this file exists for. The replacement is installed and
      // ready, and the running version has lost nothing: its cache is still
      // there, so a lazily imported chunk resolves exactly as it did a moment
      // ago. Both caches coexist precisely because the old one was not evicted.
      await expect
        .poll(() => cacheNames(page), {
          message: "the running version's cache survives a pending update",
        })
        .toEqual(expect.arrayContaining([oldCache, NEW_CACHE]));

      // The offer is made, and it is a real button rather than a click handler
      // on a div — the update path has to be reachable from the keyboard.
      const banner = page.locator("#sw-update-banner");
      await expect(banner).toBeVisible();
      expect(await banner.evaluate((el) => el.tagName)).toBe("BUTTON");
      // It has to be a button to assistive technology too, with its text as
      // its name. role="alert" on the element itself took both away, and axe
      // reported a nameless button on whichever page the banner landed on.
      // The announcement belongs to the wrapper around it.
      await expect(page.getByRole("button", { name: /new version of Keymaker is ready/ })).toBeVisible();
      expect(await banner.evaluate((el) => el.getAttribute("role"))).toBeNull();
      expect(await banner.evaluate((el) => el.parentElement?.getAttribute("role"))).toBe("alert");

      // Start work *after* the offer appears. It must become unavailable
      // until the work clears, without promoting the worker on its own.
      await page.setViewportSize({ width: 320, height: 568 });
      await page.locator("#encrypt-file").setInputFiles({
        name: "public.txt", mimeType: "text/plain", buffer: Buffer.from("public input"),
      });
      await expect(banner).toBeDisabled();
      await expect(banner).toContainText("Finish or clear");
      expect(await banner.evaluate(el => el.getBoundingClientRect().bottom <=
        document.querySelector("main")!.getBoundingClientRect().top)).toBe(true);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
      await visible(page.getByRole("button", { name: /Wipe now/i })).click();
      await expect(banner).toBeEnabled();
      await expect(banner).toContainText("Reload now");
      await expect.poll(() => swState(page)).toMatchObject({ waiting: "installed" });
      await expect.poll(() => controllerCache(page)).toBe(oldCache);
      await Promise.all([page.waitForEvent("load"), banner.click()]);
      await expect.poll(() => controllerCache(page)).toBe(NEW_CACHE);
      // WebKit can leave the document that reloaded during activation
      // reporting "activating". Check the active registration in a fresh
      // client as well as the direct reply from the reloaded page's worker.
      const observer = browserName === "webkit" ? await context.newPage() : page;
      if (observer !== page) await observer.goto(page.url());
      await expect
        .poll(() => swState(observer), { message: "the accepted update takes over" })
        .toMatchObject({ waiting: null, active: "activated", controlled: true });

      // Only now is the superseded version's cache evicted.
      await expect.poll(() => cacheNames(page)).toEqual([NEW_CACHE]);
      await expect(page.getByRole("tab", { name: "Encrypt" })).toBeVisible();
    } finally {
      await context.close();
      server.kill();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("work started between acceptance and activation survives in the accepting tab", async ({ browser, browserName }) => {
    skipUnsupportedWorker(browserName);
    const { dir, server } = await startOwnOrigin();
    const context = await browser.newContext();
    const page = await context.newPage();
    try {
      await page.goto(ORIGIN + appPath("/"));
      await expect.poll(() => swState(page)).toMatchObject({ controlled: true, active: "activated" });
      await expect(page.getByTestId("self-test-gate")).toHaveAttribute("data-self-test", "passed");
      deployNextVersion(dir);
      await page.evaluate(async () => {
        const reg = await navigator.serviceWorker.getRegistration();
        await reg?.update();
      });
      const offer = page.locator("#sw-update-banner");
      await expect(offer).toBeEnabled();

      // A second click listener delivers a file selection in the same turn
      // as SKIP_WAITING, before the new controller can report back.
      await offer.evaluate(el => {
        el.addEventListener("click", () => {
          const input = document.querySelector<HTMLInputElement>("#encrypt-file")!;
          const files = new DataTransfer();
          files.items.add(new File(["public input"], "during-update.txt", { type: "text/plain" }));
          input.files = files.files;
          input.dispatchEvent(new Event("change", { bubbles: true }));
        }, { once: true });
      });
      await offer.click();
      await expect.poll(() => controllerCache(page)).toBe(NEW_CACHE);
      await expect(offer).toContainText("Update ready.");
      await expect(offer).toBeDisabled();
      await expect(visible(page.getByText("during-update.txt"))).toBeVisible();
      await visible(page.getByRole("button", { name: /Wipe now/i })).click();
      await expect(offer).toBeEnabled();
      await Promise.all([page.waitForEvent("load"), offer.press("Enter")]);
      await expect.poll(() => controllerCache(page)).toBe(NEW_CACHE);
      await expect(offer).toHaveCount(0);
    } finally {
      await context.close();
      server.kill();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("accepting an update reloads an idle tab but preserves a seed draft (R07)", async ({ browser, browserName }) => {
    skipUnsupportedWorker(browserName);

    // Promoting the waiting worker calls clients.claim() and evicts the old
    // cache for every client at once, so a second tab's controller changes even
    // though its user never clicked. Before the fix that tab kept running the
    // old page's code against the new worker, whose cache no longer holds the
    // old content-hashed chunks — fine online, a failed lazy import offline. The
    // property here is that the second tab reloads onto the new version too.
    const { dir, server } = await startOwnOrigin();
    const context = await browser.newContext();

    // Count loads per tab across reloads. sessionStorage survives a reload and
    // is per-tab, and the init script runs on every navigation, so a tab that
    // reloads goes from 1 to 2.
    const countLoads = () => {
      const n = Number(sessionStorage.getItem("swLoads") || "0") + 1;
      sessionStorage.setItem("swLoads", String(n));
    };
    const loads = (page: Page) => probe(page, () => Number(sessionStorage.getItem("swLoads") || "0"));

    const tabA = await context.newPage();
    const tabB = await context.newPage();
    const draft = await context.newPage();
    try {
      await tabA.addInitScript(countLoads);
      await tabB.addInitScript(countLoads);
      await draft.addInitScript(countLoads);
      await draft.addInitScript(() => localStorage.setItem("keymaker.guided", "off"));
      await tabA.goto(`${ORIGIN}${appPath("/")}`);
      await expect.poll(() => swState(tabA)).toMatchObject({ controlled: true, active: "activated" });
      await tabB.goto(`${ORIGIN}${appPath("/")}`);
      await expect.poll(() => swState(tabB)).toMatchObject({ controlled: true, active: "activated" });
      await expect.poll(() => loads(tabA)).toBe(1);
      await expect.poll(() => loads(tabB)).toBe(1);

      // Start the third tab under the existing worker. A partial word is
      // the only input. The test counter records page loads without saving it.
      await draft.goto(ORIGIN + appPath("/"));
      await expect.poll(() => swState(draft)).toMatchObject({ controlled: true, active: "activated" });
      await visible(draft.getByRole("button", { name: "Seed phrase", exact: true })).click();
      const word = draft.locator("#seed-word-1");
      await word.fill("ca");
      await expect(word).toHaveValue("ca");
      await expect.poll(() => loads(draft)).toBe(1);

      // A release lands and installs while all three tabs are open.
      deployNextVersion(dir);
      await tabA.evaluate(async () => {
        const reg = await navigator.serviceWorker.getRegistration();
        await reg?.update();
      });
      await expect
        .poll(() => swState(tabA), { message: "the replacement installs and waits" })
        .toMatchObject({ waiting: "installed", active: "activated", controlled: true });

      // The user accepts in tab A only.
      const bannerA = tabA.locator("#sw-update-banner");
      await expect(bannerA).toBeVisible();
      await bannerA.click();

      // Tab A reloads onto the new version — the single-tab behaviour.
      await expect.poll(() => loads(tabA), { message: "the accepting tab reloads" }).toBe(2);

      // The assertion this test exists for: tab B, which no one touched, reloads
      // too, so it is not left running old code against the promoted worker.
      // Without the fix its controllerchange is ignored and it stays at 1.
      await expect
        .poll(() => loads(tabB), { message: "a second tab reloads when another accepts the update" })
        .toBe(2);
      await expect(tabB.getByRole("tab", { name: "Encrypt" })).toBeVisible();

      // And it is genuinely on the new version: only the new cache remains.
      await expect.poll(() => cacheNames(tabB)).toEqual([NEW_CACHE]);

      // Wait for a positive signal that the third tab handled the same
      // controller change. Merely checking the word now could race a reload.
      const held = draft.locator("#sw-update-banner");
      await expect.poll(() => probe(draft, () =>
        sessionStorage.getItem("swLoads") !== "1" ||
        document.getElementById("sw-update-banner")?.textContent?.includes("updated in another tab")
      )).toBe(true);
      expect(await loads(draft), "another tab's update reloaded the draft").toBe(1);
      await expect(held).toContainText("updated in another tab");
      await expect(held).toBeDisabled();
      await expect.poll(() => controllerCache(draft)).toBe(NEW_CACHE);
      await expect(word).toHaveValue("ca");
      await word.fill("cat");
      await expect(word).toHaveValue("cat");
      await visible(draft.getByRole("button", { name: /Wipe now/i })).click();
      await expect(word).toHaveValue("");
      await expect(held).toBeEnabled();
      await held.press("Enter");
      await expect.poll(() => loads(draft)).toBe(2);
      await expect.poll(() => cacheNames(draft)).toEqual([NEW_CACHE]);
    } finally {
      await context.close();
      server.kill();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  /**
   * Review of 10 November, 2.2. R07 reloads idle tabs. A tab showing one-time recovery
   * shares lost them to a click made somewhere else.
   */
  test("a tab showing one-time shares is not reloaded by an update accepted elsewhere", async ({ browser, browserName }) => {
    skipUnsupportedWorker(browserName);
    test.setTimeout(180_000);

    const { dir, server } = await startOwnOrigin();
    const context = await browser.newContext();
    // This origin is a new visitor. The test is about the whole form.
    await context.addInitScript(() => {
      try {
        window.localStorage.setItem("keymaker.guided", "off");
      } catch {}
    });
    const countLoads = () => {
      const n = Number(sessionStorage.getItem("swLoads") || "0") + 1;
      sessionStorage.setItem("swLoads", String(n));
    };
    const loads = (page: Page) => probe(page, () => Number(sessionStorage.getItem("swLoads") || "0"));

    const tabA = await context.newPage();
    const tabB = await context.newPage();
    try {
      await tabA.addInitScript(countLoads);
      await tabB.addInitScript(countLoads);
      await tabA.goto(`${ORIGIN}${appPath("/")}`);
      await expect.poll(() => swState(tabA)).toMatchObject({ controlled: true, active: "activated" });
      await tabB.goto(`${ORIGIN}${appPath("/")}`);
      await expect.poll(() => swState(tabB)).toMatchObject({ controlled: true, active: "activated" });

      // Tab B seals a note with a share set and is left showing the shares.
      await useTextMode(tabB);
      await selectCrypto(tabB, "pbkdf2", "aes");
      // Establish the precondition before sealing. A missed pointer click
      // during layout used to leave this test waiting for nonexistent shares.
      const shareSwitch = visible(tabB.getByRole("switch", { name: "Recovery shares" }));
      await expect(shareSwitch).not.toBeChecked();
      await shareSwitch.press("Space");
      await expect(shareSwitch).toBeChecked();
      await expect(visible(tabB.getByLabel("Shares to print"))).toHaveValue("3");
      await visible(tabB.getByPlaceholder("Enter text to encrypt")).fill("shares someone is copying down");
      await visible(tabB.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
      await visible(tabB.getByRole("button", { name: /^Encrypt Text$/i })).click();
      const shares = tabB.getByText(/Save these 3 shares now/);
      await expect(shares).toBeVisible({ timeout: 90_000 });

      deployNextVersion(dir);
      await tabA.evaluate(async () => {
        const reg = await navigator.serviceWorker.getRegistration();
        await reg?.update();
      });
      await expect
        .poll(() => swState(tabA), { message: "the replacement installs and waits" })
        .toMatchObject({ waiting: "installed", active: "activated", controlled: true });

      await tabA.locator("#sw-update-banner").click();
      await expect.poll(() => loads(tabA), { message: "the accepting tab reloads" }).toBe(2);

      // Tab B heard the change and said so, which is the proof its handler
      // ran. It did not reload, and the shares are still on screen.
      await expect(
        tabB.locator("#sw-update-banner"),
        "the tab holding shares did not say an update happened elsewhere"
      ).toContainText("updated in another tab", { timeout: 30_000 });
      expect(await loads(tabB), "an update accepted in another tab reloaded the tab showing shares").toBe(1);
      await expect(shares, "the one-time shares were destroyed by another tab's update").toBeVisible();

      // Dismissing shares does not save the only copy of the backup.
      const reload = tabB.locator("#sw-update-banner");
      await expect(reload).toBeDisabled();
      await tabB.getByRole("dialog").getByRole("button", { name: "I have saved these shares" }).click();
      await expect(reload).toBeDisabled();
      const saved = tabB.waitForEvent("download");
      await visible(tabB.getByRole("button", { name: /Download \.keym/ })).click();
      expect(await (await saved).failure()).toBeNull();
      await expect(reload).toBeEnabled();
      await reload.click();
      await expect.poll(() => loads(tabB), { message: "the held tab reloads when asked" }).toBe(2);
      await expect.poll(() => cacheNames(tabB)).toEqual([NEW_CACHE]);
    } finally {
      await context.close();
      server.kill();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("the deployed worker does not call skipWaiting on install", async () => {
    // The behavioural test above needs a second origin and a real update cycle.
    // This one is cheap, needs no browser, and catches the specific regression —
    // a stray skipWaiting() in the install path — in the artifact that ships.
    const source = readFileSync(join(BUILD_DIR, "sw.js"), "utf8");
    // Comments are stripped first: the install handler's comment explains at
    // length why it does not call skipWaiting, and would match on the word.
    const code = source
      .split("\n")
      .filter((line) => !line.trim().startsWith("//"))
      .join("\n");

    const installBody = code.slice(
      code.indexOf("addEventListener('install'"),
      code.indexOf("addEventListener('message'")
    );
    expect(installBody, "install handler must not promote the new worker").not.toContain("skipWaiting");

    // It must still be reachable on request, or an accepted update never lands.
    expect(code.slice(code.indexOf("addEventListener('message'"))).toContain("skipWaiting");
    expect(source).toContain("SKIP_WAITING");
  });

  test("the deployed worker promotes only for a page it serves", async () => {
    // `message` is same-origin, and on GitHub Pages the origin is shared with
    // every other project site the same account publishes. That is not a
    // theoretical neighbour: it is the same fact that made cache eviction a
    // cross-app problem in KM-R06. Any of those pages can reach this
    // registration through `navigator.serviceWorker.getRegistration()` and
    // post to `registration.waiting`, and an unguarded handler would promote
    // — swapping the running version out from under a tab that is part-way
    // through encrypting a seed phrase, which is the exact outcome the install
    // handler declines to cause on its own.
    //
    // Asserted against the built artifact for the reason the test above gives:
    // the behavioural version needs a second scope and a real update cycle,
    // and the regression worth catching is a guard deleted from the file that
    // ships.
    const source = readFileSync(join(BUILD_DIR, "sw.js"), "utf8");
    const code = source
      .split("\n")
      .filter((line) => !line.trim().startsWith("//"))
      .join("\n");

    const messageBody = code.slice(code.indexOf("addEventListener('message'"));

    // The sender's own URL, checked against this registration's scope. Both
    // halves matter: `event.source` is what the browser sets to the sending
    // client and cannot be forged from script, and `registration.scope` is
    // what distinguishes our page from a neighbour on the same origin.
    expect(
      messageBody,
      "the message handler does not look at which client sent it"
    ).toContain("event.source");
    expect(
      messageBody,
      "the message handler does not check the sender against the worker's scope"
    ).toContain("registration.scope");

    // And the guard has to run before the promotion, not after it.
    expect(
      messageBody.indexOf("registration.scope"),
      "the scope check comes after skipWaiting, so it guards nothing"
    ).toBeLessThan(messageBody.indexOf("self.skipWaiting()"));
  });
});
