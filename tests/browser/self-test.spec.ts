import { test, expect, type Page } from "@playwright/test";
import PUBLISHED from "../primitive-vectors.cjs";

/**
 * Startup self-tests (roadmap 10.2, docs/design/STARTUP-SELF-TESTS.md).
 *
 * The page and the crypto worker each run the published primitive vectors
 * before the tool is used. These tests corrupt one primitive in one realm, the
 * way a mis-executing engine would, and require the app to refuse with the
 * failed check named. The corruption is done from outside the build (an init
 * script in the page, a prefix on the served worker script), so the shipping
 * code has no switch that could turn the self-test off.
 */

// Capture the real worker's report before the client reads it. In one
// negative control keep the count and the pass flag but repeat a vector.
async function observeWorker(page: Page, duplicate = false) {
  await page.addInitScript((alter) => {
    window.Worker = class extends Worker {
      constructor(url: URL | string, options?: WorkerOptions) {
        super(url, options);
        this.addEventListener("message", ({ data }) => {
          if (data.op !== "ping") return;
          if (alter) data.selfTest.ran[0] = data.selfTest.ran[1];
          document.documentElement.dataset.testWorkerReport = JSON.stringify(data.selfTest);
        });
      }
    };
  }, duplicate);
}

/**
 * Wrap `crypto.subtle.encrypt` so AES-GCM returns one wrong bit. Runs as source
 * text in whichever realm it is placed in, the page or the worker.
 */
const CORRUPT_AES_GCM = `(() => {
  const subtle = self.crypto.subtle;
  const encrypt = subtle.encrypt.bind(subtle);
  subtle.encrypt = async (alg, key, data) => {
    const out = new Uint8Array(await encrypt(alg, key, data));
    if (alg && alg.name === "AES-GCM") out[0] ^= 0x01;
    return out.buffer;
  };
})();`;

/** Anything a person could type into, or a button that starts an operation. */
async function toolInputs(page: Page): Promise<number> {
  return page.locator("main input, main textarea, main [data-testid='guide-toggle']").count();
}

test("the page and worker run exactly the published primitive vectors", async ({ page }) => {
  await observeWorker(page);
  await page.goto("/");
  await expect(page.getByTestId("self-test-gate")).toHaveAttribute("data-self-test", "passed");
  const ran = await page.evaluate(() => document.documentElement.dataset.selfTestRan ?? "");
  expect(ran.split(" ").sort(), "the page ran a different set of vectors from docs/vectors/primitives.json").toEqual(
    [...PUBLISHED].sort()
  );
  await page.waitForFunction(() => document.documentElement.dataset.testWorkerReport);
  const report = await page.evaluate(() => JSON.parse(document.documentElement.dataset.testWorkerReport!));
  expect(report.ok).toBe(true);
  expect(report.ran.sort()).toEqual([...PUBLISHED].sort());
  expect(report.unavailable).toBeUndefined();
  await expect(page.getByTestId("self-test-refusal")).toHaveCount(0);
});

test("a worker pass that substitutes a duplicate for one published vector is refused", async ({ page }) => {
  await observeWorker(page, true);
  await page.goto("/");
  const refusal = page.getByTestId("self-test-refusal");
  await expect(refusal).toBeVisible();
  await expect(refusal).toHaveAttribute("data-failed-realm", "worker");
  await expect(refusal).toHaveAttribute("data-failed-check", "worker-self-test");
  await expect(refusal).toContainText("unknown or repeated check");
  expect(await toolInputs(page)).toBe(0);
});

test("a browser returning bytes for an altered AES-GCM tag fails startup", async ({ page }) => {
  await page.addInitScript(() => {
    const subtle = crypto.subtle;
    const decrypt = subtle.decrypt.bind(subtle);
    subtle.decrypt = async (algorithm, key, data) => {
      try {
        return await decrypt(algorithm, key, data);
      } catch (e) {
        if (typeof algorithm === "object" && algorithm.name === "AES-GCM") return new ArrayBuffer(0);
        throw e;
      }
    };
  });
  await page.goto("/");
  const refusal = page.getByTestId("self-test-refusal");
  await expect(refusal).toBeVisible();
  await expect(refusal).toHaveAttribute("data-failed-realm", "page");
  await expect(refusal).toHaveAttribute("data-failed-check", "aes256gcm-nist-cavp");
  await expect(refusal).toContainText("AES-256-GCM accepted altered tag");
  expect(await toolInputs(page)).toBe(0);
});

test("until the page's run has passed, the tool is on the page but cannot be used", async ({ page }) => {
  // Hold the self-test at its first HKDF vector until the test lets it go.
  await page.addInitScript(() => {
    const w = window as unknown as { __release?: () => void };
    const held = new Promise<void>((resolve) => { w.__release = resolve; });
    const subtle = self.crypto.subtle;
    const importKey = subtle.importKey.bind(subtle) as (...a: unknown[]) => Promise<CryptoKey>;
    (subtle as unknown as { importKey: (...a: unknown[]) => Promise<CryptoKey> }).importKey = async (...args) => {
      if (args[2] === "HKDF") await held;
      return importKey(...args);
    };
  });
  await page.goto("/");
  const gate = page.getByTestId("self-test-gate");
  await expect(gate).toHaveAttribute("data-self-test", "checking");
  await expect(gate).toHaveAttribute("inert", "");
  // Hydration applies this suite's saved Guide Off preference even while
  // HKDF is held. Don't mistake that automatic change for a successful click.
  const guide = page.getByTestId("guide-toggle");
  await expect(guide).toHaveAttribute("aria-checked", "false");
  await expect(gate).toHaveAttribute("inert", "");
  const before = await guide.getAttribute("aria-checked");
  await guide.click({ force: true });
  await expect(guide, "a control inside the gate took focus before the self-test passed").not.toBeFocused();
  expect(await guide.getAttribute("aria-checked"), "a control inside the gate took a click before the self-test passed").toBe(before);

  await page.evaluate(() => (window as unknown as { __release: () => void }).__release());
  await expect(gate).toHaveAttribute("data-self-test", "passed");
  await expect(gate).not.toHaveAttribute("inert");
  await guide.click();
  await expect(guide).toHaveAttribute("aria-checked", "true");
});

test("a corrupted AES-GCM in the page: the app refuses and names the check", async ({ page }) => {
  await page.addInitScript(CORRUPT_AES_GCM);
  await page.goto("/");
  const refusal = page.getByTestId("self-test-refusal");
  await expect(refusal).toBeVisible();
  await expect(refusal).toHaveAttribute("data-failed-check", "aes256gcm-nist-cavp");
  await expect(refusal).toHaveAttribute("data-failed-realm", "page");
  await expect(page.getByTestId("self-test-failed-check")).toHaveText(
    "aes256gcm-nist-cavp (page): AES-256-GCM encrypted to different bytes"
  );
  expect(await toolInputs(page), "the tool's controls were rendered after a failed self-test").toBe(0);
});

test("a corrupted AES-GCM in the worker: the app refuses and names the check", async ({ browser }) => {
  // The service worker would serve crypto-worker.js from its cache, past the route.
  const context = await browser.newContext({ serviceWorkers: "block" });
  const page = await context.newPage();
  try {
    await page.route("**/crypto-worker.js", async (route) => {
      const response = await route.fetch();
      route.fulfill({
        response,
        contentType: "application/javascript",
        body: `${CORRUPT_AES_GCM}\n${await response.text()}`,
      });
    });
    await page.goto("/");
    const refusal = page.getByTestId("self-test-refusal");
    // The page's own run passes and the tool opens; the worker's report lands
    // with its first probe answer and closes it.
    await expect(refusal).toBeVisible({ timeout: 30_000 });
    await expect(refusal).toHaveAttribute("data-failed-check", "aes256gcm-nist-cavp");
    await expect(refusal).toHaveAttribute("data-failed-realm", "worker");
    await expect(page.getByTestId("self-test-failed-check")).toHaveText(
      "aes256gcm-nist-cavp (background worker): AES-256-GCM encrypted to different bytes"
    );
    expect(await toolInputs(page), "the tool's controls stayed after the worker failed its self-test").toBe(0);
  } finally {
    await context.close();
  }
});
