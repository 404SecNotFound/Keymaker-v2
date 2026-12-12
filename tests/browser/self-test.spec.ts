import { test, expect, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { join } from "node:path";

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

const PACK = JSON.parse(readFileSync(join(process.cwd(), "docs", "vectors", "primitives.json"), "utf8")) as {
  vectors: Array<{ id: string; primitive: string; erratum?: unknown; typescript?: unknown }>;
};
const PUBLISHED = PACK.vectors.filter((v) => v.erratum === undefined && v.typescript !== false).map((v) => v.id);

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

test("the page runs exactly the published primitive vectors, then opens the tool", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByTestId("guide-toggle")).toBeVisible();
  const ran = await page.evaluate(() => document.documentElement.dataset.selfTestRan ?? "");
  expect(ran.split(" ").sort(), "the page ran a different set of vectors from docs/vectors/primitives.json").toEqual(
    [...PUBLISHED].sort()
  );
  await expect(page.getByTestId("self-test-refusal")).toHaveCount(0);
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
