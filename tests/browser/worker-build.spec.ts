import { test, expect } from "@playwright/test";
import { encryptText, decryptText, useTextMode, STRONG_PASSWORD } from "./helpers";

/**
 * A crypto worker from another build is not used.
 *
 * The service worker serves crypto-worker.js from its cache while it fetches
 * the HTML from the network, so a new page can start beside an old worker. One
 * from before 2026-09-23 ignored request fields it did not know and dropped
 * "the password and the strips together" and "hide size" while the page
 * reported them applied (WORKER-STREAMING-01 in the 2026-12-11 review).
 *
 * The stand-in here is such a worker: its probe answer carries no build id,
 * and it answers every request with bytes of its own. If the page used it, the
 * encrypt would hand back those bytes and the decrypt would not return the
 * secret. The page has to fall back to its own code and get both right.
 */
test("a worker whose probe carries no build id is not used", async ({ browser }) => {
  const context = await browser.newContext({ serviceWorkers: "block" });
  const page = await context.newPage();
  try {
    await page.route("**/crypto-worker.js", (route) =>
      route.fulfill({
        contentType: "application/javascript",
        body:
          "self.onmessage = (e) => { const r = e.data;" +
          ' if (r.op === "ping") { self.postMessage({ id: r.id, ok: true, op: "ping" }); return; }' +
          ' self.postMessage({ id: r.id, ok: true, op: r.op === "open-stream" ? "opened" : r.op,' +
          ' data: new TextEncoder().encode("STALE WORKER OUTPUT").buffer }); };',
      })
    );
    await page.goto("/");
    await useTextMode(page);

    const secret = "stale worker check legal winner thank year wave";
    const armored = await encryptText(page, secret, STRONG_PASSWORD);
    expect(armored, "the page took the stale worker's bytes as a backup").not.toContain("STALE");
    expect(await decryptText(page, armored, STRONG_PASSWORD)).toBe(secret);
  } finally {
    await context.close();
  }
});
