import { test, expect, type Page } from "@playwright/test";
import { spawn, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { appPath, BASE_PATH, encryptText, selectCrypto, useTextMode, STRONG_PASSWORD } from "./helpers";
import { SEALED_CLAIM } from "../../src/lib/seal-verdict";

/**
 * The sealed status — trust you can test, not read (10× plan, Bet 5).
 *
 * Three claims the inspector's footer now opens into, each a structural fact
 * the page establishes on the spot, and each checked here against an
 * authority outside the component:
 *
 *  - the policy line it quotes is compared to the CSP meta tag of the served
 *    page, character for character — read, not typed;
 *  - the offline notice is driven by the browser's own network state, and the
 *    claim beside it ("still works") is exercised, not trusted: a seal runs
 *    with the network off;
 *  - the in-place check's manifest digest is compared to sha256 of the
 *    SHA256SUMS the build wrote to out/, and its file count to what the
 *    build precaches.
 *
 * The negative control is built in, as the plan asked: a verifier that
 * cannot fail verifies nothing, so the last test alters the cached manifest
 * — the exact bytes the page reads — and expects the mismatch, by file name.
 */

const OUT = resolve(__dirname, "../../out");

/** The service worker has installed and the manifest is in its cache. */
async function waitForPrecache(page: Page) {
  await page.waitForFunction(() => navigator.serviceWorker?.controller !== null, null, {
    timeout: 30_000,
  });
  await page.waitForFunction(
    async (base) => {
      for (const key of await caches.keys()) {
        if (!key.startsWith("keymaker-")) continue;
        const cache = await caches.open(key);
        if (await cache.match(`${base}/SHA256SUMS`)) return true;
      }
      return false;
    },
    BASE_PATH,
    { timeout: 30_000 }
  );
}

const toggle = (page: Page) => page.getByTestId("sealed-toggle");
const panel = (page: Page) => page.getByTestId("sealed-panel");
const result = (page: Page) => page.getByTestId("verify-result");

test("the status opens and quotes the served page's own connect-src, read rather than typed", async ({ page }) => {
  await page.goto("/");

  // The same precondition platform.spec.ts holds, restated so a page that
  // lost its policy fails here on the cause rather than on a missing quote.
  const csp = await page.evaluate(
    () =>
      document
        .querySelector('meta[http-equiv="Content-Security-Policy"]')
        ?.getAttribute("content") ?? ""
  );
  // The verdict rests on all three egress directives, not connect-src alone:
  // a build that kept connect-src 'none' but dropped form-action 'none' could
  // still POST a form out. The unit control that keys each one is in
  // scripts/seal-verdict-test.mjs; here the served page must carry the set.
  expect(csp).toContain("default-src 'none'");
  expect(csp).toContain("connect-src 'none'");
  expect(csp).toContain("form-action 'none'");

  await expect(toggle(page)).toContainText("sealed");
  await expect(toggle(page)).toHaveAttribute("aria-expanded", "false");
  await expect(panel(page)).toHaveCount(0);

  await toggle(page).click();
  await expect(toggle(page)).toHaveAttribute("aria-expanded", "true");
  await expect(panel(page)).toBeVisible();
  // The claim is the narrow one the policy earns, and it says what it does not
  // cover. It used to read "Forbidden to talk to any server ... for every
  // request to anywhere", which no page policy can make true.
  await expect(panel(page).getByTestId("sealed-claim-title")).toHaveText(SEALED_CLAIM.title);
  await expect(panel(page).getByTestId("sealed-claim")).toHaveText(SEALED_CLAIM.text);
  await expect(panel(page)).toContainText("WebRTC");
  await expect(panel(page)).toContainText("another address");
  await expect(panel(page)).not.toContainText(/any server|every request/i);

  // Character for character against the meta tag: the directives shown are the
  // ones the browser is enforcing, read rather than typed, and it is the whole
  // set the verdict depends on — default-src, connect-src and form-action.
  const pick = (name: string) =>
    csp.split(";").map((d) => d.trim()).find((d) => d === name || d.startsWith(`${name} `));
  const shown = panel(page).getByTestId("sealed-directives");
  for (const name of ["default-src", "connect-src", "form-action"]) {
    const directive = pick(name);
    expect(directive, `served CSP is missing ${name}`).toBe(`${name} 'none'`);
    await expect(shown.getByTestId("sealed-directive").filter({ hasText: directive! })).toHaveCount(1);
  }

  await toggle(page).click();
  await expect(panel(page)).toHaveCount(0);
});

test("offline, the footer says so — and a seal still works, because nothing here needs a server", async ({
  browser,
  browserName,
}) => {
  test.skip(browserName === "webkit", "service worker offline mode is not testable in WebKit here");
  const context = await browser.newContext();
  const page = await context.newPage();
  try {
    await page.goto("/");
    await expect(page.getByTestId("offline-notice")).toHaveCount(0);
    await useTextMode(page);
    await selectCrypto(page, "pbkdf2", "aes");
    // The lazy crypto chunks have to be in the cache before the network goes.
    await waitForPrecache(page);

    await context.setOffline(true);
    await expect(page.getByTestId("offline-notice")).toBeVisible();
    await expect(page.getByTestId("offline-notice")).toContainText("still works");
    await toggle(page).click();
    await expect(panel(page).getByTestId("offline-row")).toContainText("You are offline");

    // The claim, exercised: encrypt with the network off.
    const armored = await encryptText(page, "sealed while offline", STRONG_PASSWORD);
    expect(armored.startsWith("keym2:")).toBe(true);

    await context.setOffline(false);
    await expect(page.getByTestId("offline-notice")).toHaveCount(0);
    await expect(panel(page).getByTestId("offline-row")).toContainText("Try it");
  } finally {
    await context.setOffline(false);
    await context.close();
  }
});

test("the in-place check hashes the cached build against the manifest it shipped with", async ({
  browser,
  browserName,
}) => {
  test.skip(browserName === "webkit", "service worker offline mode is not testable in WebKit here");
  const context = await browser.newContext();
  const page = await context.newPage();
  try {
    await page.goto("/");
    await waitForPrecache(page);
    await toggle(page).click();
    await panel(page).getByRole("button", { name: /^Check now$/ }).click();

    await expect(result(page)).toHaveAttribute("data-outcome", "ok", { timeout: 60_000 });
    await expect(result(page)).toHaveAttribute("role", "status");
    await expect(result(page)).toContainText(/\d+ of \d+ cached files match the manifest/);

    // The authority is the artifact on disk: the digest the page prints must
    // be sha256 of the SHA256SUMS the build wrote, and the number of files it
    // found in the cache must cover at least every chunk the build precaches
    // plus the app shell.
    const manifest = readFileSync(resolve(OUT, "SHA256SUMS"));
    const digest = createHash("sha256").update(manifest).digest("hex");
    await expect(result(page)).toContainText(digest);
    const text = (await result(page).textContent()) ?? "";
    const checked = Number(/(\d+) of \d+ cached files/.exec(text)?.[1]);
    const chunks = manifest
      .toString("utf8")
      .split("\n")
      .filter((l) => /  _next\/static\/.*\.(js|css)$/.test(l)).length;
    expect(chunks, "the manifest lists no chunks — is out/ a build?").toBeGreaterThan(0);
    expect(checked, "fewer files checked than the build precaches").toBeGreaterThanOrEqual(chunks + 1);

    // "N of N" is a count of what was cached, not of the build. Files the
    // manifest lists but the cache does not hold are skipped, so the result
    // has to say how many, measured against the manifest on disk; a result
    // that said only "N of N match" read as the whole build checked.
    const listed = manifest
      .toString("utf8")
      .split("\n")
      .filter((l) => /^[a-f0-9]{64}  .+$/.test(l.trim())).length;
    if (listed > checked) {
      await expect(result(page), "the result hid the files it did not check").toContainText(
        `The other ${listed - checked} of its ${listed} files are not cached, so they were not checked.`
      );
    } else {
      await expect(result(page)).not.toContainText("are not cached");
    }
    // Consistency with a manifest that came from the same place is not origin.
    await expect(result(page)).toContainText("consistent, not who made it");
  } finally {
    await context.close();
  }
});

test("negative control: an altered manifest in the cache is reported as a mismatch, by file", async ({
  browser,
  browserName,
}) => {
  test.skip(browserName === "webkit", "service worker offline mode is not testable in WebKit here");
  const context = await browser.newContext();
  const page = await context.newPage();
  try {
    await page.goto("/");
    await waitForPrecache(page);

    // Rewrite one chunk's digest in the cached manifest — the exact bytes the
    // page reads — and remember which file it was.
    const victim = await page.evaluate(async (base) => {
      for (const key of await caches.keys()) {
        if (!key.startsWith("keymaker-")) continue;
        const cache = await caches.open(key);
        const held = await cache.match(`${base}/SHA256SUMS`);
        if (!held) continue;
        const text = await held.text();
        const line = text.split("\n").find((l) => /  _next\/static\/chunks\/.*\.js$/.test(l));
        if (!line) return null;
        const path = line.slice(66);
        const altered = text.replace(line, `${"0".repeat(64)}  ${path}`);
        await cache.put(
          `${base}/SHA256SUMS`,
          new Response(altered, { headers: { "content-type": "text/plain" } })
        );
        return path;
      }
      return null;
    }, BASE_PATH);
    expect(victim, "no cached chunk line to alter").not.toBeNull();

    await toggle(page).click();
    await panel(page).getByRole("button", { name: /^Check now$/ }).click();
    await expect(result(page)).toHaveAttribute("data-outcome", "mismatch", { timeout: 60_000 });
    await expect(result(page)).toHaveAttribute("role", "alert");
    await expect(result(page)).toContainText(victim!);
    await expect(result(page)).toContainText("Do not trust this copy");
  } finally {
    await context.close();
  }
});

/**
 * A pending update must not trip the check.
 *
 * The service worker does not call skipWaiting(), so after a deploy the new
 * worker installs and waits while the old one keeps serving. Navigations are
 * network-first, and the worker used to write the fetched page back into its
 * own cache, so the next reload through the *old* worker stored the *new*
 * build's HTML beside the *old* SHA256SUMS. The check then hashed a page the
 * manifest never described, and every routine release produced the red "Do
 * not trust this copy" alert until the user accepted the update: a false
 * alarm from the one control that is supposed to be worth believing.
 *
 * Simulating that deploy means changing the bytes the origin serves, for both
 * sw.js and the page, after the browser has precached them. As in
 * sw-update.spec.ts, request interception does not reach the worker's script
 * fetch, so this runs its own static server over a private copy of out/ on a
 * port of its own, not 4322, which sw-update.spec.ts owns, so the two never
 * share an origin, a registration or a cache.
 */
// Allow a local override when another checkout has a preview on this port.
const OWN_PORT = Number(process.env.KEYMAKER_SEALED_TEST_PORT || 4323);
const OWN_ORIGIN = `http://127.0.0.1:${OWN_PORT}`;
const CACHE_VERSION_RE = /const CACHE_VERSION = '([^']*)';/;

async function startOwnOrigin(): Promise<{ dir: string; server: ChildProcess }> {
  const dir = mkdtempSync(join(tmpdir(), "keymaker-sealed-"));
  cpSync(OUT, dir, { recursive: true });
  const server = spawn(
    "node",
    [resolve(process.cwd(), "scripts/static-server.mjs"), dir, String(OWN_PORT), BASE_PATH],
    { stdio: "ignore" }
  );
  const deadline = Date.now() + 30_000;
  for (;;) {
    try {
      const res = await fetch(`${OWN_ORIGIN}${appPath("/sw.js")}`);
      if (res.ok) break;
    } catch {
      // not listening yet
    }
    if (Date.now() > deadline) throw new Error(`static server did not come up on ${OWN_PORT}`);
    await new Promise((r) => setTimeout(r, 200));
  }
  return { dir, server };
}

/**
 * A release lands: the worker's cache name changes, and so do the bytes of
 * the page itself. Both matter, a new worker with an identical index.html
 * would put the same bytes back and hide the defect.
 */
function deployNextVersion(dir: string) {
  const swPath = join(dir, "sw.js");
  const sw = readFileSync(swPath, "utf8");
  const match = sw.match(CACHE_VERSION_RE);
  if (!match) throw new Error("no CACHE_VERSION in sw.js — has the worker changed shape?");
  const nextSw = sw.replace(match[0], "const CACHE_VERSION = 'keymaker-sealed-next-version';");
  expect(nextSw, "the simulated update must differ from the deployed worker").not.toBe(sw);
  writeFileSync(swPath, nextSw);

  const pagePath = join(dir, "index.html");
  const page = readFileSync(pagePath, "utf8");
  writeFileSync(pagePath, `${page}<!-- next release -->`);
}

const swState = (page: Page) =>
  page
    .evaluate(async () => {
      const reg = await navigator.serviceWorker.getRegistration();
      return {
        waiting: reg?.waiting?.state ?? null,
        active: reg?.active?.state ?? null,
        controlled: navigator.serviceWorker.controller !== null,
      };
    })
    .catch(() => null);

test("a waiting update does not make the running build fail its own check", async ({
  browser,
  browserName,
}) => {
  test.skip(browserName === "webkit", "service workers are not testable in WebKit here");
  const { dir, server } = await startOwnOrigin();
  const context = await browser.newContext();
  const page = await context.newPage();
  try {
    await page.goto(`${OWN_ORIGIN}${appPath("/")}`);
    await waitForPrecache(page);
    await expect.poll(() => swState(page)).toMatchObject({ controlled: true, active: "activated" });

    // A release lands while the tab is open; the browser picks it up and the
    // new worker installs, then waits, by design.
    deployNextVersion(dir);
    await page.evaluate(async () => {
      const reg = await navigator.serviceWorker.getRegistration();
      await reg?.update();
    });
    await expect
      .poll(() => swState(page), { message: "the replacement installs and waits" })
      .toMatchObject({ waiting: "installed", active: "activated", controlled: true });

    // A second tab is a navigation through the still-active old worker. It is
    // served the new build's HTML from the network, and that page is exactly
    // what must not end up in the old worker's cache.
    //
    // A second tab rather than a reload, because the two are not the same
    // navigation on every engine. Firefox treats a reloading tab as no longer
    // a client of the registration, promotes the waiting worker, and lands the
    // reload on the new one, so the scenario never happens and the poll below
    // sees `waiting: null`. With the first tab still open the registration
    // keeps a live client and the new worker keeps waiting, everywhere.
    const second = await context.newPage();
    await second.goto(`${OWN_ORIGIN}${appPath("/")}`);
    await expect
      .poll(() => swState(second), { message: "the second tab is served by the old worker" })
      .toMatchObject({ controlled: true, waiting: "installed" });

    // This origin is new and starts in the guide. Its integrity controls
    // live inside the circuit's collapsed container inspector.
    await second.locator(".kc-inspector > summary").click();
    await toggle(second).click();
    await panel(second).getByRole("button", { name: /^Check now$/ }).click();
    await expect(result(second)).toHaveAttribute("data-outcome", "ok", { timeout: 60_000 });
    await expect(result(second)).not.toContainText("index.html");
  } finally {
    await context.close();
    server.kill();
    rmSync(dir, { recursive: true, force: true });
  }
});

/**
 * The check must verify the build controlling this tab, not any keymaker-*
 * cache on the origin.
 *
 * The old implementation took the first keymaker-* cache that held a manifest
 * and hashed it against its own manifest — a result that is "consistent" for
 * any self-consistent cache, whichever generation it belongs to. On GitHub
 * Pages the origin is shared and a deploy leaves the installed-but-waiting
 * version's cache beside the running one, so "the first cache with a manifest"
 * is not the same question as "the build this page runs". A stale or planted
 * consistent cache could answer the check green while the running build was
 * tampered with — a false clean bill from the one control meant to be believed.
 *
 * This plants a fully self-consistent decoy cache *before* the worker installs
 * its own — so the decoy is older in creation order and is what the first-match
 * scan would pick — then tampers the real controlling cache. The fix asks the
 * controller which cache is its own and verifies that one, so it reports the
 * mismatch in the running build. Reverted to the first-match scan, it verifies
 * the pristine decoy and reports "ok": the control bites.
 */
const DECOY = "keymaker-decoy-not-controlling";

test("the check verifies the controlling build, not any cached one (R06)", async ({
  browser,
  browserName,
}) => {
  test.skip(browserName === "webkit", "service workers are not testable in WebKit here");
  const context = await browser.newContext();
  const page = await context.newPage();
  try {
    await page.goto("/");
    await waitForPrecache(page);

    // Build the adversarial state: a self-consistent decoy cache that is *older*
    // than the running build's cache, so a first-match scan would pick it. The
    // real cache is created after the worker's, so to make the decoy older we
    // re-create the real cache under its own name once the decoy exists — the
    // controller keeps answering with that same name, so the fix still finds it.
    const setup = await page.evaluate(
      async ([base, decoy]) => {
        const real = (await caches.keys()).filter((k) => k.startsWith("keymaker-")).find((k) => k !== decoy);
        if (!real) return { error: "no real cache" } as const;

        // 1. The decoy: one file and a manifest naming it with its true digest.
        const bytes = new TextEncoder().encode("decoy");
        const hex = Array.from(
          new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
          (b) => b.toString(16).padStart(2, "0")
        ).join("");
        const dc = await caches.open(decoy);
        await dc.put(`${base}/decoy-only.txt`, new Response("decoy", { headers: { "content-type": "text/plain" } }));
        await dc.put(`${base}/SHA256SUMS`, new Response(`${hex}  decoy-only.txt\n`, { headers: { "content-type": "text/plain" } }));

        // 2. Re-create the real cache under the same name, so it is newer than
        //    the decoy in creation order. Bodies only, content-type only, to
        //    avoid re-decoding an encoded response on put.
        const rc = await caches.open(real);
        const snapshot: Array<{ url: string; body: ArrayBuffer; type: string | null }> = [];
        for (const req of await rc.keys()) {
          const res = await rc.match(req);
          if (!res) continue;
          snapshot.push({ url: req.url, body: await res.arrayBuffer(), type: res.headers.get("content-type") });
        }
        await caches.delete(real);
        const rc2 = await caches.open(real);
        for (const s of snapshot) {
          await rc2.put(s.url, new Response(s.body, s.type ? { headers: { "content-type": s.type } } : undefined));
        }

        const keys = (await caches.keys()).filter((k) => k.startsWith("keymaker-"));
        return { real, keys, decoyFirst: keys[0] === decoy } as const;
      },
      [BASE_PATH, DECOY] as const
    );
    expect("error" in setup ? setup.error : null, "the real controlling cache is missing").toBeNull();
    if ("error" in setup) return;

    // Precondition: the decoy really is the first keymaker-* cache, so the old
    // first-match scan would have chosen it. If not, the bite is not exercised.
    expect(setup.decoyFirst, "the decoy must be the oldest keymaker-* cache").toBe(true);

    // Tamper the real controlling cache's manifest — not the decoy's — so the
    // running build would fail its check while the pristine decoy still passes.
    const victim = await page.evaluate(
      async ([base, realName]) => {
        const cache = await caches.open(realName);
        const held = await cache.match(`${base}/SHA256SUMS`);
        if (!held) return null;
        const text = await held.text();
        const line = text.split("\n").find((l) => /  _next\/static\/chunks\/.*\.js$/.test(l));
        if (!line) return null;
        const path = line.slice(66);
        const altered = text.replace(line, `${"0".repeat(64)}  ${path}`);
        await cache.put(
          `${base}/SHA256SUMS`,
          new Response(altered, { headers: { "content-type": "text/plain" } })
        );
        return path;
      },
      [BASE_PATH, setup.real] as const
    );
    expect(victim, "no cached chunk line to alter in the real cache").not.toBeNull();

    await toggle(page).click();
    await panel(page).getByRole("button", { name: /^Check now$/ }).click();

    // The running build is tampered, so the honest answer is a mismatch naming
    // the file. The old first-match scan would have verified the pristine decoy
    // and said "ok" instead.
    await expect(result(page)).toHaveAttribute("data-outcome", "mismatch", { timeout: 60_000 });
    await expect(result(page)).toContainText(victim!);
    await expect(result(page)).toContainText("Do not trust this copy");
  } finally {
    await context.close();
  }
});
