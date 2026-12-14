import { test, expect } from "@playwright/test";
import type { Page } from "@playwright/test";
import { appReady } from "./helpers";
import { readFileSync } from "node:fs";
import { OFFLINE_RELEASE_URL, OFFLINE_SERVE_URL, OFFLINE_VERIFY_URL } from "../../src/lib/offline-links";

/**
 * "Download for offline use" in the top bar.
 *
 * What it must be: findable at every width without pushing the rest of the
 * bar around, honest about what the download is (a release tarball that is
 * verified and then served, not a one-click app), made of plain links to the
 * right places, and silent on the network. What it must not be: a fetch, a
 * hard-coded version, or a path that only resolves under one base path.
 */

const REPO = "https://github.com/404SecNotFound/Keymaker-v2";
// Spelled out here as well as imported: the component's constants are what the
// page renders, these are what the page is supposed to say.
const RELEASE = `${REPO}/releases/latest`;
const VERIFY = `${REPO}/blob/main/docs/VERIFYING.md#the-same-check-against-a-tagged-release`;
const SERVE = `${REPO}#three-ways-to-run-this-and-what-each-one-costs`;

const control = (page: Page) => page.getByTestId("offline-open");

const overflow = (page: Page) =>
  page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);

// The prerendered page uses Guide On. Measure the settled layout after the
// stored Guide Off preference and the interface font have both taken effect.
async function openForMeasurement(page: Page, width: number) {
  await page.setViewportSize({ width, height: 800 });
  await page.goto("/");
  await appReady(page);
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
}

for (const width of [320, 761, 800, 1440]) {
  test(`the control is on screen and crowds nothing at ${width}px`, async ({ page }) => {
    await openForMeasurement(page, width);

    const button = control(page);
    await expect(button).toBeVisible();
    await expect(button).toHaveAccessibleName("Download for offline use");

    const box = (await button.boundingBox())!;
    expect(box.x, `left edge at ${width}px`).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width, `right edge at ${width}px`).toBeLessThanOrEqual(width);

    // It shares the bar with the guide switch and the command bar hint. No
    // two of them may overlap, and none may leave the bar.
    const boxes = await page.locator(".km-topbar").locator("button").evaluateAll((els) =>
      els.map((el) => {
        const r = el.getBoundingClientRect();
        return { name: el.getAttribute("data-testid") ?? el.textContent ?? "", left: r.left, right: r.right, top: r.top, bottom: r.bottom };
      })
    );
    expect(boxes.length).toBeGreaterThanOrEqual(3);
    for (const [i, a] of boxes.entries()) {
      expect(a.right, `${a.name} leaves the screen`).toBeLessThanOrEqual(width);
      for (const b of boxes.slice(i + 1)) {
        const apart = a.right <= b.left + 0.5 || b.right <= a.left + 0.5 || a.bottom <= b.top + 0.5 || b.bottom <= a.top + 0.5;
        expect(apart, `${a.name} overlaps ${b.name} at ${width}px`).toBe(true);
      }
    }

    expect(await overflow(page), `page scrolls sideways at ${width}px`).toBeLessThanOrEqual(0);
  });
}

for (const width of [761, 800, 840, 880, 900]) {
  test(`the top bar stays on one line at ${width}px`, async ({ page }) => {
    await openForMeasurement(page, width);
    await expect(control(page)).toBeVisible();
    const m = await page.locator(".km-topbar").evaluate((bar) => ({
      bar: bar.getBoundingClientRect().height,
      kids: Array.from(bar.children).map((el) => ({ cls: el.className.toString().slice(0, 40), h: el.getBoundingClientRect().height })),
    }));
    // A wrapped bar is a second line of controls: the bar roughly doubles and
    // the wrapped buttons grow to two lines of text each.
    expect(m.bar, `the bar is ${m.bar}px tall at ${width}px`).toBeLessThanOrEqual(64);
    for (const k of m.kids) expect(k.h, `${k.cls} is ${k.h}px tall at ${width}px`).toBeLessThanOrEqual(40);
  });
}

test("it opens a dialog with three plain links to the right places", async ({ page }) => {
  await page.goto("/");
  await control(page).click();
  const dialog = page.getByTestId("offline-dialog");
  await expect(dialog).toBeVisible();

  const links = [
    ["offline-release", RELEASE],
    ["offline-verify", VERIFY],
    ["offline-serve", SERVE],
  ] as const;
  for (const [id, href] of links) {
    const a = dialog.getByTestId(id);
    await expect(a, id).toBeVisible();
    await expect(a, id).toHaveAttribute("href", href);
    await expect(a, id).toHaveAttribute("target", "_blank");
    const rel = ((await a.getAttribute("rel")) ?? "").split(/\s+/);
    expect(rel, `${id} rel`).toEqual(expect.arrayContaining(["noopener", "noreferrer"]));
    expect(await a.evaluate((el) => el.tagName), `${id} is a plain anchor`).toBe("A");
  }
  // Every external link in the dialog, not only the three named: a fourth one
  // added later gets the same scrutiny.
  const all = await dialog.locator("a").evaluateAll((els) =>
    els.map((el) => ({ href: (el as HTMLAnchorElement).href, rel: el.getAttribute("rel") ?? "", target: el.getAttribute("target") }))
  );
  expect(all).toHaveLength(3);
  for (const l of all) {
    expect(l.href.startsWith("https://github.com/"), l.href).toBe(true);
    expect(l.rel).toMatch(/noopener/);
    expect(l.target).toBe("_blank");
  }
});

test("its copy says what the download is and does not promise more", async ({ page }) => {
  await page.goto("/");
  await control(page).click();
  const text = await page.getByTestId("offline-dialog").innerText();
  expect(text).toMatch(/not a one-click app/i);
  expect(text).toMatch(/tarball/i);
  expect(text).toMatch(/signed\s+SHA256SUMS/);
  expect(text).toMatch(/local web server/i);
  expect(text).toContain("file://");
  // No version number: /releases/latest is what follows the newest release.
  expect(text).not.toMatch(/\bv?\d+\.\d+\.\d+\b/);
});

test("the dialog fits a 320px screen and closes back to the control", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 568 });
  await page.goto("/");
  await control(page).click();
  const dialog = page.getByTestId("offline-dialog");
  await expect(dialog).toBeVisible();
  // The dialog scales in; measure it once it has stopped moving.
  let last = "";
  await expect.poll(async () => {
    const now = JSON.stringify(await dialog.boundingBox());
    const settled = now === last;
    last = now;
    return settled;
  }).toBe(true);
  const box = (await dialog.boundingBox())!;
  expect(box.x).toBeGreaterThanOrEqual(0);
  expect(box.x + box.width).toBeLessThanOrEqual(320);
  expect(await overflow(page), "page scrolls sideways with the dialog open").toBeLessThanOrEqual(0);
  for (const id of ["offline-release", "offline-verify", "offline-serve"]) {
    const r = (await dialog.getByTestId(id).boundingBox())!;
    expect(r.x + r.width, id).toBeLessThanOrEqual(320);
  }
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(control(page)).toBeFocused();
});

test("opening it attempts no network access of any kind", async ({ page }) => {
  // Attempts, not completed requests. Under `connect-src 'none'` the browser
  // refuses a fetch() before a request exists, so page.on("request") would see
  // nothing and a fetch added to the open handler would pass. These wrap the
  // calls themselves, and a CSP violation is recorded too.
  await page.addInitScript(() => {
    const attempts: string[] = [];
    (window as unknown as { __attempts: string[] }).__attempts = attempts;
    const note = (kind: string, detail: unknown) => attempts.push(`${kind} ${String(detail)}`);
    const realFetch = window.fetch;
    window.fetch = function (this: unknown, ...args: Parameters<typeof fetch>) {
      note("fetch", args[0] instanceof Request ? args[0].url : args[0]);
      return realFetch.apply(window, args);
    };
    const realOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (this: XMLHttpRequest, ...args: unknown[]) {
      note("xhr", args[1]);
      return (realOpen as (...a: unknown[]) => void).apply(this, args);
    } as typeof XMLHttpRequest.prototype.open;
    const realBeacon = navigator.sendBeacon?.bind(navigator);
    navigator.sendBeacon = (url: string | URL, data?: BodyInit | null) => {
      note("beacon", url);
      return realBeacon ? realBeacon(url, data) : false;
    };
    const RealWebSocket = window.WebSocket;
    window.WebSocket = function (this: unknown, url: string | URL, protocols?: string | string[]) {
      note("websocket", url);
      return new RealWebSocket(url, protocols);
    } as unknown as typeof WebSocket;
    document.addEventListener("securitypolicyviolation", (e) => note("csp", `${e.violatedDirective} ${e.blockedURI}`), true);
  });

  await page.goto("/");
  const attempts = () => page.evaluate(() => (window as unknown as { __attempts: string[] }).__attempts.slice());
  // The page may legitimately do things while it starts. The claim is about
  // opening the dialog, so the record starts from the moment before the click.
  await page.evaluate(() => { (window as unknown as { __attempts: string[] }).__attempts.length = 0; });

  await control(page).click();
  await expect(page.getByTestId("offline-dialog")).toBeVisible();
  await page.waitForTimeout(500);
  expect(await attempts()).toEqual([]);
});

/**
 * The dialog's two documentation anchors have to name headings that exist. A
 * link whose `#fragment` matches nothing still lands on the right page and
 * silently scrolls nowhere, so it never looks broken. GitHub's slug rule:
 * lower-case, keep letters, digits, spaces, underscores and hyphens, spaces
 * become hyphens. Headings inside code fences are not headings.
 */
const slugs = (file: string): Set<string> => {
  const out = new Set<string>();
  let fenced = false;
  for (const line of readFileSync(file, "utf8").split("\n")) {
    if (/^\s*(```|~~~)/.test(line)) { fenced = !fenced; continue; }
    if (fenced) continue;
    const m = /^#{1,6}\s+(.+?)\s*#*\s*$/.exec(line);
    if (!m || m[1] === undefined) continue;
    const text = m[1].replace(/\[([^\]]*)\]\([^)]*\)/g, "$1").replace(/[`*_~]/g, (c) => (c === "_" ? "_" : ""));
    out.add(text.toLowerCase().replace(/[^\p{L}\p{N} _-]/gu, "").replace(/ /g, "-"));
  }
  return out;
};

test("the dialog's documentation anchors name headings that exist", () => {
  // Expected anchors come from the constants the page renders, not from copies
  // of them here, so the link and this check cannot drift apart.
  const verify = new URL(OFFLINE_VERIFY_URL);
  const serve = new URL(OFFLINE_SERVE_URL);
  expect(verify.pathname.endsWith("/docs/VERIFYING.md")).toBe(true);
  expect(serve.pathname.replace(/\/$/, "").endsWith("/Keymaker-v2")).toBe(true);

  const verifyAnchor = verify.hash.slice(1);
  const serveAnchor = serve.hash.slice(1);
  expect(verifyAnchor).not.toBe("");
  expect(serveAnchor).not.toBe("");
  expect([...slugs("docs/VERIFYING.md")], `no heading in docs/VERIFYING.md slugs to #${verifyAnchor}`).toContain(verifyAnchor);
  expect([...slugs("README.md")], `no heading in README.md slugs to #${serveAnchor}`).toContain(serveAnchor);

  // The three URLs are the ones the page is meant to carry, and the repository
  // address agrees with the one the rest of the app uses.
  expect(OFFLINE_RELEASE_URL).toBe(RELEASE);
  expect(OFFLINE_VERIFY_URL).toBe(VERIFY);
  expect(OFFLINE_SERVE_URL).toBe(SERVE);
  expect(readFileSync("src/components/encryptor/shared.ts", "utf8")).toContain(`KEYMAKER_REPO = "${REPO}"`);
});
