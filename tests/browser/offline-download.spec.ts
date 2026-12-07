import { test, expect } from "@playwright/test";
import type { Page } from "@playwright/test";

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
const RELEASE = `${REPO}/releases/latest`;
const VERIFY = `${REPO}/blob/main/docs/VERIFYING.md#the-same-check-against-a-tagged-release`;
const SERVE = `${REPO}#three-ways-to-run-this-and-what-each-one-costs`;

const control = (page: Page) => page.getByTestId("offline-open");

const overflow = (page: Page) =>
  page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);

for (const width of [320, 761, 800, 1440]) {
  test(`the control is on screen and crowds nothing at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await page.goto("/");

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
  expect(text).toMatch(/signature/i);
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

test("opening it makes no request off this origin", async ({ page }) => {
  const foreign: string[] = [];
  page.on("request", (req) => {
    const url = new URL(req.url());
    if (url.protocol.startsWith("http") && url.hostname !== "127.0.0.1") foreign.push(req.url());
  });
  await page.goto("/");
  await control(page).click();
  await expect(page.getByTestId("offline-dialog")).toBeVisible();
  // The links are not followed and nothing is prefetched.
  await page.waitForTimeout(500);
  expect(foreign).toEqual([]);
});
