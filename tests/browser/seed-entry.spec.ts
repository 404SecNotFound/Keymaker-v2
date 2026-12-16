import { test, expect, type Page } from "@playwright/test";
import { pathToFileURL } from "node:url";
import { appReady, visible } from "./helpers";
import { OFFLINE_RELEASE_URL, OFFLINE_SERVE_URL, OFFLINE_VERIFY_URL } from "../../src/lib/offline-links";

const offline = process.env.KEYMAKER_SEEDQR_OFFLINE === "1";
const button = (page: Page, name: string) => visible(page.getByRole("button", { name, exact: true }));
const grid = (page: Page) => page.getByTestId("seed-grid").locator("input");

async function start(page: Page) {
  if (offline) {
    await page.context().route(/^https?:/i, route => route.abort());
    if (page.context().browser()?.browserType().name() !== "webkit") await page.context().setOffline(true);
  }
  await page.goto(offline ? pathToFileURL("offline/dist/keymaker.html").href : "http://127.0.0.1:4321/");
  await appReady(page);
  const toggle = page.getByTestId("guide-toggle");
  if ((await toggle.getAttribute("aria-checked")) === "true") await toggle.click();
}

async function enter(page: Page) {
  await start(page);
  await button(page, "Seed phrase").click();
  await expect(button(page, "Import SeedQR")).toBeEnabled();
}

test("the seed warning opens local instructions without fetching or revealing a word", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 568 });
  await enter(page);
  await grid(page).first().fill("zoo");
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
  const requests: string[] = [];
  page.on("request", request => { if (/^https?:/i.test(request.url())) requests.push(request.url()); });
  const helper = button(page, offline ? "How to check this file" : "How to prepare offline");
  await helper.click();
  const dialog = page.getByRole("dialog", { name: offline ? "Check the offline file" : "Prepare for offline use" });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("cannot check whether");
  await expect(dialog).not.toContainText("zoo");
  expect(await dialog.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
  if (offline) {
    await expect(dialog).toContainText("unsigned prototype");
    await expect(dialog).toContainText("shasum -a 256 keymaker.html");
    await expect(dialog.locator("a")).toHaveCount(0);
  } else {
    await expect(dialog).toContainText("SHA256SUMS");
    await expect(dialog).toContainText("verify its signature");
    await expect(dialog).toContainText("localhost");
    const links = dialog.getByRole("link");
    await expect(links).toHaveCount(3);
    for (const [i, url] of [OFFLINE_RELEASE_URL, OFFLINE_VERIFY_URL, OFFLINE_SERVE_URL].entries()) {
      await expect(links.nth(i)).toHaveAttribute("href", url);
      await expect(links.nth(i)).toHaveAttribute("rel", "noopener noreferrer");
      await expect(links.nth(i)).toHaveAttribute("target", "_blank");
    }
  }
  await page.keyboard.press("Escape");
  await expect(helper).toBeFocused();
  await expect(grid(page).first()).toHaveValue("zoo");
  await expect(grid(page).first()).toHaveClass(/blur-xs/);
  expect(requests).toEqual([]);
});
