import { test, expect, type Page } from "@playwright/test";
import { button, grid, offline, start, verifySeedBackup } from "./seed-flow";
import { STRONG_PASSWORD, visible } from "./helpers";
import { phraseFromEntropy } from "./seed-synthetic";
import { OFFLINE_RELEASE_URL, OFFLINE_SERVE_URL, OFFLINE_VERIFY_URL } from "../../src/lib/offline-links";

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

const picker = (page: Page) => page.getByRole("dialog", { name: "Word picker" });
const key = (page: Page, name: string) => picker(page).getByRole("button", { name, exact: true });
const open = (page: Page) => button(page, "Pick words").click();
const prefix = async (page: Page, word: string) => {
  for (const letter of word.slice(0, 4)) await key(page, letter.toUpperCase()).click();
};
const pick = async (page: Page, word: string) => {
  await prefix(page, word);
  await key(page, word).click();
};

test("the keyboard-accessible picker supports three-letter words and never guesses", async ({ page }) => {
  await enter(page);
  const trigger = button(page, "Pick words");
  await expect(trigger).toHaveAccessibleDescription(/Warning.*air-gapped computer/);
  await trigger.press("Enter");
  await expect(key(page, "A")).toBeFocused();
  await expect(key(page, "X")).toBeDisabled();
  await page.keyboard.press("Space");
  await key(page, "C").press("Enter");
  await key(page, "T").press("Space");
  await expect(key(page, "act")).toBeVisible();
  await expect(key(page, "I")).toBeEnabled();
  await expect(grid(page).first()).toHaveValue("");
  await key(page, "I").press("Enter");
  await expect(key(page, "action")).toBeFocused();
  await expect(grid(page).first()).toHaveValue("");
  await key(page, "Delete last letter").press("Enter");
  await key(page, "act").press("Enter");
  await expect(grid(page).first()).toHaveValue("act");
  await expect(key(page, "A")).toBeFocused();
  await expect(picker(page)).toContainText("Word 2 of 12");
  await prefix(page, "leg");
  await key(page, "Clear letters").click();
  await expect(key(page, "legal")).toHaveCount(0);
  await prefix(page, "leg");
  await page.keyboard.press("Escape");
  await expect(trigger).toBeFocused();
  await expect(grid(page).nth(1)).toHaveValue("");
  await expect(grid(page).first()).toHaveClass(/blur-xs/);
  await open(page);
  await expect(key(page, "legal")).toHaveCount(0);
  await expect(picker(page)).toContainText("Word 2 of 12");
  await key(page, "Back to grid").click();
});

test("edits skip occupied positions and replacing a word needs an explicit decision", async ({ page }) => {
  await enter(page);
  await grid(page).nth(1).fill("view");
  await button(page, "Show secret text").click();
  await open(page);
  await pick(page, "zoo");
  await expect(picker(page)).toContainText("Word 3 of 12");
  await prefix(page, "leg");
  await key(page, "Previous word").click();
  await expect(key(page, "legal")).toHaveCount(0);
  await expect(picker(page)).toContainText("Already filled");
  await expect(picker(page)).not.toContainText("view");
  await pick(page, "legal");
  await key(page, "Keep current").click();
  await expect(grid(page).nth(1)).toHaveValue("view");
  await pick(page, "legal");
  await key(page, "Replace word").click();
  await expect(grid(page).nth(1)).toHaveValue("legal");
  await expect(picker(page)).toContainText("Word 3 of 12");
  await key(page, "Back to grid").click();
  await expect(grid(page).nth(1)).toHaveClass(/blur-xs/);
  await expect(grid(page).nth(1)).not.toHaveCSS("transition-property", /filter|all/);
  await expect(button(page, "Show secret text")).toBeVisible();
});

test("all grid lengths share the picker and preserve the existing checksum gate", async ({ page }) => {
  await enter(page);
  for (const n of [15, 18, 21, 24, 12]) {
    await page.getByRole("group", { name: "Phrase length" }).getByRole("button", { name: String(n), exact: true }).click();
    await open(page);
    await expect(picker(page)).toContainText(`Word 1 of ${n}`);
    await key(page, "Next word").click();
    await expect(picker(page)).toContainText(`Word 2 of ${n}`);
    await key(page, "Back to grid").click();
  }
  const wrong = phraseFromEntropy(Buffer.alloc(16, 0x7f));
  wrong[11] = "year";
  for (const [i, word] of wrong.entries()) await grid(page).nth(i).fill(word);
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  const confirm = page.getByTestId("seed-checksum-confirm").getByRole("checkbox");
  await confirm.check();
  await expect(button(page, "Encrypt Text")).toBeEnabled();
  await open(page);
  await pick(page, "zoo");
  await key(page, "Replace word").click();
  await expect(picker(page)).toHaveCount(0);
  await expect(confirm).not.toBeChecked();
  await expect(button(page, "Encrypt Text")).toBeDisabled();
});

test("hiding discards a pending edit, and pagehide and explicit wipe empty the grid", async ({ page }) => {
  await enter(page);
  await grid(page).first().fill("view");
  await open(page);
  await key(page, "Previous word").click();
  await pick(page, "legal");
  await expect(key(page, "Replace word")).toBeVisible();
  await page.evaluate(() => {
    Object.defineProperty(document, "hidden", { configurable: true, value: true });
    document.dispatchEvent(new Event("visibilitychange"));
    Reflect.deleteProperty(document, "hidden");
  });
  await expect(picker(page)).toHaveCount(0);
  await expect(grid(page).first()).toHaveValue("view");
  await open(page);
  await expect(key(page, "Replace word")).toHaveCount(0);
  await prefix(page, "leg");
  await page.evaluate(() => window.dispatchEvent(new Event("pagehide")));
  await expect(picker(page)).toHaveCount(0);
  await expect(grid(page).first()).toHaveValue("");
  await open(page);
  await pick(page, "legal");
  await prefix(page, "leg");
  await page.keyboard.press("ControlOrMeta+k");
  await page.getByRole("combobox", { name: "Filter commands" }).fill("wipe");
  await page.getByRole("option", { name: /Wipe now/ }).click();
  await expect(picker(page)).toHaveCount(0);
  await expect(grid(page).first()).toHaveValue("");
  await open(page);
  await expect(key(page, "legal")).toHaveCount(0);
});

test("guided entry uses the same picker without network, clipboard or browser storage writes", async ({ page }) => {
  await start(page, true);
  await button(page, "Seed phrase").click();
  await expect(button(page, "Pick words")).toBeEnabled();
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
  const requests: string[] = [];
  page.on("request", request => { if (/^https?:/i.test(request.url())) requests.push(request.url()); });
  const before = page.url();
  await page.evaluate(() => {
    const record = () => { document.body.dataset.sideEffect = "yes"; };
    Storage.prototype.setItem = record;
    Object.defineProperty(navigator, "clipboard", {
      configurable: true, value: { readText: record, writeText: record, read: record, write: record },
    });
  });
  await open(page);
  await pick(page, "access");
  await key(page, "Back to grid").click();
  await expect(grid(page).first()).toHaveValue("access");
  await expect(page.locator("body")).not.toHaveAttribute("data-side-effect", "yes");
  expect(requests).toEqual([]);
  expect(page.url()).toBe(before);
});

test("the idle timer covers an unfinished prefix as well as committed words", async ({ page }) => {
  await page.clock.install();
  await enter(page);
  await open(page);
  await prefix(page, "leg");
  await page.clock.fastForward("05:05");
  await expect(picker(page)).toHaveCount(0);
  await open(page);
  await expect(key(page, "legal")).toHaveCount(0);
  await pick(page, "zoo");
  await page.clock.fastForward("05:05");
  await expect(picker(page)).toHaveCount(0);
  await expect(grid(page).first()).toHaveValue("");
});

test.describe("narrow touch entry", () => {
  test.use({ hasTouch: true, viewport: { width: 320, height: 568 } });

  test("tap a complete phrase, verify the exact saved backup, then restore from a new session", async ({ page, browser }, info) => {
    test.setTimeout(90_000);
    await page.emulateMedia({ reducedMotion: "reduce" });
    await enter(page);
    const words = phraseFromEntropy(Buffer.alloc(16, 0x7f));
    await page.evaluate(() => {
      document.addEventListener("focusin", e => {
        if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement)
          document.body.dataset.focusedInput = "yes";
      });
    });
    await button(page, "Pick words").tap();
    await expect(picker(page)).toBeVisible();
    await expect(picker(page).locator("input,textarea,[contenteditable]")).toHaveCount(0);
    await page.evaluate(() => document.fonts.ready.then(() => undefined));
    await expect.poll(() => picker(page).evaluate(el =>
      el.scrollHeight <= el.clientHeight && el.scrollWidth <= el.clientWidth &&
      Array.from(el.querySelectorAll('[role="group"][aria-label="Letters"] button')).every(b =>
        b.clientWidth >= 42 && b.clientHeight >= 42))).toBe(true);
    for (const [i, word] of words.entries()) {
      await expect(picker(page)).toContainText(`Word ${i + 1} of 12`);
      for (const letter of word.slice(0, 4)) await key(page, letter.toUpperCase()).tap();
      await key(page, word).tap();
    }
    await expect(picker(page)).toHaveCount(0);
    await expect(button(page, "Pick words")).toBeFocused();
    await expect(page.locator("body")).not.toHaveAttribute("data-focused-input", "yes");
    await expect(page.getByTestId("seed-grid-status")).toContainText("Checksum matches");
    await expect(page.getByTestId("seed-grid").locator("input.blur-xs")).toHaveCount(12);
    await verifySeedBackup(page, browser, info, "picker", Buffer.from(words.join(" ")));
  });
});
