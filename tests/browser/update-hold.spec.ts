import { expect, test, type Page } from "@playwright/test";
import { appReady, STRONG_PASSWORD, useTextMode, visible } from "./helpers";

// Exercise the flag read by the inline controllerchange handler in every
// engine. sw-update.spec.ts also runs a real upgrade with three tabs.
const root = (page: Page) => page.locator("html");
const password = (page: Page) => visible(page.getByPlaceholder("Enter a strong password"));
const wipe = (page: Page) => visible(page.getByRole("button", { name: /Wipe now/i })).click();
const held = (page: Page) => expect(root(page)).toHaveAttribute("data-keymaker-holding", "");
const free = (page: Page) => expect(root(page)).not.toHaveAttribute("data-keymaker-holding");

async function start(page: Page) {
  await page.goto("/");
  await appReady(page);
  await free(page);
}

test("a selected file, text or password alone defers a reload until cleared", async ({ page }) => {
  await start(page);
  await page.locator("#encrypt-file").setInputFiles({
    name: "public.txt", mimeType: "text/plain", buffer: Buffer.from("public sample"),
  });
  await held(page);
  await wipe(page);
  await free(page);

  await useTextMode(page);
  const draft = visible(page.getByPlaceholder("Enter text to encrypt"));
  await draft.fill("public note");
  await held(page);
  await draft.clear();
  await free(page);
  await password(page).fill(STRONG_PASSWORD);
  await held(page);
  await password(page).clear();
  await free(page);
});

test("a partial seed holds the update without extending the idle deadline", async ({ page }) => {
  await page.clock.install();
  await start(page);
  await visible(page.getByRole("button", { name: "Seed phrase", exact: true })).click();
  const first = page.locator("#seed-word-1");
  await first.fill("ca");
  await held(page);
  await page.clock.fastForward("05:05");
  await expect(first).toHaveValue("");
  await free(page);
});

test("a hidden panel clearing its work cannot release another panel's hold", async ({ page }) => {
  await start(page);
  await password(page).fill(STRONG_PASSWORD);
  await held(page);
  await visible(page.getByRole("tab", { name: "Tools" })).click();
  const count = visible(page.getByLabel("Rolls completed"));
  await count.fill("3");
  await count.clear();
  await held(page);
  await visible(page.getByRole("tab", { name: "Encrypt" })).click();
  await expect(password(page)).toHaveValue(STRONG_PASSWORD);
  await wipe(page);
  await free(page);

  await visible(page.getByRole("tab", { name: "Tools" })).click();
  await visible(page.getByRole("button", { name: /Check a roll log/ })).click();
  const log = page.locator("#roll-log");
  await log.fill("1 2 3");
  await held(page);
  await log.clear();
  await free(page);
});

test("Audio keeps a draft in a visible window and still discards it on hide", async ({ page }) => {
  await start(page);
  await visible(page.getByRole("tab", { name: "Audio" })).click();
  const draft = page.locator("#audio-secret-text");
  await draft.fill("public sample");
  await held(page);
  await page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", { value: "hidden", configurable: true });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await expect(draft).toHaveValue("");
  await free(page);
});

test("clipboard expiry, delayed refusal and retry hold the page after the form clears", async ({ page }) => {
  await page.clock.install();
  await start(page);
  // Simulate writes entirely in memory. Store only the operation sequence.
  await page.evaluate(() => {
    let firstClear = true;
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: {
      async writeText(text: string) {
        document.body.dataset.writes = (document.body.dataset.writes ?? "") + (text ? "+" : "-");
        if (!text && firstClear) {
          firstClear = false;
          await new Promise<void>((_, reject) => {
            window.addEventListener("test-deny-clear", () => reject(new DOMException("No focus", "NotAllowedError")), { once: true });
          });
        }
      },
    } });
  });
  await password(page).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: "Copy", exact: true })).click();
  await expect(page.getByTestId("clipboard-announcement")).toBeAttached();
  await password(page).clear();
  await held(page);
  await page.clock.fastForward("01:05");
  await expect(page.locator("body")).toHaveAttribute("data-writes", "+-");
  await expect(page.getByTestId("clipboard-announcement")).toHaveCount(0);
  await held(page);
  await page.evaluate(() => window.dispatchEvent(new Event("test-deny-clear")));
  await expect(page.getByText(/could not be cleared/i)).toBeVisible();
  await held(page);
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await expect(page.locator("body")).toHaveAttribute("data-writes", "+--");
  await free(page);
});

// This exercises the app's request even on engines that suppress the native
// prompt. A real browser cancellation is tested separately below.
const asksToStay = (page: Page) => page.evaluate(() =>
  !window.dispatchEvent(new Event("beforeunload", { cancelable: true }))
);

async function makeBackup(page: Page) {
  await start(page);
  await useTextMode(page);
  await visible(page.getByPlaceholder("Enter text to encrypt")).fill("Disposable note for a reload test.");
  await password(page).fill(STRONG_PASSWORD);
  expect(await asksToStay(page)).toBe(false);
  await visible(page.getByRole("button", { name: "Encrypt Text", exact: true })).click();
  const result = visible(page.locator("#output-text"));
  await expect(result).toHaveValue(/^keym2:/);
  return result;
}

test("checking the build from the keyboard keeps the exact unsaved backup", async ({ page }) => {
  const backup = await makeBackup(page);
  const original = await backup.inputValue();
  await page.keyboard.press("ControlOrMeta+k");
  const filter = page.getByRole("combobox", { name: "Filter commands" });
  await filter.fill("verify this build");
  const opened = page.context().waitForEvent("page");
  await filter.press("Enter");
  const details = await opened;
  await expect(details.getByRole("heading", { name: "Verify this build", level: 1 })).toBeVisible();
  expect(await details.evaluate(() => window.opener === null)).toBe(true);
  await details.close();
  await expect(backup).toHaveValue(original);
  expect(await asksToStay(page)).toBe(true);
  await wipe(page);
  expect(await asksToStay(page)).toBe(false);
});

test("cancelling a browser reload preserves the exact backup", async ({ page }) => {
  const backup = await makeBackup(page);
  const original = await backup.inputValue();
  const prompt = page.waitForEvent("dialog", { timeout: 8000 });
  await page.evaluate(() => { setTimeout(() => window.location.reload(), 0); });
  const dialog = await prompt;
  await dialog.dismiss();
  expect(dialog.type()).toBe("beforeunload");
  await expect(backup).toHaveValue(original);
  expect(await asksToStay(page)).toBe(true);
  await wipe(page);
  await page.reload();
  await appReady(page);
  await free(page);
});
