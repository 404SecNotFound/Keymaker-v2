import { test, expect, type Page } from "@playwright/test";
import { STRONG_PASSWORD } from "./helpers";

test.use({ storageState: { cookies: [], origins: [] } });

const next = (page: Page) => page.getByRole("button", { name: "Next", exact: true });
const scene = (page: Page) => page.getByTestId("file-journey-scene");
const fixture = "Public file used to exercise the saved-copy reader.";

async function createBackup(page: Page, destination: string) {
  await page.goto("/");
  await expect(scene(page)).toHaveAttribute("data-scene", "tray");
  const transfer = await page.evaluateHandle(contents => {
    const data = new DataTransfer();
    data.items.add(new File([contents], "journey.txt", { type: "text/plain" }));
    return data;
  }, fixture);
  await page.getByRole("button", { name: "Choose a file for backup" }).dispatchEvent("drop", { dataTransfer: transfer });
  await transfer.dispose();
  await expect(scene(page)).toHaveAttribute("data-scene", "selected");
  await next(page).click();
  await page.getByPlaceholder("Enter a strong password").fill(STRONG_PASSWORD);
  await next(page).click();
  await expect(scene(page)).toHaveAttribute("data-scene", "layers");
  const pending = page.waitForEvent("download");
  await page.getByRole("button", { name: "Encrypt File", exact: true }).click();
  const download = await pending;
  await download.saveAs(destination);
  await expect(scene(page)).toHaveAttribute("data-scene", "saved");
  await page.getByRole("button", { name: "Test saved copy" }).click();
  await expect(scene(page)).toHaveAttribute("data-scene", "reader");
}

async function loadAndVerify(page: Page, path: string, password: string) {
  await page.locator("#decrypt-file").setInputFiles(path);
  await next(page).click();
  await page.getByPlaceholder("Enter decryption password").fill(password);
  await next(page).click();
  await page.getByRole("button", { name: "Verify File", exact: true }).click();
}

test("the file actually downloaded must reopen to earn a saved-copy receipt", async ({ page }, info) => {
  const saved = info.outputPath("journey.txt.keym");
  await createBackup(page, saved);
  await loadAndVerify(page, saved, STRONG_PASSWORD + "-wrong");
  await expect(scene(page)).toHaveAttribute("data-scene", "warning");
  await expect(page.getByTestId("process-error")).toBeVisible();
  await page.getByRole("button", { name: "Back", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Unlock the saved copy." })).toBeVisible();
  await page.getByPlaceholder("Enter decryption password").fill(STRONG_PASSWORD);
  await next(page).click();
  await page.getByRole("button", { name: "Verify File", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Saved backup verified." })).toBeVisible();
  await expect(scene(page)).toHaveAttribute("data-scene", "matched");
  await expect(page.getByTestId("verify-result")).toContainText("matches the backup created in this session");
  await expect(page.getByText(fixture)).toHaveCount(0);
});

test("a previous match cannot verify a second valid file with the same name and password", async ({ page, context }, info) => {
  const original = info.outputPath("one/journey.txt.keym");
  const other = info.outputPath("two/journey.txt.keym");
  const otherTab = await context.newPage();
  await createBackup(otherTab, other);
  await otherTab.close();
  await createBackup(page, original);
  await loadAndVerify(page, original, STRONG_PASSWORD);
  await expect(scene(page)).toHaveAttribute("data-scene", "matched");
  await page.getByRole("button", { name: "Back", exact: true }).click();
  await page.getByRole("button", { name: "Back", exact: true }).click();
  await page.locator("#decrypt-file").setInputFiles(other);
  await expect(scene(page)).not.toHaveAttribute("data-scene", "matched");
  await loadAndVerify(page, other, STRONG_PASSWORD);
  await expect(page.getByRole("heading", { name: "A different backup opened." })).toBeVisible();
  await expect(scene(page)).toHaveAttribute("data-scene", "warning");
  await expect(page.getByTestId("verify-result")).toContainText("differs from the backup created in this session");
});

test("a saved backup opened in a fresh session earns an authenticated result without a copy match", async ({ page }, info) => {
  const saved = info.outputPath("journey.txt.keym");
  await createBackup(page, saved);
  await page.reload();
  await page.getByRole("tab", { name: "Decrypt", exact: true }).click();
  await page.locator("#decrypt-file").setInputFiles(saved);
  await next(page).click();
  await page.getByRole("switch", { name: /Verify only/ }).check();
  await page.getByPlaceholder("Enter decryption password").fill(STRONG_PASSWORD);
  await next(page).click();
  await page.getByRole("button", { name: "Verify File", exact: true }).click();
  await expect(scene(page)).toHaveAttribute("data-scene", "opened");
  await expect(page.getByRole("heading", { name: "This backup opens." })).toBeVisible();
  await expect(page.getByTestId("verify-result")).not.toContainText("matches the backup");
});

test("a phone with reduced motion can open the illustrated trace without starting a job", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto("/");
  await expect(scene(page)).toBeVisible();
  await page.getByText("How encryption works", { exact: true }).click();
  await page.getByRole("button", { name: "3. Encrypt payload" }).click();
  await expect(page.getByText("Keys derived from the master key", { exact: false })).toBeVisible();
  await expect(scene(page)).toHaveAttribute("data-scene", "tray");
  expect(await page.locator(".kf-trace .kf-layer").first().evaluate(el => getComputedStyle(el).animationName)).toBe("none");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});
