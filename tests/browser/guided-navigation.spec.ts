import { test, expect, type Page } from "@playwright/test";
import { appReady } from "./helpers";

test.use({ storageState: { cookies: [], origins: [] } });

async function circuit(page: Page) {
  const image = page.locator(".kc-board img");
  await expect(image).toBeVisible();
  await expect(image).toHaveAttribute("src", /art-circuit\.webp$/);
  await expect.poll(() => image.evaluate(el => (el as HTMLImageElement).naturalWidth)).toBeGreaterThan(0);
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
}

for (const width of [320, 390, 1365]) {
  test.describe("Guided navigation at " + width, () => {
    test.use({ viewport: { width, height: width === 320 ? 568 : 844 }, hasTouch: width <= 390 });
    test.beforeEach(async ({ page }) => {
      await page.goto("/");
      await appReady(page);
      await expect(page.getByTestId("guide-toggle")).toBeChecked();
      await circuit(page);
    });

    test("Decrypt and Workspace use the same circuit as the opening screen", async ({ page }) => {
      const tab = (name: string) => page.getByRole("tab", { name, exact: true });
      await tab("Decrypt").click();
      await circuit(page);
      await expect(page.locator(".kc-panel")).toHaveAttribute("data-mode", "decrypt");
      await expect(page.locator(".kc-board img")).toBeInViewport({ ratio: 0.5, timeout: 3000 });
      await expect(page.getByRole("button", { name: /Browse files/ })).toBeVisible();
      await tab("Workspace").click();
      await circuit(page);
      await expect(page.locator(".kc-board img")).toBeInViewport({ ratio: 0.5, timeout: 3000 });
      await expect(page.locator(".kc-probe[data-state=idle]")).toHaveCount(4);
      await page.getByRole("button", { name: /^Encrypt a file/ }).click();
      await circuit(page);
      await expect(tab("Encrypt")).toHaveAttribute("aria-selected", "true");
      await expect(page.getByTestId("file-journey-scene")).toHaveAttribute("data-scene", "tray");
    });

    test("Workspace returns to the selected file without losing the current step", async ({ page }) => {
      await page.locator("#encrypt-file").setInputFiles({
        name: "navigation.txt", mimeType: "text/plain", buffer: Buffer.from("navigation test"),
      });
      await page.getByRole("button", { name: "Set passphrase", exact: true }).click();
      await page.getByRole("tab", { name: "Workspace" }).press("Enter");
      await circuit(page);
      await page.getByRole("button", { name: /^Encrypt a file/ }).press("Enter");
      await expect(page.getByTestId("file-journey-scene")).toHaveAttribute("data-scene", "slot");
      await page.getByRole("tab", { name: "Tools" }).click();
      await page.getByRole("tab", { name: "Encrypt", exact: true }).click();
      await expect(page.getByTestId("file-journey-scene")).toHaveAttribute("data-scene", "slot");
      await page.getByRole("button", { name: "Back", exact: true }).click();
      await expect(page.getByTestId("selected-file")).toContainText("navigation.txt");
    });

    test("utility pages return to the same guided Workspace", async ({ page }) => {
      for (const name of ["Recovery", "Tools", "Audio", "Docs"]) {
        await page.getByRole("tab", { name, exact: true }).click();
        await expect(page.getByRole("heading", { name, level: 1, exact: true })).toBeVisible();
        await page.getByRole("tab", { name: "Workspace" }).click();
        await circuit(page);
      }
      await page.getByRole("button", { name: /^Open a backup/ }).click();
      await circuit(page);
      await expect(page.locator(".kc-panel")).toHaveAttribute("data-mode", "decrypt");
    });

    test("the input selector keeps the guided layout and Guide Off still works", async ({ page }) => {
      for (const name of ["Text", "Seed phrase", "File"]) {
        await page.getByRole("button", { name, exact: true }).click();
        await circuit(page);
      }
      await page.getByTestId("guide-toggle").click();
      await expect(page.locator(".kc-board")).toHaveCount(0);
      await expect(page.locator("#password")).toBeVisible();
    });
  });
}
