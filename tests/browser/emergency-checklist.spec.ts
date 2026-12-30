import { expect, test, type Page } from "@playwright/test";
import { encryptText, STRONG_PASSWORD, useTextMode, visible } from "./helpers";
import { start } from "./seed-flow";

const toggle = (page: Page) => visible(page.getByRole("button", { name: "Emergency checklist", exact: true }));
const print = (page: Page) => visible(page.getByRole("button", { name: "Print checklist", exact: true }));
const recovery = (page: Page) => visible(page.getByRole("tab", { name: "Recovery", exact: true })).click();

async function expand(page: Page, level: number) {
  const button = toggle(page);
  await expect(button).toHaveAttribute("aria-expanded", "false");
  await expect(page.getByRole("button", { name: "Print checklist" })).toHaveCount(0);
  await button.press("Space");
  await expect(button).toHaveAttribute("aria-expanded", "true");
  const region = page.getByRole("region", { name: "Emergency checklist" });
  await expect(region).toHaveAttribute("id", (await button.getAttribute("aria-controls"))!);
  for (const name of ["Find the materials", "Check what you need to open the backup", "Test before relying on it"]) {
    await expect(region.getByRole("heading", { level, name, exact: true })).toBeVisible();
  }
  await expect(region.getByRole("list")).toHaveCount(3);
  await expect(region.getByRole("listitem")).toHaveCount(10);
  await expect(region).toContainText("distinct strips from the same set");
  await expect(region).toContainText("include any required key file");
  await expect(region).toContainText("Verify only");
  await expect(region).toContainText("In a fresh session, restore");
  // On macOS WebKit, Option+Tab includes buttons in sequential navigation.
  const fullTab = process.platform === "darwin" && page.context().browser()?.browserType().name() === "webkit"
    ? "Alt+Tab" : "Tab";
  await page.keyboard.press(fullTab);
  await expect(print(page)).toBeFocused();
  await expect(print(page)).toHaveAccessibleDescription(/Turn off print headers and footers/);
  expect(await region.evaluate(el => el.scrollWidth <= el.clientWidth)).toBe(true);
}

test("Recovery checklist is keyboard readable and never records a paper export", async ({ page }) => {
  await start(page);
  await useTextMode(page);
  await encryptText(page, "synthetic-checklist-note", STRONG_PASSWORD);
  await recovery(page);
  const health = page.getByTestId("backup-health");
  const saved = page.getByTestId("recovery-saved-copy");
  await expect(health).toContainText("0 of 1 tested");
  const before = [await health.innerText(), await saved.innerText()];
  await expand(page, 3);
  await page.evaluate(() => {
    window.print = () => {
      const sheet = document.querySelector("body > .km-emergency-print");
      if (sheet) document.body.dataset.printed = sheet.textContent ?? "";
    };
  });
  await page.keyboard.press("Enter");
  const text = await page.locator("body").getAttribute("data-printed");
  expect(text).toContain("Last rehearsal");
  expect(text).not.toContain(STRONG_PASSWORD);
  expect(text).not.toMatch(/synthetic-checklist-note|keym2:|kmshare2:/i);
  await expect(page.locator(".km-emergency-print")).toHaveCount(0);
  await expect(print(page)).toBeFocused();
  expect([await health.innerText(), await saved.innerText()]).toEqual(before);
  await toggle(page).press("Enter");
  await expect(page.getByRole("region", { name: "Emergency checklist" })).toHaveCount(0);
});

test("inheritance prints only the fixed checklist even with a filled draft and another printable sibling", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 700 });
  await page.emulateMedia({ reducedMotion: "reduce" });
  await start(page);
  await recovery(page);
  await visible(page.getByRole("button", { name: "Set up inheritance" })).click();
  await visible(page.getByPlaceholder("Enter text to encrypt")).fill("KMSHARE2:synthetic-checklist-note");
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("switch", { name: /use key file/i })).press("Space");
  await page.locator("#encrypt-keyfile").setInputFiles({
    name: "dummy-checklist-key.bin", mimeType: "application/octet-stream", buffer: Buffer.from("synthetic-checklist-key".repeat(3)),
  });
  await visible(page.locator("#shares-need-password")).press("Space");
  await expect(page.getByTestId("inheritance-warning")).toContainText("key file");
  await expand(page, 4);
  // Preserve only the actual sheet at the print boundary. Emulate print
  // afterwards so media queries cannot prevent the keyboard gesture.
  await page.evaluate(() => {
    window.print = () => {
      const copy = document.querySelector("body > .km-emergency-print")!.cloneNode(true) as HTMLElement;
      copy.id = "emergency-snapshot";
      document.body.append(copy);
    };
  });
  await page.keyboard.press("Enter");
  const sheet = page.locator("#emergency-snapshot");
  await expect(sheet).toHaveCount(1);
  await expect(page.locator(".km-emergency-print")).toHaveCount(1);
  await expect(sheet).toBeHidden();
  await page.evaluate(() => {
    const sibling = document.createElement("div");
    sibling.className = "paper-vault";
    sibling.textContent = "synthetic-checklist-vault";
    document.body.append(sibling);
  });
  await page.emulateMedia({ media: "print" });
  await expect(sheet).toBeVisible();
  await expect(sheet.getByRole("heading", { level: 1 })).toHaveText("Emergency checklist");
  await expect(sheet.getByRole("listitem")).toHaveCount(10);
  await expect(sheet).toContainText("Keep this sheet free of secrets");
  await expect(sheet).toContainText("Next review");
  expect(await sheet.evaluate(el => el.outerHTML)).not.toMatch(/synthetic-checklist|dummy-checklist|kmshare2:|keym2:/i);
  expect(await sheet.evaluate(el => el.outerHTML)).not.toContain(STRONG_PASSWORD);
  await expect(sheet.locator("input, button, textarea, img, svg, canvas, a, iframe")).toHaveCount(0);
  expect(await page.locator("body > :not(#emergency-snapshot)").evaluateAll(nodes =>
    nodes.filter(el => el.getClientRects().length).map(el => el.tagName)
  )).toEqual([]);
});

test("checklist refuses competing sheets and recovers from a print dialog error", async ({ page }) => {
  await start(page);
  await recovery(page);
  await toggle(page).click();
  await page.evaluate(() => {
    const other = document.createElement("div");
    other.className = "paper-vault";
    other.id = "other-print";
    document.body.append(other);
    window.print = () => { throw new Error("synthetic-printer-failure"); };
  });
  const message = page.getByTestId("emergency-checklist").getByRole("status");
  await print(page).click();
  await expect(message).toHaveText("Finish the other print job first.");
  await page.locator("#other-print").evaluate(el => el.remove());
  await print(page).click();
  await expect(message).toContainText("Couldn’t open the print dialog");
  await expect(page.locator(".km-emergency-print")).toHaveCount(0);
  await page.evaluate(() => { window.print = () => {}; });
  await print(page).click();
  await expect(message).toBeEmpty();
  await expect(page.locator(".km-emergency-print")).toHaveCount(0);
});
