import { expect, type Browser, type Page, type TestInfo } from "@playwright/test";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { appReady, STRONG_PASSWORD, visible } from "./helpers";

export const offline = process.env.KEYMAKER_SEEDQR_OFFLINE === "1";
const target = offline ? pathToFileURL("offline/dist/keymaker.html").href : "http://127.0.0.1:4321/";
const sha = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");
export const button = (page: Page, name: string) => visible(page.getByRole("button", { name, exact: true }));
export const grid = (page: Page) => page.getByTestId("seed-grid").getByRole("combobox", { includeHidden: true });

export async function start(page: Page, guided = false) {
  if (offline) {
    await page.context().route(/^https?:/i, route => route.abort());
    if (page.context().browser()?.browserType().name() !== "webkit") await page.context().setOffline(true);
  }
  await page.goto(target);
  await appReady(page);
  const toggle = page.getByTestId("guide-toggle");
  if ((await toggle.getAttribute("aria-checked")) !== String(guided)) await toggle.click();
}

// Use the actual download for both operations. Only the clean context may
// write plaintext, and its bytes must agree with the synthetic input.
export async function verifySeedBackup(seal: Page, browser: Browser, info: TestInfo, expected: Buffer) {
  const saved = info.outputPath("synthetic.keym");
  const restored = info.outputPath("synthetic.txt");
  await visible(seal.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await button(seal, "Encrypt Text").click();
  const sealed = visible(seal.locator("#output-text"));
  await expect(sealed).toHaveValue(/^keym2:/);
  const armor = await sealed.inputValue();
  await expect(grid(seal).first()).toHaveValue("");
  const savedDownload = seal.waitForEvent("download");
  await button(seal, "Download .keym").click();
  await (await savedDownload).saveAs(saved);
  const bytes = await readFile(saved);
  expect(bytes.equals(Buffer.from(armor.slice(6), "base64url"))).toBe(true);
  await seal.getByRole("tab", { name: "Decrypt", exact: true }).click();
  await seal.locator("#decrypt-file").setInputFiles(saved);
  await visible(seal.getByPlaceholder("Enter decryption password")).fill(STRONG_PASSWORD);
  await seal.getByRole("switch", { name: /Verify only/ }).check();
  let downloads = 0;
  seal.on("download", () => downloads++);
  await button(seal, "Verify File").click();
  await expect(seal.getByTestId("verify-result")).toContainText("The backup opens with this password");
  await expect(seal.locator("#output-text")).toHaveCount(0);
  expect(downloads).toBe(0);

  const clean = await browser.newPage({ reducedMotion: "reduce" });
  try {
    await start(clean);
    await clean.getByRole("tab", { name: "Decrypt", exact: true }).click();
    expect(sha(await readFile(saved))).toBe(sha(bytes));
    await clean.locator("#decrypt-file").setInputFiles(saved);
    await expect(clean.getByRole("switch", { name: /Verify only/ })).not.toBeChecked();
    await visible(clean.getByPlaceholder("Enter decryption password")).fill(STRONG_PASSWORD);
    const download = clean.waitForEvent("download");
    await button(clean, "Decrypt File").click();
    await (await download).saveAs(restored);
    const plaintext = await readFile(restored);
    expect(sha(plaintext)).toBe(sha(expected));
    expect(plaintext.equals(expected)).toBe(true);
    console.log(JSON.stringify({ engine: browser.browserType().name(), version: browser.version(), offline,
      saved: sha(bytes), verifyDownloads: downloads, bytes: plaintext.length,
      original: sha(expected), restored: sha(plaintext) }));
  } finally {
    await clean.close();
  }
}
