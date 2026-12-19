import { expect, type Browser, type Page, type TestInfo } from "@playwright/test";
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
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
  try {
    await appReady(page);
  } catch (error) {
    // The offline runner deletes the temporary Playwright report on exit.
    // Emit only fixed labels, never DOM text, inputs, URLs or screenshots.
    if (offline) {
      const stage = await page.evaluate(() => {
        if (document.querySelector('[data-testid="self-test-refusal"]')) return "self-test refusal";
        if (document.querySelector('[data-testid="self-test-gate"]')) return "gate mounted";
        if (document.querySelector('#root > section[role="alert"]')) return "worker unavailable";
        if (document.querySelector('#root > p[role="alert"]')) return "offline startup refused";
        if (document.querySelector('#root > p[role="status"]')) return "startup pending";
        return "no startup indicator";
      }).catch(() => "page unavailable");
      console.error("Offline startup stage:", stage);
    }
    throw error;
  }
  if (offline) expect(page.url()).toBe(target);
  const toggle = page.getByTestId("guide-toggle");
  if ((await toggle.getAttribute("aria-checked")) !== String(guided)) await toggle.click();
}

// React clears the native input after selection. Read the browser's File at
// change time so we can compare both selections to the actual download.
async function selectBackup(page: Page, path: string, saved: string) {
  const picker = page.locator("#decrypt-file");
  const selection = await picker.evaluateHandle((input: HTMLInputElement) => ({
    bytes: new Promise<ArrayBuffer>((resolve, reject) => {
      input.addEventListener("change", () => {
        const file = input.files?.[0];
        if (file) resolve(file.arrayBuffer());
        else reject(new Error("Missing backup selection"));
      }, { capture: true, once: true });
    }),
  }));
  try {
    await picker.setInputFiles(path);
    const digest = await selection.evaluate(async ({ bytes }) => {
      const hash = await crypto.subtle.digest("SHA-256", await bytes);
      return Array.from(new Uint8Array(hash), n => n.toString(16).padStart(2, "0")).join("");
    });
    expect(digest).toBe(saved);
    return digest;
  } finally {
    await selection.dispose();
  }
}

// Use the actual download for both operations. Only the clean context may
// write plaintext, and its bytes must agree with the synthetic input.
export async function verifySeedBackup(
  seal: Page, browser: Browser, info: TestInfo, method: "picker" | "qr" | "compact", expected: Buffer,
) {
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
  const selectedForVerify = await selectBackup(seal, saved, sha(bytes));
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
    const selectedForRestore = await selectBackup(clean, saved, sha(bytes));
    await expect(clean.getByRole("switch", { name: /Verify only/ })).not.toBeChecked();
    await visible(clean.getByPlaceholder("Enter decryption password")).fill(STRONG_PASSWORD);
    const download = clean.waitForEvent("download");
    await button(clean, "Decrypt File").click();
    await (await download).saveAs(restored);
    const plaintext = await readFile(restored);
    expect(sha(plaintext)).toBe(sha(expected));
    expect(plaintext.equals(expected)).toBe(true);
    expect(downloads).toBe(0);
    const result = { engine: browser.browserType().name(), version: browser.version(), offline, method,
      saved: sha(bytes), selectedForVerify, selectedForRestore, verifyDownloads: downloads,
      bytes: plaintext.length, original: sha(expected), restored: sha(plaintext) };
    if (offline) {
      const app = sha(await readFile(new URL(target)));
      // Keep the actual browser type separate from the project. Two Firefox
      // projects must prove they used different versions of the same engine.
      await writeFile(info.outputPath("recovery.json"), JSON.stringify({ ...result, project: info.project.name, app }));
    }
    console.log(JSON.stringify(result));
  } finally {
    await clean.close();
  }
}
