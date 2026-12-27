import { expect, type Browser, type Page, type TestInfo } from "@playwright/test";
import { createHash } from "node:crypto";
import { lstat, readFile, readdir, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { pathToFileURL } from "node:url";
import publishedChecks from "../primitive-vectors.cjs";
import { appReady, STRONG_PASSWORD, visible } from "./helpers";

export const offline = process.env.KEYMAKER_SEEDQR_OFFLINE === "1";
const copy = process.env.KEYMAKER_UI_COPY;
const target = offline ? pathToFileURL(copy ?? "offline/dist/keymaker.html").href : "http://127.0.0.1:4321/";
const sha = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");
export const button = (page: Page, name: string) => visible(page.getByRole("button", { name, exact: true }));
export const grid = (page: Page) => page.getByTestId("seed-grid").getByRole("combobox", { includeHidden: true });

async function checkTransfer() {
  // Direct Playwright debugging can still use dist. The Python runner
  // supplies both fields and requires a receipt for the standalone copy.
  const expected = process.env.KEYMAKER_UI_SHA256;
  if (copy === undefined && expected === undefined) return;
  if (!copy || !expected) throw Error("Missing standalone transfer evidence");
  const file = await lstat(copy);
  if (!file.isFile() || file.nlink !== 1 || file.size > 16 * 1024 * 1024 ||
      (await readdir(dirname(copy))).length !== 1 || sha(await readFile(copy)) !== expected) {
    throw Error("Standalone copy changed before navigation");
  }
}

// Keep progress in the runner. A hung renderer may never answer a second
// evaluate() after the readiness assertion has timed out. No page text,
// browser errors, URLs or inputs belong in the diagnostic.
async function openOffline(page: Page) {
  await checkTransfer();
  const events = new Set<string>();
  const worker = () => events.add("worker started");
  const crash = () => events.add("page crashed");
  const close = () => events.add("page closed");
  const scriptError = () => events.add("page error");
  page.on("worker", worker).on("crash", crash).on("close", close).on("pageerror", scriptError);
  let stage = "navigating";
  try {
    await page.goto(target);
    stage = "loaded";
    if (page.url() !== target) throw Error("Unexpected offline navigation");
    // The standalone app mounts only after both self-tests have settled.
    // Poll on the runner's real clock even in tests that move the page clock.
    await expect.poll(async () => {
      stage = await page.evaluate((published: string[]) => {
        const refusal = document.querySelector('[data-testid="self-test-refusal"]');
        if (refusal) {
          // Send only fixed labels to the runner, never arbitrary attributes,
          // exception messages or DOM text from a page under test.
          const source = refusal.getAttribute("data-failed-realm");
          const realm = source === "page" || source === "worker" ? source : "unknown";
          const id = refusal.getAttribute("data-failed-check");
          const check = [...published, "worker-self-test", "vector-pack"].find(name => name === id);
          return `self-test refusal (${realm}, ${check ?? "unknown"})`;
        }
        if (document.querySelector('#root > section[role="alert"]')) return "worker unavailable";
        if (document.querySelector('#root > p[role="alert"]')) return "offline startup refused";
        const gates = document.querySelectorAll('[data-testid="self-test-gate"]');
        if (gates.length === 1 && gates[0]?.matches('[data-self-test="passed"]:not([inert])')) return "passed";
        if (gates.length) return "gate mounted";
        if (document.querySelector('#root > p[role="status"]')) return "startup pending";
        return "no startup indicator";
      }, publishedChecks);
      if (stage.startsWith("self-test refusal") || stage === "worker unavailable" || stage === "offline startup refused") {
        throw Error("Offline startup stopped at " + stage);
      }
      return stage;
    }).toBe("passed");
  } catch (error) {
    console.error("Last observed offline startup stage:", stage, ...events);
    throw error;
  } finally {
    page.off("worker", worker).off("crash", crash).off("close", close).off("pageerror", scriptError);
  }
}

export async function start(page: Page, guided = false) {
  if (offline) {
    await page.context().route(/^https?:/i, route => route.abort());
    if (page.context().browser()?.browserType().name() !== "webkit") await page.context().setOffline(true);
    await openOffline(page);
  } else {
    await page.goto(target);
    await appReady(page);
  }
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
      const standaloneCopy = !!copy && seal.url() === target && clean.url() === target;
      await writeFile(info.outputPath("recovery.json"), JSON.stringify({ ...result, project: info.project.name, app, standaloneCopy }));
    }
    console.log(JSON.stringify(result));
  } finally {
    await clean.close();
  }
}
