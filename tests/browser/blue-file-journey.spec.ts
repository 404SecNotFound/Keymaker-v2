import { test, expect, type Page, type Browser, type TestInfo } from "@playwright/test";
import { copyFile, mkdir, open, readFile, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import { basename } from "node:path";
import { appReady, STRONG_PASSWORD } from "./helpers";
import { chosenFile, exportChosenFile, hasDialog, instrument, picker, type PickerRecord, workerOps, writePlaintext } from "./stream-helpers";

test.use({ storageState: { cookies: [], origins: [] } });

const next = (page: Page) => page.getByRole("button", { name: "Next", exact: true });
const scene = (page: Page) => page.getByTestId("file-journey-scene");
const fixture = "Public file used to exercise the saved-copy reader.";

// The exported HTML already has a tray and a native file input. A synthetic
// drop or setInputFiles can fire before React has attached its handlers.
async function openJourney(page: Page) {
  await page.goto("/");
  await appReady(page);
}

async function createBackup(page: Page, destination: string) {
  await openJourney(page);
  await expect(scene(page)).toHaveAttribute("data-scene", "tray");
  const transfer = await page.evaluateHandle(contents => {
    const data = new DataTransfer();
    data.items.add(new File([contents], "journey.txt", { type: "text/plain" }));
    return data;
  }, fixture);
  await page.locator(".km-dropzone").dispatchEvent("drop", { dataTransfer: transfer });
  await transfer.dispose();
  await expect(scene(page)).toHaveAttribute("data-scene", "selected");
  await page.getByRole("button", { name: "Set passphrase", exact: true }).click();
  await page.getByPlaceholder("Enter a strong password").fill(STRONG_PASSWORD);
  await page.getByRole("button", { name: "Review backup", exact: true }).click();
  await expect(scene(page)).toHaveAttribute("data-scene", "layers");
  const pending = page.waitForEvent("download");
  await page.getByRole("button", { name: "Encrypt & save", exact: true }).click();
  const download = await pending;
  await download.saveAs(destination);
  await expect(scene(page)).toHaveAttribute("data-scene", "saved");
  await expect(scene(page).locator(".kc-matched")).toHaveCount(0);
  await expect(scene(page).locator('.kc-traces[data-state="done"]')).toHaveCount(4);
  await page.getByRole("button", { name: "Verify saved backup" }).click();
  await expect(scene(page)).toHaveAttribute("data-scene", "reader");
}

async function loadAndVerify(page: Page, path: string, password: string) {
  await page.locator("#decrypt-file").setInputFiles(path);
  await expect(scene(page)).not.toHaveAttribute("data-scene", "matched");
  await expect(page.getByTestId("selected-file")).toContainText(basename(path));
  const verify = page.getByRole("button", { name: "Verify backup", exact: true });
  await expect(verify).toBeDisabled();
  await expect(next(page)).toHaveCount(0);
  // Check each handoff once. A dropped fill should fail here, without
  // waiting on a disabled button or including the field value in the error.
  const field = page.getByPlaceholder("Enter decryption password");
  await field.click();
  await expect(field).toBeFocused();
  await field.fill(password);
  expect(await field.evaluate((el, expected) => (el as HTMLInputElement).value === expected, password),
    "The reader retained the supplied passphrase").toBe(true);
  await expect(verify).toBeEnabled();
  await verify.click();
}

test("real write signals light the board and verification waits for one complete answer", async ({ page }, info) => {
  // Observe only the public stage names and the rendered lights. No clock,
  // worker replies, user inputs, or cryptographic operations are mocked.
  await page.addInitScript(() => {
    const names: string[] = [];
    const paints: string[] = [];
    Object.assign(window, { circuitEvidence: { names, paints } });
    window.MessageChannel = class extends MessageChannel {
      constructor() {
        super();
        this.port1.addEventListener("message", ({ data }) => {
          if (data === "deriving" || data === "wrapping" || data === "sealing") names.push(data);
        });
      }
    };
    new MutationObserver(() => {
      const board = document.querySelector(".kc-showcase");
      if (!board) return;
      const lights = Array.from(board.querySelectorAll(".kc-traces"), path => path.getAttribute("data-state"));
      const paint = [board.getAttribute("data-scene"), ...lights].join(" ");
      if (paints.at(-1) !== paint) paints.push(paint);
    }).observe(document, { subtree: true, childList: true, attributeFilter: ["data-state", "data-scene"] });
  });
  const saved = info.outputPath("automatic.keym");
  await createBackup(page, saved);
  await loadAndVerify(page, saved, STRONG_PASSWORD);
  await expect(scene(page)).toHaveAttribute("data-scene", "matched");
  await expect(scene(page).locator(".kc-matched")).toHaveAttribute("data-animate", "true");
  await expect(page.getByTestId("verify-result")).toContainText("SHA-256 match");
  const sha = createHash("sha256").update(await readFile(saved)).digest("hex");
  await expect(page.locator(".kf-proof code")).toHaveAttribute("title", sha);
  await page.getByRole("button", { name: "Pause circuit motion" }).click();
  await expect(scene(page).locator(".kc-matched")).toHaveAttribute("data-animate", "false");
  await page.getByRole("button", { name: "Resume circuit motion" }).click();
  await expect(scene(page).locator(".kc-matched")).toHaveAttribute("data-animate", "false");
  const results = await page.evaluate(() =>
    (window as Window & { circuitEvidence?: { names: string[]; paints: string[] } }).circuitEvidence!);
  expect(results.names).toEqual(["deriving", "wrapping", "sealing"]);
  expect(results.paints).toContain("encrypt active idle idle idle");
  expect(results.paints).toContain("checking done active active idle");
  expect(results.paints).toContain("matched done done done done");
  expect(results.paints.filter(s => s.startsWith("checking ")).every(s => s.endsWith(" idle"))).toBe(true);
});

test("a refused display port never duplicates the write or reaches a reader", async ({ page }, info) => {
  await page.addInitScript(() => {
    const calls: string[] = [];
    Object.assign(window, { channelCalls: calls });
    const post = Worker.prototype.postMessage;
    Worker.prototype.postMessage = function (message, options?: Transferable[] | StructuredSerializeOptions) {
      const op = message?.op;
      const transfer = Array.isArray(options) ? options : options?.transfer;
      if (transfer?.some(item => item instanceof MessagePort)) {
        calls.push(op + "-refused");
        throw new DOMException("Host cannot transfer the display port", "DataCloneError");
      }
      if (op === "encrypt" || op === "verify") calls.push(op);
      return post.call(this, message, { transfer: transfer ?? [] });
    };
  });
  const saved = info.outputPath("journey.txt.keym");
  await createBackup(page, saved);
  await loadAndVerify(page, saved, STRONG_PASSWORD);
  await expect(scene(page)).toHaveAttribute("data-scene", "matched");
  expect(await page.evaluate(() => (window as Window & { channelCalls?: string[] }).channelCalls))
    .toEqual(["encrypt-refused", "encrypt", "verify"]);
});

test("the file actually downloaded must reopen to earn a saved-copy receipt", async ({ page }, info) => {
  const saved = info.outputPath("journey.txt.keym");
  await createBackup(page, saved);
  await loadAndVerify(page, saved, STRONG_PASSWORD + "-wrong");
  await expect(scene(page)).toHaveAttribute("data-scene", "warning");
  await expect(scene(page).locator('.kc-probe[data-state="idle"]')).toHaveCount(4);
  await expect(scene(page).locator(".kc-matched")).toBeHidden();
  await expect(page.getByTestId("process-error")).toBeVisible();
  await page.getByRole("button", { name: "Try again", exact: true }).click();
  await expect(page.getByTestId("process-error")).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Unlock the saved copy." })).toBeVisible();
  await page.getByPlaceholder("Enter decryption password").fill(STRONG_PASSWORD);
  await page.getByRole("button", { name: "Verify backup", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Saved backup verified." })).toBeVisible();
  await expect(scene(page)).toHaveAttribute("data-scene", "matched");
  await expect(scene(page).locator(".kc-matched")).toBeVisible();
  await expect(page.getByTestId("verify-result")).toContainText("matches the backup created in this session");
  await expect(page.getByText(fixture)).toHaveCount(0);
  await expect(page.locator(".kf-steps [data-done=true]")).toHaveCount(6);
  await expect(page.getByTestId("verify-result")).toContainText("journey.txt.keym");
  await expect(page.getByTestId("verify-result")).toContainText("AES-256-GCM");
  await page.getByRole("button", { name: "Protect another file" }).press("Enter");
  await expect(scene(page)).toHaveAttribute("data-scene", "tray");
  await expect(page.getByTestId("verify-result")).toHaveCount(0);
  await expect(scene(page).locator(".kc-matched")).toHaveCount(0);
  await expect(page.getByTestId("seal-receipt")).toHaveCount(0);
  await expect(page.locator(".kf-steps [data-done=true]")).toHaveCount(0);
  await expect(page.locator("#password")).toHaveValue("");
  await expect(page.locator(".kc-traces[data-state=idle]")).toHaveCount(4);
  await page.locator("#encrypt-file").setInputFiles({ name: "second.txt", mimeType: "text/plain", buffer: Buffer.from("second sample") });
  await page.getByRole("button", { name: "Set passphrase", exact: true }).click();
  await expect(page.getByPlaceholder("Enter a strong password")).toHaveValue("");
  await page.getByPlaceholder("Enter a strong password").fill(STRONG_PASSWORD);
  await page.getByPlaceholder("Enter a strong password").press("Enter");
  await expect(scene(page)).toHaveAttribute("data-scene", "layers");
  await expect(page.getByTestId("guide-review")).toContainText("second.txt");
});

test("failed credentials and damaged ciphertext have the same recovery UI and never export plaintext", async ({ page }, info) => {
  await page.setViewportSize({ width: 320, height: 568 });
  await page.emulateMedia({ reducedMotion: "reduce" });
  const saved = info.outputPath("journey.txt.keym");
  await createBackup(page, saved);
  const downloads: string[] = [];
  page.on("download", download => downloads.push(download.suggestedFilename()));
  const damaged = await readFile(saved);
  damaged[damaged.length - 1] = damaged[damaged.length - 1]! ^ 1;
  await mkdir(info.outputPath("damaged"), { recursive: true });
  const copy = info.outputPath("damaged/journey.txt.keym");
  await writeFile(copy, damaged);
  const messages: string[] = [];
  for (const [file, password] of [[saved, STRONG_PASSWORD + "-typo"], [copy, STRONG_PASSWORD]] as const) {
    await loadAndVerify(page, file, password);
    await expect(scene(page)).toHaveAttribute("data-scene", "warning");
    const alert = page.getByTestId("process-error");
    await expect(alert).toHaveAttribute("role", "alert");
    await expect(alert).toContainText("journey.txt.keym");
    await expect(alert).not.toContainText(password);
    messages.push(await alert.innerText());
    await expect(page.locator(".kc-matched, .kf-proof, .kc-probe[data-state=done]")).toHaveCount(0);
    await expect(page.locator(".kc-caution")).toBeVisible();
    expect(await page.locator(".kc-caution").evaluate(e => e.getAnimations().length)).toBe(0);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    await page.getByRole("button", { name: "Choose another file" }).press("Enter");
    await expect(scene(page)).toHaveAttribute("data-scene", "reader");
    await expect(page.locator("#password")).toHaveValue("");
  }
  expect(messages[0]).toEqual(messages[1]);
  await loadAndVerify(page, saved, STRONG_PASSWORD);
  await expect(scene(page)).toHaveAttribute("data-scene", "matched");
  expect(downloads).toEqual([]);
});

test("a standalone retry clears the previous verdict before review", async ({ page }, info) => {
  const saved = info.outputPath("journey.txt.keym");
  await createBackup(page, saved);
  await page.reload();
  await page.getByRole("tab", { name: "Decrypt", exact: true }).click();
  await page.locator("#decrypt-file").setInputFiles(saved);
  await next(page).press("Enter");
  await page.getByRole("switch", { name: /Verify only/ }).check();
  for (const pass of [STRONG_PASSWORD + "-typo", STRONG_PASSWORD]) {
    const password = page.getByPlaceholder("Enter decryption password");
    await password.fill(pass);
    await password.press("Enter");
    await expect(page.getByTestId("process-error")).toHaveCount(0);
    await page.getByRole("button", { name: "Verify backup", exact: true }).press("Enter");
    if (pass !== STRONG_PASSWORD) {
      await expect(scene(page)).toHaveAttribute("data-scene", "warning");
      await page.getByRole("button", { name: "Try again" }).press("Enter");
      await expect(password).toHaveValue(pass);
    }
  }
  await expect(scene(page)).toHaveAttribute("data-scene", "opened");
  await expect(scene(page).locator(".kc-matched")).toHaveCount(0);
});

test("a cancelled save and a failed commit cannot advance the guide or create a receipt", async ({ page }, info) => {
  await instrument(page);
  await openJourney(page);
  test.skip(!(await hasDialog(page)), "requires a browser with a save dialog");
  await expect(scene(page)).toHaveAttribute("data-scene", "tray");
  await page.locator("#encrypt-file").setInputFiles(writePlaintext(info));
  await page.getByRole("button", { name: "Set passphrase" }).click();
  await page.getByPlaceholder("Enter a strong password").fill(STRONG_PASSWORD);
  await page.getByRole("button", { name: "Review backup" }).click();
  const write = page.getByRole("button", { name: "Encrypt & save", exact: true });
  const setMode = (mode: PickerRecord["mode"]) =>
    page.evaluate(m => { (window as unknown as { __picker: PickerRecord }).__picker.mode = m; }, mode);
  await setMode("cancel");
  await write.click();
  await expect(page.getByText(/No file was chosen, so nothing was encrypted/).first()).toBeVisible();
  await expect(scene(page)).toHaveAttribute("data-scene", "layers");
  expect(await workerOps(page)).not.toContain("encrypt-stream");
  await setMode("close-rejects");
  await write.click();
  await expect(scene(page)).toHaveAttribute("data-scene", "warning", { timeout: 60_000 });
  await expect(page.getByTestId("process-error")).toContainText("nothing was saved");
  expect((await picker(page)).settled).toBe("aborted");
  expect((await chosenFile(page)).size).toBe(0);
  await expect(page.getByTestId("seal-receipt")).toHaveCount(0);
  await expect(page.locator(".kc-matched, .kc-probe[data-state=done]")).toHaveCount(0);
  await setMode("ok");
  await write.press("Enter");
  await expect(scene(page)).toHaveAttribute("data-scene", "saved", { timeout: 60_000 });
  expect((await picker(page)).settled).toBe("closed");
  await expect(page.getByTestId("process-error")).toHaveCount(0);
  await expect(page.locator(".kc-matched")).toHaveCount(0);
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
  await expect(scene(page).locator(".kc-matched")).toBeVisible();
  await page.getByRole("button", { name: "Back", exact: true }).click();
  await expect(page.getByTestId("verify-result")).toHaveCount(0);
  await loadAndVerify(page, other, STRONG_PASSWORD);
  await expect(page.getByRole("heading", { name: "A different backup opened." })).toBeVisible();
  await expect(scene(page).locator(".kc-matched")).toHaveCount(0);
  await expect(page.getByText("SHA-256 match")).toHaveCount(0);
  await expect(scene(page)).toHaveAttribute("data-scene", "warning");
  await expect(scene(page).locator('.kc-probe[data-state="idle"]')).toHaveCount(4);
  await expect(page.getByTestId("verify-result")).toContainText("differs from the backup created in this session");
  await expect(page.getByRole("button", { name: "Protect another file" })).toHaveCount(0);
  await page.getByRole("button", { name: "Choose another file" }).click();
  await expect(scene(page)).toHaveAttribute("data-scene", "reader");
  await expect(page.getByTestId("selected-file")).toHaveCount(0);
  await expect(page.getByTestId("verify-result")).toHaveCount(0);
  await loadAndVerify(page, original, STRONG_PASSWORD);
  await expect(scene(page)).toHaveAttribute("data-scene", "matched");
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
  await page.getByRole("button", { name: "Review check", exact: true }).click();
  await page.getByRole("button", { name: "Verify backup", exact: true }).click();
  await expect(scene(page)).toHaveAttribute("data-scene", "opened");
  await expect(scene(page).locator(".kc-matched")).toHaveCount(0);
  await expect(scene(page).locator('.kc-probe[data-state="done"]')).toHaveCount(3);
  await expect(scene(page).locator(".kc-probe").last()).toHaveAttribute("data-state", "idle");
  await expect(page.getByRole("heading", { name: "This backup opens." })).toBeVisible();
  await expect(page.getByTestId("verify-result")).not.toContainText("matches the backup");
});

for (const viewport of [{ width: 320, height: 568 }, { width: 390, height: 844 }]) {
  test.describe(`phone backup at ${viewport.width}px`, () => {
    test.use({ hasTouch: true, viewport });

    test("the live circuit stays in view through the write, check and receipt", async ({ page }, info) => {
      if (viewport.width === 320) await page.emulateMedia({ reducedMotion: "reduce" });
      await openJourney(page);
      await expect(scene(page)).toHaveAttribute("data-scene", "tray");
      await page.evaluate(async () => {
        await document.fonts.ready;
        const visible: Record<string, boolean> = {};
        Object.assign(window, { phoneCircuit: visible });
        const panel = document.querySelector(".kc-showcase")!;
        // Short jobs can finish before Playwright polls. Measure the actual
        // board and its labels as the writer and verifier change their lights.
        new MutationObserver(() => {
          const state = panel.getAttribute("data-scene")!;
          if (!panel.querySelector('.kc-traces[data-lit=true]')) return;
          const board = panel.querySelector(".kc-board")!.getBoundingClientRect();
          visible[state] = visible[state] !== false && board.top >= 0 && board.bottom <= innerHeight;
        }).observe(panel, { subtree: true, attributeFilter: ["data-lit", "data-scene"] });
      });
      const tap = async (name: string) => {
        const button = page.getByRole("button", { name, exact: true });
        await expect(button).toBeInViewport({ ratio: 1 });
        await button.tap();
      };
      await page.locator("#encrypt-file").setInputFiles({
        name: "Atlas.zip", mimeType: "application/zip", buffer: Buffer.from(fixture),
      });
      await tap("Set passphrase");
      await page.getByPlaceholder("Enter a strong password").fill(STRONG_PASSWORD);
      await tap("Review backup");
      const saved = info.outputPath("Atlas.zip.keym");
      const pending = page.waitForEvent("download");
      await tap("Encrypt & save");
      await (await pending).saveAs(saved);
      const board = scene(page).locator(".kc-board");
      await expect(board).toBeInViewport({ ratio: 1 });
      await tap("Verify saved backup");
      await page.locator("#decrypt-file").setInputFiles(saved);
      await page.getByPlaceholder("Enter decryption password").fill(STRONG_PASSWORD);
      await tap("Verify backup");
      await expect(scene(page)).toHaveAttribute("data-scene", "matched");
      await expect(board).toBeInViewport({ ratio: 1 });
      await expect(board.locator(".kc-tick")).toBeVisible();
      await expect(page.getByRole("button", {name:"Backup health",exact:true})).toBeInViewport({ratio:1});
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
      if (viewport.width === 320) {
        expect(await board.locator(".kc-matched").evaluate(el => el.getAnimations({ subtree: true }).length)).toBe(0);
      }
      await expect(page.getByTestId("verify-result")).toBeInViewport({ ratio: 1 });
      if (viewport.width === 320) {
        // Font metrics vary by host. Exercise the two-line receipt even
        // when the fingerprint happens to fit beside its label locally.
        const digest = page.getByTestId("verify-result").locator(".kf-print code");
        await digest.evaluate(el => { el.style.flexBasis = "100%"; });
        await expect(digest).toBeInViewport({ ratio: 1 });
        await expect(board).toBeInViewport({ ratio: 1 });
      }
      const seen = await page.evaluate(() => (window as Window & { phoneCircuit?: Record<string, boolean> }).phoneCircuit);
      expect(seen).toEqual({ encrypt: true, checking: true });
    });
  });
}

test("a phone with reduced motion can open the illustrated trace without starting a job", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.emulateMedia({ reducedMotion: "reduce" });
  await openJourney(page);
  await expect(scene(page)).toBeVisible();
  await page.getByText("How encryption works", { exact: true }).click();
  await page.getByRole("button", { name: "3. Encrypt payload" }).click();
  await expect(page.getByText("Keys derived from the master key", { exact: false })).toBeVisible();
  await expect(scene(page)).toHaveAttribute("data-scene", "tray");
  expect(await page.locator(".kf-trace .kc-packet").first().evaluate(el => getComputedStyle(el).animationName)).toBe("none");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});

test("a clean session restores the exact saved file and its plaintext digest", async ({ page, browser }, info) => {
  const saved = info.outputPath("journey.txt.keym");
  await createBackup(page, saved);
  await restoreAndCompare(page, browser, info, saved);
});

async function restoreAndCompare(page: Page, browser: Browser, info: TestInfo, saved: string) {
  const url = page.url();
  await page.goto("about:blank");
  const sha256 = (bytes: Buffer | string) => createHash("sha256").update(bytes).digest("hex");
  const savedDigest = sha256(await readFile(saved));
  const clean = await browser.newContext({ storageState: { cookies: [], origins: [] } });
  try {
    const restore = await clean.newPage();
    await restore.goto(url);
    await restore.getByRole("tab", { name: "Decrypt", exact: true }).click();
    const picker = restore.locator("#decrypt-file");
    // Capture the disk selection on change. The picker clears its native
    // value after accepting a file so selecting the same path can fire again.
    const capture = await picker.evaluateHandle(input => ({
      digest: new Promise<string>((resolve, reject) => {
        input.addEventListener("change", () => {
          const diskFile = (input as HTMLInputElement).files![0]!;
          diskFile.arrayBuffer().then(bytes => crypto.subtle.digest("SHA-256", bytes))
            .then(digest => resolve(Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("")), reject);
        }, { once: true, capture: true });
      }),
    }));
    await picker.setInputFiles(saved);
    expect(await capture.evaluate(selection => selection.digest)).toBe(savedDigest);
    await capture.dispose();
    await next(restore).click();
    await expect(restore.getByRole("switch", { name: /Verify only/ })).not.toBeChecked();
    await restore.getByPlaceholder("Enter decryption password").fill(STRONG_PASSWORD);
    await restore.getByPlaceholder("Enter decryption password").press("Enter");
    await expect(restore.getByTestId("guide-review")).toContainText("Decrypted file");
    const pending = restore.waitForEvent("download");
    await restore.getByRole("button", { name: "Decrypt File", exact: true }).click();
    const downloaded = await pending;
    const destination = info.outputPath("restored-journey.txt");
    await downloaded.saveAs(destination);
    await expect(scene(restore)).toHaveAttribute("data-scene", "restored");
    await expect(scene(restore).locator('.kc-probe[data-state="done"]')).toHaveCount(4);
    await expect(restore.locator(".kc-matched, .kf-proof")).toHaveCount(0);
    const restored = await readFile(destination);
    expect(sha256(restored)).toBe(sha256(fixture));
    expect(restored.equals(Buffer.from(fixture))).toBe(true);
  } finally {
    await clean.close();
  }
}

test("a spare repeats only ciphertext, checks independently and restores in a clean session", async ({ page, browser }, info) => {
  const saved = info.outputPath("original.keym");
  const spare = info.outputPath("renamed.keym");
  await createBackup(page, saved);
  await expect(page.getByRole("button", { name: "Make a spare copy" })).toHaveCount(0);
  await loadAndVerify(page, saved, STRONG_PASSWORD);
  const trigger = page.getByRole("button", { name: "Make a spare copy" });
  await trigger.press("Enter");
  const dialog = page.getByRole("dialog", { name: "Make a spare copy" });
  const status = page.getByTestId("spare-status");
  await expect(dialog).toBeVisible();
  const pending = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Download spare" }).click();
  const download = await pending;
  expect(download.suggestedFilename()).toMatch(/^keymaker-spare-[a-f0-9]{8}\.keym$/);
  await download.saveAs(spare);
  await expect(status).toContainText("Download requested");
  const bytes = await readFile(saved);
  expect((await readFile(spare)).equals(bytes)).toBe(true);

  const select = page.getByTestId("spare-input");
  for (const match of [spare, saved]) {
    await select.setInputFiles(match);
    await expect(status).toContainText("File matches the verified backup");
    await expect(dialog).toContainText("Choosing the original file also gives a match");
  }
  const changed = Buffer.from(bytes);
  changed[changed.length - 1] = changed[changed.length - 1]! ^ 1;
  for (const buffer of [changed, bytes.subarray(1)]) {
    await select.setInputFiles({ name: "original.keym", mimeType: "application/octet-stream", buffer });
    await expect(status).toContainText("This file differs");
  }
  await page.keyboard.press("Escape");
  await expect(trigger).toBeFocused();
  await expect(page.getByTestId("verify-result")).toContainText("SHA-256 match");
  await trigger.click();
  await expect(status).toContainText("Choose the spare");
  await page.keyboard.press("Escape");
  await restoreAndCompare(page, browser, info, spare);
});

test("a streamed backup checks a file-manager spare through the final byte", async ({ page }, info) => {
  await instrument(page);
  await openJourney(page);
  test.skip(!(await hasDialog(page)), "requires a browser with a save dialog");
  await expect(scene(page)).toHaveAttribute("data-scene", "tray");
  await page.locator("#encrypt-file").setInputFiles(writePlaintext(info));
  await page.getByRole("button", { name: "Set passphrase" }).click();
  await page.getByPlaceholder("Enter a strong password").fill(STRONG_PASSWORD);
  await page.getByRole("button", { name: "Review backup" }).click();
  await page.getByRole("button", { name: "Encrypt & save" }).click();
  await expect(scene(page)).toHaveAttribute("data-scene", "saved", { timeout: 60_000 });

  // Export the picker stand-in's committed file to disk, then copy it just
  // as a file manager would. Both checks use the same path and size.
  const saved = info.outputPath("streamed.keym");
  const spare = info.outputPath("manual-copy.keym");
  await exportChosenFile(page, saved);
  await copyFile(saved, spare);
  await page.getByRole("button", { name: "Verify saved backup" }).click();
  await loadAndVerify(page, saved, STRONG_PASSWORD);
  await page.getByRole("button", { name: "Make a spare copy" }).click({ timeout: 60_000 });
  expect(await workerOps(page)).toContain("open-stream");
  const dialog = page.getByRole("dialog", { name: "Make a spare copy" });
  await expect(dialog).toContainText("with your file manager");
  await expect(dialog.getByRole("button", { name: "Download spare" })).toHaveCount(0);
  const status = page.getByTestId("spare-status");
  const input = page.getByTestId("spare-input");
  await input.setInputFiles(spare);
  await expect(status).toContainText("File matches");

  const file = await open(spare, "r+");
  try {
    const last = (await file.stat()).size - 1;
    const byte = Buffer.alloc(1);
    await file.read(byte, 0, 1, last);
    byte[0] = byte[0]! ^ 1;
    await file.write(byte, 0, 1, last);
  } finally {
    await file.close();
  }
  await input.setInputFiles(spare);
  await expect(status).toContainText("This file differs");
});

test("a multi-chunk spare can be cancelled without a late download", async ({ page }, info) => {
  const saved = info.outputPath("large.keym");
  await openJourney(page);
  await page.locator("#encrypt-file").setInputFiles({
    name: "multi.bin", mimeType: "application/octet-stream", buffer: Buffer.alloc(1024 * 1024 + 17, 42),
  });
  await page.getByRole("button", { name: "Set passphrase" }).click();
  await page.getByPlaceholder("Enter a strong password").fill(STRONG_PASSWORD);
  await page.getByRole("button", { name: "Review backup" }).click();
  const original = page.waitForEvent("download");
  await page.getByRole("button", { name: "Encrypt & save" }).click();
  await (await original).saveAs(saved);
  await page.getByRole("button", { name: "Verify saved backup" }).click();
  await loadAndVerify(page, saved, STRONG_PASSWORD);

  const start = page.getByRole("button", { name: "Make a spare copy" });
  const download = page.getByRole("button", { name: "Download spare" });
  await start.click();
  let requests = 0;
  page.on("download", () => { requests++; });
  // Hold only the first slice read. The digest and file are real.
  const gate = await page.evaluateHandle(() => {
    const read = Blob.prototype.arrayBuffer;
    let release!: () => void;
    let started!: () => void;
    const pause = new Promise<void>(resolve => { release = resolve; });
    const entered = new Promise<void>(resolve => { started = resolve; });
    Blob.prototype.arrayBuffer = async function () {
      Blob.prototype.arrayBuffer = read;
      started();
      await pause;
      return read.call(this);
    };
    return { entered, release };
  });
  await download.click();
  await gate.evaluate(g => g.entered);
  await page.keyboard.press("Escape");
  await expect(start).toBeFocused();
  await gate.evaluate(g => g.release());
  await gate.dispose();

  await start.click();
  const nextDownload = page.waitForEvent("download");
  await download.click();
  const copy = info.outputPath("large-copy.keym");
  await (await nextDownload).saveAs(copy);
  await page.getByTestId("spare-input").setInputFiles(copy);
  await expect(page.getByTestId("spare-status")).toContainText("File matches");
  expect(requests).toBe(1);
  await page.getByRole("button", { name: "Done", exact: true }).click();
  await expect(start).toBeFocused();
});

test("backup health separates loss scenarios, byte checks and storage claims", async ({ page }, info) => {
  const saved = info.outputPath("checked.keym");
  const spareA = info.outputPath("a.keym");
  const spareB = info.outputPath("b.keym");
  await createBackup(page, saved);
  await copyFile(saved, spareA);
  await copyFile(saved, spareB);
  await loadAndVerify(page, saved, STRONG_PASSWORD);
  await expect(scene(page)).toHaveAttribute("data-scene", "matched");
  await page.getByRole("button", {name:"Backup health",exact:true}).press("Enter");
  const health = page.getByTestId("backup-health");
  await expect(health).toBeVisible();
  await expect(health.getByRole("heading", {name:"Backup health"})).toBeFocused();
  await expect(health).toContainText("1 of 1 tested");
  await expect(health).toContainText("0 of 2 matched");
  const claims = health.getByRole("group",{name:"Confirm storage yourself"}).getByRole("checkbox");
  await expect(claims.first()).toBeDisabled();

  await health.locator("summary").press("Enter");
  const result = page.getByTestId("loss-result");
  await expect(result).toContainText("Possible ways in");
  await health.getByLabel("I forgot the password").check();
  await expect(result).toContainText("No way in");
  await expect(health).toContainText("1 of 1 tested");
  await health.getByLabel(/I lost every copy/).check();
  await expect(result).toContainText("cannot recreate");
  await health.getByRole("button",{name:"Reset scenario"}).click();
  await expect(result).toContainText("Possible ways in");
  await health.locator("summary").click();

  const a = page.getByTestId("plan-spare-1");
  const b = page.getByTestId("plan-spare-2");
  const storage = page.getByTestId("storage-result");
  for (const input of [a,b]) {
    await input.setInputFiles(saved);
    await expect(health.getByText("Bytes match",{exact:true})).toHaveCount(input === a ? 1 : 2);
  }
  await expect(storage).toContainText("Storage unconfirmed");
  await a.setInputFiles(spareA);
  await expect(health).toContainText("2 of 2 matched");
  await b.setInputFiles(spareB);
  await expect(storage).toContainText("Storage unconfirmed");
  for (let i = 0; i < 3; i++) await claims.nth(i).check();
  await expect(storage).toContainText("Storage confirmed by you");
  await page.emulateMedia({reducedMotion:"reduce"});
  await page.setViewportSize({width:320,height:740});
  await expect(health).toBeVisible();
  expect(await health.evaluate(el => el.scrollWidth <= el.clientWidth && el.getBoundingClientRect().right <= innerWidth)).toBe(true);
  const changed = await readFile(spareB);
  changed[changed.length - 1] = changed[changed.length - 1]! ^ 1;
  await writeFile(spareB,changed);
  await b.setInputFiles(spareB);
  await expect(health).toContainText("Different file");
  await expect(storage).toContainText("Compare both spares");
  await expect(claims.first()).toBeDisabled();
  for (let i = 0; i < 3; i++) await expect(claims.nth(i)).not.toBeChecked();
  await expect(health).toContainText("1 of 1 tested");
});

test("a wrapped container gets no exact match receipt or spare download", async ({page},info) => {
  const saved = info.outputPath("original.keym");
  await createBackup(page,saved);
  const wrapped = info.outputPath("backup.txt");
  await writeFile(wrapped, "keym2:" + (await readFile(saved)).toString("base64url"));
  await loadAndVerify(page, wrapped, STRONG_PASSWORD);
  await expect(page.getByTestId("verify-result")).toBeVisible();
  expect(await scene(page).getAttribute("data-scene")).toBe("opened");
  await expect(page.getByTestId("verify-result")).toContainText("binary .keym");
  await expect(page.locator(".kf-proof,.kc-matched")).toHaveCount(0);
  await expect(page.getByRole("button",{name:"Make a spare copy"})).toHaveCount(0);
});

test("the spare dialog keeps the verified file available through an idle warning", async ({ page }, info) => {
  await page.clock.install();
  const saved = info.outputPath("synthetic.keym");
  await createBackup(page, saved);
  await loadAndVerify(page, saved, STRONG_PASSWORD);
  await page.getByRole("button", { name: "Make a spare copy" }).click();
  const dialog = page.getByRole("dialog", { name: "Make a spare copy" });
  await page.setViewportSize({ width: 320, height: 480 });
  await page.clock.fastForward(275_000);
  await expect(dialog.getByRole("alert")).toContainText("Keep open");
  const keep = dialog.getByRole("button", { name: "Keep open" });
  await expect(keep).toBeInViewport({ ratio: 1 });
  await keep.press("Enter");
  await page.clock.fastForward(35_000);
  await dialog.getByTestId("spare-input").setInputFiles(saved);
  await expect(dialog.getByTestId("spare-status")).toContainText("File matches");
});
