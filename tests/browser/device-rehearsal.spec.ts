import { test, expect, type Page } from "@playwright/test";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import itinerary from "../../src/components/encryptor/itinerary-sample.json";
import { offline, start } from "./seed-flow";
import { useTextMode, visible } from "./helpers";

const note = "Train 184 / Seat 12A / 09:40 UTC";
const sample = Buffer.from(itinerary.original, "hex");
const sha = (data: Buffer | string) => createHash("sha256").update(data).digest("hex");
const practice = (page: Page) => visible(page.getByTestId("device-rehearsal"));
const status = (page: Page) => practice(page).getByTestId("practice-status");
const fixture = (buffer = sample) => ({ name: "practice.keym", mimeType: "application/octet-stream", buffer });

const tab = (page: Page, name: "Recovery" | "Encrypt") =>
  visible(page.getByRole("tab", { name, exact: true })).click();

async function openPractice(page: Page) {
  await start(page);
  await tab(page, "Recovery");
  await expect(status(page)).toHaveAttribute("data-phase", "idle");
}

test("download the public file, verify only, then restore the exact bytes in a clean session", async ({ page, browser }, info) => {
  await openPractice(page);
  const file = info.outputPath("transfer.keym");
  const download = page.waitForEvent("download");
  await practice(page).getByRole("button", { name: "Download sample" }).press("Enter");
  await (await download).saveAs(file);
  expect((await readFile(file)).equals(sample)).toBe(true);
  await page.close();

  const clean = await browser.newPage({ storageState: { cookies: [], origins: [] },
    reducedMotion: "reduce", viewport: { width: 320, height: 650 } });
  try {
    await openPractice(clean);
    const panel = practice(clean);
    await expect(panel).toContainText("64 MiB");
    await expect(panel).toContainText(offline ? "Unavailable in the offline file" : "Passkeys");
    const downloads: string[] = [];
    clean.on("download", d => downloads.push(d.suggestedFilename()));
    const chooser = clean.waitForEvent("filechooser");
    await panel.getByRole("button", { name: "Choose sample to verify" }).press("Enter");
    await (await chooser).setFiles(file);
    await expect(status(clean)).toHaveAttribute("data-phase", "verified");
    await expect(panel).not.toContainText(note);
    await expect(panel.locator("li[data-done=true]")).toHaveCount(1);
    await expect(panel.getByRole("button", { name: "Save restored note" })).toHaveCount(0);
    expect(downloads).toEqual([]);
    await panel.getByRole("button", { name: "Restore sample" }).press("Enter");
    await expect(status(clean)).toHaveAttribute("data-phase", "restored");
    await expect(panel.locator("li[data-done=true]")).toHaveCount(3);
    await expect(panel.locator("code")).toHaveText(note);
    expect(await panel.evaluate(el => el.scrollWidth <= el.clientWidth && el.getBoundingClientRect().right <= innerWidth)).toBe(true);
    const output = info.outputPath("restored.txt");
    const restored = clean.waitForEvent("download");
    await panel.getByRole("button", { name: "Save restored note" }).press("Enter");
    await (await restored).saveAs(output);
    expect(sha(await readFile(output))).toBe(sha(note));
    expect(downloads).toHaveLength(1);
    await panel.getByRole("button", { name: "Reset practice" }).click();
    await expect(status(clean)).toHaveAttribute("data-phase", "idle");
    await expect(panel).not.toContainText(note);
    await expect(clean.getByTestId("backup-health")).toHaveCount(0);
  } finally {
    await clean.close();
  }
});

test("wrong size and changed sample are refused before verification, leaving Recovery clears success", async ({ page }) => {
  await openPractice(page);
  const panel = practice(page);
  const changed = Buffer.from(sample);
  changed[changed.length - 1] = changed[changed.length - 1]! ^ 1;
  for (const buffer of [Buffer.alloc(0), Buffer.alloc(sample.length + 1), changed]) {
    await panel.getByTestId("practice-file").setInputFiles(fixture(buffer));
    await expect(status(page)).toContainText("Choose the original");
    await expect(panel.getByRole("button", { name: "Restore sample" })).toHaveCount(0);
    await expect(panel.getByTestId("practice-file")).toHaveValue("");
    await expect(panel.locator("li[data-done=true]")).toHaveCount(0);
  }
  await panel.getByTestId("practice-file").setInputFiles(fixture());
  await expect(status(page)).toHaveAttribute("data-phase", "verified");
  await panel.getByRole("button", { name: "Restore sample" }).click();
  await expect(status(page)).toHaveAttribute("data-phase", "restored");
  await tab(page, "Encrypt");
  await tab(page, "Recovery");
  await expect(status(page)).toHaveAttribute("data-phase", "idle");
  await expect(panel).not.toContainText(note);
});

test("a different restored byte cannot earn a match or be saved", async ({ page }) => {
  // Change only this test's synthetic plaintext after the worker returns.
  await page.addInitScript(() => {
    window.Worker = class extends Worker {
      constructor(url: string | URL, options?: WorkerOptions) {
        super(url, options);
        this.addEventListener("message", ({ data }) => {
          if (data?.op === "decrypt" && data.ok) {
            const bytes = new Uint8Array(data.data);
            bytes[0] = bytes[0]! ^ 1;
          }
        });
      }
    };
  });
  await openPractice(page);
  const panel = practice(page);
  await panel.getByTestId("practice-file").setInputFiles(fixture());
  await expect(status(page)).toHaveAttribute("data-phase", "verified");
  await panel.getByRole("button", { name: "Restore sample" }).click();
  await expect(status(page)).toHaveAttribute("data-phase", "failed");
  await expect(panel.locator("code")).toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Save restored note" })).toHaveCount(0);
});

// Only record operation names. Leave the worker, its results and the
// browser's actual file selection and download mechanisms in place.
async function observeRequests(page: Page) {
  const calls = await page.evaluateHandle(() => {
    const names: string[] = [];
    const post = Worker.prototype.postMessage;
    Worker.prototype.postMessage = function (message: unknown, ...rest: unknown[]) {
      const op = (message as { op?: unknown } | null)?.op;
      if (op === "verify" || op === "decrypt") names.push(op);
      return Reflect.apply(post, this, [message, ...rest]);
    };
    return names;
  });
  return () => calls.jsonValue();
}

test("only the exact public file reaches verify and only explicit restore requests decrypt", async ({ page }) => {
  await openPractice(page);
  const requests = await observeRequests(page);
  const input = practice(page).getByTestId("practice-file");
  const changed = Buffer.from(sample);
  changed[0] = changed[0]! ^ 1;
  await input.setInputFiles(fixture(changed));
  await expect(status(page)).toHaveAttribute("data-phase", "failed");
  expect(await requests()).toEqual([]);

  await input.setInputFiles(fixture());
  await expect(status(page)).toHaveAttribute("data-phase", "verified");
  expect(await requests()).toEqual(["verify"]);
  await practice(page).getByRole("button", { name: "Restore sample" }).click();
  await expect(status(page)).toHaveAttribute("data-phase", "restored");
  expect(await requests()).toEqual(["verify", "decrypt"]);
});

for (const action of ["leaving Recovery", "wiping the session"]) {
  test(`a pending sample read is discarded after ${action}`, async ({ page }) => {
    await start(page);
    if (action === "wiping the session") {
      // The wipe action only exists when there is something to clear.
      await useTextMode(page);
      await visible(page.getByPlaceholder("Enter text to encrypt")).fill("Synthetic rehearsal draft");
    }
    await tab(page, "Recovery");
    const requests = await observeRequests(page);
    const gate = await page.evaluateHandle(() => {
      const read = File.prototype.arrayBuffer;
      let release!: () => void;
      const hold = new Promise<void>(resolve => { release = resolve; });
      let bytes: Uint8Array | undefined;
      File.prototype.arrayBuffer = async function () {
        if (this.name !== "practice.keym") return read.call(this);
        const data = await read.call(this);
        bytes = new Uint8Array(data);
        await hold;
        return data;
      };
      return {
        release,
        ready: () => !!bytes?.some(b => b !== 0),
        erased: () => !!bytes?.length && bytes.every(b => b === 0),
      };
    });
    await practice(page).getByTestId("practice-file").setInputFiles(fixture());
    await expect(status(page)).toHaveAttribute("data-phase", "checking");
    await page.waitForFunction(g => g.ready(), gate);
    if (action === "leaving Recovery") {
      await tab(page, "Encrypt");
    } else {
      await page.keyboard.press("Control+k");
      const menu = page.getByRole("dialog", { name: "Command menu" });
      await menu.getByRole("option", { name: /Wipe now/ }).click();
      await expect(menu).toBeHidden();
    }
    await tab(page, "Recovery");
    await expect(status(page)).toHaveAttribute("data-phase", "idle");
    await gate.evaluate(g => g.release());
    await page.waitForFunction(g => g.erased(), gate, { timeout: 5000 });
    expect(await requests()).toEqual([]);
    await expect(status(page)).toHaveAttribute("data-phase", "idle");
    await expect(page.getByTestId("backup-health")).toHaveCount(0);
  });
}

// Hold the real response before the client sees it. A stale decrypt still
// owns a plaintext buffer, which must be cleared even after the tab unmounts.
type ReplyGate = { release: () => void; erased: () => boolean };
type PracticeWindow = Window & { practiceReply?: ReplyGate };

for (const op of ["verify", "decrypt"] as const) {
  test(`a late ${op} reply cannot complete a new practice session`, async ({ page }) => {
    await page.addInitScript(operation => {
      const target = window as PracticeWindow;
      window.Worker = class extends Worker {
        constructor(url: string | URL, options?: WorkerOptions) {
          super(url, options);
          this.addEventListener("message", event => {
            const result = event.data;
            if (target.practiceReply || result?.op !== operation || !result.ok) return;
            event.stopImmediatePropagation();
            const bytes = operation === "decrypt" ? new Uint8Array(result.data) : null;
            target.practiceReply = {
              release: () => { this.dispatchEvent(new MessageEvent("message", { data: result })); },
              erased: () => !!bytes?.length && bytes.every(b => b === 0),
            };
          }, true);
        }
      };
    }, op);
    await openPractice(page);
    await practice(page).getByTestId("practice-file").setInputFiles(fixture());
    if (op === "decrypt") {
      await expect(status(page)).toHaveAttribute("data-phase", "verified");
      await practice(page).getByRole("button", { name: "Restore sample" }).click();
    }
    await page.waitForFunction(() => !!(window as PracticeWindow).practiceReply);
    await expect(status(page)).toHaveAttribute("data-phase", op === "verify" ? "checking" : "restoring");
    await tab(page, "Encrypt");
    await tab(page, "Recovery");
    await expect(status(page)).toHaveAttribute("data-phase", "idle");
    await page.evaluate(() => (window as PracticeWindow).practiceReply!.release());
    if (op === "decrypt") {
      await page.waitForFunction(() => (window as PracticeWindow).practiceReply!.erased(), null, { timeout: 5000 });
    }
    await page.evaluate(() => new Promise<void>(done => requestAnimationFrame(() => requestAnimationFrame(() => done()))));
    await expect(status(page)).toHaveAttribute("data-phase", "idle");
    await expect(practice(page).locator("code")).toHaveCount(0);
    await expect(page.getByTestId("backup-health")).toHaveCount(0);
  });
}
