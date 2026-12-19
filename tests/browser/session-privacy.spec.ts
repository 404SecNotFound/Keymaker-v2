import { test, expect, type Page } from "@playwright/test";
import { decryptText, encryptText, selectCrypto, STRONG_PASSWORD, useTextMode, visible } from "./helpers";
import { button, grid, start } from "./seed-flow";
import { phraseFromEntropy } from "./seed-synthetic";

// Synthetic page events exercise our handlers. They cannot tell us when a
// phone captures its app-switcher preview. Exercise the real UI in both builds.
async function visibility(page: Page, hidden: boolean) {
  await page.evaluate(value => {
    Object.defineProperties(document, {
      hidden: { value, configurable: true },
      visibilityState: { value: value ? "hidden" : "visible", configurable: true },
    });
    document.dispatchEvent(new Event("visibilitychange"));
  }, hidden);
}

const password = (page: Page) => visible(page.getByPlaceholder("Enter a strong password"));
const adjustWallClock = async (page: Page, ms: number) =>
  page.clock.setSystemTime(await page.evaluate(() => Date.now()) + ms);

test("pagehide cancels an active worker and clears the form before suspension", async ({ page }) => {
  await start(page);
  await useTextMode(page);
  const input = visible(page.getByPlaceholder("Enter text to encrypt"));
  await input.fill("synthetic navigation test");
  await password(page).fill(STRONG_PASSWORD);
  // Dispatch at the real worker handoff, before its answer can be delivered.
  // No artificial delay or assumption about how fast the KDF runs.
  await page.evaluate(() => {
    const send = Worker.prototype.postMessage;
    Worker.prototype.postMessage = function (this: Worker, message, ...rest) {
      Reflect.apply(send, this, [message, ...rest]);
      if (message?.op !== "encrypt") return;
      const stop = this.terminate.bind(this);
      this.terminate = () => { stop(); document.body.dataset.cancelled = "yes"; };
      queueMicrotask(() => {
        window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true }));
        const fields = document.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>(
          'input[placeholder*="strong password"], textarea[placeholder*="text to encrypt"]'
        );
        document.body.dataset.wiped = String(fields.length >= 2 && Array.from(fields).every(f => !f.value));
      });
    } as typeof Worker.prototype.postMessage;
  });
  await button(page, "Encrypt Text").click();
  await expect(page.locator("body")).toHaveAttribute("data-cancelled", "yes");
  await expect(page.locator("body")).toHaveAttribute("data-wiped", "true");
  await expect(password(page)).toHaveValue("");
  await expect(input).toHaveValue("");
  await expect(page.getByTestId("cancel-operation")).toHaveCount(0);
  await expect(page.locator("#output-text")).toHaveCount(0);
  await expect(button(page, "Encrypt Text")).toBeDisabled();
});

test("a persisted return clears a draft even if pagehide was missed", async ({ page }) => {
  await start(page);
  await password(page).fill(STRONG_PASSWORD);
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: false })));
  await expect(password(page)).toHaveValue(STRONG_PASSWORD);
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })));
  await expect(password(page)).toHaveValue("");
});

async function recoveryCamera(page: Page, delayPermission = false) {
  await page.addInitScript(delay => {
    let scans = 0;
    Object.defineProperty(window, "BarcodeDetector", { configurable: true, value: class {
      async detect(canvas: HTMLCanvasElement) {
        // Hold the second frame until after this scanner closes. Neither the
        // first partial strip nor the delayed result may reach a new scan.
        if (++scans === 1) return [{ rawValue: "KMSHARE2:synthetic" }];
        if (scans !== 2) return [];
        document.body.dataset.frame = "held";
        await new Promise(resolve => window.addEventListener("release-frame", resolve, { once: true }));
        document.body.dataset.frame = canvas.width === 0 && canvas.height === 0 ? "cleared" : "retained";
        return [{ rawValue: "KMSHARE2:late" }];
      }
    }});
    Object.defineProperty(navigator, "mediaDevices", { configurable: true, value: {
      async getUserMedia() {
        const state = document.body.dataset;
        state.requests = String(Number(state.requests ?? 0) + 1);
        if (delay) await new Promise(resolve => window.addEventListener("allow-camera", resolve, { once: true }));
        const canvas = document.createElement("canvas");
        canvas.width = canvas.height = 120;
        const stream = canvas.captureStream(5);
        const id = setInterval(() => canvas.getContext("2d")!.fillRect(0, 0, 120, 120), 50);
        const track = stream.getVideoTracks()[0]!;
        const stop = track.stop.bind(track);
        track.stop = () => { stop(); clearInterval(id); state.stopped = track.readyState; };
        return stream;
      },
    }});
  }, delayPermission);
  await start(page);
  await page.getByRole("tab", { name: "Decrypt", exact: true }).click();
  await useTextMode(page);
  await button(page, "Use recovery shares").click();
  await button(page, "Scan strips with the camera").click();
  await expect(page.locator("body")).toHaveAttribute("data-requests", "1");
}

test("hiding stops the recovery camera and discards partial scans until explicit restart", async ({ page }) => {
  await recoveryCamera(page);
  await expect(button(page, "Use what was read")).toBeEnabled();
  await expect(page.locator("body")).toHaveAttribute("data-frame", "held");
  await visibility(page, true);
  await expect(page.locator("body")).toHaveAttribute("data-stopped", "ended");
  await page.evaluate(() => window.dispatchEvent(new Event("release-frame")));
  await expect(page.locator("body")).toHaveAttribute("data-frame", "cleared");
  await visibility(page, false);
  await expect(page.getByTestId("camera-scan")).toHaveCount(0);
  await expect(page.locator("body")).toHaveAttribute("data-requests", "1");
  await button(page, "Scan strips with the camera").click();
  await expect(page.locator("body")).toHaveAttribute("data-requests", "2");
  await expect(button(page, "Use what was read")).toBeDisabled();
  await page.evaluate(() => document.dispatchEvent(new Event("freeze")));
  await expect(page.getByTestId("camera-scan")).toHaveCount(0);
});

test("camera permission granted after pagehide immediately releases the late stream", async ({ page }) => {
  await recoveryCamera(page, true);
  await page.evaluate(() => {
    window.dispatchEvent(new Event("pagehide"));
    window.dispatchEvent(new Event("allow-camera"));
  });
  await expect(page.locator("body")).toHaveAttribute("data-stopped", "ended");
  await expect(page.getByTestId("camera-scan")).toHaveCount(0);
});

test("the recovery camera alone arms the idle lock on an empty form", async ({ page }) => {
  await page.clock.install();
  await recoveryCamera(page);
  // A permission request is recorded before video.play() settles. Advance
  // time only once a real canvas frame is pending in the synthetic reader.
  const body = page.locator("body");
  await expect(body).toHaveAttribute("data-frame", "held");
  // Let the app's one-second interval sample the wall deadline normally.
  // Fast-forwarding live canvas and scanner intervals can rewind the test
  // clock after the warning tick, leaving the next tick minutes away.
  const startTime = await page.evaluate(() => Date.now());
  await page.clock.setSystemTime(startTime + 280_000);
  await expect(page.getByTestId("camera-scan").getByRole("button", { name: "Keep open" })).toBeVisible();
  await expect(body).not.toHaveAttribute("data-stopped", "ended");
  await page.clock.setSystemTime(startTime + 305_000);
  expect(await page.evaluate(() => Date.now())).toBeGreaterThanOrEqual(startTime + 300_000);
  await expect(body).toHaveAttribute("data-stopped", "ended");
  await expect(page.getByTestId("camera-scan")).toHaveCount(0);
  await page.evaluate(() => window.dispatchEvent(new Event("release-frame")));
  await expect(body).toHaveAttribute("data-frame", "cleared");
});

test("a short tab switch masks the password and seed words and retains the draft", async ({ page }) => {
  await start(page);
  await button(page, "Seed phrase").click();
  await grid(page).first().fill("view");
  await password(page).fill(STRONG_PASSWORD);
  await button(page, "Show password").click();
  await button(page, "Show secret text").click();
  await expect(password(page)).toHaveAttribute("type", "text");
  await expect(grid(page).first()).not.toHaveClass(/blur-xs/);
  await visibility(page, true);
  await visibility(page, false);
  await expect(password(page)).toHaveAttribute("type", "password");
  await expect(password(page)).toHaveValue(STRONG_PASSWORD);
  await expect(grid(page).first()).toHaveClass(/blur-xs/);
  await expect(grid(page).first()).toHaveValue("view");
  await expect(button(page, "Show secret text")).toHaveAttribute("aria-pressed", "false");
});

test("a revealed text draft is masked without a filter animation", async ({ page }) => {
  await start(page);
  await useTextMode(page);
  const text = visible(page.getByPlaceholder("Enter text to encrypt"));
  await text.fill("public draft");
  await button(page, "Show secret text").click();
  await expect(text).not.toHaveClass(/blur-xs/);
  await visibility(page, true);
  await visibility(page, false);
  await expect(text).toHaveClass(/blur-xs/);
  await expect(text).not.toHaveCSS("transition-property", /filter|all/);
  await expect(text).toHaveValue("public draft");
});

test("a focused word and its suggestions do not reappear until editing resumes", async ({ page }) => {
  await start(page);
  await button(page, "Seed phrase").click();
  await expect(button(page, "Pick words")).toBeEnabled();
  const word = grid(page).first();
  await word.fill("le");
  await expect(word).toHaveAttribute("aria-expanded", "true");
  await visibility(page, true);
  await visibility(page, false);
  await expect(word).toHaveClass(/blur-xs/);
  await expect(word).toHaveAttribute("aria-expanded", "false");
  await expect(word).toHaveValue("le");
  await expect(word).toBeFocused();
  await page.keyboard.press("ArrowLeft");
  await expect(word).toHaveAttribute("aria-expanded", "true");
  await visibility(page, true);
  await visibility(page, false);
  await expect(word).toHaveClass(/blur-xs/);
  await word.click();
  await expect(word).not.toHaveClass(/blur-xs/);
  await expect(word).toHaveAttribute("aria-expanded", "true");
});

test("a tab switch masks recovered text and removes both decrypted QR canvases", async ({ page }) => {
  await start(page);
  await useTextMode(page);
  const phrase = phraseFromEntropy(Buffer.alloc(16, 0x7f)).join(" ");
  const container = await encryptText(page, phrase, STRONG_PASSWORD);
  expect(await decryptText(page, container, STRONG_PASSWORD)).toBe(phrase);
  await button(page, "Show decrypted text").click();
  const output = visible(page.locator("#output-text"));
  await expect(output).not.toHaveClass(/blur-xs/);
  await visible(page.getByTitle("Show SeedQR")).click();
  await button(page, "Reveal QR").click();
  const codes = page.getByRole("dialog").locator("canvas");
  await expect(codes).toHaveCount(2);
  await visibility(page, true);
  await visibility(page, false);
  await expect(codes).toHaveCount(0);
  await expect(button(page, "Reveal QR")).toBeEnabled();
  await expect(button(page, "Download PNG")).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(output).toHaveClass(/blur-xs/);
  await expect(output).toHaveValue(phrase);
});

test("turning the wall clock back cannot extend the seed lock or its warning", async ({ page }) => {
  await page.clock.install();
  await start(page);
  await button(page, "Seed phrase").click();
  await grid(page).first().fill("view");
  await password(page).fill(STRONG_PASSWORD);
  await adjustWallClock(page, -120_000);
  await page.clock.fastForward("04:40");
  await expect(visible(page.getByRole("button", { name: /Keep open/i }))).toBeVisible();
  await page.clock.fastForward("00:25");
  await expect(grid(page).first()).toHaveValue("");
  await expect(password(page)).toHaveValue("");
});

test("a first interaction after suspension cannot renew an expired session", async ({ page }) => {
  await page.clock.install();
  await start(page);
  await password(page).fill(STRONG_PASSWORD);
  await expect(password(page)).toHaveAttribute("aria-describedby", "password-feedback");
  await page.clock.pauseAt(await page.evaluate(() => Date.now()) + 1000);
  await adjustWallClock(page, 360_000);
  await page.keyboard.press("Shift");
  await expect(password(page)).toHaveValue("");
});

test("return from suspension checks wall time even with a paused timer", async ({ page }) => {
  await page.clock.install();
  await start(page);
  await password(page).fill(STRONG_PASSWORD);
  await expect(password(page)).toHaveAttribute("aria-describedby", "password-feedback");
  await visibility(page, true);
  await page.clock.pauseAt(await page.evaluate(() => Date.now()) + 1000);
  await adjustWallClock(page, 360_000);
  await expect(password(page)).toHaveValue(STRONG_PASSWORD);
  await visibility(page, false);
  await expect(password(page)).toHaveValue("");
});

// Never read or change the system clipboard.
async function mockClipboard(page: Page) {
  await page.evaluate(() => {
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: {
      async writeText(text: string) {
        if (document.hidden && !text) throw new DOMException("No focus", "NotAllowedError");
        document.body.dataset.writes = (document.body.dataset.writes ?? "") + (text ? "+" : "-");
      },
    } });
  });
  await password(page).fill(STRONG_PASSWORD);
  await button(page, "Copy").click();
  await expect(page.locator("body")).toHaveAttribute("data-writes", "+");
}

test("the clipboard notice describes a retry and watches for its success", async ({ page }) => {
  await page.clock.install();
  await start(page);
  await mockClipboard(page);
  await expect(visible(page.getByText(/try to clear the clipboard in 60 seconds/i))).toContainText("clipboard history");
  await expect(page.getByText(/Clear attempt in/i)).toBeVisible();
  await visibility(page, true);
  await page.clock.fastForward("01:05");
  await expect(page.getByText(/could not be cleared/i)).toBeVisible();
  await expect(button(page, "Clear now")).toBeEnabled();
  await expect(page.locator("body")).toHaveAttribute("data-writes", "+");
  await visibility(page, false);
  await expect(page.locator("body")).toHaveAttribute("data-writes", "+-");
  await expect(page.getByText(/could not be cleared/i)).toHaveCount(0);
});

test("turning the wall clock back does not extend the clipboard minute", async ({ page }) => {
  await page.clock.install();
  await start(page);
  await mockClipboard(page);
  await adjustWallClock(page, -120_000);
  await page.clock.fastForward("00:50");
  await expect(page.locator("body")).toHaveAttribute("data-writes", "+");
  await page.clock.fastForward("00:15");
  await expect(page.locator("body")).toHaveAttribute("data-writes", "+-");
});

test("a suspended clipboard countdown checks on return before the next tick", async ({ page }) => {
  await page.clock.install();
  await start(page);
  await mockClipboard(page);
  await visibility(page, true);
  await page.clock.pauseAt(await page.evaluate(() => Date.now()) + 1000);
  await adjustWallClock(page, 65_000);
  await visibility(page, false);
  await expect(page.locator("body")).toHaveAttribute("data-writes", "+-");
  await page.clock.fastForward("00:05");
  await expect(page.locator("body")).toHaveAttribute("data-writes", "+-");
});

test("Audio drops a secret file selected without a password on idle and on hide", async ({ page }) => {
  await page.clock.install();
  await start(page);
  await visible(page.getByRole("tab", { name: "Audio" })).click();
  await page.getByRole("group", { name: "Secret to pack" }).getByRole("button", { name: "File" }).click();
  const input = page.locator("#audio-secret-file-input");
  const select = async () => {
    await input.setInputFiles({ name: "sample.txt", mimeType: "text/plain", buffer: Buffer.from("public") });
    await expect(page.getByText("sample.txt", { exact: true })).toBeVisible();
  };
  await select();
  await page.clock.fastForward("05:05");
  await expect(page.getByText("Choose a file to hide")).toBeVisible();
  await expect(input).toHaveValue("");
  await select();
  await visibility(page, true);
  await visibility(page, false);
  await expect(page.getByText("Choose a file to hide")).toBeVisible();
  await expect(input).toHaveValue("");
});

test("Audio's idle lock also survives a backwards clock change", async ({ page }) => {
  await page.clock.install();
  await start(page);
  await visible(page.getByRole("tab", { name: "Audio" })).click();
  const secret = page.locator("#audio-secret-text");
  await secret.fill("public sample");
  await adjustWallClock(page, -120_000);
  await page.clock.fastForward("05:05");
  await expect(secret).toHaveValue("");
});

for (const action of ["Pick words", "Import SeedQR"] as const) {
  test(`Keep open stays reachable inside ${action} at 320px`, async ({ page }) => {
    await page.setViewportSize({ width: 320, height: 568 });
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.clock.install();
    await start(page);
    await button(page, "Seed phrase").click();
    await grid(page).first().fill("view");
    await button(page, action).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toBeVisible();
    await page.clock.fastForward("04:40");
    const keep = dialog.getByRole("button", { name: "Keep open" });
    await expect(keep).toBeInViewport({ ratio: 1 });
    await expect(dialog.getByRole("alert")).toContainText("Keep open");
    expect(await dialog.evaluate(d => d.scrollWidth <= d.clientWidth)).toBe(true);
    const close = dialog.getByRole("button", { name: action === "Pick words" ? "Back to grid" : "Cancel" });
    await close.scrollIntoViewIfNeeded();
    await expect(close).toBeInViewport({ ratio: 1 });
    await expect(keep).toBeInViewport({ ratio: 1 });
    expect(await close.evaluate(b => {
      const r = b.getBoundingClientRect();
      return b.contains(document.elementFromPoint(r.left + r.width / 2, r.bottom - 2));
    })).toBe(true);
    await keep.click();
    await expect(keep).toHaveCount(0);
    await page.clock.fastForward("00:35");
    await expect(dialog).toBeVisible();
    await expect(grid(page).first()).toHaveValue("view");
    await page.clock.fastForward("04:30");
    await expect(dialog).toHaveCount(0);
    await expect(grid(page).first()).toHaveValue("");
  });
}

// Synthetic cancellation tests the request even if a browser suppresses
// the prompt. Neither the event nor the guard receives backup data.
const asksToStay = (page: Page) => page.evaluate(() =>
  !window.dispatchEvent(new Event("beforeunload", { cancelable: true }))
);

test("only the unsaved output requests a leave warning, including from another panel", async ({ page }) => {
  await start(page);
  await useTextMode(page);
  expect(await asksToStay(page)).toBe(false);
  const original = await encryptText(page, "Public sample for a reload test.", STRONG_PASSWORD);
  const backup = visible(page.locator("#output-text"));
  expect(await asksToStay(page)).toBe(true);
  await visible(page.getByRole("tab", { name: "Decrypt" })).click();
  expect(await asksToStay(page)).toBe(true);
  await visible(page.getByRole("tab", { name: "Encrypt" })).click();
  await expect(backup).toHaveValue(original);
  const download = page.waitForEvent("download");
  await visible(page.getByRole("button", { name: /Download \.keym/ })).click();
  expect(await (await download).failure()).toBeNull();
  expect(await asksToStay(page)).toBe(false);
});

test("one-time shares alone still ask before leaving after a file download", async ({ page }) => {
  await start(page);
  await selectCrypto(page, "pbkdf2", "aes");
  await visible(page.getByRole("switch", { name: "Recovery shares" })).click();
  await page.locator("#encrypt-file").setInputFiles({
    name: "sample.txt", mimeType: "text/plain", buffer: Buffer.from("Synthetic example"),
  });
  await password(page).fill(STRONG_PASSWORD);
  expect(await asksToStay(page)).toBe(false);
  const download = page.waitForEvent("download");
  await button(page, "Encrypt File").click();
  expect(await (await download).failure()).toBeNull();
  const shares = page.getByRole("dialog").getByRole("button", { name: "I have saved these shares" });
  await expect(shares).toBeVisible();
  expect(await asksToStay(page)).toBe(true);
  await shares.click();
  expect(await asksToStay(page)).toBe(false);
});
