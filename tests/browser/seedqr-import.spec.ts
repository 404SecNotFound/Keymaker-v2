import { test, expect, type Page } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { button, grid, start, verifySeedBackup } from "./seed-flow";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { QRCodeSVG } from "qrcode.react";
import { decryptText, STRONG_PASSWORD, useTextMode, visible } from "./helpers";
import { WORDLIST, phraseFromEntropy } from "./seed-synthetic";
import { compactBytes, compactSymbols } from "./compact-symbols";

// Synthetic inputs only, including the camera. Run the same spec on either
// production build. The standalone file must work with HTTP(S) blocked.
const dialog = (page: Page) => page.getByRole("dialog", { name: "Import SeedQR" });
const open = async (page: Page) => {
  await button(page, "Import SeedQR").click();
  await expect(dialog(page)).toBeVisible();
};
const standard = (words: string[]) => words.map(w => WORDLIST.indexOf(w).toString().padStart(4, "0")).join("");
const wordsFor = (size: number) => phraseFromEntropy(Buffer.alloc(size, 0x7f));

async function enter(page: Page, guided = false) {
  await start(page, guided);
  await button(page, "Seed phrase").click();
  await open(page);
}

// Text symbols use the application's pinned encoder. Compact symbols are
// fixed matrices with non-text bytes. Both are actual PNGs decoded by jsQR.
async function png(page: Page, value: string | string[], twice = false) {
  const symbol = typeof value === "string"
    ? renderToStaticMarkup(createElement(QRCodeSVG, { value, size: 396, marginSize: 4 }))
    : value;
  const data = await page.evaluate(async ({ symbol, twice }) => {
    const canvas = document.createElement("canvas");
    const side = typeof symbol === "string" ? 396 : (symbol.length + 8) * 12;
    canvas.width = twice ? side * 2 : side;
    canvas.height = side;
    const c = canvas.getContext("2d")!;
    c.fillStyle = "white";
    c.fillRect(0, 0, canvas.width, side);
    if (typeof symbol === "string") {
      const img = new Image();
      img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(symbol.replace("<svg ", '<svg xmlns="http://www.w3.org/2000/svg" '));
      await img.decode();
      c.drawImage(img, 0, 0);
    } else {
      c.fillStyle = "black";
      symbol.forEach((row, y) => [...row].forEach((bit, x) => {
        if (bit === "1") c.fillRect(48 + 12 * x, 48 + 12 * y, 12, 12);
      }));
    }
    if (twice) c.drawImage(canvas, side, 0);
    return canvas.toDataURL().split(",")[1]!;
  }, { symbol, twice });
  return Buffer.from(data, "base64");
}

async function upload(page: Page, buffer: Buffer) {
  await page.getByTestId("seedqr-image").setInputFiles({
    name: "private-fixture-name.png", mimeType: "image/png", buffer,
  });
}

async function checkGrid(page: Page, words: string[], compact = false) {
  await expect(dialog(page)).toHaveCount(0);
  await expect(grid(page)).toHaveCount(words.length);
  expect(await grid(page).evaluateAll(nodes => nodes.map(n => (n as HTMLInputElement).value))).toEqual(words);
  await expect(page.getByTestId("seed-grid-status")).toContainText(compact ? "Checksum generated from Compact" : "Checksum matches");
  await expect(page.getByTestId("seed-grid").locator("input.blur-xs")).toHaveCount(words.length);
}

test("the red warning precedes seed entry and remains in the import dialog", async ({ page }) => {
  await start(page);
  const warning = page.getByTestId("seed-device-warning");
  await expect(warning).toHaveCount(0);
  await button(page, "Seed phrase").click();
  await expect(warning).toBeVisible();
  await expect(warning).toContainText("golden image");
  await expect(warning).toContainText("Wi-Fi and Bluetooth");
  const advice = /Warning.*air-gapped computer.*golden image/;
  await expect(button(page, "Import SeedQR")).toHaveAccessibleDescription(advice);
  await expect(page.getByTestId("seed-grid")).toHaveAccessibleDescription(advice);
  const bottom = await warning.evaluate(el => el.getBoundingClientRect().bottom);
  expect(await button(page, "Import SeedQR").evaluate(el => el.getBoundingClientRect().top)).toBeGreaterThanOrEqual(bottom);
  expect(await grid(page).first().evaluate(el => el.getBoundingClientRect().top)).toBeGreaterThanOrEqual(bottom);
  const red = await warning.evaluate(el => {
    const probe = document.createElement("span");
    probe.style.color = "var(--color-destructive)";
    document.body.appendChild(probe);
    const color = getComputedStyle(probe).color;
    probe.remove();
    return color;
  });
  await expect(warning).toHaveCSS("color", red);
  await open(page);
  await expect(dialog(page)).toHaveAccessibleDescription(advice);
  await expect(dialog(page).getByTestId("seed-device-warning")).toHaveCSS("color", red);
  await page.getByRole("radio", { name: "Compact" }).check();
  await expect(dialog(page).getByTestId("seed-device-warning")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(button(page, "Import SeedQR")).toBeFocused();
  await useTextMode(page);
  await expect(warning).toHaveCount(0);
});

test("all five Standard lengths, deliberate replacement, hidden by default and wiped", async ({ page }) => {
  await enter(page);
  for (const length of [16, 20, 24, 28, 32]) {
    const words = wordsFor(length);
    if (length !== 16) {
      await button(page, "Show secret text").click();
      await open(page);
    }
    await upload(page, await png(page, standard(words)));
    const submit = button(page, (length === 16 ? "Use " : "Replace with ") + words.length + " words");
    await expect(submit).toBeFocused();
    await expect(dialog(page)).not.toContainText(words[0]!);
    await expect(dialog(page)).toContainText("checksum matches");
    await submit.press("Enter");
    await checkGrid(page, words);
  }
  await visible(page.getByRole("button", { name: /Wipe now/i })).click();
  await expect(page.getByTestId("seed-grid").locator("input:not([value=''])")).toHaveCount(0);
  await useTextMode(page);
  await expect(visible(page.getByPlaceholder("Enter text to encrypt"))).toHaveValue("");
});

test("Compact needs explicit selection and preserves every binary bit", async ({ page, browser }, info) => {
  await enter(page);
  const confirm = page.getByTestId("seed-checksum-confirm").getByRole("checkbox");
  for (const length of [16, 32] as const) {
    const image = await png(page, compactSymbols[length]);
    const words = phraseFromEntropy(compactBytes(length));
    if (length === 32) await open(page);
    await upload(page, image);
    await expect(dialog(page).getByRole("alert")).toContainText("Standard SeedQR");
    await page.getByRole("radio", { name: "Compact" }).check();
    await upload(page, image);
    await expect(dialog(page)).toContainText("no checksum to verify");
    await button(page, length === 16 ? "Use 12 words" : "Replace with 24 words").click();
    await checkGrid(page, words, true);
    await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
    await expect(confirm).toHaveAccessibleName(/I compared all .* words/);
    await expect(confirm).not.toBeChecked();
    await expect(button(page, "Encrypt Text")).toBeDisabled();
    await confirm.press("Space");
    await expect(button(page, "Encrypt Text")).toBeEnabled();
  }
  const expected = Buffer.from(phraseFromEntropy(compactBytes(32)).join(" "));
  await verifySeedBackup(page, browser, info, "compact", expected);
});

test("Compact comparison is bound to this import, even after edit, undo and editor changes", async ({ page }) => {
  await enter(page);
  const image = await png(page, compactSymbols[16]);
  const words = phraseFromEntropy(compactBytes(16));
  const confirm = page.getByTestId("seed-checksum-confirm").getByRole("checkbox");
  const encrypt = button(page, "Encrypt Text");
  for (const action of ["Use 12 words", "Replace with 12 words"]) {
    if (action.startsWith("Replace")) await open(page);
    await page.getByRole("radio", { name: "Compact" }).check();
    await upload(page, image);
    await button(page, action).click();
    await checkGrid(page, words, true);
    await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
    await expect(confirm).not.toBeChecked();
    await expect(encrypt).toBeDisabled();
    await confirm.check();
    await expect(encrypt).toBeEnabled();
  }
  await grid(page).first().fill("");
  await grid(page).first().fill(words[0]!);
  await grid(page).first().blur();
  await expect(confirm).not.toBeChecked();
  await expect(encrypt).toBeDisabled();
  await confirm.check();
  await useTextMode(page);
  await expect(visible(page.getByPlaceholder("Enter text to encrypt"))).toHaveAccessibleDescription(/Return to Seed phrase/);
  await expect(encrypt).toHaveAccessibleDescription(/Return to Seed phrase/);
  await expect(encrypt).toBeDisabled();
  await visible(page.getByPlaceholder("Enter a strong password")).press("Enter");
  await expect(page.locator("#output-text")).toHaveCount(0);
  await button(page, "Seed phrase").click();
  await expect(confirm).not.toBeChecked();
  await expect(encrypt).toBeDisabled();
  await confirm.check();
  await open(page);
  await upload(page, await png(page, standard(words)));
  await button(page, "Replace with 12 words").click();
  await checkGrid(page, words);
  await expect(confirm).toHaveCount(0);
  await expect(encrypt).toBeEnabled();
});

test("guided Compact comparison works by keyboard at 320px and resets on wipe", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 568 });
  await page.emulateMedia({ reducedMotion: "reduce" });
  await enter(page, true);
  await page.getByRole("radio", { name: "Compact" }).check();
  await upload(page, await png(page, compactSymbols[16]));
  await button(page, "Use 12 words").press("Enter");
  const next = page.getByTestId("guide-nav").getByRole("button", { name: "Next" });
  const confirm = page.getByTestId("seed-checksum-confirm").getByRole("checkbox");
  await expect(confirm).toBeVisible();
  await expect(next).toBeDisabled();
  await confirm.press("Space");
  await expect(next).toBeEnabled();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
  await visible(page.getByRole("button", { name: /Wipe now/i })).click();
  await expect(confirm).toHaveCount(0);
  await expect(next).toBeDisabled();
  await expect(grid(page).first()).toHaveValue("");
});

test("bad checksums, malformed codes and non-seed images leave the current entry alone", async ({ page }) => {
  await start(page);
  await button(page, "Seed phrase").click();
  await grid(page).first().fill("legal");
  await open(page);
  const valid = standard(phraseFromEntropy(Buffer.alloc(16)));
  for (const [content, message] of [
    ["0".repeat(48), "checksum does not match"],
    ["2048" + valid.slice(4), "outside the English"],
    [valid.slice(1), "Standard SeedQR"],
    [valid + "\n", "Standard SeedQR"],
    ["keym2:synthetic", "Standard SeedQR"],
    ["KMPART2:1/2:synthetic", "Standard SeedQR"],
    ["KMSHARE2:synthetic", "Standard SeedQR"],
  ] as const) {
    await upload(page, await png(page, content));
    await expect(dialog(page).getByRole("alert")).toContainText(message);
    await expect(dialog(page)).not.toContainText(content);
    await expect(dialog(page).getByRole("button", { name: /Replace/ })).toHaveCount(0);
  }
  await upload(page, Buffer.from("not a PNG"));
  await expect(dialog(page).getByRole("alert")).toContainText("Could not read");
  await expect(dialog(page)).not.toContainText("private-fixture-name");
  await upload(page, await png(page, valid, true));
  await expect(dialog(page).getByRole("alert")).toContainText(/one code|No QR/);
  await page.getByRole("radio", { name: "Compact" }).check();
  await upload(page, await png(page, "ordinary message"));
  await expect(dialog(page).getByRole("alert")).toContainText("looks like text");
  await page.getByRole("radio", { name: "Standard" }).check();
  await upload(page, await png(page, valid));
  await expect(button(page, "Replace with 12 words")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(button(page, "Import SeedQR")).toBeFocused();
  await expect(grid(page).first()).toHaveValue("legal");
  await expect(grid(page).nth(1)).toHaveValue("");
  await expect(page.getByTestId("seed-checksum-confirm")).toHaveCount(0);
});

test("guided import at 320px works with the keyboard and reduced motion", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 568 });
  await page.emulateMedia({ reducedMotion: "reduce" });
  await enter(page, true);
  const fits = () => dialog(page).evaluate(el => el.scrollWidth <= el.clientWidth + 1);
  expect(await fits()).toBe(true);
  const chooser = page.waitForEvent("filechooser");
  await button(page, "Choose image").press("Enter");
  const words = wordsFor(16);
  await (await chooser).setFiles({ name: "test.png", mimeType: "image/png", buffer: await png(page, standard(words)) });
  await expect(button(page, "Use 12 words")).toBeFocused();
  expect(await fits()).toBe(true);
  await page.keyboard.press("Enter");
  await checkGrid(page, words);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1)).toBe(true);
});

test("a late image after pagehide and a pending confirmation after wipe are discarded", async ({ page }) => {
  await enter(page);
  const image = await png(page, standard(wordsFor(16)));
  await page.evaluate(() => {
    const create = window.createImageBitmap.bind(window);
    window.createImageBitmap = async (source: ImageBitmapSource) => {
      const bitmap = await create(source);
      document.body.dataset.waiting = "yes";
      await new Promise<void>(resolve => addEventListener("resume-image", () => resolve(), { once: true }));
      window.createImageBitmap = create;
      return bitmap;
    };
  });
  await upload(page, image);
  await expect(page.locator("body")).toHaveAttribute("data-waiting", "yes");
  await page.evaluate(() => window.dispatchEvent(new Event("pagehide")));
  await expect(dialog(page)).toHaveCount(0);
  await page.evaluate(() => window.dispatchEvent(new Event("resume-image")));
  await open(page);
  await upload(page, image);
  await expect(button(page, "Use 12 words")).toBeVisible();
  await page.keyboard.press("ControlOrMeta+k");
  await page.getByRole("combobox", { name: "Filter commands" }).fill("wipe");
  await page.getByRole("option", { name: /Wipe now/ }).click();
  await expect(dialog(page)).toHaveCount(0);
  await open(page);
  await expect(button(page, "Choose image")).toBeVisible();
  await button(page, "Cancel").click();
  await expect(grid(page).first()).toHaveValue("");
});


test("a simulated camera stops on confirmation and a denied camera allows image retry", async ({ page }) => {
  await page.addInitScript(() => {
    // Never request the real camera. The video plays frames of a synthetic PNG.
    Object.defineProperty(navigator, "mediaDevices", { configurable: true, value: {
      async getUserMedia() {
        if (document.body.dataset.stopped) throw new DOMException("test denial", "NotAllowedError");
        const canvas = document.createElement("canvas");
        canvas.width = canvas.height = 396;
        const image = new Image();
        image.src = document.body.dataset.testSymbol!;
        await image.decode();
        const stream = canvas.captureStream(10);
        const id = setInterval(() => canvas.getContext("2d")!.drawImage(image, 0, 0), 50);
        const track = stream.getVideoTracks()[0]!;
        const stop = track.stop.bind(track);
        track.stop = () => {
          stop();
          clearInterval(id);
          document.body.dataset.stopped = track.readyState;
        };
        return stream;
      },
    } });
  });
  await enter(page);
  const words = wordsFor(16);
  const image = await png(page, standard(words));
  await page.evaluate(url => { document.body.dataset.testSymbol = url; }, "data:image/png;base64," + image.toString("base64"));
  await button(page, "Scan with camera").click();
  await expect(button(page, "Use 12 words")).toBeVisible({ timeout: 12_000 });
  await expect(page.locator("body")).toHaveAttribute("data-stopped", "ended");
  await button(page, "Cancel").click();
  await open(page);
  await button(page, "Scan with camera").click();
  await expect(dialog(page).getByRole("alert")).toContainText("not allowed");
  await button(page, "Back to import").click();
  await upload(page, image);
  await button(page, "Use 12 words").click();
  await checkGrid(page, words);
});

test("exported PNG imports, seals, verifies the saved .keym and restores in a clean session", async ({ page, browser }, info) => {
  const words = wordsFor(16);
  const expected = Buffer.from(words.join(" "));
  // First take the app's own gated PNG back out of a recovered sample.
  await start(page);
  await useTextMode(page);
  await visible(page.getByPlaceholder("Enter text to encrypt")).fill(expected.toString());
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await button(page, "Encrypt Text").click();
  const output = visible(page.locator("#output-text"));
  await expect(output).toHaveValue(/^keym2:/);
  expect(await decryptText(page, await output.inputValue(), STRONG_PASSWORD)).toEqual(expected.toString());
  await visible(page.getByTitle("Show SeedQR")).click();
  await button(page, "Reveal QR").click();
  const pngPending = page.waitForEvent("download");
  await button(page, "Download PNG").click();
  const exported = await pngPending;
  expect(exported.suggestedFilename()).toBe("keymaker-seedqr.png");
  const source = await readFile(await exported.path());
  await page.close();

  const seal = await browser.newPage();
  try {
    await enter(seal);
    await upload(seal, source);
    await button(seal, "Use 12 words").click();
    await checkGrid(seal, words);
    await verifySeedBackup(seal, browser, info, "qr", expected);
  } finally {
    await seal.close();
  }
});

test("reimporting the same words keeps the grid usable and replaces the pre-grid text", async ({ page }) => {
  await start(page);
  const words = wordsFor(16);
  await useTextMode(page);
  const text = visible(page.getByPlaceholder("Enter text to encrypt"));
  await text.fill(words.join("  ").toUpperCase());
  await button(page, "Seed phrase").click();
  await expect(page.getByTestId("seed-grid-status")).toContainText("Checksum matches");
  await open(page);
  await upload(page, await png(page, standard(words)));
  await button(page, "Replace with 12 words").click();
  await expect(page.getByTestId("seed-grid-status")).toContainText("Checksum matches", { timeout: 5_000 });
  await useTextMode(page);
  await expect(text).toHaveValue(words.join(" "));
});

test("digest refusal clears borrowed entropy and scratch pixels without echoing a payload", async ({ page }) => {
  await enter(page);
  await page.getByRole("radio", { name: "Compact" }).check();
  const symbol = await png(page, compactSymbols[16]);
  const observed = await page.evaluateHandle(() => {
    const arrays: Array<Uint8Array | Uint8ClampedArray> = [];
    const draw = CanvasRenderingContext2D.prototype.getImageData;
    CanvasRenderingContext2D.prototype.getImageData = function (...args: Parameters<typeof draw>) {
      const data = draw.apply(this, args);
      if (data.width === 348 && data.height === 348) arrays.push(data.data);
      return data;
    };
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async (algorithm, data) => {
      if (data instanceof Uint8Array && data.byteLength === 16) {
        arrays.push(data);
        throw new Error("private test marker");
      }
      return digest(algorithm, data);
    };
    return arrays;
  });
  await upload(page, symbol);
  await expect(dialog(page).getByRole("alert")).toContainText("Could not read");
  await expect(dialog(page)).not.toContainText("private test marker");
  expect(await observed.evaluate(arrays => arrays.map(a => [a.length, a.every(v => v === 0)]))).toEqual([
    [348 * 348 * 4, true], [348 * 348 * 4, true], [16, true],
  ]);
  await observed.dispose();
  await button(page, "Cancel").click();
  await expect(grid(page).first()).toHaveValue("");
});

test("the idle lock covers pending and imported words even without a password", async ({ page }) => {
  await page.clock.install();
  await enter(page);
  const image = await png(page, standard(wordsFor(16)));
  await upload(page, image);
  await expect(button(page, "Use 12 words")).toBeVisible();
  await page.clock.fastForward("05:05");
  await expect(dialog(page)).toHaveCount(0);
  await expect(grid(page).first()).toHaveValue("");
  await open(page);
  await upload(page, image);
  await button(page, "Use 12 words").click();
  await checkGrid(page, wordsFor(16));
  await page.clock.fastForward("05:05");
  await expect(grid(page).first()).toHaveValue("");
  await useTextMode(page);
  await expect(visible(page.getByPlaceholder("Enter text to encrypt"))).toHaveValue("");
});
