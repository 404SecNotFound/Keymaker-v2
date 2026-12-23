import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { resolve } from "node:path";
import { appReady, showFormatDetail, STRONG_PASSWORD } from "./helpers";
import { instrument, workerOps } from "./stream-helpers";
import sample from "../../src/components/encryptor/itinerary-sample.json";

test.describe("public walkthrough", () => {
  test.use({ storageState: { cookies: [], origins: [] }, serviceWorkers: "block" });

  test("play, pause, seek, replay and motion changes stay independent of a ready job", async ({ page }) => {
    await instrument(page);
    await page.goto("/");
    await appReady(page);
    await page.locator("#encrypt-file").setInputFiles({ name: "public.txt", mimeType: "text/plain", buffer: Buffer.from("sample") });
    await page.getByRole("button", { name: "Set passphrase", exact: true }).click();
    await page.getByPlaceholder("Enter a strong password").fill(STRONG_PASSWORD);
    await page.getByRole("button", { name: "Review backup", exact: true }).click();
    const ops = await workerOps(page);
    await page.clock.install();
    const disclosure = page.getByText("How encryption works", { exact: true });
    await disclosure.focus();
    await disclosure.press("Enter");
    const slider = page.getByRole("slider", { name: "Trace position" });
    await page.getByRole("button", { name: "Play sample" }).click();
    await page.clock.fastForward(7100);
    await expect(slider).toHaveAttribute("aria-valuetext", /Chapter 2 of 4, Wrap master key/);
    await page.getByRole("button", { name: "Pause sample" }).click();
    const paused = await slider.inputValue();
    await page.clock.fastForward(4000);
    await expect(slider).toHaveValue(paused);
    await slider.press("End");
    await expect(slider).toHaveAttribute("aria-valuetext", /Chapter 4.*20 of 20/);
    await page.getByRole("button", { name: "Replay sample" }).press("Enter");
    await page.clock.fastForward(11000);
    await expect(slider).toHaveAttribute("aria-valuetext", /Chapter 3/);
    await page.emulateMedia({ reducedMotion: "reduce" });
    await expect(page.getByRole("button", { name: "Play sample" })).toBeVisible();
    expect(await page.locator(".kf-trace .kc-packet").first().evaluate(el => getComputedStyle(el).animationName)).toBe("none");
    await page.getByRole("button", { name: "4. Assemble container" }).press("Enter");
    await page.getByRole("button", { name: "Play sample" }).click();
    await page.clock.fastForward(5200);
    await expect(page.getByRole("button", { name: "Replay sample" })).toBeVisible();
    await disclosure.press("Enter");
    await expect(slider).toHaveCount(0);
    expect(await workerOps(page)).toEqual(ops);
    await expect(page.getByRole("button", { name: "Encrypt & save", exact: true })).toBeEnabled();
    await expect(page.getByTestId("file-journey-scene")).toHaveAttribute("data-scene", "layers");
  });

  test("a running sample gives way to a real backup, including with reduced motion", async ({ page }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.goto("/");
    await appReady(page);
    await page.locator("#encrypt-file").setInputFiles({ name: "display.txt", mimeType: "text/plain", buffer: Buffer.from("public sample") });
    await page.getByRole("button", { name: "Set passphrase", exact: true }).press("Enter");
    await page.getByPlaceholder("Enter a strong password").fill(STRONG_PASSWORD);
    await page.getByRole("button", { name: "Review backup", exact: true }).press("Enter");
    const sample = page.getByRole("button", { name: "How encryption works" });
    await sample.press("Enter");
    await page.getByRole("button", { name: "Play sample" }).press("Enter");
    const download = page.waitForEvent("download");
    await page.getByRole("button", { name: "Encrypt & save", exact: true }).press("Enter");
    await download;
    await expect(sample).toHaveAttribute("aria-expanded", "false");
    await expect(page.locator('.kc-traces[data-state="done"]')).toHaveCount(4);
    await expect(page.locator(".kc-surge").first()).toHaveCSS("animation-name", "none");
    await expect(page.locator(".kc-packet").first()).toHaveCSS("animation-name", "none");
  });

  test("the live circuit exposes the configured paths and an accessible close-up", async ({ page }) => {
    await page.emulateMedia({ reducedMotion: "no-preference" });
    await page.goto("/");
    await appReady(page);
    const circuit = page.getByRole("region", { name: "Cryptography circuit" });
    const motion = circuit.getByRole("button", { name: "Pause circuit motion" });
    const stages = circuit.getByRole("list", { name: "Automatic circuit activity" });
    await expect(stages.getByRole("listitem")).toHaveCount(4);
    await expect(stages).toContainText("AES-256-GCM");
    await expect(circuit.locator(".kc-board").getByRole("button")).toHaveCount(0);
    await expect(circuit.locator('.kc-traces[data-state="idle"]')).toHaveCount(4);
    const sheen = circuit.locator(".kc-sheen");
    await expect(sheen).toHaveCSS("animation-play-state", "running");
    await motion.press("Enter");
    await expect(sheen).toHaveCSS("animation-play-state", "paused");
    await circuit.getByRole("button", { name: "Resume circuit motion" }).press("Enter");
    await expect(sheen).toHaveCSS("animation-play-state", "running");
    await expect(circuit.locator(".kc-board")).toHaveAttribute("data-stage", "-1");
    const expand = circuit.getByRole("button", { name: "Expand circuit" });
    if (await expand.count()) {
      await expand.click();
      await expect(circuit.getByRole("button", { name: "Exit full screen" })).toBeVisible();
      await circuit.getByRole("button", { name: "Exit full screen" }).click();
      await expect(expand).toBeVisible();
    }
    await expect(page.getByTestId("file-journey-scene")).toHaveAttribute("data-scene", "tray");
  });

  test("playback stays in place across chapters at phone and laptop widths", async ({ page }) => {
    await page.goto("/");
    await appReady(page);
    await page.getByText("How encryption works", { exact: true }).click();
    const controls = page.locator(".kf-playback");
    const probes = page.getByRole("group", { name: "Encryption chapters" }).getByRole("button");
    for (const width of [320, 390, 768, 1280]) {
      await page.setViewportSize({ width, height: 844 });
      const position = () => controls.evaluate(el => Math.round(el.getBoundingClientRect().top + window.scrollY));
      const top = await position();
      for (let i = 0; i < 4; i++) {
        await probes.nth(i).press("Enter");
        await expect(probes.nth(i)).toHaveAttribute("aria-pressed", "true");
        expect(await position()).toBe(top);
      }
    }
  });

  test("a missing optional sample chunk leaves the file picker usable", async ({ page }) => {
    await page.goto("/");
    await appReady(page);
    await page.route("**/_next/static/chunks/*.js", route => route.abort());
    await page.getByText("How encryption works", { exact: true }).click();
    await expect(page.getByText(/The sample could not be loaded/)).toBeVisible();
    await page.locator("#encrypt-file").setInputFiles({ name: "public.txt", mimeType: "text/plain", buffer: Buffer.from("sample") });
    await expect(page.getByTestId("file-journey-scene")).toHaveAttribute("data-scene", "selected");
    await expect(page.getByRole("button", { name: "Set passphrase", exact: true })).toBeEnabled();
  });

  test("layer selection links the public copies, their byte ranges and the four reference outcomes", async ({ page }, info) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.emulateMedia({ reducedMotion: "reduce" });
    await page.goto("/");
    await appReady(page);
    await page.getByText("How encryption works", { exact: true }).click();
    await page.getByText("Compare a sample passphrase change", { exact: true }).press("Enter");
    const panel = page.locator(".kf-trace");
    const field = panel.getByLabel("Inspect a field");
    for (const [name, id, range] of [
      ["Table MAC Recomputed", "mac", "25–56"], ["Access slot Rewrapped", "slot-0", "57–152"],
      ["Payload Unchanged", "payload", "153–200"],
    ] as const) {
      await panel.getByRole("button", { name }).press("Enter");
      await expect(field).toHaveValue(id);
      await expect(panel.locator(".kf-field-map [data-selected=true]")).toHaveAttribute("data-field", id);
      await expect(panel).toContainText(`bytes ${range}`);
    }
    await expect(panel).toContainText("All 48 bytes match.");
    await expect(panel).toContainText(sample.payloadDigest);
    await panel.screenshot({ path: info.outputPath("sample-comparison.png"), animations: "disabled" });
    const scan = await new AxeBuilder({ page }).include(".kf-trace")
      .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
    expect(scan.violations).toEqual([]);
    await field.selectOption("count");
    await expect(panel).toContainText("Slot count · bytes 24–24 · 1 B");
    for (const copy of [0, 1]) {
      for (const pass of [0, 1]) {
        await panel.getByRole("combobox", { name: /Sample copy/ }).selectOption(String(copy));
        await panel.getByRole("combobox", { name: /Sample passphrase/ }).selectOption(String(pass));
        await expect(panel.getByRole("status")).toContainText(copy === pass ? "opened" : "rejected");
      }
    }
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  });
});

test("file metadata stays within the selected version, table and actual file length", async ({ page }) => {
  await page.goto("/");
  await appReady(page);
  await page.getByRole("tab", { name: "Decrypt", exact: true }).click();
  await showFormatDetail(page);
  const picker = page.locator("#decrypt-file");
  const pane = page.getByTestId("container-inspector");
  const select = pane.getByLabel("Inspect a field");
  const bytes = Buffer.from(sample.original, "hex");
  const load = (buffer: Buffer) => picker.setInputFiles({ name: "public.keym", mimeType: "application/octet-stream", buffer });
  await load(bytes);
  await select.selectOption("payload");
  await expect(pane).toContainText("Encrypted payload · bytes 153–200 · 48 B");
  await expect(pane).toContainText("Payload range only");
  await expect(pane.locator(".kf-field-hex")).toHaveCount(0);
  // Supply an out-of-bounds table, a partial slot and a truncated tag in turn.
  for (const bad of [Buffer.from(bytes), bytes.subarray(0, 152), bytes.subarray(0, 168)]) {
    if (bad.length === bytes.length) bad[24] = 255;
    await load(bad);
    await expect(pane).toContainText("No byte ranges are available");
    await expect(select).toHaveCount(0);
    await expect(pane.getByTestId("inspector-byte-map")).toHaveCount(0);
  }
  await picker.setInputFiles(resolve("scripts/fixtures/keymaker/v2-argon2id-chained.keym"));
  await select.selectOption("slot-0");
  await expect(pane).toContainText("Access slot 1 · bytes 9–120 · 112 B");
  await expect(select.getByRole("option", { name: "Slot-table MAC" })).toHaveCount(0);
  await picker.setInputFiles(resolve("scripts/fixtures/keymaker/v4-pbkdf2-aes256gcm.keym"));
  await select.selectOption("mac");
  await expect(pane).toContainText("Slot-table MAC · bytes 25–56 · 32 B");
  await expect(pane.getByTestId("inspector-hex")).toContainText("Observed · bytes 25–40");
});
