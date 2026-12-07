import { test, expect, type Page } from "@playwright/test";
import { visible, useTextMode, encryptText, decryptText, ARMOR_PREFIXES, STRONG_PASSWORD } from "./helpers";

/**
 * Pressing the input pill that is already pressed is not a switch, and must not
 * be treated as one.
 *
 * `handleInputTypeChange` had no same-type early return. It bumped the
 * operation sequence and terminated the crypto worker, then emptied the output
 * box and, on the Encrypt tab, cleared the receipt and the created backup. After
 * a Text seal the container on screen is the page's only copy (the text box and
 * the password were cleared by the seal), so one click on the highlighted Text
 * pill erased it with no warning, and the same click during a derivation
 * silently aborted the seal or the unlock.
 *
 * Only the Seed phrase pill had a same-type guard. A press on a different pill
 * is a real switch and is deliberately left alone here: what a real switch
 * should do to an unsaved backup is a design decision, not covered by this file.
 *
 * Secrets are synthetic and built in code.
 */

const SECRET = `note-${"x".repeat(12)}-for-the-pill-click-spec`;

const pill = (page: Page, name: "File" | "Text" | "Seed phrase") =>
  visible(page.getByRole("button", { name, exact: true }));
const receipt = (page: Page) => page.getByTestId("seal-receipt");
const outputValue = (page: Page) =>
  page.evaluate(() => (document.querySelector("#output-text") as HTMLTextAreaElement | null)?.value ?? "");

test.beforeEach(async ({ page }) => {
  await page.goto("/");
});

test("clicking the already-selected Text pill after a seal keeps the container and the receipt", async ({ page }) => {
  await useTextMode(page);
  const container = await encryptText(page, SECRET, STRONG_PASSWORD);
  await expect(receipt(page)).toBeVisible();
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");

  await pill(page, "Text").click();

  await expect(receipt(page), "the receipt went with a click that switched nothing").toBeVisible();
  expect(await outputValue(page), "the only copy of the container was erased").toBe(container);
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");
});

test("clicking the already-selected Seed phrase pill after a seal keeps the container and the receipt", async ({ page }) => {
  await pill(page, "Seed phrase").click();
  await expect(page.getByTestId("seed-grid")).toBeVisible();
  // Twelve synthetic words from the wordlist's own ends; not a wallet.
  const words = [...Array.from({ length: 11 }, () => "abandon"), "about"];
  for (const [i, w] of words.entries()) {
    const cellEl = visible(page.getByRole("combobox", { name: `Word ${i + 1}`, exact: true }));
    await cellEl.fill(w);
  }
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Encrypt Text$/i })).click();
  await page.waitForFunction(
    (prefixes: readonly string[]) => {
      const v = (document.querySelector("#output-text") as HTMLTextAreaElement | null)?.value;
      return !!v && prefixes.some((p) => v.startsWith(p));
    },
    ARMOR_PREFIXES,
    { timeout: 90_000 },
  );
  const container = await outputValue(page);

  await pill(page, "Seed phrase").click();

  await expect(receipt(page)).toBeVisible();
  expect(await outputValue(page)).toBe(container);
});

test("clicking the already-selected File pill after a seal keeps the receipt", async ({ page }) => {
  await page.locator("#encrypt-file").setInputFiles({
    name: "scan.bin",
    mimeType: "application/octet-stream",
    buffer: Buffer.from("pretend this is a file worth keeping"),
  });
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Encrypt File$/i })).click();
  await expect(receipt(page)).toBeVisible({ timeout: 90_000 });
  await expect(pill(page, "File")).toHaveAttribute("aria-pressed", "true");

  await pill(page, "File").click();

  await expect(receipt(page), "the receipt went with a click that switched nothing").toBeVisible();
});

test("clicking the already-selected Text pill on the Decrypt tab keeps the decrypted text", async ({ page }) => {
  await useTextMode(page);
  const container = await encryptText(page, SECRET, STRONG_PASSWORD);
  expect(await decryptText(page, container, STRONG_PASSWORD)).toBe(SECRET);

  await pill(page, "Text").click();

  expect(await outputValue(page), "the decrypted text was cleared by a click that switched nothing").toBe(SECRET);
});

test("clicking the already-selected pill during a seal does not cancel it", async ({ page, browserName }) => {
  test.skip(browserName !== "chromium", "window timings measured on Chromium only");
  await useTextMode(page);
  // The same cost async-guard.spec.ts uses to hold a derivation open.
  const advanced = visible(page.getByRole("button", { name: /^Advanced/ }));
  if ((await advanced.getAttribute("aria-expanded")) !== "true") await advanced.click();
  await visible(page.getByRole("button").filter({ hasText: "Argon2id" })).click();
  await visible(page.getByRole("slider", { name: "Argon2id time cost" })).fill("10");
  await visible(page.getByRole("slider", { name: "Argon2id memory" })).fill("128");
  await expect(visible(page.getByText("Argon2id(128 MiB, t=10,"))).toBeVisible();
  await visible(page.getByPlaceholder("Enter text to encrypt")).fill(SECRET);
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);

  const started = Date.now();
  void visible(page.getByRole("button", { name: /^Encrypt Text$/i })).click().catch(() => {});
  await expect(
    page.locator(".animate-spin").first(),
    "the seal was not in flight, so the click below proves nothing",
  ).toBeVisible({ timeout: 20_000 });

  await pill(page, "Text").click();
  const landedAfter = Date.now() - started;
  await expect(receipt(page), `the seal finished before the click landed (${landedAfter} ms)`).toBeHidden();

  await expect(receipt(page), "the click on the selected pill aborted the seal").toBeVisible({ timeout: 90_000 });
  const out = await outputValue(page);
  expect(ARMOR_PREFIXES.some((p) => out.startsWith(p))).toBe(true);
});

test("a genuine switch is still a switch", async ({ page }) => {
  await useTextMode(page);
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");
  await pill(page, "Seed phrase").click();
  await expect(page.getByTestId("seed-grid")).toBeVisible();
  await expect(pill(page, "Seed phrase")).toHaveAttribute("aria-pressed", "true");
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "false");
  // Seed phrase back to Text is a real switch too: the pill that was not
  // pressed becomes pressed and the grid goes.
  await pill(page, "Text").click();
  await expect(page.getByTestId("seed-grid")).toHaveCount(0);
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");
  await pill(page, "File").click();
  await expect(pill(page, "File")).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator("#encrypt-file")).toHaveCount(1);
});
