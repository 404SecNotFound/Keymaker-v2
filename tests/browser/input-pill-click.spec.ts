import { test, expect, type Page } from "@playwright/test";
import { visible, useTextMode, encryptText, decryptText, ARMOR_PREFIXES, STRONG_PASSWORD, appReady } from "./helpers";
import { generatedPhrase } from "./generated-phrase";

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

/**
 * A press on the pill that is already pressed is not a switch, so the S-06
 * question must not open. Asserted first and by itself: with the question open
 * the receipt is still on screen behind it, which would pass a check that only
 * looks for the receipt. The question opens in the same commit as the press,
 * so a short wait is enough and a failure is reported at once, not after the
 * default timeout.
 */
const expectNoQuestion = (page: Page) =>
  expect(
    page.getByTestId("input-switch-dialog"),
    "the question about losing the backup opened for a press that switched nothing",
  ).toHaveCount(0, { timeout: 2_000 });

const nav = (page: Page, name: string) => visible(page.getByRole("tab", { name, exact: true }));

/** Twelve words generated for this run, checksum valid; not a wallet. */
async function sealSeed(page: Page): Promise<string> {
  await pill(page, "Seed phrase").click();
  await expect(page.getByTestId("seed-grid")).toBeVisible();
  const words = generatedPhrase();
  for (const [i, w] of words.entries()) {
    await visible(page.getByRole("combobox", { name: `Word ${i + 1}`, exact: true })).fill(w);
  }
  // A phrase the grid does not accept would make the seal below prove less.
  await expect(page.getByTestId("seed-grid-status")).toContainText("Checksum matches");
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
  return outputValue(page);
}

/** The cost async-guard.spec.ts uses to hold a derivation open. */
async function slowKdf(page: Page): Promise<void> {
  const advanced = visible(page.getByRole("button", { name: /^Advanced/ }));
  if ((await advanced.getAttribute("aria-expanded")) !== "true") await advanced.click();
  await visible(page.getByRole("button").filter({ hasText: "Argon2id" })).click();
  await visible(page.getByRole("slider", { name: "Argon2id time cost" })).fill("10");
  await visible(page.getByRole("slider", { name: "Argon2id memory" })).fill("128");
  await expect(visible(page.getByText("Argon2id(128 MiB, t=10,"))).toBeVisible();
}

/** Tools tab, then the command bar's "Set up an inheritance". */
async function inheritanceFromToolsCommandBar(page: Page): Promise<void> {
  await nav(page, "Tools").click();
  await page.keyboard.press("Control+k");
  await page.getByRole("combobox", { name: "Filter commands" }).fill("inheritance");
  await page.getByRole("option", { name: /Set up an inheritance/ }).click();
}

test.beforeEach(async ({ page }) => {
  await page.goto("/");
});

test("clicking the already-selected Text pill after a seal keeps the container and the receipt", async ({ page }) => {
  await useTextMode(page);
  const container = await encryptText(page, SECRET, STRONG_PASSWORD);
  await expect(receipt(page)).toBeVisible();
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");

  await pill(page, "Text").click();

  await expectNoQuestion(page);
  await expect(receipt(page), "the receipt went with a click that switched nothing").toBeVisible({ timeout: 5_000 });
  expect(await outputValue(page), "the only copy of the container was erased").toBe(container);
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");
});

test("clicking the already-selected Seed phrase pill after a seal keeps the container and the receipt", async ({ page }) => {
  const container = await sealSeed(page);

  await pill(page, "Seed phrase").click();

  await expectNoQuestion(page);
  await expect(receipt(page), "the receipt went with a click that switched nothing").toBeVisible({ timeout: 5_000 });
  expect(await outputValue(page), "the only copy of the container was erased").toBe(container);
});

test("clicking the already-selected File pill after a seal keeps the receipt", async ({ page }) => {
  await appReady(page); // setInputFiles does not wait for the self-test gate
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

  await expectNoQuestion(page);
  await expect(receipt(page), "the receipt went with a click that switched nothing").toBeVisible({ timeout: 5_000 });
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
  await slowKdf(page);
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

/**
 * Setting up an inheritance lands the form on Encrypt / Text. When it is already
 * there, that is not a switch either. `openInheritance` used to decide from the
 * mode it was leaving, so coming from Tools or Decrypt it called
 * `handleInputTypeChange("text")` although the form was about to be on Text:
 * from Tools that emptied the output box, dropped the receipt and cancelled a
 * running seal; from Decrypt it erased the backup `handleModeChange` had just
 * put back. It must still switch when the form lands on File.
 */

test("Text seal, Tools, Recovery page, Set up inheritance keeps the container and the receipt", async ({ page }) => {
  await useTextMode(page);
  const container = await encryptText(page, SECRET, STRONG_PASSWORD);
  await nav(page, "Tools").click();
  await nav(page, "Recovery").click();
  await visible(page.getByRole("button", { name: "Set up inheritance", exact: true })).click();

  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");
  await expect(receipt(page), "the receipt went with a plan that switched nothing").toBeVisible();
  expect(await outputValue(page), "the only copy of the container was erased").toBe(container);
});

test("Text seal, Tools, command bar Set up an inheritance keeps the container and the receipt", async ({ page }) => {
  await useTextMode(page);
  const container = await encryptText(page, SECRET, STRONG_PASSWORD);
  await inheritanceFromToolsCommandBar(page);

  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");
  await expect(receipt(page)).toBeVisible();
  expect(await outputValue(page)).toBe(container);
});

test("Seed phrase seal, Tools, Recovery page, Set up inheritance keeps the container and the receipt", async ({ page }) => {
  const container = await sealSeed(page);
  await nav(page, "Tools").click();
  await nav(page, "Recovery").click();
  await visible(page.getByRole("button", { name: "Set up inheritance", exact: true })).click();

  await expect(receipt(page)).toBeVisible();
  expect(await outputValue(page), "the seed backup was erased").toBe(container);
});

test("Text seal, Decrypt tab, the inheritance link keeps the backup Encrypt gives back", async ({ page }) => {
  await useTextMode(page);
  const container = await encryptText(page, SECRET, STRONG_PASSWORD);
  await nav(page, "Decrypt").click();
  await visible(page.getByTestId("inheritance-open")).click();

  await expect(nav(page, "Encrypt")).toHaveAttribute("aria-selected", "true");
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");
  await expect(receipt(page), "handleModeChange restored the backup and the plan then erased it").toBeVisible();
  expect(await outputValue(page)).toBe(container);
});

test("a seal still running is not cancelled by Tools, command bar, Set up an inheritance", async ({ page, browserName }) => {
  test.skip(browserName !== "chromium", "window timings measured on Chromium only");
  test.setTimeout(240_000);
  await useTextMode(page);
  await slowKdf(page);
  await visible(page.getByPlaceholder("Enter text to encrypt")).fill(SECRET);
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  void visible(page.getByRole("button", { name: /^Encrypt Text$/i })).click().catch(() => {});
  await expect(
    page.locator(".animate-spin").first(),
    "the seal was not in flight, so the command below proves nothing",
  ).toBeVisible({ timeout: 20_000 });

  await inheritanceFromToolsCommandBar(page);

  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");
  await expect(receipt(page), "the seal finished before the command landed").toBeHidden();
  await expect(receipt(page), "the plan on an already-Text form cancelled the seal").toBeVisible({ timeout: 120_000 });
  const out = await outputValue(page);
  expect(ARMOR_PREFIXES.some((p) => out.startsWith(p))).toBe(true);
});

test("the inheritance link on Decrypt / Text still lands Encrypt on Text", async ({ page }) => {
  // Not an inheritance bug but the reason the guard is not in
  // handleInputTypeChange: called right after handleModeChange, its closure
  // still says Text (Decrypt's input), so a same-type check there skips the
  // switch Encrypt needs, and the plan opens on File.
  await nav(page, "Decrypt").click();
  await useTextMode(page);
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");
  await visible(page.getByTestId("inheritance-open")).click();

  await expect(nav(page, "Encrypt")).toHaveAttribute("aria-selected", "true");
  await expect(pill(page, "Text"), "openInheritance from Decrypt Text left Encrypt on File").toHaveAttribute("aria-pressed", "true");
  await expect(visible(page.getByPlaceholder("Enter text to encrypt"))).toBeVisible();
});

test("the inheritance plan still switches to Text from Decrypt / File and from Tools over Encrypt / File", async ({ page }) => {
  await nav(page, "Decrypt").click();
  await expect(pill(page, "File")).toHaveAttribute("aria-pressed", "true");
  await visible(page.getByTestId("inheritance-open")).click();
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");

  await pill(page, "File").click();
  await expect(pill(page, "File")).toHaveAttribute("aria-pressed", "true");
  await inheritanceFromToolsCommandBar(page);
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");
});
