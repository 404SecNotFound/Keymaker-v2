import { test, expect, type Locator, type Page } from "@playwright/test";
import { visible, useTextMode, decryptText, selectCrypto, ARMOR_PREFIXES, STRONG_PASSWORD } from "./helpers";

/**
 * Entering Seed phrase mode cleans what the textarea held into the grid's
 * cells and writes the cleaned words back (seed-mode.spec.ts holds that shut:
 * the cells and the sealed bytes agree). For anything that is not a seed
 * phrase the cleaning is lossy: digits, punctuation and case are dropped and
 * only 24 words are kept. Before this file, the lossy string stayed in the
 * textarea after the user clicked Text again, and a plain Encrypt sealed it.
 *
 * What the user typed in Text mode must come back from a Text -> Seed ->
 * Text round trip untouched, unless they edited the grid, and must not
 * outlive a seal, a wipe or the lock. Every phrase here is built in code from
 * the wordlist's first and last words; nothing is a wallet.
 */

const ABANDON_11 = Array.from({ length: 11 }, () => "abandon").join(" ");
const PHRASE_12 = `${ABANDON_11} about`;
/** A secret that is not a seed phrase: digits, punctuation, case. */
const NOT_A_PHRASE = "Vault PIN 4471, Safe combo 12-34-56 Upper";
/** More than 24 whitespace-separated tokens, so truncation is in play as well. */
const LONG_PROSE = Array.from({ length: 30 }, (_, i) => `Token-${i + 1}!`).join(" ");

const seedPill = (page: Page) => visible(page.getByRole("button", { name: "Seed phrase", exact: true }));
const grid = (page: Page) => visible(page.getByTestId("seed-grid"));
const cell = (page: Page, n: number): Locator =>
  visible(page.getByRole("combobox", { name: `Word ${n}`, exact: true }));
const textarea = (page: Page) => visible(page.getByPlaceholder("Enter text to encrypt"));
const wipeNow = (page: Page) => page.getByRole("button", { name: /Wipe now/i });
const lengthButton = (page: Page, n: number) =>
  visible(page.getByRole("group", { name: "Phrase length" }).getByRole("button", { name: String(n), exact: true }));

/** Type `secret` in Text mode, switch to Seed phrase, and wait for the grid. */
async function typeThenSeed(page: Page, secret: string) {
  await useTextMode(page);
  await textarea(page).fill(secret);
  await seedPill(page).click();
  await expect(grid(page)).toBeVisible();
}

async function sealText(page: Page): Promise<string> {
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Encrypt Text$/i })).click();
  await page.waitForFunction(
    (prefixes: readonly string[]) => {
      const value = (document.querySelector("#output-text") as HTMLTextAreaElement | null)?.value;
      return !!value && prefixes.some((p) => value.startsWith(p));
    },
    ARMOR_PREFIXES,
    { timeout: 90_000 }
  );
  return page.evaluate(() => (document.querySelector("#output-text") as HTMLTextAreaElement).value);
}

test.beforeEach(async ({ page }) => {
  await page.goto("/");
});

test("text that is not a seed phrase survives a Text -> Seed -> Text round trip, and is what gets sealed", async ({ page }) => {
  await typeThenSeed(page, NOT_A_PHRASE);
  // The grid shows the cleaned words, as it always has.
  await expect(cell(page, 1)).toHaveValue("vault");
  await expect(cell(page, 5)).toHaveValue("upper");

  await useTextMode(page);
  await expect(textarea(page)).toHaveValue(NOT_A_PHRASE);

  // Byte authority: what the user typed is what the container holds.
  const armored = await sealText(page);
  expect(await decryptText(page, armored, STRONG_PASSWORD)).toBe(NOT_A_PHRASE);
});

test("a mis-click on Seed phrase and back seals what was typed, not the cleaned words", async ({ page }) => {
  await typeThenSeed(page, NOT_A_PHRASE);
  await useTextMode(page);
  // No look at the (blurred) textarea in between: this is the reported path,
  // press Encrypt and trust the receipt.
  const armored = await sealText(page);
  expect(await decryptText(page, armored, STRONG_PASSWORD)).toBe(NOT_A_PHRASE);
});

test("text beyond 24 tokens comes back whole, not cut to the grid's 24 words", async ({ page }) => {
  await useTextMode(page);
  await textarea(page).fill(LONG_PROSE);
  await seedPill(page).click();
  await expect(grid(page)).toHaveCount(0);
  await expect(page.locator("#text-secret-size-error")).toContainText("24");
  await expect(textarea(page)).toHaveValue(LONG_PROSE);
});

test("a phrase typed untidily comes back as typed; sealed in seed mode it is still the grid's words", async ({ page }) => {
  const untidy = `1. ${ABANDON_11.toUpperCase()}  ABOUT\n`;
  await typeThenSeed(page, untidy);
  await expect(cell(page, 12)).toHaveValue("about");
  await useTextMode(page);
  await expect(textarea(page)).toHaveValue(untidy);

  // The deliberate behaviour kept: in seed mode the sealed bytes are the cells.
  await seedPill(page).click();
  await expect(grid(page)).toBeVisible();
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Encrypt Text$/i })).click();
  await page.waitForFunction(
    (prefixes: readonly string[]) => {
      const value = (document.querySelector("#output-text") as HTMLTextAreaElement | null)?.value;
      return !!value && prefixes.some((p) => value.startsWith(p));
    },
    ARMOR_PREFIXES,
    { timeout: 90_000 }
  );
  const armored = await page.evaluate(
    () => (document.querySelector("#output-text") as HTMLTextAreaElement).value
  );
  expect(await decryptText(page, armored, STRONG_PASSWORD)).toBe(PHRASE_12);
});

test("an edit made in the grid is kept: the restore applies only to an untouched grid", async ({ page }) => {
  await typeThenSeed(page, NOT_A_PHRASE);
  await cell(page, 1).fill("legal");
  await cell(page, 1).blur();
  await useTextMode(page);
  // The grid is now the secret's owner; its words, including the edit.
  await expect(textarea(page)).toHaveValue("legal pin safe combo upper");
});

// A grid change that leaves the words as they were is not an edit. The first
// version of the fix dropped the held text on any grid change, so each of these
// ended with the cleaned words in the box and sealed by the next Encrypt.
test("pressing the phrase length already selected changes nothing, and the text still comes back", async ({ page }) => {
  await typeThenSeed(page, NOT_A_PHRASE);
  await lengthButton(page, 12).click();
  await useTextMode(page);
  await expect(textarea(page)).toHaveValue(NOT_A_PHRASE);
});

test("12 -> 24 -> 12 words with no word changed gives the typed text back", async ({ page }) => {
  await typeThenSeed(page, NOT_A_PHRASE);
  await lengthButton(page, 24).click();
  await expect(visible(page.getByRole("combobox", { name: "Word 24", exact: true }))).toBeVisible();
  await lengthButton(page, 12).click();
  await expect(visible(page.getByRole("combobox", { name: "Word 12", exact: true }))).toBeVisible();
  await useTextMode(page);
  await expect(textarea(page)).toHaveValue(NOT_A_PHRASE);
});

test("a word changed and changed back gives the typed text back", async ({ page }) => {
  await typeThenSeed(page, NOT_A_PHRASE);
  await cell(page, 1).fill("legal");
  await cell(page, 1).blur();
  await cell(page, 1).fill("vault");
  await cell(page, 1).blur();
  await useTextMode(page);
  await expect(textarea(page)).toHaveValue(NOT_A_PHRASE);
});

test("a held copy does not outlive its trip: a second text is not overwritten by the first", async ({ page }) => {
  const second = "Second note, room 204 / 9:30";
  await typeThenSeed(page, NOT_A_PHRASE);
  await useTextMode(page);
  await expect(textarea(page)).toHaveValue(NOT_A_PHRASE);
  await textarea(page).fill(second);
  await seedPill(page).click();
  await expect(grid(page)).toBeVisible();
  await useTextMode(page);
  await expect(textarea(page)).toHaveValue(second);
});

test("leaving for File and coming back to Text also restores", async ({ page }) => {
  await typeThenSeed(page, NOT_A_PHRASE);
  await visible(page.getByRole("button", { name: "File", exact: true })).click();
  await useTextMode(page);
  await expect(textarea(page)).toHaveValue(NOT_A_PHRASE);
});

test("an empty textarea stays empty across the round trip and holds nothing", async ({ page }) => {
  await useTextMode(page);
  await seedPill(page).click();
  await expect(grid(page)).toBeVisible();
  // Nothing was rewritten, so nothing is held: no secret on screen, no Wipe now.
  await expect(wipeNow(page)).toHaveCount(0);
  await useTextMode(page);
  await expect(textarea(page)).toHaveValue("");
});

test("a phrase that needs no cleaning round trips unchanged", async ({ page }) => {
  await typeThenSeed(page, PHRASE_12);
  await expect(cell(page, 12)).toHaveValue("about");
  await useTextMode(page);
  await expect(textarea(page)).toHaveValue(PHRASE_12);
});

test("a sealed secret is not resurrected by leaving seed mode", async ({ page }) => {
  await typeThenSeed(page, `1. ${ABANDON_11.toUpperCase()} ABOUT`);
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Encrypt Text$/i })).click();
  await page.waitForFunction(
    (prefixes: readonly string[]) => {
      const value = (document.querySelector("#output-text") as HTMLTextAreaElement | null)?.value;
      return !!value && prefixes.some((p) => value.startsWith(p));
    },
    ARMOR_PREFIXES,
    { timeout: 90_000 }
  );
  // processData cleared the plaintext after sealing. Going back to Text must
  // not bring the pre-seed copy of it back. The backup is on screen and not
  // yet exported, so the switch asks first (S-06) and is answered here.
  await useTextMode(page);
  await page.getByRole("alertdialog").getByTestId("input-switch-confirm").click();
  await expect(textarea(page)).toHaveValue("");
});

test("the held original is a secret: it arms Wipe now, and Wipe now removes it", async ({ page }) => {
  // Nothing but digits and punctuation: the grid is empty and so is
  // `textSecret`, so the original is held in one place only.
  await typeThenSeed(page, "4471 !! 12-34");
  for (let i = 1; i <= 12; i++) await expect(cell(page, i)).toHaveValue("");
  // Fail here, by name, if nothing arms the button.
  await expect(visible(wipeNow(page))).toBeVisible();
  await visible(wipeNow(page)).click();
  await expect(wipeNow(page)).toHaveCount(0);
  await useTextMode(page);
  await expect(textarea(page)).toHaveValue("");
});

test("a sealed seed-mode form arms no lock for the held original", async ({ page }) => {
  // Sealing clears the cells and the secret. The held original goes with them;
  // left behind it would keep the five-minute lock armed on a form that holds
  // nothing but the container.
  await page.clock.install();
  await page.goto("/");
  await useTextMode(page);
  await selectCrypto(page, "pbkdf2", "aes");
  await textarea(page).fill(`1. ${ABANDON_11.toUpperCase()} ABOUT`);
  await seedPill(page).click();
  await expect(grid(page)).toBeVisible();
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Encrypt Text$/i })).click();
  await page.waitForFunction(
    (prefixes: readonly string[]) => {
      const value = (document.querySelector("#output-text") as HTMLTextAreaElement | null)?.value;
      return !!value && prefixes.some((p) => value.startsWith(p));
    },
    ARMOR_PREFIXES,
    { timeout: 90_000 }
  );
  await page.clock.runFor("04:40");
  await page.waitForTimeout(1_000);
  expect(
    await page.getByRole("button", { name: /Keep open/i }).count(),
    "the lock is armed on a sealed form: the held original was not cleared by the seal"
  ).toBe(0);
});
