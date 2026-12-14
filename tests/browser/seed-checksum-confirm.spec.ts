import { test, expect, type Locator, type Page } from "@playwright/test";
import { visible, decryptText, ARMOR_PREFIXES, STRONG_PASSWORD } from "./helpers";

/**
 * A seed phrase whose BIP-39 checksum does not match is sealed only once the
 * person confirms that exact phrase as written.
 *
 * The checksum exists to catch a phrase copied wrong: a word swapped for
 * another word on the list, two words in the wrong order. It used to be
 * reported in the status line with the Encrypt button live, so a mistyped
 * phrase could be sealed into a backup without anyone reading the warning.
 *
 * Authorities: BIP-39's own vectors decide which phrases match (the valid one
 * is Trezor's; the others are that phrase with a word changed or two words
 * swapped), and the bytes decide what was sealed: a confirmed phrase comes back
 * from the decryptor as exactly the words in the grid.
 *
 * Negative control, run by hand and recorded in the PR: with the gate's
 * "unconfirmed" state released (`seedSealBlocked` returning false for it), the
 * "held until confirmed" tests fail on their first `toBeDisabled`.
 */

const VALID_12 = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const EDITED_12 = VALID_12.replace(/yellow$/, "year");
const SWAPPED_12 = "winner legal thank year wave sausage worth useful legal winner thank yellow";

const cell = (page: Page, n: number): Locator =>
  visible(page.getByRole("combobox", { name: `Word ${n}`, exact: true }));
const status = (page: Page) => page.getByTestId("seed-grid-status");
const confirm = (page: Page) => page.getByTestId("seed-checksum-confirm");
const confirmBox = (page: Page) => confirm(page).getByRole("checkbox");
const encryptButton = (page: Page) => visible(page.getByRole("button", { name: /^Encrypt Text$/i }));

async function enterSeedMode(page: Page) {
  await visible(page.getByRole("button", { name: "Seed phrase", exact: true })).click();
  await expect(visible(page.getByTestId("seed-grid"))).toBeVisible();
  await expect(status(page)).not.toContainText("Loading the word list");
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
}

async function fillGrid(page: Page, phrase: string) {
  const words = phrase.split(" ");
  for (const [i, w] of words.entries()) await cell(page, i + 1).fill(w);
  await cell(page, words.length).blur();
}

test.beforeEach(async ({ page }) => {
  await page.goto("/");
});

test("an overflowing paste preserves the cells and blocks sealing until a correction", async ({ page }) => {
  await enterSeedMode(page);
  await fillGrid(page, VALID_12);
  await expect(encryptButton(page)).toBeEnabled();
  // Firefox does not reliably preserve clipboardData passed to the
  // ClipboardEvent constructor. Provide the clipboard read directly and
  // check that the handler took over. seed-paste.spec.ts uses native paste.
  const paste = async (value: string) => {
    const prevented = await cell(page, 1).evaluate((el, text) => {
      const event = new Event("paste", { bubbles: true, cancelable: true });
      Object.defineProperty(event, "clipboardData", {
        value: { getData: (type: string) => type === "text" || type === "text/plain" ? text : "" },
      });
      el.dispatchEvent(event);
      return event.defaultPrevented;
    }, value);
    expect(prevented).toBe(true);
  };
  await paste(Array(25).fill("zzfixture").join(" "));
  await expect(status(page)).toContainText("24");
  await expect(cell(page, 1)).toHaveValue("legal");
  await expect(cell(page, 12)).toHaveValue("yellow");
  await expect(encryptButton(page)).toBeDisabled();
  await paste(VALID_12);
  await expect(encryptButton(page)).toBeEnabled();
});

test("a matching checksum asks for nothing: no confirmation, the button is live", async ({ page }) => {
  await enterSeedMode(page);
  await fillGrid(page, VALID_12);
  await expect(status(page)).toContainText("Checksum matches");
  await expect(confirm(page)).toHaveCount(0);
  await expect(encryptButton(page)).toBeEnabled();
});

for (const [name, phrase] of [
  ["a word swapped for another listed word", EDITED_12],
  ["two words in the wrong order", SWAPPED_12],
] as const) {
  test(`${name}: held until confirmed, and confirmed seals exactly the words shown`, async ({ page }) => {
    await enterSeedMode(page);
    await fillGrid(page, phrase);
    await expect(status(page)).toContainText("checksum does not match");
    await expect(status(page)).toHaveAttribute("data-tone", "danger");
    await expect(confirm(page)).toBeVisible();
    await expect(confirmBox(page)).not.toBeChecked();
    await expect(encryptButton(page)).toBeDisabled();

    await confirmBox(page).check();
    await expect(encryptButton(page)).toBeEnabled();
    await encryptButton(page).click();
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
    expect(await decryptText(page, armored, STRONG_PASSWORD)).toBe(phrase);
  });
}

test("the button is held while the checksum is being computed", async ({ page }) => {
  await enterSeedMode(page);
  // Slow SHA-256 down for the page so the "checking" window is wide enough to
  // observe: the gate must hold the button through it, not only after a
  // mismatch is known.
  await page.evaluate(() => {
    const subtle = crypto.subtle;
    const digest = subtle.digest.bind(subtle);
    const gate: Promise<void> = new Promise((resolve) => {
      (window as unknown as { __releaseDigest?: () => void }).__releaseDigest = resolve;
    });
    subtle.digest = (async (...args: Parameters<SubtleCrypto["digest"]>) => {
      await gate;
      return digest(...args);
    }) as SubtleCrypto["digest"];
  });
  await fillGrid(page, VALID_12);
  await expect(status(page)).toContainText("Checking the checksum");
  await expect(encryptButton(page)).toBeDisabled();
  await page.evaluate(() => (window as unknown as { __releaseDigest?: () => void }).__releaseDigest?.());
  await expect(status(page)).toContainText("Checksum matches");
  await expect(encryptButton(page)).toBeEnabled();
});

test("a confirmation belongs to the phrase it was given on: any edit asks again", async ({ page }) => {
  await enterSeedMode(page);
  await fillGrid(page, EDITED_12);
  await confirmBox(page).check();
  await expect(encryptButton(page)).toBeEnabled();

  // Another word, still a mismatch: asked again.
  await cell(page, 11).fill("winner");
  await cell(page, 11).blur();
  await expect(status(page)).toContainText("checksum does not match");
  await expect(confirmBox(page)).not.toBeChecked();
  await expect(encryptButton(page)).toBeDisabled();

  // Put back the confirmed words: still asked again, not remembered.
  await cell(page, 11).fill("thank");
  await cell(page, 11).blur();
  await expect(status(page)).toContainText("checksum does not match");
  await expect(confirmBox(page)).not.toBeChecked();
  await expect(encryptButton(page)).toBeDisabled();

  // Unticking holds it again.
  await confirmBox(page).check();
  await expect(encryptButton(page)).toBeEnabled();
  await confirmBox(page).uncheck();
  await expect(encryptButton(page)).toBeDisabled();

  // Fixed: the confirmation goes away and the button is live on the checksum.
  await cell(page, 12).fill("yellow");
  await cell(page, 12).blur();
  await expect(status(page)).toContainText("Checksum matches");
  await expect(confirm(page)).toHaveCount(0);
  await expect(encryptButton(page)).toBeEnabled();
});

// Wipe now empties the cells, so the confirmation has nothing to stand beside
// and goes with them. That the wipe also drops the confirmed phrase from state
// is a memory property this page cannot see; the code clears it beside the
// cells (clearSensitiveState).
test("a phrase taken in from the textarea is asked for again, and Wipe now takes the confirmation away", async ({ page }) => {
  await enterSeedMode(page);
  await fillGrid(page, EDITED_12);
  await confirmBox(page).check();
  await expect(encryptButton(page)).toBeEnabled();

  // Out to the textarea and back with the same words.
  await visible(page.getByRole("button", { name: "Text", exact: true })).click();
  await visible(page.getByRole("button", { name: "Seed phrase", exact: true })).click();
  await expect(cell(page, 12)).toHaveValue("year");
  await expect(confirmBox(page)).not.toBeChecked();
  await expect(encryptButton(page)).toBeDisabled();

  await confirmBox(page).check();
  await page.getByRole("button", { name: /Wipe now/i }).click();
  await expect(cell(page, 1)).toHaveValue("");
  await expect(confirm(page)).toHaveCount(0);
});
