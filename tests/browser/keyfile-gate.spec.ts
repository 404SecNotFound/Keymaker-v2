import { test, expect, type Page } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { visible, useTextMode, selectCrypto, STRONG_PASSWORD, ARMOR_PREFIXES } from "./helpers";

/**
 * "Use key file" on, nothing chosen.
 *
 * The Encrypt button never looked at the key-file switch, and the generator
 * only downloaded its file. So the recommended route (switch on, "Generate &
 * download new key file", type a password) sealed a backup with the password
 * alone, while the Effective configuration line said "key file". The second
 * factor the owner stored separately protected nothing, and the generated
 * file then failed to open the backup it was meant for.
 *
 * Every outcome here is observed on a real container: what the form says, and
 * what actually decrypts it.
 */

const SECRET = "Deed box 12, Coutts Strand; the key is with Margaret.";
const WRONG_OR_MISSING = /password or key file may be incorrect/i;

const encryptButton = (page: Page) => visible(page.getByTestId("process-button"));
const keyFileSwitch = (page: Page) => visible(page.getByRole("switch", { name: /use key file/i }));
const missingNotice = (page: Page) => page.getByTestId("keyfile-missing");
const summary = (page: Page) =>
  visible(page.getByText(/^Effective configuration:/)).locator("xpath=..");
const accessRule = (page: Page) => visible(page.getByTestId("access-rule"));

/** A Text-mode encrypt form with the secret and a password filled in, Advanced open. */
async function openForm(page: Page): Promise<void> {
  await page.goto("/");
  await useTextMode(page);
  await selectCrypto(page, "pbkdf2", "aes");
  await visible(page.getByPlaceholder("Enter text to encrypt")).fill(SECRET);
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
}

async function switchKeyFileOn(page: Page): Promise<void> {
  await keyFileSwitch(page).click();
  await expect(keyFileSwitch(page)).toHaveAttribute("aria-checked", "true");
}

/** Click Generate and return the bytes the browser was handed. */
async function generate(page: Page): Promise<{ name: string; bytes: Buffer }> {
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    visible(page.getByRole("button", { name: /Generate & download new key file/ })).click(),
  ]);
  return { name: download.suggestedFilename(), bytes: await readFile((await download.path())!) };
}

async function sealAndRead(page: Page): Promise<string> {
  await encryptButton(page).click();
  await page.waitForFunction(
    (prefixes: readonly string[]) => {
      const v = (document.querySelector("#output-text") as HTMLTextAreaElement | null)?.value;
      return !!v && prefixes.some((p) => v.startsWith(p));
    },
    ARMOR_PREFIXES,
    { timeout: 90_000 }
  );
  return page.evaluate(() => (document.querySelector("#output-text") as HTMLTextAreaElement).value);
}

/**
 * Open `container` on a fresh Decrypt tab, with `keyBytes` as the key file or
 * with none, and report what came out: the plaintext, or the failure shown.
 */
async function openWith(
  page: Page,
  container: string,
  keyBytes: Buffer | null
): Promise<{ text: string } | { error: string }> {
  await page.goto("/");
  await visible(page.getByRole("tab", { name: "Decrypt" })).click();
  await useTextMode(page);
  if (keyBytes) {
    await keyFileSwitch(page).click();
    await page.locator("#decrypt-keyfile").setInputFiles({
      name: "keymaker-key.bin",
      mimeType: "application/octet-stream",
      buffer: keyBytes,
    });
    await expect(visible(page.getByTestId("selected-file"))).toBeVisible();
  }
  await visible(page.getByPlaceholder("Enter text to decrypt")).fill(container);
  await visible(page.getByPlaceholder("Enter decryption password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Decrypt Text$/i })).click();

  const failure = page.getByTestId("process-error");
  const output = page.locator("#output-text");
  await expect(async () => {
    const shown = await output.evaluateAll((els) =>
      (els as HTMLTextAreaElement[]).some((e) => e.value.length > 0)
    );
    expect(shown || (await failure.count()) > 0).toBe(true);
  }).toPass({ timeout: 60_000 });

  if ((await failure.count()) > 0) return { error: (await visible(failure).textContent()) ?? "" };
  const text = await output.evaluateAll(
    (els) => (els as HTMLTextAreaElement[]).map((e) => e.value).find((v) => v.length > 0) ?? ""
  );
  return { text };
}

const describe = (r: { text: string } | { error: string }): string => ("error" in r ? r.error : r.text);

test.describe("Use key file with no file chosen", () => {
  test("blocks Encrypt, says why, and the summary does not claim a key file", async ({ page }) => {
    await openForm(page);
    // The form is complete: only the switch changes the button.
    await expect(encryptButton(page)).toBeEnabled();
    await expect(missingNotice(page)).toHaveCount(0);

    await switchKeyFileOn(page);

    await expect(visible(page.getByTestId("selected-file"))).toHaveCount(0);
    await expect(encryptButton(page)).toBeDisabled();
    await expect(missingNotice(page)).toBeVisible();
    await expect(missingNotice(page)).toContainText(/switched on but no key file is chosen/i);
    await expect(encryptButton(page)).toHaveAttribute("aria-describedby", /keyfile-missing/);
    // Neither line claims a key file that would not be in effect.
    await expect(summary(page)).not.toContainText(/key file/i);
    await expect(accessRule(page)).not.toContainText(/key file/i);

    // Switching it off lifts the block.
    await keyFileSwitch(page).click();
    await expect(encryptButton(page)).toBeEnabled();
    await expect(missingNotice(page)).toHaveCount(0);
  });

  test("a click that gets past the disabled button is still refused, and nothing is sealed", async ({ page }) => {
    await openForm(page);
    await switchKeyFileOn(page);
    await expect(encryptButton(page)).toBeDisabled();

    // The button is only one route to processData. React swallows a click on
    // a disabled button, so call the handler it holds directly, as any other
    // caller (a shortcut, a future control) would.
    await encryptButton(page).evaluate((el) => {
      const key = Object.keys(el).find((k) => k.startsWith("__reactProps$"));
      const props = (key ? (el as unknown as Record<string, { onClick?: () => void }>)[key] : undefined);
      if (!props?.onClick) throw new Error("the button has no React onClick to call");
      props.onClick();
    });

    await expect(page.getByText("Key File Required").first()).toBeVisible();
    // Nothing was written.
    await expect(page.getByTestId("seal-receipt")).toHaveCount(0);
    const written = await page
      .locator("#output-text")
      .evaluateAll((els) => (els as HTMLTextAreaElement[]).map((e) => e.value).join(""));
    expect(written, "a backup was sealed with no key file while the switch was on").toBe("");
  });
});

test.describe("Generate & download new key file", () => {
  test("selects the file it downloaded, and the backup then needs it", async ({ page }) => {
    await openForm(page);
    await switchKeyFileOn(page);

    const key = await generate(page);
    expect(key.name).toBe("keymaker-key.bin");
    expect(key.bytes.length).toBe(64);

    // Selected, and the switch is still on.
    await expect(visible(page.getByTestId("selected-file"))).toContainText("keymaker-key.bin");
    await expect(keyFileSwitch(page)).toHaveAttribute("aria-checked", "true");
    await expect(encryptButton(page)).toBeEnabled();
    await expect(missingNotice(page)).toHaveCount(0);
    await expect(summary(page)).toContainText("key file");
    await expect(accessRule(page)).toContainText("Passphrase + key file");

    const container = await sealAndRead(page);
    await expect(page.getByTestId("receipt-ways")).toContainText("Passphrase + key file");

    // Observed, not read off a label: the password alone does not open it...
    expect(describe(await openWith(page, container, null))).toMatch(WRONG_OR_MISSING);

    // ...and the password with the very bytes that were downloaded does.
    expect(await openWith(page, container, key.bytes)).toEqual({ text: SECRET });
  });

  test("the command bar's generator turns the switch on and selects the file too", async ({ page }) => {
    // "Generate a key file" in the command bar runs the same handler with the
    // switch still off.
    await openForm(page);
    await expect(keyFileSwitch(page)).toHaveAttribute("aria-checked", "false");
    await page.keyboard.press("ControlOrMeta+k");
    await expect(page.getByRole("dialog")).toBeVisible();
    await page.keyboard.type("generate a key file");
    const [download] = await Promise.all([page.waitForEvent("download"), page.keyboard.press("Enter")]);
    const bytes = await readFile((await download.path())!);

    await expect(keyFileSwitch(page)).toHaveAttribute("aria-checked", "true");
    await expect(visible(page.getByTestId("selected-file"))).toContainText("keymaker-key.bin");
    const container = await sealAndRead(page);
    expect(describe(await openWith(page, container, null))).toMatch(WRONG_OR_MISSING);
    expect(await openWith(page, container, bytes)).toEqual({ text: SECRET });
  });

  test("removing the generated file blocks Encrypt again", async ({ page }) => {
    await openForm(page);
    await switchKeyFileOn(page);
    await generate(page);
    await expect(encryptButton(page)).toBeEnabled();

    await visible(page.getByRole("button", { name: "Remove file" })).click();

    await expect(visible(page.getByTestId("selected-file"))).toHaveCount(0);
    await expect(keyFileSwitch(page)).toHaveAttribute("aria-checked", "true");
    await expect(encryptButton(page)).toBeDisabled();
    await expect(missingNotice(page)).toBeVisible();
    await expect(summary(page)).not.toContainText(/key file/i);
    await expect(accessRule(page)).not.toContainText(/key file/i);
  });

  test("switching the key file off afterwards leaves it out of the backup", async ({ page }) => {
    await openForm(page);
    await switchKeyFileOn(page);
    await generate(page);
    await expect(visible(page.getByTestId("selected-file"))).toBeVisible();

    await keyFileSwitch(page).click();
    await expect(keyFileSwitch(page)).toHaveAttribute("aria-checked", "false");
    await expect(encryptButton(page)).toBeEnabled();
    await expect(summary(page)).not.toContainText(/key file/i);

    // The file went with the switch and is not mixed in silently: the backup
    // opens with the password alone, as the form said it would.
    const container = await sealAndRead(page);
    await expect(page.getByTestId("receipt-ways")).not.toContainText("key file");
    expect(await openWith(page, container, null)).toEqual({ text: SECRET });
  });
});
