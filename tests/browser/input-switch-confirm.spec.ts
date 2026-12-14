import { test, expect, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { visible, useTextMode, selectCrypto, encryptText, decryptText, ARMOR_PREFIXES, STRONG_PASSWORD, appReady } from "./helpers";
import { findSwappable } from "./seed-synthetic";

/**
 * Switching the input on Encrypt asks first when it would discard a backup
 * that has not been exported (S-06).
 *
 * After a Text or Seed phrase seal the text and the password are cleared, so
 * the container in the output box is the page's only copy. Pressing a
 * different input pill used to empty the box and drop the receipt, the steps
 * and the created backup with no warning. It now asks, and only when there is
 * a backup on screen that no download, print or save has been started from.
 * Keeping is the default in every way it can be chosen. Choosing to switch
 * does exactly what the switch has always done.
 *
 * "Exported" is the page's own ledger of exports started (backup-workflow.ts).
 * Copying, the QR picture, the self-extracting page and a trip to another tab
 * are not in it, so they do not count and the question is still asked.
 *
 * The same-pill guard (input-pill-click.spec.ts) sits before the question, and
 * is held here too. Secrets are synthetic and built in code.
 */

const SECRET = `note-${"y".repeat(12)}-for-the-switch-confirm-spec`;

type PillName = "File" | "Text" | "Seed phrase";
const pill = (page: Page, name: PillName) =>
  visible(page.getByRole("button", { name, exact: true }));
const receipt = (page: Page) => page.getByTestId("seal-receipt");
const ask = (page: Page) => page.getByRole("alertdialog");
const keepButton = (page: Page) => ask(page).getByTestId("input-switch-keep");
const switchButton = (page: Page) => ask(page).getByTestId("input-switch-confirm");
const nav = (page: Page, name: string) => visible(page.getByRole("tab", { name, exact: true }));
const outputValue = (page: Page) =>
  page.evaluate(() => (document.querySelector("#output-text") as HTMLTextAreaElement | null)?.value ?? "");

/**
 * Twelve synthetic words, built in code: eleven bits at a time from the
 * SHA-256 of a fixed label, over the grid's own wordlist. Nothing here is, or
 * derives from, a wallet. The checksum is made to hold, as BIP-39 computes it
 * (the first 128 bits are the entropy, the last four the first four bits of its
 * SHA-256), because a phrase that fails it is not sealed without a
 * confirmation and these tests are about the input switch, not that.
 */
function syntheticWords(): string[] {
  const source = readFileSync(join(__dirname, "..", "..", "src", "lib", "bip39.ts"), "utf8");
  const raw = /const WORDLIST_RAW =\s*"([a-z ]+)";/.exec(source);
  if (!raw) throw new Error("could not find WORDLIST_RAW in src/lib/bip39.ts");
  const list = raw[1]!.split(" ");
  if (list.length !== 2048) throw new Error(`wordlist has ${list.length} words, not 2048`);
  const toBits = (bytes: Uint8Array) => [...bytes].map((b) => b.toString(2).padStart(8, "0")).join("");
  const entropy = createHash("sha256").update("keymaker-input-switch-confirm-synthetic").digest().subarray(0, 16);
  const bits = toBits(entropy) + toBits(createHash("sha256").update(entropy).digest()).slice(0, 4);
  return Array.from({ length: 12 }, (_, i) => list[parseInt(bits.slice(i * 11, i * 11 + 11), 2)]!);
}

async function sealSeed(page: Page): Promise<string> {
  await pill(page, "Seed phrase").click();
  await expect(page.getByTestId("seed-grid")).toBeVisible();
  const words = syntheticWords();
  for (const [i, w] of words.entries()) {
    await visible(page.getByRole("combobox", { name: `Word ${i + 1}`, exact: true })).fill(w);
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
  await expect(receipt(page)).toBeVisible();
  return outputValue(page);
}

/** Seal SECRET in Text mode. PBKDF2 and AES when the self-extracting page is wanted. */
async function sealText(page: Page, profile: "default" | "webcrypto" = "default"): Promise<string> {
  await useTextMode(page);
  if (profile === "webcrypto") await selectCrypto(page, "pbkdf2", "aes");
  const container = await encryptText(page, SECRET, STRONG_PASSWORD);
  await expect(receipt(page)).toBeVisible();
  return container;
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

/** Stub the print call so the page records an export and nothing opens. */
async function stubPrint(page: Page): Promise<void> {
  await page.evaluate(() => {
    (window as unknown as { print: () => void }).print = () => {};
  });
}

interface Snapshot {
  output: string;
  receiptText: string;
  steps: string;
  pressed: Record<PillName, string | null>;
}

/** Everything the question must leave exactly as it was. */
async function snapshot(page: Page): Promise<Snapshot> {
  // Read from the DOM, not by role: while the question is open the rest of the
  // page is hidden from the accessibility tree, which is the point of it.
  const pressed = await page.evaluate(() => {
    const out: Record<string, string | null> = {};
    for (const el of Array.from(document.querySelectorAll<HTMLElement>(".km-input-choice"))) {
      if (el.getClientRects().length === 0) continue;
      out[(el.textContent ?? "").trim()] = el.getAttribute("aria-pressed");
    }
    return out;
  }) as Record<PillName, string | null>;
  return {
    output: await outputValue(page),
    receiptText: (await receipt(page).textContent()) ?? "",
    steps: (await visible(page.getByTestId("workflow-steps")).innerText()),
    pressed,
  };
}

async function expectUnchanged(page: Page, before: Snapshot): Promise<void> {
  await expect(ask(page)).toHaveCount(0);
  await expect(receipt(page), "the receipt went with a switch that was refused").toBeVisible();
  expect(await outputValue(page), "the only copy of the container changed").toBe(before.output);
  expect(await snapshot(page)).toEqual(before);
}

/** What is left once the switch is allowed to go through: nothing of the backup. */
async function expectDiscarded(page: Page, target: PillName): Promise<void> {
  await expect(ask(page)).toHaveCount(0);
  await expect(pill(page, target)).toHaveAttribute("aria-pressed", "true");
  await expect(receipt(page)).toHaveCount(0);
  expect(await outputValue(page)).toBe("");
  // The Recovery tab reads the created backup, and says there is none.
  await nav(page, "Recovery").click();
  await expect(page.getByText("No newly created backup in this session")).toBeVisible();
  await nav(page, "Encrypt").click();
}

const TARGETS: Record<"Text" | "Seed phrase", PillName[]> = {
  Text: ["File", "Seed phrase"],
  "Seed phrase": ["Text", "File"],
};

test.beforeEach(async ({ page }) => {
  await page.goto("/");
});

// ---------------------------------------------------------------- the question

for (const [from, targets] of Object.entries(TARGETS) as [keyof typeof TARGETS, PillName[]][]) {
  for (const target of targets) {
    test(`${from} seal, then ${target}: the question is asked and nothing has moved`, async ({ page }) => {
      if (from === "Text") await sealText(page);
      else await sealSeed(page);
      const before = await snapshot(page);
      expect(before.output.length).toBeGreaterThan(0);

      await pill(page, target).click();

      await expect(ask(page), "the backup was about to be discarded with no question").toBeVisible();
      // Nothing happens behind the question.
      expect(await outputValue(page)).toBe(before.output);
      await expect(receipt(page)).toBeVisible();
      expect(await snapshot(page)).toEqual(before);
    });
  }
}

test("the question names what is lost, in plain words", async ({ page }) => {
  await sealText(page);
  await pill(page, "Seed phrase").click();
  const dialog = ask(page);
  await expect(dialog).toBeVisible();
  await expect(dialog).toHaveAccessibleName("Switch and lose this backup?");
  const description = (await dialog.getAttribute("aria-describedby")) ?? "";
  expect(description, "the dialog has no description for a screen reader").not.toBe("");
  const text = (await page.locator(`[id="${description}"]`).textContent()) ?? "";
  expect(text).toBe(
    "This backup has not been downloaded as a .keym file or printed from this page. Switching to Seed phrase clears it " +
      "from the page. The text and the password were cleared when it was sealed, so it may be the only copy. " +
      "It cannot be brought back.",
  );
  expect(text + (await dialog.textContent())).not.toMatch(/—|:/);
  await expect(dialog.getByRole("button")).toHaveText(["Switch and lose it", "Keep the backup", "Close"]);
});

test("the open question has no WCAG 2.1 A or AA violations", async ({ page }) => {
  await sealText(page);
  await pill(page, "File").click();
  await expect(ask(page)).toBeVisible();
  await page.evaluate(async () => {
    await document.fonts.ready;
    await Promise.all(document.getAnimations()
      .filter((a) => a.effect?.getTiming().iterations !== Infinity)
      .map((a) => a.finished.catch(() => {})));
  });
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(results.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(" | ")}`)).toEqual([]);
});

// ---------------------------------------------------------------- keeping

for (const [from, target] of [
  ["Text", "File"],
  ["Text", "Seed phrase"],
  ["Seed phrase", "Text"],
  ["Seed phrase", "File"],
] as const) {
  test(`${from} seal, ${target}, Keep the backup: container, receipt, steps and pills are as they were`, async ({ page }) => {
    if (from === "Text") await sealText(page);
    else await sealSeed(page);
    const before = await snapshot(page);

    await pill(page, target).click();
    await expect(ask(page)).toBeVisible();
    await keepButton(page).click();

    await expectUnchanged(page, before);
    await expect(pill(page, target), "focus did not go back to the pill that was pressed").toBeFocused();
  });

  test(`${from} seal, ${target}, Escape: container, receipt, steps and pills are as they were`, async ({ page }) => {
    if (from === "Text") await sealText(page);
    else await sealSeed(page);
    const before = await snapshot(page);

    await pill(page, target).click();
    await expect(ask(page)).toBeVisible();
    await page.keyboard.press("Escape");

    await expectUnchanged(page, before);
    await expect(pill(page, target)).toBeFocused();
  });
}

test("a click outside the question keeps the backup", async ({ page }) => {
  await sealText(page);
  const before = await snapshot(page);
  await pill(page, "File").click();
  await expect(ask(page)).toBeVisible();
  // The dialog becomes visible before its outside pointer listener attaches.
  // A trial waits for an actionable, stable dialog without pressing Keep.
  await keepButton(page).click({ trial: true });
  await page.mouse.click(4, 4);
  await expectUnchanged(page, before);
});

test("the corner Close keeps the backup", async ({ page }) => {
  await sealText(page);
  const before = await snapshot(page);
  await pill(page, "File").click();
  await expect(ask(page)).toBeVisible();
  await ask(page).getByRole("button", { name: "Close" }).click();
  await expectUnchanged(page, before);
});

test("after Keep the next press asks again, and the backup is still the one that was sealed", async ({ page }) => {
  const container = await sealText(page);
  await pill(page, "File").click();
  await keepButton(page).click();
  await expect(ask(page)).toHaveCount(0);
  await pill(page, "Seed phrase").click();
  await expect(ask(page)).toBeVisible();
  await keepButton(page).click();
  expect(await outputValue(page)).toBe(container);
});

// ---------------------------------------------------------------- switching

for (const [from, target] of [
  ["Text", "File"],
  ["Text", "Seed phrase"],
  ["Seed phrase", "Text"],
  ["Seed phrase", "File"],
] as const) {
  test(`${from} seal, ${target}, Switch and lose it: the switch happens as it always did`, async ({ page }) => {
    if (from === "Text") await sealText(page);
    else await sealSeed(page);

    await pill(page, target).click();
    await expect(ask(page)).toBeVisible();
    await switchButton(page).click();

    await expectDiscarded(page, target);
    if (target === "File") await expect(page.locator("#encrypt-file")).toHaveCount(1);
    if (target === "Seed phrase") await expect(page.getByTestId("seed-grid")).toBeVisible();
    if (target === "Text") await expect(page.getByTestId("seed-grid")).toHaveCount(0);
  });
}

test("after Switch and lose it focus is on the pill that was pressed", async ({ page }) => {
  await sealText(page);
  await pill(page, "File").click();
  await switchButton(page).click();
  await expect(ask(page)).toHaveCount(0);
  await expect(pill(page, "File")).toBeFocused();
});

// ---------------------------------------------------------------- focus

test("the question opens on Keep, holds focus while open, and is operable from the keyboard", async ({ page }) => {
  await sealText(page);
  await pill(page, "File").click();
  await expect(ask(page)).toBeVisible();
  await expect(keepButton(page), "the default focus is not the safe choice").toBeFocused();

  const inside = () =>
    page.evaluate(() => !!document.activeElement?.closest('[role="alertdialog"]'));
  for (let i = 0; i < 6; i++) {
    await page.keyboard.press("Tab");
    expect(await inside(), `Tab ${i + 1} left the question`).toBe(true);
  }
  for (let i = 0; i < 6; i++) {
    await page.keyboard.press("Shift+Tab");
    expect(await inside(), `Shift+Tab ${i + 1} left the question`).toBe(true);
  }

  // Enter on the default does the safe thing.
  await keepButton(page).focus();
  const before = await outputValue(page);
  await page.keyboard.press("Enter");
  await expect(ask(page)).toHaveCount(0);
  expect(await outputValue(page)).toBe(before);

  // And the other choice is reachable and works without a mouse.
  await pill(page, "File").click();
  await expect(keepButton(page)).toBeFocused();
  await switchButton(page).focus();
  await page.keyboard.press("Enter");
  await expect(pill(page, "File")).toHaveAttribute("aria-pressed", "true");
  expect(await outputValue(page)).toBe("");
});

test("focus goes back to the pill even when the press did not focus it", async ({ page }) => {
  // Safari does not focus a button that is clicked. A script click is the same
  // press: focus stays wherever it was, and the shared focus return would send
  // it there.
  await sealText(page);
  await visible(page.getByPlaceholder("Enter a strong password")).focus();
  await pill(page, "File").evaluate((el) => (el as HTMLElement).click());
  await expect(ask(page)).toBeVisible();
  await keepButton(page).click();
  await expect(ask(page)).toHaveCount(0);
  await expect(pill(page, "File"), "focus went somewhere other than the pill that was pressed").toBeFocused();
});

// ---------------------------------------------------------------- no question

test("no backup, no question: every switch is instant", async ({ page }) => {
  await expect(pill(page, "File")).toHaveAttribute("aria-pressed", "true");
  await pill(page, "Text").click();
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");
  await visible(page.getByPlaceholder("Enter text to encrypt")).fill(SECRET);
  await pill(page, "Seed phrase").click();
  await expect(pill(page, "Seed phrase")).toHaveAttribute("aria-pressed", "true");
  await pill(page, "File").click();
  await expect(pill(page, "File")).toHaveAttribute("aria-pressed", "true");
  await pill(page, "Text").click();
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");
  await expect(ask(page)).toHaveCount(0);
});

test("a File seal leaves nothing on screen to lose, so the switch is instant", async ({ page }) => {
  await appReady(page); // setInputFiles does not wait for the self-test gate
  await page.locator("#encrypt-file").setInputFiles({
    name: "scan.bin",
    mimeType: "application/octet-stream",
    buffer: Buffer.from("pretend this is a file worth keeping"),
  });
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Encrypt File$/i })).click();
  await expect(receipt(page)).toBeVisible({ timeout: 90_000 });

  await pill(page, "Text").click();
  await expect(ask(page)).toHaveCount(0);
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");
});

test("the Decrypt tab is not asked: a different pill clears the decrypted text, as it always did", async ({ page }) => {
  await useTextMode(page);
  const container = await encryptText(page, SECRET, STRONG_PASSWORD);
  expect(await decryptText(page, container, STRONG_PASSWORD)).toBe(SECRET);

  await pill(page, "File").click();

  await expect(ask(page)).toHaveCount(0);
  await expect(pill(page, "File")).toHaveAttribute("aria-pressed", "true");
  expect(await outputValue(page), "this is the behaviour recorded for the owner, not a guard").toBe("");
  // The backup made on Encrypt was not touched by it.
  await nav(page, "Encrypt").click();
  await expect(receipt(page)).toBeVisible();
});

test("a seal still running is ended by a different pill, with no question, as it always was", async ({ page, browserName }) => {
  test.skip(browserName !== "chromium", "window timings measured on Chromium only");
  test.setTimeout(240_000);
  await useTextMode(page);
  await slowKdf(page);
  await visible(page.getByPlaceholder("Enter text to encrypt")).fill(SECRET);
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  void visible(page.getByRole("button", { name: /^Encrypt Text$/i })).click().catch(() => {});
  await expect(
    page.locator(".animate-spin").first(),
    "the seal was not in flight, so the press below proves nothing",
  ).toBeVisible({ timeout: 20_000 });

  await pill(page, "File").click();

  await expect(ask(page), "no backup exists while the seal runs, so there is nothing to ask about").toHaveCount(0);
  await expect(pill(page, "File")).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator(".animate-spin")).toHaveCount(0);
  // Long enough for the seal to have finished had it not been ended.
  await page.waitForTimeout(6_000);
  await expect(receipt(page), "the seal was meant to be ended by the switch").toHaveCount(0);
  expect(await outputValue(page)).toBe("");
});

// ---------------------------------------------------------------- the same pill

test("the pill that is already pressed still does nothing and asks nothing", async ({ page }) => {
  const container = await sealText(page);
  await pill(page, "Text").click();
  await expect(ask(page)).toHaveCount(0);
  await expect(receipt(page)).toBeVisible();
  expect(await outputValue(page)).toBe(container);
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");
});

test("the Seed phrase pill that is already pressed still does nothing and asks nothing", async ({ page }) => {
  const container = await sealSeed(page);
  await pill(page, "Seed phrase").click();
  await expect(ask(page)).toHaveCount(0);
  await expect(receipt(page)).toBeVisible();
  expect(await outputValue(page)).toBe(container);
  await expect(pill(page, "Seed phrase")).toHaveAttribute("aria-pressed", "true");
});

// ---------------------------------------------------------------- exported

/** The saved-copy step moves to started once the page has asked for an export. */
async function expectExportRecorded(page: Page): Promise<void> {
  await expect(
    visible(page.locator('[data-testid="workflow-steps"] li[data-step="saved-copy"]')),
    "the page did not record the export, so the test below would prove nothing",
  ).toHaveAttribute("data-state", "started");
}

async function expectNoQuestionNow(page: Page): Promise<void> {
  const container = await outputValue(page);
  await pill(page, "File").click();
  await expect(ask(page), "an exported backup was asked about").toHaveCount(0);
  await expect(pill(page, "File")).toHaveAttribute("aria-pressed", "true");
  expect(container.length).toBeGreaterThan(0);
  expect(await outputValue(page)).toBe("");
}

test("Download .keym on the receipt counts as exported", async ({ page }) => {
  await sealText(page);
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    visible(page.getByRole("button", { name: "Download .keym" })).click(),
  ]);
  expect(download.suggestedFilename()).toMatch(/\.keym$/);
  await expectExportRecorded(page);
  await expectNoQuestionNow(page);
});

test("Print paper vault on the receipt counts as exported", async ({ page }) => {
  await sealText(page);
  await stubPrint(page);
  await visible(page.getByRole("button", { name: "Print paper vault" })).click();
  await expectExportRecorded(page);
  await expectNoQuestionNow(page);
});

test("Download container on the Recovery tab counts as exported", async ({ page }) => {
  await sealText(page);
  await nav(page, "Recovery").click();
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    visible(page.getByRole("button", { name: "Download container" })).click(),
  ]);
  expect(download.suggestedFilename()).toMatch(/\.keym$/);
  await nav(page, "Encrypt").click();
  await expectExportRecorded(page);
  await expectNoQuestionNow(page);
});

test("Print paper vault in the shares dialog counts as exported", async ({ page }) => {
  await useTextMode(page);
  await visible(page.getByRole("button", { name: /^Advanced/ })).click();
  const sharesSwitch = visible(page.getByRole("switch", { name: "Recovery shares" }));
  await expect(async () => {
    if ((await sharesSwitch.getAttribute("aria-checked")) !== "true") await sharesSwitch.click();
    await expect(sharesSwitch).toHaveAttribute("aria-checked", "true", { timeout: 1_000 });
  }).toPass({ timeout: 20_000 });
  await visible(page.getByLabel("Shares to print")).fill("3");
  await visible(page.getByLabel("Needed to open")).fill("2");
  await encryptText(page, SECRET, STRONG_PASSWORD);
  await stubPrint(page);
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible({ timeout: 60_000 });
  await visible(dialog.getByRole("button", { name: /Print paper vault/i })).click();
  await dialog.getByRole("button", { name: "I have saved these shares" }).click();
  await expect(dialog).toHaveCount(0);
  await expectExportRecorded(page);
  await expectNoQuestionNow(page);
});

test("an export of one backup does not excuse the next one", async ({ page }) => {
  await sealText(page);
  await Promise.all([
    page.waitForEvent("download"),
    visible(page.getByRole("button", { name: "Download .keym" })).click(),
  ]);
  await expectExportRecorded(page);

  // A new seal is a new container, with no export started from it.
  const second = await encryptText(page, `${SECRET}-second`, STRONG_PASSWORD);
  await expect(receipt(page)).toBeVisible();
  await expect(
    visible(page.locator('[data-testid="workflow-steps"] li[data-step="saved-copy"]')),
  ).not.toHaveAttribute("data-state", "started");
  await pill(page, "File").click();
  await expect(ask(page), "the second backup was never exported").toBeVisible();
  await keepButton(page).click();
  expect(await outputValue(page)).toBe(second);
});

// ---------------------------------------------------------------- not exported

test("copying the container does not count as exported", async ({ page, context, browserName }) => {
  if (browserName === "chromium") {
    await context.grantPermissions(["clipboard-read", "clipboard-write"]).catch(() => {});
  }
  const container = await sealText(page);
  await visible(page.getByRole("button", { name: "Copy encrypted text" })).click();
  if (browserName === "chromium") {
    await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe(container);
  }

  await pill(page, "File").click();
  await expect(ask(page), "a copy was taken for a saved file").toBeVisible();
  await keepButton(page).click();
  expect(await outputValue(page)).toBe(container);
});

test("downloading the QR picture does not count as exported", async ({ page }) => {
  const container = await sealText(page);
  await visible(page.getByRole("button", { name: "Show encrypted text as a QR code" })).click();
  const qr = page.getByRole("dialog");
  await expect(qr).toBeVisible();
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    qr.getByRole("button", { name: /Download/ }).click(),
  ]);
  expect(download.suggestedFilename()).not.toBe("");
  await qr.getByRole("button", { name: "Close" }).click();
  await expect(qr).toHaveCount(0);

  await pill(page, "File").click();
  await expect(ask(page), "a QR picture was taken for a saved file").toBeVisible();
  await keepButton(page).click();
  expect(await outputValue(page)).toBe(container);
});

test("downloading the self-extracting page does not count as exported", async ({ page }) => {
  const container = await sealText(page, "webcrypto");
  const control = visible(page.getByTestId("selfextract-download"));
  await expect(control).toBeVisible();
  const [download] = await Promise.all([page.waitForEvent("download"), control.click()]);
  expect(download.suggestedFilename()).toMatch(/\.html$/);

  await pill(page, "File").click();
  await expect(ask(page), "the page that carries the backup was taken for the backup").toBeVisible();
  await keepButton(page).click();
  expect(await outputValue(page)).toBe(container);
});

test("the question's first sentence stays true after the QR picture and the self-extracting page were saved", async ({ page }) => {
  // Neither download is a .keym file, so neither is an export, and the
  // question must not say the backup was not downloaded at all.
  await sealText(page, "webcrypto");
  await visible(page.getByRole("button", { name: "Show encrypted text as a QR code" })).click();
  const qr = page.getByRole("dialog");
  await expect(qr).toBeVisible();
  const [picture] = await Promise.all([
    page.waitForEvent("download"),
    qr.getByRole("button", { name: /Download/ }).click(),
  ]);
  await qr.getByRole("button", { name: "Close" }).click();
  await expect(qr).toHaveCount(0);
  const [selfExtracting] = await Promise.all([
    page.waitForEvent("download"),
    visible(page.getByTestId("selfextract-download")).click(),
  ]);
  expect(picture.suggestedFilename()).not.toMatch(/\.keym$/);
  expect(selfExtracting.suggestedFilename()).not.toMatch(/\.keym$/);

  await pill(page, "File").click();
  const dialog = ask(page);
  await expect(dialog).toBeVisible();
  const text = (await page.locator(`[id="${(await dialog.getAttribute("aria-describedby")) ?? ""}"]`).textContent()) ?? "";
  expect(text, "the sentence says a download that was not a .keym file never happened").toMatch(
    /^This backup has not been downloaded as a \.keym file or printed from this page\./,
  );
  expect(text).not.toContain("downloaded or printed");
  await keepButton(page).click();
});

test("a trip to the Decrypt tab and back does not count as exported", async ({ page }) => {
  const container = await sealText(page);
  await nav(page, "Decrypt").click();
  await nav(page, "Encrypt").click();
  expect(await outputValue(page)).toBe(container);

  await pill(page, "File").click();
  await expect(ask(page)).toBeVisible();
  await keepButton(page).click();
  expect(await outputValue(page)).toBe(container);
});

// ---------------------------------------------------------------- the other callers

test("the Encrypt a file door asks, and Keep leaves the form as it was", async ({ page }) => {
  await sealText(page);
  const before = await snapshot(page);
  await visible(page.getByTestId("door-file")).click();
  await expect(ask(page)).toBeVisible();
  await keepButton(page).click();
  await expectUnchanged(page, before);
  await expect(visible(page.getByTestId("door-file"))).toBeFocused();
});

test("the Encrypt a file door, Switch and lose it, does what the door always did", async ({ page }) => {
  await sealText(page);
  await visible(page.getByTestId("door-file")).click();
  await expect(ask(page)).toBeVisible();
  await switchButton(page).click();
  await expectDiscarded(page, "File");
});

test("the seed phrase door asks, and Switch and lose it opens the grid with shares on", async ({ page }) => {
  await sealText(page);
  await visible(page.getByTestId("door-seed")).click();
  await expect(ask(page)).toBeVisible();
  await expect(ask(page)).toContainText("Switching to Seed phrase");
  await switchButton(page).click();
  await expect(page.getByTestId("seed-grid")).toBeVisible();
  await expect(pill(page, "Seed phrase")).toHaveAttribute("aria-pressed", "true");
  await expect(receipt(page)).toHaveCount(0);
  expect(await outputValue(page)).toBe("");
});

test("a door does not ask once the backup has been exported", async ({ page }) => {
  await sealText(page);
  await Promise.all([
    page.waitForEvent("download"),
    visible(page.getByRole("button", { name: "Download .keym" })).click(),
  ]);
  await expectExportRecorded(page);
  await visible(page.getByTestId("door-file")).click();
  await expect(ask(page)).toHaveCount(0);
  await expect(pill(page, "File")).toHaveAttribute("aria-pressed", "true");
});

test("the command bar's seed phrase door asks, and Keep leaves the backup", async ({ page }) => {
  const container = await sealText(page);
  const before = await snapshot(page);
  await page.keyboard.press("Control+k");
  await page.getByRole("combobox", { name: "Filter commands" }).fill("seed phrase");
  await page.getByRole("option", { name: /Back up a seed phrase/ }).click();
  await expect(ask(page)).toBeVisible();
  await keepButton(page).click();
  await expectUnchanged(page, before);
  expect(await outputValue(page)).toBe(container);
});

test("a door on the Workspace page asks there, and Keep leaves the page on the Workspace", async ({ page }) => {
  const container = await sealText(page);
  await nav(page, "Workspace").click();
  await expect(nav(page, "Workspace")).toHaveAttribute("aria-selected", "true");
  await visible(page.getByRole("button", { name: /Encrypt a file/ })).click();
  await expect(ask(page)).toBeVisible();
  await keepButton(page).click();
  await expect(ask(page)).toHaveCount(0);
  await expect(nav(page, "Workspace"), "the page moved while the question was open").toHaveAttribute("aria-selected", "true");
  await nav(page, "Encrypt").click();
  expect(await outputValue(page)).toBe(container);
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");
});

test("a door from another tab does not ask: the backup comes back and the file door lands on it", async ({ page }) => {
  const container = await sealText(page);
  await nav(page, "Decrypt").click();
  await visible(page.getByTestId("door-file")).click();
  await expect(ask(page)).toHaveCount(0);
  await expect(nav(page, "Encrypt")).toHaveAttribute("aria-selected", "true");
  expect(await outputValue(page), "the backup the mode change put back was erased").toBe(container);
  await expect(receipt(page)).toBeVisible();
});

test("setting up an inheritance does not ask and does not touch the backup", async ({ page }) => {
  const container = await sealText(page);
  await page.keyboard.press("Control+k");
  await page.getByRole("combobox", { name: "Filter commands" }).fill("inheritance");
  await page.getByRole("option", { name: /Set up an inheritance/ }).click();
  await expect(ask(page)).toHaveCount(0);
  await expect(receipt(page)).toBeVisible();
  expect(await outputValue(page)).toBe(container);
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");
});

test("the question closes if the backup is wiped while it is open, and answers nothing", async ({ page }) => {
  await sealText(page);
  await pill(page, "File").click();
  await expect(ask(page)).toBeVisible();
  // The command bar opens over the question, and its Wipe now is the same wipe
  // the lock and the button run: the page forgets everything, the backup too.
  await page.keyboard.press("Control+k");
  await page.getByRole("combobox", { name: "Filter commands" }).fill("wipe");
  await page.getByRole("option", { name: /Wipe now/ }).click();
  await expect(ask(page)).toHaveCount(0);
  await expect(receipt(page)).toHaveCount(0);
  await expect(pill(page, "Text"), "a wipe is not a switch").toHaveAttribute("aria-pressed", "true");
});

// ---------------------------------------------------------------- review follow-ups

test("Switch and lose it from a Workspace page door puts focus on the pill switched to, not on the page", async ({ page }) => {
  await sealText(page);
  await nav(page, "Workspace").click();
  await visible(page.getByRole("button", { name: /Encrypt a file/ })).click();
  await expect(ask(page)).toBeVisible();
  await switchButton(page).click();
  await expect(ask(page)).toHaveCount(0);
  await expect(pill(page, "File")).toHaveAttribute("aria-pressed", "true");
  await expect(pill(page, "File"), "focus fell to the page after the door was unmounted").toBeFocused();
  expect(await page.evaluate(() => document.activeElement?.tagName)).not.toBe("BODY");
});

for (const answer of ["Keep", "Switch"] as const) {
  test(`the question keeps naming where the switch was going while it closes (${answer})`, async ({ page }) => {
    await sealText(page);
    // Every text the description takes, from now until the question is gone.
    await page.evaluate(() => {
      const seen: string[] = [];
      (window as unknown as { __descriptions: string[] }).__descriptions = seen;
      const sample = () => {
        const dialog = document.querySelector('[role="alertdialog"]');
        const id = dialog?.getAttribute("aria-describedby");
        const text = id ? document.getElementById(id)?.textContent : null;
        if (text && seen[seen.length - 1] !== text) seen.push(text);
      };
      new MutationObserver(sample).observe(document.body, { subtree: true, childList: true, characterData: true, attributes: true });
      const tick = () => { sample(); requestAnimationFrame(tick); };
      requestAnimationFrame(tick);
    });
    await pill(page, "Seed phrase").click();
    await expect(ask(page)).toBeVisible();
    await (answer === "Keep" ? keepButton(page) : switchButton(page)).click();
    await expect(ask(page)).toHaveCount(0);
    const seen = await page.evaluate(() => (window as unknown as { __descriptions: string[] }).__descriptions);
    expect(seen.length, "the observer saw no description, so it proves nothing").toBeGreaterThan(0);
    for (const text of seen) {
      expect(text, "the question stopped naming the input while it closed").toContain("Switching to Seed phrase clears it");
    }
  });
}

test("the idle lock does not close the question or touch the backup, and Switch still works", async ({ page }) => {
  await page.clock.install();
  await page.goto("/");
  await useTextMode(page);
  await selectCrypto(page, "pbkdf2", "aes");
  const container = await encryptText(page, SECRET, STRONG_PASSWORD);
  await expect(receipt(page)).toBeVisible();
  // Sealing cleared the password, so with only the container on screen there is
  // nothing for the lock to clear. A password typed for the next backup is a
  // secret again, and arms it.
  await visible(page.getByPlaceholder("Enter a strong password")).fill("a password for the next backup");
  await pill(page, "File").click();
  await expect(ask(page)).toBeVisible();

  // Nothing touched for longer than the lock allows: the warning shows, then
  // goes without a click, which is the lock firing.
  // Read from the DOM, not by role: the open question hides the rest of the
  // page, the warning included, from the accessibility tree.
  const warning = page.locator("button", { hasText: /Keep open/i });
  await page.clock.runFor("04:40");
  await expect(warning.first()).toBeAttached();
  await page.clock.runFor("00:50");
  await expect(warning).toHaveCount(0);

  expect(
    await page.evaluate(() => [...document.querySelectorAll("input")].some((el) => el.value.includes("next backup"))),
    "the lock did not fire, so the test proves nothing",
  ).toBe(false);
  await expect(ask(page), "the lock closed the question").toBeVisible();
  expect(await outputValue(page), "the lock took the unsaved backup").toBe(container);
  await switchButton(page).click();
  await expect(pill(page, "File")).toHaveAttribute("aria-pressed", "true");
  expect(await outputValue(page)).toBe("");
});

// ---------------------------------------------------------------- a switch the grid refuses

/**
 * The Seed phrase grid refuses a text it cannot put in order (see
 * seed-bypass-paths.spec.ts): a two-column list copied row by row, numbered in
 * a style the reader does not know, 12 to 24 words. A refused switch is not a
 * switch. It must not ask the question above, because the answer would change
 * nothing, and it must not discard what that question guards.
 *
 * Reachable: a seal clears the text box but not the backup, and typing new
 * text into the box afterwards does not end the backup either. The first helper
 * asserts that before anything relies on it. The phrase is synthetic.
 */
const { phrase: SWAP_PHRASE } = findSwappable(12);
const HALF = SWAP_PHRASE.length / 2;
/** "1- w1<TAB>7- w7" per line: a numbering style the grid does not read. */
const REFUSABLE = SWAP_PHRASE.slice(0, HALF)
  .map((w, r) => `${r + 1}- ${w}\t${r + 1 + HALF}- ${SWAP_PHRASE[r + HALF]}`)
  .join("\n");
const textBox = (page: Page) => visible(page.getByPlaceholder("Enter text to encrypt"));
const textNotice = (page: Page) => page.locator("#text-secret-size-error");
const NOT_OPENED = "The Seed phrase grid was not opened, and the text is unchanged.";

/** Seal SECRET, then put a refusable list in the Text box. The backup is still on screen. */
async function sealThenTypeRefusable(page: Page): Promise<string> {
  const container = await sealText(page);
  await textBox(page).fill(REFUSABLE);
  await expect(receipt(page), "typing in the box ended the backup, so the state under test is unreachable").toBeVisible();
  expect(await outputValue(page)).toBe(container);
  return container;
}

/** Seal SECRET and start an export from it, then put a refusable list in the Text box. */
async function sealExportThenTypeRefusable(page: Page): Promise<string> {
  const container = await sealText(page);
  await Promise.all([
    page.waitForEvent("download"),
    visible(page.getByRole("button", { name: "Download .keym" })).click(),
  ]);
  await expectExportRecorded(page);
  await textBox(page).fill(REFUSABLE);
  await expect(receipt(page)).toBeVisible();
  return container;
}

/** The refusal happened and nothing else did. */
async function expectRefusedAndKept(page: Page, container: string, before: Snapshot): Promise<void> {
  await expect(ask(page), "a switch that was refused asked a question").toHaveCount(0);
  await expect(textNotice(page)).toContainText(NOT_OPENED);
  await expect(textBox(page)).toHaveValue(REFUSABLE);
  await expect(page.getByTestId("seed-grid")).toHaveCount(0);
  await expect(receipt(page), "a refused switch discarded the backup").toBeVisible();
  expect(await outputValue(page), "a refused switch changed the only copy").toBe(container);
  expect(await snapshot(page)).toEqual(before);
  await expect(pill(page, "Text")).toHaveAttribute("aria-pressed", "true");
  await expect(pill(page, "Seed phrase")).toHaveAttribute("aria-pressed", "false");
}

async function expectSharesOff(page: Page): Promise<void> {
  const advanced = visible(page.getByRole("button", { name: /^Advanced/ }));
  if ((await advanced.getAttribute("aria-expanded")) !== "true") await advanced.click();
  await expect(page.locator("#shamir-enabled")).toHaveAttribute("aria-checked", "false");
}

test("an unexported backup, a refusable text, the Seed phrase pill: no question, the backup stays, the notice says why", async ({ page }) => {
  const container = await sealThenTypeRefusable(page);
  const before = await snapshot(page);
  await pill(page, "Seed phrase").click();
  await expectRefusedAndKept(page, container, before);
});

test("an exported backup, a refusable text, the Seed phrase pill: the backup stays too", async ({ page }) => {
  const container = await sealExportThenTypeRefusable(page);
  const before = await snapshot(page);
  await pill(page, "Seed phrase").click();
  await expectRefusedAndKept(page, container, before);
});

test("the refused press can be repeated, and a corrected text then meets the question as any switch does", async ({ page }) => {
  const container = await sealThenTypeRefusable(page);
  const before = await snapshot(page);
  await pill(page, "Seed phrase").click();
  await pill(page, "Seed phrase").click();
  await expectRefusedAndKept(page, container, before);
  // The words, plainly, in the order they stand: the grid can read that, so
  // this is a real switch that would discard the backup, and it asks.
  await textBox(page).fill(SWAP_PHRASE.join(" "));
  await expect(textNotice(page)).toHaveCount(0);
  await pill(page, "Seed phrase").click();
  await expect(ask(page)).toBeVisible();
  await expect(ask(page)).toContainText("Switching to Seed phrase");
  await keepButton(page).click();
  await expect(receipt(page)).toBeVisible();
  expect(await outputValue(page)).toBe(container);
  await pill(page, "Seed phrase").click();
  await switchButton(page).click();
  await expect(page.getByTestId("seed-grid")).toBeVisible();
  await expect(receipt(page)).toHaveCount(0);
  for (const [i, w] of SWAP_PHRASE.entries()) {
    await expect(visible(page.getByRole("combobox", { name: `Word ${i + 1}`, exact: true }))).toHaveValue(w);
  }
});

test("the seed phrase door, a refusable text and an unexported backup: no question, no shares, the backup stays", async ({ page }) => {
  const container = await sealThenTypeRefusable(page);
  const before = await snapshot(page);
  await visible(page.getByTestId("door-seed")).click();
  await expectRefusedAndKept(page, container, before);
  await expect(visible(page.getByTestId("door-seed"))).toHaveAttribute("aria-pressed", "false");
  await expectSharesOff(page);
});

test("the seed phrase door on the Workspace page: refused, the Text box and notice are shown and focus is not lost", async ({ page }) => {
  const container = await sealThenTypeRefusable(page);
  const before = await snapshot(page);
  await nav(page, "Workspace").click();
  await visible(page.getByRole("button", { name: /Back up a seed phrase/ })).click();
  await expect(nav(page, "Encrypt")).toHaveAttribute("aria-selected", "true");
  await expectRefusedAndKept(page, container, before);
  await expectSharesOff(page);
  expect(
    await page.evaluate(() => document.activeElement?.tagName),
    "focus fell to the page when the door that was pressed went away",
  ).not.toBe("BODY");
});

test("the command bar's seed phrase door, a refusable text and an unexported backup: refused, nothing lost", async ({ page }) => {
  const container = await sealThenTypeRefusable(page);
  const before = await snapshot(page);
  await page.keyboard.press("Control+k");
  await page.getByRole("combobox", { name: "Filter commands" }).fill("seed phrase");
  await page.getByRole("option", { name: /Back up a seed phrase/ }).click();
  await expectRefusedAndKept(page, container, before);
  await expectSharesOff(page);
  expect(await page.evaluate(() => document.activeElement?.tagName)).not.toBe("BODY");
});

test("an exported backup, a refusable text, the seed phrase door: the backup stays and no shares are turned on", async ({ page }) => {
  const container = await sealExportThenTypeRefusable(page);
  const before = await snapshot(page);
  await visible(page.getByTestId("door-seed")).click();
  await expectRefusedAndKept(page, container, before);
  await expectSharesOff(page);
});

test("a refused switch does not end a seal that is running", async ({ page, browserName }) => {
  test.skip(browserName !== "chromium", "window timings measured on Chromium only");
  test.setTimeout(240_000);
  await useTextMode(page);
  await slowKdf(page);
  await textBox(page).fill(REFUSABLE);
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  void visible(page.getByRole("button", { name: /^Encrypt Text$/i })).click().catch(() => {});
  await expect(
    page.locator(".animate-spin").first(),
    "the seal was not in flight, so the press below proves nothing",
  ).toBeVisible({ timeout: 20_000 });
  await pill(page, "Seed phrase").click();
  await expect(textNotice(page)).toContainText(NOT_OPENED);
  await expect(page.locator(".animate-spin").first(), "a switch that was refused ended the seal under way").toBeVisible();
  // It finishes, and the backup it makes is the one on screen.
  await expect(receipt(page)).toBeVisible({ timeout: 120_000 });
});
