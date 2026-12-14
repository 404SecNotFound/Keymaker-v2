import { test, expect } from "@playwright/test";
import type { Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { encodePaperParts, encodePaperPartsV2, encodePaperPartsForPrint } from "../../src/lib/keym-v2-paper";
import { dearmorKeym2, keym2SlotCountOffset, KEYM2_VERSION_V3 } from "../../src/lib/keym-v2";
import { visible, useTextMode, selectCrypto, STRONG_PASSWORD, capturePrintedSymbols, encryptText } from "./helpers";

/**
 * Roadmap 4.2 — the paper vault print kit.
 *
 * What has to be true is awkward to assert: *what comes out of a printer*. So
 * these snapshot the document from inside `window.print()` — the exact instant
 * the browser hands the page to the print pipeline — and assert on that. Each
 * property is here because breaking it silently produces a page that looks fine
 * on screen and is useless on paper.
 *
 * Snapshotting rather than inspecting afterwards is not incidental: the handler
 * clears the sheet the moment printing returns, so the DOM a test could examine
 * later is deliberately empty. A first attempt at this stubbed `print` as a
 * no-op and then looked for the sheet, and every assertion failed on an element
 * that had already been unmounted exactly as designed.
 */

const SECRET = "Emergency kit — recovery codes 4471-0092, 8823-5510, 6104-7735.";

interface PrintSnapshot {
  sheets: number;
  symbols: number;
  firstCaption: string;
  rules: number;
  text: string;
  /** The cover's three headings, in order. */
  coverCells: string[];
  /** Slot segments in the byte map under the symbols. */
  slotSegments: number;
  /** Recovery strips, and how many of them carry a "Held by" line. */
  strips: number;
  stripNotes: string[];
  heldBy: number;
  /** Container symbols on the strips page — the owner's copy keeps those. */
  stripsPageSymbols: number;
  /** The rehearsal box's text. */
  rehearsal: string;
  /** §4.6 set codes the owner's sheet prints, one per share slot. */
  sheetSetCodes: string[];
  /** The set code each strip's head prints, and the share code under it. */
  stripSetCodes: string[];
  stripShareCodes: string[];
  /** Each container symbol's width in modules, quiet zone included (its viewBox). */
  symbolModules: number[];
}

async function encryptSomething(page: Page) {
  await page.goto("/");
  await useTextMode(page);

  // PBKDF2, not the Argon2id default, and the reason is cost rather than
  // coverage. Nothing below asserts anything about key derivation — these tests
  // are about what reaches the printer: page count, symbols, captions, rules,
  // and that the sheet is unmounted afterwards. A container is a container, and
  // §7.1 splitting does not care how its master key was wrapped.
  //
  // Left on the default, this file ran five memory-hard derivations per engine,
  // fifteen across the matrix, and it was the only encrypting spec that had not
  // opted out — share-lifecycle and shamir-ui both already select pbkdf2 here.
  // On webkit, with two workers, sharing a runner with crypto.spec's own
  // Argon2id cases, that was enough to blow the 90s wait on a test that takes
  // about six seconds: one timeout on an unrelated documentation-only PR, while
  // its four siblings passed in the same run.
  //
  // Argon2id on webkit stays covered by crypto.spec.ts, which is the file whose
  // job that is, and which exercises it on every engine.
  await selectCrypto(page, "pbkdf2", "aes");

  await visible(page.getByPlaceholder("Enter text to encrypt")).fill(SECRET);
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Encrypt Text$/i })).click();
  await page.waitForFunction(
    () => {
      const el = document.querySelector("#output-text") as HTMLTextAreaElement | null;
      return !!el && el.value.startsWith("keym2:");
    },
    null,
    { timeout: 90_000 }
  );
}

/** Enrol a k-of-n share set. The same helper container-inspector.spec.ts carries. */
async function enableShares(page: Page, k: number, n: number) {
  const advanced = visible(page.getByRole("button", { name: /^Advanced/ }));
  if ((await advanced.getAttribute("aria-expanded")) !== "true") await advanced.click();
  await expect(advanced).toHaveAttribute("aria-expanded", "true");

  const sharesSwitch = visible(page.getByRole("switch", { name: "Recovery shares" }));
  await expect(async () => {
    if ((await sharesSwitch.getAttribute("aria-checked")) !== "true") {
      await sharesSwitch.click();
    }
    await expect(sharesSwitch).toHaveAttribute("aria-checked", "true", { timeout: 1_000 });
  }).toPass({ timeout: 20_000 });

  await visible(page.getByLabel("Shares to print")).fill(String(n));
  await visible(page.getByLabel("Needed to open")).fill(String(k));
}

/**
 * Encrypt with a share set enrolled, and leave the one-time shares dialog
 * open: its Print button is the one that hands the sheet the shares.
 */
async function encryptWithShares(
  page: Page, k: number, n: number,
  options: { combined?: boolean; keyFile?: boolean; previousTotal?: number } = {},
) {
  await page.goto("/");
  await useTextMode(page);
  await selectCrypto(page, "pbkdf2", "aes");
  await enableShares(page, k, options.previousTotal ?? n);
  if (options.previousTotal !== undefined) {
    const total = visible(page.getByLabel("Shares to print"));
    await total.clear();
    // Simulate the browser's value update followed by a paste input event.
    await total.evaluate((input: HTMLInputElement, value) => {
      const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
      set.call(input, value);
      input.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertFromPaste", data: value }));
    }, String(n));
  }
  if (options.combined) await visible(page.locator("#shares-need-password")).click();
  const key = { name: "example.key", mimeType: "application/octet-stream", buffer: Buffer.alloc(32, 42) };
  if (options.keyFile) {
    await visible(page.getByRole("switch", { name: /use key file/i })).click();
    await page.locator("#encrypt-keyfile").setInputFiles(key);
  }
  await visible(page.getByPlaceholder("Enter text to encrypt")).fill(SECRET);
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Encrypt Text$/i })).click();
  await expect(page.getByText(new RegExp(`Save these ${n} shares now`))).toBeVisible({ timeout: 90_000 });
  return { dialog: page.getByRole("dialog"), key };
}

/** The slot-count byte of the container the app just wrote, read the way §5 defines it. */
async function slotCountByte(page: Page): Promise<number> {
  const armored = await page.evaluate(
    () => (document.querySelector("#output-text") as HTMLTextAreaElement).value
  );
  const bytes = dearmorKeym2(armored);
  expect(bytes[4], "these tests are written against v3 output").toBe(KEYM2_VERSION_V3);
  return bytes[keym2SlotCountOffset(KEYM2_VERSION_V3)] as number;
}

/**
 * Click Print and return what the document looked like at the moment it printed.
 *
 * Two things this has to work around, both learned the hard way:
 *
 *  - **The click must happen under screen media.** The print rule hides every
 *    element on the page, so under `emulateMedia({media:"print"})` Playwright's
 *    actionability check never sees a visible button and the click times out.
 *  - **The stub throws.** The handler clears the sheet on the line *after*
 *    `window.print()` returns, so a no-op stub unmounts it before anything can
 *    be inspected. Throwing leaves the sheet mounted, which lets a caller
 *    switch to print media afterwards and read the styles the printer would
 *    have used.
 */
async function capturePrint(page: Page, from: "form" | "dialog" = "form"): Promise<PrintSnapshot> {
  await page.evaluate(() => {
    const w = window as unknown as { __snap?: unknown; print: () => void };
    w.__snap = null;
    w.print = () => {
      const el = document.querySelector(".paper-vault") as HTMLElement | null;
      const strips = el ? Array.from(el.querySelectorAll(".pv-strip")) : [];
      w.__snap = {
        sheets: document.querySelectorAll(".paper-vault").length,
        symbols: el ? el.querySelectorAll(".pv-qr svg").length : 0,
        firstCaption: el?.querySelector(".pv-qr figcaption")?.textContent ?? "",
        rules: el ? el.querySelectorAll(".pv-rule").length : 0,
        text: el?.textContent ?? "",
        coverCells: el
          ? Array.from(el.querySelectorAll(".pv-cover-cell h2"), (h) => h.textContent ?? "")
          : [],
        slotSegments: el ? el.querySelectorAll('.pv-bytemap [data-kind="slot"]').length : 0,
        strips: strips.length,
        stripNotes: strips.map((s) => s.querySelector(".pv-strip-note")?.textContent ?? ""),
        heldBy: strips.filter((s) => /Held by/.test(s.textContent ?? "")).length,
        stripsPageSymbols: el ? el.querySelectorAll(".pv-strips .pv-qr svg").length : 0,
        rehearsal: el?.querySelector(".pv-rehearsal")?.textContent ?? "",
        sheetSetCodes: el
          ? Array.from(el.querySelectorAll(".pv-setcode .pv-code"), (c) => c.textContent ?? "")
          : [],
        stripSetCodes: strips.map((s) => s.querySelector(".pv-strip-head .pv-code")?.textContent ?? ""),
        stripShareCodes: strips.map((s) => s.querySelector(".pv-strip-body code")?.textContent ?? ""),
        symbolModules: el
          ? Array.from(el.querySelectorAll(".pv-qr svg"), (svg) =>
              Number((svg.getAttribute("viewBox") ?? "").split(/\s+/)[2] ?? NaN)
            )
          : [],
      };
      throw new Error("print stubbed — see capturePrint()");
    };
  });

  // Two buttons print the sheet: the one under the result, and the one in
  // the one-time shares dialog. While the dialog is up its scrim covers the
  // first, so the caller says which.
  const scope = from === "dialog" ? page.getByRole("dialog") : page;
  await visible(scope.getByRole("button", { name: /Print paper vault/i })).click();
  await page.waitForFunction(
    () => (window as unknown as { __snap: unknown }).__snap !== null,
    null,
    { timeout: 30_000 }
  );
  return page.evaluate(() => (window as unknown as { __snap: PrintSnapshot }).__snap);
}

/**
 * The symbols a multi-part sheet prints can be scanned back in.
 *
 * A container bigger than one symbol is split into several parts. When they were
 * full version-40 symbols, 181 modules wide with their margin, the sheet drew
 * them into a 300px canvas, so
 * at a devicePixelRatio of 1 each module got 1.66 pixels and the printer could
 * only stretch that aliased bitmap: no scale of it decodes. The existing
 * scan-back tests pasted the parts' *text*, which is why nothing caught it.
 * This one feeds every printed symbol, as pixels, to the app's own scanner.
 */
test("every symbol on a multi-part sheet scans back into the container", async ({ page }) => {
  await page.goto("/");
  await useTextMode(page);
  await selectCrypto(page, "pbkdf2", "aes");
  // About six symbols at §7.3's version-25 size: enough that order and a
  // missing page both matter, and each is scanned three times below.
  const secret = Array.from({ length: 300 }, (_, i) => `note line ${i}`).join("\n");
  await visible(page.getByPlaceholder("Enter text to encrypt")).fill(secret);
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Encrypt Text$/i })).click();
  await page.waitForFunction(
    () => (document.querySelector("#output-text") as HTMLTextAreaElement | null)?.value.startsWith("keym2:"),
    null,
    { timeout: 90_000 }
  );
  const armored = await page.evaluate(
    () => (document.querySelector("#output-text") as HTMLTextAreaElement).value
  );

  const preview = await page.getByTestId("seal-receipt").getByTestId("paper-preview").innerText();
  const printed = await capturePrintedSymbols(page, page.getByRole("button", { name: /Print paper vault/i }));
  expect(preview).toContain(printed.parts.length + " backup QR codes");
  expect(printed.parts.length, "this test needs a backup that spans several full symbols").toBeGreaterThan(2);

  await visible(page.getByRole("tab", { name: "Decrypt" })).click();
  await useTextMode(page);
  await page.locator("#qr-scan-input").setInputFiles(
    printed.parts.map((buffer, i) => ({ name: `part-${i + 1}.png`, mimeType: "image/png", buffer }))
  );
  await expect(
    visible(page.locator("#text-secret")),
    "the printed symbols did not scan back into the container"
  ).toHaveValue(armored, { timeout: 60_000 });

  // One symbol short is not a backup yet, and the toast must not say to type
  // the password as if it were.
  await visible(page.getByRole("tab", { name: "Encrypt" })).click();
  await visible(page.getByRole("tab", { name: "Decrypt" })).click();
  await useTextMode(page);
  await page.locator("#qr-scan-input").setInputFiles(
    printed.parts.slice(1).map((buffer, i) => ({ name: `part-${i + 2}.png`, mimeType: "image/png", buffer }))
  );
  await expect(page.getByText(/not a complete backup yet/i).first()).toBeVisible({ timeout: 60_000 });
  await expect(page.getByText(/Type the password to open it/i)).toHaveCount(0);
  await visible(page.getByRole("tab", { name: "Encrypt" })).click();
  await visible(page.getByRole("tab", { name: "Decrypt" })).click();
  await useTextMode(page);
  await page.locator("#qr-scan-input").setInputFiles(
    printed.parts.map((buffer, i) => ({ name: `part-${i + 1}.png`, mimeType: "image/png", buffer }))
  );
  await expect(visible(page.locator("#text-secret"))).toHaveValue(armored, { timeout: 60_000 });

  await visible(page.getByPlaceholder("Enter decryption password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Decrypt Text$/i })).click();
  await expect(visible(page.locator("#output-text"))).toHaveValue(secret, { timeout: 90_000 });
});

/**
 * §7.3 "Symbol size": a printed part is at most a version-25 symbol, 117
 * modules and 121 with the sheet's two-module margin, so each module is 0.38 mm
 * at the sheet's 46 mm rather than a full version-40 symbol's 0.254 mm.
 */
test("a multi-part sheet prints no symbol denser than version 25", async ({ page }) => {
  await page.goto("/");
  await useTextMode(page);
  await selectCrypto(page, "pbkdf2", "aes");
  const secret = Array.from({ length: 300 }, (_, i) => `note line ${i}`).join("\n");
  await visible(page.getByPlaceholder("Enter text to encrypt")).fill(secret);
  await visible(page.getByPlaceholder("Enter a strong password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Encrypt Text$/i })).click();
  await page.waitForFunction(
    () => (document.querySelector("#output-text") as HTMLTextAreaElement | null)?.value.startsWith("keym2:"),
    null,
    { timeout: 90_000 }
  );
  const snap = await capturePrint(page);
  expect(snap.symbolModules.length, "this needs a backup that spans several symbols").toBeGreaterThan(2);
  for (const width of snap.symbolModules) {
    expect(width, "a printed symbol is denser than version 25").toBeLessThanOrEqual(121);
  }
  // The full parts are version 25 exactly: sized to the budget, not under it.
  expect(snap.symbolModules[0]).toBe(121);
});

test.describe("paper vault", () => {
  test("prints a sheet of scannable parts for the container", async ({ page }) => {
    await encryptSomething(page);
    const snap = await capturePrint(page);

    expect(snap.sheets, "no paper vault sheet was in the document when it printed").toBe(1);

    // One symbol per §7.1 part. The encoding itself is gated by the Python
    // conformance suite comparing emitted strings; this gates the wiring.
    expect(snap.symbols).toBe(1);
    expect(snap.firstCaption).toMatch(/part 1 of 1/);
  });

  test("prints black on white, and is invisible on screen", async ({ page }) => {
    await encryptSomething(page);

    // Hidden on screen. If this inverts, the sheet appears in the middle of the
    // app and the app prints its dark self — the debt 4.2 exists to pay.
    await expect(page.locator(".paper-vault")).toHaveCount(0);

    // capturePrint's stub throws, so the sheet is still mounted here and its
    // styles can be read under each medium in turn.
    await capturePrint(page);
    const sheet = page.locator(".paper-vault");
    await expect(sheet).toBeHidden();

    await page.emulateMedia({ media: "print" });
    const ink = await sheet.evaluate((el) => {
      const s = getComputedStyle(el);
      return { display: s.display, visibility: s.visibility, color: s.color, bg: s.backgroundColor };
    });
    const rest = await page.evaluate(() => {
      // The app's own content, by element rather than by label: a text match
      // for a button silently returns nothing when the label differs by mode,
      // and an assertion that cannot find its subject passes for the wrong
      // reason.
      const main = document.querySelector("main");
      const heading = document.querySelector("h1");
      return {
        main: main ? getComputedStyle(main).visibility : "missing",
        heading: heading ? getComputedStyle(heading).visibility : "missing",
      };
    });
    await page.emulateMedia({ media: "screen" });

    expect(ink.display).not.toBe("none");
    expect(ink.visibility).toBe("visible");
    // …and nothing else does. This half is the actual feature: the sheet being
    // styled correctly is no use if the dark app prints around it. A control
    // that deleted the `body *` hide rule left every other assertion here
    // passing, which is how this line came to exist.
    expect(rest.main, "the app's UI still prints alongside the sheet").toBe("hidden");
    expect(rest.heading, "the app's UI still prints alongside the sheet").toBe("hidden");
    // Explicit, not inherited. Inheriting the app's palette is precisely how
    // the previous printout came out as a dark rectangle.
    expect(ink.color).toBe("rgb(0, 0, 0)");
    expect(ink.bg).toBe("rgb(255, 255, 255)");
  });

  test("carries the procedure, not just the squares", async ({ page }) => {
    await encryptSomething(page);
    const snap = await capturePrint(page);

    // Named tools, so the sheet is actionable by someone who has only the
    // sheet. A page of squares with no instructions is a puzzle.
    expect(snap.text).toContain("keym2.py");
    expect(snap.text).toContain("join --in parts.txt");
    expect(snap.text).toContain("docs/RECOVERY.md");

    // The reminder is a ruled line and the sheet says why it is not the
    // password itself.
    expect(snap.text).toMatch(/Password reminder/i);
    expect(snap.text).toMatch(/Not the password/i);
    expect(snap.rules).toBe(2);
  });

  test("prints no secret it was not given", async ({ page }) => {
    await encryptSomething(page);
    const snap = await capturePrint(page);

    // The sheet is handed the container and nothing else. This is what keeps
    // a future edit from "helpfully" printing the plaintext beside the QR.
    expect(snap.text).not.toContain("4471-0092");
    expect(snap.text).not.toContain(STRONG_PASSWORD);
  });

  test("the sheet is not left in the DOM afterwards", async ({ page }) => {
    await encryptSomething(page);

    // A stub that *returns*, unlike capturePrint's — this test is about the
    // cleanup that runs on the line after window.print() comes back.
    await page.evaluate(() => {
      (window as unknown as { print: () => void }).print = () => {};
    });
    await visible(page.getByRole("button", { name: /Print paper vault/i })).click();

    // Rendered on demand and cleared again. The sheet holds the container and,
    // after a share enrolment, the share strings; leaving it mounted would put
    // both somewhere `document.body.textContent` reaches for the rest of the
    // session, which is the surface auto-lock and the field blur exist to
    // shrink.
    await expect(page.locator(".paper-vault")).toHaveCount(0);
  });
});

/**
 * The sheet as a procedure (10× plan, Bet 4).
 *
 * The same snapshot, taken at the instant of printing, asked four more
 * questions: does a cover in plain language come before the squares; does the
 * byte map under them draw one segment per slot the container *actually*
 * holds — the slot-count byte is the authority, read from the armored output
 * the way container-inspector.spec.ts reads it; is every share a strip with a
 * "Held by" line, on a page that carries no container symbol; and is there a
 * rehearsal box to fill in ink. The strips test is the file's negative
 * control: rendered as a list again, its count fails by number.
 */
test.describe("the sheet as a procedure", () => {
  test("opens with a cover in plain language: what this is, what you need, do this", async ({ page }) => {
    await encryptSomething(page);
    const snap = await capturePrint(page);

    expect(snap.coverCells).toEqual(["What this is", "What you need", "Do this"]);
    // Written for someone who did not choose this tool: what the squares
    // are, and how to store the sheet.
    expect(snap.text).toMatch(/The squares on this page are the backup itself/);
    expect(snap.text).toMatch(/Keep this sheet private/);
    expect(snap.text).toMatch(/nothing here depends on it still existing/i);
    // The cover points at the procedure rather than repeating it.
    expect(snap.text).toContain("How to open this without Keymaker");
  });

  test("password-required strips print the same rule in every section", async ({ page }) => {
    const { dialog } = await encryptWithShares(page, 2, 3, { combined: true });
    await expect(dialog.getByTestId("paper-preview")).toContainText("3 separate strips");
    await expect(dialog.getByTestId("paper-preview")).toContainText("Keep the backup separately");
    await visible(page.locator("#strips-carry-backup")).click();
    await expect(dialog.getByTestId("paper-preview")).toContainText("Each includes the encrypted backup");
    const snap = await capturePrint(page, "dialog");
    expect(snap.rehearsal).toContain("with the strips and the password");
    expect(snap.text).not.toMatch(/strips are enough on their own|not the password, and write/);
    expect(snap.stripNotes).toHaveLength(3);
    for (const note of snap.stripNotes) expect(note).toContain("2 strips open it together with the password");
    expect(snap.text).toContain("--shares-from shares.txt");
  });

  test("independent strips work without the key file required by the password", async ({ page }) => {
    const { dialog } = await encryptWithShares(page, 2, 3, { keyFile: true });
    await dialog.getByText("Rehearse now").click();
    await expect(dialog.locator("#rehearsal-file")).toHaveCount(0);
    const strips = await dialog.getByText(/^KMSHARE2:/).allTextContents();
    await dialog.getByLabel("Strips to rehearse with").fill(strips.slice(0, 2).join("\n"));
    await dialog.getByRole("button", { name: "Open with these strips" }).click();
    await expect(dialog.getByTestId("rehearsal-result")).toContainText("Opened in", { timeout: 30000 });
    const snap = await capturePrint(page, "dialog");
    expect(snap.text).toContain("and the original key file, or 2 of the 3 recovery strips");
    expect(snap.rehearsal).toContain("with the strips alone");
  });

  test("combined recovery rehearses with the saved key file and reprints the original rule", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    const { dialog, key } = await encryptWithShares(page, 3, 4, {
      combined: true, keyFile: true, previousTotal: 5,
    });
    const strips = await dialog.getByText(/^KMSHARE2:/).allTextContents();
    await dialog.getByText("Rehearse now").click();
    await dialog.getByLabel("Strips to rehearse with").fill(strips.slice(0, 3).join("\n"));
    await dialog.getByLabel("Password to rehearse with").fill(STRONG_PASSWORD);
    const rehearse = dialog.getByRole("button", { name: "Open with these strips" });
    await rehearse.click();
    await expect(dialog.getByTestId("rehearsal-result")).toContainText("Select the original key file");
    const picker = dialog.locator("#rehearsal-file");
    await picker.setInputFiles({ ...key, buffer: Buffer.alloc(32, 43) });
    await rehearse.click();
    await expect(dialog.getByTestId("rehearsal-result")).toContainText("Check that you selected the original key file");
    await picker.setInputFiles(key);
    await rehearse.click();
    await expect(dialog.getByTestId("rehearsal-result")).toContainText("Opened in", { timeout: 30000 });
    await dialog.getByRole("button", { name: "I have saved these shares" }).click();
    await visible(page.locator("#shares-need-password")).click();
    const snap = await capturePrint(page);
    expect(snap.strips).toBe(0);
    expect(snap.text).toContain("3 of the 4 recovery strips");
    expect(snap.text).toContain("--key-file");
    expect(snap.rehearsal).toContain("with the strips, password and original key file");
    expect(snap.rehearsal).toContain("with strips 1, 2 and 3");
  });

  test("the byte map under the symbols draws one segment per slot the container holds", async ({ page }) => {
    await encryptSomething(page);
    const trueCount = await slotCountByte(page);
    expect(trueCount, "a plain passphrase encrypt writes exactly one slot").toBe(1);

    const snap = await capturePrint(page);
    expect(snap.slotSegments).toBe(trueCount);
    expect(snap.text).toMatch(/1 slot — the ways in/);
    expect(snap.text).toMatch(/bytes of header, then the sealed payload/);
  });

  test("with shares: one strip per envelope, each with a held-by line, on a page without the symbols", async ({ page }) => {
    await encryptWithShares(page, 2, 3);
    const trueCount = await slotCountByte(page);
    expect(trueCount, "a passphrase plus a share set is two slots").toBe(2);

    const snap = await capturePrint(page, "dialog");
    expect(snap.strips, "one strip per share, or an envelope is short a key").toBe(3);
    expect(snap.heldBy, "every strip needs a line for its holder's name").toBe(3);
    expect(snap.text).toContain("Recovery strip 1 of 3");
    expect(snap.text).toContain("Recovery strip 3 of 3");
    expect(snap.text).toMatch(/cut here/);
    // The owner's copy keeps the symbols; a strip is a key and nothing else.
    expect(snap.stripsPageSymbols).toBe(0);
    expect(snap.symbols).toBeGreaterThan(0);
    // The map grew with the container: two slots in the byte, two segments.
    expect(snap.slotSegments).toBe(trueCount);
    // And the strip says what it is to whoever finds it alone.
    for (const note of snap.stripNotes) {
      expect(note).toContain("One strip alone cannot open it.");
      expect(note).toContain("without the password");
    }
    expect(snap.text).toContain("--shares-from shares.txt");
    // The rehearsal line asks which strips were used, one blank per strip needed.
    expect(snap.rehearsal).toMatch(/with strips ______ and ______/);
  });

  test("the set code on the owner's sheet is the one every strip begins with", async ({ page }) => {
    await encryptWithShares(page, 2, 3);
    const snap = await capturePrint(page, "dialog");

    // The sheet derives its code from the container's slot salt; each strip's
    // head derives its own from the strip's text. Two routes to one value,
    // which is what §4.6 says they are.
    expect(snap.sheetSetCodes, "one share slot, one set code").toHaveLength(1);
    const code = snap.sheetSetCodes[0] as string;
    expect(code).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
    expect(snap.stripSetCodes).toEqual([code, code, code]);
    for (const share of snap.stripShareCodes) {
      expect(share.startsWith(`KMSHARE2:${code}-`), `${share} does not begin with ${code}`).toBe(true);
    }
    expect(snap.text).toMatch(/A strip that begins differently belongs to a different backup/);
  });

  test("the set code is on a sheet printed later, with no strips on it", async ({ page }) => {
    await encryptWithShares(page, 2, 3);
    const shares = (await page.locator("p.font-mono").allTextContents()).filter((s) =>
      s.startsWith("KMSHARE2:")
    );
    await page.getByRole("button", { name: "I have saved these shares" }).click();

    const snap = await capturePrint(page, "form");
    expect(snap.strips, "the strips were not printed this time").toBe(0);
    expect(snap.sheetSetCodes).toHaveLength(1);
    expect(shares[0]?.startsWith(`KMSHARE2:${snap.sheetSetCodes[0]}-`)).toBe(true);
  });

  test("a backup without shares prints no set code", async ({ page }) => {
    await encryptSomething(page);
    const snap = await capturePrint(page);
    expect(snap.sheetSetCodes).toEqual([]);
    expect(snap.text).not.toMatch(/Set code/);
  });

  test("carries a rehearsal box to be filled in ink", async ({ page }) => {
    await encryptSomething(page);
    const snap = await capturePrint(page);

    expect(snap.rehearsal).toContain("Rehearsed on");
    expect(snap.rehearsal).toContain("rehearse again by");
    // A box to tick, not a value the app filled in: nothing is stored.
    expect(snap.rehearsal).toContain("\u2610");
    expect(snap.rehearsal).toMatch(/A backup that has never been opened is a hope/);
    // No strips, no strip blanks.
    expect(snap.rehearsal).not.toMatch(/with strips/);
  });
});

/**
 * §7.1's other half: the parts printed above have to be readable back.
 *
 * The print kit shipped a year before anything could reassemble what it
 * printed. `decodePaperParts` was written, exported, and called from nowhere in
 * the app — only from `keym2.py join`. Meanwhile the decrypt box, on seeing a
 * part, said "scan them all into this box, one per line", and on being given
 * exactly that said it again. The one instruction the paper vault gives its own
 * user could not be followed in the tool that gave it.
 *
 * Built from a frozen corpus container rather than one this test wrote, for the
 * reason v3-default.spec.ts gives: a round trip through code that agrees with
 * itself proves only that.
 */
test.describe("a printed backup can be scanned back in", () => {
  const CORPUS = resolve(__dirname, "../../scripts/fixtures/keymaker");
  const meta = JSON.parse(readFileSync(resolve(CORPUS, "fixtures.json"), "utf8")) as {
    password: string;
    fixtures: Array<{ name: string; file: string; plaintext: string }>;
  };
  const fx = meta.fixtures.find((f) => f.name === "pbkdf2-aes256gcm");

  test("every part pasted in, one per line, opens the backup", async ({ page }) => {
    if (!fx) throw new Error("corpus has no pbkdf2-aes256gcm fixture");
    const container = new Uint8Array(readFileSync(resolve(CORPUS, fx.file)));
    // Derived from the container rather than fixed. The corpus vectors are
    // small — 97 bytes here — so a printer-sized capacity yields one part, and
    // a single part would pass this test without reassembling anything. Three
    // is the smallest count that exercises ordering as well as joining.
    const parts = encodePaperParts(container, Math.ceil(container.length / 3));
    expect(parts.length, "the fixture must split into more than one part").toBeGreaterThan(1);

    await page.goto("/");
    await visible(page.getByRole("tab", { name: "Decrypt" })).click();
    await useTextMode(page);

    // One part first. This is the state the old code got stuck in, and the
    // message is still right — it is the *next* step that used to be missing.
    await visible(page.getByPlaceholder("Enter text to decrypt")).fill(parts[0] as string);
    await expect(
      page.getByText(/part 1 of \d+ of a paper backup/i),
      "a single part should still say which part it is and that the rest are needed"
    ).toBeVisible();

    await visible(page.getByPlaceholder("Enter text to decrypt")).fill(parts.join("\n"));
    await visible(page.getByPlaceholder("Enter decryption password")).fill(meta.password);
    await visible(page.getByRole("button", { name: /^Decrypt Text$/i })).click();

    await expect(
      page.locator("#output-text"),
      "the parts this app printed did not reassemble into the backup it printed them from"
    ).toHaveValue(fx.plaintext, { timeout: 90_000 });
  });

  test("a missing page is named as a missing page, not as a wrong password", async ({ page }) => {
    if (!fx) throw new Error("corpus has no pbkdf2-aes256gcm fixture");
    const container = new Uint8Array(readFileSync(resolve(CORPUS, fx.file)));
    const parts = encodePaperParts(container, Math.ceil(container.length / 3));

    await page.goto("/");
    await visible(page.getByRole("tab", { name: "Decrypt" })).click();
    await useTextMode(page);
    // All but the last. Routed to the AEAD this is "decryption failed", which
    // sends someone to retype a password that was never wrong.
    await visible(page.getByPlaceholder("Enter text to decrypt")).fill(parts.slice(0, -1).join("\n"));

    await expect(
      page.getByText(/Missing part \d+ of \d+/i),
      "a short set of parts must say which page is missing"
    ).toBeVisible();
  });

  // R02: the vault now writes KMPART2, and the executed finding was that a valid
  // KMPART2 set was refused by the box that claims to accept paper parts, because
  // it read only KMPART1. This drives the version-aware read path the way a user
  // does: paste the parts, then open with the password.
  test("v2 (KMPART2) parts pasted in reassemble and open the backup", async ({ page }) => {
    if (!fx) throw new Error("corpus has no pbkdf2-aes256gcm fixture");
    const container = new Uint8Array(readFileSync(resolve(CORPUS, fx.file)));
    const parts = await encodePaperPartsV2(container, Math.ceil(container.length / 3));
    expect(parts.length, "the fixture must split into more than one v2 part").toBeGreaterThan(1);
    expect(parts[0]?.startsWith("KMPART2:"), "these are not v2 parts").toBe(true);

    await page.goto("/");
    await visible(page.getByRole("tab", { name: "Decrypt" })).click();
    await useTextMode(page);

    // One part first: the version-aware describer still names which part it is.
    await visible(page.getByPlaceholder("Enter text to decrypt")).fill(parts[0] as string);
    await expect(
      page.getByText(/part 1 of \d+ of a paper backup/i),
      "a single v2 part should say which part it is and that the rest are needed"
    ).toBeVisible();

    await visible(page.getByPlaceholder("Enter text to decrypt")).fill(parts.join("\n"));
    await visible(page.getByPlaceholder("Enter decryption password")).fill(meta.password);
    await visible(page.getByRole("button", { name: /^Decrypt Text$/i })).click();

    await expect(
      page.locator("#output-text"),
      "the KMPART2 parts did not reassemble into the backup they came from"
    ).toHaveValue(fx.plaintext, { timeout: 90_000 });
  });

  // R02: §7.3's per-part checksum is the diagnosis a v1 part cannot carry — a
  // mis-scan is named before the KDF instead of surfacing as a wrong password.
  test("a corrupted v2 part is named as corrupt, not as a wrong password", async ({ page }) => {
    if (!fx) throw new Error("corpus has no pbkdf2-aes256gcm fixture");
    const container = new Uint8Array(readFileSync(resolve(CORPUS, fx.file)));
    const parts = await encodePaperPartsV2(container, Math.ceil(container.length / 3));

    // Mangle one character of the second part's chunk (field 4 of the colon
    // split), leaving its checksum intact so they disagree.
    const f = (parts[1] as string).split(":");
    const chunk = f[4] as string;
    f[4] = (chunk[0] === "A" ? "B" : "A") + chunk.slice(1);
    const mangled = [parts[0], f.join(":"), ...parts.slice(2)];

    await page.goto("/");
    await visible(page.getByRole("tab", { name: "Decrypt" })).click();
    await useTextMode(page);
    await visible(page.getByPlaceholder("Enter text to decrypt")).fill(mangled.join("\n"));

    await expect(
      page.getByText(/looks corrupted/i),
      "a checksum mismatch on a v2 part must be named, not left to the AEAD"
    ).toBeVisible();
  });
});

test("one A4 photo recovers three tightly spaced symbols after a partial scan", async ({ page }) => {
  await page.goto("/");
  await useTextMode(page);
  const secret = "Synthetic printed backup. ".repeat(56);
  const armored = await encryptText(page, secret, STRONG_PASSWORD);
  const { parts } = await capturePrintedSymbols(page, page.getByRole("button", { name: /Print paper vault/i }));
  expect(parts).toHaveLength(3);
  // Use the paper vault's 46 mm squares and 8 pt gaps. With this spacing,
  // overlapping tiles can each contain pieces of two different symbols.
  const photo = await page.evaluate(async sources => {
    const px = (mm: number) => Math.round(mm * 220 / 25.4);
    const canvas = document.createElement("canvas");
    canvas.width = px(210);
    canvas.height = px(297);
    const ctx = canvas.getContext("2d")!;
    ctx.fillStyle = "white";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    for (const [i, src] of sources.entries()) {
      const image = new Image();
      image.src = src;
      await image.decode();
      ctx.drawImage(image, px(14 + i * (46 + 8 * 25.4 / 72)), px(123), px(46), px(46));
    }
    return canvas.toDataURL("image/png").split(",")[1]!;
  }, parts.map(part => "data:image/png;base64," + part.toString("base64")));
  // Reproduce a scanner returning only the smaller last part. The other
  // two must come from the page pixels. No code supplies them to the reader.
  const symbols = await encodePaperPartsForPrint(dearmorKeym2(armored));
  await page.addInitScript(last => {
    Object.defineProperty(window, "BarcodeDetector", { value: class {
      async detect() { return [{ rawValue: last }]; }
    } });
  }, symbols[2]!);
  await page.reload();
  await visible(page.getByRole("tab", { name: "Decrypt" })).click();
  await useTextMode(page);
  await page.locator("#qr-scan-input").setInputFiles({
    name: "page.png", mimeType: "image/png", buffer: Buffer.from(photo, "base64"),
  });
  await expect(visible(page.locator("#text-secret"))).toHaveValue(armored, { timeout: 45_000 });
  await visible(page.getByPlaceholder("Enter decryption password")).fill(STRONG_PASSWORD);
  await visible(page.getByRole("button", { name: /^Decrypt Text$/i })).click();
  await expect(visible(page.locator("#output-text"))).toHaveValue(secret);
});

test("the printer sample leaves no workspace layout to produce blank pages", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("tab", { name: "Recovery", exact: true }).click();
  await page.getByText("Test your printer", { exact: true }).click();
  // Retain just the sheet handed to print so Playwright can apply print media
  // after the synchronous print call and React's cleanup have both finished.
  await page.evaluate(() => {
    window.print = () => {
      const sheet = document.querySelector("body > .km-test-sheet")!;
      const snapshot = sheet.cloneNode(true) as HTMLElement;
      snapshot.id = "sample-snapshot";
      document.body.append(snapshot);
    };
  });
  await page.getByRole("button", { name: "Print test sheet" }).click();
  const sample = page.locator("#sample-snapshot");
  await expect(sample).toHaveCount(1);
  await expect(page.locator(".km-test-sheet")).toHaveCount(1);
  await page.emulateMedia({ media: "print" });
  await expect(sample).toBeVisible();
  expect(await page.locator("body > :not(.km-test-sheet)").evaluateAll(nodes =>
    nodes.filter(node => node.getClientRects().length).map(node => node.tagName)
  )).toEqual([]);
  const mm = (px: number) => px * 25.4 / 96;
  const width = (selector: string) => sample.locator(selector).evaluate(el => el.getBoundingClientRect().width);
  expect(mm(await width("svg"))).toBeCloseTo(46, 1);
  expect(mm(await width(".km-ruler"))).toBeCloseTo(50, 1);
});

test("a printer test is readable but never verifies a real backup", async ({ page }) => {
  await page.goto("/");
  await useTextMode(page);
  await encryptText(page, SECRET, STRONG_PASSWORD);
  await expect(page.getByTestId("seal-receipt").getByTestId("paper-preview")).toContainText("1 backup QR code");
  await page.getByRole("tab", { name: "Recovery", exact: true }).click();
  const before = await page.getByTestId("recovery-test").innerText();
  await page.getByText("Test your printer", { exact: true }).click();
  const printed = await capturePrintedSymbols(page, page.getByRole("button", { name: "Print test sheet" }));
  expect(printed.parts).toHaveLength(1);
  expect(printed.strips).toHaveLength(0);
  const photo = { name: "sample.png", mimeType: "image/png", buffer: printed.parts[0]! };
  await page.getByLabel("Printer test photo").setInputFiles(photo);
  await expect(page.locator(".km-printer-test [role=status]")).toContainText("Test code readable");
  await page.locator("#printout-check-input").setInputFiles(photo);
  await expect(page.getByTestId("printout-results").locator('[data-problem="true"]')).toHaveCount(1);
  await expect(page.getByTestId("recovery-test")).toHaveText(before);
  await expect(page.locator(".paper-vault")).toHaveCount(0);
});
