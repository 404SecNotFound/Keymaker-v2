import { test, expect, type Page } from "@playwright/test";
import { visible, useTextMode } from "./helpers";
import { checksumHolds, findSwappable, rowByRow } from "./seed-synthetic";

/**
 * Text entering the seed grid is placed in the order its labels state, or
 * refused with nothing placed, whichever way it gets there.
 *
 * `seed-paste.spec.ts` holds that for the paste event. Two other ways in never
 * went through the paste reader, and each put a two-column list copied row by
 * row into the cells in clipboard order, numbers thrown away, so that for the
 * phrases below the grid said "Checksum matches" about a phrase nobody wrote
 * down:
 *
 *   A. The list pasted into the Text box, then the "Seed phrase" pill. The
 *      words were taken from the text and the text itself was rewritten to
 *      them, so the wrong phrase was also what got sealed.
 *   C. The list reaching a cell with no paste event: dragged and dropped into
 *      it, or set by autofill.
 *      Each is an `input` event on the cell, which split the value on
 *      whitespace and stripped the digits. (A clipboard holding only HTML
 *      inserts nothing into a cell in Chromium, so it is not a route there.)
 *
 * Both now ask the same question the paste handler does, and take the same
 * answer: placed by number, placed in order when there is no numbering, or
 * refused. The phrase is synthetic (entropy is SHA-256 of a fixed label and a
 * counter, searched in code for one whose row-by-row reading also passes the
 * checksum) and is neither a wallet's nor derived from one.
 */

const SWAP = findSwappable(12);
const { phrase, scrambled } = SWAP;

/** "1. w1<TAB>7. w7" per line: two columns read row by row, numbers kept. */
function twoColumnsWith(words: string[], entry: (n: number, w: string) => string): string {
  const half = words.length / 2;
  return words
    .slice(0, half)
    .map((w, r) => `${entry(r + 1, w)}\t${entry(r + 1 + half, words[r + half]!)}`)
    .join("\n");
}
/** Numbered, in clipboard order: 1. w1 7. w7 2. w2 8. w8 ... */
const NUMBERED_ROW_BY_ROW = rowByRow(phrase.map((w, k) => `${k + 1}. ${w}`)).join(" ");
/** A numbering style the grid does not read: it must be refused, never placed in clipboard order. */
const UNREAD = twoColumnsWith(phrase, (n, w) => `${n}- ${w}`).replace(/\t/g, " ");
const UNREAD_LINES = twoColumnsWith(phrase, (n, w) => `${n}- ${w}`);

const cell = (page: Page, n: number) =>
  visible(page.getByRole("combobox", { name: `Word ${n}`, exact: true }));
const status = (page: Page) => page.getByTestId("seed-grid-status");
const textBox = (page: Page) => visible(page.getByPlaceholder("Enter text to encrypt"));
const textNotice = (page: Page) => page.locator("#text-secret-size-error");
const seedPill = (page: Page) => visible(page.getByRole("button", { name: "Seed phrase", exact: true }));
const textPill = (page: Page) => visible(page.getByRole("button", { name: "Text", exact: true }));

test.skip(
  ({ browserName }) => browserName !== "chromium",
  "clipboard-read/write and a scripted drag are exercised in Chromium only"
);

test.beforeEach(async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto("/");
});

test("the premise: this phrase read row by row is a different phrase that also passes the checksum", () => {
  expect(checksumHolds(phrase)).toBe(true);
  expect(checksumHolds(scrambled)).toBe(true);
  expect(scrambled).not.toEqual(phrase);
});

async function cellValues(page: Page, count = 12) {
  const out: string[] = [];
  for (let k = 1; k <= count; k++) out.push(await cell(page, k).inputValue());
  return out;
}

async function waitForList(page: Page) {
  await expect(visible(page.getByTestId("seed-grid"))).toBeVisible();
  await expect(status(page)).not.toContainText("Loading the word list");
}

async function enterSeedMode(page: Page) {
  await seedPill(page).click();
  await waitForList(page);
}

/** Nothing is in any of the first twelve cells. */
async function expectEmptyGrid(page: Page) {
  expect(await cellValues(page)).toEqual(Array(12).fill(""));
}

// ---------------------------------------------------------------------------
// A. Text box, then the Seed phrase pill.
// ---------------------------------------------------------------------------

test.describe("the Text box, then the Seed phrase pill", () => {
  test("a numbered list in clipboard order is placed in the order its numbers say", async ({ page }) => {
    await useTextMode(page);
    await textBox(page).fill(NUMBERED_ROW_BY_ROW);
    await seedPill(page).click();
    await waitForList(page);
    expect(await cellValues(page)).toEqual(phrase);
    await expect(status(page)).toHaveText("Checksum matches — a valid 12-word phrase.");
    // Leaving the grid unedited gives back what was typed (S-05), and what was
    // typed was the numbered list. What the grid seals is the cells' words.
    await textPill(page).click();
    await expect(textBox(page)).toHaveValue(NUMBERED_ROW_BY_ROW);
  });

  test("a list in a style the grid does not read is refused: the grid does not open, the text is untouched, and it says why", async ({ page }) => {
    await useTextMode(page);
    await textBox(page).fill(UNREAD_LINES);
    await seedPill(page).click();
    await expect(textNotice(page)).toBeVisible();
    await expect(page.getByTestId("seed-grid")).toHaveCount(0);
    await expect(textBox(page)).toHaveValue(UNREAD_LINES);
    await expect(seedPill(page)).toHaveAttribute("aria-pressed", "false");
    await expect(textPill(page)).toHaveAttribute("aria-pressed", "true");
    const said = await textNotice(page).innerText();
    expect(said).toContain("The Seed phrase grid was not opened");
    expect(said).toContain("Nothing was placed.");
    expect(said).toContain("the order of its words cannot be trusted");
    // Positions and counts, never a word of the text: the notice is not blurred.
    for (const w of phrase) expect(said).not.toMatch(new RegExp(`\\b${w}\\b`));
    await expect(textNotice(page)).toHaveAttribute("role", "alert");
  });

  test("after a refusal, the same text corrected is placed, and the notice goes with the edit", async ({ page }) => {
    await useTextMode(page);
    await textBox(page).fill(UNREAD_LINES);
    await seedPill(page).click();
    await expect(textNotice(page)).toBeVisible();
    await textBox(page).fill(phrase.join(" "));
    await expect(textNotice(page)).toHaveCount(0);
    await seedPill(page).click();
    await waitForList(page);
    expect(await cellValues(page)).toEqual(phrase);
    await expect(status(page)).toHaveText("Checksum matches — a valid 12-word phrase.");
  });

  test("a refusal from the File input brings the Text box and its notice into view, and keeps the text", async ({ page }) => {
    await useTextMode(page);
    await textBox(page).fill(UNREAD_LINES);
    await visible(page.getByRole("button", { name: "File", exact: true })).click();
    await seedPill(page).click();
    await expect(page.getByTestId("seed-grid")).toHaveCount(0);
    await expect(textBox(page)).toHaveValue(UNREAD_LINES);
    await expect(textNotice(page)).toContainText("The Seed phrase grid was not opened");
  });

  test("a text whose only numbers name the positions their words already stand in is placed in that order", async ({ page }) => {
    const twelve = phrase.map((w, k) => (k === 0 || k === 4 ? `${k + 1}. ${w}` : w)).join(" ");
    await useTextMode(page);
    await textBox(page).fill(twelve);
    await seedPill(page).click();
    await waitForList(page);
    expect(await cellValues(page)).toEqual(phrase);
  });

  test("the same numbers on other words than the ones at those positions are refused", async ({ page }) => {
    const twelve = phrase.map((w, k) => (k === 0 || k === 5 ? `${k === 5 ? 5 : 1}. ${w}` : w)).join(" ");
    await useTextMode(page);
    await textBox(page).fill(twelve);
    await seedPill(page).click();
    await expect(textNotice(page)).toContainText("The Seed phrase grid was not opened");
    await expect(page.getByTestId("seed-grid")).toHaveCount(0);
  });

  // The size at which a refused text is not placed. The text-restore spec
  // holds that a note which is not a phrase goes into the grid and comes back
  // as typed; this is where that stops. 12 to 24 words is the size a grid can
  // be a phrase at, so a list the reader cannot order is refused there.
  for (const [count, opens] of [[11, true], [12, false], [24, false], [25, true]] as const) {
    test(`an unreadable list of ${count} words ${opens ? "goes into the grid cleaned, as a note does" : "is refused"}`, async ({ page }) => {
      const list = Array.from({ length: count }, (_, k) => `${k + 1}- ${["abandon", "ability", "able"][k % 3]}`).join(" ");
      await useTextMode(page);
      await textBox(page).fill(list);
      await seedPill(page).click();
      if (opens) {
        await waitForList(page);
        await expect(cell(page, 1)).toHaveValue("abandon");
        await textPill(page).click();
        await expect(textBox(page)).toHaveValue(list);
      } else {
        await expect(textNotice(page)).toContainText("The Seed phrase grid was not opened");
        await expect(page.getByTestId("seed-grid")).toHaveCount(0);
      }
    });
  }

  test("the Seed phrase door takes the same road: a refused text keeps the Text box, and the door's defaults are not applied", async ({ page }) => {
    await useTextMode(page);
    await textBox(page).fill(UNREAD_LINES);
    await page.getByTestId("door-seed").click();
    await expect(textNotice(page)).toContainText("The Seed phrase grid was not opened");
    await expect(page.getByTestId("seed-grid")).toHaveCount(0);
    await expect(textBox(page)).toHaveValue(UNREAD_LINES);
    await expect(page.getByTestId("door-seed")).toHaveAttribute("aria-pressed", "false");
    // The door suggests recovery shares; a door that did not open does not.
    const advanced = visible(page.getByRole("button", { name: /^Advanced/ }));
    if ((await advanced.getAttribute("aria-expanded")) !== "true") await advanced.click();
    await expect(page.locator("#shamir-enabled")).toHaveAttribute("aria-checked", "false");
  });

  test("plain words, with no numbers, are placed in the order they stand, as before", async ({ page }) => {
    await useTextMode(page);
    await textBox(page).fill(`  ${phrase.slice(0, 6).map((w, k) => (k % 2 ? w.toUpperCase() : w)).join("  ")}\n${phrase.slice(6).join(" ")} \n`);
    await seedPill(page).click();
    await waitForList(page);
    expect(await cellValues(page)).toEqual(phrase);
    await expect(textNotice(page)).toHaveCount(0);
  });

  test("an empty text box gives an empty grid, as before", async ({ page }) => {
    await useTextMode(page);
    await seedPill(page).click();
    await waitForList(page);
    await expectEmptyGrid(page);
    await expect(textNotice(page)).toHaveCount(0);
  });

  test("a text of numbers only has no words to place, and gives an empty grid, as before", async ({ page }) => {
    await useTextMode(page);
    await textBox(page).fill("7 8 9");
    await seedPill(page).click();
    await waitForList(page);
    await expectEmptyGrid(page);
    await expect(textNotice(page)).toHaveCount(0);
  });

  test("a numbered list that starts at 13 goes to cells 13 on, and the grid grows to hold it", async ({ page }) => {
    await useTextMode(page);
    await textBox(page).fill("14. ability 13. abandon");
    await seedPill(page).click();
    await waitForList(page);
    // Fourteen cells are needed, and the next valid length is fifteen.
    await expect(page.getByRole("button", { name: "15", exact: true })).toHaveAttribute("aria-pressed", "true");
    const got = await cellValues(page, 15);
    expect(got.slice(0, 12)).toEqual(Array(12).fill(""));
    expect(got.slice(12, 14)).toEqual(["abandon", "ability"]);
  });

  test("more than 24 plain words keep the first 24, as before", async ({ page }) => {
    const many = Array.from({ length: 30 }, (_, k) => ["abandon", "ability", "able"][k % 3]!);
    await useTextMode(page);
    await textBox(page).fill(many.join(" "));
    await seedPill(page).click();
    await waitForList(page);
    await expect(page.getByRole("button", { name: "24", exact: true })).toHaveAttribute("aria-pressed", "true");
    expect(await cellValues(page, 24)).toEqual(many.slice(0, 24));
  });

  test("a single word with an accent is cleaned as it always was, not refused", async ({ page }) => {
    await useTextMode(page);
    await textBox(page).fill("ábandon");
    await seedPill(page).click();
    await waitForList(page);
    await expect(cell(page, 1)).toHaveValue("abandon");
    await expect(textNotice(page)).toHaveCount(0);
  });
});

// ---------------------------------------------------------------------------
// C. Text reaching a cell with no paste event.
// ---------------------------------------------------------------------------

/**
 * Select `text` in a scratch element and drag the selection onto cell `n`, with
 * the real pointer, so the browser fires the drop and the input event itself.
 */
async function dragTextInto(page: Page, n: number, text: string) {
  await page.evaluate((t) => {
    const d = document.createElement("div");
    d.id = "drag-source";
    d.textContent = t;
    d.style.cssText =
      "position:fixed;top:0;left:0;z-index:99999;background:#fff;color:#000;font-size:12px;width:600px";
    document.body.appendChild(d);
    const r = document.createRange();
    r.selectNodeContents(d);
    const s = window.getSelection()!;
    s.removeAllRanges();
    s.addRange(r);
  }, text);
  const src = (await page.locator("#drag-source").boundingBox())!;
  const dst = (await cell(page, n).boundingBox())!;
  await page.mouse.move(src.x + 20, src.y + src.height / 2);
  await page.mouse.down();
  await page.mouse.move(src.x + 60, src.y + src.height / 2, { steps: 5 });
  await page.mouse.move(dst.x + dst.width / 2, dst.y + dst.height / 2, { steps: 10 });
  await page.mouse.up();
  await page.evaluate(() => document.getElementById("drag-source")?.remove());
}

/** An `input` event on the cell with `value` in it, which is all an autofill or a script can do. */
async function inputEvent(page: Page, n: number, value: string) {
  await cell(page, n).evaluate((el, v) => {
    const input = el as HTMLInputElement;
    const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!;
    set.call(input, v);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  }, value);
}

test.describe("text that reaches a cell with no paste event", () => {
  test.beforeEach(async ({ page }) => {
    await enterSeedMode(page);
  });

  test("a numbered list dropped into the first cell is placed in the order its numbers say", async ({ page }) => {
    await dragTextInto(page, 1, NUMBERED_ROW_BY_ROW);
    expect(await cellValues(page)).toEqual(phrase);
    await expect(status(page)).toHaveText("Checksum matches — a valid 12-word phrase.");
    await expect(status(page)).toHaveAttribute("data-tone", "success");
  });

  test("a list in a style the grid does not read, dropped into a cell, places nothing and leaves nothing in the cell", async ({ page }) => {
    await dragTextInto(page, 1, UNREAD);
    await expectEmptyGrid(page);
    await expect(status(page)).toContainText("Nothing was placed.");
    await expect(status(page)).not.toContainText("Checksum matches");
    await expect(status(page)).toHaveAttribute("data-tone", "danger");
    await expect(page.getByRole("button", { name: "12", exact: true })).toHaveAttribute("aria-pressed", "true");
  });

  test("the same drop into a later cell leaves the words already entered exactly as they were", async ({ page }) => {
    await cell(page, 1).fill("abandon");
    await cell(page, 2).fill("ability");
    await dragTextInto(page, 3, UNREAD);
    const got = await cellValues(page);
    expect(got.slice(0, 2)).toEqual(["abandon", "ability"]);
    expect(got.slice(2)).toEqual(Array(10).fill(""));
    await expect(status(page)).toContainText("Nothing was placed.");
  });

  test("the refusal is the one a paste gets, word for word", async ({ page }) => {
    await dragTextInto(page, 1, UNREAD);
    await expect(status(page)).toContainText("Nothing was placed.");
    const dropped = await status(page).innerText();
    await cell(page, 1).fill("");
    await page.evaluate((t) => navigator.clipboard.writeText(t), UNREAD);
    await cell(page, 1).click();
    await page.keyboard.press("ControlOrMeta+V");
    await expect(status(page)).toContainText("Nothing was placed.");
    expect(await status(page).innerText()).toBe(dropped);
  });

  test("an input event carrying a numbered list is placed by number, one carrying an unread style is refused", async ({ page }) => {
    await inputEvent(page, 1, UNREAD);
    await expectEmptyGrid(page);
    await expect(status(page)).toContainText("Nothing was placed.");
    await inputEvent(page, 1, NUMBERED_ROW_BY_ROW);
    expect(await cellValues(page)).toEqual(phrase);
    await expect(status(page)).not.toContainText("Nothing was placed.");
    await expect(status(page)).toHaveText("Checksum matches — a valid 12-word phrase.");
  });

  test("a numbered list over cells that hold other words is placed in its own cells by input, as by paste", async ({ page }) => {
    await cell(page, 12).fill("abandon");
    await inputEvent(page, 1, twoColumnsWith(phrase.slice(0, 6), (n, w) => `${n}. ${w}`).replace(/\t/g, " "));
    expect((await cellValues(page)).slice(0, 6)).toEqual(phrase.slice(0, 6));
    expect(await cell(page, 12).inputValue()).toBe("abandon");
    await expect(status(page)).not.toContainText("Nothing was placed.");
    await expect(status(page)).not.toContainText("Clear the grid first");
  });

  test("a refusal by input is taken down by the next good input even when the cells do not change", async ({ page }) => {
    await inputEvent(page, 1, "1. abandon 2. ability");
    await expect(cell(page, 2)).toHaveValue("ability");
    await inputEvent(page, 1, "1. abandon 1. ability");
    await expect(status(page)).toContainText("Nothing was placed.");
    await inputEvent(page, 1, "1. abandon 2. ability");
    await expect(cell(page, 2)).toHaveValue("ability");
    await expect(status(page)).not.toContainText("Nothing was placed.");
    await expect(status(page)).toContainText("2 of 12 words entered.");
  });

  test("a typed word and a space still completes, and typing is not refused", async ({ page }) => {
    await cell(page, 1).click();
    await page.keyboard.type("aband");
    await page.keyboard.press("Space");
    await expect(cell(page, 1)).toHaveValue("abandon");
    await expect(cell(page, 2)).toBeFocused();
    await expect(status(page)).not.toContainText("Nothing was placed.");
  });

  test("a word and a space arriving as an input event is committed, as before", async ({ page }) => {
    await inputEvent(page, 1, "abandon ");
    await expect(cell(page, 1)).toHaveValue("abandon");
    await expect(status(page)).not.toContainText("Nothing was placed.");
  });

  test("plain words arriving as an input event fill from that cell on, as before", async ({ page }) => {
    await inputEvent(page, 2, "ability able about");
    expect((await cellValues(page)).slice(0, 5)).toEqual(["", "ability", "able", "about", ""]);
    await expect(status(page)).not.toContainText("Nothing was placed.");
  });

  test("a number with no letters, and a space, is cleaned to nothing, as before", async ({ page }) => {
    await cell(page, 1).fill("abandon");
    await inputEvent(page, 1, "12 ");
    await expect(cell(page, 1)).toHaveValue("");
    await expect(status(page)).not.toContainText("Nothing was placed.");
  });
});

/**
 * A numbered paste of one or two words does not replace a different word (see
 * `SHORT_RUN` in the grid). A drop, or an input event, carrying the same text
 * is the same text: it gets the same answer, word for word, and a refusal
 * leaves the grid and the cell exactly as they were.
 */
test.describe("a numbered one or two words by drop or input do not replace a different word, as by paste", () => {
  const word7 = phrase[6]!;
  const other = word7 === "absent" ? "absorb" : "absent";
  const heldOne = (n: number) =>
    `Nothing was placed. Word ${n} already has something different in it, and this paste would replace it. Clear that box first, or type the word in the box.`;
  const heldTwo = (a: number, b: number) =>
    `Nothing was placed. Words ${a} and ${b} already have something different in them, and this paste would replace them. Clear those boxes first, or type the words in the boxes.`;

  test.beforeEach(async ({ page }) => {
    await enterSeedMode(page);
  });

  /** The whole phrase, put in by an input event with no numbering: one cell after another from cell 1. */
  async function fillPhrase(page: Page) {
    await inputEvent(page, 1, phrase.join(" "));
    expect(await cellValues(page)).toEqual(phrase);
  }

  /**
   * A browser inserts a dropped text into what the cell already holds, so the
   * drop that is exactly "7. word" is one onto an empty cell. The grid is
   * otherwise full: the numbers name cell 7, wherever the text lands.
   */
  async function fillPhraseExcept(page: Page, empty: number) {
    await fillPhrase(page);
    await cell(page, empty).fill("");
    return phrase.map((w, k) => (k === empty - 1 ? "" : w));
  }

  for (const target of [3, 7 + 5] as const) {
    test(`a dropped "7. word" over a filled cell 7 is refused, and the grid and the status say what a paste says (dropped on empty cell ${target})`, async ({ page }) => {
      const expected = await fillPhraseExcept(page, target);
      await dragTextInto(page, target, `7. ${other}`);
      expect(await cellValues(page)).toEqual(expected);
      await expect(status(page)).toContainText(heldOne(7));
      await expect(status(page)).toHaveAttribute("data-tone", "danger");
      await expect(status(page)).not.toContainText("Clear the grid first");
    });
  }

  test("a drop onto a filled cell is inserted into the word it holds, and that mix is refused with nothing changed", async ({ page }) => {
    await fillPhrase(page);
    await dragTextInto(page, 7, `7. ${other}`);
    expect(await cellValues(page)).toEqual(phrase);
    await expect(status(page)).toContainText("Nothing was placed.");
  });

  test("an input event with the same text is refused, and so is a paste, with the same words", async ({ page }) => {
    await fillPhrase(page);
    await inputEvent(page, 7, `7. ${other}`);
    await expect(status(page)).toContainText(heldOne(7));
    const byInput = await status(page).innerText();
    await cell(page, 7).fill(word7);
    await page.evaluate((t) => navigator.clipboard.writeText(t), `7. ${other}`);
    await cell(page, 7).click();
    await page.keyboard.press("ControlOrMeta+V");
    await expect(status(page)).toContainText(heldOne(7));
    expect(await status(page).innerText()).toBe(byInput);
    expect(await cellValues(page)).toEqual(phrase);
  });

  test("over a part-filled grid only the cell held by a different word matters", async ({ page }) => {
    await cell(page, 7).fill("zoo");
    await inputEvent(page, 1, `7. ${other}`);
    expect(await cellValues(page)).toEqual(["", "", "", "", "", "", "zoo", "", "", "", "", ""]);
    await expect(status(page)).toContainText(heldOne(7));
  });

  test("two words, one of which would replace a different word, place neither, and the message names the cells", async ({ page }) => {
    await cell(page, 7).fill("zoo");
    await cell(page, 8).fill("zone");
    await dragTextInto(page, 1, `7. ${other} 8. ability`);
    expect(await cellValues(page)).toEqual(["", "", "", "", "", "", "zoo", "zone", "", "", "", ""]);
    await expect(status(page)).toContainText(heldTwo(7, 8));
    await cell(page, 8).fill("");
    await inputEvent(page, 1, `7. ${other} 8. ability`);
    expect(await cellValues(page)).toEqual(["", "", "", "", "", "", "zoo", "", "", "", "", ""]);
    await expect(status(page)).toContainText(heldOne(7));
  });

  test("an empty cell, and a word the cell already holds, are still filled and left, with nothing said", async ({ page }) => {
    await fillPhrase(page);
    await cell(page, 7).fill("");
    await dragTextInto(page, 7, `7. ${other}`);
    expect(await cellValues(page)).toEqual(phrase.map((w, k) => (k === 6 ? other : w)));
    await expect(status(page)).not.toContainText("Nothing was placed.");
    await inputEvent(page, 2, `7. ${other}`);
    expect(await cellValues(page)).toEqual(phrase.map((w, k) => (k === 6 ? other : w)));
    await expect(status(page)).not.toContainText("Nothing was placed.");
  });

  test("three or more numbered words are a list, and go where their numbers say, over whatever is there", async ({ page }) => {
    const expected = await fillPhraseExcept(page, 1);
    await dragTextInto(page, 1, `7. ${other} 8. ability 9. able`);
    expect(await cellValues(page)).toEqual(
      expected.map((w, k) => (k === 6 ? other : k === 7 ? "ability" : k === 8 ? "able" : w))
    );
    await expect(status(page)).not.toContainText("Nothing was placed.");
  });

  test("clearing the box first, as the message says, lets the same drop through", async ({ page }) => {
    const expected = await fillPhraseExcept(page, 3);
    await dragTextInto(page, 3, `7. ${other}`);
    await expect(status(page)).toContainText(heldOne(7));
    await cell(page, 7).fill("");
    await expect(status(page)).not.toContainText("Nothing was placed.");
    await dragTextInto(page, 3, `7. ${other}`);
    expect(await cellValues(page)).toEqual(expected.map((w, k) => (k === 6 ? other : w)));
    await expect(status(page)).not.toContainText("Nothing was placed.");
  });
});
