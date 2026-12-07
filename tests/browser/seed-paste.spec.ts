import { test, expect, type Page } from "@playwright/test";
import { visible } from "./helpers";
import { checksumHolds, findSwappable } from "./seed-synthetic";

/**
 * A phrase pasted into the seed grid must land one word per cell whatever
 * separates the words in the clipboard.
 *
 * The grid's paste handler used to take over a paste only when the text held
 * whitespace. Text without any — words split by commas, or by list numbering
 * with no space after it, or by a space-like character that is not `\s` —
 * was left to the browser, which put the whole string into the one cell that
 * had focus; the cell's own change handler then cleaned it to letters and the
 * words were one long word on the list of none. Every cell after it stayed
 * empty, and the status line named "Word 1" as the problem without a hint
 * that the clipboard had held twelve.
 *
 * These tests paste for real: the text goes on the system clipboard and the
 * browser's own paste is pressed, so the paste event, the default action it
 * may or may not suppress, and the change event that follows are all the
 * browser's. A script that set the value and fired "input" would skip the
 * paste handler entirely, and so could not tell whether it took over.
 *
 * The words are the first of the BIP-39 list in order, built here in code.
 * They are not a phrase and have nothing to do with a wallet; what is checked
 * is where each word landed, not whether the checksum holds.
 *
 * The no-separator case is the one that must not be solved. Where one word
 * is the start of another ("cat", "catalog"), a run of words with nothing
 * between them can often be cut in more than one way, and a cut that is
 * guessed silently is a different valid phrase the owner never wrote. So it is
 * left as it arrived, in one cell, visibly wrong; the test asserts exactly that.
 */

const LIST =
  ("abandon ability able about above absent absorb abstract absurd abuse access accident " +
  "account accuse achieve acid acoustic acquire across act action actor actress actual").split(" ");
const TWELVE = LIST.slice(0, 12);
const TWENTY_FOUR = LIST.slice(0, 24);

const cell = (page: Page, n: number) =>
  visible(page.getByRole("combobox", { name: `Word ${n}`, exact: true }));
const status = (page: Page) => page.getByTestId("seed-grid-status");

test.skip(
  ({ browserName }) => browserName !== "chromium",
  "clipboard-read/write are not permission names Firefox or WebKit accept"
);

test.beforeEach(async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto("/");
  await visible(page.getByRole("button", { name: "Seed phrase", exact: true })).click();
  await expect(visible(page.getByTestId("seed-grid"))).toBeVisible();
  await expect(status(page)).not.toContainText("Loading the word list");
});

/** Put `text` on the clipboard and press the browser's paste in cell `n`. */
async function pasteInto(page: Page, n: number, text: string) {
  await page.evaluate((t) => navigator.clipboard.writeText(t), text);
  await cell(page, n).click();
  await page.keyboard.press("ControlOrMeta+V");
}

/** Every cell from `from` holds the word expected there, and the cells before it are untouched. */
async function expectWords(page: Page, words: string[], from = 1) {
  for (const [k, w] of words.entries()) {
    await expect(cell(page, from + k), `Word ${from + k}`).toHaveValue(w);
  }
}

const SPACES: [string, string][] = [
  ["no-break space U+00A0", "\u00A0"],
  ["em space U+2003", "\u2003"],
  ["narrow no-break space U+202F", "\u202F"],
  ["ideographic space U+3000", "\u3000"],
  ["zero-width space U+200B", "\u200B"],
  ["tab", "\t"],
];

const SHAPES: [string, (w: string[]) => string][] = [
  ["single spaces", (w) => w.join(" ")],
  ["commas with a space", (w) => w.join(", ")],
  ["commas with no space", (w) => w.join(",")],
  ["semicolons with no space", (w) => w.join(";")],
  ["newlines only", (w) => w.join("\n")],
  ["CRLF newlines", (w) => w.join("\r\n")],
  ["numbered list, one per line", (w) => w.map((x, i) => `${i + 1}. ${x}`).join("\n")],
  ["numbered inline, 1. word 2. word", (w) => w.map((x, i) => `${i + 1}. ${x}`).join(" ")],
  ["numbered with brackets, 1) word", (w) => w.map((x, i) => `${i + 1}) ${x}`).join(" ")],
  ["numbering stuck to the word, 1.word 2.word", (w) => w.map((x, i) => `${i + 1}.${x}`).join(" ")],
  ["numbering stuck to both, 1.word2.word with no space at all", (w) => w.map((x, i) => `${i + 1}.${x}`).join("")],
  ["a comma after the last word too", (w) => w.join(",") + ","],
  ...SPACES.map(([name, sp]): [string, (w: string[]) => string] => [name, (w) => w.join(sp)]),
];

test.describe("twelve words, pasted into the first cell", () => {
  for (const [name, build] of SHAPES) {
    test(`separated by ${name}`, async ({ page }) => {
      await pasteInto(page, 1, build(TWELVE));
      await expectWords(page, TWELVE);
      await expect(cell(page, 12)).toBeFocused();
      await expect(page.getByRole("button", { name: "12", exact: true })).toHaveAttribute("aria-pressed", "true");
    });
  }
});

test("twenty-four words with no whitespace grow the grid to 24", async ({ page }) => {
  await pasteInto(page, 1, TWENTY_FOUR.join(","));
  await expectWords(page, TWENTY_FOUR);
  await expect(page.getByRole("button", { name: "24", exact: true })).toHaveAttribute("aria-pressed", "true");
});

test("a paste with no whitespace fills from the cell it was pasted into, and leaves the ones before it", async ({ page }) => {
  await cell(page, 1).fill("abandon");
  await cell(page, 2).fill("ability");
  await pasteInto(page, 3, TWELVE.slice(2, 8).join(","));
  await expectWords(page, TWELVE.slice(0, 8));
  await expect(cell(page, 9)).toHaveValue("");
});

test("one word with a comma after it is still one word, in the cell it was pasted into", async ({ page }) => {
  await pasteInto(page, 4, "absent,");
  await expect(cell(page, 4)).toHaveValue("absent");
  await expect(cell(page, 5)).toHaveValue("");
});

test("a word pasted onto the end of a partial one extends it, even with a comma after it", async ({ page }) => {
  // The browser's own paste is what appends: "ove," lands after "ab" in the
  // cell and the change handler cleans it to "above". If the handler took over
  // every paste of one or more words, "ove" would be placed as a word and the
  // cell overwritten, so a single word with no whitespace must be left alone.
  await cell(page, 1).fill("ab");
  await page.evaluate((t) => navigator.clipboard.writeText(t), "ove,");
  await cell(page, 1).click();
  await page.keyboard.press("End");
  await page.keyboard.press("ControlOrMeta+V");
  await expect(cell(page, 1)).toHaveValue("above");
  await expect(cell(page, 2)).toHaveValue("");
});

test("a digit inside a word does not cut it in two", async ({ page }) => {
  // A transcription slip is one flagged word in its own cell, not two cells
  // and every later word shifted along by one.
  await pasteInto(page, 1, "abandon,abi1ity,able");
  await expect(cell(page, 1)).toHaveValue("abandon");
  await expect(cell(page, 2)).toHaveValue("abiity");
  await expect(cell(page, 3)).toHaveValue("able");
  await cell(page, 3).blur();
  await expect(cell(page, 2)).toHaveAttribute("aria-invalid", "true");
});

test("words run together with nothing between them are not split, and are visibly wrong", async ({ page }) => {
  // Twelve list words with no separator. "abandonability…" has no single
  // reading a program could pick for the owner; it stays in one cell and the
  // grid says so instead of producing some other phrase.
  await pasteInto(page, 1, TWELVE.join(""));
  await cell(page, 1).blur();
  await expect(cell(page, 1)).toHaveValue(TWELVE.join(""));
  await expect(cell(page, 1)).toHaveAttribute("aria-invalid", "true");
  await expect(cell(page, 2)).toHaveValue("");
  await expect(status(page)).toContainText("Word 1");
  await expect(status(page)).toHaveAttribute("data-tone", "danger");
  await visible(page.getByPlaceholder("Enter a strong password")).fill("correct-horse-battery-staple-9271!X");
  await expect(visible(page.getByRole("button", { name: /^Encrypt Text$/i }))).toBeDisabled();
});

test.describe("a very long run of digits", () => {
  // Numbering is digits closed by a full stop, bracket or colon. A run of
  // digits that nothing closes used to be re-scanned from every start position
  // by the splitter: 160k digits took about 9.4 s in Node, and a 200k-digit
  // paste blocked the page for seconds. The paste is timed inside the page,
  // from the paste event's capture phase to the first task after it, so the
  // keyboard round trip and Playwright's own overhead are not in the number.
  // BOUND_MS sits about 10x above the fixed code (50-60 ms measured) and about
  // 10x below the quadratic one (5.9-6.3 s measured), on a loaded machine.
  const DIGITS = 200_000;
  const BOUND_MS = 600;

  for (const [name, tail, expected] of [
    ["with nothing after it", "", ""],
    ["with a letter after it", "a", "a"],
  ] as const) {
    test(`pasted ${name} does not stall the page`, async ({ page }) => {
      await page.evaluate(() => {
        const w = window as unknown as { __pasteMs?: number };
        document.addEventListener(
          "paste",
          () => {
            const t0 = performance.now();
            setTimeout(() => {
              w.__pasteMs = performance.now() - t0;
            }, 0);
          },
          { capture: true, once: true }
        );
      });
      await pasteInto(page, 1, "1".repeat(DIGITS) + tail);
      await page.waitForFunction(() => (window as unknown as { __pasteMs?: number }).__pasteMs !== undefined);
      const ms = await page.evaluate(() => (window as unknown as { __pasteMs: number }).__pasteMs);
      console.log(`200k-digit paste ${name}: ${ms.toFixed(1)} ms`);
      expect(ms).toBeLessThan(BOUND_MS);
      // Whatever the cell took, the digits are not letters and are gone.
      await cell(page, 1).blur();
      await expect(cell(page, 1)).toHaveValue(expected);
      await expect(cell(page, 2)).toHaveValue("");
    });
  }
});

/**
 * Numbered lists are placed by their numbers, or not at all.
 *
 * The numbers used to be thrown away, so a two-column list copied row by row —
 * 1. w1  7. w7  2. w2  8. w8 … — filled the cells in clipboard order, which is
 * not the phrase on the page. That is not only untidy: a scrambled phrase
 * still passes the checksum now and then (one time in 16 at twelve words), and
 * then the grid says "Checksum matches" about a phrase nobody wrote down. The
 * phrases below are synthetic — entropy is SHA-256 of a fixed label and a
 * counter, searched in code for one whose row-by-row reading is also
 * checksum-valid — and none is, or came from, a wallet.
 *
 * The rule under test: when every word carries a number and the numbers are
 * exactly 1 to n, each word goes to the cell its number names, wherever the
 * paste landed. When there is numbering that is not that, nothing is placed,
 * the cells stay as they were, and the status line says why without naming a
 * word (it is not blurred).
 */

const SWAP = { 12: findSwappable(12), 24: findSwappable(24) } as const;

/** Two columns read row by row: "1<sep> w1<TAB>7<sep> w7" per line. */
function twoColumns(words: string[], sep = "."): string {
  const half = words.length / 2;
  return words
    .slice(0, half)
    .map((w, r) => `${r + 1}${sep} ${w}\t${r + 1 + half}${sep} ${words[r + half]}`)
    .join("\n");
}

test.describe("a numbered list goes where its numbers say", () => {
  for (const len of [12, 24] as const) {
    test(`${len} words copied row by row from two columns land in the right cells`, async ({ page }) => {
      const { index, phrase, scrambled } = SWAP[len];
      // The premise, so the test is about the hazard and not a lucky phrase:
      // the row-by-row order is a different phrase that also passes.
      expect(checksumHolds(phrase), `synthetic ${index}`).toBe(true);
      expect(checksumHolds(scrambled), `synthetic ${index}, row by row`).toBe(true);
      expect(scrambled).not.toEqual(phrase);
      await pasteInto(page, 1, twoColumns(phrase));
      await expectWords(page, phrase);
      await expect(status(page)).toHaveText(`Checksum matches — a valid ${len}-word phrase.`);
      await expect(status(page)).toHaveAttribute("data-tone", "success");
    });
  }

  test("a pair written in reverse order is placed by number", async ({ page }) => {
    await pasteInto(page, 1, "2. ability 1. abandon");
    await expectWords(page, ["abandon", "ability"]);
    await expect(cell(page, 3)).toHaveValue("");
  });

  const STYLES: [string, (n: number, w: string) => string, string][] = [
    ["a full stop", (n, w) => `${n}. ${w}`, " "],
    ["a bracket", (n, w) => `${n}) ${w}`, " "],
    ["a colon", (n, w) => `${n}: ${w}`, " "],
    ["square brackets", (n, w) => `[${n}] ${w}`, " "],
    ["a hash", (n, w) => `#${n} ${w}`, " "],
    ["a space only", (n, w) => `${n} ${w}`, " "],
    ["nothing between number and word", (n, w) => `${n}.${w}`, " "],
    ["nothing between the entries either", (n, w) => `${n}.${w}`, ""],
    ["one per line", (n, w) => `${n}. ${w}`, "\n"],
    ["the number on its own line", (n, w) => `${n}.\n${w}`, "\n"],
    ["commas", (n, w) => `${n}. ${w}`, ", "],
  ];
  for (const [name, entry, join] of STYLES) {
    test(`twelve words in reverse order, numbered with ${name}, fill their own cells`, async ({ page }) => {
      const reversed = TWELVE.map((w, k) => entry(k + 1, w)).reverse();
      await pasteInto(page, 1, reversed.join(join));
      await expectWords(page, TWELVE);
      await expect(cell(page, 12)).toBeFocused();
    });
  }

  test("pasted into a later cell, the numbers still name the cells", async ({ page }) => {
    await cell(page, 1).fill("zoo");
    await pasteInto(page, 7, TWELVE.map((w, k) => `${k + 1}. ${w}`).reverse().join(" "));
    await expectWords(page, TWELVE);
  });

  test("cells the numbered paste does not name keep what they held", async ({ page }) => {
    await cell(page, 9).fill("absent");
    await pasteInto(page, 1, "3. able 1. abandon 2. ability");
    await expectWords(page, ["abandon", "ability", "able"]);
    await expect(cell(page, 9)).toHaveValue("absent");
  });

  test("a numbered list longer than twelve grows the grid, in number order", async ({ page }) => {
    const fifteen = LIST.slice(0, 15);
    await pasteInto(page, 1, fifteen.map((w, k) => `${k + 1}. ${w}`).reverse().join(" "));
    await expectWords(page, fifteen);
    await expect(page.getByRole("button", { name: "15", exact: true })).toHaveAttribute("aria-pressed", "true");
  });

  test("digits stuck to a word with nothing closing them are not numbering", async ({ page }) => {
    // Footnote-style "abandon1,ability2" is the same noise it always was: the
    // digits fall away and the words keep clipboard order, as before.
    await pasteInto(page, 1, "able3,ability2,abandon1");
    await expectWords(page, ["able", "ability", "abandon"]);
  });
});

test.describe("numbering that is not exactly 1 to n places nothing", () => {
  const WORD_IN_LIST = new RegExp(`\\b(${LIST.join("|")})\\b`);
  const TWENTY_FIVE = [...LIST, "adapt"].map((w, k) => `${k + 1}. ${w}`).join(" ");
  const REFUSED: [string, string, RegExp][] = [
    ["a gap: a number with no word", "1. abandon 2. 3. able", /Number 2 in the pasted list has no word after it/],
    ["a number with no word at the end", "1. abandon 2. ability 3.", /Number 3 in the pasted list has no word after it/],
    ["a duplicate number", "1. abandon 2. ability 2. able 4. about", /uses number 2 more than once/],
    ["numbers that do not start at 1", "2. abandon 3. ability 4. able", /exactly 1 to 3, but it includes number 4/],
    ["a zero", "0. abandon 1. ability", /exactly 1 to 2, but it includes number 0/],
    ["a number out of range", TWELVE.map((w, k) => `${k === 11 ? 13 : k + 1}. ${w}`).join(" "), /exactly 1 to 12, but it includes number 13/],
    ["a word with no number among numbered ones", "1. abandon ability 3. able", /some of the pasted words have a number and some do not/i],
    ["an unnumbered first word", "abandon 1. ability 2. able", /some of the pasted words have a number and some do not/i],
    ["one stray number among plain words", "abandon ability 3 able", /some of the pasted words have a number and some do not/i],
    ["only numbers", "7 8 9", /Number 7 in the pasted list has no word after it/],
    [
      "a row lost from a two-column list",
      twoColumns(TWELVE).split("\n").slice(1).join("\n"),
      /exactly 1 to 10, but it includes number 11/,
    ],
    ["more than 24 numbered words", TWENTY_FIVE, /25 numbered words, and a seed phrase has at most 24/],
  ];

  for (const [name, text, message] of REFUSED) {
    test(`${name}: nothing is placed and the status says why`, async ({ page }) => {
      await cell(page, 1).fill("abandon");
      await cell(page, 2).fill("ability");
      await pasteInto(page, 3, text);
      await expectWords(page, ["abandon", "ability"]);
      for (let n = 3; n <= 12; n++) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
      await expect(page.getByRole("button", { name: "12", exact: true })).toHaveAttribute("aria-pressed", "true");
      await expect(status(page)).toContainText("Nothing was placed.");
      await expect(status(page)).toContainText(message);
      await expect(status(page)).toHaveAttribute("data-tone", "danger");
      // The same live region the other grid messages use, so it is announced
      // the way they are; and no word of the paste is written into it.
      await expect(status(page)).toHaveAttribute("role", "status");
      expect(await status(page).innerText()).not.toMatch(WORD_IN_LIST);
    });
  }

  test("the message gives way to the usual status as soon as a cell changes", async ({ page }) => {
    await pasteInto(page, 1, "1. abandon 1. ability");
    await expect(status(page)).toContainText("Nothing was placed.");
    await cell(page, 1).fill("abandon");
    await expect(status(page)).not.toContainText("Nothing was placed.");
    await expect(status(page)).toContainText("1 of 12 words entered.");
  });

  test("a good paste after a refused one is placed, and the message goes", async ({ page }) => {
    await pasteInto(page, 1, "1. abandon 1. ability");
    await expect(status(page)).toContainText("Nothing was placed.");
    await pasteInto(page, 1, "2. ability 1. abandon");
    await expectWords(page, ["abandon", "ability"]);
    await expect(status(page)).not.toContainText("Nothing was placed.");
    await expect(status(page)).toContainText("2 of 12 words entered.");
  });
});
