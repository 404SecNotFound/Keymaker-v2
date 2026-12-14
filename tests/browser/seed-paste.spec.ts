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
/** The words of the refusal that no longer exists: no message may tell the user to empty the grid. */
const CLEAR_GRID = "Clear the grid";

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

/** The grid shows `phrase` in all of its cells and says that its checksum matches. */
async function expectPlacedPhrase(page: Page, phrase: string[]) {
  await expectWords(page, phrase);
  await expect(status(page)).toHaveText(`Checksum matches \u2014 a valid ${phrase.length}-word phrase.`);
  await expect(status(page)).toHaveAttribute("data-tone", "success");
  await expect(status(page)).not.toContainText("Nothing was placed.");
}

/**
 * Nothing was placed: every one of the twelve cells is empty, the grid is
 * still twelve long, and the status says so in the danger tone without saying
 * that a phrase is valid.
 */
async function expectRefused(page: Page, message?: string | RegExp) {
  for (let n = 1; n <= 12; n++) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
  await expect(page.getByRole("button", { name: "12", exact: true })).toHaveAttribute("aria-pressed", "true");
  await expect(status(page)).toContainText("Nothing was placed.");
  await expect(status(page)).not.toContainText("Checksum matches");
  await expect(status(page)).toHaveAttribute("data-tone", "danger");
  if (message) await expect(status(page)).toContainText(message);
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
 * one run, k to k+n-1 with each once, each word goes to the cell its number
 * names, wherever the paste landed, provided every cell outside that run is
 * empty. Numbering that is not that, numbering in a style the scanner does not
 * read (it is then something that differs from word to word, and is refused
 * as that), or a cell outside the run that holds a word: nothing is placed,
 * the cells stay as they were, and the status line says why, beside the
 * grid's usual verdict, without naming a word (it is not blurred).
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

/** Numbering styles the scanner does not read. Each must be refused, never placed in clipboard order. */
const UNREAD_STYLES: [string, (n: number, w: string) => string][] = [
  ["a hyphen after the number", (n, w) => `${n}- ${w}`],
  ["a slash after the number", (n, w) => `${n}/ ${w}`],
  ["a greater-than sign after the number", (n, w) => `${n}> ${w}`],
  ["the number stuck to the front of the word", (n, w) => `${n}${w}`],
  ["the number stuck to the end of the word", (n, w) => `${w}${n}`],
  ["a hyphen with no space", (n, w) => `${n}-${w}`],
  ["an underscore", (n, w) => `${n}_${w}`],
  ["an em dash", (n, w) => `${n}\u2014 ${w}`],
  ["curly braces", (n, w) => `{${n}} ${w}`],
  ["angle brackets", (n, w) => `<${n}> ${w}`],
  ["Arabic-Indic digits", (n, w) => `${mapDigits(n, 0x660)}. ${w}`],
  // The digit sits between letters, but not letters the cleaner keeps: it
  // deletes the whole label, so a digit-in-a-word rule that looked only for
  // "a letter on each side" let these through, in clipboard order.
  ["a CJK ordinal, 第N个", (n, w) => `第${n}个 ${w}`],
  ["a CJK ordinal and a fullwidth colon", (n, w) => `第${n}个\uff1a${w}`],
  ["a CJK ordinal glued to the word", (n, w) => `第${n}词${w}`],
  ["Greek letters around the digits", (n, w) => `\u03b1${n}\u03b2 ${w}`],
  ["slashed o around the digits", (n, w) => `\u00f8${n}\u00f8 ${w}`],
  ["combining marks around the digits", (n, w) => `\u0301${n}\u0301 ${w}`],
  ["variation selectors around the digits", (n, w) => `\ufe0f${n}\ufe0f ${w}`],
  ["a keycap mark in front of the digits only", (n, w) => `\u20e3${n} ${w}`],
  ["ASCII letters around the digits in every entry", (n, w) => `No${n}w ${w}`],
  ["a letter and a combining mark around the digits", (n, w) => `x\u0301${n}\u0301 ${w}`],
];

const CJK_NUMERALS = ["一", "二", "三", "四", "五", "六", "七", "八", "九", "十", "十一", "十二"];
const GREEK_LABELS = ["α", "β", "γ", "δ", "ε", "ζ", "η", "θ", "ι", "κ", "λ", "μ"];

/** Numbering written in letters, no digit anywhere: a label, not a word, and the order is unknown. */
const LETTER_LABEL_STYLES: [string, (n: number, w: string) => string][] = [
  ["CJK numerals and an ideographic comma", (n, w) => `${CJK_NUMERALS[n - 1]}、${w}`],
  ["CJK 第N个 with the numeral spelled out", (n, w) => `第${CJK_NUMERALS[n - 1]}个 ${w}`],
  ["a CJK numeral glued to the word", (n, w) => `第${CJK_NUMERALS[n - 1]}个${w}`],
  ["Greek letters and a full stop", (n, w) => `${GREEK_LABELS[n - 1]}. ${w}`],
  ["a Greek letter glued to the word", (n, w) => `${GREEK_LABELS[n - 1]}${w}`],
];

/** Numbering that becomes ASCII numbering under NFKC, so it is read, and placed by number. */
const NFKC_STYLES: [string, (n: number, w: string) => string][] = [
  ["fullwidth digits and full stop", (n, w) => `${mapDigits(n, 0xff10)}\uff0e${w}`],
  ["fullwidth digits, ASCII full stop, a space", (n, w) => `${mapDigits(n, 0xff10)}. ${w}`],
  ["fullwidth digits and bracket", (n, w) => `${mapDigits(n, 0xff10)}\uff09 ${w}`],
  ["circled digits", (n, w) => `${String.fromCodePoint(0x2460 + n - 1)} ${w}`],
  // Outside the BMP: two UTF-16 units each, one character to read.
  ["mathematical bold digits and a full stop", (n, w) => `${mapDigits(n, 0x1d7ce)}. ${w}`],
  ["mathematical double-struck digits", (n, w) => `${mapDigits(n, 0x1d7d8)}) ${w}`],
  // Not NFKC at all: a keycap is a digit closed by U+20E3, with or without U+FE0F.
  ["keycap digits", (n, w) => `${n}\ufe0f\u20e3 ${w}`],
  ["keycap digits with no variation selector", (n, w) => `${n}\u20e3 ${w}`],
];

function mapDigits(n: number, zero: number): string {
  return String(n).replace(/\d/g, (d) => String.fromCodePoint(zero + Number(d)));
}

/** Two columns read row by row, each entry written by `entry`. */
function twoColumnsWith(words: string[], entry: (n: number, w: string) => string): string {
  const half = words.length / 2;
  return words
    .slice(0, half)
    .map((w, r) => `${entry(r + 1, w)}\t${entry(r + 1 + half, words[r + half]!)}`)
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

  test("a numbered paste is written to its own cells while a cell outside its range holds a word", async ({ page }) => {
    await cell(page, 9).fill("absent");
    await pasteInto(page, 1, "3. able 1. abandon 2. ability");
    await expectWords(page, ["abandon", "ability", "able"]);
    await expect(cell(page, 9)).toHaveValue("absent");
    await expect(status(page)).toHaveText("4 of 12 words entered.");
    await expect(status(page)).not.toContainText("Nothing was placed.");
    await expect(status(page)).not.toContainText(CLEAR_GRID);
  });

  test("a numbered list longer than twelve grows the grid, in number order", async ({ page }) => {
    const fifteen = LIST.slice(0, 15);
    await pasteInto(page, 1, fifteen.map((w, k) => `${k + 1}. ${w}`).reverse().join(" "));
    await expectWords(page, fifteen);
    await expect(page.getByRole("button", { name: "15", exact: true })).toHaveAttribute("aria-pressed", "true");
  });

  test("a numbered list may be a run that does not start at 1, and goes to those cells", async ({ page }) => {
    await pasteInto(page, 1, "4. able 2. abandon 3. ability");
    await expect(cell(page, 1)).toHaveValue("");
    await expectWords(page, ["abandon", "ability", "able"], 2);
    await expect(cell(page, 5)).toHaveValue("");
  });

  test("the second half of a 24-word phrase, numbered 13 to 24, lands in cells 13 to 24", async ({ page }) => {
    const { phrase } = SWAP[24];
    const second = phrase.slice(12).map((w, k) => `${k + 13}. ${w}`).reverse().join("\n");
    await pasteInto(page, 1, second);
    await expectWords(page, phrase.slice(12), 13);
    for (let n = 1; n <= 12; n++) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
    await expect(page.getByRole("button", { name: "24", exact: true })).toHaveAttribute("aria-pressed", "true");
    await expect(cell(page, 24)).toBeFocused();
  });

  for (const [name, text, target, word] of [
    ["5. absent", "5. absent", 5, "absent"],
    ["1. abandon", "1. abandon", 1, "abandon"],
    ["12. absurd", "12. absurd", 12, "absurd"],
  ] as const) {
    test(`a single numbered word, "${name}", goes to the cell it names whichever cell it was pasted into`, async ({ page }) => {
      await pasteInto(page, 9, text);
      await expect(cell(page, target)).toHaveValue(word);
      for (let n = 1; n <= 12; n++) if (n !== target) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
    });
  }

  for (const [name, entry] of NFKC_STYLES) {
    test(`numbering written with ${name} is read as numbering, so the phrase lands in the right cells`, async ({ page }) => {
      const { phrase } = SWAP[12];
      await pasteInto(page, 1, twoColumnsWith(phrase, entry));
      await expectPlacedPhrase(page, phrase);
    });
  }
});

test.describe("numbering the grid does not read is refused, not placed in clipboard order", () => {
  for (const [name, entry] of UNREAD_STYLES) {
    test(`twelve words numbered with ${name}: nothing is placed and the grid does not say the phrase is valid`, async ({ page }) => {
      const { phrase, scrambled } = SWAP[12];
      expect(checksumHolds(scrambled), "premise: row by row is also a valid phrase").toBe(true);
      await pasteInto(page, 1, twoColumnsWith(phrase, entry));
      await expectRefused(page);
    });
  }

  test("digits stuck to the end of words, with commas, are numbering of an unknown kind: refused", async ({ page }) => {
    await cell(page, 1).fill("abandon");
    await pasteInto(page, 3, "able3,ability2,abandon1");
    await expectWords(page, ["abandon"]);
    for (let n = 2; n <= 12; n++) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
    await expect(status(page)).toContainText("Nothing was placed.");
  });

  for (const [name, between] of [
    ["combining marks", ["\u0301", "\u0301"]],
    ["a combining mark after a letter and one after the digit", ["e\u0301", "\u0301"]],
    ["variation selectors", ["\ufe0f", "\ufe0f"]],
  ] as const) {
    test(`a lone digit between ${name} is not a number, and it differs from word to word`, async ({ page }) => {
      // The digit has no closer, is not alone, and has no ASCII letter on both
      // sides, so it is not read as a number or a slip. It is then one more
      // mark between the words, and these marks are different each time.
      await pasteInto(page, 1, `abandon ${between[0]}7${between[1]} ability ${between[0]}8${between[1]} able ${between[0]}9${between[1]} about`);
      await expectRefused(page, "so the order of its words cannot be trusted");
    });
  }

  test("two slips inside words in one paste are a label, not two slips", async ({ page }) => {
    await pasteInto(page, 1, "abandon,abi1ity,ab1e");
    await expectRefused(page, "digits inside its words");
  });

  test("two slips inside words in a numbered paste are a label too", async ({ page }) => {
    await pasteInto(page, 1, "1. abi1ity 2. ab1e");
    await expectRefused(page, "digits inside its words");
  });

  test("one slip inside a word in a numbered paste is still a slip, placed by its number", async ({ page }) => {
    await pasteInto(page, 1, "2. abi1ity 1. able");
    await expectWords(page, ["able", "abiity"]);
  });

  test("one word with a stray digit is still left to the browser, as before", async ({ page }) => {
    await pasteInto(page, 4, "abandon1");
    await expect(cell(page, 4)).toHaveValue("abandon");
    await expect(cell(page, 5)).toHaveValue("");
    await expect(status(page)).not.toContainText("Nothing was placed.");
  });

  // The broken-word refusal holds from two words, not only from three. Two
  // words have one gap and nothing to compare it with, but a mark or foreign
  // letter inside a word is not about the gap: it can stand for an order, and
  // reading only its a to z would place a different, shorter word in its cell.
  for (const [name, text] of [
    ["an accent on the second word", "abandon \u00e1bility"],
    ["a letter of another script stuck to the second word", "abandon \u1e03rain"],
    ["a hyphen inside the second word", "abandon abi-lity"],
    ["a full stop inside the second word", "abandon abi.lity"],
    ["an accent on the first word", "\u00e1bandon ability"],
  ] as const) {
    test(`two words with ${name}: refused, not placed with the mark dropped`, async ({ page }) => {
      await pasteInto(page, 1, text);
      await expectRefused(page, "has a mark, an invisible character or a letter that is not a to z");
    });
  }
});

/**
 * Order can only be carried by something that differs from word to word, so
 * the rule is about difference and not about kinds. What stands between two
 * consecutive words (whitespace, separators and the numbers themselves taken
 * out) has to be the same for every pair of words; only what stands before the
 * first word and after the last is free, which is where a heading and a footer
 * go. A word has nothing but a to z in it. The tests below name every label
 * family that has been used against an earlier version of the rule, because
 * each one is a different way of being "something that differs", and then
 * the same list written ordinarily, which must go in.
 *
 * Every paste here is the two-column list copied row by row, so the words
 * arrive in the scrambled order that also passes the checksum, and the labels
 * (the list position of each word) say where each really goes. With row
 * numbers, the numbers read 1, 2, 3 ... down the paste, in clipboard order, and
 * the second label is what carries the real order.
 */

/** The same two columns read row by row; `entry` gets a word's place in the clipboard and in the list, 1-based. */
function twoColumnsClip(words: string[], entry: (clip: number, list: number, w: string) => string): string {
  const half = words.length / 2;
  let clip = 0;
  return words
    .slice(0, half)
    .map((_, r) => [r, r + half].map((i) => entry(++clip, i + 1, words[i]!)).join("\t"))
    .join("\n");
}

const cp = (base: number) => (l: number) => String.fromCodePoint(base + l - 1);
/** Seventeen letters whose NFKD has no letter left in it: they vanish when a cleaner decomposes them. */
const VANISHING = [
  0x37a, 0xfc5e, 0xfc5f, 0xfc60, 0xfc61, 0xfc62, 0xfc63, 0xfe70, 0xfe72, 0xfe74, 0xfe76, 0xfe78, 0xfe7a, 0xfe7c,
  0xfe7e, 0xff9e, 0xff9f,
];
const ASCII_SYMBOLS = "!\"#%&'*-./:?@";

/** Labels, each a different string for each position 1..12 of the list. */
const LABELS: [string, (l: number) => string][] = [
  ["negative squared Latin letters", cp(0x1f170)],
  ["regional indicators", cp(0x1f1e6)],
  ["tally bars", (l) => "|".repeat(l)],
  ["clock faces", cp(0x1f550)],
  ["zodiac signs", cp(0x2648)],
  ["Braille patterns", cp(0x2801)],
  ["emoji faces", cp(0x1f600)],
  ["circled Latin letters", cp(0x24b6)],
  ["mathematical bold letters", cp(0x1d400)],
  ["letters with no letter left once decomposed", (l) => String.fromCodePoint(VANISHING[l - 1]!)],
  ["one fixed U+FF9E and a squared letter", (l) => `\uff9e${String.fromCodePoint(0x1f170 + l - 1)}`],
  ["asterisks, counted", (l) => "*".repeat(l)],
  ["hashes, counted", (l) => "#".repeat(l)],
  ["full stops, counted", (l) => ".".repeat(l)],
  ["hyphens, counted", (l) => "-".repeat(l)],
  ["apostrophes, counted", (l) => "'".repeat(l)],
  ["one ASCII symbol each", (l) => ASCII_SYMBOLS[l - 1]!],
  ["bracket kinds", (l) => "([{<)]}>"[(l - 1) % 8]!.repeat(1 + ((l - 1) >> 3))],
  ["zero-width non-joiners, counted", (l) => "\u200c".repeat(l)],
  ["combining marks", cp(0x300)],
  ["variation selectors", cp(0xfe00)],
  ["tag characters", cp(0xe0020)],
  ["soft hyphens, counted", (l) => "\u00ad".repeat(l)],
];

const POSITIONS: [string, (label: string, w: string) => string][] = [
  ["standing between the words", (lab, w) => `${lab} ${w}`],
  ["stuck to the front of the word", (lab, w) => `${lab}${w}`],
  ["stuck to the back of the word", (lab, w) => `${w}${lab}`],
  ["inside the word, after its first letter", (lab, w) => `${w[0]}${lab}${w.slice(1)}`],
];

const CANNOT_BE_TRUSTED = "so the order of its words cannot be trusted";
const NO_PLAIN_LETTERS = "is made of the letters a to z, so no word could be read";

test.describe("a label that differs from word to word is refused wherever it stands", () => {
  // One test per family, and in it every position, with and without row
  // numbers, pasted one after the other into the same grid: a refusal leaves
  // the grid empty, so each paste starts from the same place, and each step
  // names what it pasted.
  for (const [family, label] of LABELS) {
    test(`${family}: standing between the words, stuck to either end of them, or inside them`, async ({ page }) => {
      const { phrase, scrambled } = SWAP[12];
      expect(checksumHolds(scrambled), "premise: row by row is also a valid phrase").toBe(true);
      for (const [where, place] of POSITIONS) {
        for (const numbered of [false, true]) {
          await test.step(`${where}${numbered ? ", with row numbers in clipboard order" : ""}`, async () => {
            await pasteInto(
              page,
              1,
              twoColumnsClip(phrase, (clip, list, w) => `${numbered ? `${clip}. ` : ""}${place(label(list), w)}`)
            );
            await expectRefused(page, CANNOT_BE_TRUSTED);
          });
        }
      }
    });
  }

  test("twenty-four words with row numbers and clock faces are refused too", async ({ page }) => {
    const { phrase, scrambled } = SWAP[24];
    expect(checksumHolds(scrambled), "premise: row by row is also a valid phrase").toBe(true);
    await pasteInto(
      page,
      1,
      twoColumnsClip(phrase, (clip, list, w) => `${clip}. ${String.fromCodePoint(0x1f550 + list - 1)} ${w}`)
    );
    await expectRefused(page, CANNOT_BE_TRUSTED);
  });

  test("the same row numbers with no second label are placed in the order the numbers give", async ({ page }) => {
    // The control for the tests above: it is the label that makes them refuse,
    // not the numbers being in clipboard order. Words numbered 1 to 12 down the
    // paste go where those numbers say, and the checksum verdict is the grid's.
    const { scrambled } = SWAP[12];
    await pasteInto(page, 1, twoColumnsClip(SWAP[12].phrase, (clip, _list, w) => `${clip}. ${w}`));
    await expectPlacedPhrase(page, scrambled);
  });

  for (const [name, text] of [
    ["the same bullet inside every word", (w: string[]) => w.map((x) => `${x[0]}\u2022${x.slice(1)}`).join(" ")],
    ["the same combining mark inside every word", (w: string[]) => w.map((x) => `${x[0]}\u0301${x.slice(1)}`).join(" ")],
    ["a hyphen inside every word", (w: string[]) => w.map((x) => `${x.slice(0, 2)}-${x.slice(2)}`).join(" ")],
    ["the same mark stuck to the end of every word", (w: string[]) => w.map((x) => `${x}\u0301`).join(" ")],
    ["an accent on the first letter of every word", (w: string[]) => w.map((x) => `\u00e1${x.slice(1)}`).join(" ")],
    ["a letter of another script before every word", (w: string[]) => w.map((x) => `\u0430${x}`).join(" ")],
    ["an astral letter before every word", (w: string[]) => w.map((x) => `\u{1d41a}${x}`).join(" ")],
    ["an astral letter after every word", (w: string[]) => w.map((x) => `${x}\u{1d41a}`).join(" ")],
    ["a word whose first letter is an accented b, which would read as another word on the list", (w: string[]) => w.map((x, k) => (k === 5 ? "\u1e03rain" : x)).join(" ")],
  ] as const) {
    test(`${name} is refused: a word is only a to z, and what is stuck to its letters might be part of it`, async ({ page }) => {
      await pasteInto(page, 1, text(TWELVE));
      await expectRefused(page, "inside it or stuck to it");
    });
  }

  test("one word with an accent among plain words is refused, not read as a shorter word", async ({ page }) => {
    await pasteInto(page, 1, "abandon \u1e03rain able about");
    await expectRefused(page, "(word 2) has a mark");
  });
});

test.describe("an astral character is one character, not two halves", () => {
  test("a digit right after an astral letter is not a number", async ({ page }) => {
    // 1, 2, 3 ... after a mathematical bold letter: the character before the
    // digit is a letter, and read as its low half alone it would not be.
    const { phrase } = SWAP[12];
    await pasteInto(page, 1, twoColumnsWith(phrase, (n, w) => `\u{1d41a}${n} ${w}`));
    await expectRefused(page, CANNOT_BE_TRUSTED);
  });

  test("the same astral letter standing between every pair is only a separator", async ({ page }) => {
    const { phrase } = SWAP[12];
    await pasteInto(page, 1, phrase.join(" \u{1d41a} "));
    await expectPlacedPhrase(page, phrase);
  });

  test("words written entirely in mathematical bold are not a to z, so none is read and nothing is placed", async ({ page }) => {
    const bold = (w: string) => [...w].map((c) => String.fromCodePoint(0x1d41a + c.charCodeAt(0) - 97)).join("");
    await pasteInto(page, 1, TWELVE.map(bold).join(" "));
    for (let n = 1; n <= 12; n++) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
    await expect(status(page)).not.toContainText("Checksum matches");
    await expectRefused(page, NO_PLAIN_LETTERS);
  });
});

test.describe("what stands before the first word and after the last is free, and nothing else is", () => {
  const { phrase } = SWAP[12];
  /** `phrase` with `gaps[i]` after word i (the last entry is the tail); `head` goes in front. */
  const withGaps = (gaps: string[], head = "") => head + phrase.map((w, i) => w + (gaps[i] ?? "")).join("");
  const same = (gap: string) => Array.from({ length: 11 }, () => gap);
  const differing = (at: number, gap = " \u2022 ", others = " ") => same(others).map((g, i) => (i === at ? gap : g));

  for (const [name, text] of [
    ["a symbol before the first word and another after the last", withGaps([...same(" "), " \u{1f171}"], "\u{1f170} ")],
    ["a heading in another script and a footer in another script", withGaps([...same(" "), "\n\u5927\u5207\u306b\u4fdd\u7ba1"], "\u0424\u0440\u0430\u0437\u0430:\n")],
    ["an opening bracket and a closing bracket and full stop", withGaps([...same(" "), "]."], "[")],
    ["a label stuck to the front of the first word", withGaps(same(" "), "\u{1f170}")],
    ["a label stuck to the back of the last word", withGaps([...same(" "), "\u{1f171}"])],
    ["a different mark before the first word, after the last, and glued to both", withGaps([...same(" "), "\u2020 \u2021"], "\u2605 \u2606")],
  ] as const) {
    test(`${name}: placed, and the checksum verdict is the right one`, async ({ page }) => {
      await pasteInto(page, 1, text);
      await expectPlacedPhrase(page, phrase);
    });
  }

  for (const [name, gaps, where] of [
    ["the first gap", differing(0), "after word 2"],
    ["a gap in the middle", differing(5), "after word 6"],
    ["the last gap, the one in front of the last word", differing(10), "after word 11"],
    ["a label stuck to the back of the first word", differing(0, "\u{1f170} "), "after word 2"],
    ["a label stuck to the front of the last word", differing(10, " \u{1f171}"), "after word 11"],
    ["a label stuck to the front of the second word", differing(0, " \u{1f170}"), "after word 2"],
    ["a bullet in front of all but the last word", [...same("\n\u2022 ").slice(0, 10), "\n"], "after word 11"],
    ["exactly two kinds of mark, alternating", same(" ").map((_, i) => (i % 2 ? " \u2022 " : " \u2013 ")), "after word 2"],
    ["two kinds of mark, one of them once", differing(7, " \u2013 ", " \u2022 "), "after word 8"],
  ] as const) {
    test(`${name} differing from the others is refused, and says where`, async ({ page }) => {
      await pasteInto(page, 1, withGaps([...gaps, ""]));
      await expectRefused(page, where);
    });
  }

  test("bullets in front of every word but the first are placed", async ({ page }) => {
    await pasteInto(page, 1, phrase.join("\n\u2022 "));
    await expectPlacedPhrase(page, phrase);
  });

  test("bullets in front of every word are placed", async ({ page }) => {
    await pasteInto(page, 1, `\u2022 ${phrase.join("\n\u2022 ")}`);
    await expectPlacedPhrase(page, phrase);
  });

  test("how much whitespace, and which, stands between the words does not matter", async ({ page }) => {
    // Padding a table to its column width, tabs, blank lines: a list is made
    // of whitespace, and a width is not a label (a two-column table's padding
    // follows the length of the word, not its place).
    const spaces = [" ", "\t", "\n\n", "     ", "\u00a0\u00a0\u00a0", "\r\n", "\u3000", "  \t  ", "\u2003", "\n  ", "\u202f\u202f"];
    await pasteInto(page, 1, phrase.map((w, i) => w + (spaces[i] ?? "")).join(""));
    await expectPlacedPhrase(page, phrase);
  });

  test("which separator, and how many, does not matter either", async ({ page }) => {
    const seps = [",", ";;", ", ", "\u3001", ",,,", "\uff0c", " ,", "\u200b", ";", ",\n", "\uff1b"];
    await pasteInto(page, 1, phrase.map((w, i) => w + (seps[i] ?? "")).join(""));
    await expectPlacedPhrase(page, phrase);
  });
});

test.describe("the same list written the usual ways is placed, with the right verdict", () => {
  const { phrase } = SWAP[12];
  const rows = phrase.map((w, k) => `${k + 1}. ${w}`);
  const foot = {
    Japanese: "\u5927\u5207\u306b\u4fdd\u7ba1\u3057\u3066\u304f\u3060\u3055\u3044",
    Russian: "\u041d\u0435 \u043f\u043e\u043a\u0430\u0437\u044b\u0432\u0430\u0439\u0442\u0435",
    Chinese: "\u8bf7\u59a5\u5584\u4fdd\u7ba1",
  };
  for (const [name, text] of [
    ["curly-quoted words with a final full stop", phrase.map((w) => `\u201c${w}\u201d`).join(" ") + "."],
    ["a curly-quoted comma list with a final full stop", phrase.map((w) => `\u201c${w}\u201d`).join(", ") + "."],
    ["curly-quoted words, comma list, no stop", phrase.map((w) => `\u201c${w}\u201d`).join(", ")],
    ["one pair of curly quotes round the phrase and a stop after them", `\u201c${phrase.join(" ")}\u201d.`],
    ["an emoji at the very start and a different one at the very end", `\u{1f510} ${phrase.join(" ")} \u2705`],
    ["an emoji glued to the first word and another glued to the last", `\u{1f510}${phrase.join(" ")}\u2705`],
    ["a plain list followed by a Japanese footer", `${phrase.join(" ")}\n${foot.Japanese}`],
    ["a plain list followed by a Russian footer", `${phrase.join("\n")}\n${foot.Russian}`],
    ["a numbered list followed by a Japanese footer", `${rows.join("\n")}\n${foot.Japanese}`],
    ["a numbered list followed by a Chinese footer", `${rows.join(" ")}\n${foot.Chinese}`],
    ["a numbered list under a Russian heading and over a Chinese footer", `\u0424\u0440\u0430\u0437\u0430:\n${rows.join("\n")}\n${foot.Chinese}`],
    ["keycap numbering", phrase.map((w, k) => `${k + 1}\ufe0f\u20e3 ${w}`).join("\n")],
    ["keycap numbering in reverse order", phrase.map((w, k) => `${k + 1}\ufe0f\u20e3 ${w}`).reverse().join("\n")],
    ["a label stuck to the back of every word, the same", phrase.map((w) => `${w}\u2022`).join(" ")],
    ["a label stuck to the front of every word, the same", phrase.map((w) => `\u2022${w}`).join(" ")],
    ["a label stuck to both ends of every word, the same", phrase.map((w) => `*${w}*`).join(" ")],
    ["a table bar on both sides of every numbered word", phrase.map((w, k) => `| ${k + 1} | ${w} |`).join("\n")],
    ["a markdown list with bold words", phrase.map((w, k) => `${k + 1}. **${w}**`).join("\n")],
    ["the same stray digit stuck to every word", phrase.map((w) => `${w}7`).join(" ")],
    ["a letter of another script, the same, between every pair", phrase.join(" \u0430 ")],
  ] as const) {
    test(`${name}`, async ({ page }) => {
      await pasteInto(page, 1, text);
      await expectPlacedPhrase(page, phrase);
    });
  }

  test("a heading made of a to z words is words, as it always was", async ({ page }) => {
    // No attempt is made to tell a heading in English from a word: "Recovery
    // phrase" is two more words, and the grid shows them for what they are.
    await pasteInto(page, 1, `Recovery phrase\n${phrase.join(" ")}`);
    await expect(cell(page, 1)).toHaveValue("recovery");
    await expect(status(page)).not.toContainText("Nothing was placed.");
  });
});

test.describe("numbering made of letters is refused too", () => {
  for (const [name, entry] of LETTER_LABEL_STYLES) {
    test(`twelve words labelled with ${name}: nothing is placed and the grid does not say the phrase is valid`, async ({ page }) => {
      const { phrase, scrambled } = SWAP[12];
      expect(checksumHolds(scrambled), "premise: row by row is also a valid phrase").toBe(true);
      await pasteInto(page, 1, twoColumnsWith(phrase, entry));
      await expectRefused(page, CANNOT_BE_TRUSTED);
    });
  }

  test("a label in another script after the last word is a footer, and is not a label of any word", async ({ page }) => {
    await pasteInto(page, 1, "abandon ability \u4e00");
    await expectWords(page, ["abandon", "ability"]);
    await expect(status(page)).not.toContainText("Nothing was placed.");
  });

  test("the same label after the first word is refused, a header before it is not", async ({ page }) => {
    await pasteInto(page, 1, "\u0424\u0440\u0430\u0437\u0430: abandon ability able \u0424\u0440\u0430\u0437\u0430: about above absent");
    await expectRefused(page, "changes after word");
  });

  for (const [name, header] of [
    ["a Cyrillic header", "\u0424\u0440\u0430\u0437\u0430:"],
    ["a Chinese header with a fullwidth colon", "\u52a9\u8bb0\u8bcd\uff1a"],
    ["a two-piece Cyrillic header", "\u041c\u043e\u044f \u0444\u0440\u0430\u0437\u0430:"],
    ["a header of a symbol and a Chinese word", "\u{1F511} \u52a9\u8bb0\u8bcd\uff1a"],
  ] as const) {
    test(`${name} before the words does not stop the phrase from being placed`, async ({ page }) => {
      const { phrase } = SWAP[12];
      await pasteInto(page, 1, `${header}\n${phrase.join(" ")}`);
      await expectPlacedPhrase(page, phrase);
    });
  }

  test("a header before a numbered list does not stop it from being placed by its numbers", async ({ page }) => {
    const { phrase } = SWAP[12];
    await pasteInto(page, 1, `\u52a9\u8bb0\u8bcd\uff1a\n${phrase.map((w, k) => `${k + 1}. ${w}`).reverse().join("\n")}`);
    await expectPlacedPhrase(page, phrase);
  });

  test("row numbers in clipboard order with labels that carry the list order are refused", async ({ page }) => {
    // The numbers read 1..12 down the paste, so reading them would place the
    // words in clipboard order; the labels say where each word really goes.
    const { phrase, scrambled } = SWAP[12];
    expect(checksumHolds(scrambled), "premise: row by row is also a valid phrase").toBe(true);
    await pasteInto(
      page,
      1,
      twoColumnsClip(phrase, (clip, list, w) => `${clip}. \u7b2c${CJK_NUMERALS[list - 1]}\u4e2a ${w}`)
    );
    await expectRefused(page, CANNOT_BE_TRUSTED);
  });

  const SIX = ["abandon", "ability", "able", "about", "above", "absent"];
  for (const [name, text] of [
    ["a table with bars", `| ${SIX.join(" | ")} |`],
    ["a table, one word per row", SIX.map((w) => `| ${w} |`).join("\n")],
    ["bullets", SIX.map((w) => `\u2022 ${w}`).join("\n")],
    ["dashes", SIX.map((w) => `- ${w}`).join("\n")],
    ["stars", SIX.map((w) => `* ${w}`).join("\n")],
    ["glued bullets", SIX.map((w) => `\u2022${w}`).join(" ")],
    ["double quotes", SIX.map((w) => `"${w}"`).join(" ")],
    ["trailing full stops", SIX.map((w) => `${w}.`).join(" ")],
    ["CSV", SIX.join(",")],
    ["a list in brackets, one word per line", `[\n${SIX.map((w) => `  "${w}"`).join(",\n")}\n]`],
    ["words in parentheses, spaced", SIX.map((w) => `( ${w} )`).join(" ")],
    ["an identical emoji bullet", SIX.map((w) => `\u{1F600} ${w}`).join("\n")],
    ["a right-to-left mark in front of every word", SIX.map((w) => `\u200f${w}`).join(" ")],
    ["a word joiner after every word", SIX.map((w) => `${w}\u2060`).join(" ")],
  ] as const) {
    test(`ordinary punctuation is not refused: ${name}`, async ({ page }) => {
      await pasteInto(page, 1, text);
      await expectWords(page, SIX);
      await expect(cell(page, 7)).toHaveValue("");
      await expect(status(page)).not.toContainText("Nothing was placed.");
    });
  }

  test("pieces made of one more or fewer of the same mark are different", async ({ page }) => {
    await pasteInto(page, 1, "abandon [ ability [[ able [[[ about");
    await expectRefused(page, "changes after word 2");
  });

  test("different symbols between the words are refused, they may be numbering", async ({ page }) => {
    await pasteInto(page, 1, "abandon | ability \u2014 able \u2022 about");
    await expectRefused(page, "changes after word 2");
  });

  test("the message names positions and counts only, never a word, and is plain ASCII", async ({ page }) => {
    await pasteInto(page, 1, "\u0424\u0440\u0430\u0437\u0430 abandon \u{1f170}ability \u{1f171}able about");
    await expect(status(page)).toContainText("Nothing was placed.");
    const shown = await status(page).innerText();
    expect(shown).not.toMatch(/[^\x20-\x7e\u2014\u2026\u201c\u201d]/);
    expect(shown).not.toMatch(/\b(abandon|ability|able|about)\b/);
  });

  test("accented letters are not read as the letters they are built on: the paste is refused", async ({ page }) => {
    // The accent used to be stripped. Which accent, and on which word, is
    // something that can differ from word to word, so no word with one is read.
    await pasteInto(page, 1, "\u00e1bandon \u00e1bility able");
    await expectRefused(page, "(word 1) has a mark");
  });

  test("a single piece in letters the grid does not read is left to the browser, as before", async ({ page }) => {
    await pasteInto(page, 2, "\u7b2c\u4e00\u4e2a");
    await expect(cell(page, 2)).toHaveValue("");
    await expect(status(page)).not.toContainText("Nothing was placed.");
  });
});

test.describe("text with no digit in it is split exactly as it always was", () => {
  test("a character NFKC would turn into a comma is not a separator", async ({ page }) => {
    // U+FE50 SMALL COMMA is a plain comma after NFKC and noise before it. A
    // paste with no digit never goes through NFKC, so the words stay run
    // together in one cell, visibly wrong, as they always did.
    await pasteInto(page, 1, "abandon\ufe50ability\ufe50able");
    await expect(cell(page, 1)).toHaveValue("abandonabilityable");
    await expect(cell(page, 2)).toHaveValue("");
  });
});

test.describe("numbering that is not one run of numbers places nothing", () => {
  const WORD_IN_LIST = new RegExp(`\\b(${LIST.join("|")})\\b`);
  const TWENTY_FIVE = [...LIST, "adapt"].map((w, k) => `${k + 1}. ${w}`).join(" ");
  const REFUSED: [string, string, RegExp][] = [
    ["a gap: a number with no word", "1. abandon 2. 3. able", /Number 2 has no word after it/],
    ["a number with no word at the end", "1. abandon 2. ability 3.", /Number 3 has no word after it/],
    ["a duplicate number", "1. abandon 2. ability 2. able 4. about", /uses number 2 more than once/],
    ["a gap in the run", "2. abandon 3. ability 5. able", /run from 2 to 5, with gaps/],
    ["a zero", "0. abandon 1. ability", /includes number 0/],
    ["a number out of range", TWELVE.map((w, k) => `${k === 11 ? 13 : k + 1}. ${w}`).join(" "), /run from 1 to 13, with gaps/],
    ["a run that ends past 24", "23. abandon 24. ability 25. able", /includes number 25, and a seed phrase has at most 24 words/],
    ["a number with too many digits", "12345. abandon", /includes a number with too many digits, and a seed phrase has at most 24 words/],
    ["a word with no number among numbered ones", "1. abandon ability 3. able", /some of the pasted words have a number and some do not/i],
    ["an unnumbered first word", "abandon 1. ability 2. able", /some of the pasted words have a number and some do not/i],
    ["one stray number among plain words", "abandon ability 3 able", /some of the pasted words have a number and some do not/i],
    ["only numbers", "7 8 9", /Number 7 has no word after it/],
    [
      "a row lost from a two-column list",
      twoColumns(TWELVE).split("\n").slice(1).join("\n"),
      /run from 2 to 12, with gaps/,
    ],
    ["more than 24 plain words", [...TWENTY_FOUR, "zzfixture"].join(" "), /25 words, and a seed phrase has at most 24/],
    ["24 plain words from box three", TWENTY_FOUR.join(" "), /Only 22 of 24 words fit from box 3/],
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

  // The message is also dropped at render when the cells change, which is
  // what the test above sees. A paste that places exactly what the cells
  // already hold changes nothing, so only the handler clearing the message at
  // the start of the paste can take it down.
  test("a good paste that leaves the cells as they were still takes the message down", async ({ page }) => {
    await pasteInto(page, 1, "1. abandon 2. ability");
    await expectWords(page, ["abandon", "ability"]);
    await pasteInto(page, 1, "1. abandon 1. ability");
    await expect(status(page)).toContainText("Nothing was placed.");
    await expectWords(page, ["abandon", "ability"]);
    await pasteInto(page, 1, "1. abandon 2. ability");
    await expectWords(page, ["abandon", "ability"]);
    await expect(status(page)).not.toContainText("Nothing was placed.");
    await expect(status(page)).toContainText("2 of 12 words entered.");
    await expect(status(page)).not.toHaveAttribute("data-tone", "danger");
  });

  test("a good paste after a refused one is placed, and the message goes", async ({ page }) => {
    await pasteInto(page, 1, "1. abandon 1. ability");
    await expect(status(page)).toContainText("Nothing was placed.");
    await pasteInto(page, 1, "2. ability 1. abandon");
    await expectWords(page, ["abandon", "ability"]);
    await expect(status(page)).not.toContainText("Nothing was placed.");
    await expect(status(page)).toContainText("2 of 12 words entered.");
  });

  // Text that holds numbers which are not list numbering. Whatever the message
  // says about the first number it trips over, it must also say what to remove,
  // not leave the reader to think the list itself was wrong.
  const NUMBERED_TWELVE = TWELVE.map((w, k) => `${k + 1}. ${w}`);
  for (const [name, text] of [
    ["a page footer", `${NUMBERED_TWELVE.join("\n")}\nPage 1 of 1`],
    ["a heading with a count", `12 words:\n${NUMBERED_TWELVE.join("\n")}`],
    ["a trailing date", `${NUMBERED_TWELVE.join("\n")}\nPrinted 5/3/2024`],
  ] as const) {
    test(`${name} with the list: refused, and the message names headings, page numbers and dates`, async ({ page }) => {
      await pasteInto(page, 1, text);
      for (let n = 1; n <= 12; n++) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
      await expect(status(page)).toContainText("Nothing was placed.");
      await expect(status(page)).toContainText("no headings, page numbers or dates");
    });
  }
});

test.describe("a refusal is shown with the grid's usual verdict, not instead of it", () => {
  test("a refused paste leaves the checksum warning on screen", async ({ page }) => {
    await pasteInto(page, 1, "abandon ".repeat(12));
    await expect(status(page)).toContainText("the checksum does not match");
    await pasteInto(page, 1, "1. abandon 1. ability");
    await expect(status(page)).toContainText("Nothing was placed.");
    await expect(status(page)).toContainText("the checksum does not match");
    await expect(status(page)).toHaveAttribute("data-tone", "danger");
  });

  test("a refused paste leaves the flagged-word warning on screen", async ({ page }) => {
    await pasteInto(page, 1, "abandon abilityy able");
    await expect(status(page)).toContainText("Word 2");
    await pasteInto(page, 1, "1- abandon 2- ability 3- able");
    await expect(status(page)).toContainText("Nothing was placed.");
    await expect(status(page)).toContainText("Word 2");
  });

  test("the refusal goes and the verdict stays when a cell changes", async ({ page }) => {
    await pasteInto(page, 1, "abandon ".repeat(12));
    await pasteInto(page, 1, "1. abandon 1. ability");
    await expect(status(page)).toContainText("Nothing was placed.");
    await cell(page, 12).fill("ability");
    await expect(status(page)).not.toContainText("Nothing was placed.");
    await expect(status(page)).toContainText("the checksum does not match");
  });

  test("a refused paste does not hide a valid phrase's verdict either", async ({ page }) => {
    const { phrase } = SWAP[12];
    await pasteInto(page, 1, phrase.join(" "));
    await expect(status(page)).toHaveText("Checksum matches \u2014 a valid 12-word phrase.");
    await pasteInto(page, 1, "1- abandon 2- ability 3- able");
    await expect(status(page)).toContainText("Nothing was placed.");
    await expect(status(page)).toContainText("Checksum matches");
    await expectWords(page, phrase);
  });
});

test.describe("a numbered paste writes the cells its numbers name, whatever the other cells hold", () => {
  for (const [name, text, target, word, other] of [
    ["1. abandon", "1. abandon", 1, "abandon", 7],
    ["5. absent", "5. absent", 5, "absent", 7],
    ["5. absent", "5. absent", 5, "absent", 1],
  ] as const) {
    test(`"${name}" is placed in cell ${target} when cell ${other} holds a word, wherever it was pasted`, async ({ page }) => {
      await cell(page, other).fill("zoo");
      await pasteInto(page, 3, text);
      await expect(cell(page, target)).toHaveValue(word);
      await expect(cell(page, other)).toHaveValue("zoo");
      for (let n = 1; n <= 12; n++) {
        if (n !== target && n !== other) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
      }
      await expect(status(page)).not.toContainText("Nothing was placed.");
      await expect(status(page)).not.toContainText(CLEAR_GRID);
    });
  }
});

test.describe("the same refused paste again still changes the status line", () => {
  test("a second identical refusal mutates the live region", async ({ page }) => {
    const text = "1. abandon 1. ability";
    await pasteInto(page, 1, text);
    await expect(status(page)).toContainText("Nothing was placed.");
    const first = await status(page).innerText();
    await page.evaluate(() => {
      const w = window as unknown as { __statusMutations: number };
      w.__statusMutations = 0;
      new MutationObserver((records) => {
        w.__statusMutations += records.length;
      }).observe(document.querySelector('[data-testid="seed-grid-status"]')!, {
        childList: true,
        subtree: true,
        characterData: true,
        attributes: true,
      });
    });
    await pasteInto(page, 1, text);
    await expect
      .poll(() => page.evaluate(() => (window as unknown as { __statusMutations: number }).__statusMutations))
      .toBeGreaterThan(0);
    expect(await status(page).innerText()).toBe(first);
  });
});

test.describe("text over the NFKC size cap", () => {
  // NFKC is skipped over 65,536 characters (NFKC_MAX): no seed list is that
  // long, and normalising a paste whose characters expand is where the time
  // goes. What the cap must not do is read anything differently in a way that
  // places a wrong phrase: fullwidth numbering is only numbering after NFKC, so
  // above the cap it is digits the scanner does not read, and is refused.
  const { phrase } = SWAP[12];
  const fullwidth = phrase.map((w, k) => `${mapDigits(k + 1, 0xff10)}\uff0e${w}`).reverse().join("\n");

  test("a fullwidth numbered list under the cap is read and placed", async ({ page }) => {
    await pasteInto(page, 1, fullwidth + "\n".repeat(1_000));
    await expectWords(page, phrase);
  });

  test("the same list padded past the cap is refused, not read as numbering and not placed in clipboard order", async ({ page }) => {
    await pasteInto(page, 1, fullwidth + "\n".repeat(70_000));
    for (let n = 1; n <= 12; n++) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
    await expect(status(page)).toContainText("Nothing was placed.");
  });
});

/**
 * The numbers in a paste name the cells it writes, and it writes no others.
 * Another cell holding a word is no reason to refuse: two halves of a backup
 * card are pasted one after the other, and the grid says what it holds, in
 * words, after each. A paste that is not placed is still said to be not placed.
 */
const numberedRun = (words: readonly string[], from: number) =>
  words.map((w, k) => `${from + k}. ${w}`).join("\n");

test.describe("a numbered paste writes the cells its numbers name and leaves the others", () => {
  test("7 to 12 pasted into a grid holding 1 to 6 lands in cells 7 to 12 and leaves 1 to 6 alone", async ({ page }) => {
    const { phrase } = SWAP[12];
    expect(checksumHolds(phrase), "premise: a valid phrase").toBe(true);
    await pasteInto(page, 1, numberedRun(phrase.slice(0, 6), 1));
    await expectWords(page, phrase.slice(0, 6));
    await pasteInto(page, 1, numberedRun(phrase.slice(6), 7));
    await expectPlacedPhrase(page, phrase);
    await expect(status(page)).not.toContainText(CLEAR_GRID);
  });

  test("the second half first, then the first half, makes the same phrase", async ({ page }) => {
    const { phrase } = SWAP[12];
    await pasteInto(page, 1, numberedRun(phrase.slice(6), 7));
    await expectWords(page, phrase.slice(6), 7);
    await pasteInto(page, 1, numberedRun(phrase.slice(0, 6), 1));
    await expectPlacedPhrase(page, phrase);
  });

  test("the run goes where its numbers say whichever cell it was pasted into", async ({ page }) => {
    const { phrase } = SWAP[12];
    await pasteInto(page, 1, numberedRun(phrase.slice(0, 6), 1));
    await pasteInto(page, 2, numberedRun(phrase.slice(6), 7));
    await expectPlacedPhrase(page, phrase);
  });

  test("4 to 9 pasted over a grid holding 1 to 6 replaces 4 to 6, fills 7 to 9, and leaves 1 to 3 and 10 to 12", async ({ page }) => {
    await pasteInto(page, 1, numberedRun(LIST.slice(0, 6), 1));
    await pasteInto(page, 1, numberedRun(LIST.slice(12, 18), 4));
    await expectWords(page, [...LIST.slice(0, 3), ...LIST.slice(12, 18)]);
    for (let n = 10; n <= 12; n++) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
    await expect(status(page)).toContainText("9 of 12 words entered.");
    await expect(status(page)).not.toContainText("Nothing was placed.");
  });

  test("a whole numbered phrase pasted over a different full phrase replaces it", async ({ page }) => {
    await pasteInto(page, 1, SWAP[12].phrase.join(" "));
    await expect(status(page)).toContainText("Checksum matches");
    await pasteInto(page, 1, numberedRun(TWELVE, 1).split("\n").reverse().join("\n"));
    await expectWords(page, TWELVE);
  });

  test("1 to 12 pasted into a full 24-word grid replaces 1 to 12, keeps 13 to 24, and keeps the length", async ({ page }) => {
    await pasteInto(page, 1, TWENTY_FOUR.join(" "));
    await expectWords(page, TWENTY_FOUR);
    const { phrase } = SWAP[12];
    await pasteInto(page, 1, numberedRun(phrase, 1));
    await expectWords(page, [...phrase, ...TWENTY_FOUR.slice(12)]);
    await expect(page.getByRole("button", { name: "24", exact: true })).toHaveAttribute("aria-pressed", "true");
    await expect(status(page)).not.toContainText("Nothing was placed.");
    await expect(status(page)).not.toContainText(CLEAR_GRID);
  });

  test("13 to 24 pasted into a 12-word grid holding 1 to 12 grows it to 24 and keeps all twelve", async ({ page }) => {
    const { phrase } = SWAP[24];
    await pasteInto(page, 1, numberedRun(phrase.slice(0, 12), 1));
    await expectWords(page, phrase.slice(0, 12));
    await expect(page.getByRole("button", { name: "12", exact: true })).toHaveAttribute("aria-pressed", "true");
    await pasteInto(page, 1, numberedRun(phrase.slice(12), 13));
    await expect(page.getByRole("button", { name: "24", exact: true })).toHaveAttribute("aria-pressed", "true");
    await expectPlacedPhrase(page, phrase);
  });

  test("13 and 14 pasted into a 12-word grid holding a valid phrase grow it to 15, keep all twelve, and do not say the phrase is valid", async ({ page }) => {
    const { phrase } = SWAP[12];
    await pasteInto(page, 1, phrase.join(" "));
    await expect(status(page)).toHaveText(`Checksum matches — a valid 12-word phrase.`);
    await expect(status(page)).toHaveAttribute("data-tone", "success");
    await pasteInto(page, 1, numberedRun(["zoo", "zone"], 13));
    await expectWords(page, [...phrase, "zoo", "zone"]);
    await expect(cell(page, 15)).toHaveValue("");
    await expect(page.getByRole("button", { name: "15", exact: true })).toHaveAttribute("aria-pressed", "true");
    await expect(status(page)).toHaveText("14 of 15 words entered.");
    await expect(status(page)).toHaveAttribute("data-tone", "muted");
  });

  test("16 to 18 pasted into a 12-word grid holding 1 to 12 grow it to 18 with 13 to 15 empty", async ({ page }) => {
    await pasteInto(page, 1, TWELVE.join(" "));
    await pasteInto(page, 1, numberedRun(LIST.slice(15, 18), 16));
    await expectWords(page, TWELVE);
    for (const n of [13, 14, 15]) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
    await expectWords(page, LIST.slice(15, 18), 16);
    await expect(page.getByRole("button", { name: "18", exact: true })).toHaveAttribute("aria-pressed", "true");
    await expect(status(page)).toHaveText("15 of 18 words entered.");
  });

  test("11 to 13 pasted into a 12-word grid holding 1 to 12 starts inside it, grows it to 15, and leaves 1 to 10", async ({ page }) => {
    await pasteInto(page, 1, TWELVE.join(" "));
    await pasteInto(page, 1, numberedRun(LIST.slice(12, 15), 11));
    await expectWords(page, TWELVE.slice(0, 10));
    await expectWords(page, LIST.slice(12, 15), 11);
    for (const n of [14, 15]) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
    await expect(page.getByRole("button", { name: "15", exact: true })).toHaveAttribute("aria-pressed", "true");
    await expect(status(page)).toHaveText("13 of 15 words entered.");
    await expect(status(page)).toHaveAttribute("data-tone", "muted");
    await expect(status(page)).not.toContainText("Checksum");
  });

  test("7 to 12 into an empty grid lands in cells 7 to 12", async ({ page }) => {
    await pasteInto(page, 1, numberedRun(LIST.slice(6, 12), 7).split("\n").reverse().join("\n"));
    for (let n = 1; n <= 6; n++) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
    await expectWords(page, LIST.slice(6, 12), 7);
    await expect(status(page)).toHaveText("6 of 12 words entered.");
  });

  test("after a partial fill the status says how many words are in, in the muted tone, never a checksum", async ({ page }) => {
    const { phrase } = SWAP[12];
    await pasteInto(page, 1, numberedRun(phrase.slice(0, 6), 1));
    await expect(status(page)).toHaveText("6 of 12 words entered.");
    await expect(status(page)).toHaveAttribute("data-tone", "muted");
    await pasteInto(page, 1, numberedRun(phrase.slice(7), 8));
    await expect(status(page)).toHaveText("11 of 12 words entered.");
    await expect(status(page)).toHaveAttribute("data-tone", "muted");
  });

  test("two halves of different phrases make a full grid whose checksum is judged, not assumed", async ({ page }) => {
    const { phrase } = SWAP[12];
    const mixed = [...phrase.slice(0, 6), ...LIST.slice(12, 18)];
    expect(checksumHolds(mixed), "premise: this mixture is not a valid phrase").toBe(false);
    await pasteInto(page, 1, numberedRun(phrase.slice(0, 6), 1));
    await pasteInto(page, 1, numberedRun(LIST.slice(12, 18), 7));
    await expectWords(page, mixed);
    await expect(status(page)).toContainText("the checksum does not match");
    await expect(status(page)).not.toContainText("Checksum matches");
    await expect(status(page)).toHaveAttribute("data-tone", "danger");
  });
});

test.describe("a paste of words in no letters the grid reads says so, and takes nothing", () => {
  const fullwidth = (w: string) => [...w].map((c) => String.fromCodePoint(0xff41 + c.charCodeAt(0) - 97)).join("");
  const circled = (w: string) => [...w].map((c) => String.fromCodePoint(0x24d0 + c.charCodeAt(0) - 97)).join("");
  const bold = (w: string) => [...w].map((c) => String.fromCodePoint(0x1d41a + c.charCodeAt(0) - 97)).join("");
  for (const [name, text] of [
    ["mathematical bold, with spaces", TWELVE.map(bold).join(" ")],
    ["fullwidth letters, with spaces", TWELVE.map(fullwidth).join(" ")],
    ["fullwidth letters, one per line", TWELVE.map(fullwidth).join("\n")],
    ["circled letters, with spaces", TWELVE.map(circled).join(" ")],
    ["two bold words", `${bold("abandon")} ${bold("ability")}`],
    ["Cyrillic words", "\u043f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440 \u0434\u043e\u043c"],
    ["Chinese words separated by spaces", "\u52a9\u8bb0\u8bcd \u5907\u4efd \u5361\u7247"],
  ] as const) {
    test(`${name}: refused with a message, and the grid is as it was`, async ({ page }) => {
      await pasteInto(page, 1, text);
      await expectRefused(page, NO_PLAIN_LETTERS);
      await expect(status(page)).toContainText(
        "Nothing was placed. None of the pasted text is made of the letters a to z, so no word could be read. Paste the words again in plain letters."
      );
    });
  }

  test("the message stands beside the grid's verdict and does not hide it, and a refusal over filled cells leaves them", async ({ page }) => {
    await pasteInto(page, 1, "abandon ability able");
    await expect(status(page)).toHaveText("3 of 12 words entered.");
    await pasteInto(page, 1, `${bold("abandon")} ${bold("ability")}`);
    await expectWords(page, ["abandon", "ability", "able"]);
    await expect(status(page)).toContainText("Nothing was placed.");
    await expect(status(page)).toContainText(NO_PLAIN_LETTERS);
    await expect(status(page)).toContainText("3 of 12 words entered.");
    await expect(status(page)).toHaveAttribute("data-tone", "danger");
  });

  test("the message goes when a cell changes", async ({ page }) => {
    await pasteInto(page, 1, `${bold("abandon")} ${bold("ability")}`);
    await expect(status(page)).toContainText("Nothing was placed.");
    await cell(page, 1).fill("abandon");
    await expect(status(page)).not.toContainText("Nothing was placed.");
  });

  test("the same paste twice changes the live region again, so it is announced again", async ({ page }) => {
    const text = `${bold("abandon")} ${bold("ability")}`;
    await pasteInto(page, 1, text);
    await expect(status(page)).toContainText("Nothing was placed.");
    await expect(status(page)).toHaveAttribute("role", "status");
    await page.evaluate(() => {
      const w = window as unknown as { __statusMutations: number };
      w.__statusMutations = 0;
      new MutationObserver((records) => {
        w.__statusMutations += records.length;
      }).observe(document.querySelector('[data-testid="seed-grid-status"]')!, {
        childList: true,
        subtree: true,
        characterData: true,
        attributes: true,
      });
    });
    await pasteInto(page, 1, text);
    await expect
      .poll(() => page.evaluate(() => (window as unknown as { __statusMutations: number }).__statusMutations))
      .toBeGreaterThan(0);
  });

  // What is accepted is not changed: these are the controls.
  test("one styled word with no space is still taken, as it was", async ({ page }) => {
    await pasteInto(page, 1, bold("abandon"));
    await expect(cell(page, 1)).toHaveValue("abandon");
    await expect(status(page)).not.toContainText("Nothing was placed.");
  });

  test("plain words are still placed, with no message", async ({ page }) => {
    await pasteInto(page, 1, "abandon ability able");
    await expectWords(page, ["abandon", "ability", "able"]);
    await expect(status(page)).not.toContainText("Nothing was placed.");
  });

  test("a heading in another script above plain words is still free", async ({ page }) => {
    await pasteInto(page, 1, "\u0424\u0440\u0430\u0437\u0430:\nabandon ability able");
    await expectWords(page, ["abandon", "ability", "able"]);
    await expect(status(page)).not.toContainText("Nothing was placed.");
  });
});

test.describe("a paste of whitespace alone is left to the browser, as it always was", () => {
  // Pinned as it is, not as it should be: the paste is not taken over, so it
  // replaces the selected word with nothing and no message is said. Whether it
  // ought to is the owner's to decide; a change here must be a decision.
  for (const [name, text] of [
    ["a space", " "],
    ["a newline", "\n"],
    ["a no-break space", "\u00a0"],
  ] as const) {
    test(`${name} pasted over the selected word in cell 3 clears that cell and nothing else, with no message`, async ({ page }) => {
      await pasteInto(page, 1, "abandon ability able about above");
      await expectWords(page, ["abandon", "ability", "able", "about", "above"]);
      await cell(page, 3).click();
      await page.keyboard.press("ControlOrMeta+A");
      await page.evaluate((t) => navigator.clipboard.writeText(t), text);
      await page.keyboard.press("ControlOrMeta+V");
      await expect(cell(page, 3)).toHaveValue("");
      await expectWords(page, ["abandon", "ability"]);
      await expectWords(page, ["about", "above"], 4);
      for (let n = 6; n <= 12; n++) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
      await expect(status(page)).not.toContainText("Nothing was placed.");
      await expect(status(page)).not.toContainText(NO_PLAIN_LETTERS);
      await expect(status(page)).toHaveText("4 of 12 words entered.");
      await expect(status(page)).toHaveAttribute("data-tone", "muted");
    });
  }
});

/**
 * One or two numbered words are the likeliest accident: a word copied with its
 * number to fix a different cell, over a phrase whose checksum then still holds
 * one time in sixteen. Such a paste may fill an empty cell and may repeat what
 * a cell holds; it may not replace a different word. Three or more numbered
 * words, and every unnumbered paste, are as they were.
 */
test.describe("a numbered paste of one or two words does not overwrite a different word", () => {
  const PHRASE = SWAP[12].phrase;
  /** The text the grid says, written out here and not read from the page's source. */
  const heldMessage = (cells: number[]) =>
    cells.length === 1
      ? `Nothing was placed. Word ${cells[0]} already has something different in it, and this paste would replace it. Clear that box first, or type the word in the box.`
      : `Nothing was placed. Words ${cells[0]} and ${cells[1]} already have something different in them, and this paste would replace them. Clear those boxes first, or type the words in the boxes.`;
  /** A word that is not `PHRASE[n - 1]`. */
  const otherThan = (word: string) => (word === "absent" ? "absorb" : "absent");

  async function fillWith(page: Page, words: readonly string[]) {
    await pasteInto(page, 1, words.join(" "));
    await expectWords(page, [...words]);
  }

  /** The grid is exactly `words` (a whole grid, empty cells included) and has that many cells. */
  async function expectGrid(page: Page, words: readonly string[]) {
    await expectWords(page, [...words]);
    await expect(
      page.getByRole("button", { name: String(words.length), exact: true }),
      `the ${words.length}-word length`
    ).toHaveAttribute("aria-pressed", "true");
  }

  async function expectHeldRefusal(page: Page, cells: number[]) {
    await expect(status(page)).toContainText(heldMessage(cells));
    await expect(status(page)).toHaveAttribute("data-tone", "danger");
    await expect(status(page)).not.toContainText(CLEAR_GRID);
  }

  async function expectNoMessage(page: Page) {
    await expect(status(page)).not.toContainText("Nothing was placed.");
    await expect(status(page)).not.toContainText("already has something different");
    await expect(status(page)).not.toContainText("already have something different");
  }

  // a
  for (const into of [7, 3, 12] as const) {
    test(`a: "7. absent" over a full grid whose cell 7 holds a different word is refused and nothing changes (pasted in cell ${into})`, async ({ page }) => {
      const word = otherThan(PHRASE[6]!);
      expect(PHRASE[6]).not.toBe(word);
      await fillWith(page, PHRASE);
      await pasteInto(page, into, `7. ${word}`);
      await expectGrid(page, PHRASE);
      await expectHeldRefusal(page, [7]);
    });
  }

  test("a: the same over a part-filled grid, whose other cells are untouched", async ({ page }) => {
    await pasteInto(page, 1, "abandon ability able");
    await cell(page, 7).fill("zoo");
    await pasteInto(page, 2, "7. absent");
    await expectGrid(page, ["abandon", "ability", "able", "", "", "", "zoo", "", "", "", "", ""]);
    await expectHeldRefusal(page, [7]);
  });

  test("a: half a word in the cell is different from a word, and is not replaced either", async ({ page }) => {
    await cell(page, 7).fill("abs");
    await pasteInto(page, 7, "7. absent");
    await expect(cell(page, 7)).toHaveValue("abs");
    await expectGrid(page, ["", "", "", "", "", "", "abs", "", "", "", "", ""]);
    await expectHeldRefusal(page, [7]);
  });

  test("a: the 24-word grid keeps its length and every word", async ({ page }) => {
    await fillWith(page, TWENTY_FOUR);
    await pasteInto(page, 1, "20. zoo");
    await expectGrid(page, TWENTY_FOUR);
    await expectHeldRefusal(page, [20]);
  });

  // a, and "the way to do what the message says"
  test("a: clearing the box first, as the message says, lets the same paste through", async ({ page }) => {
    await fillWith(page, PHRASE);
    const word = otherThan(PHRASE[6]!);
    await pasteInto(page, 7, `7. ${word}`);
    await expectHeldRefusal(page, [7]);
    await cell(page, 7).fill("");
    await expectNoMessage(page);
    await pasteInto(page, 7, `7. ${word}`);
    await expectGrid(page, PHRASE.map((w, k) => (k === 6 ? word : w)));
    await expectNoMessage(page);
  });

  // b
  for (const into of [7, 2] as const) {
    test(`b: "7. absent" into an empty cell 7 is placed there, with the other cells full (pasted in cell ${into})`, async ({ page }) => {
      await fillWith(page, PHRASE);
      await cell(page, 7).fill("");
      await pasteInto(page, into, "7. absent");
      await expectGrid(page, PHRASE.map((w, k) => (k === 6 ? "absent" : w)));
      await expectNoMessage(page);
    });
  }

  test("b: the same into a grid whose other cells are partly filled", async ({ page }) => {
    await pasteInto(page, 1, "abandon ability able");
    await pasteInto(page, 2, "7. absent");
    await expectGrid(page, ["abandon", "ability", "able", "", "", "", "absent", "", "", "", "", ""]);
    await expectNoMessage(page);
  });

  test("b: the same into an empty grid", async ({ page }) => {
    await pasteInto(page, 5, "7. absent");
    await expectGrid(page, ["", "", "", "", "", "", "absent", "", "", "", "", ""]);
    await expectNoMessage(page);
  });

  // c
  test("c: the word cell 7 already holds is not an overwrite: nothing changes and nothing is said", async ({ page }) => {
    await fillWith(page, PHRASE);
    const before = await status(page).innerText();
    await pasteInto(page, 3, `7. ${PHRASE[6]}`);
    await expectGrid(page, PHRASE);
    await expectNoMessage(page);
    expect(await status(page).innerText()).toBe(before);
    await expect(status(page)).toHaveAttribute("data-tone", "success");
  });

  test("c: the same word written with capitals and a comma is the same word", async ({ page }) => {
    await fillWith(page, PHRASE);
    await pasteInto(page, 7, `7. ${PHRASE[6]!.toUpperCase()},`);
    await expectGrid(page, PHRASE);
    await expectNoMessage(page);
  });

  // d
  test("d: 7 empty, 8 holds a different word: the whole paste is refused and 7 stays empty", async ({ page }) => {
    await cell(page, 8).fill("zone");
    await pasteInto(page, 1, "7. absent 8. zoo");
    await expectGrid(page, ["", "", "", "", "", "", "", "zone", "", "", "", ""]);
    await expectHeldRefusal(page, [8]);
  });

  test("d: 7 holds a different word, 8 empty: the whole paste is refused and 8 stays empty", async ({ page }) => {
    await cell(page, 7).fill("zone");
    await pasteInto(page, 1, "7. absent 8. zoo");
    await expectGrid(page, ["", "", "", "", "", "", "zone", "", "", "", "", ""]);
    await expectHeldRefusal(page, [7]);
  });

  test("d: written in reverse order, the same", async ({ page }) => {
    await cell(page, 8).fill("zone");
    await pasteInto(page, 1, "8. zoo 7. absent");
    await expectGrid(page, ["", "", "", "", "", "", "", "zone", "", "", "", ""]);
    await expectHeldRefusal(page, [8]);
  });

  test("d: both cells hold a different word: both are named", async ({ page }) => {
    await fillWith(page, PHRASE);
    await pasteInto(page, 1, `7. ${otherThan(PHRASE[6]!)} 8. ${otherThan(PHRASE[7]!)}`);
    await expectGrid(page, PHRASE);
    await expectHeldRefusal(page, [7, 8]);
  });

  test("d: one cell holds the same word and the other is empty: placed", async ({ page }) => {
    await cell(page, 7).fill("absent");
    await pasteInto(page, 1, "7. absent 8. zoo");
    await expectGrid(page, ["", "", "", "", "", "", "absent", "zoo", "", "", "", ""]);
    await expectNoMessage(page);
  });

  test("d: one cell holds the same word and the other a different one: refused, naming only the other", async ({ page }) => {
    await cell(page, 7).fill("absent");
    await cell(page, 8).fill("zone");
    await pasteInto(page, 1, "7. absent 8. zoo");
    await expectGrid(page, ["", "", "", "", "", "", "absent", "zone", "", "", "", ""]);
    await expectHeldRefusal(page, [8]);
  });

  // e
  test("e: two numbered words into two empty cells are placed, wherever they were pasted", async ({ page }) => {
    await pasteInto(page, 1, "abandon ability able");
    await pasteInto(page, 2, "8. zoo 7. absent");
    await expectGrid(page, ["abandon", "ability", "able", "", "", "", "absent", "zoo", "", "", "", ""]);
    await expectNoMessage(page);
  });

  // f
  test('f: "13. zoo" into a full 12-word grid grows it to 15 and is placed', async ({ page }) => {
    await fillWith(page, PHRASE);
    await pasteInto(page, 1, "13. zoo");
    await expectGrid(page, [...PHRASE, "zoo", "", ""]);
    await expectNoMessage(page);
  });

  test('f: "13. zoo 14. zone" into a full 12-word grid grows it to 15 and is placed', async ({ page }) => {
    await fillWith(page, PHRASE);
    await pasteInto(page, 1, "14. zone 13. zoo");
    await expectGrid(page, [...PHRASE, "zoo", "zone", ""]);
    await expectNoMessage(page);
  });

  test('f: "12. zoo 13. zone" over a different word in 12 is refused, and the grid does not grow', async ({ page }) => {
    await fillWith(page, PHRASE);
    await pasteInto(page, 1, `12. ${otherThan(PHRASE[11]!)} 13. zone`);
    await expectGrid(page, PHRASE);
    await expectHeldRefusal(page, [12]);
  });

  test('f: "12. zoo 13. zone" with cell 12 empty is placed and grows the grid', async ({ page }) => {
    await fillWith(page, PHRASE.slice(0, 11));
    await pasteInto(page, 1, "12. zoo 13. zone");
    await expectGrid(page, [...PHRASE.slice(0, 11), "zoo", "zone", "", ""]);
    await expectNoMessage(page);
  });

  // g: what counts as numbered is what the parser says
  for (const [name, entry] of [
    ["a bracket", (n: number, w: string) => `${n}) ${w}`],
    ["a colon", (n: number, w: string) => `${n}: ${w}`],
    ["square brackets", (n: number, w: string) => `[${n}] ${w}`],
    ["a hash", (n: number, w: string) => `#${n} ${w}`],
    ["a space only", (n: number, w: string) => `${n} ${w}`],
    ["nothing between number and word", (n: number, w: string) => `${n}.${w}`],
    ["the number on its own line", (n: number, w: string) => `${n}.\n${w}`],
    ...NFKC_STYLES,
  ] as [string, (n: number, w: string) => string][]) {
    test(`g: numbering written with ${name} is numbering here too`, async ({ page }) => {
      await fillWith(page, PHRASE);
      await pasteInto(page, 1, entry(7, otherThan(PHRASE[6]!)));
      await expectGrid(page, PHRASE);
      await expectHeldRefusal(page, [7]);
    });
  }

  test("g: two words with no number that the parser reads are unnumbered, and are placed where they were pasted", async ({ page }) => {
    await fillWith(page, PHRASE);
    await pasteInto(page, 3, "absent absorb");
    await expectGrid(page, [...PHRASE.slice(0, 2), "absent", "absorb", ...PHRASE.slice(4)]);
    await expectNoMessage(page);
  });

  test("g: one unnumbered word replaces the selected word, as it always did", async ({ page }) => {
    await fillWith(page, PHRASE);
    await cell(page, 7).click();
    await page.keyboard.press("ControlOrMeta+A");
    await page.evaluate((t) => navigator.clipboard.writeText(t), "absent,");
    await page.keyboard.press("ControlOrMeta+V");
    await expectGrid(page, PHRASE.map((w, k) => (k === 6 ? "absent" : w)));
    await expectNoMessage(page);
  });

  // three or more
  test("three numbered words over three different words replace them, as they did", async ({ page }) => {
    await fillWith(page, PHRASE);
    await pasteInto(page, 1, "9. zoo 7. absent 8. zone");
    await expectGrid(page, PHRASE.map((w, k) => (k === 6 ? "absent" : k === 7 ? "zone" : k === 8 ? "zoo" : w)));
    await expectNoMessage(page);
  });

  test("a whole numbered phrase over a different phrase replaces every cell, as it did", async ({ page }) => {
    await fillWith(page, PHRASE);
    await pasteInto(page, 1, numberedRun(TWELVE, 1));
    await expectGrid(page, TWELVE);
    await expectNoMessage(page);
  });

  // the channel
  test("the same refusal twice changes the live region again, so it is announced again", async ({ page }) => {
    await fillWith(page, PHRASE);
    const text = `7. ${otherThan(PHRASE[6]!)}`;
    await pasteInto(page, 1, text);
    await expectHeldRefusal(page, [7]);
    const first = await status(page).innerText();
    await page.evaluate(() => {
      const w = window as unknown as { __statusMutations: number };
      w.__statusMutations = 0;
      new MutationObserver((records) => {
        w.__statusMutations += records.length;
      }).observe(document.querySelector('[data-testid="seed-grid-status"]')!, {
        childList: true,
        subtree: true,
        characterData: true,
        attributes: true,
      });
    });
    await pasteInto(page, 1, text);
    await expect
      .poll(() => page.evaluate(() => (window as unknown as { __statusMutations: number }).__statusMutations))
      .toBeGreaterThan(0);
    expect(await status(page).innerText()).toBe(first);
  });

  test("the message goes when a cell changes", async ({ page }) => {
    await fillWith(page, PHRASE);
    await pasteInto(page, 1, `7. ${otherThan(PHRASE[6]!)}`);
    await expectHeldRefusal(page, [7]);
    await cell(page, 1).fill("zoo");
    await expectNoMessage(page);
  });
});

/**
 * An unnumbered paste of three words or more does not replace words in the
 * grid while keeping others in boxes it does not reach. Twelve words pasted into the first box of
 * a full 24-word grid used to replace words 1 to 12 and keep 13 to 24: the
 * words typed in 1 to 12 were gone with no undo, and the grid held the ends
 * of two phrases. That paste is refused, whole, and the status says why, as is
 * a phrase pasted into box 2 of a full grid. A paste that covers every word
 * the grid holds, the second half of a phrase into empty boxes, and a two-word
 * fix (test g above) are as they were.
 */
test.describe("an unnumbered paste does not replace part of a grid and keep the rest", () => {
  /** The text the grid says, written out here and not read from the page's source. */
  const fullerMessage = (kept: number, pasted: number) =>
    `Nothing was placed. This paste of ${pasted} words would replace words already in the grid and keep ${
      kept === 1 ? "1 other word" : `${kept} other words`
    } from before, mixing the two. To start again with these words, ${
      [12, 15, 18, 21, 24].includes(pasted)
        ? `set the length above the grid to ${pasted} and paste into box 1, or empty the boxes first`
        : "empty the boxes first"
    }. To change a few words, type them in their boxes.`;
  const length = (page: Page, n: number) => page.getByRole("button", { name: String(n), exact: true });

  async function expectFullerRefusal(page: Page, kept: number, pasted: number) {
    await expect(status(page)).toContainText(fullerMessage(kept, pasted));
    await expect(status(page)).toHaveAttribute("data-tone", "danger");
    await expect(status(page)).not.toContainText(CLEAR_GRID);
  }

  test("twelve words into the first box of a full 24-word grid are refused, and all 24 stay", async ({ page }) => {
    await pasteInto(page, 1, TWENTY_FOUR.join(" "));
    await expectWords(page, TWENTY_FOUR);
    await pasteInto(page, 1, SWAP[12].phrase.join(" "));
    await expectWords(page, TWENTY_FOUR);
    await expect(length(page, 24)).toHaveAttribute("aria-pressed", "true");
    await expectFullerRefusal(page, 12, 12);
  });

  test("the same twelve pasted into box 13 are refused too", async ({ page }) => {
    await pasteInto(page, 1, TWENTY_FOUR.join(" "));
    await pasteInto(page, 13, SWAP[12].phrase.join(" "));
    await expectWords(page, TWENTY_FOUR);
    await expectFullerRefusal(page, 12, 12);
  });

  test("twelve words into box 2 of a full 12-word grid are refused: word 1 would be kept", async ({ page }) => {
    await pasteInto(page, 1, TWELVE.join(" "));
    await pasteInto(page, 2, SWAP[12].phrase.join(" "));
    await expectWords(page, TWELVE);
    await expect(length(page, 12)).toHaveAttribute("aria-pressed", "true");
    await expectFullerRefusal(page, 1, 12);
  });

  test("the way out it names works: set the length to 12, and the same paste replaces the phrase", async ({ page }) => {
    const { phrase } = SWAP[12];
    await pasteInto(page, 1, TWENTY_FOUR.join(" "));
    await pasteInto(page, 1, phrase.join(" "));
    await expectFullerRefusal(page, 12, 12);
    await length(page, 12).click();
    await pasteInto(page, 1, phrase.join(" "));
    await expectPlacedPhrase(page, phrase);
  });

  test("three words over a full 12-word grid are refused", async ({ page }) => {
    await pasteInto(page, 1, TWELVE.join(" "));
    await pasteInto(page, 4, "zoo zone zero");
    await expectWords(page, TWELVE);
    await expectFullerRefusal(page, 9, 3);
  });

  test("twelve words over a full 12-word grid replace it, as before", async ({ page }) => {
    const { phrase } = SWAP[12];
    await pasteInto(page, 1, TWELVE.join(" "));
    await pasteInto(page, 1, phrase.join(" "));
    await expectPlacedPhrase(page, phrase);
  });

  test("the second half of a 24-word phrase into empty boxes 13 to 24 is placed", async ({ page }) => {
    const { phrase } = SWAP[24];
    await length(page, 24).click();
    await pasteInto(page, 1, phrase.slice(0, 12).join(" "));
    await pasteInto(page, 13, phrase.slice(12).join(" "));
    await expectPlacedPhrase(page, phrase);
  });

  test("a refusal goes as soon as a cell changes", async ({ page }) => {
    await pasteInto(page, 1, TWENTY_FOUR.join(" "));
    await pasteInto(page, 1, SWAP[12].phrase.join(" "));
    await expectFullerRefusal(page, 12, 12);
    await cell(page, 24).fill("");
    await expect(status(page)).not.toContainText("Nothing was placed.");
  });
});
