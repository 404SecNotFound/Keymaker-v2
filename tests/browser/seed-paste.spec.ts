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
 * one run, k to k+n-1 with each once, each word goes to the cell its number
 * names, wherever the paste landed, provided every cell outside that run is
 * empty. Numbering that is not that, a digit the scanner does not read as a
 * number, or a cell outside the run that holds a word: nothing is placed, the
 * cells stay as they were, and the status line says why, beside the grid's
 * usual verdict, without naming a word (it is not blurred).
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
  ["keycap marks around the digits", (n, w) => `\u20e3${n}\u20e3 ${w}`],
  ["a keycap sequence after the digits", (n, w) => `${n}\ufe0f\u20e3 ${w}`],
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
];

function mapDigits(n: number, zero: number): string {
  return String(n).replace(/\d/g, (d) => String.fromCharCode(zero + Number(d)));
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

  test("a numbered paste is refused while a cell outside its range holds a word", async ({ page }) => {
    await cell(page, 9).fill("absent");
    await pasteInto(page, 1, "3. able 1. abandon 2. ability");
    for (const n of [1, 2, 3]) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
    await expect(cell(page, 9)).toHaveValue("absent");
    await expect(status(page)).toContainText("Nothing was placed.");
    await expect(status(page)).toContainText("Clear the grid first");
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

  test("a numbered word replaces what its own cell held", async ({ page }) => {
    await cell(page, 5).fill("zoo");
    await pasteInto(page, 2, "5. absent");
    await expect(cell(page, 5)).toHaveValue("absent");
  });

  for (const [name, entry] of NFKC_STYLES) {
    test(`numbering written with ${name} is read as numbering, so the phrase lands in the right cells`, async ({ page }) => {
      const { phrase } = SWAP[12];
      await pasteInto(page, 1, twoColumnsWith(phrase, entry));
      await expectWords(page, phrase);
      await expect(status(page)).toHaveText("Checksum matches — a valid 12-word phrase.");
    });
  }
});

test.describe("numbering the grid does not read is refused, not placed in clipboard order", () => {
  for (const [name, entry] of UNREAD_STYLES) {
    test(`twelve words numbered with ${name}: nothing is placed and the grid does not say the phrase is valid`, async ({ page }) => {
      const { phrase, scrambled } = SWAP[12];
      expect(checksumHolds(scrambled), "premise: row by row is also a valid phrase").toBe(true);
      await pasteInto(page, 1, twoColumnsWith(phrase, entry));
      for (let n = 1; n <= 12; n++) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
      await expect(status(page)).toContainText("Nothing was placed.");
      await expect(status(page)).not.toContainText("Checksum matches");
      await expect(status(page)).toHaveAttribute("data-tone", "danger");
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
    ["keycap marks", ["\u20e3", "\u20e3"]],
  ] as const) {
    test(`a lone digit between ${name} is a stray digit, not a slip inside a word`, async ({ page }) => {
      // Only ASCII letters the cleaner keeps make a digit "inside a word". One
      // digit is enough here: with several, the rule that several in-word
      // digits are a label would refuse the paste whatever this one did.
      await pasteInto(page, 1, `abandon ${between[0]}7${between[1]} ability`);
      for (let n = 1; n <= 12; n++) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
      await expect(status(page)).toContainText("Nothing was placed.");
      await expect(status(page)).toContainText("digits that are not in a numbering style");
    });
  }

  test("two slips inside words in one paste are a label, not two slips", async ({ page }) => {
    await pasteInto(page, 1, "abandon,abi1ity,ab1e");
    for (let n = 1; n <= 12; n++) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
    await expect(status(page)).toContainText("Nothing was placed.");
  });

  test("two slips inside words in a numbered paste are a label too", async ({ page }) => {
    await pasteInto(page, 1, "1. abi1ity 2. ab1e");
    for (let n = 1; n <= 12; n++) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
    await expect(status(page)).toContainText("Nothing was placed.");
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
});

/** Labels with no letter and no digit in them. Distinct from row to row, so they can carry an order. */
const SYMBOL_LABEL_STYLES: [string, (n: number, w: string) => string][] = [
  ["negative squared Latin letters", (n, w) => `${String.fromCodePoint(0x1f170 + n - 1)} ${w}`],
  ["negative squared Latin letters with a variation selector", (n, w) => `${String.fromCodePoint(0x1f170 + n - 1)}\ufe0f ${w}`],
  ["negative circled Latin letters and a full stop", (n, w) => `${String.fromCodePoint(0x1f150 + n - 1)}. ${w}`],
  ["regional indicators and a full stop", (n, w) => `${String.fromCodePoint(0x1f1e6 + n - 1)}. ${w}`],
  ["clock faces", (n, w) => `${String.fromCodePoint(0x1f550 + n - 1)} ${w}`],
  ["zodiac signs", (n, w) => `${String.fromCodePoint(0x2648 + n - 1)} ${w}`],
  ["Braille patterns", (n, w) => `${String.fromCodePoint(0x2801 + n - 1)} ${w}`],
  ["ASCII tally bars", (n, w) => `${"|".repeat(n)} ${w}`],
  ["a symbol glued to the word", (n, w) => `${String.fromCodePoint(0x1f170 + n - 1)}${w}`],
];

test.describe("labels made of symbols are refused too", () => {
  for (const [name, entry] of SYMBOL_LABEL_STYLES) {
    test(`twelve words labelled with ${name}: nothing is placed and the grid does not say the phrase is valid`, async ({ page }) => {
      const { phrase, scrambled } = SWAP[12];
      expect(checksumHolds(scrambled), "premise: row by row is also a valid phrase").toBe(true);
      await pasteInto(page, 1, twoColumnsWith(phrase, entry));
      for (let n = 1; n <= 12; n++) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
      await expect(status(page)).toContainText("Nothing was placed.");
      await expect(status(page)).not.toContainText("Checksum matches");
    });
  }
});

test.describe("numbering made of letters is refused too", () => {
  for (const [name, entry] of LETTER_LABEL_STYLES) {
    test(`twelve words labelled with ${name}: nothing is placed and the grid does not say the phrase is valid`, async ({ page }) => {
      const { phrase, scrambled } = SWAP[12];
      expect(checksumHolds(scrambled), "premise: row by row is also a valid phrase").toBe(true);
      await pasteInto(page, 1, twoColumnsWith(phrase, entry));
      for (let n = 1; n <= 12; n++) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
      await expect(status(page)).toContainText("Nothing was placed.");
      await expect(status(page)).toContainText("letters this grid does not read");
      await expect(status(page)).not.toContainText("Checksum matches");
    });
  }

  test("the message counts the pieces and names none of them", async ({ page }) => {
    // The first, 一、, is a header position and is let through; the other two
    // are after the first word.
    await pasteInto(page, 1, "一、abandon 二、ability 三、able");
    await expect(status(page)).toContainText("The pasted text has 2 pieces written in letters this grid does not read");
    expect(await status(page).innerText()).not.toMatch(/[\u4e00-\u9fff]/);
  });

  test("a letter label standing by itself counts as a piece", async ({ page }) => {
    // One word and one label: two pieces. If a label that cleans to nothing
    // were not counted, this would be "one word" and be left alone.
    await pasteInto(page, 1, "abandon \u4e00");
    await expect(cell(page, 1)).toHaveValue("");
    await expect(status(page)).toContainText("Nothing was placed.");
  });

  test("the same label after the first word is refused, a header before it is not", async ({ page }) => {
    await pasteInto(page, 1, "\u0424\u0440\u0430\u0437\u0430: abandon ability able \u0424\u0440\u0430\u0437\u0430: about above absent");
    await expect(cell(page, 1)).toHaveValue("");
    await expect(status(page)).toContainText("Nothing was placed.");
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
      await expectWords(page, phrase);
      await expect(status(page)).toHaveText("Checksum matches \u2014 a valid 12-word phrase.");
    });
  }

  test("a header before a numbered list does not stop it from being placed by its numbers", async ({ page }) => {
    const { phrase } = SWAP[12];
    await pasteInto(page, 1, `\u52a9\u8bb0\u8bcd\uff1a\n${phrase.map((w, k) => `${k + 1}. ${w}`).reverse().join("\n")}`);
    await expectWords(page, phrase);
  });

  test("row numbers in clipboard order with labels that carry the list order are refused", async ({ page }) => {
    // The numbers read 1..12 down the paste, so reading them would place the
    // words in clipboard order; the labels say where each word really goes.
    const { phrase, scrambled } = SWAP[12];
    expect(checksumHolds(scrambled), "premise: row by row is also a valid phrase").toBe(true);
    const listIndex = (i: number) => (i >> 1) + 6 * (i & 1);
    const entry = (i: number) => `${i + 1}. \u7b2c${CJK_NUMERALS[listIndex(i)]}\u4e2a ${scrambled[i]}`;
    expect(scrambled[3]).toBe(phrase[listIndex(3)]);
    const rows = [0, 1, 2, 3, 4, 5].map((r) => `${entry(2 * r)}\t${entry(2 * r + 1)}`);
    await pasteInto(page, 1, rows.join("\n"));
    for (let n = 1; n <= 12; n++) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
    await expect(status(page)).toContainText("Nothing was placed.");
    await expect(status(page)).not.toContainText("Checksum matches");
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
  ] as const) {
    test(`ordinary punctuation is not refused: ${name}`, async ({ page }) => {
      await pasteInto(page, 1, text);
      await expectWords(page, SIX);
      await expect(status(page)).not.toContainText("Nothing was placed.");
    });
  }

  test("pieces made of one more or fewer of the same mark are different symbols", async ({ page }) => {
    await pasteInto(page, 1, "abandon [ ability [[ able [[[ about");
    await expect(cell(page, 1)).toHaveValue("");
    await expect(status(page)).toContainText("different symbols");
  });

  test("different symbols between the words are refused, they may be numbering", async ({ page }) => {
    await pasteInto(page, 1, "abandon | ability \u2014 able \u2022 about");
    await expect(cell(page, 1)).toHaveValue("");
    await expect(status(page)).toContainText("Nothing was placed.");
    await expect(status(page)).toContainText("different symbols");
  });

  test("accented letters are still read as the letters they are built on", async ({ page }) => {
    await pasteInto(page, 1, "\u00e1bandon \u00e1bility");
    await expectWords(page, ["abandon", "ability"]);
    await expect(status(page)).not.toContainText("Nothing was placed.");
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
    await pasteInto(page, 1, "1- abandon 2- ability");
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
    await expect(status(page)).toHaveText("Checksum matches — a valid 12-word phrase.");
    await pasteInto(page, 1, "1- abandon 2- ability");
    await expect(status(page)).toContainText("Nothing was placed.");
    await expect(status(page)).toContainText("Checksum matches");
    await expectWords(page, phrase);
  });
});

test.describe("a numbered paste does not leave stale words beside the new ones", () => {
  test("1 to 12 pasted into a full 24-word grid is refused, and says to clear the grid first", async ({ page }) => {
    await pasteInto(page, 1, TWENTY_FOUR.join(" "));
    await expectWords(page, TWENTY_FOUR);
    const swapped = SWAP[12].phrase;
    await pasteInto(page, 1, swapped.map((w, k) => `${k + 1}. ${w}`).join("\n"));
    await expectWords(page, TWENTY_FOUR);
    await expect(page.getByRole("button", { name: "24", exact: true })).toHaveAttribute("aria-pressed", "true");
    await expect(status(page)).toContainText("Nothing was placed.");
    await expect(status(page)).toContainText("Clear the grid first");
    await expect(status(page)).toContainText("Word 13");
  });

  test("a second half pasted after the first half is refused until the grid is cleared", async ({ page }) => {
    const { phrase } = SWAP[24];
    await pasteInto(page, 1, phrase.slice(0, 12).map((w, k) => `${k + 1}. ${w}`).join("\n"));
    await expectWords(page, phrase.slice(0, 12));
    await pasteInto(page, 1, phrase.slice(12).map((w, k) => `${k + 13}. ${w}`).join("\n"));
    await expect(status(page)).toContainText("Nothing was placed.");
    await expect(status(page)).toContainText("Clear the grid first");
    await expect(page.getByRole("button", { name: "12", exact: true })).toHaveAttribute("aria-pressed", "true");
    await expect(cell(page, 1)).toHaveValue(phrase[0]!);
  });

  for (const [name, text, other] of [
    ["1. abandon", "1. abandon", 7],
    ["5. absent", "5. absent", 7],
    ["5. absent", "5. absent", 1],
  ] as const) {
    test(`"${name}" is refused when cell ${other} holds a word, wherever it was pasted`, async ({ page }) => {
      await cell(page, other).fill("zoo");
      await pasteInto(page, 3, text);
      await expect(cell(page, other)).toHaveValue("zoo");
      for (const n of [1, 5]) if (n !== other) await expect(cell(page, n), `Word ${n}`).toHaveValue("");
      await expect(status(page)).toContainText("Nothing was placed.");
      await expect(status(page)).toContainText("Clear the grid first");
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
