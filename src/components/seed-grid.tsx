"use client";

/**
 * The seed grid — Seed Phrase mode's editor for the text input.
 *
 * A recovery phrase typed into a textarea is checked afterwards, as a whole,
 * and the verdict is one line: a word is not on the list. Which word, and
 * what it was probably meant to be, the textarea cannot say. This grid gives
 * each word its own cell, so the check runs per word as it is typed and the
 * report can name a position — "Word 7 is not on the list — did you mean
 * absorb?" — always in words, never only in a colour. The border tint is
 * kept, as the second channel.
 *
 * Repeated words are legal in a phrase and are not flagged. The encrypt button
 * waits for every cell holding a word the list knows (an unknown word can be
 * part of no BIP-39 phrase, so sealing one in *Seed Phrase* mode is always a
 * transcription error, and the plain text input is one click away for
 * anything that is not a phrase) and for the checksum of the phrase as it
 * stands. A checksum that does not match is reported in a sentence and holds
 * the button until the person ticks a confirmation for that exact phrase: a
 * phrase from a wallet that never followed the standard is still theirs to
 * seal, but sealing it is a decision rather than a default. The checksum is
 * computed by the parent, which owns the button; the rule is in
 * `src/lib/seed-seal-gate.ts`.
 *
 * Hand-rolled on the pattern the command bar set: each cell is a combobox
 * driving a listbox through aria-activedescendant, the arrow keys move the
 * highlight, and the input keeps focus for the whole interaction. The
 * completion rule is deliberately unadventurous: Enter takes the highlighted
 * word, Space and Tab take it only when it is the sole candidate or the user
 * moved the highlight themselves, and nothing is ever completed from a prefix
 * that could be several words. Four letters identify every word on the list,
 * so the honest case is also the common one.
 *
 * The wordlist arrives lazily — it is 13 KB the landing page does not need —
 * and the grid takes input before it lands, saying so in the status line.
 *
 * Secrecy: the cells are blurred like the textarea is, except the one being
 * typed into, so at most one word is ever readable — the one under the user's
 * own fingers — and the reveal toggle lifts all of them at once. Nothing here
 * is stored, copied or sent. The parent owns the words and wipes them with
 * everything else.
 */

import {
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type ClipboardEvent,
  type KeyboardEvent,
} from "react";
import { Eye, EyeOff, ShieldCheck, TriangleAlert } from "lucide-react";
import { useMaskOnHide } from "@/hooks/use-mask-on-hide";
import { cn } from "@/lib/utils";
import type { SeedChecksum, SeedSealState } from "@/lib/seed-seal-gate";

type Bip39Module = typeof import("@/lib/bip39");

/**
 * The lengths BIP-39 allows. Written here as well as in bip39.ts on purpose:
 * importing a value from that module would pull the wordlist into the initial
 * bundle, and the length pills have to render before the list arrives.
 */
export const SEED_WORD_COUNTS = [12, 15, 18, 21, 24] as const;
export type SeedWordCount = (typeof SEED_WORD_COUNTS)[number];

export function emptySeedWords(count: SeedWordCount = 12): string[] {
  return Array.from({ length: count }, () => "");
}

/** A word array at a valid length, keeping whatever fits. */
export function resizeSeedWords(words: readonly string[], count: SeedWordCount): string[] {
  return Array.from({ length: count }, (_, i) => words[i] ?? "");
}

/** The smallest valid length that holds `n` words; 24 when nothing does. */
export function seedCountFor(n: number): SeedWordCount {
  return SEED_WORD_COUNTS.find((c) => c >= n) ?? 24;
}

/** NFKD, lowercase, letters only. The list is a–z; everything else is noise. */
export function cleanSeedWord(raw: string): string {
  return raw.normalize("NFKD").toLowerCase().replace(/[^a-z]/g, "");
}

/** A piece of pasted text, in clipboard order: a word, or a list number. */
type PasteItem =
  | { kind: "word"; word: string }
  | { kind: "number"; value: number; label: string };

const SEPARATOR = /[\s\u200B,;，、；]+/;
const SEPARATOR_CHAR = /[\s\u200B,;，、；]/;
/** A letter or a mark, of any script: what a word is made of, or wears. */
const LETTER = /[\p{L}\p{M}]/u;
const NON_ASCII = /[^\x00-\x7F]/;
const DIGITS = /^[0-9]+$/;
/**
 * What a character that is not ASCII may become to be read as part of a list
 * number: digits (fullwidth, circled, bold ...), a closer, or both ("⒈" is
 * "1.", "⑴" is "(1)"). Nothing else is ever rewritten.
 */
const NUMBERING_FORM = /^(?:\(?[0-9]+[.):\]]?|[.):\]])$/;
/**
 * Text longer than this has none of its characters rewritten. No seed list is
 * anywhere near as long; the cap bounds the work (one normalisation per
 * non-ASCII character) on a paste that is not a list. Left as it came, the
 * fullwidth and circled digits in such a paste are not numbers but characters
 * between words, and they differ from word to word, so the paste is refused,
 * never mis-read.
 */
const NFKC_MAX = 65_536;

/**
 * The text with the characters that can only be list numbering written in
 * another style put into ASCII: "１．" "②" "３）" become "1." "2" "3)". Only
 * those characters, each on its own: a letter is never rewritten, because the
 * style of a letter (bold, fullwidth, circled) is one more thing that could
 * differ from word to word, and a word must be what is on the clipboard.
 */
function foldNumbering(raw: string): string {
  if (raw.length > NFKC_MAX || !NON_ASCII.test(raw)) return raw;
  let out = "";
  // By code point, so that a digit outside the BMP (mathematical bold 𝟏) is
  // one character here and not two halves.
  for (const ch of raw) {
    if (ch < "\x80") {
      out += ch;
      continue;
    }
    const folded = ch.normalize("NFKC");
    out += folded !== ch && NUMBERING_FORM.test(folded) ? folded : ch;
  }
  return out;
}

/** The last code point of `text.slice(0, end)`, which is two UTF-16 units when it is astral. */
function codePointBefore(text: string, end: number): string {
  const low = text.charCodeAt(end - 1);
  if (low >= 0xdc00 && low <= 0xdfff && end >= 2) {
    const high = text.charCodeAt(end - 2);
    if (high >= 0xd800 && high <= 0xdbff) return text.slice(end - 2, end);
  }
  return text[end - 1]!;
}

/**
 * Pasted text as words and list numbers, in clipboard order, with what stands
 * between the words.
 *
 * Words. A word is a run of ASCII letters, either case, and nothing else is
 * ever part of one. The text is cut into pieces at whitespace of any kind, at
 * a comma or semicolon (ASCII, fullwidth, or the ideographic comma), at a
 * zero-width space (which `\s` does not cover), and at list numbering. A piece
 * with no ASCII letter in it is not a word. A piece with letters is a word,
 * and whatever is stuck to its front or its back is not part of it: that is
 * "between" material, below.
 *
 * Two things are refused outright, and `broken` is the position of the first
 * word that has either. Anything inside a word that is not an ASCII letter:
 * an accent, a mark, an invisible character, a hyphen, a symbol, a digit
 * (see `slips`). And a letter or mark of any other script stuck to either end
 * of a word ("ábandon", "ḃrain"): reading only the a to z of it would give a
 * shorter word, and from "ḃrain" a different word that is on the list, "rain". A
 * mark or letter in a word can differ from word to word, and so can say an
 * order; the accent is not stripped, as it was before, because which accent,
 * where, would be a label.
 *
 * Digits inside a word, between two ASCII letters, are counted as `slips`
 * and left out of the word: "abi1ity" is one flagged word in one cell, and
 * shifts nothing. One slip cannot put two words in order, as it names
 * only the word it is in; two or more in a paste are a label that happens to
 * have letters around it ("No2w"), and the caller refuses them.
 *
 * Numbers. A run of digits is a list number when it is closed by a full stop,
 * bracket, colon or keycap mark ("1." "7)" "3:" "[4]", or a digit and U+20E3), so
 * "1.abandon2.ability" reads as two words with a number before each; or when
 * it stands alone as its own token ("1 abandon", "#1 abandon") and does not
 * follow a letter. Digits that are neither are not numbers; they stay with
 * what they are stuck to and are between material like any other character,
 * so "1- w 2- w" and "w1 w2" are refused because they differ from word to
 * word, and "w1 w1" is not refused. Numbering written in other digits
 * ("１．" "②" "２）") is first put into ASCII by `foldNumbering`, in text up
 * to NFKC_MAX long.
 *
 * Between. What stands between two consecutive words, with whitespace,
 * separators and the numbers themselves taken out, is that pair's gap: the
 * back of the first word's piece, every piece with no letter in it, and the
 * front of the second word's. Whatever orders a list has to differ from word
 * to word, so `varies` is the position of the first word after which the gap
 * is not the gap after the first word. A bullet, a bar, a quote mark, the same
 * on every line, never differs. The material before the first word and after
 * the last is not looked at, so a heading, a footer, an opening bracket and a
 * closing "]." are free; they can label the first word and the last and no
 * other. What the material is does not matter: a digit, a letter of another
 * script, an emoji, a count of marks, a kind of bracket.
 *
 * Not looked at, on purpose: which whitespace or separator, and how many,
 * stand between two words (a table is padded, and a list is made of them), and
 * whether a letter is a capital. And the scan does not cut a run of letters:
 * "abandonability" has no separator to cut at, and a program choosing where to
 * cut it could produce a different phrase that is also valid; it comes back as
 * one word, and the grid shows it as the word it is not.
 *
 * One pass over alternating digit and non-digit runs, so a long run of digits
 * that nothing closes costs what it weighs. Folding the numbering into the
 * split pattern as `\d+[.):\]]` made that case quadratic: the engine
 * re-scanned the run from every start position.
 */
function scanSeedText(raw: string): {
  items: PasteItem[];
  /** Digit runs inside a word, between two ASCII letters. */
  slips: number;
  /** The 1-based position of the first word with anything but a to z in it, or a letter or mark stuck to it, else 0. */
  broken: number;
  /** The 1-based position of the first word after which the gap is not the first gap, else 0. */
  varies: number;
} {
  const text = foldNumbering(raw);
  const items: PasteItem[] = [];
  const letterRun = /[A-Za-z]+/g;
  let slips = 0;
  let broken = 0;
  let varies = 0;
  let words = 0;
  /** What has been seen since the last word's letters: its back, pieces without letters. */
  let gap = "";
  /** The gap after the first word; every later gap is compared with it. */
  let reference: string | null = null;
  let token = "";
  const flush = () => {
    const piece = token;
    token = "";
    if (!piece) return;
    letterRun.lastIndex = 0;
    let letters = "";
    let first = -1;
    let end = 0;
    let inside = false;
    for (let m = letterRun.exec(piece); m; m = letterRun.exec(piece)) {
      if (first < 0) first = m.index;
      else if (DIGITS.test(piece.slice(end, m.index))) slips++;
      else inside = true;
      letters += m[0];
      end = m.index + m[0].length;
    }
    if (first < 0) {
      gap += piece;
      return;
    }
    const front = piece.slice(0, first);
    const back = piece.slice(end);
    if (LETTER.test(front) || LETTER.test(back)) inside = true;
    gap += front;
    // The gap in front of the first word is the heading, and is not compared.
    if (words > 0) {
      if (reference === null) reference = gap;
      else if (gap !== reference && varies === 0) varies = words;
    }
    words++;
    if (inside && broken === 0) broken = words;
    items.push({ kind: "word", word: letters.toLowerCase() });
    // What follows the last word is the footer, and is never compared.
    gap = back;
  };
  /** How many characters after the digits belong to the number: its ".", ")", ":", "]", or a keycap mark. */
  let closer = 0;
  for (const m of text.matchAll(/[0-9]+|[^0-9]+/g)) {
    const run = m[0];
    const at = m.index;
    if (run.charCodeAt(0) >= 48 && run.charCodeAt(0) <= 57) {
      const next = text[at + run.length];
      const keycap = text.startsWith("\uFE0F\u20E3", at + run.length)
        ? 2
        : next === "\u20E3"
          ? 1
          : 0;
      const closed = keycap > 0 || (next !== undefined && ".):]".includes(next));
      const standalone = next === undefined || SEPARATOR_CHAR.test(next);
      const afterLetter = at > 0 && LETTER.test(codePointBefore(text, at));
      if (closed || (standalone && !afterLetter)) {
        flush();
        const digits = run.replace(/^0+/, "");
        // Four digits or more cannot name a cell; say so without parsing 200k of them.
        const value = digits.length > 3 ? Infinity : digits === "" ? 0 : Number(digits);
        items.push({
          kind: "number",
          value,
          label: digits.length > 4 ? "a number with too many digits" : `number ${digits || "0"}`,
        });
        closer = keycap > 0 ? keycap : closed ? 1 : 0;
      } else {
        closer = 0;
        token += run;
      }
      continue;
    }
    const rest = run.slice(closer);
    closer = 0;
    rest.split(SEPARATOR).forEach((piece, k) => {
      if (k > 0) flush();
      token += piece;
    });
  }
  flush();
  return { items, slips, broken, varies };
}

/**
 * True when the text's order and its labels cannot disagree: nothing between
 * the words varies, no word is broken, and every number stands before the word
 * that sits at that position in the text ("1. a b c 4. d"). Then the words in
 * the order they stand are the words in the order the labels state, and reading
 * them off in that order cannot put them in the wrong cells. A number that
 * names any other position, or has no word after it, is a label that may say a
 * different order, and this is false.
 *
 * Used by `seedWordsFromText` only, for a text the paste reader refused for
 * having some of its words numbered and not others.
 */
function labelsAgreeWithOrder(text: string): boolean {
  const { items, slips, broken, varies } = scanSeedText(text);
  if (slips > 0 || broken > 0 || varies > 0) return false;
  let words = 0;
  let waiting = false;
  for (const it of items) {
    if (it.kind === "number") {
      if (waiting || it.value !== words + 1) return false;
      waiting = true;
    } else {
      waiting = false;
      words++;
    }
  }
  return !waiting;
}

/** The words of the text in the order they stand, as `scanSeedText` reads them. */
function scannedWords(text: string): string[] {
  return scanSeedText(text).items.flatMap((it) => (it.kind === "word" ? [it.word] : []));
}

/**
 * What a paste says to do.
 *
 * `plain`: no numbering, so the words go in clipboard order from the cell
 * pasted into. `numbered`: every word carried a number and the numbers were
 * one run, k to k+n-1, each once, so `words` is already in cell order,
 * whatever order they arrived in, and `start` is the cell k that the first of
 * them belongs in (a whole phrase starts at 1; the second half of a 24-word
 * phrase at 13; a lone "5. word" at 5). `refused`: the order of the words could
 * not be told, so nothing is placed; `message` says why in words, and names
 * positions only, never a word, since the status line is not blurred.
 *
 * The guarantee is that a paste is placed in the order it states, or not at
 * all. A two-column list copied row by row reads 1. a 7. g 2. b 8. h …; read
 * without its numbers, the words go in the wrong cells, and a phrase scrambled
 * that way passes the checksum often enough (one time in 16 at twelve words)
 * for "Checksum matches" to be said of a phrase that is not the one on the
 * page. So, for a paste of two words or more:
 *
 * - a word with anything inside it that is not an a to z letter is refused
 *   (see `scanSeedText`);
 * - what stands between consecutive words, the numbers aside, must be the same
 *   everywhere. Order can only be carried by something that differs from word
 *   to word, so nothing that differs may be there, whatever it is. This holds
 *   whether numbers were read or not: a second label beside the numbers may
 *   say a different order from them;
 * - a digit that is not read as a number is not special: it differs from word
 *   to word or it does not, like any other mark;
 * - what is left must be numbered completely or not at all. A gap, a
 *   duplicate, a word with no number among numbered ones, a number with no
 *   word: each means the list was not copied whole, and placing what was left
 *   would be a guess.
 *
 * Which cells the words go to is for the grid to say (see `decidePaste`); this
 * knows only the text.
 *
 * What this does not see: a paste of two words has one gap and nothing to
 * compare it with, and the first word and the last may each carry a label that
 * no other word is compared with (that is where a heading and a footer go), so
 * no order is guaranteed for a paste of fewer than three words, and a
 * label on the first or the last word says nothing about the rest. The
 * written form of a number (its closer, the script its digits are in), the
 * capitals in a word, and the kind and number of whitespace or separators
 * between words are not compared. None of them can name a position among
 * twelve: a form has a handful of values, and the others are what a list is
 * made of.
 */
export type SeedPaste =
  | { kind: "plain"; words: string[] }
  | { kind: "numbered"; words: string[]; start: number }
  | { kind: "refused"; message: string; overflow?: boolean };

/** What to do next, said after every refusal that is about the text itself. */
const PASTE_AGAIN =
  "Paste only the numbered words again (no headings, page numbers or dates), or paste them without numbers.";
const PASTE_WORDS_ONLY =
  "Paste the words again with nothing but the words themselves (no headings, page numbers or dates), or with plain 1, 2, 3 numbering.";

/** A position for a message: short, and never more than digits. */
const placeOf = (n: number) => (n <= 999 ? `word ${n}` : "a word far along");

export function parseSeedPaste(text: string): SeedPaste {
  const { items, slips, broken, varies } = scanSeedText(text);
  const hasNumber = items.some((it) => it.kind === "number");
  const refuse = (reason: string, advice = PASTE_AGAIN): SeedPaste => ({
    kind: "refused",
    message: `Nothing was placed. ${reason} ${advice}`,
  });
  let pieces = 0;
  for (const it of items) if (it.kind === "word") pieces++;
  if (pieces > 24) {
    const unit = hasNumber ? "numbered words" : "words";
    return { kind: "refused", overflow: true,
      message: "Nothing was placed. The pasted text has " + pieces + " " + unit +
        ", and a seed phrase has at most 24. Check the length and enter the complete phrase again." };
  }
  if (slips >= 2 && (pieces >= 2 || hasNumber)) {
    return refuse(
      "The pasted text has digits inside its words, so the order of its words cannot be trusted."
    );
  }
  if (pieces >= 2 && broken > 0) {
    return refuse(
      `One of the pasted words (${placeOf(broken)}) has a mark, an invisible character or a letter that is not a to z inside it or stuck to it, so the order of its words cannot be trusted.`,
      PASTE_WORDS_ONLY
    );
  }
  // Numbers read or not: a second label can say what the numbers do not.
  if (pieces >= 2 && varies > 0) {
    return refuse(
      `What stands between the pasted words changes after ${placeOf(varies)}, which may be numbering or a label this grid cannot read, so the order of its words cannot be trusted.`,
      PASTE_WORDS_ONLY
    );
  }
  if (!hasNumber) {
    return { kind: "plain", words: items.flatMap((it) => (it.kind === "word" ? [it.word] : [])) };
  }
  const entries: { num: Extract<PasteItem, { kind: "number" }> | null; word: string }[] = [];
  let pending: Extract<PasteItem, { kind: "number" }> | null = null;
  const noWord = (n: { label: string }) =>
    refuse(`${n.label.charAt(0).toUpperCase()}${n.label.slice(1)} has no word after it.`);
  for (const it of items) {
    if (it.kind === "number") {
      if (pending) return noWord(pending);
      pending = it;
    } else {
      entries.push({ num: pending, word: it.word });
      pending = null;
    }
  }
  if (pending) return noWord(pending);
  if (entries.some((e) => e.num === null)) {
    return refuse("Some of the pasted words have a number and some do not.");
  }
  const n = entries.length;
  const seen = new Set<number>();
  for (const { num } of entries) {
    if (seen.has(num!.value)) return refuse(`The pasted text uses ${num!.label} more than once.`);
    seen.add(num!.value);
  }
  let lo = Infinity;
  let hi = -Infinity;
  for (const { num } of entries) {
    if (num!.value < 1) return refuse(`It includes ${num!.label}, and a seed phrase starts at word 1.`);
    if (num!.value > 24) {
      return { kind: "refused", overflow: true,
        message: `Nothing was placed. It includes ${num!.label}, and a seed phrase has at most 24 words. ${PASTE_AGAIN}` };
    }
    lo = Math.min(lo, num!.value);
    hi = Math.max(hi, num!.value);
  }
  if (hi - lo !== n - 1) {
    return refuse(
      `It has ${n} ${n === 1 ? "word" : "words"}, so its numbers should run in a row, but they run from ${lo} to ${hi}, with gaps.`
    );
  }
  const ordered: string[] = new Array<string>(n);
  for (const { num, word } of entries) ordered[num!.value - lo] = word;
  return { kind: "numbered", words: ordered, start: lo };
}

/**
 * What entering Seed Phrase mode from text makes of the text: the words for
 * the cells, or a refusal that places nothing.
 */
export type SeedText =
  | { kind: "words"; words: string[] }
  | { kind: "refused"; message: string; overflow?: boolean };

/**
 * Free text as grid words, sized to a valid length. This asks `parseSeedPaste`,
 * the one reader of text for this grid, so a list is placed in the order its
 * numbers state, or refused with nothing placed, exactly as the same text
 * pasted into a cell would be.
 *
 * A numbered list starts in its named cell. A plain list starts in cell one.
 * A text that cannot fit is left untouched in Text mode. For short notes that
 * have fewer than twelve words, keep the original for a return to Text.
 * Reject ambiguous numbering for phrase-sized lists.
 *
 * Nor is it refused when its labels can only agree with the order it stands in
 * (`labelsAgreeWithOrder`): "1. abandon abandon ... about", a phrase typed with
 * a stray "1." on its first word. The paste reader refuses that for its mixed
 * numbering, which is right for a paste, but a number that names the position
 * its word is already in states no order to get wrong. Its words are the ones
 * the reader's scan found, in the order it checked, not the text split on
 * whitespace: a heading in fullwidth letters is not a word of the phrase, and
 * words joined by a comma are two.
 */
export function seedWordsFromText(text: string): SeedText {
  const paste = parseSeedPaste(text);
  if (paste.kind === "numbered") {
    const offset = paste.start - 1;
    const placed = [...Array.from({ length: offset }, () => ""), ...paste.words];
    return { kind: "words", words: resizeSeedWords(placed, seedCountFor(Math.max(placed.length, 12))) };
  }
  if (paste.kind === "refused" && paste.overflow) return paste;
  const cleaned = text.split(/\s+/).map(cleanSeedWord).filter(Boolean);
  let parts: string[];
  if (paste.kind === "plain" && paste.words.length >= 2) {
    parts = paste.words;
  } else if (paste.kind === "refused" && cleaned.length >= 12 && cleaned.length <= 24) {
    if (!labelsAgreeWithOrder(text)) return { kind: "refused", message: paste.message };
    // The words `labelsAgreeWithOrder` checked, in the order it checked them,
    // and not the whitespace split of the text: a heading in fullwidth letters,
    // or words joined by commas, are cut differently by the two, and the cells
    // must get the words whose order was vouched for.
    parts = scannedWords(text);
  } else {
    parts = cleaned;
  }
  if (parts.length > 24) {
    return { kind: "refused", message: "Only 24 words fit. Check the length before switching." };
  }
  return { kind: "words", words: resizeSeedWords(parts, seedCountFor(Math.max(parts.length, 12))) };
}

/**
 * The grid after `parts` are written into it from cell `at` (0-based), and the
 * cell to focus next. The grid grows to the next valid length when they do not
 * fit, and never shrinks: whatever it held stays where it was, and only the
 * cells the words are written to change. Both callers check capacity first.
 */
export function placeWords(
  words: readonly string[],
  at: number,
  parts: readonly string[]
): { next: string[]; focus: number } {
  const needed = at + parts.length;
  if (needed > 24) throw new RangeError("Phrase exceeds grid capacity");
  const nextCount = needed > words.length ? seedCountFor(needed) : (words.length as SeedWordCount);
  const next = resizeSeedWords(words, nextCount);
  parts.forEach((p, k) => {
    next[at + k] = p;
  });
  return { next, focus: Math.min(needed, nextCount - 1) };
}

/** Said when a paste has whitespace in it and not one word in the letters a to z. */
export const NO_PLAIN_LETTERS =
  "None of the pasted text is made of the letters a to z, so no word could be read. Paste the words again in plain letters.";

/**
 * A numbered paste of this many words or fewer is the likeliest accident: one
 * word copied with its number to fix a different cell, and the checksum of the
 * phrase it leaves still matches one time in sixteen at twelve words. Such a
 * paste may fill an empty cell, and may write the word a cell already holds,
 * but not replace a different one. A longer run is a list and goes where its
 * numbers say, over whatever is there.
 */
const SHORT_RUN = 2;

/**
 * The cells (1-based) that a run of `parts`, written from cell `at` (0-based),
 * would overwrite with a different word: not empty, and not the same word.
 * Cells past the end of the grid are new, and empty.
 */
function heldCells(words: readonly string[], at: number, parts: readonly string[]): number[] {
  return parts.flatMap((p, k) => {
    const held = cleanSeedWord(words[at + k] ?? "");
    return held !== "" && held !== p ? [at + k + 1] : [];
  });
}

/** Said when a short numbered paste would replace a different word; `held` is 1 or 2 cells. */
function heldMessage(held: readonly number[]): string {
  return held.length === 1
    ? `Nothing was placed. Word ${held[0]} already has something different in it, and this paste would replace it. Clear that box first, or type the word in the box.`
    : `Nothing was placed. Words ${held[0]} and ${held[1]} already have something different in them, and this paste would replace them. Clear those boxes first, or type the words in the boxes.`;
}

/**
 * An unnumbered paste of this many words or more is refused when it would
 * replace a different word and keep a word outside the boxes it is written to
 * (see `decidePaste`). A pasted phrase of 12 words over a grid holding 24
 * would otherwise replace words 1 to 12 and leave 13 to 24 standing, and 12
 * words pasted into box 2 of a full 12-word grid would keep word 1: either
 * way the words replaced are gone with no undo, and what remains is two
 * phrases in one grid. Two words are left to replace what they land on, as a
 * fix of two cells.
 */
const FULLER_GRID_RUN = SHORT_RUN + 1;

/**
 * How many words `parts`, written from cell `at`, would leave in cells they
 * do not reach: before `at`, after the run, and under any of its words that
 * would not fit in 24 and are dropped.
 */
function keptOutside(words: readonly string[], at: number, parts: readonly string[]): number {
  const end = Math.min(at + parts.length, 24);
  return words.filter((w, k) => (k < at || k >= end) && cleanSeedWord(w) !== "").length;
}

/**
 * Said when an unnumbered paste would replace some of the words in the grid
 * and keep `kept` others. Counts only, never a word.
 */
export function fullerGridMessage(kept: number, pasted: number): string {
  const restart = (SEED_WORD_COUNTS as readonly number[]).includes(pasted)
    ? `set the length above the grid to ${pasted} and paste into box 1, or empty the boxes first`
    : "empty the boxes first";
  const others = kept === 1 ? "1 other word" : `${kept} other words`;
  return `Nothing was placed. This paste of ${pasted} words would replace words already in the grid and keep ${others} from before, mixing the two. To start again with these words, ${restart}. To change a few words, type them in their boxes.`;
}

/**
 * What a paste into cell `i` does to a grid holding `words`. `refuse`: nothing
 * is placed and `message` says why. `browser`: one word and nothing to split,
 * which is the browser's to paste into the cell, and the cell's change handler
 * cleans. `place`: the grid is now `words`, and `focus` is the cell to focus.
 *
 * A numbered paste is written to the cells its numbers name and to no others.
 * Whatever the other cells hold is left as it is, so the two halves of a
 * phrase can be pasted one after the other. A run that reaches past the end of
 * the grid grows it, as an unnumbered paste does, and the words it held stay.
 * A numbered paste of one or two words is refused, whole, if it would replace
 * a different word (see `SHORT_RUN`). An unnumbered paste of three words or
 * more is refused, whole, if it would replace a different word and keep a
 * word in a cell it does not reach (see `FULLER_GRID_RUN`).
 */
export type PasteAction =
  | { kind: "refuse"; message: string; overflow?: boolean }
  | { kind: "browser" }
  | { kind: "place"; words: string[]; focus: number };

export function decidePaste(words: readonly string[], i: number, text: string): PasteAction {
  const paste = parseSeedPaste(text);
  if (paste.kind === "refused") return { ...paste, kind: "refuse" };
  if (paste.kind === "numbered") {
    if (paste.words.length <= SHORT_RUN) {
      const held = heldCells(words, paste.start - 1, paste.words);
      if (held.length > 0) return { kind: "refuse", message: heldMessage(held) };
    }
    const { next, focus } = placeWords(words, paste.start - 1, paste.words);
    return { kind: "place", words: next, focus };
  }
  const parts = paste.words;
  // One word and no whitespace is the browser's to paste: it lands in this
  // cell and the change handler cleans it, which is what a lone "absent,"
  // wants. Anything with more than one word, or with whitespace to act on,
  // is placed here. Gating on whitespace alone left commas and numbering to
  // the browser, which glued every word into the one cell.
  if (parts.length < 2 && !/\s/.test(text.trim())) return { kind: "browser" };
  // Whitespace and no word: nothing in it is in the letters a to z, as with
  // words written in bold or fullwidth letters. This used to be swallowed
  // without a word.
  if (parts.length === 0) return { kind: "refuse", message: `Nothing was placed. ${NO_PLAIN_LETTERS}` };
  if (i + parts.length > 24) {
    return { kind: "refuse", overflow: true,
      message: `Nothing was placed. Only ${24 - i} of ${parts.length} words fit from box ${i + 1}. Check the starting box and paste again.` };
  }
  if (parts.length >= FULLER_GRID_RUN) {
    const kept = keptOutside(words, i, parts);
    if (kept > 0 && heldCells(words, i, parts).length > 0) {
      return { kind: "refuse", message: fullerGridMessage(kept, parts.length) };
    }
  }
  const { next, focus } = placeWords(words, i, parts);
  return { kind: "place", words: next, focus };
}

/**
 * The inputTypes of an `input` event that put text of someone else's choosing
 * into a cell, a whole one: a drop, a paste the browser carried out itself, a
 * spell-checker or keyboard replacing a word.
 */
const INSERTING = new Set([
  "insertFromDrop",
  "insertFromPaste",
  "insertFromPasteAsQuotation",
  "insertFromYank",
  "insertReplacementText",
]);

const codePoints = (s: string) => Array.from(s).length;

/**
 * The text an `input` event on a cell inserted, when it was inserted and not
 * typed; null when it was typed, deleted or composed.
 *
 * A key press is one character, so a keystroke, Backspace, a Space after a
 * word, and an IME composition (which is the input method's, a piece at a
 * time) are all typed, and a cell has always cleaned what is typed: digits
 * typed in it are dropped, one at a time. Anything bigger arrives whole and is
 * a paste in everything but name, and is read as one (`handleInput`). What
 * tells them apart, in the order it is trusted:
 *
 * - `inputType`. A drop, a browser-side paste, a yank or a replacement is
 *   inserted, with `data` as the text; a deletion, undo or composition is
 *   typed; `insertText` is typed when its `data` is one character, and
 *   inserted when it is more (a clipboard chip on a phone, a keyboard's
 *   suggestion, a scripted insertion).
 * - With no `inputType` (or an `insertText` that carries no `data`), as an
 *   autofill or a script sets a value and fires a bare `input` event: the size
 *   of the change against the value the cell held.
 *   One character in or out of it is typing; more is inserted, and the text is
 *   the whole new value.
 */
export function insertedText(before: string, raw: string, event: unknown): string | null {
  const e = (event ?? {}) as { inputType?: unknown; data?: unknown; isComposing?: unknown };
  const type = typeof e.inputType === "string" ? e.inputType : "";
  const data = typeof e.data === "string" && e.data !== "" ? e.data : null;
  if (e.isComposing === true || type === "insertCompositionText") return null;
  if (type.startsWith("delete") || type.startsWith("history")) return null;
  if (INSERTING.has(type)) return data ?? raw;
  if (type === "insertText" && data !== null) return codePoints(data) > 1 ? data : null;
  if (type !== "" && type !== "insertText") return null;
  let head = 0;
  while (head < before.length && head < raw.length && before[head] === raw[head]) head++;
  let tail = 0;
  while (
    tail < before.length - head &&
    tail < raw.length - head &&
    before[before.length - 1 - tail] === raw[raw.length - 1 - tail]
  ) {
    tail++;
  }
  return codePoints(raw.slice(head, raw.length - tail)) > 1 ? raw : null;
}

type Tone = "muted" | "danger" | "success";

/** "a", "a or b", "a, b or c". */
const listOf = (items: readonly string[]) =>
  items.length <= 1
    ? (items[0] ?? "")
    : `${items.slice(0, -1).join(", ")} or ${items[items.length - 1]}`;

export interface SeedGridProps {
  warningId: string;
  /** One entry per cell. The length is the phrase length, always one of SEED_WORD_COUNTS. */
  words: string[];
  onChange: (words: string[]) => void;
  /** Whether every cell is readable. Off, only the focused one is. */
  revealed: boolean;
  onRevealedChange: (revealed: boolean) => void;
  /** The lazily loaded wordlist; null until it lands, during which the cells take input and the status says so. */
  bip39: Bip39Module | null;
  /** The checksum verdict, with the phrase it was computed for. Computed by the parent, which owns the button it gates. */
  checksum: SeedChecksum;
  compactSeed: boolean;
  /** The parent's reading of the gate; "unconfirmed" and "confirmed" show the confirmation. */
  seal: SeedSealState;
  /** Ticked or unticked: confirm, for the phrase as it stands, that a mismatched checksum is right as written. */
  onConfirmChange: (confirmed: boolean) => void;
  overflow: string | null;
  onOverflow: (message: string) => void;
}

export function SeedGrid({
  warningId,
  words,
  onChange,
  revealed,
  onRevealedChange,
  bip39,
  checksum,
  compactSeed,
  seal,
  onConfirmChange,
  overflow,
  onOverflow,
}: SeedGridProps) {
  const uid = useId();
  const labelId = `${uid}-label`;
  const statusId = `${uid}-status`;
  const count = words.length as SeedWordCount;

  const inputs = useRef<(HTMLInputElement | null)[]>([]);
  /** The suggestion strip, scrolled sideways to keep the highlighted word in view. */
  const strip = useRef<HTMLUListElement | null>(null);
  /** A cell to focus once the next render has created it — after a paste grows the grid. */
  const pendingFocus = useRef<number | null>(null);
  useEffect(() => {
    if (pendingFocus.current === null) return;
    inputs.current[pendingFocus.current]?.focus();
    pendingFocus.current = null;
  });

  const [focused, setFocused] = useState<number | null>(null);
  // A browser can restore focus to the same cell when the tab returns.
  // Keep keyboard focus but wait for another edit before showing its word,
  // suggestions or a spelling hint derived from the draft.
  const [paused, setPaused] = useState(false);
  useMaskOnHide(() => setPaused(true));
  const [active, setActive] = useState(0);
  /** True once the arrow keys have moved the highlight — an explicit choice, honoured by Space and Tab. */
  const [navigated, setNavigated] = useState(false);
  /** Escape closes the list until the word changes. */
  const [dismissed, setDismissed] = useState(false);
  /**
   * Why the last paste was not placed. It stands in the status line, beside the
   * grid's usual verdict, until the cells change or another paste arrives, and
   * is dropped at render, like the reset above, so a cell edited and put back
   * does not bring it round again. `seq` counts refusals: the status line keys
   * on it, so the same refusal twice in a row is a new node and not an
   * unchanged one that a screen reader has no reason to say again.
   */
  const [refusal, setRefusal] = useState<{ text: string; cells: string; seq: number } | null>(null);
  const refusals = useRef(0);
  const cellsKey = words.join("\u0000");
  if (refusal && refusal.cells !== cellsKey) setRefusal(null);

  const focusedWord = focused === null ? "" : (words[focused] ?? "");
  // Reset while rendering, not in an effect. As an effect these three writes
  // ran after every keystroke, and React could not tell they changed nothing,
  // so each keystroke left a low-priority re-render queued behind its own.
  // React counts commits that leave work queued and throws at 50; typed fast
  // enough the count climbed, and the throw landed inside the change handler,
  // which dropped the letter the browser had already put in the box. Written
  // here, React re-renders this component before committing and nothing is
  // left queued.
  const resetKey = `${focused ?? ""}:${focusedWord}`;
  const [seenResetKey, setSeenResetKey] = useState(resetKey);
  if (seenResetKey !== resetKey) {
    setSeenResetKey(resetKey);
    setActive(0);
    setNavigated(false);
    setDismissed(false);
  }

  const completions = useMemo(() => {
    if (focused === null || !bip39 || focusedWord.length < 2) return [];
    return bip39.bip39Completions(focusedWord, 8);
  }, [focused, focusedWord, bip39]);
  // A word the list already holds is finished, so it is offered nothing, even
  // when it is also the start of others ("cat" and catalog, catch, category).
  // Every word of a valid phrase is complete, so the list stays out of the way
  // of the phrase being typed and appears only while a word is half-written.
  const focusedIsWord = !!bip39 && bip39.isBip39Word(focusedWord);
  const listOpen = !paused && focused !== null && !dismissed && !focusedIsWord && completions.length > 0;
  const activeIndex = Math.min(active, Math.max(completions.length - 1, 0));
  const listId = `${uid}-list`;
  const optionId = (k: number) => `${uid}-option-${k}`;
  // Sideways only: scrollIntoView would also move the page.
  useEffect(() => {
    const list = strip.current;
    const option = list?.children[activeIndex] as HTMLElement | undefined;
    if (!list || !option) return;
    if (option.offsetLeft < list.scrollLeft) list.scrollLeft = option.offsetLeft;
    else if (option.offsetLeft + option.offsetWidth > list.scrollLeft + list.clientWidth)
      list.scrollLeft = option.offsetLeft + option.offsetWidth - list.clientWidth;
  }, [activeIndex, listOpen, completions]);

  /**
   * What each cell is, from the grid's point of view. A word that is not on
   * the list is "partial" while it is being typed and "flagged" once it is
   * left — the difference between a word half-written and a word wrong.
   */
  const cells = useMemo(
    () =>
      words.map((w, i): "empty" | "unchecked" | "ok" | "partial" | "flagged" => {
        if (!w) return "empty";
        if (!bip39) return "unchecked";
        if (bip39.isBip39Word(w)) return "ok";
        return i === focused ? "partial" : "flagged";
      }),
    [words, bip39, focused]
  );
  const flagged = cells.flatMap((s, i) => (s === "flagged" ? [i] : []));
  const entered = cells.filter((s) => s === "ok").length;
  const phrase = bip39 && entered === count ? words.join(" ") : null;

  // The checksum is the parent's (it gates the button), stored with the
  // phrase it was computed for, so a stale answer is never shown for a phrase
  // that has since changed.

  const verdict: { text: string; tone: Tone } = (() => {
    if (!bip39) return { text: "Loading the word list…", tone: "muted" };
    if (flagged.length > 0) {
      const i = flagged[0]!;
      const w = words[i]!;
      const more = flagged.length - 1;
      const tail = more > 0 ? ` ${more} more ${more === 1 ? "word is" : "words are"} flagged.` : "";
      if (paused && !revealed) return { text: `Check word ${i + 1}.${tail}`, tone: "danger" };
      const heads = bip39.bip39Completions(w, 4);
      if (heads.length > 0) {
        const shown =
          heads.length > 3
            ? `${heads.slice(0, 3).join(", ")} or another word starting “${w}”`
            : listOf(heads);
        return { text: `Word ${i + 1} isn't complete — did you mean ${shown}?${tail}`, tone: "danger" };
      }
      const suggestion = bip39.suggestBip39Word(w);
      return {
        text: suggestion
          ? `Word ${i + 1} is not on the list — did you mean ${suggestion}?${tail}`
          : `Word ${i + 1} is not on the list.${tail}`,
        tone: "danger",
      };
    }
    if (!words.some(Boolean)) {
      return { text: "Type the words in order, or paste the whole phrase into any box.", tone: "muted" };
    }
    if (entered < count) return { text: `${entered} of ${count} words entered.`, tone: "muted" };
    if (!checksum || checksum.phrase !== phrase) return { text: "Checking the checksum…", tone: "muted" };
    if (checksum.valid && compactSeed) {
      return { text: `Checksum generated from Compact SeedQR. Compare all ${count} words with your original.`, tone: "muted" };
    }
    return checksum.valid
      ? { text: `Checksum matches — a valid ${count}-word phrase.`, tone: "success" }
      : {
          text: `All ${count} words are on the list, but the checksum does not match — one of them is probably wrong.`,
          tone: "danger",
        };
  })();

  // Overflow blocks sealing until the grid is edited. For other refusals
  // keep the checksum verdict visible beside the reason for refusal.
  const status: { text: string; tone: Tone } = overflow
    ? { text: overflow, tone: "danger" }
    : refusal
    ? { text: `${refusal.text} ${verdict.text}`, tone: "danger" }
    : verdict;

  const setWord = (i: number, value: string) => {
    const next = words.slice();
    next[i] = value;
    onChange(next);
  };

  const focusCell = (i: number) => inputs.current[i]?.focus();
  const advance = (i: number) => {
    if (i < count - 1) focusCell(i + 1);
  };
  const accept = (i: number, word: string) => {
    setWord(i, word);
    advance(i);
  };

  /**
   * Say why text was not placed. The grid is left exactly as it was; the
   * status line carries the message beside the grid's usual verdict.
   */
  const refuse = (message: string) => {
    refusals.current += 1;
    setRefusal({ text: message, cells: cellsKey, seq: refusals.current });
  };

  /**
   * What a cell is given when it is changed. Text that was inserted, not typed
   * (`insertedText`: a drop, an autofill, a clipboard chip on a phone), is
   * read by `parseSeedPaste` and decided by `decidePaste`, exactly as a paste
   * of the same text is. No paste event comes with those, and the value used
   * to be split on whitespace with its digits stripped, which put a numbered
   * list in clipboard order, and a "7.absent" with no whitespace in it never
   * reached the reader at all. So here too a list is placed by its numbers or
   * refused, a numbered one or two words that would replace a different word
   * are refused as a paste of them is, and text with no a to z letters is
   * refused with the same reason. A refusal leaves the cell and the grid as
   * they were: the value is not written back, and the controlled input shows
   * the old one again.
   *
   * What is typed is the cell's own: a character at a time, the digits among
   * them cleaned away, and a word followed by a space completed. One word,
   * however it is spaced and however it arrived, is the keyboard's too: a
   * completion, a mobile keyboard's trailing space, a word replaced by the
   * spell-checker. A typed value with whitespace and letters in it (an input
   * method composing "ab cd") is still read as it was.
   */
  const handleInput = (i: number, raw: string, event?: unknown) => {
    const inserted = insertedText(words[i] ?? "", raw, event);
    let one: string | null = null;
    if (inserted !== null || (/\s/.test(raw) && /[A-Za-z]/.test(raw))) {
      setRefusal(null);
      const text = inserted ?? raw;
      const paste = parseSeedPaste(text);
      if (paste.kind === "plain" && paste.words.length === 1) {
        // The word the reader found, which is the one a paste of it places.
        if (text === raw) one = paste.words[0]!;
      } else {
        const action = decidePaste(words, i, text);
        if (action.kind === "refuse") {
          if (action.overflow) onOverflow(action.message);
          refuse(action.message);
          return;
        }
        if (action.kind === "place") {
          onChange(action.words);
          pendingFocus.current = action.focus;
          return;
        }
        // "browser": nothing to split, and the cell cleans what it is given.
      }
    }
    if (/\s/.test(raw)) {
      const word = one ?? raw.split(/\s+/).map(cleanSeedWord).filter(Boolean)[0];
      if (word === undefined) setWord(i, "");
      else commit(i, word);
      return;
    }
    setWord(i, cleanSeedWord(raw));
  };

  /** A word followed by a space: the only completion is taken, anything else stays as typed. */
  const commit = (i: number, word: string) => {
    if (bip39?.isBip39Word(word)) {
      accept(i, word);
      return;
    }
    const heads = bip39 && word.length >= 2 ? bip39.bip39Completions(word, 2) : [];
    if (heads.length === 1) accept(i, heads[0]!);
    else setWord(i, word);
  };

  const handlePaste = (i: number, e: ClipboardEvent<HTMLInputElement>) => {
    const action = decidePaste(words, i, e.clipboardData.getData("text"));
    setRefusal(null);
    if (action.kind === "refuse") {
      // The grid is left exactly as it was; the status line says why.
      e.preventDefault();
      if (action.overflow) onOverflow(action.message);
      refuse(action.message);
      return;
    }
    if (action.kind === "browser") return;
    e.preventDefault();
    onChange(action.words);
    pendingFocus.current = action.focus;
  };

  const handleKeyDown = (i: number, e: KeyboardEvent<HTMLInputElement>) => {
    const w = words[i] ?? "";
    const exact = !!bip39 && bip39.isBip39Word(w);
    const highlighted = listOpen ? completions[activeIndex] : undefined;
    // The highlight is an offer until the user moves it or it is the only one.
    const deliberate = highlighted !== undefined && (navigated || completions.length === 1);

    switch (e.key) {
      case "ArrowDown":
        // A complete word has no list to open; the key is left alone.
        if (completions.length > 0 && !focusedIsWord) {
          e.preventDefault();
          if (!listOpen) setDismissed(false);
          else setActive((a) => Math.min(a + 1, completions.length - 1));
          setNavigated(true);
        }
        break;
      case "ArrowUp":
        if (listOpen) {
          e.preventDefault();
          setActive((a) => Math.max(a - 1, 0));
          setNavigated(true);
        }
        break;
      case "Home":
        if (listOpen) {
          e.preventDefault();
          setActive(0);
          setNavigated(true);
        }
        break;
      case "End":
        if (listOpen) {
          e.preventDefault();
          setActive(completions.length - 1);
          setNavigated(true);
        }
        break;
      case "Escape":
        if (listOpen) {
          e.preventDefault();
          setDismissed(true);
        }
        break;
      case "Enter":
        e.preventDefault();
        if (exact) advance(i);
        else if (highlighted !== undefined) accept(i, highlighted);
        else advance(i);
        break;
      case " ":
        e.preventDefault();
        if (exact) advance(i);
        else if (deliberate) accept(i, highlighted!);
        break;
      case "Tab":
        if (!e.shiftKey && w && !exact && deliberate) setWord(i, highlighted!);
        break;
      case "Backspace":
        if (w === "" && i > 0) {
          e.preventDefault();
          focusCell(i - 1);
        }
        break;
    }
  };

  return (
    <div className="space-y-2" data-testid="seed-mode">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span id={labelId} className="text-[0.8125rem] font-medium text-muted-foreground">
          Seed phrase
        </span>
        <div className="flex items-center gap-2">
          <div role="group" aria-label="Phrase length" className="flex gap-0.5 rounded-lg bg-inset p-0.5">
            {SEED_WORD_COUNTS.map((n) => (
              <button
                key={n}
                type="button"
                aria-pressed={n === count}
                onClick={() => onChange(resizeSeedWords(words, n))}
                className={cn(
                  "min-w-8 cursor-pointer rounded-md border px-1.5 py-1 font-mono text-[0.75rem] leading-none transition-colors",
                  n === count
                    ? "border-border-strong bg-inset text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground"
                )}
              >
                {n}
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={() => onRevealedChange(!revealed)}
            aria-pressed={revealed}
            aria-label={revealed ? "Hide secret text" : "Show secret text"}
            className="rounded-lg border border-border bg-inset p-1.5 text-muted-foreground transition-colors hover:bg-raised hover:text-foreground"
          >
            {revealed ? (
              <Eye className="h-4 w-4" aria-hidden="true" />
            ) : (
              <EyeOff className="h-4 w-4" aria-hidden="true" />
            )}
          </button>
        </div>
      </div>

      <div
        role="group"
        aria-labelledby={labelId}
        aria-describedby={`${warningId} ${statusId}`}
        data-testid="seed-grid"
        className="grid grid-cols-2 gap-2 min-[420px]:grid-cols-3 sm:grid-cols-4"
      >
        {words.map((w, i) => {
          const state = cells[i]!;
          const isFocused = focused === i;
          const open = isFocused && listOpen;
          return (
            <div key={i} className="relative">
              <span
                aria-hidden="true"
                className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 font-mono text-[0.75rem] tabular-nums text-subtle-foreground"
              >
                {i + 1}
              </span>
              <input
                ref={(el) => {
                  inputs.current[i] = el;
                }}
                id={`seed-word-${i + 1}`}
                role="combobox"
                aria-label={`Word ${i + 1}`}
                aria-autocomplete="list"
                aria-expanded={open}
                aria-controls={open ? listId : undefined}
                aria-activedescendant={open ? optionId(activeIndex) : undefined}
                aria-invalid={state === "flagged" || undefined}
                value={w}
                onPointerDown={() => setPaused(false)}
                onChange={(e) => {
                  setPaused(false);
                  handleInput(i, e.target.value, e.nativeEvent);
                }}
                onPaste={(e) => handlePaste(i, e)}
                onKeyDown={(e) => {
                  if (!e.metaKey && !e.altKey && !e.ctrlKey && e.key !== "Shift") setPaused(false);
                  handleKeyDown(i, e);
                }}
                onFocus={() => setFocused(i)}
                onBlur={() => setFocused((f) => (f === i ? null : f))}
                // The same protections the textarea carries, for the same
                // reason: these cells hold a wallet's recovery phrase, and
                // a keyboard that learns them or a service that spell-checks
                // them is a leak by default.
                autoComplete="off"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                enterKeyHint="next"
                data-1p-ignore
                data-lpignore="true"
                className={cn(
                  "h-10 w-full min-w-0 rounded-xl border bg-inset pl-8 pr-2.5 font-mono text-[0.8125rem] text-foreground transition-[border-color] duration-150 focus-visible:outline-hidden focus-visible:ring-0",
                  state === "flagged"
                    ? "border-destructive focus-visible:border-destructive"
                    : "border-border focus-visible:border-border-strong",
                  !revealed && w && (paused || !isFocused) && "blur-xs"
                )}
              />
            </div>
          );
        })}
      </div>

      {/*
        Beside the grid, not over it, and its room is always there. Drawn over
        the cells below the one being typed in, this list took any click or tap
        meant for one of them. Drawn only while open, it moved everything below
        the grid as it came and went, so a click aimed at the status line or
        the password field could land on a chip, or on the row beneath. A fixed
        height, one row of chips that scrolls sideways, means opening or closing
        it moves nothing.
      */}
      <div className="h-11" data-testid="seed-suggestions">
        {listOpen && focused !== null && (
          <div className="flex h-full items-center gap-2">
            <span
              aria-hidden="true"
              className="shrink-0 font-mono text-[0.75rem] tabular-nums text-subtle-foreground"
            >
              {focused + 1}
            </span>
            <ul
              ref={strip}
              id={listId}
              role="listbox"
              aria-label={`Completions for word ${focused + 1}`}
              className="relative flex h-full min-w-0 flex-1 items-center gap-1 overflow-x-auto overflow-y-hidden overscroll-x-contain rounded-xl border border-border bg-card p-1 [scrollbar-width:none] [&::-webkit-scrollbar]:hidden"
            >
              {completions.map((c, k) => (
                <li
                  key={c}
                  id={optionId(k)}
                  role="option"
                  aria-selected={k === activeIndex}
                  // mousedown would blur the input and close this list
                  // before the click arrives.
                  onMouseDown={(e) => e.preventDefault()}
                  onClick={() => accept(focused, c)}
                  onPointerMove={() => {
                    if (k !== activeIndex) {
                      setActive(k);
                      setNavigated(true);
                    }
                  }}
                  className={cn(
                    "shrink-0 cursor-pointer whitespace-nowrap rounded-lg px-2.5 py-1.5 font-mono text-[0.8125rem] text-foreground",
                    k === activeIndex && "bg-inset"
                  )}
                >
                  {c}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>

      <p
        id={statusId}
        role="status"
        data-testid="seed-grid-status"
        data-tone={status.tone}
        className={cn(
          "flex items-start gap-1.5 rounded-lg border px-3 py-2 text-[0.75rem] leading-snug",
          status.tone === "danger"
            ? "border-destructive/40 bg-destructive/10 text-destructive"
            : status.tone === "success"
              ? "border-success/40 bg-success/10 text-success"
              : "border-border text-muted-foreground"
        )}
      >
        {status.tone === "danger" && (
          <TriangleAlert className="mt-px h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        )}
        {status.tone === "success" && (
          <ShieldCheck className="mt-px h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        )}
        <span key={refusal?.seq ?? 0}>{status.text}</span>
      </p>

      {/*
        The confirmation a mismatched checksum asks for. Only while the
        mismatch is the verdict on screen, and only for the phrase it was
        ticked on: any edit clears it. The wording does not say "wallet", for
        the reason the status line does not: the page should not announce what
        it holds.
      */}
      {(seal === "unconfirmed" || seal === "confirmed") && (
        <label
          data-testid="seed-checksum-confirm"
          className="flex cursor-pointer items-start gap-2 rounded-lg border border-destructive/40 px-3 py-2 text-[0.75rem] leading-snug text-foreground"
        >
          <input
            type="checkbox"
            className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-destructive"
            checked={seal === "confirmed"}
            onChange={(e) => onConfirmChange(e.target.checked)}
            aria-describedby={statusId}
          />
          <span>
            I have checked every word against the original, and this phrase is right as written. Seal it
            although the checksum does not match.
          </span>
        </label>
      )}
    </div>
  );
}
