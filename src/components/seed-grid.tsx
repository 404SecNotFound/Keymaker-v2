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
 * What it does not do is decide. Repeated words are legal in a phrase and are
 * not flagged. A checksum that does not match is reported in a sentence and
 * left to the person who typed it: a phrase from a wallet that never followed
 * the standard is theirs to seal. The one thing the encrypt button waits for
 * is every cell holding a word the list knows — an unknown word can be part
 * of no BIP-39 phrase, so sealing one in *Seed Phrase* mode is always a
 * transcription error, and the plain text input is one click away for
 * anything that is not a phrase.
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
import { cn } from "@/lib/utils";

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
const LETTER = /[\p{L}\p{M}]/u;
const ASCII_LETTER = /[A-Za-z]/;
const ANY_NUMBER = /\p{N}/u;
const NON_ASCII = /[^\x00-\x7F]/;
const ASCII_WORD = /^[A-Za-z]*$/;
/**
 * What makes a run stuck to a word count as a possible label: anything outside
 * printable ASCII, and the ASCII symbols. Ordinary ASCII punctuation (quotes, a full
 * stop, brackets, a colon) is how text is written and is left alone.
 */
const GLUE = /[^\x20-\x7E]|[$+<=>^`|~]/;
const LETTER_ONLY = /\p{L}/u;
/** A letter that is still not a-z once accents are split off: the cleaner will delete it. */
const FOREIGN_LETTER = /(?![A-Za-z])\p{L}/u;
/**
 * Text longer than this is not put through NFKC. No seed list is anywhere near
 * as long, and NFKC is where the time goes when characters expand under it
 * (U+FDFA becomes eighteen): a 1 MiB paste of them cost about 3x what the
 * same paste cost before the grid normalised at all. Left as it came, the
 * fullwidth and circled digits in such a paste are still digits the scanner
 * does not read, so the paste is refused, never mis-read.
 */
const NFKC_MAX = 65_536;

/**
 * Pasted text as words and list numbers, in clipboard order, and whether any
 * digit was dropped without being read as a number.
 *
 * A word ends at whitespace of any kind, at a comma or semicolon, at a
 * zero-width space (which `\s` does not cover), and at list numbering.
 *
 * A run of digits is a list number when it is closed by a full stop, bracket
 * or colon ("1." "7)" "3:" "[4]"), so "1.abandon2.ability" reads as two words
 * with a number before each; or when it stands alone as its own token
 * ("1 abandon", "#1 abandon") and does not follow a letter. Digits that are
 * neither are dropped with the other non-letters, and do not end a word.
 *
 * Digits dropped that way are reported, because they are a warning: no word on
 * the list has a digit in it, so a digit that is not a list number is
 * numbering in a style this does not read ("1- w", "1/ w", "1w", "w1", "{1}",
 * Arabic-Indic digits), and the words around it are in an order nobody knows.
 * The one exception is a run of digits with an ASCII letter on both sides,
 * "abi1ity": a slip inside a word, which stays one flagged word in one cell,
 * so it shifts nothing along. One is a slip; two or more in a paste are a
 * label that happens to have letters around its digit ("No2w"), and count as
 * stray. It has to be an ASCII letter, one the cleaner
 * keeps. "第1个" and "α2β" have letters on both sides too, but the cleaner
 * deletes the whole label, and a rule that let them through placed a
 * two-column list in clipboard order and called it valid.
 *
 * Numbering written in letters is the same hazard with no digit to see:
 * "一、" "二、", "第一个", "α." "β.". A piece with a letter in it that the cleaner
 * deletes (not a-z, and not an accented a-z, which it keeps) is counted as
 * `foreign`, and the caller refuses a paste of two words or more that has one,
 * numbers or not: labels can carry the list order the numbers do not. A header
 * is the exception: foreign pieces that come before the first a-z word
 * ("Фраза:", "助记词：") cannot order the words after them and are let through,
 * provided no foreign piece comes later.
 *
 * Labels with no letter at all ("🅰" "🇦" "🕐" "⠁", a tally of "|") are the same
 * hazard again. Pieces that clean to nothing, and the symbols stuck to the front
 * or back of a word, are collected, and the caller refuses a paste in which
 * they are not all the same: a bullet or a table bar repeats and orders
 * nothing, a label differs from row to row. Punctuation stuck to a word
 * (quotes, a full stop, a bracket) is not collected, anything else is.
 *
 * What it does not do is cut a run of letters. "abandonability" has no
 * separator to cut at, and a program choosing where to cut it could produce a
 * different phrase that is also valid; it comes back as one token, and the
 * grid shows it as the word it is not.
 *
 * Text that holds a digit of any script is first put through NFKC, so that
 * fullwidth and circled digits and fullwidth punctuation ("１．", "①", "２）")
 * are the ASCII numbering they stand for. Text with no digit is not touched at
 * all: NFKC also turns some punctuation into separators that were noise
 * before, and a paste with no numbering must split exactly as it always did.
 * Text over NFKC_MAX is not normalised either.
 *
 * One pass over alternating digit and non-digit runs, so a long run of digits
 * that nothing closes costs what it weighs. Folding the numbering into the
 * split pattern as `\d+[.):\]]` made that case quadratic: the engine re-scanned
 * the run from every start position.
 */
function scanSeedText(raw: string): {
  items: PasteItem[];
  strayDigits: boolean;
  /** Runs of digits with an ASCII letter on both sides: one is a slip, several are a label. */
  slips: number;
  /**
   * Pieces with a letter the cleaner deletes that come after the first word
   * (`pieces`), and how many pieces of any position came to no word at all
   * for that reason (`bare`).
   */
  foreign: { pieces: number; bare: number };
  /** What was dropped in front of words and between them, and what was dropped behind them. */
  dropped: { lead: Set<string>; trail: Set<string> };
} {
  const folded = raw.length <= NFKC_MAX ? raw.normalize("NFKC") : raw;
  const text = ANY_NUMBER.test(folded) ? folded : raw;
  // Only a digit that is not ASCII needs looking for inside the non-digit runs.
  const wide = /(?![0-9])\p{N}/u.test(text);
  const items: PasteItem[] = [];
  const foreign = { pieces: 0, bare: 0 };
  const dropped = { lead: new Set<string>(), trail: new Set<string>() };
  const note = (set: Set<string>, run: string) => {
    if (set.size < 25) set.add(run);
  };
  let strayDigits = false;
  let slips = 0;
  let seenWord = false;
  let token = "";
  const flush = () => {
    const piece = token;
    token = "";
    if (!piece) return;
    const decomposed = piece.normalize("NFKD");
    // What cleanSeedWord makes of it, with the decomposition done once.
    const word = decomposed.toLowerCase().replace(/[^a-z]/g, "");
    const isForeign = NON_ASCII.test(piece) && FOREIGN_LETTER.test(decomposed);
    if (isForeign) {
      if (!word) foreign.bare++;
      if (word || seenWord) foreign.pieces++;
    }
    if (!word) {
      // Opening and closing brackets are told apart by position, not by being
      // different pieces: "[ ... ]" round a list is one kind of piece.
      if (!isForeign) note(dropped.lead, piece.replace(/[(){}[\]<>]/g, "("));
      return;
    }
    items.push({ kind: "word", word });
    seenWord = true;
    if (!ASCII_WORD.test(piece)) {
      // Symbols and marks stuck to either end of the word. Plain ASCII
      // punctuation there is ordinary writing and is left alone.
      let i = 0;
      while (i < piece.length && !LETTER_ONLY.test(piece[i]!)) i++;
      let j = piece.length;
      while (j > i && !LETTER_ONLY.test(piece[j - 1]!)) j--;
      const front = piece.slice(0, i);
      const back = piece.slice(j);
      if (GLUE.test(front)) note(dropped.lead, front);
      if (GLUE.test(back)) note(dropped.trail, back);
    }
  };
  let skipCloser = false;
  for (const m of text.matchAll(/\d+|\D+/g)) {
    const run = m[0];
    const at = m.index;
    if (run.charCodeAt(0) >= 48 && run.charCodeAt(0) <= 57) {
      const next = text[at + run.length];
      const closed = next !== undefined && ".):]".includes(next);
      const standalone = next === undefined || SEPARATOR_CHAR.test(next);
      const afterLetter = at > 0 && LETTER.test(text[at - 1]!);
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
        skipCloser = closed;
      } else {
        skipCloser = false;
        const before = at > 0 ? text[at - 1]! : "";
        if (ASCII_LETTER.test(before) && next !== undefined && ASCII_LETTER.test(next)) slips++;
        else strayDigits = true;
      }
      continue;
    }
    if (wide && ANY_NUMBER.test(run)) strayDigits = true;
    const rest = skipCloser ? run.slice(1) : run;
    skipCloser = false;
    rest.split(SEPARATOR).forEach((piece, k) => {
      if (k > 0) flush();
      token += piece;
    });
  }
  flush();
  return { items, strayDigits, slips, foreign, dropped };
}

/**
 * What a paste says to do.
 *
 * `plain`: no numbering, so the words go in clipboard order from the cell
 * pasted into. `numbered`: every word carried a number and the numbers were
 * one run, k to k+n-1, each once, so `words` is already in cell order,
 * whatever order they arrived in, and `start` is the cell k that the first of
 * them belongs in (a whole phrase starts at 1; the second half of a 24-word
 * phrase at 13; a lone "5. word" at 5). `refused`: there was numbering, or a
 * digit that might be numbering, and it was not that, so nothing is placed;
 * `message` says why in words, and names positions only, never a word, since
 * the status line is not blurred.
 *
 * Numbers are never used to guess. A two-column list copied row by row reads
 * 1. a 7. g 2. b 8. h …; dropping the numbers puts the words in the wrong
 * cells, and a phrase scrambled that way passes the checksum often enough
 * (one time in 16 at twelve words) for "Checksum matches" to be said of a
 * phrase that is not the one on the page. A gap, a duplicate, a word with no
 * number among numbered ones, a number with no word: each means the list
 * was not copied whole, and placing what was left would be a guess. So is a
 * digit in a style the scanner does not read. No word on the list has a digit
 * in it, so with two words or more, a digit that is not a list number means
 * numbering of some kind and an order nobody knows.
 *
 * Whether the cells the numbers name are free to take the words is for the
 * grid to say; this knows only the text.
 */
export type SeedPaste =
  | { kind: "plain"; words: string[] }
  | { kind: "numbered"; words: string[]; start: number }
  | { kind: "refused"; message: string };

/** What to do next, said after every refusal that is about the text itself. */
const PASTE_AGAIN =
  "Paste only the numbered words again (no headings, page numbers or dates), or paste them without numbers.";

export function parseSeedPaste(text: string): SeedPaste {
  const { items, strayDigits, slips, foreign, dropped } = scanSeedText(text);
  const hasNumber = items.some((it) => it.kind === "number");
  const refuse = (reason: string, advice = PASTE_AGAIN): SeedPaste => ({
    kind: "refused",
    message: `Nothing was placed. ${reason} ${advice}`,
  });
  let pieces = foreign.bare;
  for (const it of items) if (it.kind === "word") pieces++;
  if ((strayDigits || slips >= 2) && (pieces >= 2 || hasNumber)) {
    return refuse(
      "The pasted text has digits that are not in a numbering style this grid reads, so the order of its words cannot be trusted."
    );
  }
  // Numbers or not: a label can carry the order the numbers do not.
  if (foreign.pieces > 0 && pieces >= 2) {
    const n = foreign.pieces;
    return refuse(
      `The pasted text has ${n} ${n === 1 ? "piece" : "pieces"} written in letters this grid does not read (anything but a to z), so the order of its words cannot be trusted.`,
      "Paste the words again with nothing but the words themselves, or with plain 1, 2, 3 numbering."
    );
  }
  // With numbers, the numbers say where each word goes; without, a symbol that
  // differs from word to word is the only thing that could have said, and the
  // same symbol every time orders nothing.
  if (!hasNumber && pieces >= 2 && (dropped.lead.size > 1 || dropped.trail.size > 1)) {
    const n = Math.max(dropped.lead.size, dropped.trail.size);
    return refuse(
      `The pasted text has ${n} different symbols between or beside its words, which may be numbering this grid cannot read, so the order of its words cannot be trusted.`,
      "Paste the words again with nothing but the words themselves, or with plain 1, 2, 3 numbering."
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
  if (n > 24) {
    return refuse(`The pasted text has ${n} numbered words, and a seed phrase has at most 24.`);
  }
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
      return refuse(`It includes ${num!.label}, and a seed phrase has at most 24 words.`);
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
 * Free text as grid words: split on whitespace, cleaned, sized to a valid
 * length. Numbering ("1." / "7)") falls away with the other non-letters, so a
 * phrase copied from a numbered list lands in the right cells.
 */
export function seedWordsFromText(text: string): string[] {
  const parts = text.split(/\s+/).map(cleanSeedWord).filter(Boolean).slice(0, 24);
  return resizeSeedWords(parts, seedCountFor(Math.max(parts.length, 12)));
}

type Tone = "muted" | "danger" | "success";

/** "a", "a or b", "a, b or c". */
const listOf = (items: readonly string[]) =>
  items.length <= 1
    ? (items[0] ?? "")
    : `${items.slice(0, -1).join(", ")} or ${items[items.length - 1]}`;

export interface SeedGridProps {
  /** One entry per cell. The length is the phrase length, always one of SEED_WORD_COUNTS. */
  words: string[];
  onChange: (words: string[]) => void;
  /** Whether every cell is readable. Off, only the focused one is. */
  revealed: boolean;
  onRevealedChange: (revealed: boolean) => void;
  /** The lazily loaded wordlist; null until it lands, during which the cells take input and the status says so. */
  bip39: Bip39Module | null;
}

export function SeedGrid({ words, onChange, revealed, onRevealedChange, bip39 }: SeedGridProps) {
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
  const [active, setActive] = useState(0);
  /** True once the arrow keys have moved the highlight — an explicit choice, honoured by Space and Tab. */
  const [navigated, setNavigated] = useState(false);
  /** Escape closes the list until the word changes. */
  const [dismissed, setDismissed] = useState(false);
  const [checksum, setChecksum] = useState<{ phrase: string; valid: boolean } | null>(null);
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
  const listOpen = focused !== null && !dismissed && !focusedIsWord && completions.length > 0;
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

  // The checksum needs SHA-256, which is async; the result is cached against
  // the phrase it was computed for, so a stale answer is never shown for a
  // phrase that has since changed.
  useEffect(() => {
    if (!phrase || !bip39) return;
    let live = true;
    bip39
      .validateBip39(phrase)
      .then((r) => {
        if (live) setChecksum({ phrase, valid: r.valid });
      })
      .catch(() => {
        // Leave the status on "checking": a verdict this could not reach is
        // not one to invent.
      });
    return () => {
      live = false;
    };
  }, [phrase, bip39]);

  const verdict: { text: string; tone: Tone } = (() => {
    if (!bip39) return { text: "Loading the word list…", tone: "muted" };
    if (flagged.length > 0) {
      const i = flagged[0]!;
      const w = words[i]!;
      const more = flagged.length - 1;
      const tail = more > 0 ? ` ${more} more ${more === 1 ? "word is" : "words are"} flagged.` : "";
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
    return checksum.valid
      ? { text: `Checksum matches — a valid ${count}-word phrase.`, tone: "success" }
      : {
          text: `All ${count} words are on the list, but the checksum does not match — one of them is probably wrong.`,
          tone: "danger",
        };
  })();

  // A refused paste is said in addition to the verdict, never in place of it:
  // a grid whose checksum does not match can still be sealed, and the line
  // that says so must not be the one a refusal covers.
  const status: { text: string; tone: Tone } = refusal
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
   * Several words at once — a paste, or a phrase typed with spaces faster
   * than the key handler saw them. Filled from this cell on, growing the grid
   * to the next valid length when they do not fit and dropping what would not
   * fit in 24. Focus lands after the last word placed.
   */
  const distribute = (i: number, parts: string[]) => {
    const needed = i + parts.length;
    const nextCount = needed > count ? seedCountFor(Math.min(needed, 24)) : count;
    const next = resizeSeedWords(words, nextCount);
    parts.slice(0, nextCount - i).forEach((p, k) => {
      next[i + k] = p;
    });
    onChange(next);
    pendingFocus.current = Math.min(needed, nextCount - 1);
  };

  const handleInput = (i: number, raw: string) => {
    if (/\s/.test(raw)) {
      const parts = raw.split(/\s+/).map(cleanSeedWord).filter(Boolean);
      if (parts.length === 0) setWord(i, "");
      else if (parts.length === 1) commit(i, parts[0]!);
      else distribute(i, parts);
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
    const text = e.clipboardData.getData("text");
    const paste = parseSeedPaste(text);
    const refuse = (message: string) => {
      // The grid is left exactly as it was; the status line says why.
      e.preventDefault();
      refusals.current += 1;
      setRefusal({ text: message, cells: cellsKey, seq: refusals.current });
    };
    setRefusal(null);
    if (paste.kind === "refused") {
      refuse(paste.message);
      return;
    }
    if (paste.kind === "numbered") {
      // The numbers name the cells, wherever the paste landed. They name only
      // those cells: a word left in any other would sit beside the new ones
      // as if it belonged to the same phrase, and at 24 words a mixture
      // passes the checksum often enough to be called valid.
      const first = paste.start - 1;
      const last = first + paste.words.length - 1;
      const held = words.flatMap((w, k) => (w && (k < first || k > last) ? [k + 1] : []));
      if (held.length > 0) {
        const where = first === last ? `Word ${first + 1}` : `Words ${first + 1} to ${last + 1}`;
        const others =
          held.length === 1 ? "another box already holds a word" : `${held.length} other boxes already hold words`;
        refuse(
          `Nothing was placed. The numbers in the paste place it in ${where}, but ${others}, starting at Word ${held[0]}. Clear the grid first, then paste again, so that no old word is left mixed in with the new ones.`
        );
        return;
      }
      e.preventDefault();
      distribute(first, paste.words);
      return;
    }
    const parts = paste.words;
    // One word and no whitespace is the browser's to paste: it lands in this
    // cell and the change handler cleans it, which is what a lone "absent,"
    // wants. Anything with more than one word, or with whitespace to act on,
    // is placed here. Gating on whitespace alone left commas and numbering to
    // the browser, which glued every word into the one cell.
    if (parts.length < 2 && !/\s/.test(text.trim())) return;
    e.preventDefault();
    if (parts.length > 0) distribute(i, parts);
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
        aria-describedby={statusId}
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
                onChange={(e) => handleInput(i, e.target.value)}
                onPaste={(e) => handlePaste(i, e)}
                onKeyDown={(e) => handleKeyDown(i, e)}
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
                  "h-10 w-full min-w-0 rounded-xl border bg-inset pl-8 pr-2.5 font-mono text-[0.8125rem] text-foreground transition-[filter,border-color] duration-150 focus-visible:outline-hidden focus-visible:ring-0",
                  state === "flagged"
                    ? "border-destructive focus-visible:border-destructive"
                    : "border-border focus-visible:border-border-strong",
                  !revealed && w && !isFocused && "blur-xs"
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
    </div>
  );
}
