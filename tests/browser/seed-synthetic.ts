import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

/**
 * Synthetic BIP-39 phrases for tests, built in code from fixed entropy.
 *
 * Nothing here is, or is derived from, a wallet: the entropy is the SHA-256 of
 * a fixed label and a counter. The wordlist is read from the grid's own source
 * file, so a test and the grid can never disagree about it.
 */

const SOURCE = join(__dirname, "..", "..", "src", "lib", "bip39.ts");
const RAW = /const WORDLIST_RAW =\s*"([a-z ]+)";/.exec(readFileSync(SOURCE, "utf8"));
if (!RAW) throw new Error("could not find WORDLIST_RAW in src/lib/bip39.ts");
export const WORDLIST: readonly string[] = RAW[1]!.split(" ");
if (WORDLIST.length !== 2048) throw new Error(`wordlist has ${WORDLIST.length} words, not 2048`);

const sha256 = (bytes: Uint8Array): Buffer => createHash("sha256").update(bytes).digest();

/** The BIP-39 phrase for `entropy` (16 bytes → 12 words, 32 bytes → 24). */
export function phraseFromEntropy(entropy: Uint8Array): string[] {
  const csBits = entropy.length / 4;
  const bits =
    [...entropy].map((b) => b.toString(2).padStart(8, "0")).join("") +
    sha256(entropy)[0]!.toString(2).padStart(8, "0").slice(0, csBits);
  const words: string[] = [];
  for (let i = 0; i < bits.length; i += 11) words.push(WORDLIST[parseInt(bits.slice(i, i + 11), 2)]!);
  return words;
}

/** True when `words` is a checksum-valid BIP-39 phrase. */
export function checksumHolds(words: readonly string[]): boolean {
  if (![12, 15, 18, 21, 24].includes(words.length)) return false;
  const bits = words.map((w) => WORDLIST.indexOf(w).toString(2).padStart(11, "0")).join("");
  const csBits = words.length / 3;
  const entBits = bits.length - csBits;
  const entropy = Uint8Array.from(bits.slice(0, entBits).match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  return sha256(entropy)[0]!.toString(2).padStart(8, "0").slice(0, csBits) === bits.slice(entBits);
}

/**
 * Read a two-column list row by row: the left column's word, then the right
 * column's, for each row. A twelve-word phrase copied that way reads
 * w1 w7 w2 w8 … w6 w12.
 */
export function rowByRow(words: readonly string[]): string[] {
  const half = words.length / 2;
  return words.slice(0, half).flatMap((w, r) => [w, words[r + half]!]);
}

/**
 * The first synthetic phrase of this length whose row-by-row reading is also
 * checksum-valid (and is a different order). Entropy for candidate i is
 * SHA-256("keymaker-review-synthetic-" + i), cut to 16 or 32 bytes.
 */
export function findSwappable(length: 12 | 24): { index: number; phrase: string[]; scrambled: string[] } {
  for (let i = 0; i < 100_000; i++) {
    const h = sha256(Buffer.from(`keymaker-review-synthetic-${i}`));
    const phrase = phraseFromEntropy(h.subarray(0, length === 12 ? 16 : 32));
    const scrambled = rowByRow(phrase);
    if (scrambled.join(" ") !== phrase.join(" ") && checksumHolds(scrambled)) return { index: i, phrase, scrambled };
  }
  throw new Error("no swappable synthetic phrase found");
}
