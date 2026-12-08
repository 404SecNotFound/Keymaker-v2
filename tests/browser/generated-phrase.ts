import { createHash, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

/**
 * A twelve-word phrase made at test time, so no published test vector is in
 * the suite for a scanner or a reader to mistake for a real wallet.
 *
 * The entropy is 128 random bits and the last word carries the BIP-39
 * checksum (the first four bits of the SHA-256 of the entropy), so the grid
 * accepts it as a valid phrase. The words come from the app's own list, read
 * out of src/lib/bip39.ts. The phrase is generated afresh on every call and
 * belongs to no wallet. It is not logged by the helper, but a test that fails
 * has its `fill` values in the Playwright trace, and CI uploads that report,
 * so it can appear there.
 */
let list: string[] | null = null;

function wordlist(): string[] {
  if (list) return list;
  const source = readFileSync(join(__dirname, "..", "..", "src", "lib", "bip39.ts"), "utf8");
  const raw = /const WORDLIST_RAW =\s*"([a-z ]+)";/.exec(source);
  if (!raw) throw new Error("could not find WORDLIST_RAW in src/lib/bip39.ts");
  const words = raw[1]!.split(" ");
  if (words.length !== 2048) throw new Error(`wordlist has ${words.length} words, not 2048`);
  list = words;
  return words;
}

export function generatedPhrase(): string[] {
  const entropy = randomBytes(16);
  const checksum = createHash("sha256").update(entropy).digest()[0]! >> 4;
  const bits =
    [...entropy].map((b) => b.toString(2).padStart(8, "0")).join("") + checksum.toString(2).padStart(4, "0");
  const words = wordlist();
  return Array.from({ length: 12 }, (_, i) => words[parseInt(bits.slice(i * 11, i * 11 + 11), 2)]!);
}
