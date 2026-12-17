/**
 * Whether Seed Phrase mode may seal what the grid holds.
 *
 * A BIP-39 phrase carries its own checksum, so a phrase that fails it is almost
 * always one that was copied wrong: a word swapped for another word on the
 * list, two words in the wrong order. The grid used to report that in a
 * sentence and leave the Encrypt button live, so the last warning before a
 * mistyped phrase was sealed into a backup was one line of status text that
 * nobody had to read.
 *
 * The rule now:
 *
 * - every cell must hold a word the list knows (unchanged: an unknown word can
 *   be part of no BIP-39 phrase);
 * - the checksum must have been computed for the phrase as it stands now. It
 *   is async (SHA-256), and the button stays held while it runs, so there is no
 *   moment in which a phrase that has not been checked can be sealed;
 * - Compact SeedQR supplies entropy alone. Its generated checksum cannot
 *   catch a scan of the wrong symbol, so the words need confirmation too;
 * - a checksum that does not match holds the button until the person confirms,
 *   for this exact phrase, that it is right as written. A phrase from a wallet
 *   that never followed the standard stays theirs to seal, but sealing it is
 *   now a decision and not a default. The confirmation belongs to the phrase
 *   it was given for: change any word, or change it back, and it is asked for
 *   again.
 *
 * Pure and React-free so `scripts/seed-seal-gate-test.mjs` can drive it.
 */

/** The checksum verdict, remembered with the phrase it was computed for. */
export type SeedChecksum = { readonly phrase: string; readonly valid: boolean } | null;

export type SeedSealState =
  /** A cell is empty or holds a word the list does not know, or the list has not loaded. */
  | "incomplete"
  /** Every word is listed; the checksum for this phrase is not known yet. */
  | "checking"
  /** The checksum matches and no comparison is required. */
  | "valid"
  /** A mismatch or a Compact import still needs comparison. */
  | "unconfirmed"
  /** The person compared this exact phrase with the original. */
  | "confirmed";

/**
 * `phrase` is the words joined by single spaces once every cell holds a listed
 * word, and null otherwise. `confirmedPhrase` is the phrase the confirmation
 * was given for, or null.
 */
export function seedSealState(
  phrase: string | null,
  checksum: SeedChecksum,
  confirmedPhrase: string | null,
  compact = false,
): SeedSealState {
  if (phrase === null || phrase === "") return "incomplete";
  if (checksum === null || checksum.phrase !== phrase) return "checking";
  if (checksum.valid && !compact) return "valid";
  return confirmedPhrase === phrase ? "confirmed" : "unconfirmed";
}

/** True while the Encrypt button must stay held. */
export function seedSealBlocked(state: SeedSealState): boolean {
  return state === "incomplete" || state === "checking" || state === "unconfirmed";
}
