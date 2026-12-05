import { isUserFacingError } from "../../lib/keymaker-crypto";

/**
 * What the rehearsal says when the strips it was given did not open the backup.
 *
 * Almost always that is about the strips, and the message sends the person back
 * to the sheet. One failure is not: Argon2id could not get its memory on this
 * device (FORMAT-V2-DESIGN.md §6.2), so what was pasted could not be fully
 * checked, and "a single wrong character is enough" would send someone to
 * re-read a sheet that is fine. That one is let through in the crypto core's own
 * words, the way every other typed error is shown. It lives here, apart from the
 * hook, so a test can hand it each kind of failure without a browser.
 */
export function rehearsalFailureMessage(
  error: unknown,
  threshold: number,
  stripCount: number,
  withPassword: boolean | undefined
): string {
  if (isUserFacingError(error) && error.code === "kdf-memory-unavailable") return error.message;
  return (
    `These strips did not open the backup. Check each one against the sheet ` +
    `— a single wrong character is enough — and that at least ` +
    `${threshold} of the ${stripCount} are here` +
    (withPassword ? `, and that the password is the one you set.` : `.`)
  );
}
