import { isUserFacingError, kdfMemoryUnavailable } from "../lib/keymaker-crypto";

/**
 * What the Audio tab says when packing a secret fails because the device could
 * not provide Argon2id's memory (FORMAT-V2-DESIGN.md §6.2).
 *
 * The crypto core's writing sentence tells the person to lower the Memory
 * setting under Advanced. The Audio tab has no such control: it seals with the
 * defaults, so that advice would send someone looking for a setting that is not
 * there. This returns the sentence for a fixed setting instead, and `null` for
 * every other failure so the caller keeps its own text. It lives here, apart
 * from the component, so a test can hand it each kind of failure without a
 * browser.
 */
export function audioPackFailureMessage(error: unknown, memoryKiB: number): string | null {
  if (isUserFacingError(error) && error.code === "kdf-memory-unavailable") {
    return kdfMemoryUnavailable(memoryKiB, "write-fixed").message;
  }
  return null;
}
