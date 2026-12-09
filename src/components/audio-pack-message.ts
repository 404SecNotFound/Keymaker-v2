import { isUserFacingError, kdfMemoryUnavailable } from "../lib/keymaker-crypto";
import { AudioStegoError } from "../lib/audio-stego";

/** What the Audio tab says for a failure nothing here recognises. */
export const AUDIO_PACK_GENERIC_MESSAGE = "Something went wrong sealing the secret into the audio.";

/**
 * The whole of "which message does the Audio tab show when packing a secret
 * fails", so a test can hand it the real errors without a browser. The tab's
 * catch only displays what this returns.
 *
 * One case needs thought, and the order below is what keeps it right. The
 * crypto core's writing sentence for a lack of memory tells the person to lower
 * the Memory setting under Advanced (FORMAT-V2-DESIGN.md §6.2). The Audio tab
 * has no such control: it seals with the defaults, so that advice would send
 * someone looking for a setting that is not there. The typed
 * `kdf-memory-unavailable` error is therefore answered with the sentence for a
 * fixed setting *before* any typed error is shown as it is; checking
 * `isUserFacingError` first would show the core's sentence again.
 *
 *  - a carrier problem keeps its own text;
 *  - a lack of memory says what was needed and to try another device;
 *  - any other typed error is shown as it is;
 *  - anything else is the generic line.
 */
export function audioPackFailureMessage(error: unknown, memoryKiB: number): string {
  if (error instanceof AudioStegoError) return error.message;
  if (isUserFacingError(error) && error.code === "kdf-memory-unavailable") {
    return kdfMemoryUnavailable(memoryKiB, "write-fixed").message;
  }
  if (isUserFacingError(error)) return error.message;
  return AUDIO_PACK_GENERIC_MESSAGE;
}
