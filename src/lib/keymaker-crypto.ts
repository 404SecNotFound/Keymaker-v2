"use client";

/**
 * Keymaker crypto core — KEYM v1 self-describing container format.
 *
 * Ported features from the Morpheus project:
 *  - Self-describing header (KDF id, cipher id, KDF params, flags) that is
 *    tamper-authenticated by being passed as AAD to the AEAD.
 *  - Argon2id (via hash-wasm, lazily loaded) in addition to PBKDF2.
 *  - ChaCha20-Poly1305 (via @noble/ciphers) in addition to AES-256-GCM,
 *    plus a chained mode (AES-256-GCM then ChaCha20-Poly1305) with
 *    independent subkeys derived via HKDF-SHA-256.
 *  - NFC password normalization.
 *
 * Backward compatibility: `decryptData()` auto-detects KEYM v1, legacy
 * IBTZ v1 and headerless v0, delegating the latter two to the frozen
 * `src/lib/crypto.ts`.
 *
 * Byte layout (all multi-byte integers big-endian):
 *   magic "KEYM" (4) || version 0x01 (1)
 *   kdf_id (1): 0 = PBKDF2-HMAC-SHA-256, 1 = Argon2id
 *   cipher_id (1): 0 = AES-256-GCM, 1 = ChaCha20-Poly1305, 2 = chained
 *   kdf params: PBKDF2 → iterations uint32
 *               Argon2id → time_cost uint16 || memory_kib uint32 || parallelism uint8
 *   flags (1): bit0 = key file was used (UX hint only)
 *   salt: 16 bytes (PBKDF2) or 32 bytes (Argon2id)
 *   nonces: one 12-byte nonce (cipher 0/1) or two 12-byte nonces (cipher 2)
 *   ciphertext
 *
 * The settings block (magic through the last nonce byte) is passed as AAD
 * to every AEAD layer.
 */

import { decryptFile as legacyDecryptFile } from "./crypto";
// Types only, erased at build time: the runtime dependency on keym-v2.ts stays
// the one lazy `loadKeym2()` below (see `decryptData`).
import type { Keym2ByteSink, Keym2Slot, WriteObserver } from "./keym-v2";

export const KEYM_MAGIC = new Uint8Array([0x4b, 0x45, 0x59, 0x4d]); // "KEYM"
export const KEYM_VERSION = 1;

export enum KdfId {
  PBKDF2 = 0,
  ARGON2ID = 1,
}

export enum CipherId {
  AES_256_GCM = 0,
  CHACHA20_POLY1305 = 1,
  CHAINED = 2,
}

export interface Pbkdf2Params {
  iterations: number; // uint32
}

export interface Argon2idParams {
  timeCost: number; // uint16
  memoryKiB: number; // uint32
  parallelism: number; // uint8
}

export type KdfParams =
  | { kdf: KdfId.PBKDF2; params: Pbkdf2Params }
  | { kdf: KdfId.ARGON2ID; params: Argon2idParams };

/**
 * Algorithm selection for encryption. Both fields are **required**.
 *
 * They used to be optional, falling back to PBKDF2 + AES-256-GCM. That made
 * `encryptData(data, password, keyFile)` a valid call that silently produced
 * the weaker KDF — fine for the UI, which always passes explicit values, but a
 * trap for a CLI, an extension, or a future refactor. Choosing a KDF is policy
 * and belongs to the caller; a crypto primitive should not quietly decide it.
 *
 * DEFAULT_PBKDF2 and DEFAULT_ARGON2ID remain exported for callers that want
 * the recommended parameters — they just have to say so.
 */
export interface KeymakerOptions {
  kdf: KdfParams;
  cipher: CipherId;
  /**
   * `false` writes below the §6 policy floor. For the conformance bridge
   * only, which must reproduce the published vectors and the frozen fixtures
   * exactly as written; the Python reference has the same opt-out
   * (`enforce_write_policy=False`). Nothing the product reaches sets it.
   */
  enforceWritePolicy?: boolean;
  /**
   * Write a KEYM v4 container (FORMAT-V4-DESIGN.md): the payload is padded so
   * the file's length states only which bucket the plaintext is in. Off by
   * default, and v4 §6 says why: the cost lands on the writer's medium, and
   * on paper more bytes are more symbols. Ignored by the v1 writer, which
   * nothing in the product reaches.
   */
  padded?: boolean;
}

export const DEFAULT_PBKDF2: Pbkdf2Params = { iterations: 1_000_000 };
export const DEFAULT_ARGON2ID: Argon2idParams = {
  timeCost: 3,
  memoryKiB: 65536,
  parallelism: 4,
};

export type DetectedFormat = "keym-v1" | "keym-v2" | "keym-v3" | "keym-v4" | "ibtz-v1" | "ibtz-v0";

const SALT_LEN_PBKDF2 = 16;
const SALT_LEN_ARGON2ID = 32;
const NONCE_LEN = 12;
/**
 * Largest plaintext the in-memory path will encrypt, and the limit everywhere
 * the page cannot stream to a file the user chooses. `MAX_STREAM_PLAINTEXT_SIZE`
 * is the larger ceiling for the streaming path. Exported so the UI enforces the
 * *same* number rather than declaring a parallel copy that can drift.
 */
export const MAX_PLAINTEXT_SIZE = 100 * 1024 * 1024; // 100 MB
const MAX_FILE_SIZE = MAX_PLAINTEXT_SIZE;
/**
 * Largest plaintext the streaming path will encrypt: 1 GiB.
 *
 * A separate ceiling from `MAX_PLAINTEXT_SIZE`, not a raised one. The in-memory
 * functions hold the whole input and the whole output at once, and 100 MB is
 * where a tab stops being reliable doing that. The streaming functions
 * (`encryptContainerToSink`, `openContainerStream`) hold one chunk at a time,
 * so what bounds them is how long a person will wait and how much a page should
 * be asked to write, not memory. Nothing about the format changes at this size:
 * it is the same chunked KEYM v2/v3/v4 payload, only more of it.
 */
export const MAX_STREAM_PLAINTEXT_SIZE = 2 ** 30; // 1 GiB
/**
 * Longest password we will accept.
 *
 * Exported (U24) because the UI now discloses it. A second copy of the number
 * in the component would be free to drift from the one actually enforced here,
 * and a stated limit that disagrees with the real one is worse than no stated
 * limit at all.
 */
export const MAX_PASSWORD_LENGTH = 1024;

/**
 * Which of this build's two ceilings a refusal is about. `"in-memory"` is the
 * 100 MB the whole-buffer functions hold at once; `"streaming"` is the 1 GiB
 * the chunk-at-a-time functions will read through.
 */
export type SizeLimit = "in-memory" | "streaming";

/**
 * What to tell someone whose backup is too big for this app to open.
 *
 * The cap is a property of *this build*, not of the format and not of their
 * file. §5 of FORMAT-V2-DESIGN.md is chunked precisely so a payload need never
 * be held whole. The whole-buffer functions hold it anyway, twice (once as the
 * container and once as the assembled plaintext), so 100 MB is where a tab
 * stops being reliable doing that. The chunk-at-a-time functions hold one chunk
 * and are bounded at 1 GiB instead, but only where the page can save to a file
 * the user chooses. `reference/keym2.py` has no size limit of its own; it reads
 * the whole backup into memory, which is why the streaming ceiling is not
 * higher.
 *
 * Until now both refusals said a variant of "maximum size is 100MB", which on
 * the *decrypt* side is not merely unhelpful but wrong: it presents a dead end
 * as a property of the backup and tells the reader to pick a smaller file,
 * which is not a thing that can be done to a backup. Someone recovering an
 * inheritance would reasonably conclude the archive was unusable.
 *
 * Measured rather than asserted before being promised to anyone. Through
 * `keym2.py`, with Argon2id and AES, on one machine with 4 cores and 15 GB of
 * RAM: a 150 MiB file round-trips byte for byte in under a second each way at
 * about 640 MiB peak RSS, and a 1 GiB file in about six seconds each way at
 * about 4.1 GiB, roughly four times the file.
 */
export function oversizeRecoveryHelp(limit: SizeLimit = "in-memory"): string {
  const reason =
    limit === "streaming"
      ? `This backup is larger than the ${MAX_STREAM_PLAINTEXT_SIZE / 1024 / 1024 / 1024} GiB this app will ` +
        `read through in a browser tab, a chunk at a time. `
      : `This backup is larger than the ${MAX_PLAINTEXT_SIZE / 1024 / 1024} MB this app can open in a ` +
        `browser tab, which has to hold the container and the recovered file in memory at once. `;
  return (
    reason +
    `Nothing is wrong with the backup and the KEYM v2 format has no size limit. The ` +
    `command-line reference opens it:\n\n` +
    `    python3 keym2.py decrypt --in <your-backup> --out <destination>\n\n` +
    `It ships in the recovery kit linked in the footer; docs/RECOVERY.md has the full procedure.`
  );
}

/**
 * The KEYM v2/v3 format constants the container ceiling is computed from.
 *
 * Restated rather than imported: this module must not depend on keym-v2.ts at
 * evaluation time (the dependency runs one way, see `decryptData`). So each one
 * is asserted against the format module's own exports in `keym2-dispatch.mts`,
 * the same arrangement that holds `KEYM2_HEADER_PEEK_BYTES` to the slot table.
 *
 * Each is the largest value any version and cipher this build reads can take:
 *
 * - the slot table starts at byte 57 in v3 (9 in v2);
 * - a chained slot is 48 + 32 + 2 x 16 = 112 bytes (96 for a single cipher);
 * - §6 allows at most 8 slots;
 * - a chained chunk carries 32 bytes of tag (16 for a single cipher), and the
 *   chunk size is a format constant of 1 MiB.
 */
const KEYM2_MAX_SLOT_TABLE_OFFSET = 57;
const KEYM2_MAX_SLOT_LEN = 112;
const KEYM2_MAX_SLOT_COUNT = 8;
const KEYM2_MAX_TAG_PER_CHUNK = 32;
const KEYM2_PAYLOAD_CHUNK_SIZE = 1024 * 1024;

/**
 * Largest container we will even attempt to decrypt: the largest container a
 * MAX_PLAINTEXT_SIZE plaintext can legally become.
 *
 * The file picker already refuses oversized files, but pasted base64 reaches
 * decryptData() without passing that check. A core crypto API should enforce
 * its own resource limits rather than trusting whichever UI calls it.
 *
 * Computed, because the hand-picked `+ 4096` it replaces was sized for v1 (a
 * 71-byte header and 32 bytes of tags) and v2 outgrew it: a v3 chained container
 * with 8 slots at the plaintext cap is 57 + 8 x 112 + 100 x 32 = 4153 bytes over
 * the plaintext, so a legal backup at the cap was refused as too large. v1's 103
 * bytes of overhead are well inside this; the chunk count is `max(1, ceil(n /
 * chunk))`, the same rule the writer uses.
 */
/**
 * The longest padded stream (v4) a plaintext at the cap can become. V4 §4.2:
 * the stream is `uint64 length ‖ plaintext ‖ zeros`, rounded up by Padmé, and
 * at 100 MiB Padmé's granularity is 2 MiB, so the eight plaintext lengths just
 * under the cap round to 51 × 2 MiB. The ceiling below used to be sized for
 * v3 alone, and a "hide size" backup of a file within 8 bytes of the cap was
 * written and then refused by the build that wrote it. Restated here rather
 * than computed, like the other format constants in this file;
 * keym2-dispatch.mts holds it to `keym2PaddedLen(8 + MAX_PLAINTEXT_SIZE)`.
 */
export const KEYM2_MAX_PADDED_STREAM = 51 * 2 * 1024 * 1024;
/**
 * The same for `MAX_STREAM_PLAINTEXT_SIZE`. At 1 GiB Padmé's granularity is
 * 32 MiB (E = 30, S = 5, unit 2^25), and 8 + 2^30 rounds up to 33 × 32 MiB.
 * Restated like the one above; keym2-dispatch.mts holds it to
 * `keym2PaddedLen(8 + MAX_STREAM_PLAINTEXT_SIZE)`.
 */
export const KEYM2_MAX_STREAM_PADDED_STREAM = 33 * 32 * 1024 * 1024;

/**
 * Bytes over the plaintext the largest legal container can carry, for a build
 * whose plaintext ceiling is `maxPlaintext` and whose longest v4 padded stream
 * at that ceiling is `maxPaddedStream`: the largest slot table, the padding,
 * and the tags of every chunk of the padded stream (which has at least as many
 * chunks as the unpadded plaintext, so it covers v2 and v3 too).
 */
function containerOverhead(maxPlaintext: number, maxPaddedStream: number): number {
  return (
    KEYM2_MAX_SLOT_TABLE_OFFSET +
    KEYM2_MAX_SLOT_COUNT * KEYM2_MAX_SLOT_LEN +
    (maxPaddedStream - maxPlaintext) +
    Math.max(1, Math.ceil(maxPaddedStream / KEYM2_PAYLOAD_CHUNK_SIZE)) * KEYM2_MAX_TAG_PER_CHUNK
  );
}
export const MAX_CONTAINER_OVERHEAD = containerOverhead(MAX_PLAINTEXT_SIZE, KEYM2_MAX_PADDED_STREAM);
export const MAX_CONTAINER_SIZE = MAX_PLAINTEXT_SIZE + MAX_CONTAINER_OVERHEAD;
const MAX_CIPHERTEXT_SIZE = MAX_CONTAINER_SIZE;
/**
 * Largest container the streaming reader will attempt: the largest container a
 * `MAX_STREAM_PLAINTEXT_SIZE` plaintext can legally become, by the same
 * arithmetic as `MAX_CONTAINER_SIZE`.
 */
export const MAX_STREAM_CONTAINER_OVERHEAD = containerOverhead(
  MAX_STREAM_PLAINTEXT_SIZE,
  KEYM2_MAX_STREAM_PADDED_STREAM
);
export const MAX_STREAM_CONTAINER_SIZE = MAX_STREAM_PLAINTEXT_SIZE + MAX_STREAM_CONTAINER_OVERHEAD;

/**
 * Longest base64 text we will even decode.
 *
 * A container is at most MAX_CONTAINER_SIZE bytes, and base64 expands by 4/3
 * plus padding. Callers must check the *encoded* length before calling atob(),
 * because atob() plus the byte-copy allocates roughly 1.75x the string's size
 * before decryptData() ever sees a buffer to measure. The core size check
 * protects the KDF; this protects the allocation that precedes it.
 */
export const MAX_BASE64_INPUT_CHARS = Math.ceil(MAX_CONTAINER_SIZE / 3) * 4 + 4;

/**
 * What the *text* fields will accept, as opposed to what the crypto core can
 * process. Two different questions, and conflating them is what made a paste
 * able to kill the tab (U4).
 *
 * ## Measured, not chosen
 *
 * The limits above bound the crypto. Nothing bounded the textarea, so a paste
 * reached React state and the DOM before any check ran. The reported symptom
 * was a renderer OOM at ~140 MB; measuring it found something both smaller and
 * more ordinary. Worst main-thread block, production build, headless Chromium:
 *
 * |   pasted | as one line | wrapped at 76 cols |
 * |----------|-------------|--------------------|
 * |   64 KiB |      833 ms |                  — |
 * |  256 KiB |    3 245 ms |                  — |
 * |    1 MiB |   12 434 ms |             407 ms |
 *
 * Three findings, each of which changes the fix:
 *
 * 1. **The cost is not in our handler.** `onChange` returns in 3–7 ms at every
 *    size. The block happens afterwards, in Chromium laying out the field.
 * 2. **It is not the BIP-39 check.** Encrypt and decrypt block identically, and
 *    that check only runs on encrypt.
 * 3. **It is line length, not total length** — 30x between the same megabyte as
 *    one line and as wrapped lines. A `<textarea>` holding one enormous line is
 *    a pathological layout case.
 *
 * Point 3 is why this is not only an adversarial-paste problem: **Keymaker's own
 * armored output is a single unbroken line**, so a user copying their backup out
 * and pasting it back into Decrypt walks straight into it on the normal
 * recovery path. 100 MB was never a real limit for this field; it was a number
 * that had not been tested.
 *
 * ## The two caps
 *
 * They are asymmetric on purpose. Armor expands by 4/3, so a symmetric pair
 * would let the app produce text it then refuses to take back — a trap that is
 * worse than either limit. The decrypt cap is sized to comfortably clear
 * `MAX_TEXT_PLAINTEXT_BYTES` of armor plus its prefix.
 *
 * Anything larger belongs in file mode, which never goes through a textarea and
 * is unaffected by any of this.
 */
export const MAX_TEXT_PLAINTEXT_BYTES = 32 * 1024;
export const MAX_TEXT_ARMOR_CHARS = 64 * 1024;

/**
 * Bounds on KDF cost parameters.
 *
 * These matter because a KEYM header is unauthenticated until the AEAD tag is
 * checked, and the tag cannot be checked until after the key is derived. That
 * ordering is forced by the format: the parameters say how to derive the key,
 * so they must be read first. AAD therefore stops an attacker from tampering
 * with parameters and still obtaining valid plaintext — but it cannot stop
 * those attacker-chosen values from being *executed* on the way to finding
 * that out.
 *
 * Unbounded, a hostile 200-byte file could request PBKDF2 with 4,294,967,295
 * iterations, or Argon2id with 4 TiB of memory, and the tab would hang or the
 * allocation would abort long before authentication ever ran.
 *
 * MAX values are the security control and apply everywhere. MIN values are
 * policy for *new* encryptions only — decryption deliberately accepts weaker
 * historical parameters, since refusing them would strand files that were
 * legitimately created with older or lower settings.
 */
export const KDF_LIMITS = {
  pbkdf2: {
    /** OWASP's current floor for PBKDF2-HMAC-SHA-256. Enforced on encrypt. */
    minIterations: 600_000,
    /** 10x the default. Beyond this, refuse rather than hang. */
    maxIterations: 10_000_000,
  },
  argon2id: {
    /**
     * OWASP's Argon2id minimum (19 MiB, two passes), enforced on encrypt since
     * 7 October 2026. The old floor (one pass over 8 MiB) was about 1/24 of
     * the default's work, and nothing told the user a container written there
     * was weaker than advertised. Decrypt still accepts the old values.
     */
    minTimeCost: 2,
    maxTimeCost: 10,
    minMemoryKiB: 19 * 1024,
    maxMemoryKiB: 256 * 1024,
    minParallelism: 1,
    maxParallelism: 8,
  },
} as const;

/**
 * An error that is safe to show the user verbatim.
 *
 * The distinction this class encodes is the whole point of it, so it is worth
 * stating precisely. There are two kinds of failure here:
 *
 *  1. **Structural or configuration failures.** The container is truncated, its
 *     KDF id is unknown, its cost parameters are outside the permitted range,
 *     the input is larger than the ceiling, the password is not a string. These
 *     describe the *file* or the *call*, both of which an attacker submitting a
 *     container already knows everything about. Reporting them precisely leaks
 *     nothing and saves the user from a wrong diagnosis.
 *
 *  2. **Authentication failures.** The AEAD tag did not verify. Wrong password,
 *     wrong key file, and flipped ciphertext bits are indistinguishable here and
 *     must stay that way — telling them apart is the oracle.
 *
 * Only the first kind is a KeymakerError. The second is a plain Error carrying
 * the single generic message, and callers must not try to look inside it.
 *
 * Before this existed, both the library and the UI decided which was which by
 * matching error strings — the library with a regex, the UI with an exact-match
 * array. Neither could match `KDF parameter out of range: …`, whose text is
 * interpolated, so a *tampered* container was reported to the user as a wrong
 * password. In a tool people use for backups, telling someone their password is
 * wrong when the file is actually corrupt is the worst possible wrong answer.
 */
export type KeymakerErrorCode =
  | "invalid-input"
  | "empty-input"
  | "too-large"
  | "password-invalid"
  | "credential-required"
  | "webcrypto-unavailable"
  | "unsupported-version"
  | "malformed-container"
  | "kdf-params-out-of-range"
  | "unsupported-config"
  /**
   * A lazily imported component (the ChaCha20 cipher, the Argon2id library)
   * could not be loaded. Nothing about the file or the secret was checked.
   */
  | "dependency-unavailable"
  /** The crypto worker died with an operation in flight. Nothing was checked. */
  | "worker-failed"
  /**
   * Argon2id could not get the memory the container or the chosen setting
   * declares. The slot is legal and another device runs it. Reading: what the
   * person entered could not be fully checked here. Writing: nothing was made.
   * Never raised for a slot whose parameters were refused.
   */
  | "kdf-memory-unavailable"
  /**
   * A primitive in this browser disagreed with its published known answer at
   * startup (src/lib/self-test.ts). Nothing was encrypted or decrypted.
   */
  | "self-test-failed";

export class KeymakerError extends Error {
  readonly code: KeymakerErrorCode;

  constructor(code: KeymakerErrorCode, message: string) {
    super(message);
    this.name = "KeymakerError";
    this.code = code;
    // Preserve instanceof across the esbuild/Next transpile targets used here.
    //
    // `new.target.prototype`, not `KeymakerError.prototype`. A subclass calls
    // this constructor via `super()`, and at that moment `this` already has the
    // subclass's prototype; naming this class here replaced it, so every
    // subclass instance answered `instanceof KeymakerError` and nothing more
    // specific. PasskeyError's own catch blocks test `instanceof PasskeyError`
    // and took the generic branch on every failure.
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/** True for failures whose message may be shown to the user as-is. */
export function isUserFacingError(error: unknown): error is KeymakerError {
  return error instanceof KeymakerError;
}

/**
 * Reject KDF parameters we are not willing to execute.
 *
 * Called immediately after parsing a header and before any key derivation, and
 * again on caller-supplied encryption options so that a non-UI caller (a CLI, a
 * test, a future refactor) cannot bypass the validation the sliders imply.
 */
/**
 * The validation mode a writer runs under: the policy floor, unless the
 * caller opted out of it. "decrypt" is the mode that checks ceilings only,
 * which is exactly what a below-floor conformance write needs.
 */
export function writeMode(options: { enforceWritePolicy?: boolean }): "encrypt" | "decrypt" {
  return options.enforceWritePolicy === false ? "decrypt" : "encrypt";
}

export function validateKdfParams(kdf: KdfParams, mode: "encrypt" | "decrypt"): void {
  const enforceMinimums = mode === "encrypt";

  const check = (name: string, value: number, min: number, max: number) => {
    if (!Number.isInteger(value)) {
      throw new KeymakerError("kdf-params-out-of-range", `Invalid KDF parameter: ${name} must be an integer.`);
    }
    // On decrypt, only the ceiling is a security control; the floor is policy.
    // Still require >= 1 — zero or negative is malformed under any reading.
    const effectiveMin = enforceMinimums ? min : 1;
    if (value < effectiveMin || value > max) {
      throw new KeymakerError(
        "kdf-params-out-of-range",
        `KDF parameter out of range: ${name} is ${value}, expected ${effectiveMin}..${max}. ` +
          `Refusing to run a key derivation with unsafe cost parameters.`
      );
    }
  };

  if (kdf.kdf === KdfId.PBKDF2) {
    const { minIterations, maxIterations } = KDF_LIMITS.pbkdf2;
    check("PBKDF2 iterations", kdf.params.iterations, minIterations, maxIterations);
    return;
  }

  const a = KDF_LIMITS.argon2id;
  check("Argon2id timeCost", kdf.params.timeCost, a.minTimeCost, a.maxTimeCost);
  check("Argon2id memoryKiB", kdf.params.memoryKiB, a.minMemoryKiB, a.maxMemoryKiB);
  check("Argon2id parallelism", kdf.params.parallelism, a.minParallelism, a.maxParallelism);
}

/**
 * Describe why a container's KDF parameters are weaker than anything this
 * version would write, or null when they are not.
 *
 * This reports; it never refuses. `validateKdfParams` deliberately enforces
 * minimums on encrypt only, because a backup tool that declines to open old
 * files has failed at the one job it exists for — a container written in 2019
 * must still open in 2039, on whatever terms it was written. That stays exactly
 * as it was.
 *
 * What was missing is that the user was never told. A v1-era container at a
 * thousand PBKDF2 iterations opens with no more ceremony than one at a million,
 * so the weakness is inherited silently and the owner has no reason to consider
 * re-encrypting. Saying so turns that into a decision they get to make.
 *
 * The threshold is the encrypt floor rather than a number invented here, so
 * "weaker than we would write" means exactly that, and the two cannot drift.
 */
export function describeWeakKdf(kdf: KdfParams): string | null {
  if (kdf.kdf === KdfId.PBKDF2) {
    const { minIterations } = KDF_LIMITS.pbkdf2;
    if (kdf.params.iterations >= minIterations) return null;
    return (
      `${kdf.params.iterations.toLocaleString("en-US")} PBKDF2 iterations, below the ` +
      `${minIterations.toLocaleString("en-US")} this version writes`
    );
  }

  const a = KDF_LIMITS.argon2id;
  const below: string[] = [];
  if (kdf.params.memoryKiB < a.minMemoryKiB) {
    below.push(`${Math.round(kdf.params.memoryKiB / 1024)} MiB memory`);
  }
  if (kdf.params.timeCost < a.minTimeCost) below.push(`time cost ${kdf.params.timeCost}`);
  if (kdf.params.parallelism < a.minParallelism) below.push(`parallelism ${kdf.params.parallelism}`);
  return below.length > 0 ? `${below.join(", ")} — below what this version writes` : null;
}

const textEncoder = new TextEncoder();

/**
 * Best-effort secure erase: zero-fill. Never uses Math.random.
 *
 * A buffer that was transferred to a worker is detached: it reports a length
 * of zero and constructing a view on it throws. There is nothing left here to
 * erase in that case, and a caller that owns a buffer until the worker takes
 * it must be able to erase unconditionally on every exit without first asking
 * whether the transfer happened.
 */
export function secureErase(buffer: ArrayBuffer | Uint8Array | null | undefined): void {
  if (!buffer || buffer.byteLength === 0) return;
  const view =
    buffer instanceof ArrayBuffer
      ? new Uint8Array(buffer)
      : new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  view.fill(0);
}

/**
 * Lazy-load hash-wasm (inlines its WASM as base64 — works fully offline).
 *
 * Exported so keym-v2.ts shares the same promise rather than opening a second
 * one: `import()` is cached per specifier, so both paths resolve the same
 * module instance and warmCryptoDependencies() warms them together.
 */
let hashWasmPromise: Promise<typeof import("hash-wasm")> | null = null;
export function loadHashWasm(): Promise<typeof import("hash-wasm")> {
  if (!hashWasmPromise) {
    hashWasmPromise = import("hash-wasm").then(
      (mod) => checkLoaded("hash-wasm", mod),
      (cause) => {
        // Forget the failure so the next call imports again: a chunk that was
        // unreachable a moment ago (offline before the precache landed, a
        // deploy mid-session) may be reachable now, and a cached rejection
        // would make the cipher permanently unavailable for the session.
        hashWasmPromise = null;
        throw dependencyUnavailable("the Argon2id key derivation", cause);
      }
    );
  }
  return hashWasmPromise;
}

/**
 * The startup self-tests' hold on a lazily loaded primitive (src/lib/self-test.ts).
 *
 * A chunk that cannot be fetched at startup cannot be checked then, and the
 * app is not refused for it: an AES-only backup still opens without the
 * ChaCha20 chunk, and refusing the whole app over a missing chunk would read
 * as a broken site. But the chunk may load later, and it must not then be used
 * unchecked. So every load passes through the check the self-test registers
 * here, which runs that primitive's published vectors on the module itself
 * before any caller receives it. A module that fails is never handed out: the
 * load rejects with the self-test's own error, and that rejection is kept, so
 * the module is not fetched and tried again.
 *
 * Registered by self-test.ts when it is evaluated, which the page's gate and
 * the crypto worker both do before any load. A bundle that never imports it
 * (the node test harnesses) loads without the check.
 */
export type LoadedDependency = "noble" | "hash-wasm";
let loadedCheck: ((which: LoadedDependency, mod: unknown) => Promise<void>) | null = null;
export function setLoadedDependencyCheck(check: (which: LoadedDependency, mod: unknown) => Promise<void>): void {
  loadedCheck = check;
}
/** The registered check, for the test that pins the registration. */
export function loadedDependencyCheck(): ((which: LoadedDependency, mod: unknown) => Promise<void>) | null {
  return loadedCheck;
}
async function checkLoaded<T>(which: LoadedDependency, mod: T): Promise<T> {
  if (loadedCheck) await loadedCheck(which, mod);
  return mod;
}

/**
 * A component failed to load, and the caller must not mistake that for a
 * verdict on the file or the password.
 *
 * Both loaders used to reject with whatever the browser said about the
 * import, and every decrypt path caught that alongside an authentication
 * failure, so a missing chunk read as "the password may be incorrect". A
 * user who is offline before the precache has landed, or whose deploy has
 * moved under them, would retype a correct password into a container that
 * was never opened. In a backup tool that is the wrong answer to send
 * someone hunting with.
 *
 * Exported for keym-v2.ts, whose own lazily loaded module (the Shamir code) has
 * the same failure and owes the user the same answer.
 */
export function dependencyUnavailable(what: string, cause: unknown): KeymakerError {
  const detail = cause instanceof Error && cause.message ? ` (${cause.message})` : "";
  return new KeymakerError(
    "dependency-unavailable",
    `A part of Keymaker needed for this file, ${what}, could not be loaded${detail}. ` +
      "The file and password were not checked. Reload the page while online and try again."
  );
}

/**
 * Did Argon2id fail because memory could not be had?
 *
 * hash-wasm throws two different things, and only one of them is this.
 *
 *  - It *refuses parameters* with a plain `Error` whose text begins "Memory size
 *    should be" (`memorySize` missing, or below 8 × `parallelism`), before it
 *    touches any memory. That is a property of the slot, and a slot like that is
 *    simply skipped (FORMAT-V2-DESIGN.md §4.4). It is not a `RangeError` and
 *    its text matches none of the allocation wordings below, so it is not
 *    claimed here without a rule of its own, and a test holds it to that.
 *  - When memory *cannot be had*, the failure is a `RangeError`. Measured against
 *    hash-wasm 4.13.0 on Node 22: `Invalid typed array length: 268436480` when
 *    the module's memory would not grow to 256 MiB (the view over the grown
 *    memory is what throws), and `WebAssembly.instantiate(): Out of memory:
 *    Cannot allocate Wasm memory for new instance` when the address space was
 *    short. Browsers word these differently and all use `RangeError`.
 *
 * A failure that is neither is not claimed: it is an ordinary disqualified slot,
 * which keeps §6's rule that a refused slot reads like a wrong password.
 * "Maximum call stack size exceeded" is also a `RangeError` and is not an
 * allocation failure, which is why it is excluded by name.
 *
 * hash-wasm runs Argon2id's lanes on one thread, so the second resource the
 * Python references classify (a thread that could not be started) cannot arise
 * here.
 */
export function isKdfAllocationFailure(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  if (/call stack/i.test(error.message)) return false;
  if (error instanceof RangeError || error.name === "RangeError") return true;
  // An engine that reports a failed allocation as some other error type still
  // says so in words. "memory access out of bounds" is a bug, not this.
  return /out of memory|cannot allocate|failed to allocate|allocation failed/i.test(error.message);
}

/**
 * What the Argon2id was for. The same failure needs a different sentence.
 *
 *  - `"check"`: opening a container that may have several ways in (a v2 slot
 *    table), where `memoryKiB` is what the file declares.
 *  - `"check-one"`: opening a container with a single password (v1), where
 *    "at least one of its ways in" would describe something that is not there.
 *  - `"write"`: making one, where it is what the chosen setting asks for and the
 *    person can change that setting (the main Encrypt tab's Memory control).
 *  - `"write-fixed"`: making one where the person has no memory setting to lower
 *    (the Audio tab seals with the defaults), so the advice is to change device.
 */
export type KdfMemoryOperation = "check" | "check-one" | "write" | "write-fixed";

/**
 * FORMAT-V2-DESIGN.md §6.2. The answer for "this device could not give Argon2id
 * the memory".
 *
 * Reading, the message says what was entered could not be *fully* checked here:
 * "not tested" would be false when another way in ran and rejected it, and
 * "wrong" or "damaged" would be a verdict nobody reached. Writing, it says that
 * no backup was made and what to change. `memoryKiB` is a header field when
 * reading, so naming it discloses nothing the file does not already say.
 */
export function kdfMemoryUnavailable(memoryKiB: number, operation: KdfMemoryOperation): KeymakerError {
  const mib = Math.ceil(memoryKiB / 1024);
  if (operation === "write-fixed") {
    return new KeymakerError(
      "kdf-memory-unavailable",
      `This device could not provide the ${mib} MiB of memory that sealing the ` +
        "secret needs, so nothing was sealed. Try another device, such as a " +
        "computer, or close other tabs and apps and try again."
    );
  }
  if (operation === "check-one") {
    return new KeymakerError(
      "kdf-memory-unavailable",
      `This backup needs about ${mib} MiB of memory to open, and this device ` +
        "could not provide it, so what you entered could not be fully checked " +
        "here. That does not mean it is wrong, or that the file is damaged. Try " +
        "again on a device with more memory, such as a computer, or with other " +
        "tabs and apps closed."
    );
  }
  if (operation === "write") {
    return new KeymakerError(
      "kdf-memory-unavailable",
      `This device could not provide the ${mib} MiB of memory the chosen setting ` +
        "needs, so no backup was made. Lower the Memory setting under Advanced, or " +
        "use another device."
    );
  }
  return new KeymakerError(
    "kdf-memory-unavailable",
    `This backup needs about ${mib} MiB of memory for at least one of its ways in, ` +
      "and this device could not provide it, so what you entered could not be " +
      "fully checked here. That does not mean it is wrong, or that the file is " +
      "damaged. Try again on a device with more memory, such as a computer, or " +
      "with other tabs and apps closed."
  );
}

/**
 * Argon2id for a container's own parameters, with an allocation failure turned
 * into the typed `kdf-memory-unavailable` error.
 *
 * Every Argon2id derivation goes through this, reading and writing, so the v1
 * path and every v2 slot tell the two kinds of failure apart in one place.
 * `operation` picks the sentence the error carries. Any other failure is
 * rethrown as it came: the callers decide what an untyped failure means (v1:
 * the generic decryption failure; the v2 walk: a disqualified slot).
 */
export async function runArgon2id(options: {
  password: Uint8Array;
  salt: Uint8Array;
  timeCost: number;
  memoryKiB: number;
  parallelism: number;
  hashLength: number;
  operation: KdfMemoryOperation;
}): Promise<Uint8Array> {
  const { argon2id } = await loadHashWasm();
  try {
    // hash-wasm names: iterations = time_cost, memorySize = memory_kib
    const hash = await argon2id({
      password: options.password,
      salt: options.salt,
      iterations: options.timeCost,
      memorySize: options.memoryKiB,
      parallelism: options.parallelism,
      hashLength: options.hashLength,
      outputType: "binary",
    });
    return new Uint8Array(hash);
  } catch (error) {
    if (isKdfAllocationFailure(error)) throw kdfMemoryUnavailable(options.memoryKiB, options.operation);
    throw error;
  }
}

/**
 * Can Argon2id actually run in this environment?
 *
 * Argon2id needs WebAssembly, and WebAssembly needs a CSP that permits it.
 * A policy of `script-src 'self'` without 'wasm-unsafe-eval' blocks module
 * compilation outright, and the failure surfaces deep inside a lazy import()
 * — which once meant the Encrypt button silently did nothing.
 *
 * So availability is *probed*, not assumed: compile an empty module to test
 * the policy, then actually load the library. Callers that offer Argon2id as
 * the default must await this and fall back rather than presenting an option
 * that cannot work.
 *
 * The result is cached — the answer cannot change within a page lifetime.
 */
/**
 * Pull every lazily-imported crypto dependency into the page.
 *
 * The README promises the app works air-gapped after first load. That is only
 * true for code the browser has actually fetched, because the service worker
 * runtime-caches a chunk when it is *requested* — it does not precache the
 * whole static tree. A dependency that is only imported when a particular
 * cipher is first selected would therefore be missing for a user who goes
 * offline and then reaches for that cipher for the first time.
 *
 * Today `@noble/ciphers` happens to also be duplicated into the eagerly loaded
 * bundle, so ChaCha survives that scenario by accident. That is a bundler
 * chunking decision, not a guarantee, and it can change silently on any
 * dependency or toolchain bump. Warming it explicitly turns the accident into
 * a property, and the offline browser tests assert it for all six KDF/cipher
 * combinations on first use.
 *
 * Fire-and-forget: failures are ignored, since every call site still awaits
 * its own import and will surface a real error there.
 */
export function warmCryptoDependencies(): void {
  void loadNoble().catch(() => {});
  void loadHashWasm().catch(() => {});
}

let argon2AvailabilityPromise: Promise<boolean> | null = null;
export function isArgon2idAvailable(): Promise<boolean> {
  if (!argon2AvailabilityPromise) {
    argon2AvailabilityPromise = (async () => {
      try {
        if (typeof WebAssembly === "undefined") return false;
        // Smallest valid module: the 8-byte header alone. Compiling it costs
        // nothing and fails precisely when CSP forbids WASM.
        await WebAssembly.instantiate(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
        await loadHashWasm();
        return true;
      } catch {
        return false;
      }
    })();
  }
  return argon2AvailabilityPromise;
}

/**
 * The KEYM v2/v3 module, loaded on first use and typed when it cannot be.
 *
 * Imported lazily so this file does not depend on keym-v2.ts at evaluation
 * time (see decryptData). On the main-thread fallback that makes it a separate
 * chunk, and a chunk can be unreachable: offline before the precache landed, or
 * a deploy that moved under the page. A bare `import()` rejected with the
 * browser's own error, and a decrypt reported it as a wrong password. Same
 * answer as `loadHashWasm`, `loadNoble` and keym-v2.ts's `loadShamir`: a typed
 * `dependency-unavailable` error, and the rejection is not cached.
 *
 * Exported because this is the only way into keym-v2.ts that is not a static
 * import. scripts/secret-erase-core-test.mjs fails on any bare `import()` of it
 * elsewhere in src, since each one is a place the same failure could return.
 */
let keym2Promise: Promise<typeof import("./keym-v2")> | null = null;
export function loadKeym2(): Promise<typeof import("./keym-v2")> {
  if (!keym2Promise) {
    keym2Promise = import("./keym-v2").catch((cause: unknown) => {
      keym2Promise = null;
      throw dependencyUnavailable("the KEYM v2 reader and writer", cause);
    });
  }
  return keym2Promise;
}

export type NobleCiphers = typeof import("@noble/ciphers/chacha.js");
let noblePromise: Promise<NobleCiphers> | null = null;
export function loadNoble(): Promise<NobleCiphers> {
  if (!noblePromise) {
    noblePromise = import("@noble/ciphers/chacha.js").then(
      (mod) => checkLoaded("noble", mod),
      (cause) => {
        noblePromise = null;
        throw dependencyUnavailable("the ChaCha20-Poly1305 cipher", cause);
      }
    );
  }
  return noblePromise;
}

function validateCommon(dataBuffer: ArrayBuffer, password: string, isEncryption: boolean): void {
  if (!dataBuffer || !(dataBuffer instanceof ArrayBuffer)) {
    throw new KeymakerError("invalid-input", "Valid data buffer is required.");
  }
  if (dataBuffer.byteLength === 0) {
    throw new KeymakerError("empty-input", "Cannot process empty data.");
  }
  if (isEncryption && dataBuffer.byteLength > MAX_FILE_SIZE) {
    throw new KeymakerError("too-large", `File is too large. Maximum size is ${MAX_FILE_SIZE / 1024 / 1024}MB.`);
  }
  // Decryption needs its own ceiling. The file picker enforces one, but pasted
  // base64 reaches decryptData() without going through it, and by then the
  // bytes have already been allocated and are about to hit a KDF.
  if (!isEncryption && dataBuffer.byteLength > MAX_CIPHERTEXT_SIZE) {
    // Not "pick a smaller file": there is no smaller version of a backup.
    throw new KeymakerError("too-large", oversizeRecoveryHelp());
  }
  validatePassword(password);
}

/**
 * `validateCommon` for the streaming functions, against the streaming
 * ceilings: the same checks in the same order with the same messages, on a
 * length rather than a buffer, because the input is a `Blob` that is never
 * held whole.
 */
export function validateStreamCommon(length: number, password: string, isEncryption: boolean): void {
  if (!Number.isSafeInteger(length) || length < 0) {
    throw new KeymakerError("invalid-input", "Valid data buffer is required.");
  }
  if (length === 0) {
    throw new KeymakerError("empty-input", "Cannot process empty data.");
  }
  if (isEncryption && length > MAX_STREAM_PLAINTEXT_SIZE) {
    throw new KeymakerError(
      "too-large",
      `File is too large. Maximum size is ${MAX_STREAM_PLAINTEXT_SIZE / 1024 / 1024}MB.`
    );
  }
  if (!isEncryption && length > MAX_STREAM_CONTAINER_SIZE) {
    throw new KeymakerError("too-large", oversizeRecoveryHelp("streaming"));
  }
  validatePassword(password);
}

/** The password checks `validateCommon` and `validateStreamCommon` share. */
function validatePassword(password: string): void {
  if (typeof password !== "string") {
    throw new KeymakerError("password-invalid", "Password must be a string.");
  }
  if (password.length > MAX_PASSWORD_LENGTH) {
    throw new KeymakerError("password-invalid", "Password is too long.");
  }
  if (password.includes("\0")) {
    throw new KeymakerError("password-invalid", "Password contains invalid characters.");
  }
}

/**
 * Build KDF input material: NFC-normalized password bytes with optional
 * key file bytes appended after (same convention as the legacy format).
 */
function buildBaseMaterial(password: string, keyFileData: ArrayBuffer | null): Uint8Array {
  const passwordBytes = textEncoder.encode(password.normalize("NFC"));
  // No key file: the encoded password bytes are already a fresh, exact-length
  // Uint8Array, so they *are* the base material. Returned directly rather than
  // copied into a second buffer — the copy was not only redundant, it left the
  // password sitting in `passwordBytes` unzeroed until GC while only the copy
  // was erased by the caller. Returning the bytes themselves means the caller's
  // `secureErase(baseMaterial)` lands on the one copy that exists.
  if (!keyFileData) return passwordBytes;
  const out = new Uint8Array(passwordBytes.length + keyFileData.byteLength);
  out.set(passwordBytes, 0);
  out.set(new Uint8Array(keyFileData), passwordBytes.length);
  // The password bytes have been copied into `out`; zero the intermediate so a
  // second copy of the password does not linger until GC. `out` itself is the
  // returned base material and is erased by the caller.
  secureErase(passwordBytes);
  return out;
}

/** Derive a 32-byte master key using the requested KDF. */
async function deriveMasterKey(
  baseMaterial: Uint8Array,
  salt: Uint8Array,
  kdf: KdfParams,
  operation: KdfMemoryOperation
): Promise<Uint8Array> {
  if (kdf.kdf === KdfId.PBKDF2) {
    const baseKey = await crypto.subtle.importKey("raw", baseMaterial as BufferSource, "PBKDF2", false, [
      "deriveBits",
    ]);
    const bits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: salt as BufferSource,
        iterations: kdf.params.iterations,
        hash: "SHA-256",
      },
      baseKey,
      256
    );
    return new Uint8Array(bits);
  }
  const p = kdf.params;
  return runArgon2id({
    password: baseMaterial,
    salt,
    timeCost: p.timeCost,
    memoryKiB: p.memoryKiB,
    parallelism: p.parallelism,
    hashLength: 32,
    operation,
  });
}

export interface CipherKeys {
  /** WebCrypto AES-GCM key (cipher 0), or null. */
  aesKey: CryptoKey | null;
  /** Raw 32-byte key for ChaCha20-Poly1305 (cipher 1), or null. */
  chachaKey: Uint8Array | null;
  /** Chained mode (cipher 2) subkeys, or null. */
  chained: { aesKey: CryptoKey; chachaKey: Uint8Array } | null;
  /** Raw master key material to erase after use (null when consumed into CryptoKey with no copy retained). */
  masterRaw: Uint8Array | null;
}

/** Turn a 32-byte master key into cipher-specific keys. */
async function masterToCipherKeys(master: Uint8Array, cipher: CipherId): Promise<CipherKeys> {
  if (cipher === CipherId.AES_256_GCM) {
    const aesKey = await crypto.subtle.importKey("raw", master as BufferSource, { name: "AES-GCM" }, false, [
      "encrypt",
      "decrypt",
    ]);
    return { aesKey, chachaKey: null, chained: null, masterRaw: master };
  }
  if (cipher === CipherId.CHACHA20_POLY1305) {
    const chachaKey = new Uint8Array(master); // copy; master will be erased by caller
    return { aesKey: null, chachaKey, chained: null, masterRaw: master };
  }
  // Chained: HKDF-SHA-256 expand into two independent 32-byte subkeys.
  const hkdfKey = await crypto.subtle.importKey("raw", master as BufferSource, "HKDF", false, ["deriveBits"]);
  const deriveSubkey = async (info: string): Promise<Uint8Array> => {
    const bits = await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(32), // salt-free expansion; master key already uniform
        info: textEncoder.encode(info) as BufferSource,
      },
      hkdfKey,
      256
    );
    return new Uint8Array(bits);
  };
  const aesBytes = await deriveSubkey("keymaker-aes");
  const chachaBytes = await deriveSubkey("keymaker-chacha");
  const aesKey = await crypto.subtle.importKey("raw", aesBytes as BufferSource, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
  secureErase(aesBytes);
  return {
    aesKey: null,
    chachaKey: null,
    chained: { aesKey, chachaKey: chachaBytes },
    masterRaw: master,
  };
}

function kdfHeaderLength(kdf: KdfParams): number {
  // magic(4) + version(1) + kdf_id(1) + cipher_id(1) + params + flags(1) + salt + nonces
  const paramLen = kdf.kdf === KdfId.PBKDF2 ? 4 : 2 + 4 + 1;
  const saltLen = kdf.kdf === KdfId.PBKDF2 ? SALT_LEN_PBKDF2 : SALT_LEN_ARGON2ID;
  return 4 + 1 + 1 + 1 + paramLen + 1 + saltLen; // excludes nonces
}

/**
 * Encrypt data into a KEYM v1 container.
 * NOTE: the caller's keyFileBuffer is zeroed in-place after use.
 */
export async function encryptData(
  dataBuffer: ArrayBuffer,
  password: string,
  keyFileBuffer: ArrayBuffer | null,
  options: KeymakerOptions
): Promise<ArrayBuffer> {
  try {
    validateCommon(dataBuffer, password, true);
    if (!password) {
      throw new KeymakerError("credential-required", "A password is required for encryption.");
    }
    if (!crypto.subtle) {
      throw new KeymakerError("webcrypto-unavailable", "Web Crypto API not available.");
    }

    // No fallback: the caller states the algorithms, or this throws. See the
    // note on KeymakerOptions for why an implicit default was a footgun.
    if (!options || !options.kdf || options.cipher === undefined) {
      throw new Error(
        "encryptData requires explicit kdf and cipher options — algorithm selection is the caller's decision."
      );
    }
    const kdf: KdfParams = options.kdf;
    const cipher = options.cipher;

    // Validate caller-supplied options rather than trusting that a UI slider
    // constrained them. Encryption enforces the policy floor as well as the
    // ceiling: writing a new file at 1,000 PBKDF2 iterations is a mistake worth
    // refusing, even though we will still *read* such a file.
    validateKdfParams(kdf, writeMode(options));
    if (cipher !== CipherId.AES_256_GCM && cipher !== CipherId.CHACHA20_POLY1305 && cipher !== CipherId.CHAINED) {
      throw new KeymakerError("unsupported-config", `Invalid cipher id: ${cipher}.`);
    }

    const saltLen = kdf.kdf === KdfId.PBKDF2 ? SALT_LEN_PBKDF2 : SALT_LEN_ARGON2ID;
    const salt = crypto.getRandomValues(new Uint8Array(saltLen));
    const nonceCount = cipher === CipherId.CHAINED ? 2 : 1;
    const nonces: Uint8Array[] = [];
    for (let i = 0; i < nonceCount; i++) {
      nonces.push(crypto.getRandomValues(new Uint8Array(NONCE_LEN)));
    }

    const headerLen = kdfHeaderLength(kdf) + nonceCount * NONCE_LEN;
    const header = new Uint8Array(headerLen);
    let o = 0;
    header.set(KEYM_MAGIC, o);
    o += 4;
    header[o++] = KEYM_VERSION;
    header[o++] = kdf.kdf;
    header[o++] = cipher;
    if (kdf.kdf === KdfId.PBKDF2) {
      new DataView(header.buffer).setUint32(o, kdf.params.iterations, false);
      o += 4;
    } else {
      const dv = new DataView(header.buffer);
      dv.setUint16(o, kdf.params.timeCost, false);
      o += 2;
      dv.setUint32(o, kdf.params.memoryKiB, false);
      o += 4;
      header[o++] = kdf.params.parallelism;
    }
    header[o++] = keyFileBuffer ? 0x01 : 0x00;
    header.set(salt, o);
    o += salt.length;
    for (const n of nonces) {
      header.set(n, o);
      o += n.length;
    }

    let baseMaterial: Uint8Array | null = null;
    let keys: CipherKeys | null = null;
    let ciphertext: Uint8Array | null = null;

    try {
      baseMaterial = buildBaseMaterial(password, keyFileBuffer);
      const master = await deriveMasterKey(baseMaterial, salt, kdf, "write");
      keys = await masterToCipherKeys(master, cipher);

      // The settings block IS the header — pass it as AAD.
      const aad = header as BufferSource;
      const plain = new Uint8Array(dataBuffer);

      if (cipher === CipherId.AES_256_GCM) {
        const ct = await crypto.subtle.encrypt(
          { name: "AES-GCM", iv: nonces[0] as BufferSource, additionalData: aad },
          keys.aesKey!,
          plain as BufferSource
        );
        ciphertext = new Uint8Array(ct);
      } else if (cipher === CipherId.CHACHA20_POLY1305) {
        const { chacha20poly1305 } = await loadNoble();
        ciphertext = chacha20poly1305(keys.chachaKey!, nonces[0]!, header).encrypt(plain);
      } else {
        // Chained: inner AES-256-GCM (AAD = settings block), then outer
        // ChaCha20-Poly1305 (AAD = settings block).
        const inner = await crypto.subtle.encrypt(
          { name: "AES-GCM", iv: nonces[0] as BufferSource, additionalData: aad },
          keys.chained!.aesKey,
          plain as BufferSource
        );
        const { chacha20poly1305 } = await loadNoble();
        ciphertext = chacha20poly1305(keys.chained!.chachaKey, nonces[1]!, header).encrypt(new Uint8Array(inner));
        secureErase(new Uint8Array(inner));
      }

      const out = new Uint8Array(header.length + ciphertext.length);
      out.set(header, 0);
      out.set(ciphertext, header.length);
      return out.buffer;
    } catch (error) {
      // §6.2, Writing: the device could not run the KDF this setting asks for,
      // which is the one failure here the person can act on.
      if (isUserFacingError(error) && error.code === "kdf-memory-unavailable") throw error;
      if (error instanceof Error && /required|too (large|long)|invalid characters|not available/i.test(error.message)) {
        throw error;
      }
      throw new Error("Encryption failed. Please try again.");
    } finally {
      if (baseMaterial) secureErase(baseMaterial);
      secureErase(salt);
      for (const n of nonces) secureErase(n);
      if (keys) {
        if (keys.masterRaw) secureErase(keys.masterRaw);
        if (keys.chachaKey) secureErase(keys.chachaKey);
        if (keys.chained) secureErase(keys.chained.chachaKey);
      }
      if (ciphertext) secureErase(ciphertext);
    }
  } finally {
    // Every exit, refusals included: the caller's key-file buffer is zeroed once
    // used, and the checks above run inside this `try` so that an input refused
    // before any work is done is erased too.
    if (keyFileBuffer) secureErase(keyFileBuffer);
  }
}

/**
 * Encrypt into the current container format, which since Phase 3 is **KEYM v2**.
 *
 * This is the application's writer. `encryptData` above still produces v1 and
 * is deliberately kept, for one reason: `reference/crosstest.py` has to be able
 * to *construct* v1 containers in order to prove the v1 reader still opens
 * them, and the frozen fixture corpus was generated the same way. Retiring the
 * v1 writer outright would mean the v1 reader's strongest test could no longer
 * be written.
 *
 * FORMAT-V2-DESIGN §9.2 is about the product, and the product does not reach
 * it: nothing under `src/components`, `crypto-worker.ts` or `crypto-client.ts`
 * calls `encryptData` any more. "Two writable formats means two formats to keep
 * correct, and there is no reason to author new v1 files."
 *
 * The v2 module arrives through a dynamic import for the same reason
 * `decryptData`'s v2 branch uses one: the dependency runs one way, so v2 work
 * is structurally unable to change how a v1 container is written or parsed, and
 * v2 stays out of the initial bundle until something actually needs it.
 */
export async function encryptContainer(
  dataBuffer: ArrayBuffer,
  password: string,
  keyFileBuffer: ArrayBuffer | null,
  options: KeymakerOptions & WriteObserver
): Promise<ArrayBuffer> {
  try {
    validateCommon(dataBuffer, password, true);
    if (!password) {
      throw new KeymakerError("credential-required", "A password is required for encryption.");
    }
    if (!crypto.subtle) {
      throw new KeymakerError("webcrypto-unavailable", "Web Crypto API not available.");
    }
    // Same contract as encryptData: the caller states the algorithms, or this
    // throws. See the note on KeymakerOptions for why an implicit default was a
    // footgun.
    if (!options || !options.kdf || options.cipher === undefined) {
      throw new Error(
        "encryptContainer requires explicit kdf and cipher options — algorithm selection is the caller's decision."
      );
    }
    validateKdfParams(options.kdf, writeMode(options));
    const cipher = options.cipher;
    if (cipher !== CipherId.AES_256_GCM && cipher !== CipherId.CHACHA20_POLY1305 && cipher !== CipherId.CHAINED) {
      throw new KeymakerError("unsupported-config", `Invalid cipher id: ${cipher}.`);
    }

    try {
      const { encryptKeym2, KEYM2_VERSION, KEYM2_VERSION_V4 } = await loadKeym2();
      const out = await encryptKeym2(
        new Uint8Array(dataBuffer),
        password,
        keyFileBuffer ? new Uint8Array(keyFileBuffer) : null,
        { kdf: options.kdf, cipher, onWriteStage: options.onWriteStage },
        options.padded ? KEYM2_VERSION_V4 : KEYM2_VERSION
      );
      return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength) as ArrayBuffer;
    } catch (error) {
      if (isUserFacingError(error)) throw error;
      if (error instanceof Error && /required|too (large|long)|invalid characters|not available/i.test(error.message)) {
        throw error;
      }
      throw new Error("Encryption failed. Please try again.");
    }
  } finally {
    // Every exit, refusals included: the caller's key-file buffer is zeroed once
    // used, and the checks above run inside this `try` so that an input refused
    // before any work is done is erased too.
    if (keyFileBuffer) secureErase(keyFileBuffer);
  }
}

/**
 * §4.8. A container whose only slot takes the password *and* `threshold` of
 * the `count` shares returned, with `encryptContainer`'s validation and its
 * key-file contract (the caller's buffer is zeroed once used).
 *
 * The worker and its no-worker fallback both call this, so a browser without a
 * Worker writes the same kind of backup.
 */
export async function encryptContainerWithSharesRequired(
  dataBuffer: ArrayBuffer,
  password: string,
  keyFileBuffer: ArrayBuffer | null,
  options: KeymakerOptions & WriteObserver,
  threshold: number,
  count: number
): Promise<{ data: ArrayBuffer; shares: string[] }> {
  try {
    validateCommon(dataBuffer, password, true);
    if (!password) {
      throw new KeymakerError("credential-required", "A password is required for encryption.");
    }
    if (!options || !options.kdf || options.cipher === undefined) {
      throw new Error(
        "encryptContainerWithSharesRequired requires explicit kdf and cipher options."
      );
    }
    validateKdfParams(options.kdf, writeMode(options));
    try {
      const { encryptKeym2WithSharesRequired, KEYM2_VERSION, KEYM2_VERSION_V4 } = await loadKeym2();
      const { container, shares } = await encryptKeym2WithSharesRequired(
        new Uint8Array(dataBuffer),
        password,
        keyFileBuffer ? new Uint8Array(keyFileBuffer) : null,
        { kdf: options.kdf, cipher: options.cipher, onWriteStage: options.onWriteStage },
        threshold,
        count,
        options.padded ? KEYM2_VERSION_V4 : KEYM2_VERSION
      );
      return {
        data: container.buffer.slice(container.byteOffset, container.byteOffset + container.byteLength) as ArrayBuffer,
        shares,
      };
    } catch (error) {
      if (isUserFacingError(error)) throw error;
      if (error instanceof Error && /required|too (large|long)|invalid characters|not available|threshold|count/i.test(error.message)) {
        throw error;
      }
      throw new Error("Encryption failed. Please try again.");
    }
  } finally {
    // Every exit, refusals included: the caller's key-file buffer is zeroed once
    // used, and the checks above run inside this `try` so that an input refused
    // before any work is done is erased too.
    if (keyFileBuffer) secureErase(keyFileBuffer);
  }
}

/**
 * A new backup with a passphrase and, besides it, a share set, a passkey or
 * both, written in one operation (roadmap 9.3). `encryptContainer`'s
 * validation and its key-file contract (the caller's buffer is zeroed once
 * used). The password is derived once, however many ways in there are.
 *
 * The worker and its no-worker fallback both call this, so the two write the
 * same backup. §4.8's password-and-shares slot is not an option here; it is
 * `encryptContainerWithSharesRequired`.
 */
export async function encryptContainerWithSlots(
  dataBuffer: ArrayBuffer,
  password: string,
  keyFileBuffer: ArrayBuffer | null,
  options: KeymakerOptions & WriteObserver,
  slots: {
    shamir?: { threshold: number; count: number } | undefined;
    passkey?: { prfOutput: Uint8Array; salt: Uint8Array } | undefined;
  }
): Promise<{ data: ArrayBuffer; shares?: string[] | undefined }> {
  try {
    validateCommon(dataBuffer, password, true);
    if (!password) {
      throw new KeymakerError("credential-required", "A password is required for encryption.");
    }
    if (!crypto.subtle) {
      throw new KeymakerError("webcrypto-unavailable", "Web Crypto API not available.");
    }
    if (!options || !options.kdf || options.cipher === undefined) {
      throw new Error("encryptContainerWithSlots requires explicit kdf and cipher options.");
    }
    validateKdfParams(options.kdf, writeMode(options));
    const cipher = options.cipher;
    if (cipher !== CipherId.AES_256_GCM && cipher !== CipherId.CHACHA20_POLY1305 && cipher !== CipherId.CHAINED) {
      throw new KeymakerError("unsupported-config", `Invalid cipher id: ${cipher}.`);
    }
    try {
      const { encryptKeym2WithSlots, KEYM2_VERSION, KEYM2_VERSION_V4 } = await loadKeym2();
      const { container, shares } = await encryptKeym2WithSlots(
        new Uint8Array(dataBuffer),
        password,
        keyFileBuffer ? new Uint8Array(keyFileBuffer) : null,
        { kdf: options.kdf, cipher, onWriteStage: options.onWriteStage },
        slots,
        options.padded ? KEYM2_VERSION_V4 : KEYM2_VERSION
      );
      return {
        data: container.buffer.slice(container.byteOffset, container.byteOffset + container.byteLength) as ArrayBuffer,
        shares,
      };
    } catch (error) {
      if (isUserFacingError(error)) throw error;
      if (error instanceof Error && /required|too (large|long)|invalid characters|not available|threshold|count/i.test(error.message)) {
        throw error;
      }
      throw new Error("Encryption failed. Please try again.");
    }
  } finally {
    // Every exit, refusals included: the caller's key-file buffer is zeroed once
    // used, and the checks above run inside this `try` so that an input refused
    // before any work is done is erased too.
    if (keyFileBuffer) secureErase(keyFileBuffer);
  }
}

interface ParsedKeym {
  kdf: KdfParams;
  cipher: CipherId;
  flags: number;
  salt: Uint8Array;
  nonces: Uint8Array[];
  settingsBlock: Uint8Array; // magic .. last nonce byte (AAD)
  ciphertext: Uint8Array;
}

function parseKeym(data: Uint8Array): ParsedKeym {
  if (data.length < 8) throw new KeymakerError("malformed-container", "Invalid KEYM data: too short.");
  if (data[4] !== KEYM_VERSION) {
    throw new KeymakerError("unsupported-version", "This file was encrypted with a newer KEYM version. Please update the app.");
  }
  const kdfId = data[5]!;
  const cipherId = data[6]!;
  if (kdfId !== KdfId.PBKDF2 && kdfId !== KdfId.ARGON2ID) {
    throw new KeymakerError("malformed-container", "Invalid KEYM data: unknown KDF id.");
  }
  if (cipherId < 0 || cipherId > 2) {
    throw new KeymakerError("malformed-container", "Invalid KEYM data: unknown cipher id.");
  }
  // Establish the full length requirement *before* reading a single field.
  //
  // The layout is fully determined by kdf_id and cipher_id, both already
  // validated above, so the exact size can be computed up front. Doing it here
  // rather than after the parameter reads is the fix for a real defect: the
  // old code checked only `length < 8`, then read a uint16 at offset 7, a
  // uint32 at 9 and a byte at 13 for Argon2id — so an 8-to-13-byte container
  // threw a DataView RangeError, which the caller then re-wrapped as "the
  // password may be incorrect". A truncated file was reported as a bad
  // password. Bounds first, reads second.
  const kdfParamLen = kdfId === KdfId.PBKDF2 ? 4 : 7;
  const saltLen = kdfId === KdfId.PBKDF2 ? SALT_LEN_PBKDF2 : SALT_LEN_ARGON2ID;
  const nonceCount = cipherId === CipherId.CHAINED ? 2 : 1;
  const headerLen = 7 + kdfParamLen + 1 /* flags */ + saltLen + nonceCount * NONCE_LEN;
  if (data.length < headerLen + 16 /* at least one AEAD tag */) {
    throw new KeymakerError("malformed-container", "Invalid KEYM data: too short.");
  }

  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let o = 7;
  let kdf: KdfParams;
  if (kdfId === KdfId.PBKDF2) {
    kdf = { kdf: KdfId.PBKDF2, params: { iterations: dv.getUint32(o, false) } };
    o += 4;
  } else {
    kdf = {
      kdf: KdfId.ARGON2ID,
      params: { timeCost: dv.getUint16(o, false), memoryKiB: dv.getUint32(o + 2, false), parallelism: data[o + 6]! },
    };
    o += 7;
  }
  // Bound the cost parameters the moment they are read, and before any caller
  // can reach deriveMasterKey() with them. Everything above this line is
  // attacker-controlled: the AEAD tag that authenticates these bytes cannot be
  // verified until after the key has been derived from them, so the header is
  // untrusted input right up to that point.
  validateKdfParams(kdf, "decrypt");

  const flags = data[o++]!;
  const salt = data.slice(o, o + saltLen);
  o += saltLen;
  const nonces: Uint8Array[] = [];
  for (let i = 0; i < nonceCount; i++) {
    nonces.push(data.slice(o, o + NONCE_LEN));
    o += NONCE_LEN;
  }
  const settingsBlock = data.slice(0, o);
  const ciphertext = data.slice(o);
  return { kdf, cipher: cipherId as CipherId, flags, salt, nonces, settingsBlock, ciphertext };
}

/** How many leading bytes of `data` equal the corresponding bytes of `magic`. */
function magicPrefixLen(data: Uint8Array, magic: ArrayLike<number>): number {
  const n = Math.min(data.length, magic.length);
  let i = 0;
  while (i < n && data[i] === magic[i]) i++;
  return i;
}

const IBTZ_MAGIC = [0x49, 0x42, 0x54, 0x5a]; // "IBTZ"

/**
 * Detect the wire format of an encrypted blob.
 *
 * The legacy v0 format is headerless, so it is the fallback for anything that
 * does not announce itself — which makes "unrecognised" and "v0" the same
 * answer. That is unavoidable for real v0 files, but it should not swallow
 * input that was *clearly* trying to be something else.
 *
 * A blob whose first bytes match "KEYM" but which is too short to carry a
 * header used to fall through to v0 and run a full 1,000,000-iteration PBKDF2
 * derivation before failing — a free CPU burn for a caller who supplies four
 * bytes, and a second, less accurate error channel for the user. A partial
 * magic match is now treated as a malformed container of that format, which is
 * what it is.
 */
export function detectFormat(data: Uint8Array): DetectedFormat {
  if (data.length >= 5 && magicPrefixLen(data, KEYM_MAGIC) === KEYM_MAGIC.length) {
    // The version byte is the discriminator, exactly as FORMAT-V2-DESIGN §3
    // says: "a reader dispatches on bytes 0-4 exactly as v1's decryptData()
    // already does, so v1 containers are unaffected". An unknown version stays
    // "keym-v1" so that parseKeym reports it as an unsupported version rather
    // than the blob falling through to the headerless legacy path and burning
    // a million PBKDF2 iterations before saying so.
    // v3 §6: "a v3 reader MUST open v1, v2 and v3". A version this classifier
    // does not name is a version `decryptData` cannot route, and v3 spent one
    // release being refused as "a newer KEYM version" for exactly that reason —
    // the container parser had learned 0x03 and the dispatcher in front of it
    // had not. Naming it here is what connects the two.
    if (data[4] === 2) return "keym-v2";
    if (data[4] === 3) return "keym-v3";
    // v4 §6: the same lesson, learned once. The parser and this dispatcher
    // learn a version together or the container is refused as "newer".
    if (data[4] === 4) return "keym-v4";
    return "keym-v1";
  }
  if (data.length >= 5 && magicPrefixLen(data, IBTZ_MAGIC) === IBTZ_MAGIC.length) {
    return "ibtz-v1";
  }
  // Fewer than five bytes, but every one of them matches the start of "KEYM".
  // A real v0 container is salt(16) || IV(12) || ciphertext, so it can never be
  // this short; the only thing this can be is a truncated KEYM file. Classify
  // it as such and let parseKeym say "too short", which is both true and
  // instant. Left as v0 it ran a 1,000,000-iteration PBKDF2 derivation on four
  // bytes before reporting a wrong password.
  //
  // Deliberately total: this function stays a pure classifier so that every
  // existing caller keeps working. The rejection belongs to the parser.
  if (data.length > 0 && data.length < 5 && magicPrefixLen(data, KEYM_MAGIC) === data.length) {
    return "keym-v1";
  }
  return "ibtz-v0";
}

export interface KeymInspection {
  /** Human-readable KDF description, e.g. "Argon2id (64 MiB, t=3, p=4)". */
  kdfLabel: string;
  /** Human-readable cipher description. */
  cipherLabel: string;
  /**
   * Why this container's derivation is weaker than one written today, or null.
   * Informational only — the container still opens either way.
   */
  weakKdf: string | null;
}

/**
 * Read the self-describing KEYM v1 header and return plain-English labels
 * for its parameters. Returns null for non-KEYM or unparsable data.
 * UX-only helper — decryption derives everything it needs itself.
 */
export function inspectKeym(data: Uint8Array): KeymInspection | null {
  try {
    if (detectFormat(data) !== "keym-v1") return null;
    const parsed = parseKeym(data);
    const kdfLabel =
      parsed.kdf.kdf === KdfId.PBKDF2
        ? `PBKDF2 (${parsed.kdf.params.iterations.toLocaleString("en-US")} iters)`
        : `Argon2id (${Math.round(parsed.kdf.params.memoryKiB / 1024)} MiB, t=${parsed.kdf.params.timeCost}, p=${parsed.kdf.params.parallelism})`;
    const cipherLabel =
      parsed.cipher === CipherId.AES_256_GCM
        ? "AES-256-GCM"
        : parsed.cipher === CipherId.CHACHA20_POLY1305
          ? "ChaCha20-Poly1305"
          : "AES-256-GCM + ChaCha20-Poly1305";
    return { kdfLabel, cipherLabel, weakKdf: describeWeakKdf(parsed.kdf) };
  } catch {
    return null;
  }
}

export interface DecryptResult {
  data: ArrayBuffer;
  format: DetectedFormat;
  /** True when the KEYM header's key-file flag was set (UX hint only). */
  keyFileUsed: boolean;
  /**
   * v3 §5.2. Whether the slot table authenticates: true, false, or **null for
   * any container that carries no `slot_table_mac`** — v1, v2 and both legacy
   * formats — about which nothing is claimed.
   *
   * Carried all the way out to the caller rather than consumed inside the
   * crypto core, because §5.2's requirement is that the reader *report* the
   * mismatch, and a verdict that stops here is not reported to anyone. `false`
   * does not mean the data is suspect: the payload authenticated before this
   * value was produced. What changed is the container's recovery options.
   */
  slotTableAuthentic: boolean | null;
  /**
   * `describeWeakKdf` for the slot that actually opened the container, or null
   * when nothing about it is weak — and null for every format with no slots.
   *
   * Reported from here rather than re-derived by the caller because only the
   * reader knows which slot answered. The UI used to inspect slot 0, which is
   * the right answer for the one-slot containers this app writes and the wrong
   * one for everything else: enrol a share set and the advisory describes the
   * passphrase slot whichever one you unlocked with, and an attacker who can
   * reorder a table chooses which KDF the owner is told about. The information
   * existed at the library boundary and was dropped one layer above it.
   */
  weakKdf: string | null;
  /**
   * Which kind of way in opened it, from the slot the reader settled on.
   *
   * Reported by the reader for the same reason as `weakKdf`: the caller knows
   * what it supplied, not what answered. Strips typed beside a password open a
   * §4.8 slot and a passphrase slot alike, and only the reader can tell which.
   * Every format without a slot table has one way in, the password (with or
   * without a key file), and reports it as "passphrase".
   */
  openedBy: OpenedBy;
}

/** The slot type that opened a container, named. See `DecryptResult.openedBy`. */
export type OpenedBy = "passphrase" | "passkey" | "shares" | "passphrase-and-shares";

/**
 * Decrypt a KEYM v1, IBTZ v1, or headerless v0 blob. Format is
 * auto-detected; legacy formats are delegated to the frozen crypto.ts.
 * NOTE: the caller's keyFileBuffer is zeroed in-place after use.
 */
/**
 * Open a legacy IBTZ container, retrying across Unicode normalization forms.
 *
 * KEYM normalizes the password to NFC before derivation; the legacy core never
 * did, and it must not start — it is frozen, and changing what bytes it feeds
 * the KDF would strand every file it has ever produced. So the retry lives
 * here, outside it.
 *
 * The failure this repairs is real and unpleasant. A password containing any
 * composed character — "café", "Müller", most non-Latin scripts — is delivered
 * as NFC by some input methods and NFD by others. macOS filesystems and some
 * IMEs favour NFD; most Linux and Windows paths produce NFC. The two are
 * canonically equivalent and visually identical, and they hash to different
 * keys. A user who encrypted on one machine and re-typed the same password on
 * another got "wrong password" for a password that was, in every sense a human
 * cares about, right.
 *
 * Trying each distinct form costs one extra KDF run per form only on the
 * failure path, and the forms are deduplicated so ASCII passwords — where all
 * four normalizations are identical — cost exactly nothing.
 *
 * This does not weaken anything: every candidate is a canonical form of the
 * password the user actually supplied, not a mutation of it. An attacker
 * guessing passwords gains no new candidates, only the same small constant
 * factor the legitimate user gets.
 */
async function legacyDecryptWithNormalizationFallback(
  encryptedBuffer: ArrayBuffer,
  password: string,
  keyFileBuffer: ArrayBuffer | null
): Promise<ArrayBuffer> {
  // As-typed first, so the overwhelmingly common case is unchanged and costs
  // no extra work.
  const candidates: string[] = [password];
  for (const form of ["NFC", "NFD", "NFKC", "NFKD"] as const) {
    let normalized: string;
    try {
      normalized = password.normalize(form);
    } catch {
      continue; // Environment without full ICU; skip rather than fail.
    }
    if (!candidates.includes(normalized)) candidates.push(normalized);
  }

  // An ASCII password normalizes to itself under all four forms, so there is
  // exactly one candidate and nothing changes: same call, same buffer, no copy.
  if (candidates.length === 1) {
    return await legacyDecryptFile(encryptedBuffer, password, keyFileBuffer);
  }

  // Past this point we may call the legacy core more than once, and its
  // `finally` block zeroes the key-file buffer it is handed — the caller's
  // buffer, not a copy. Retrying with the same one would derive the second
  // candidate against an all-zero key file and fail for the wrong reason. So
  // each attempt gets its own copy, taken before the first call.
  //
  // The ciphertext needs no such care: the legacy core slices salt, IV and body
  // out of it, and slices are copies.
  const keyFileSnapshot = keyFileBuffer ? new Uint8Array(keyFileBuffer).slice() : null;

  try {
    let firstError: unknown;
    for (const candidate of candidates) {
      const attemptKeyFile = keyFileSnapshot
        ? (keyFileSnapshot.slice().buffer as ArrayBuffer)
        : null;
      try {
        return await legacyDecryptFile(encryptedBuffer, candidate, attemptKeyFile);
      } catch (error) {
        // A structural complaint means the *file* is wrong, not the password,
        // so no other normalization will help. Fail immediately.
        if (isUserFacingError(error)) throw error;
        if (firstError === undefined) firstError = error;
      }
    }
    throw firstError ?? new Error("Decryption failed.");
  } finally {
    if (keyFileSnapshot) secureErase(keyFileSnapshot);
    // The single-candidate path above hands the caller's buffer to the frozen
    // core, which zeroes it. This path only ever touched copies, so the
    // caller's buffer is erased here to keep the two the same.
    if (keyFileBuffer) secureErase(keyFileBuffer);
  }
}

/**
 * Hand a decrypted plaintext back as an ArrayBuffer without leaving a second
 * copy of it behind.
 *
 * `buffer.slice()` always copies, and the view it copied from was never erased:
 * every decrypt that went through it left a complete second plaintext in the
 * heap until the collector reached it, 100 MB of it at the cap. When the view
 * already spans its whole buffer (what `decryptKeym2` and the ChaCha path both
 * return) the buffer itself is handed over and there is no copy. Otherwise the
 * copy is taken and the region it came from is zeroed, so exactly one copy
 * leaves this function either way.
 */
function takePlaintextBuffer(plain: Uint8Array): ArrayBuffer {
  if (
    plain.buffer instanceof ArrayBuffer &&
    plain.byteOffset === 0 &&
    plain.byteLength === plain.buffer.byteLength
  ) {
    return plain.buffer;
  }
  const copy = plain.buffer.slice(plain.byteOffset, plain.byteOffset + plain.byteLength) as ArrayBuffer;
  secureErase(plain);
  return copy;
}

/**
 * What the reader settled on, in the terms `DecryptResult` reports it: the
 * weak-KDF advisory for that slot and which kind of way in it was. Shared by
 * `decryptData` and `openContainerStream` so the two cannot describe the same
 * slot differently.
 */
function describeOpenedSlot(
  keym2: Awaited<ReturnType<typeof loadKeym2>>,
  slot: Keym2Slot
): { weakKdf: string | null; openedBy: OpenedBy } {
  return {
    // The slot the walk settled on, not slot 0. `kdf` is HKDF for a Shamir
    // or passkey slot, which has no cost parameters to be weak — §6 pins
    // that pairing — so those correctly report nothing.
    weakKdf: slot.kdf.kdf === keym2.KEYM2_KDF_HKDF ? null : describeWeakKdf(slot.kdf as KdfParams),
    openedBy:
      slot.slotType === keym2.KEYM2_SLOT_TYPE_PASSKEY
        ? "passkey"
        : slot.slotType === keym2.KEYM2_SLOT_TYPE_SHAMIR
          ? "shares"
          : slot.slotType === keym2.KEYM2_SLOT_TYPE_BOTH
            ? "passphrase-and-shares"
            : "passphrase",
  };
}

export async function decryptData(
  encryptedBuffer: ArrayBuffer,
  password: string,
  keyFileBuffer: ArrayBuffer | null,
  /**
   * KEYM v2 §4.6 recovery shares. Additive and v2-only: a v1 container has no
   * slot table to hold a share set, so this reaches nothing but the v2 branch
   * below.
   *
   * A fourth optional parameter rather than an options object, because every
   * existing caller — the worker, the conformance bridge, four test suites —
   * passes three arguments, and widening is the change that cannot disturb the
   * v1 path.
   */
  shares?: string[],
  /** §4.7. 32 bytes from an authenticator, obtained by the caller. */
  prfOutput?: Uint8Array
): Promise<DecryptResult> {
  try {
    validateCommon(encryptedBuffer, password, false);
    const hasShares = !!shares && shares.length > 0;
    if (!password && !keyFileBuffer && !hasShares && !prfOutput) {
      throw new KeymakerError(
        "credential-required",
        "A password, key file, recovery shares, or a passkey is required for decryption."
      );
    }
    if (!crypto.subtle) {
      throw new Error("Web Crypto API not available.");
    }

    const fullData = new Uint8Array(encryptedBuffer);
    const format = detectFormat(fullData);

    if (format === "keym-v2" || format === "keym-v3" || format === "keym-v4") {
      // Dynamically imported so keymaker-crypto.ts does not depend on keym-v2.ts
      // at module-evaluation time — the dependency runs one way, which is what
      // keeps the v1 path structurally unable to be changed by v2 work. It also
      // keeps v2 out of the initial bundle until a v2 container is actually
      // opened.
      const keym2 = await loadKeym2();
      const result = await keym2.decryptKeym2(
        fullData,
        password,
        keyFileBuffer ? new Uint8Array(keyFileBuffer) : null,
        shares,
        prfOutput
      );
      return {
        data: takePlaintextBuffer(result.data),
        format,
        keyFileUsed: result.keyFileUsed,
        slotTableAuthentic: result.slotTableAuthentic,
        ...describeOpenedSlot(keym2, result.slot),
      };
    }

    if (format !== "keym-v1") {
      const data = await legacyDecryptWithNormalizationFallback(
        encryptedBuffer,
        password,
        keyFileBuffer
      );
      return {
        data,
        format,
        keyFileUsed: keyFileBuffer !== null,
        slotTableAuthentic: null,
        weakKdf: null,
        openedBy: "passphrase",
      };
    }

    let parsed: ParsedKeym | null = null;
    let baseMaterial: Uint8Array | null = null;
    let keys: CipherKeys | null = null;

    try {
      parsed = parseKeym(fullData);
      baseMaterial = buildBaseMaterial(password, keyFileBuffer);
      const master = await deriveMasterKey(baseMaterial, parsed.salt, parsed.kdf, "check-one");
      keys = await masterToCipherKeys(master, parsed.cipher);

      const aad = parsed.settingsBlock as BufferSource;
      let plain: ArrayBuffer | Uint8Array;

      if (parsed.cipher === CipherId.AES_256_GCM) {
        plain = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: parsed.nonces[0] as BufferSource, additionalData: aad },
          keys.aesKey!,
          parsed.ciphertext as BufferSource
        );
      } else if (parsed.cipher === CipherId.CHACHA20_POLY1305) {
        const { chacha20poly1305 } = await loadNoble();
        plain = chacha20poly1305(keys.chachaKey!, parsed.nonces[0]!, parsed.settingsBlock).decrypt(parsed.ciphertext);
      } else {
        // Chained: outer ChaCha20-Poly1305 then inner AES-256-GCM, both with
        // the settings block as AAD.
        const { chacha20poly1305 } = await loadNoble();
        const inner = chacha20poly1305(keys.chained!.chachaKey, parsed.nonces[1]!, parsed.settingsBlock).decrypt(
          parsed.ciphertext
        );
        try {
          plain = await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: parsed.nonces[0] as BufferSource, additionalData: aad },
            keys.chained!.aesKey,
            inner as BufferSource
          );
        } finally {
          secureErase(inner);
        }
      }

      const out = plain instanceof Uint8Array ? takePlaintextBuffer(plain) : plain;
      return {
        data: out,
        format,
        keyFileUsed: (parsed.flags & 0x01) !== 0,
        slotTableAuthentic: null,
        // v1 has one slot and `parsed` is it, so the same verdict is available
        // here as in the header inspection the UI was doing. The difference is
        // that here it cannot be about a different slot.
        weakKdf: describeWeakKdf(parsed.kdf),
        openedBy: "passphrase",
      };
    } catch (error) {
      // Structural and configuration failures pass through with their real
      // message; everything else collapses to the one generic string. This used
      // to be a regex over error text, which could not match the interpolated
      // "KDF parameter out of range: …" and so reported a *tampered* container as
      // a possible wrong password. The type carries the distinction now.
      if (isUserFacingError(error)) throw error;
      throw new Error(
        "Decryption failed. The password or key file may be incorrect, or the data may be corrupted."
      );
    } finally {
      if (parsed) {
        secureErase(parsed.salt);
        for (const n of parsed.nonces) secureErase(n);
        secureErase(parsed.ciphertext);
      }
      if (baseMaterial) secureErase(baseMaterial);
      if (keys) {
        if (keys.masterRaw) secureErase(keys.masterRaw);
        if (keys.chachaKey) secureErase(keys.chachaKey);
        if (keys.chained) secureErase(keys.chained.chachaKey);
      }
    }
  } finally {
    // Every exit, refusals included: the caller's key-file buffer is zeroed once
    // used, and the checks above run inside this `try` so that an input refused
    // before any work is done is erased too.
    if (keyFileBuffer) secureErase(keyFileBuffer);
  }
}

// ---------------------------------------------------------------------------
// Streaming: a File in, a container out a chunk at a time, and the reverse
// ---------------------------------------------------------------------------
//
// The in-memory functions above hold the whole input and the whole output at
// once, which is what caps them at 100 MB. These two read a `Blob` a range at
// a time through keym-v2.ts's streaming core and hand what they produce to a
// sink, so the ceiling is `MAX_STREAM_PLAINTEXT_SIZE` instead. They write and
// read exactly the containers the in-memory functions do: the in-memory writer
// and reader are the same core with a source over a buffer and a sink that
// assembles one.
//
// Error normalisation is the in-memory functions', with one addition: an error
// thrown by the caller's own sink reaches the caller as itself. It is the
// caller's (a full disk, a cancelled write), not text from inside the crypto,
// and collapsing it to "Encryption failed" would hide the one failure the
// caller can act on.

/** The ways in a streamed backup opens with besides its passphrase; the worker's `encrypt` request's shape. */
export interface StreamSlots {
  /** §4.6, or with `withPassword` §4.8's single password-and-shares slot. */
  shamir?: { threshold: number; count: number; withPassword?: boolean } | undefined;
  /** §4.7. The authenticator's PRF output and the slot salt it was derived for. */
  passkey?: { prfOutput: Uint8Array; salt: Uint8Array } | undefined;
}

/** A sink whose own failure can be told apart from one inside the crypto. */
function guardSink(sink: Keym2ByteSink): { sink: Keym2ByteSink; threw: (error: unknown) => boolean } {
  let failure: { error: unknown } | null = null;
  return {
    sink: {
      async write(bytes: Uint8Array): Promise<void> {
        try {
          await sink.write(bytes);
        } catch (error) {
          failure = { error };
          throw error;
        }
      },
    },
    threw: (error: unknown) => failure !== null && failure.error === error,
  };
}

/**
 * Encrypt `file` into a KEYM container handed to `sink` a write at a time: the
 * head (core header, v3 MAC, slot records) first, then one write per sealed
 * chunk. The same backup `encryptContainer`, `encryptContainerWithSlots` or
 * `encryptContainerWithSharesRequired` writes for the same `slots`, read
 * through `blobSource` instead of from a buffer.
 *
 * `bytes` is the total handed to the sink and `head` the writer's own copy of
 * the first write. `shares` exist only if a share set was asked for, and only
 * once the last chunk has been accepted by the sink: a write that failed
 * returns none, so nobody is handed strips for a backup that was never made.
 *
 * What the sink holds when this rejects is a prefix of a container, not a
 * container, and is the caller's to discard.
 *
 * Every refusal is made before the password is derived. The caller's key-file
 * buffer is zeroed on every exit, refusals included. The PRF output is the
 * caller's and is left alone, as `encryptContainerWithSlots` leaves it.
 */
export async function encryptContainerToSink(
  file: Blob,
  password: string,
  keyFileBuffer: ArrayBuffer | null,
  options: KeymakerOptions & WriteObserver,
  slots: StreamSlots,
  sink: Keym2ByteSink
): Promise<{ bytes: number; head: Uint8Array; shares?: string[] }> {
  const guarded = guardSink(sink);
  try {
    if (typeof Blob === "undefined" || !(file instanceof Blob)) {
      throw new KeymakerError("invalid-input", "Valid data buffer is required.");
    }
    validateStreamCommon(file.size, password, true);
    if (!password) {
      throw new KeymakerError("credential-required", "A password is required for encryption.");
    }
    if (!crypto.subtle) {
      throw new KeymakerError("webcrypto-unavailable", "Web Crypto API not available.");
    }
    if (!options || !options.kdf || options.cipher === undefined) {
      throw new KeymakerError("invalid-input", "encryptContainerToSink requires explicit kdf and cipher options.");
    }
    validateKdfParams(options.kdf, writeMode(options));
    const cipher = options.cipher;
    if (cipher !== CipherId.AES_256_GCM && cipher !== CipherId.CHACHA20_POLY1305 && cipher !== CipherId.CHAINED) {
      throw new KeymakerError("unsupported-config", `Invalid cipher id: ${cipher}.`);
    }
    const shamir = slots?.shamir;
    const passkey = slots?.passkey;
    if (shamir?.withPassword && passkey) {
      // §4.8: one slot that needs the password and the strips together, and
      // nothing beside it. The worker's in-memory branch refuses the same way.
      throw new KeymakerError(
        "invalid-input",
        "A passkey would open this backup on its own, and it was set to need the password and the strips together."
      );
    }

    const keym2 = await loadKeym2();
    const version = options.padded ? keym2.KEYM2_VERSION_V4 : keym2.KEYM2_VERSION;
    const source = keym2.blobSource(file);
    const keyFile = keyFileBuffer ? new Uint8Array(keyFileBuffer) : null;
    const kopts = { kdf: options.kdf, cipher, onWriteStage: options.onWriteStage };
    let written: { bytes: number; head: Uint8Array; shares?: string[] };
    if (shamir?.withPassword) {
      written = await keym2.encryptKeym2WithSharesRequiredToSink(
        source, password, keyFile, kopts, shamir.threshold, shamir.count, guarded.sink, version
      );
    } else if (shamir || passkey) {
      written = await keym2.encryptKeym2WithSlotsToSink(
        source,
        password,
        keyFile,
        kopts,
        { shamir: shamir ? { threshold: shamir.threshold, count: shamir.count } : undefined, passkey },
        guarded.sink,
        version
      );
    } else {
      written = await keym2.encryptKeym2ToSink(source, password, keyFile, kopts, guarded.sink, version);
    }
    return written.shares === undefined
      ? { bytes: written.bytes, head: written.head }
      : { bytes: written.bytes, head: written.head, shares: written.shares };
  } catch (error) {
    if (guarded.threw(error)) throw error;
    if (isUserFacingError(error)) throw error;
    if (error instanceof Error && /required|too (large|long)|invalid characters|not available|threshold|count/i.test(error.message)) {
      throw error;
    }
    throw new Error("Encryption failed. Please try again.");
  } finally {
    if (keyFileBuffer) secureErase(keyFileBuffer);
  }
}

/**
 * A container whose slot has opened and whose first chunk has verified, ready
 * to hand its plaintext to a sink. `DecryptResult` without the data.
 */
export interface OpenedContainer {
  readonly format: DetectedFormat;
  readonly keyFileUsed: boolean;
  /** v3 §5.2, as `DecryptResult.slotTableAuthentic`. */
  readonly slotTableAuthentic: boolean | null;
  /** As `DecryptResult.weakKdf`: the slot that opened it. */
  readonly weakKdf: string | null;
  readonly openedBy: OpenedBy;
  /** The number of plaintext bytes `drain` hands to its sink if it resolves. */
  readonly plaintextBytes: number;
  /**
   * Hand the plaintext to `sink` as each chunk verifies. **§5.5: commit only
   * when this resolves** — see `Keym2OpenedStream.drain`. A rejection is
   * "Decryption failed." unless it is typed, or it came from `sink` itself, in
   * which case it is that error. Single use.
   */
  drain(sink: Keym2ByteSink): Promise<void>;
  /** Erase the payload keys if `drain` is not going to run. Idempotent. */
  discard(): void;
}

/** What `openContainerStream` lets a caller observe without a second read. */
export interface OpenStreamObserver {
  /**
   * Called with every range the reader reads, as it reads it, before the reader
   * uses it. Ranges can overlap (the head and the first chunk do). The bytes
   * are the reader's: look, do not keep or change them.
   */
  onRead?: (offset: number, bytes: Uint8Array) => void;
}

/**
 * Why a container cannot be read a chunk at a time, naming what it is where
 * the header says. The format is in the clear, so naming it tells nobody
 * anything; it tells the owner of a large KEYM v1 backup why it was refused.
 * A headerless IttyBitz v0 file cannot be told from any other bytes, so it is
 * not named.
 */
export function streamFormatRefusal(format: DetectedFormat): string {
  const what =
    format === "keym-v1"
      ? "This is a KEYM v1 backup"
      : format === "ibtz-v1"
        ? "This is an IttyBitz v1 backup"
        : "This file is not a KEYM v2, v3 or v4 backup";
  return (
    `${what}, so it cannot be read a chunk at a time. ` +
    "KEYM v1 and the older IttyBitz formats seal the whole file as one block, and this app opens " +
    `those only in memory, up to ${MAX_PLAINTEXT_SIZE / 1024 / 1024} MB.`
  );
}

/**
 * Open the KEYM v2/v3/v4 container in `file` without reading it whole: every
 * structural check, the slot walk and the first chunk, as `decryptData` does
 * them, then `drain` for the rest.
 *
 * KEYM v1 and both IttyBitz formats are refused with a typed
 * `unsupported-config` error: each is one AEAD over the whole plaintext, so
 * nothing can be verified until all of it has been read and held, which is the
 * in-memory path's job.
 *
 * The caller's key-file buffer is zeroed before this returns (the slot walk is
 * the only thing that needs it), on every exit. The PRF output is the
 * caller's, as for `decryptData`.
 */
export async function openContainerStream(
  file: Blob,
  password: string,
  keyFileBuffer: ArrayBuffer | null,
  shares?: string[],
  prfOutput?: Uint8Array,
  observer?: OpenStreamObserver
): Promise<OpenedContainer> {
  try {
    if (typeof Blob === "undefined" || !(file instanceof Blob)) {
      throw new KeymakerError("invalid-input", "Valid data buffer is required.");
    }
    validateStreamCommon(file.size, password, false);
    const hasShares = !!shares && shares.length > 0;
    if (!password && !keyFileBuffer && !hasShares && !prfOutput) {
      throw new KeymakerError(
        "credential-required",
        "A password, key file, recovery shares, or a passkey is required for decryption."
      );
    }
    if (!crypto.subtle) {
      throw new KeymakerError("webcrypto-unavailable", "Web Crypto API not available.");
    }

    const keym2 = await loadKeym2();
    const base = keym2.blobSource(file);
    const format = detectFormat(await base.read(0, Math.min(file.size, KEYM_MAGIC.length + 1)));
    if (format !== "keym-v2" && format !== "keym-v3" && format !== "keym-v4") {
      throw new KeymakerError("unsupported-config", streamFormatRefusal(format));
    }
    const onRead = observer?.onRead;
    const source = onRead
      ? {
          length: base.length,
          async read(offset: number, length: number): Promise<Uint8Array> {
            const bytes = await base.read(offset, length);
            onRead(offset, bytes);
            return bytes;
          },
        }
      : base;

    const opened = await keym2.openKeym2Stream(
      source,
      password,
      keyFileBuffer ? new Uint8Array(keyFileBuffer) : null,
      shares,
      prfOutput
    );
    return {
      format,
      keyFileUsed: opened.keyFileUsed,
      slotTableAuthentic: opened.slotTableAuthentic,
      ...describeOpenedSlot(keym2, opened.slot),
      plaintextBytes: opened.plaintextLength,
      async drain(sink: Keym2ByteSink): Promise<void> {
        const guarded = guardSink(sink);
        try {
          await opened.drain(guarded.sink);
        } catch (error) {
          if (guarded.threw(error) || isUserFacingError(error)) throw error;
          throw new Error("Decryption failed.");
        }
      },
      discard(): void {
        opened.discard();
      },
    };
  } catch (error) {
    // The in-memory v2 reader's answer for everything untyped: §6's one
    // generic rejection, with nothing said about how far the walk got.
    if (isUserFacingError(error)) throw error;
    throw new Error("Decryption failed.");
  } finally {
    if (keyFileBuffer) secureErase(keyFileBuffer);
  }
}
